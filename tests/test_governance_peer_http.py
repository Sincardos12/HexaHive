import datetime as dt
import threading
import time
import ssl
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from hexahive.governance_peer_http import (
    GovernancePeerHTTPClient,
    GovernancePeerHTTPServer,
    PeerHTTPTransportError,
    PeerHTTPRetryableError,
)
from hexahive.governance_peer_tls import create_client_context, create_server_context
from test_governance_peer import make_certified_event, make_peer_environment


def make_ca(tmp_path):
    key = Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "HexaHive HTTP Test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, algorithm=None)
    )
    path = tmp_path / "http-ca.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return key, name, path


def make_peer_cert(tmp_path, ca_key, ca_name, registry, private_key, key_id, label):
    now = dt.datetime.now(dt.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(ca_name)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
                x509.UniformResourceIdentifier(f"urn:hexahive:validator:{key_id}"),
            ]), critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    cert_path = tmp_path / f"{label}.pem"
    key_path = tmp_path / f"{label}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(private_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return cert_path, key_path


def test_live_mutual_tls_http_sync_between_two_peer_process_threads(tmp_path):
    registry, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)
    applied_events = []
    peer_b.processor.handlers[event.action] = lambda received: applied_events.append(received.event_hash)

    ca_key, ca_name, ca_path = make_ca(tmp_path)
    cert_a, key_a = make_peer_cert(
        tmp_path, ca_key, ca_name, registry, peer_a.private_key, peer_a.peer_key_id, "peer-a",
    )
    cert_b, key_b = make_peer_cert(
        tmp_path, ca_key, ca_name, registry, peer_b.private_key, peer_b.peer_key_id, "peer-b",
    )
    server_context = create_server_context(
        ca_bundle_path=str(ca_path), certificate_path=str(cert_a), private_key_path=str(key_a),
    )
    client_context = create_client_context(
        ca_bundle_path=str(ca_path), certificate_path=str(cert_b), private_key_path=str(key_b),
    )
    server = GovernancePeerHTTPServer(
        ("127.0.0.1", 0), peer_a, server_context, timeout=2.0,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = GovernancePeerHTTPClient(
            peer_b, client_context, server_hostname="localhost", timeout=2.0,
        )
        result = client.sync_once("localhost", server.server_address[1])
        assert result["events_received"] == 1
        assert result["inbox_rows_added"] == 1
        assert peer_b.event_log.head(authority.policy.network_id) == {
            "sequence": 1, "event_hash": event.event_hash,
        }
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_live_transport_rejects_non_tls_contexts(tmp_path):
    registry, _, _, _, _, peer_a, _ = make_peer_environment(tmp_path)
    with pytest.raises(ValueError, match="TLS 1.3"):
        GovernancePeerHTTPServer(
            ("127.0.0.1", 0), peer_a, ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),
        )


def test_live_transport_enforces_message_size_limit(tmp_path):
    registry, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    ca_key, ca_name, ca_path = make_ca(tmp_path)
    cert_a, key_a = make_peer_cert(
        tmp_path, ca_key, ca_name, registry, peer_a.private_key, peer_a.peer_key_id, "peer-a",
    )
    cert_b, key_b = make_peer_cert(
        tmp_path, ca_key, ca_name, registry, peer_b.private_key, peer_b.peer_key_id, "peer-b",
    )
    server = GovernancePeerHTTPServer(
        ("127.0.0.1", 0), peer_a,
        create_server_context(
            ca_bundle_path=str(ca_path), certificate_path=str(cert_a), private_key_path=str(key_a),
        ),
        max_message_bytes=1024,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = GovernancePeerHTTPClient(
            peer_b,
            create_client_context(
                ca_bundle_path=str(ca_path), certificate_path=str(cert_b), private_key_path=str(key_b),
            ),
            server_hostname="localhost", max_message_bytes=1024,
        )
        # Simulate an oversized locally generated envelope; it must never be sent.
        peer_b.create_request = lambda *args, **kwargs: {"padding": "x" * 2048}
        with pytest.raises(PeerHTTPTransportError, match="request exceeds"):
            client.sync_once("localhost", server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_client_serializes_concurrent_sync_attempts():
    client = object.__new__(GovernancePeerHTTPClient)
    client._sync_lock = threading.Lock()
    active = 0
    maximum_active = 0
    state_lock = threading.Lock()

    def controlled_sync(host, port, *, after_sequence=0, limit=1000):
        nonlocal active, maximum_active
        with state_lock:
            active += 1
            maximum_active = max(maximum_active, active)
        time.sleep(0.03)
        with state_lock:
            active -= 1
        return {"host": host, "port": port}

    client._sync_once = controlled_sync
    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(client.sync_once, "localhost", 443) for _ in range(2)]
        results = [future.result(timeout=2) for future in futures]

    assert len(results) == 2
    assert maximum_active == 1



def test_sync_with_retry_reconnects_only_for_retryable_connection_errors(monkeypatch):
    client = object.__new__(GovernancePeerHTTPClient)
    client._sync_lock = threading.Lock()
    attempts = []

    def transient_then_success(host, port, *, after_sequence=0, limit=1000):
        attempts.append((host, port))
        if len(attempts) < 3:
            raise PeerHTTPRetryableError("connection dropped")
        return {"events_received": 1}

    client._sync_once = transient_then_success
    delays = []
    monkeypatch.setattr("hexahive.governance_peer_http.time.sleep", delays.append)
    result = client.sync_with_retry("localhost", 443, max_attempts=3, backoff_seconds=0.2)
    assert result == {"events_received": 1}
    assert len(attempts) == 3
    assert delays == [0.2, 0.4]


def test_sync_with_retry_does_not_retry_permanent_transport_errors(monkeypatch):
    client = object.__new__(GovernancePeerHTTPClient)
    client._sync_lock = threading.Lock()
    attempts = []

    def permanent_failure(host, port, *, after_sequence=0, limit=1000):
        attempts.append((host, port))
        raise PeerHTTPTransportError("certificate or protocol rejected")

    client._sync_once = permanent_failure
    monkeypatch.setattr("hexahive.governance_peer_http.time.sleep",
                        lambda delay: pytest.fail("permanent errors must not retry"))
    with pytest.raises(PeerHTTPTransportError, match="certificate or protocol"):
        client.sync_with_retry("localhost", 443, max_attempts=3)
    assert len(attempts) == 1


def test_sync_with_retry_bounds_attempt_count():
    client = object.__new__(GovernancePeerHTTPClient)
    client._sync_lock = threading.Lock()
    with pytest.raises(ValueError, match="max_attempts"):
        client.sync_with_retry("localhost", 443, max_attempts=6)



def test_live_retry_after_processed_request_response_is_lost(tmp_path, monkeypatch):
    registry, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)

    ca_key, ca_name, ca_path = make_ca(tmp_path)
    cert_a, key_a = make_peer_cert(
        tmp_path, ca_key, ca_name, registry, peer_a.private_key, peer_a.peer_key_id, "peer-a",
    )
    cert_b, key_b = make_peer_cert(
        tmp_path, ca_key, ca_name, registry, peer_b.private_key, peer_b.peer_key_id, "peer-b",
    )
    server = GovernancePeerHTTPServer(
        ("127.0.0.1", 0), peer_a,
        create_server_context(
            ca_bundle_path=str(ca_path), certificate_path=str(cert_a), private_key_path=str(key_a),
        ),
        timeout=2.0,
    )
    requests = []
    original_serve_request = peer_a.serve_request

    def capture_request(request):
        requests.append(dict(request))
        return original_serve_request(request)

    peer_a.serve_request = capture_request
    handler_class = server.RequestHandlerClass
    original_reply = handler_class._reply
    dropped = {"value": False}

    def drop_first_successful_response(handler, status, payload):
        if status == 200 and not dropped["value"]:
            # The request has already passed authentication and been processed.
            # Close the socket before sending any response bytes to simulate loss.
            dropped["value"] = True
            handler.close_connection = True
            handler.connection.close()
            return
        return original_reply(handler, status, payload)

    monkeypatch.setattr(handler_class, "_reply", drop_first_successful_response)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        client = GovernancePeerHTTPClient(
            peer_b,
            create_client_context(
                ca_bundle_path=str(ca_path), certificate_path=str(cert_b), private_key_path=str(key_b),
            ),
            server_hostname="localhost", timeout=2.0,
        )
        result = client.sync_with_retry(
            "localhost", server.server_address[1], max_attempts=2, backoff_seconds=0,
        )

        assert dropped["value"] is True
        assert len(requests) == 2
        assert requests[0]["nonce"] != requests[1]["nonce"]
        assert requests[0]["signature"] != requests[1]["signature"]
        assert result["events_received"] == 1
        assert result["inbox_rows_added"] == 1
        assert peer_b.event_log.head(authority.policy.network_id) == {
            "sequence": 1, "event_hash": event.event_hash,
        }
        inbox_row = peer_b.processor.status(authority.policy.network_id, 1)
        assert inbox_row is not None
        assert inbox_row["status"] == "RECEIVED"

        # First application changes the local governance processing state.
        applied = peer_b.processor.process_next(authority.policy.network_id)
        assert applied["status"] == "APPLIED"
        assert applied["attempts"] == 1
        assert applied_events == [event.event_hash]

        # A later full sync reoffers the same event, but must not enqueue or
        # apply it again after the inbox has durably reached APPLIED.
        repeated = client.sync_once("localhost", server.server_address[1])
        assert repeated["inbox_rows_added"] == 0
        assert peer_b.processor.process_next(authority.policy.network_id) is None
        final_row = peer_b.processor.status(authority.policy.network_id, 1)
        assert final_row["status"] == "APPLIED"
        assert final_row["attempts"] == 1
        assert applied_events == [event.event_hash]

        with peer_a._connect() as conn:
            seen_requests = conn.execute(
                "SELECT COUNT(*) FROM governance_peer_seen_requests WHERE sender_key_id=?",
                (peer_b.peer_key_id,),
            ).fetchone()[0]
        assert seen_requests == 3
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
