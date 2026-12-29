import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from hexahive.api import create_app
from hexahive.security import LocalKeyRegistry, signing_bytes


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def make_signed_request(private_key, key_id, *, nonce=None, payload=None):
    envelope = {
        "schema_version": 1,
        "network_id": "testnet",
        "sender_key_id": key_id,
        "nonce": nonce or b64(b"x" * 32),
        "issued_at": 990,
        "expires_at": 1090,
        "payload": payload or {"from": "alice", "to": "bob", "amount": 3},
        "signature": "",
    }
    envelope["signature"] = b64(private_key.sign(signing_bytes(envelope)))
    return envelope


def make_client(tmp_path, monkeypatch, registry):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "signed.db"))
    return TestClient(create_app(key_registry=registry, network_id="testnet", clock=lambda: 1000))


def test_signed_transaction_is_verified_stored_and_audited(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register("alice", private_key.public_key())
    client = make_client(tmp_path, monkeypatch, registry)

    response = client.post(
        "/signed-transactions",
        json=make_signed_request(private_key, key_id),
    )
    assert response.status_code == 201
    record = response.json()
    assert record["sender_key_id"] == key_id
    assert record["network_id"] == "testnet"
    assert record["hexagon_id"].startswith("hexagon-")
    assert "envelope_json" not in record
    assert client.get("/audit").json()[0]["sender_key_id"] == key_id


def test_signed_transaction_replay_is_rejected(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register("alice", private_key.public_key())
    client = make_client(tmp_path, monkeypatch, registry)
    envelope = make_signed_request(private_key, key_id)

    first = client.post("/signed-transactions", json=envelope)
    replay = client.post("/signed-transactions", json=envelope)

    assert first.status_code == 201
    assert replay.status_code == 409
    assert len(client.get("/audit").json()) == 1


def test_same_nonce_is_independent_for_different_sender_keys(tmp_path, monkeypatch):
    key_a = Ed25519PrivateKey.generate()
    key_b = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    id_a = registry.register("alice", key_a.public_key())
    id_b = registry.register("bob", key_b.public_key())
    client = make_client(tmp_path, monkeypatch, registry)
    nonce = b64(b"z" * 32)

    first = client.post("/signed-transactions", json=make_signed_request(key_a, id_a, nonce=nonce))
    second = client.post("/signed-transactions", json=make_signed_request(key_b, id_b, nonce=nonce))

    assert first.status_code == 201
    assert second.status_code == 201
    assert len(client.get("/audit").json()) == 2


def test_replay_protection_survives_app_restart(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register("alice", private_key.public_key())
    client = make_client(tmp_path, monkeypatch, registry)
    envelope = make_signed_request(private_key, key_id)

    assert client.post("/signed-transactions", json=envelope).status_code == 201
    restarted = TestClient(create_app(
        key_registry=registry, network_id="testnet", clock=lambda: 1000
    ))
    replay = restarted.post("/signed-transactions", json=envelope)
    assert replay.status_code == 409


def test_signed_endpoint_rejects_duplicate_json_keys(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register("alice", private_key.public_key())
    client = make_client(tmp_path, monkeypatch, registry)
    envelope = make_signed_request(private_key, key_id)
    body = (
        '{"schema_version":1,"network_id":"testnet",'
        '"network_id":"attacker-network",'
        + __import__("json").dumps({k: v for k, v in envelope.items() if k != "network_id"})[1:]
    )
    response = client.post(
        "/signed-transactions", content=body,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422


def test_signed_endpoint_rejects_unknown_key(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    client = make_client(tmp_path, monkeypatch, registry)
    envelope = make_signed_request(private_key, "0" * 64)
    response = client.post("/signed-transactions", json=envelope)
    assert response.status_code == 401
    assert response.json()["detail"] == "Unknown sender key"


def test_signed_endpoint_rejects_replayed_nonce_after_atomic_save(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register("alice", private_key.public_key())
    client = make_client(tmp_path, monkeypatch, registry)
    envelope = make_signed_request(private_key, key_id)

    assert client.post("/signed-transactions", json=envelope).status_code == 201
    assert client.post("/signed-transactions", json=envelope).status_code == 409
    assert len(client.get("/audit").json()) == 1


def test_signed_endpoint_rejects_non_utf8_wire_encoding(tmp_path, monkeypatch):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register("alice", private_key.public_key())
    client = make_client(tmp_path, monkeypatch, registry)
    envelope = make_signed_request(private_key, key_id)

    # UTF-16 JSON is valid JSON text in Python's bytes parser, but not valid
    # under the protocol's UTF-8-only wire contract.
    body = __import__("json").dumps(envelope).encode("utf-16")
    response = client.post(
        "/signed-transactions",
        content=body,
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422
