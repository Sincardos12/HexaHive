"""Bounded HTTPS transport for authenticated governance peer synchronization.

The transport uses TLS 1.3 mutual authentication and then verifies the
certificate's Ed25519 identity against the same ValidatorRegistry used by the
signed governance synchronization protocol.
"""
from __future__ import annotations

import http.client
import json
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from hexahive.governance_peer import GovernancePeerSync, GovernancePeerSyncError
from hexahive.governance_peer_tls import PeerTLSError, verify_peer_certificate


_PATH = "/v1/governance/sync"
_DEFAULT_MAX_MESSAGE_BYTES = 1_048_576


class PeerHTTPTransportError(ConnectionError):
    """The authenticated governance peer HTTP transport failed."""


class PeerHTTPRetryableError(PeerHTTPTransportError):
    """A transient connection failure that may be retried safely."""


def _validate_limits(max_message_bytes: int, timeout: float) -> None:
    if type(max_message_bytes) is not int or not 1024 <= max_message_bytes <= 16_777_216:
        raise ValueError("max_message_bytes must be between 1024 and 16777216")
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not 0.1 <= timeout <= 120:
        raise ValueError("timeout must be between 0.1 and 120 seconds")


class GovernancePeerHTTPServer(ThreadingHTTPServer):
    """TLS-wrapped HTTP server which accepts only registered validator peers."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        sync: GovernancePeerSync,
        tls_context: ssl.SSLContext,
        *,
        max_message_bytes: int = _DEFAULT_MAX_MESSAGE_BYTES,
        timeout: float = 5.0,
    ) -> None:
        _validate_limits(max_message_bytes, timeout)
        if not isinstance(sync, GovernancePeerSync):
            raise TypeError("sync must be a GovernancePeerSync")
        if not isinstance(tls_context, ssl.SSLContext):
            raise TypeError("tls_context must be an SSLContext")
        if tls_context.minimum_version < ssl.TLSVersion.TLSv1_3:
            raise ValueError("TLS context must require TLS 1.3 or newer")
        if tls_context.verify_mode != ssl.CERT_REQUIRED:
            raise ValueError("TLS context must require peer certificates")
        self.sync = sync
        self.max_message_bytes = max_message_bytes
        self.connection_timeout = float(timeout)
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "HexaHivePeer/1"

            def log_message(self, format: str, *args: Any) -> None:
                return

            def _reply(self, status: int, payload: dict[str, Any]) -> None:
                body = json.dumps(
                    payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                ).encode("ascii")
                if len(body) > owner.max_message_bytes:
                    status = 413
                    body = b'{"error":"response exceeds configured size limit"}'
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def do_POST(self) -> None:
                if self.path != _PATH:
                    self._reply(404, {"error": "not found"})
                    return
                if self.headers.get("Transfer-Encoding") is not None:
                    self._reply(400, {"error": "transfer encoding is not supported"})
                    return
                raw_length = self.headers.get("Content-Length")
                if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
                    self._reply(411, {"error": "valid content length is required"})
                    return
                length = int(raw_length)
                if length < 1 or length > owner.max_message_bytes:
                    self._reply(413, {"error": "request exceeds configured size limit"})
                    return
                try:
                    self.connection.settimeout(owner.connection_timeout)
                    body = self.rfile.read(length)
                    if len(body) != length:
                        raise PeerHTTPTransportError("truncated request body")
                    request = json.loads(body)
                    if not isinstance(request, dict):
                        raise PeerHTTPTransportError("request must be a JSON object")
                    peer_der = self.connection.getpeercert(binary_form=True)
                    if not peer_der:
                        raise PeerTLSError("client certificate is required")
                    tls_peer_id = verify_peer_certificate(
                        peer_der, owner.sync.registry,
                        required_role=owner.sync.required_peer_role,
                    )
                    if request.get("sender_key_id") != tls_peer_id:
                        raise PeerTLSError("TLS certificate identity does not match signed request sender")
                    response = owner.sync.serve_request(request)
                    self._reply(200, response)
                except (ValueError, TypeError, GovernancePeerSyncError, PeerTLSError,
                        json.JSONDecodeError, socket.timeout, OSError):
                    self._reply(400, {"error": "peer request rejected"})

            def do_GET(self) -> None:
                self._reply(405, {"error": "method not allowed"})

        super().__init__(server_address, Handler, bind_and_activate=True)
        self.socket = tls_context.wrap_socket(self.socket, server_side=True)

    def server_bind(self) -> None:
        super().server_bind()
        self.timeout = self.connection_timeout


class GovernancePeerHTTPClient:
    """One-shot TLS-authenticated HTTP client for a GovernancePeerSync peer."""

    def __init__(
        self,
        sync: GovernancePeerSync,
        tls_context: ssl.SSLContext,
        *,
        server_hostname: str,
        timeout: float = 5.0,
        max_message_bytes: int = _DEFAULT_MAX_MESSAGE_BYTES,
    ) -> None:
        _validate_limits(max_message_bytes, timeout)
        if not isinstance(sync, GovernancePeerSync):
            raise TypeError("sync must be a GovernancePeerSync")
        if not isinstance(tls_context, ssl.SSLContext):
            raise TypeError("tls_context must be an SSLContext")
        if tls_context.minimum_version < ssl.TLSVersion.TLSv1_3:
            raise ValueError("TLS context must require TLS 1.3 or newer")
        if tls_context.verify_mode != ssl.CERT_REQUIRED or not tls_context.check_hostname:
            raise ValueError("client TLS context must verify certificates and hostnames")
        if not isinstance(server_hostname, str) or not server_hostname:
            raise ValueError("server_hostname must be a non-empty hostname")
        self.sync = sync
        self.tls_context = tls_context
        self.server_hostname = server_hostname
        self.timeout = float(timeout)
        self.max_message_bytes = max_message_bytes
        self._sync_lock = threading.Lock()

    def sync_once(
        self, host: str, port: int, *, after_sequence: int = 0, limit: int = 1000,
    ) -> dict[str, Any]:
        """Serialize sync attempts so each request observes a stable local head."""
        with self._sync_lock:
            return self._sync_once(
                host, port, after_sequence=after_sequence, limit=limit,
            )

    def sync_with_retry(self, host: str, port: int, *, after_sequence: int = 0,
                        limit: int = 1000, max_attempts: int = 3,
                        backoff_seconds: float = 0.1) -> dict[str, Any]:
        """Retry transient connection failures; each attempt creates a fresh request."""
        if type(max_attempts) is not int or not 1 <= max_attempts <= 5:
            raise ValueError("max_attempts must be between 1 and 5")
        if (isinstance(backoff_seconds, bool)
                or not isinstance(backoff_seconds, (int, float))
                or not 0 <= backoff_seconds <= 5):
            raise ValueError("backoff_seconds must be between 0 and 5 seconds")
        with self._sync_lock:
            for attempt in range(max_attempts):
                try:
                    return self._sync_once(
                        host, port, after_sequence=after_sequence, limit=limit,
                    )
                except PeerHTTPRetryableError:
                    if attempt + 1 >= max_attempts:
                        raise
                    time.sleep(backoff_seconds * (2 ** attempt))
        raise PeerHTTPTransportError("peer synchronization retry loop ended unexpectedly")

    def _sync_once(
        self, host: str, port: int, *, after_sequence: int = 0, limit: int = 1000,
    ) -> dict[str, Any]:
        if not isinstance(host, str) or not host:
            raise ValueError("host must be a non-empty string")
        if type(port) is not int or not 1 <= port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        # The remote key ID is learned from the authenticated TLS certificate
        # only after the handshake. Connect first, then construct the signed request.
        connection = http.client.HTTPSConnection(
            host, port, context=self.tls_context,
            timeout=self.timeout,
        )
        try:
            connection.connect()
            if connection.sock is None:
                raise PeerHTTPTransportError("TLS connection was not established")
            peer_der = connection.sock.getpeercert(binary_form=True)
            remote_key_id = verify_peer_certificate(
                peer_der, self.sync.registry,
                required_role=self.sync.required_peer_role,
            )
            request = self.sync.create_request(remote_key_id, after_sequence=after_sequence, limit=limit)
            body = json.dumps(
                request, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            ).encode("ascii")
            if len(body) > self.max_message_bytes:
                raise PeerHTTPTransportError("request exceeds configured size limit")
            connection.request(
                "POST", _PATH, body=body,
                headers={"Content-Type": "application/json", "Connection": "close"},
            )
            response = connection.getresponse()
            if response.status != 200:
                raise PeerHTTPTransportError("remote peer rejected the synchronization request")
            if response.getheader("Transfer-Encoding") is not None:
                raise PeerHTTPTransportError("chunked peer responses are not supported")
            raw_length = response.getheader("Content-Length")
            if raw_length is None or not raw_length.isascii() or not raw_length.isdecimal():
                raise PeerHTTPTransportError("peer response has no valid content length")
            length = int(raw_length)
            if length < 1 or length > self.max_message_bytes:
                raise PeerHTTPTransportError("peer response exceeds configured size limit")
            raw = response.read(length)
            if len(raw) != length:
                raise PeerHTTPTransportError("truncated peer response")
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise PeerHTTPTransportError("peer response must be a JSON object")
            if payload.get("sender_key_id") != remote_key_id:
                raise PeerHTTPTransportError("TLS identity does not match signed response sender")
            return self.sync.accept_response(payload, request)
        except (
            socket.timeout, ConnectionResetError, ConnectionRefusedError,
            BrokenPipeError, http.client.RemoteDisconnected,
            http.client.IncompleteRead,
        ) as exc:
            raise PeerHTTPRetryableError("temporary peer connection failure") from exc
        except (ssl.SSLError, OSError, http.client.HTTPException,
                ValueError, TypeError, json.JSONDecodeError) as exc:
            if isinstance(exc, PeerHTTPTransportError):
                raise
            raise PeerHTTPTransportError("authenticated peer transport failed") from exc
        finally:
            connection.close()
