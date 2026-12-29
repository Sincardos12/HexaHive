"""Local TCP transport for signed HexaUnit vote messages.

This is a process/network integration harness for localhost testing. It is not
peer discovery, multi-host deployment, Byzantine consensus, or production transport.
"""
from __future__ import annotations

import json
import socket
import socketserver
import threading
from typing import Any

from hexahive.validation import VoteError
from hexahive.validation_service import ValidationService


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_non_finite(value: str):
    raise ValueError(f"Non-finite JSON number is not allowed: {value}")


class _VoteHandler(socketserver.StreamRequestHandler):
    def handle(self) -> None:
        coordinator = self.server.coordinator  # type: ignore[attr-defined]
        line = self.rfile.readline(coordinator.max_message_bytes + 1)
        if not line:
            return
        if len(line) > coordinator.max_message_bytes or not line.endswith(b"\n"):
            self._reply({"status": "REJECTED", "reason": "Message too large or incomplete"})
            return
        try:
            decoded = line[:-1].decode("utf-8", errors="strict")
            message = json.loads(decoded, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_non_finite)
            if not isinstance(message, dict):
                raise ValueError("Message must be a JSON object")
            outcome = coordinator.service.submit(message)
            self._reply({"status": "ACCEPTED", "outcome": outcome})
        except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, VoteError) as exc:
            self._reply({"status": "REJECTED", "reason": str(exc)})

    def _reply(self, response: dict[str, Any]) -> None:
        self.wfile.write(json.dumps(response, separators=(",", ":")).encode("utf-8") + b"\n")


class _ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, server_address, handler_class, *, max_workers: int):
        self._worker_slots = threading.BoundedSemaphore(max_workers)
        super().__init__(server_address, handler_class)

    def process_request(self, request, client_address) -> None:
        # Bound concurrent handler threads so connection floods cannot create
        # an unbounded number of worker threads.
        if not self._worker_slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._worker_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._worker_slots.release()

    def get_request(self):
        request, client_address = super().get_request()
        request.settimeout(5.0)
        return request, client_address


class LocalTcpVoteCoordinator:
    """Threaded localhost TCP endpoint backed by one local ValidationService."""

    def __init__(
        self,
        service: ValidationService,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        max_message_bytes: int = 64 * 1024,
        max_workers: int = 32,
    ) -> None:
        if not 256 <= max_message_bytes <= 1024 * 1024:
            raise ValueError("max_message_bytes must be between 256 and 1048576")
        if type(max_workers) is not int or not 1 <= max_workers <= 256:
            raise ValueError("max_workers must be an integer between 1 and 256")
        self.service = service
        self.max_message_bytes = max_message_bytes
        self.max_workers = max_workers
        self._server = _ThreadedServer((host, port), _VoteHandler, max_workers=max_workers)
        self._server.coordinator = self  # type: ignore[attr-defined]
        self._thread: threading.Thread | None = None

    @property
    def address(self) -> tuple[str, int]:
        host, port = self._server.server_address[:2]
        return str(host), int(port)

    def start(self) -> "LocalTcpVoteCoordinator":
        if self._thread is not None:
            raise RuntimeError("Coordinator is already started")
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def close(self) -> None:
        if self._thread is not None:
            self._server.shutdown()
            self._thread.join(timeout=3)
            self._thread = None
        self._server.server_close()

    def __enter__(self) -> "LocalTcpVoteCoordinator":
        return self.start()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def send_vote(
    address: tuple[str, int],
    vote: dict[str, Any],
    *,
    timeout: float = 3.0,
    max_message_bytes: int = 64 * 1024,
) -> dict[str, Any]:
    """Send one JSON-serialized signed vote over TCP and return its response."""
    payload = json.dumps(vote, separators=(",", ":"), ensure_ascii=False).encode("utf-8") + b"\n"
    if len(payload) > max_message_bytes:
        raise ValueError("Vote message exceeds client size limit")
    with socket.create_connection(address, timeout=timeout) as connection:
        connection.settimeout(timeout)
        connection.sendall(payload)
        with connection.makefile("rb") as stream:
            response = stream.readline(4096)
    if not response or not response.endswith(b"\n"):
        raise ConnectionError("Coordinator returned no complete response")
    decoded = json.loads(response)
    if not isinstance(decoded, dict):
        raise ConnectionError("Coordinator returned an invalid response")
    return decoded
