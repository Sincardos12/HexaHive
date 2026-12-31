"""Authenticated, replay-resistant governance event synchronization envelopes.

This module supplies signed peer-to-peer sync protocol primitives. It does not
provide TLS transport, peer discovery, global ordering, quorum consensus or
production multi-host durability.
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from hexahive.governance import (
    GovernanceAuthority,
    GovernanceError,
    GovernanceEvent,
    GovernanceEventLog,
)
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry


_REQUEST_DOMAIN = b"HexaHive:GovernancePeerSyncRequest:v1\x00"
_RESPONSE_DOMAIN = b"HexaHive:GovernancePeerSyncResponse:v1\x00"


class GovernancePeerSyncError(GovernanceError):
    """Peer authentication, replay or chain synchronization failed."""


class GovernancePeerSync:
    """Signed request/response sync over an authenticated validator registry."""

    def __init__(
        self,
        private_key: Ed25519PrivateKey,
        registry: ValidatorRegistry,
        authority: GovernanceAuthority,
        event_log: GovernanceEventLog,
        processor: GovernanceEventProcessor,
        db_path: str,
        *,
        max_clock_skew_ms: int = 30_000,
        required_peer_role: str = "validator",
    ) -> None:
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("private_key must be an Ed25519 private key")
        if not isinstance(registry, ValidatorRegistry):
            raise TypeError("registry must be a ValidatorRegistry")
        if not isinstance(authority, GovernanceAuthority) or authority.registry is not registry:
            raise TypeError("authority must use the supplied validator registry")
        if not isinstance(event_log, GovernanceEventLog):
            raise TypeError("event_log must be a GovernanceEventLog")
        if not isinstance(processor, GovernanceEventProcessor):
            raise TypeError("processor must be a GovernanceEventProcessor")
        if processor.event_log is not event_log or processor.authority is not authority:
            raise ValueError("processor must use the same event log and governance authority")
        if not isinstance(db_path, str) or not db_path or db_path == ":memory:":
            raise ValueError("peer sync replay database must be file-backed")
        if type(max_clock_skew_ms) is not int or not 1_000 <= max_clock_skew_ms <= 300_000:
            raise ValueError("max_clock_skew_ms must be between 1000 and 300000")
        if not isinstance(required_peer_role, str) or not required_peer_role:
            raise ValueError("required_peer_role must be a non-empty role")
        self.private_key = private_key
        self.registry = registry
        self.authority = authority
        self.event_log = event_log
        self.processor = processor
        self.db_path = db_path
        self.network_id = authority.policy.network_id
        self.max_clock_skew_ms = max_clock_skew_ms
        self.required_peer_role = required_peer_role
        self.peer_key_id = registry.key_id(private_key.public_key())
        self._require_local_identity(int(time.time() * 1000))
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS governance_peer_seen_requests (
                    sender_key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    received_at INTEGER NOT NULL,
                    PRIMARY KEY(sender_key_id, nonce)
                );
                CREATE TABLE IF NOT EXISTS governance_peer_seen_responses (
                    sender_key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    received_at INTEGER NOT NULL,
                    PRIMARY KEY(sender_key_id, nonce)
                );
                CREATE TRIGGER IF NOT EXISTS governance_peer_seen_requests_no_update
                    BEFORE UPDATE ON governance_peer_seen_requests
                    BEGIN SELECT RAISE(ABORT, 'peer request replay ledger is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS governance_peer_seen_requests_no_delete
                    BEFORE DELETE ON governance_peer_seen_requests
                    BEGIN SELECT RAISE(ABORT, 'peer request replay ledger is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS governance_peer_seen_responses_no_update
                    BEFORE UPDATE ON governance_peer_seen_responses
                    BEGIN SELECT RAISE(ABORT, 'peer response replay ledger is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS governance_peer_seen_responses_no_delete
                    BEFORE DELETE ON governance_peer_seen_responses
                    BEGIN SELECT RAISE(ABORT, 'peer response replay ledger is append-only'); END;
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    @staticmethod
    def _canonical(value: dict[str, Any]) -> bytes:
        return rfc8785.dumps(value)

    @staticmethod
    def _valid_key_id(value: object) -> bool:
        return (
            isinstance(value, str) and len(value) == 64
            and all(character in "0123456789abcdef" for character in value)
        )

    def _require_local_identity(self, at_time: int) -> None:
        identity = self.registry.resolve(self.peer_key_id, at_time=at_time)
        if (
            identity is None or not identity.active
            or self.required_peer_role not in identity.roles
        ):
            raise GovernancePeerSyncError("local peer key is not an active authorized validator")

    def _peer_public_key(self, key_id: str, at_time: int) -> Ed25519PublicKey:
        if not self._valid_key_id(key_id):
            raise GovernancePeerSyncError("peer key ID must be a lowercase SHA-256 hash")
        identity = self.registry.resolve(key_id, at_time=at_time)
        if (
            identity is None or not identity.active
            or self.required_peer_role not in identity.roles
        ):
            raise GovernancePeerSyncError("peer is not an active authorized validator at message time")
        return identity.public_key

    @staticmethod
    def _decode_signature(value: object) -> bytes:
        if not isinstance(value, str):
            raise GovernancePeerSyncError("peer signature must be canonical Base64")
        try:
            decoded = base64.b64decode(value, validate=True)
        except (ValueError, base64.binascii.Error) as exc:
            raise GovernancePeerSyncError("peer signature Base64 is invalid") from exc
        if base64.b64encode(decoded).decode("ascii") != value or len(decoded) != 64:
            raise GovernancePeerSyncError("peer signature must be canonical 64-byte Ed25519 Base64")
        return decoded

    def _verify_envelope(
        self, envelope: dict[str, Any], *, domain: bytes,
        expected_fields: set[str], expected_sender: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(envelope, dict) or set(envelope) != expected_fields | {"signature"}:
            raise GovernancePeerSyncError("peer sync envelope fields do not match the protocol schema")
        payload = {key: value for key, value in envelope.items() if key != "signature"}
        if (
            payload.get("schema_version") != 1
            or payload.get("network_id") != self.network_id
            or type(payload.get("issued_at")) is not int
            or abs(int(time.time() * 1000) - payload["issued_at"]) > self.max_clock_skew_ms
        ):
            raise GovernancePeerSyncError("peer sync envelope has an invalid network, schema or timestamp")
        sender = payload.get("sender_key_id")
        if expected_sender is not None and sender != expected_sender:
            raise GovernancePeerSyncError("peer sync response came from an unexpected peer")
        public_key = self._peer_public_key(sender, payload["issued_at"])
        signature = self._decode_signature(envelope["signature"])
        try:
            public_key.verify(signature, domain + self._canonical(payload))
        except InvalidSignature as exc:
            raise GovernancePeerSyncError("peer sync signature verification failed") from exc
        return payload

    def create_request(
        self, recipient_key_id: str, *, after_sequence: int = 0, limit: int = 1000,
    ) -> dict[str, Any]:
        if not self._valid_key_id(recipient_key_id):
            raise ValueError("recipient_key_id must be a lowercase SHA-256 hash")
        if type(after_sequence) is not int or after_sequence < 0:
            raise ValueError("after_sequence must be a non-negative integer")
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise ValueError("limit must be between 1 and 10000")
        now = int(time.time() * 1000)
        self._require_local_identity(now)
        known_head = self.event_log.head_at(self.network_id, after_sequence)
        local_head = self.event_log.head(self.network_id)
        payload = {
            "schema_version": 1,
            "network_id": self.network_id,
            "sender_key_id": self.peer_key_id,
            "recipient_key_id": recipient_key_id,
            "nonce": secrets.token_urlsafe(24),
            "issued_at": now,
            "after_sequence": after_sequence,
            "limit": limit,
            "known_head_hash": known_head["event_hash"],
            "requester_head_sequence": local_head["sequence"],
            "requester_head_hash": local_head["event_hash"],
        }
        signature = self.private_key.sign(_REQUEST_DOMAIN + self._canonical(payload))
        return {**payload, "signature": base64.b64encode(signature).decode("ascii")}

    def serve_request(self, request: dict[str, Any]) -> dict[str, Any]:
        fields = {
            "schema_version", "network_id", "sender_key_id", "recipient_key_id",
            "nonce", "issued_at", "after_sequence", "limit", "known_head_hash",
            "requester_head_sequence", "requester_head_hash",
        }
        payload = self._verify_envelope(
            request, domain=_REQUEST_DOMAIN, expected_fields=fields,
        )
        if payload["recipient_key_id"] != self.peer_key_id:
            raise GovernancePeerSyncError("peer sync request is addressed to another validator")
        nonce = payload["nonce"]
        if not isinstance(nonce, str) or not 16 <= len(nonce) <= 128:
            raise GovernancePeerSyncError("peer sync nonce is invalid")
        if type(payload["after_sequence"]) is not int or payload["after_sequence"] < 0:
            raise GovernancePeerSyncError("peer sync after_sequence is invalid")
        if type(payload["limit"]) is not int or not 1 <= payload["limit"] <= 10000:
            raise GovernancePeerSyncError("peer sync limit is invalid")
        if not isinstance(payload["known_head_hash"], str) or len(payload["known_head_hash"]) != 64:
            raise GovernancePeerSyncError("peer sync known head hash is invalid")

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("""
                    INSERT INTO governance_peer_seen_requests
                    (sender_key_id,nonce,received_at) VALUES(?,?,?)
                """, (payload["sender_key_id"], nonce, int(time.time() * 1000)))
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise GovernancePeerSyncError("peer sync request nonce was already used") from exc

        local_known = self.event_log.head_at(self.network_id, payload["after_sequence"])
        if local_known["event_hash"] != payload["known_head_hash"]:
            raise GovernancePeerSyncError("peer governance event chains diverge at the requested sequence")
        events = self.event_log.events(
            self.network_id, after_sequence=payload["after_sequence"],
            limit=payload["limit"],
        )
        remote_head = self.event_log.head(self.network_id)
        now = int(time.time() * 1000)
        response_payload = {
            "schema_version": 1,
            "network_id": self.network_id,
            "sender_key_id": self.peer_key_id,
            "recipient_key_id": payload["sender_key_id"],
            "nonce": nonce,
            "issued_at": now,
            "after_sequence": payload["after_sequence"],
            "events": [event.to_dict() for event in events],
            "remote_head": remote_head,
        }
        signature = self.private_key.sign(
            _RESPONSE_DOMAIN + self._canonical(response_payload)
        )
        return {
            **response_payload,
            "signature": base64.b64encode(signature).decode("ascii"),
        }

    def accept_response(
        self, response: dict[str, Any], request: dict[str, Any],
    ) -> dict[str, Any]:
        request_fields = {
            "schema_version", "network_id", "sender_key_id", "recipient_key_id",
            "nonce", "issued_at", "after_sequence", "limit", "known_head_hash",
            "requester_head_sequence", "requester_head_hash",
        }
        request_payload = self._verify_envelope(
            request, domain=_REQUEST_DOMAIN, expected_fields=request_fields,
            expected_sender=self.peer_key_id,
        )
        if request_payload["recipient_key_id"] != response.get("sender_key_id"):
            raise GovernancePeerSyncError("response sender does not match the requested peer")
        response_fields = {
            "schema_version", "network_id", "sender_key_id", "recipient_key_id",
            "nonce", "issued_at", "after_sequence", "events", "remote_head",
        }
        payload = self._verify_envelope(
            response, domain=_RESPONSE_DOMAIN, expected_fields=response_fields,
            expected_sender=request_payload["recipient_key_id"],
        )
        if (
            payload["recipient_key_id"] != self.peer_key_id
            or payload["nonce"] != request_payload["nonce"]
            or payload["after_sequence"] != request_payload["after_sequence"]
        ):
            raise GovernancePeerSyncError("peer sync response does not match the outstanding request")
        events_data = payload["events"]
        remote_head = payload["remote_head"]
        if (
            not isinstance(events_data, list)
            or len(events_data) > request_payload["limit"]
            or not isinstance(remote_head, dict)
            or set(remote_head) != {"sequence", "event_hash"}
            or type(remote_head["sequence"]) is not int
            or remote_head["sequence"] < request_payload["after_sequence"]
            or not isinstance(remote_head["event_hash"], str)
            or len(remote_head["event_hash"]) != 64
        ):
            raise GovernancePeerSyncError("peer sync response event page or head is invalid")

        with self._connect() as conn:
            seen = conn.execute("""
                SELECT 1 FROM governance_peer_seen_responses
                WHERE sender_key_id=? AND nonce=?
            """, (payload["sender_key_id"], payload["nonce"])).fetchone()
        if seen is not None:
            raise GovernancePeerSyncError("peer sync response nonce was already processed")

        local_known = self.event_log.head_at(
            self.network_id, request_payload["after_sequence"],
        )
        current_head = self.event_log.head(self.network_id)
        if (
            local_known["event_hash"] != request_payload["known_head_hash"]
            or type(request_payload["requester_head_sequence"]) is not int
            or request_payload["requester_head_sequence"] < request_payload["after_sequence"]
            or not isinstance(request_payload["requester_head_hash"], str)
            or len(request_payload["requester_head_hash"]) != 64
            or current_head["sequence"] != request_payload["requester_head_sequence"]
            or current_head["event_hash"] != request_payload["requester_head_hash"]
        ):
            raise GovernancePeerSyncError("local governance chain changed since request creation")
        expected_sequence = request_payload["after_sequence"] + 1
        expected_previous = request_payload["known_head_hash"]
        parsed_events: list[GovernanceEvent] = []
        for raw in events_data:
            event = GovernanceEvent.from_dict(raw)
            if (
                event.network_id != self.network_id
                or event.sequence != expected_sequence
                or event.previous_hash != expected_previous
                or not event.verify_integrity()
            ):
                raise GovernancePeerSyncError("peer returned a discontinuous or invalid governance event page")
            parsed_events.append(event)
            expected_sequence += 1
            expected_previous = event.event_hash
        last_sequence = expected_sequence - 1
        if parsed_events:
            if last_sequence > remote_head["sequence"]:
                raise GovernancePeerSyncError("peer response page exceeds the advertised chain head")
            if last_sequence == remote_head["sequence"] and expected_previous != remote_head["event_hash"]:
                raise GovernancePeerSyncError("peer response head hash does not match its final event")
        elif remote_head["sequence"] != request_payload["after_sequence"]:
            raise GovernancePeerSyncError("peer omitted events before its advertised chain head")
        if len(parsed_events) < request_payload["limit"] and last_sequence != remote_head["sequence"]:
            raise GovernancePeerSyncError("peer returned an incomplete event page below the requested limit")

        for event in parsed_events:
            self.event_log.append(event, self.authority)
        inbox_added = self.processor.sync_from_log(self.network_id)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("""
                    INSERT INTO governance_peer_seen_responses
                    (sender_key_id,nonce,received_at) VALUES(?,?,?)
                """, (
                    payload["sender_key_id"], payload["nonce"],
                    int(time.time() * 1000),
                ))
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise GovernancePeerSyncError("peer sync response nonce was already processed") from exc
        return {
            "events_received": len(parsed_events),
            "inbox_rows_added": inbox_added,
            "local_head": self.event_log.head(self.network_id),
        }
