"""Signed validation-vote evidence primitives; this module does not implement consensus."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import sqlite3
import threading
import time
from pathlib import Path
from dataclasses import dataclass
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

VOTE_DOMAIN_V1 = b"HexaHive:ValidationVote:v1\x00"
VOTE_DOMAIN_V2 = b"HexaHive:ValidationVote:v2\x00"
VOTE_DOMAIN = VOTE_DOMAIN_V1
_B64URL_64 = re.compile(r"^[A-Za-z0-9_-]{86}$")
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")


class VoteError(ValueError):
    """A validation vote is malformed or its signature is invalid."""


@dataclass(frozen=True)
class ValidatorIdentity:
    validator_id: str
    public_key: Ed25519PublicKey
    roles: frozenset[str]
    active: bool = True
    registered_at: int = 0
    revoked_at: int | None = None
    registration_version: int = 1


class ValidatorRegistry:
    """Validator registry with optional SQLite persistence and event history.

    Effective timestamps are UTC Unix milliseconds. The in-memory mode remains
    available for tests; SQLite mode reloads its append-only lifecycle events.
    """

    ALLOWED_ROLES = frozenset({"validator", "guardian", "coordinator", "assessor"})

    def __init__(self, db_path: str | None = None) -> None:
        if db_path == ":memory:":
            raise ValueError("Use ValidatorRegistry() for in-memory operation; SQLite registry requires a file path")
        self.db_path = db_path
        self._validators: dict[str, ValidatorIdentity] = {}
        self._role_history: dict[str, list[tuple[int, frozenset[str]]]] = {}
        self._events: list[dict[str, Any]] = []
        self._lock = threading.RLock()
        self._governance_authority: Any | None = None
        self._governance_required = False
        if db_path is not None:
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS validator_registry_events (
                        event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        event_type TEXT NOT NULL CHECK(event_type IN ('REGISTER','REVOKE')),
                        validator_id TEXT NOT NULL,
                        key_id TEXT NOT NULL,
                        public_key_b64 TEXT NOT NULL,
                        roles_json TEXT NOT NULL,
                        registration_version INTEGER NOT NULL,
                        effective_at INTEGER NOT NULL,
                        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                    )
                """)
                conn.execute("""
                    CREATE TRIGGER IF NOT EXISTS validator_registry_events_no_update
                    BEFORE UPDATE ON validator_registry_events
                    BEGIN SELECT RAISE(ABORT, 'validator registry audit is append-only'); END
                """)
                conn.execute("""
                    CREATE TRIGGER IF NOT EXISTS validator_registry_events_no_delete
                    BEFORE DELETE ON validator_registry_events
                    BEGIN SELECT RAISE(ABORT, 'validator registry audit is append-only'); END
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS validator_registry_event_applications (
                        event_hash TEXT PRIMARY KEY,
                        action TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        result_json TEXT NOT NULL,
                        applied_at INTEGER NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS validator_registry_execution_fences (
                        network_id TEXT NOT NULL,
                        event_hash TEXT PRIMARY KEY,
                        action TEXT NOT NULL,
                        payload_hash TEXT NOT NULL,
                        worker_id TEXT NOT NULL,
                        claim_generation INTEGER NOT NULL CHECK(claim_generation > 0),
                        installed_at INTEGER NOT NULL
                    )
                """)
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS validator_registry_role_events (
                        role_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                        validator_id TEXT NOT NULL,
                        key_id TEXT NOT NULL,
                        roles_json TEXT NOT NULL,
                        registration_version INTEGER NOT NULL,
                        effective_at INTEGER NOT NULL,
                        created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                        UNIQUE(key_id, effective_at)
                    )
                """)
                conn.execute("""
                    CREATE TRIGGER IF NOT EXISTS validator_registry_role_events_no_update
                    BEFORE UPDATE ON validator_registry_role_events
                    BEGIN SELECT RAISE(ABORT, 'validator role audit is append-only'); END
                """)
                conn.execute("""
                    CREATE TRIGGER IF NOT EXISTS validator_registry_role_events_no_delete
                    BEFORE DELETE ON validator_registry_role_events
                    BEGIN SELECT RAISE(ABORT, 'validator role audit is append-only'); END
                """)
                conn.execute("""
                    CREATE TRIGGER IF NOT EXISTS validator_registry_event_applications_no_update
                    BEFORE UPDATE ON validator_registry_event_applications
                    BEGIN SELECT RAISE(ABORT, 'validator event applications are append-only'); END
                """)
                conn.execute("""
                    CREATE TRIGGER IF NOT EXISTS validator_registry_event_applications_no_delete
                    BEFORE DELETE ON validator_registry_event_applications
                    BEGIN SELECT RAISE(ABORT, 'validator event applications are append-only'); END
                """)
            self._load_events()

    @staticmethod
    def _now_ms() -> int:
        return int(time.time() * 1000)

    @staticmethod
    def public_key_bytes(public_key: Ed25519PublicKey) -> bytes:
        """Return the canonical 32-byte Ed25519 public-key representation."""
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("public_key must be an Ed25519 public key")
        return public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )

    @classmethod
    def public_key_b64(cls, public_key: Ed25519PublicKey) -> str:
        """Return canonical standard Base64 of the raw Ed25519 public key."""
        return base64.b64encode(cls.public_key_bytes(public_key)).decode("ascii")

    @classmethod
    def key_id(cls, public_key: Ed25519PublicKey) -> str:
        raw = cls.public_key_bytes(public_key)
        return hashlib.sha256(b"HexaHive:ValidatorKey:v1\x00" + raw).hexdigest()

    @classmethod
    def registration_governance_payload(
        cls, validator_id: str, public_key: Ed25519PublicKey,
        roles: set[str] | frozenset[str], effective_at: int,
        registration_version: int,
    ) -> dict[str, Any]:
        """Build the exact certificate payload for a validator registration."""
        if not isinstance(validator_id, str) or not validator_id or len(validator_id) > 128:
            raise ValueError("validator_id must contain 1..128 characters")
        if not isinstance(roles, (set, frozenset)) or not roles:
            raise ValueError("roles must be a non-empty set of allowed roles")
        if any(not isinstance(role, str) for role in roles) or not roles.issubset(cls.ALLOWED_ROLES):
            raise ValueError("roles must be a non-empty subset of allowed roles")
        if type(effective_at) is not int or effective_at < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        if type(registration_version) is not int or registration_version < 1:
            raise ValueError("registration_version must be a positive integer")
        return {
            "validator_id": validator_id,
            "key_id": cls.key_id(public_key),
            "public_key_b64": cls.public_key_b64(public_key),
            "roles": sorted(roles),
            "effective_at": effective_at,
            "registration_version": registration_version,
        }

    @classmethod
    def rotation_governance_payload(
        cls, validator_id: str, old_key_id: str,
        old_registration_version: int, new_public_key: Ed25519PublicKey,
        roles: set[str] | frozenset[str], effective_at: int,
        new_registration_version: int,
    ) -> dict[str, Any]:
        """Build the exact certificate payload for a validator key rotation."""
        if not isinstance(validator_id, str) or not validator_id or len(validator_id) > 128:
            raise ValueError("validator_id must contain 1..128 characters")
        if (
            not isinstance(old_key_id, str) or len(old_key_id) != 64
            or any(character not in "0123456789abcdef" for character in old_key_id)
        ):
            raise ValueError("old_key_id must be a lowercase SHA-256 hash")
        if type(old_registration_version) is not int or old_registration_version < 1:
            raise ValueError("old_registration_version must be a positive integer")
        if not isinstance(roles, (set, frozenset)) or not roles:
            raise ValueError("roles must be a non-empty set of allowed roles")
        if any(not isinstance(role, str) for role in roles) or not roles.issubset(cls.ALLOWED_ROLES):
            raise ValueError("roles must be a non-empty subset of allowed roles")
        if type(effective_at) is not int or effective_at < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        if type(new_registration_version) is not int or new_registration_version < 1:
            raise ValueError("new_registration_version must be a positive integer")
        return {
            "validator_id": validator_id,
            "old_key_id": old_key_id,
            "new_key_id": cls.key_id(new_public_key),
            "new_public_key_b64": cls.public_key_b64(new_public_key),
            "roles": sorted(roles),
            "effective_at": effective_at,
            "old_registration_version": old_registration_version,
            "new_registration_version": new_registration_version,
        }

    @classmethod
    def role_change_governance_payload(
        cls, validator_id: str, key_id: str,
        roles: set[str] | frozenset[str], effective_at: int,
        registration_version: int,
    ) -> dict[str, Any]:
        """Build the exact certificate payload for a validator role change."""
        if not isinstance(validator_id, str) or not validator_id or len(validator_id) > 128:
            raise ValueError("validator_id must contain 1..128 characters")
        if (
            not isinstance(key_id, str) or len(key_id) != 64
            or any(character not in "0123456789abcdef" for character in key_id)
        ):
            raise ValueError("key_id must be a lowercase SHA-256 hash")
        if not isinstance(roles, (set, frozenset)) or not roles:
            raise ValueError("roles must be a non-empty set of allowed roles")
        if any(not isinstance(role, str) for role in roles) or not roles.issubset(cls.ALLOWED_ROLES):
            raise ValueError("roles must be a non-empty subset of allowed roles")
        if type(effective_at) is not int or effective_at < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        if type(registration_version) is not int or registration_version < 1:
            raise ValueError("registration_version must be a positive integer")
        return {
            "validator_id": validator_id,
            "key_id": key_id,
            "roles": sorted(roles),
            "effective_at": effective_at,
            "registration_version": registration_version,
        }

    def _connect(self) -> sqlite3.Connection:
        if self.db_path is None:
            raise RuntimeError("Persistent registry storage is not configured")
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _identity_at(
        identity: ValidatorIdentity, at_time: int,
        roles: frozenset[str] | None = None,
    ) -> ValidatorIdentity:
        active = (
            identity.registered_at <= at_time
            and (identity.revoked_at is None or at_time < identity.revoked_at)
        )
        return ValidatorIdentity(
            identity.validator_id, identity.public_key,
            identity.roles if roles is None else roles, active,
            identity.registered_at, identity.revoked_at, identity.registration_version,
        )

    def _roles_at(self, key_id: str, at_time: int) -> frozenset[str]:
        history = self._role_history.get(key_id, [])
        roles: frozenset[str] = frozenset()
        for effective_at, candidate in history:
            if effective_at > at_time:
                break
            roles = candidate
        return roles

    def _load_events(self) -> None:
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT event_type, validator_id, key_id, public_key_b64,
                       roles_json, registration_version, effective_at, created_at
                FROM validator_registry_events ORDER BY event_id
            """).fetchall()
            role_rows = conn.execute("""
                SELECT validator_id,key_id,roles_json,registration_version,effective_at,created_at
                FROM validator_registry_role_events ORDER BY role_event_id
            """).fetchall()
        for row in rows:
            public_bytes = base64.b64decode(row["public_key_b64"], validate=True)
            public_key = Ed25519PublicKey.from_public_bytes(public_bytes)
            key_id = self.key_id(public_key)
            if key_id != row["key_id"]:
                raise ValueError("Validator registry audit contains a mismatched key identifier")
            roles = frozenset(json.loads(row["roles_json"]))
            if not roles or not roles.issubset(self.ALLOWED_ROLES):
                raise ValueError("Validator registry audit contains invalid roles")
            event = {
                "event_type": row["event_type"],
                "validator_id": row["validator_id"],
                "key_id": row["key_id"],
                "roles": sorted(roles),
                "registration_version": row["registration_version"],
                "effective_at": row["effective_at"],
                "created_at": row["created_at"],
            }
            self._events.append(event)
            if row["event_type"] == "REGISTER":
                if key_id in self._validators:
                    raise ValueError("Validator registry audit registers a key more than once")
                self._validators[key_id] = ValidatorIdentity(
                    row["validator_id"], public_key, roles, True,
                    row["effective_at"], None, row["registration_version"],
                )
                self._role_history[key_id] = [(row["effective_at"], roles)]
            else:
                previous = self._validators.get(key_id)
                if previous is None or previous.validator_id != row["validator_id"]:
                    raise ValueError("Validator registry audit revokes an unknown key")
                if previous.revoked_at is not None:
                    raise ValueError("Validator registry audit revokes a key more than once")
                self._validators[key_id] = ValidatorIdentity(
                    previous.validator_id, previous.public_key, previous.roles, False,
                    previous.registered_at, row["effective_at"], previous.registration_version,
                )
        for row in role_rows:
            previous = self._validators.get(row["key_id"])
            if (
                previous is None
                or previous.validator_id != row["validator_id"]
                or previous.registration_version != row["registration_version"]
            ):
                raise ValueError("Validator role audit references an unknown or mismatched key version")
            roles = frozenset(json.loads(row["roles_json"]))
            if not roles or not roles.issubset(self.ALLOWED_ROLES):
                raise ValueError("Validator role audit contains invalid roles")
            history = self._role_history.setdefault(row["key_id"], [])
            last_effective = history[-1][0] if history else previous.registered_at
            if row["effective_at"] <= last_effective:
                raise ValueError("Validator role audit effective times are not strictly increasing")
            if previous.revoked_at is not None and row["effective_at"] >= previous.revoked_at:
                raise ValueError("Validator role audit changes a key after revocation")
            history.append((row["effective_at"], roles))
            self._validators[row["key_id"]] = ValidatorIdentity(
                previous.validator_id, previous.public_key, roles,
                previous.active, previous.registered_at, previous.revoked_at,
                previous.registration_version,
            )
            self._events.append({
                "event_type": "ROLE_CHANGE", "validator_id": row["validator_id"],
                "key_id": row["key_id"], "roles": sorted(roles),
                "registration_version": row["registration_version"],
                "effective_at": row["effective_at"], "created_at": row["created_at"],
            })

    def _persist_events(
        self, events: list[dict[str, Any]], *,
        applied_event: tuple[str, str, str, str] | None = None,
        execution_context: Any | None = None,
    ) -> str | None:
        """Persist lifecycle rows and an optional event receipt in one transaction.

        Returns the previously stored result JSON for an identical event replay.
        """
        if self.db_path is None:
            if applied_event is not None:
                raise ValueError("governance event application requires persistent registry storage")
            self._events.extend({
                key: value for key, value in event.items() if key != "public_key_b64"
            } for event in events)
            return None
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            action = applied_event[1] if applied_event is not None else None
            if applied_event is not None:
                event_hash, action, payload_hash, result_json = applied_event
                if execution_context is None:
                    raise ValueError("governance event application requires an execution context")
                if (
                    execution_context.event_hash != event_hash
                    or execution_context.action != action
                    or execution_context.payload_hash != payload_hash
                ):
                    raise ValueError("governance execution context does not match the registry mutation")
                self._validate_execution_fence_in_transaction(conn, execution_context)
                existing = conn.execute("""
                    SELECT action,payload_hash,result_json
                    FROM validator_registry_event_applications WHERE event_hash=?
                """, (event_hash,)).fetchone()
                if existing is not None:
                    if (
                        existing["action"] != action
                        or existing["payload_hash"] != payload_hash
                    ):
                        raise ValueError("governance event hash conflicts with a different registry mutation")
                    return existing["result_json"]

            is_registration = (
                action == "VALIDATOR_REGISTER"
                or (action is None and len(events) == 1 and events[0].get("event_type") == "REGISTER")
            )
            is_revocation = (
                action == "VALIDATOR_REVOKE"
                or (action is None and len(events) == 1 and events[0].get("event_type") == "REVOKE")
            )
            is_rotation = (
                action == "VALIDATOR_ROTATE"
                or (
                    action is None and len(events) == 2
                    and events[0].get("event_type") == "REVOKE"
                    and events[1].get("event_type") == "REGISTER"
                )
            )

            if is_registration:
                if len(events) != 1 or events[0].get("event_type") != "REGISTER":
                    raise ValueError("validator registration event must contain exactly one REGISTER lifecycle row")
                prior = conn.execute(
                    "SELECT event_id FROM validator_registry_events WHERE key_id=? LIMIT 1",
                    (events[0]["key_id"],),
                ).fetchone()
                if prior is not None:
                    raise ValueError("validator key already has a durable lifecycle record")
                version_conflict = conn.execute("""
                    SELECT event_id FROM validator_registry_events
                    WHERE validator_id=? AND registration_version=? AND event_type='REGISTER'
                    LIMIT 1
                """, (
                    events[0]["validator_id"],
                    events[0]["registration_version"],
                )).fetchone()
                if version_conflict is not None:
                    raise ValueError("validator registration version already has a durable lifecycle record")

            elif is_revocation:
                if len(events) != 1 or events[0].get("event_type") != "REVOKE":
                    raise ValueError("validator revocation event must contain exactly one REVOKE lifecycle row")
                revoke_event = events[0]
                latest = conn.execute("""
                    SELECT event_type,registration_version,effective_at
                    FROM validator_registry_events WHERE key_id=?
                    ORDER BY event_id DESC LIMIT 1
                """, (revoke_event["key_id"],)).fetchone()
                last_role = conn.execute("""
                    SELECT effective_at FROM validator_registry_role_events
                    WHERE key_id=? ORDER BY role_event_id DESC LIMIT 1
                """, (revoke_event["key_id"],)).fetchone()
                if (
                    latest is None
                    or latest["event_type"] != "REGISTER"
                    or latest["registration_version"] != revoke_event["registration_version"]
                ):
                    raise ValueError("validator key is no longer active in the durable registry")
                if last_role is not None and revoke_event["effective_at"] <= last_role["effective_at"]:
                    raise ValueError("validator revocation conflicts with durable role history")

            elif is_rotation:
                if (
                    len(events) != 2
                    or events[0].get("event_type") != "REVOKE"
                    or events[1].get("event_type") != "REGISTER"
                ):
                    raise ValueError("validator rotation must contain one REVOKE and one REGISTER lifecycle row")
                old_event, new_event = events
                latest = conn.execute("""
                    SELECT event_type,registration_version,effective_at
                    FROM validator_registry_events WHERE key_id=?
                    ORDER BY event_id DESC LIMIT 1
                """, (old_event["key_id"],)).fetchone()
                last_role = conn.execute("""
                    SELECT effective_at FROM validator_registry_role_events
                    WHERE key_id=? ORDER BY role_event_id DESC LIMIT 1
                """, (old_event["key_id"],)).fetchone()
                new_exists = conn.execute(
                    "SELECT event_id FROM validator_registry_events WHERE key_id=? LIMIT 1",
                    (new_event["key_id"],),
                ).fetchone()
                version_conflict = conn.execute("""
                    SELECT event_id FROM validator_registry_events
                    WHERE validator_id=? AND registration_version=? AND event_type='REGISTER'
                    LIMIT 1
                """, (
                    new_event["validator_id"],
                    new_event["registration_version"],
                )).fetchone()
                if (
                    latest is None
                    or latest["event_type"] != "REGISTER"
                    or latest["registration_version"] != old_event["registration_version"]
                    or new_exists is not None
                    or version_conflict is not None
                    or old_event["validator_id"] != new_event["validator_id"]
                    or old_event["effective_at"] != new_event["effective_at"]
                ):
                    raise ValueError("validator rotation conflicts with durable registry lifecycle state")
                if last_role is not None and old_event["effective_at"] <= last_role["effective_at"]:
                    raise ValueError("validator rotation conflicts with durable role history")

            for event in events:
                conn.execute("""
                    INSERT INTO validator_registry_events
                    (event_type, validator_id, key_id, public_key_b64, roles_json,
                     registration_version, effective_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    event["event_type"], event["validator_id"], event["key_id"],
                    event["public_key_b64"], json.dumps(event["roles"], separators=(",", ":")),
                    event["registration_version"], event["effective_at"],
                ))
            if applied_event is not None:
                event_hash, action, payload_hash, result_json = applied_event
                conn.execute("""
                    INSERT INTO validator_registry_event_applications
                    (event_hash,action,payload_hash,result_json,applied_at)
                    VALUES(?,?,?,?,?)
                """, (event_hash, action, payload_hash, result_json, self._now_ms()))
        self._events.extend({
            key: value for key, value in event.items() if key != "public_key_b64"
        } for event in events)
        return None

    def _persist_role_change(
        self, event: dict[str, Any], *,
        applied_event: tuple[str, str, str, str] | None = None,
        execution_context: Any | None = None,
    ) -> str | None:
        """Persist a time-aware role change and its receipt atomically."""
        if self.db_path is None:
            if applied_event is not None:
                raise ValueError("governance role event requires persistent registry storage")
            self._events.append(dict(event))
            return None
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if applied_event is not None:
                event_hash, action, payload_hash, result_json = applied_event
                if execution_context is None:
                    raise ValueError("governance role event requires an execution context")
                if (
                    execution_context.event_hash != event_hash
                    or execution_context.action != action
                    or execution_context.payload_hash != payload_hash
                ):
                    raise ValueError("governance execution context does not match the role mutation")
                self._validate_execution_fence_in_transaction(conn, execution_context)
                existing = conn.execute("""
                    SELECT action,payload_hash,result_json
                    FROM validator_registry_event_applications WHERE event_hash=?
                """, (event_hash,)).fetchone()
                if existing is not None:
                    if (
                        existing["action"] != action
                        or existing["payload_hash"] != payload_hash
                    ):
                        raise ValueError("governance event hash conflicts with a different role mutation")
                    return existing["result_json"]
            registration = conn.execute("""
                SELECT registration_version,effective_at
                FROM validator_registry_events
                WHERE key_id=? AND event_type='REGISTER'
                ORDER BY event_id LIMIT 1
            """, (event["key_id"],)).fetchone()
            latest = conn.execute("""
                SELECT event_type,registration_version,effective_at
                FROM validator_registry_events WHERE key_id=?
                ORDER BY event_id DESC LIMIT 1
            """, (event["key_id"],)).fetchone()
            last_role = conn.execute("""
                SELECT effective_at FROM validator_registry_role_events
                WHERE key_id=? ORDER BY role_event_id DESC LIMIT 1
            """, (event["key_id"],)).fetchone()
            last_effective = (
                last_role["effective_at"] if last_role is not None
                else (registration["effective_at"] if registration is not None else -1)
            )
            if (
                registration is None
                or latest is None
                or latest["event_type"] not in {"REGISTER", "REVOKE"}
                or latest["registration_version"] != event["registration_version"]
                or registration["registration_version"] != event["registration_version"]
                or event["effective_at"] <= last_effective
                or (
                    latest["event_type"] == "REVOKE"
                    and event["effective_at"] >= latest["effective_at"]
                )
            ):
                raise ValueError("validator role change conflicts with durable registry lifecycle state")
            conn.execute("""
                INSERT INTO validator_registry_role_events
                (validator_id,key_id,roles_json,registration_version,effective_at)
                VALUES(?,?,?,?,?)
            """, (
                event["validator_id"], event["key_id"],
                json.dumps(event["roles"], separators=(",", ":")),
                event["registration_version"], event["effective_at"],
            ))
            if applied_event is not None:
                event_hash, action, payload_hash, result_json = applied_event
                conn.execute("""
                    INSERT INTO validator_registry_event_applications
                    (event_hash,action,payload_hash,result_json,applied_at)
                    VALUES(?,?,?,?,?)
                """, (event_hash, action, payload_hash, result_json, self._now_ms()))
        self._events.append(dict(event))
        return None

    def _reload_events(self) -> None:
        """Rebuild the in-memory projection from the durable lifecycle and role logs."""
        self._validators.clear()
        self._role_history.clear()
        self._events.clear()
        self._load_events()

    def install_execution_fence(self, context: Any) -> None:
        """Atomically install or advance this registry's destination-local fence."""
        from hexahive.governance_execution import GovernanceExecutionContext

        if not isinstance(context, GovernanceExecutionContext):
            raise TypeError("context must be a GovernanceExecutionContext")
        if self.db_path is None:
            raise ValueError("destination fencing requires persistent registry storage")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("""
                SELECT network_id, action, payload_hash, worker_id, claim_generation
                FROM validator_registry_execution_fences WHERE event_hash=?
            """, (context.event_hash,)).fetchone()
            if existing is not None:
                if (existing["network_id"] != context.network_id
                    or existing["action"] != context.action
                    or existing["payload_hash"] != context.payload_hash):
                    raise ValueError("governance event fence conflicts with immutable event binding")
                current = int(existing["claim_generation"])
                if context.claim_generation < current:
                    raise ValueError("stale governance execution generation")
                if context.claim_generation == current:
                    if existing["worker_id"] != context.worker_id:
                        raise ValueError("governance execution generation is bound to another worker")
                    return
                conn.execute("""
                    UPDATE validator_registry_execution_fences
                    SET worker_id=?, claim_generation=?, installed_at=? WHERE event_hash=?
                """, (context.worker_id, context.claim_generation, self._now_ms(), context.event_hash))
            else:
                conn.execute("""
                    INSERT INTO validator_registry_execution_fences
                    (network_id,event_hash,action,payload_hash,worker_id,claim_generation,installed_at)
                    VALUES(?,?,?,?,?,?,?)
                """, (context.network_id, context.event_hash, context.action,
                      context.payload_hash, context.worker_id, context.claim_generation, self._now_ms()))

    @staticmethod
    def _validate_execution_fence_in_transaction(conn: sqlite3.Connection, context: Any) -> None:
        """Reject a context unless it exactly matches the committed destination fence."""
        from hexahive.governance_execution import GovernanceExecutionContext

        if not isinstance(context, GovernanceExecutionContext):
            raise TypeError("context must be a GovernanceExecutionContext")
        row = conn.execute("""
            SELECT network_id, action, payload_hash, worker_id, claim_generation
            FROM validator_registry_execution_fences WHERE event_hash=?
        """, (context.event_hash,)).fetchone()
        if row is None or row["network_id"] != context.network_id or row["action"] != context.action or row["payload_hash"] != context.payload_hash or row["worker_id"] != context.worker_id or int(row["claim_generation"]) != context.claim_generation:
            raise ValueError("governance execution context is not the active destination fence")

    def validate_execution_fence(self, context: Any) -> None:
        """Validate an execution context against the currently committed fence."""
        if self.db_path is None:
            raise ValueError("destination fencing requires persistent registry storage")
        with self._connect() as conn:
            self._validate_execution_fence_in_transaction(conn, context)

    def _validate_governance_execution_context(
        self, context: Any, event_hash: str, action: str, payload_hash: str,
    ) -> None:
        """Validate immutable event binding and the currently committed destination fence."""
        from hexahive.governance_execution import GovernanceExecutionContext

        if not isinstance(context, GovernanceExecutionContext):
            raise TypeError("governance execution context is required")
        if (
            context.event_hash != event_hash
            or context.action != action
            or context.payload_hash != payload_hash
        ):
            raise ValueError("governance execution context does not match the registry mutation")
        if self.db_path is None:
            raise ValueError("destination fencing requires persistent registry storage")
        with self._connect() as conn:
            self._validate_execution_fence_in_transaction(conn, context)

    def _applied_event(
        self, event_hash: str, context: Any, action: str, payload_hash: str,
    ) -> sqlite3.Row | None:
        if self.db_path is None:
            raise ValueError("governance event application requires persistent registry storage")
        self._validate_governance_execution_context(context, event_hash, action, payload_hash)
        with self._connect() as conn:
            return conn.execute("""
                SELECT action,payload_hash,result_json
                FROM validator_registry_event_applications WHERE event_hash=?
            """, (event_hash,)).fetchone()

    def _next_version(self, validator_id: str) -> int:
        versions = [
            item.registration_version for item in self._validators.values()
            if item.validator_id == validator_id
        ]
        return max(versions, default=0) + 1

    def next_registration_version(self, validator_id: str) -> int:
        """Return the next lifecycle version for a validator identity."""
        if not isinstance(validator_id, str) or not validator_id or len(validator_id) > 128:
            raise ValueError("validator_id must contain 1..128 characters")
        with self._lock:
            return self._next_version(validator_id)

    def require_governance(self, authority: Any) -> None:
        """Enable fail-closed governance checks after trusted genesis bootstrap."""
        if getattr(authority, "registry", None) is not self:
            raise ValueError("governance authority must be bound to this validator registry")
        if not callable(getattr(authority, "verify_certificate", None)):
            raise TypeError("governance authority must verify governance certificates")
        with self._lock:
            if self._governance_required and self._governance_authority is not authority:
                raise ValueError("validator registry governance authority is already pinned")
            self._governance_authority = authority
            self._governance_required = True

    def _authorize_governance(
        self, action: str, payload: dict[str, Any], certificate: Any | None,
        *, verification_time: int | None = None,
    ) -> None:
        if certificate is None:
            if self._governance_required:
                raise VoteError("A valid governance certificate is required for validator mutation")
            return
        if self._governance_authority is None:
            raise VoteError("No governance authority is configured for certificate verification")
        try:
            if verification_time is not None:
                self._governance_authority.verify_historical_certificate(
                    certificate, action=action, payload=payload, now=verification_time,
                )
            else:
                self._governance_authority.verify_certificate(
                    certificate, action=action, payload=payload,
                )
        except Exception as exc:
            raise VoteError("Validator mutation is not authorized by governance") from exc

    def register(
        self,
        validator_id: str,
        public_key: Ed25519PublicKey,
        *,
        roles: set[str] | frozenset[str] = frozenset({"validator"}),
        effective_at: int | None = None,
        governance_certificate: Any | None = None,
        governance_event_hash: str | None = None,
        governance_verification_time: int | None = None,
        governance_registration_version: int | None = None,
        governance_execution_context: Any | None = None,
    ) -> str:
        if not isinstance(validator_id, str) or not validator_id or len(validator_id) > 128:
            raise ValueError("validator_id must contain 1..128 characters")
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("public_key must be an Ed25519 public key")
        if not isinstance(roles, (set, frozenset)) or not roles:
            raise ValueError("roles must be a non-empty set of allowed roles")
        if any(not isinstance(role, str) for role in roles) or not roles.issubset(self.ALLOWED_ROLES):
            raise ValueError("roles must be a non-empty subset of allowed roles")
        timestamp = self._now_ms() if effective_at is None else effective_at
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        key_id = self.key_id(public_key)
        roles_frozen = frozenset(roles)
        if governance_event_hash is not None and (
            not isinstance(governance_event_hash, str)
            or not _HEX_64.fullmatch(governance_event_hash)
        ):
            raise ValueError("governance_event_hash must be a lowercase SHA-256 hash")
        if governance_verification_time is not None and (
            type(governance_verification_time) is not int or governance_verification_time < 0
        ):
            raise ValueError("governance_verification_time must be a non-negative UTC Unix millisecond timestamp")
        if governance_event_hash is not None and self.db_path is None:
            raise ValueError("governance event application requires persistent registry storage")
        if governance_event_hash is not None and governance_execution_context is None:
            raise ValueError("governance event application requires a destination execution context")
        if governance_event_hash is None and governance_execution_context is not None:
            raise ValueError("governance execution context requires a governance event hash")
        if governance_verification_time is not None and governance_event_hash is None:
            raise ValueError("governance_verification_time requires a governance event hash")
        if governance_event_hash is not None and governance_verification_time is None:
            raise ValueError("governance_verification_time is required with a governance event hash")
        if governance_event_hash is not None and governance_registration_version is None:
            raise ValueError("governance_registration_version is required with a governance event hash")
        if governance_event_hash is None and governance_registration_version is not None:
            raise ValueError("governance_registration_version requires a governance event hash")
        if governance_registration_version is not None and (
            type(governance_registration_version) is not int or governance_registration_version < 1
        ):
            raise ValueError("governance_registration_version must be a positive integer")
        with self._lock:
            next_version = self._next_version(validator_id)
            version = next_version if governance_registration_version is None else governance_registration_version
            registration_payload = self.registration_governance_payload(
                validator_id, public_key, roles_frozen, timestamp, version,
            )
            payload_hash = hashlib.sha256(rfc8785.dumps(registration_payload)).hexdigest()
            if governance_event_hash is not None:
                applied = self._applied_event(governance_event_hash, governance_execution_context, "VALIDATOR_REGISTER", payload_hash)
                if applied is not None:
                    if (
                        applied["action"] != "VALIDATOR_REGISTER"
                        or applied["payload_hash"] != payload_hash
                    ):
                        raise ValueError("governance event hash conflicts with a different registration payload")
                    self._reload_events()
                    return json.loads(applied["result_json"])["key_id"]
            if governance_event_hash is not None and version != next_version:
                raise ValueError("governance registration version does not match the next registry version")
            existing = self._validators.get(key_id)
            if existing is not None:
                if existing.validator_id != validator_id:
                    raise ValueError("Key is already registered to another validator identity")
                if existing.revoked_at is not None:
                    raise ValueError("A revoked validator key cannot be registered again")
                if existing.roles != roles_frozen:
                    raise ValueError("Changing validator roles requires an authorized lifecycle event")
                if governance_event_hash is not None:
                    raise ValueError("validator key exists without a matching governance event receipt")
                return key_id
            self._authorize_governance(
                "VALIDATOR_REGISTER", registration_payload, governance_certificate,
                verification_time=governance_verification_time,
            )
            public_key_b64 = self.public_key_b64(public_key)
            event = {
                "event_type": "REGISTER", "validator_id": validator_id,
                "key_id": key_id,
                "public_key_b64": public_key_b64,
                "roles": sorted(roles_frozen),
                "registration_version": version, "effective_at": timestamp,
            }
            application = None
            if governance_event_hash is not None:
                application = (
                    governance_event_hash, "VALIDATOR_REGISTER", payload_hash,
                    json.dumps({"key_id": key_id}, sort_keys=True, separators=(",", ":")),
                )
            replay_result = self._persist_events(
                [event], applied_event=application,
                execution_context=governance_execution_context,
            )
            if replay_result is not None:
                self._reload_events()
                return json.loads(replay_result)["key_id"]
            self._validators[key_id] = self._identity_at(
                ValidatorIdentity(validator_id, public_key, roles_frozen, True, timestamp, None, version),
                self._now_ms(),
            )
            self._role_history[key_id] = [(timestamp, roles_frozen)]
        return key_id

    def revoke(
        self, key_id: str, *, effective_at: int | None = None,
        governance_certificate: Any | None = None,
        governance_event_hash: str | None = None,
        governance_verification_time: int | None = None,
        governance_execution_context: Any | None = None,
    ) -> bool:
        timestamp = self._now_ms() if effective_at is None else effective_at
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        if governance_event_hash is not None and (
            not isinstance(governance_event_hash, str)
            or not _HEX_64.fullmatch(governance_event_hash)
        ):
            raise ValueError("governance_event_hash must be a lowercase SHA-256 hash")
        if governance_event_hash is not None and self.db_path is None:
            raise ValueError("governance event application requires persistent registry storage")
        if governance_event_hash is not None and governance_execution_context is None:
            raise ValueError("governance event application requires a destination execution context")
        if governance_event_hash is None and governance_execution_context is not None:
            raise ValueError("governance execution context requires a governance event hash")
        if governance_verification_time is not None and governance_event_hash is None:
            raise ValueError("governance_verification_time requires a governance event hash")
        if governance_event_hash is not None and governance_verification_time is None:
            raise ValueError("governance_verification_time is required with a governance event hash")
        if governance_verification_time is not None and (
            type(governance_verification_time) is not int or governance_verification_time < 0
        ):
            raise ValueError("governance_verification_time must be a non-negative UTC Unix millisecond timestamp")
        with self._lock:
            identity = self._validators.get(key_id)
            if identity is None:
                if governance_event_hash is not None:
                    raise ValueError("validator key does not exist for this governance event")
                return False
            payload = {
                "key_id": key_id, "validator_id": identity.validator_id,
                "effective_at": timestamp,
                "registration_version": identity.registration_version,
            }
            payload_hash = hashlib.sha256(rfc8785.dumps(payload)).hexdigest()
            if governance_event_hash is not None:
                applied = self._applied_event(governance_event_hash, governance_execution_context, "VALIDATOR_REVOKE", payload_hash)
                if applied is not None:
                    if (
                        applied["action"] != "VALIDATOR_REVOKE"
                        or applied["payload_hash"] != payload_hash
                    ):
                        raise ValueError("governance event hash conflicts with a different revocation payload")
                    self._reload_events()
                    return bool(json.loads(applied["result_json"])["revoked"])
            if identity.revoked_at is not None:
                if governance_event_hash is not None:
                    raise ValueError("validator key is revoked without a matching governance event receipt")
                return False
            if timestamp < identity.registered_at:
                raise ValueError("A key cannot be revoked before its registration time")
            self._authorize_governance(
                "VALIDATOR_REVOKE", payload, governance_certificate,
                verification_time=governance_verification_time,
            )
            public_b64 = self.public_key_b64(identity.public_key)
            event = {
                "event_type": "REVOKE", "validator_id": identity.validator_id,
                "key_id": key_id, "public_key_b64": public_b64,
                "roles": sorted(identity.roles),
                "registration_version": identity.registration_version,
                "effective_at": timestamp,
            }
            application = None
            if governance_event_hash is not None:
                application = (
                    governance_event_hash, "VALIDATOR_REVOKE", payload_hash,
                    json.dumps({"revoked": True}, sort_keys=True, separators=(",", ":")),
                )
            replay_result = self._persist_events(
                [event], applied_event=application,
                execution_context=governance_execution_context,
            )
            if replay_result is not None:
                self._reload_events()
                return bool(json.loads(replay_result)["revoked"])
            self._validators[key_id] = self._identity_at(
                ValidatorIdentity(
                    identity.validator_id, identity.public_key, identity.roles, False,
                    identity.registered_at, timestamp, identity.registration_version,
                ),
                self._now_ms(),
            )
            return True

    def rotate(
        self,
        old_key_id: str,
        new_public_key: Ed25519PublicKey,
        *,
        roles: set[str] | frozenset[str] | None = None,
        effective_at: int | None = None,
        governance_certificate: Any | None = None,
        governance_event_hash: str | None = None,
        governance_verification_time: int | None = None,
        governance_new_registration_version: int | None = None,
        governance_execution_context: Any | None = None,
    ) -> str:
        """Atomically revoke one key and register its successor for the same identity."""
        if not isinstance(new_public_key, Ed25519PublicKey):
            raise TypeError("new_public_key must be an Ed25519 public key")
        timestamp = self._now_ms() if effective_at is None else effective_at
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        if governance_event_hash is not None and (
            not isinstance(governance_event_hash, str)
            or not _HEX_64.fullmatch(governance_event_hash)
        ):
            raise ValueError("governance_event_hash must be a lowercase SHA-256 hash")
        if governance_event_hash is not None and self.db_path is None:
            raise ValueError("governance event application requires persistent registry storage")
        if governance_event_hash is not None and governance_execution_context is None:
            raise ValueError("governance event application requires a destination execution context")
        if governance_event_hash is None and governance_execution_context is not None:
            raise ValueError("governance execution context requires a governance event hash")
        if governance_verification_time is not None and governance_event_hash is None:
            raise ValueError("governance_verification_time requires a governance event hash")
        if governance_event_hash is not None and governance_verification_time is None:
            raise ValueError("governance_verification_time is required with a governance event hash")
        if governance_new_registration_version is not None and governance_event_hash is None:
            raise ValueError("governance_new_registration_version requires a governance event hash")
        if governance_event_hash is not None and governance_new_registration_version is None:
            raise ValueError("governance_new_registration_version is required with a governance event hash")
        if governance_new_registration_version is not None and (
            type(governance_new_registration_version) is not int
            or governance_new_registration_version < 1
        ):
            raise ValueError("governance_new_registration_version must be a positive integer")
        if governance_verification_time is not None and (
            type(governance_verification_time) is not int or governance_verification_time < 0
        ):
            raise ValueError("governance_verification_time must be a non-negative UTC Unix millisecond timestamp")
        with self._lock:
            old = self._validators.get(old_key_id)
            if old is None:
                raise ValueError("The old validator key must exist")
            if roles is not None and not isinstance(roles, (set, frozenset)):
                raise ValueError("roles must be a set or frozenset")
            new_roles = old.roles if roles is None else frozenset(roles)
            if not new_roles or not new_roles.issubset(self.ALLOWED_ROLES):
                raise ValueError("roles must be a non-empty subset of allowed roles")
            next_version = self._next_version(old.validator_id)
            version = (
                next_version if governance_new_registration_version is None
                else governance_new_registration_version
            )
            payload = self.rotation_governance_payload(
                old.validator_id, old_key_id, old.registration_version,
                new_public_key, new_roles, timestamp, version,
            )
            payload_hash = hashlib.sha256(rfc8785.dumps(payload)).hexdigest()
            new_key_id = payload["new_key_id"]
            if governance_event_hash is not None:
                applied = self._applied_event(governance_event_hash, governance_execution_context, "VALIDATOR_ROTATE", payload_hash)
                if applied is not None:
                    if (
                        applied["action"] != "VALIDATOR_ROTATE"
                        or applied["payload_hash"] != payload_hash
                    ):
                        raise ValueError("governance event hash conflicts with a different rotation payload")
                    self._reload_events()
                    return json.loads(applied["result_json"])["new_key_id"]
            if governance_event_hash is not None and version != next_version:
                raise ValueError("governance rotation registration version does not match the next registry version")
            if old.revoked_at is not None:
                raise ValueError("The old validator key must be active")
            if timestamp < old.registered_at:
                raise ValueError("Rotation cannot precede the old key registration")
            if new_key_id == old_key_id or new_key_id in self._validators:
                raise ValueError("The replacement validator key must be new")
            self._authorize_governance(
                "VALIDATOR_ROTATE", payload, governance_certificate,
                verification_time=governance_verification_time,
            )
            old_public_b64 = self.public_key_b64(old.public_key)
            new_public_b64 = self.public_key_b64(new_public_key)
            events = [
                {
                    "event_type": "REVOKE", "validator_id": old.validator_id,
                    "key_id": old_key_id, "public_key_b64": old_public_b64,
                    "roles": sorted(old.roles),
                    "registration_version": old.registration_version,
                    "effective_at": timestamp,
                },
                {
                    "event_type": "REGISTER", "validator_id": old.validator_id,
                    "key_id": new_key_id, "public_key_b64": new_public_b64,
                    "roles": sorted(new_roles),
                    "registration_version": version, "effective_at": timestamp,
                },
            ]
            application = None
            if governance_event_hash is not None:
                application = (
                    governance_event_hash, "VALIDATOR_ROTATE", payload_hash,
                    json.dumps({"new_key_id": new_key_id}, sort_keys=True, separators=(",", ":")),
                )
            replay_result = self._persist_events(
                events, applied_event=application,
                execution_context=governance_execution_context,
            )
            if replay_result is not None:
                self._reload_events()
                return json.loads(replay_result)["new_key_id"]
            self._validators[old_key_id] = self._identity_at(
                ValidatorIdentity(
                    old.validator_id, old.public_key, old.roles, False,
                    old.registered_at, timestamp, old.registration_version,
                ),
                self._now_ms(),
            )
            self._validators[new_key_id] = self._identity_at(
                ValidatorIdentity(
                    old.validator_id, new_public_key, new_roles, True,
                    timestamp, None, version,
                ),
                self._now_ms(),
            )
            self._role_history[new_key_id] = [(timestamp, new_roles)]
            return new_key_id

    def change_roles(
        self, key_id: str, roles: set[str] | frozenset[str], *,
        effective_at: int | None = None,
        governance_certificate: Any | None = None,
        governance_event_hash: str | None = None,
        governance_verification_time: int | None = None,
        governance_execution_context: Any | None = None,
    ) -> bool:
        """Apply a governance-authorized, time-aware validator role change."""
        if not isinstance(roles, (set, frozenset)) or not roles:
            raise ValueError("roles must be a non-empty set of allowed roles")
        if any(not isinstance(role, str) for role in roles) or not roles.issubset(self.ALLOWED_ROLES):
            raise ValueError("roles must be a non-empty subset of allowed roles")
        timestamp = self._now_ms() if effective_at is None else effective_at
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        if governance_event_hash is not None and (
            not isinstance(governance_event_hash, str)
            or not _HEX_64.fullmatch(governance_event_hash)
        ):
            raise ValueError("governance_event_hash must be a lowercase SHA-256 hash")
        if governance_event_hash is not None and self.db_path is None:
            raise ValueError("governance event application requires persistent registry storage")
        if governance_event_hash is not None and governance_execution_context is None:
            raise ValueError("governance event application requires a destination execution context")
        if governance_event_hash is None and governance_execution_context is not None:
            raise ValueError("governance execution context requires a governance event hash")
        if governance_verification_time is not None and governance_event_hash is None:
            raise ValueError("governance_verification_time requires a governance event hash")
        if governance_event_hash is not None and governance_verification_time is None:
            raise ValueError("governance_verification_time is required with a governance event hash")
        if governance_verification_time is not None and (
            type(governance_verification_time) is not int or governance_verification_time < 0
        ):
            raise ValueError("governance_verification_time must be a non-negative UTC Unix millisecond timestamp")
        roles_frozen = frozenset(roles)
        with self._lock:
            identity = self._validators.get(key_id)
            if identity is None:
                raise ValueError("validator key is not registered")
            payload = self.role_change_governance_payload(
                identity.validator_id, key_id, roles_frozen, timestamp,
                identity.registration_version,
            )
            payload_hash = hashlib.sha256(rfc8785.dumps(payload)).hexdigest()
            if governance_event_hash is not None:
                applied = self._applied_event(governance_event_hash, governance_execution_context, "VALIDATOR_ROLE_CHANGE", payload_hash)
                if applied is not None:
                    if (
                        applied["action"] != "VALIDATOR_ROLE_CHANGE"
                        or applied["payload_hash"] != payload_hash
                    ):
                        raise ValueError("governance event hash conflicts with a different role-change payload")
                    self._reload_events()
                    return bool(json.loads(applied["result_json"])["changed"])
            if identity.revoked_at is not None and timestamp >= identity.revoked_at:
                raise ValueError("validator roles cannot change at or after key revocation")
            if timestamp < identity.registered_at:
                raise ValueError("validator roles cannot change before key registration")
            current_roles = self._roles_at(key_id, timestamp)
            if roles_frozen == current_roles:
                raise ValueError("validator role change must alter the effective role set")
            role_history = self._role_history.get(key_id, [])
            last_effective = role_history[-1][0] if role_history else identity.registered_at
            if timestamp <= last_effective:
                raise ValueError("validator role changes must have strictly increasing effective timestamps")
            self._authorize_governance(
                "VALIDATOR_ROLE_CHANGE", payload, governance_certificate,
                verification_time=governance_verification_time,
            )
            event = {
                "event_type": "ROLE_CHANGE", "validator_id": identity.validator_id,
                "key_id": key_id, "roles": sorted(roles_frozen),
                "registration_version": identity.registration_version,
                "effective_at": timestamp, "created_at": self._now_ms(),
            }
            application = None
            if governance_event_hash is not None:
                application = (
                    governance_event_hash, "VALIDATOR_ROLE_CHANGE", payload_hash,
                    json.dumps({"changed": True}, sort_keys=True, separators=(",", ":")),
                )
            replay_result = self._persist_role_change(
                event, applied_event=application,
                execution_context=governance_execution_context,
            )
            if replay_result is not None:
                self._reload_events()
                return bool(json.loads(replay_result)["changed"])
            history = self._role_history.setdefault(key_id, [])
            history.append((timestamp, roles_frozen))
            self._validators[key_id] = ValidatorIdentity(
                identity.validator_id, identity.public_key, roles_frozen,
                identity.active, identity.registered_at, identity.revoked_at,
                identity.registration_version,
            )
            return True


    def resolve(self, key_id: str, *, at_time: int | None = None) -> ValidatorIdentity | None:
        timestamp = self._now_ms() if at_time is None else at_time
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("at_time must be a non-negative UTC Unix millisecond timestamp")
        with self._lock:
            identity = self._validators.get(key_id)
            if identity is None:
                return None
            roles = self._roles_at(key_id, timestamp)
            return self._identity_at(identity, timestamp, roles)

    def history(self, key_id: str) -> list[dict[str, Any]]:
        """Return append-only lifecycle and time-aware role audit events for one key."""
        if self.db_path is not None:
            with self._connect() as conn:
                rows = conn.execute("""
                    SELECT event_type, validator_id, key_id, roles_json,
                           registration_version, effective_at, created_at
                    FROM validator_registry_events WHERE key_id=?
                """, (key_id,)).fetchall()
                role_rows = conn.execute("""
                    SELECT validator_id,key_id,roles_json,registration_version,effective_at,created_at
                    FROM validator_registry_role_events WHERE key_id=?
                """, (key_id,)).fetchall()
            events = [{
                "event_type": row["event_type"],
                "validator_id": row["validator_id"],
                "key_id": row["key_id"],
                "roles": json.loads(row["roles_json"]),
                "registration_version": row["registration_version"],
                "effective_at": row["effective_at"],
                "created_at": row["created_at"],
            } for row in rows]
            events.extend({
                "event_type": "ROLE_CHANGE",
                "validator_id": row["validator_id"],
                "key_id": row["key_id"],
                "roles": json.loads(row["roles_json"]),
                "registration_version": row["registration_version"],
                "effective_at": row["effective_at"],
                "created_at": row["created_at"],
            } for row in role_rows)
            return sorted(events, key=lambda event: (
                event["effective_at"], str(event["created_at"]), event["event_type"],
            ))
        return [dict(event) for event in self._events if event["key_id"] == key_id]


def _vote_body(vote: dict[str, Any]) -> bytes:
    try:
        version = vote.get("schema_version")
        if version == 1:
            domain = VOTE_DOMAIN_V1
        elif version == 2:
            domain = VOTE_DOMAIN_V2
        else:
            raise VoteError("Unsupported vote schema version")
        return domain + rfc8785.dumps(
            {key: value for key, value in vote.items() if key != "signature"}
        )
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise VoteError("Vote cannot be canonically serialized") from exc


def sign_vote(
    private_key: Ed25519PrivateKey,
    *,
    network_id: str,
    transaction_id: str,
    payload_hash: str,
    round_id: str,
    validator_key_id: str,
    decision: str,
    reason_codes: list[str],
    state_version: str,
    issued_at: int,
    epoch: int | None = None,
    policy_hash: str | None = None,
) -> dict[str, Any]:
    """Create a legacy v1 vote or a policy-bound v2 vote."""
    if (epoch is None) != (policy_hash is None):
        raise ValueError("epoch and policy_hash must be supplied together")
    schema_version = 2 if epoch is not None else 1
    vote: dict[str, Any] = {
        "schema_version": schema_version,
        "network_id": network_id,
        "transaction_id": transaction_id,
        "payload_hash": payload_hash,
        "round_id": round_id,
        "validator_key_id": validator_key_id,
        "decision": decision,
        "reason_codes": reason_codes,
        "state_version": state_version,
        "issued_at": issued_at,
        "signature": "",
    }
    if schema_version == 2:
        vote["epoch"] = epoch
        vote["policy_hash"] = policy_hash
    vote["signature"] = base64.urlsafe_b64encode(
        private_key.sign(_vote_body(vote))
    ).decode("ascii").rstrip("=")
    return vote


def verify_vote(
    vote: dict[str, Any],
    registry: ValidatorRegistry,
    *,
    expected_network_id: str,
    expected_epoch: int | None = None,
    expected_policy_hash: str | None = None,
    verification_time: int | None = None,
) -> ValidatorIdentity:
    if verification_time is not None and (type(verification_time) is not int or verification_time < 0):
        raise ValueError("verification_time must be a non-negative UTC Unix millisecond timestamp")
    if (expected_epoch is None) != (expected_policy_hash is None):
        raise ValueError("expected_epoch and expected_policy_hash must be supplied together")
    base_fields = {
        "schema_version", "network_id", "transaction_id", "payload_hash",
        "round_id", "validator_key_id", "decision", "reason_codes",
        "state_version", "issued_at", "signature",
    }
    version = vote.get("schema_version") if isinstance(vote, dict) else None
    if type(version) is not int or version not in {1, 2}:
        raise VoteError("Unsupported vote schema version")
    required = base_fields if version == 1 else base_fields | {"epoch", "policy_hash"}
    if set(vote) != required:
        raise VoteError(f"Vote fields do not match schema version {version}")
    if version == 1 and expected_epoch is not None:
        raise VoteError("Legacy vote schema 1 is not accepted for policy-bound validation")
    if version == 2:
        if type(vote["epoch"]) is not int or vote["epoch"] < 0:
            raise VoteError("Invalid vote epoch")
        if not isinstance(vote["policy_hash"], str) or not _HEX_64.fullmatch(vote["policy_hash"]):
            raise VoteError("Invalid policy hash")
        if expected_epoch is not None and vote["epoch"] != expected_epoch:
            raise VoteError("Vote belongs to a different policy epoch")
        if expected_policy_hash is not None and vote["policy_hash"] != expected_policy_hash:
            raise VoteError("Vote is bound to a different round policy")
    if vote["network_id"] != expected_network_id:
        raise VoteError("Vote targets a different network")
    for field in ("transaction_id", "round_id", "state_version"):
        if not isinstance(vote[field], str) or not vote[field] or len(vote[field]) > 128:
            raise VoteError(f"Invalid {field}")
    if not isinstance(vote["payload_hash"], str) or not _HEX_64.fullmatch(vote["payload_hash"]):
        raise VoteError("Invalid payload hash")
    if not isinstance(vote["validator_key_id"], str) or not _HEX_64.fullmatch(vote["validator_key_id"]):
        raise VoteError("Invalid validator key identifier")
    if not isinstance(vote["decision"], str) or vote["decision"] not in {"ACCEPT", "REJECT", "ABSTAIN"}:
        raise VoteError("Invalid vote decision")
    if not isinstance(vote["reason_codes"], list) or any(
        not isinstance(item, str) or not item or len(item) > 64
        for item in vote["reason_codes"]
    ):
        raise VoteError("Invalid reason codes")
    if type(vote["issued_at"]) is not int or vote["issued_at"] < 0:
        raise VoteError("Invalid vote timestamp")
    signature_text = vote["signature"]
    if not isinstance(signature_text, str) or not _B64URL_64.fullmatch(signature_text):
        raise VoteError("Invalid signature encoding")
    try:
        signature = base64.urlsafe_b64decode(
            signature_text + "=" * (-len(signature_text) % 4)
        )
    except (ValueError, base64.binascii.Error) as exc:
        raise VoteError("Invalid signature encoding") from exc
    if base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != signature_text:
        raise VoteError("Non-canonical signature encoding")

    identity = registry.resolve(vote["validator_key_id"], at_time=verification_time)
    if identity is None:
        raise VoteError("Unknown validator key")
    if not identity.active:
        raise VoteError("Validator key has been revoked")
    if "validator" not in identity.roles:
        raise VoteError("Validator identity lacks validator role")
    try:
        identity.public_key.verify(signature, _vote_body(vote))
    except InvalidSignature as exc:
        raise VoteError("Invalid vote signature") from exc
    return identity
