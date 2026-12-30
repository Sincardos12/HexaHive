"""Persistent local validator admission directory, separate from Hexagon transaction storage."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from hexahive.validation import ValidatorRegistry, VoteError


class IdentityDirectoryError(ValueError):
    """Identity-directory mutation is invalid or not governance-authorized."""


class IdentityDirectory:
    """Local identity projection; governance-required mode delegates authority to ValidatorRegistry.

    This is not decentralized identity, operator uniqueness, or Sybil resistance.
    """

    def __init__(
        self, db_path: str, *, validator_registry: ValidatorRegistry | None = None,
        governance_authority: object | None = None, governance_required: bool = False,
    ) -> None:
        if type(governance_required) is not bool:
            raise ValueError("governance_required must be a boolean")
        if governance_required and (validator_registry is None or governance_authority is None):
            raise ValueError("governance-required identity directory needs a registry and authority")
        if governance_authority is not None and not callable(
            getattr(governance_authority, "verify_certificate", None)
        ):
            raise TypeError("governance_authority must verify certificates")
        if governance_authority is not None and getattr(
            governance_authority, "registry", None
        ) is not validator_registry:
            raise ValueError("governance authority must use the identity directory's registry")
        self.db_path = db_path
        self.validator_registry = validator_registry
        self.governance_authority = governance_authority
        self.governance_required = governance_required
        if governance_required:
            validator_registry.require_governance(governance_authority)
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS validator_identities (
                    key_id TEXT PRIMARY KEY,
                    validator_id TEXT NOT NULL,
                    public_key BLOB NOT NULL,
                    roles_json TEXT NOT NULL,
                    active INTEGER NOT NULL CHECK(active IN (0, 1)),
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS identity_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    key_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS identity_events_no_update
                BEFORE UPDATE ON identity_events
                BEGIN SELECT RAISE(ABORT, 'identity events are append-only'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS identity_events_no_delete
                BEFORE DELETE ON identity_events
                BEGIN SELECT RAISE(ABORT, 'identity events are append-only'); END
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def require_governance(
        self, authority: object, registry: ValidatorRegistry,
    ) -> None:
        if getattr(authority, "registry", None) is not registry:
            raise ValueError("governance authority must use the identity directory's registry")
        if self.governance_required and (
            self.governance_authority is not authority or self.validator_registry is not registry
        ):
            raise IdentityDirectoryError("identity directory governance authority is already pinned")
        if self.validator_registry is not None and self.validator_registry is not registry:
            raise ValueError("identity directory is already bound to another validator registry")
        if not callable(getattr(authority, "verify_certificate", None)):
            raise TypeError("authority must verify governance certificates")
        registry.require_governance(authority)
        self.validator_registry = registry
        self.governance_authority = authority
        self.governance_required = True

    def _authorize(self, action: str, payload: dict[str, object], certificate: object | None) -> None:
        if certificate is None:
            if self.governance_required:
                raise IdentityDirectoryError("a governance certificate is required for identity mutation")
            return
        if self.governance_authority is None:
            raise IdentityDirectoryError("no governance authority is configured")
        try:
            self.governance_authority.verify_certificate(
                certificate, action=action, payload=payload
            )
        except Exception as exc:
            raise IdentityDirectoryError("identity mutation is not authorized by governance") from exc

    def admit(
        self,
        validator_id: str,
        public_key: Ed25519PublicKey,
        *,
        roles: set[str] | frozenset[str] = frozenset({"validator"}),
        effective_at: int | None = None,
        governance_certificate: object | None = None,
    ) -> str:
        timestamp = int(time.time() * 1000) if effective_at is None else effective_at
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        registration_version = None
        if self.validator_registry is not None:
            key_id = self.validator_registry.key_id(public_key)
            registration_version = self.validator_registry.next_registration_version(validator_id)
            self._authorize(
                "VALIDATOR_REGISTER",
                {
                    "validator_id": validator_id, "key_id": key_id,
                    "roles": sorted(roles), "effective_at": timestamp,
                    "registration_version": registration_version,
                },
                governance_certificate,
            )
            self.validator_registry.register(
                validator_id, public_key, roles=roles, effective_at=timestamp,
                governance_certificate=governance_certificate,
            )
        else:
            if self.governance_required:
                raise IdentityDirectoryError("governance-required mode has no validator registry")
            temporary = ValidatorRegistry()
            key_id = temporary.register(validator_id, public_key, roles=roles)
        raw_key = public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        roles_json = json.dumps(sorted(roles), separators=(",", ":"))
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT validator_id FROM validator_identities WHERE key_id = ?",
                (key_id,),
            ).fetchone()
            if existing and existing["validator_id"] != validator_id:
                raise ValueError("Key is already registered to another validator identity")
            conn.execute("""
                INSERT INTO validator_identities
                    (key_id, validator_id, public_key, roles_json, active)
                VALUES (?, ?, ?, ?, 1)
                ON CONFLICT(key_id) DO UPDATE SET
                    roles_json=excluded.roles_json,
                    active=1,
                    updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
            """, (key_id, validator_id, raw_key, roles_json))
            conn.execute(
                "INSERT INTO identity_events (key_id, event_type, details_json) VALUES (?, ?, ?)",
                (key_id, "ADMITTED", json.dumps({
                    "validator_id": validator_id, "roles": sorted(roles),
                    "effective_at": timestamp, "registration_version": registration_version,
                })),
            )
        return key_id

    def revoke(
        self, key_id: str, *, effective_at: int | None = None,
        governance_certificate: object | None = None,
    ) -> bool:
        timestamp = int(time.time() * 1000) if effective_at is None else effective_at
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        identity = None
        if self.validator_registry is not None:
            identity = self.validator_registry.resolve(key_id)
            if identity is None or identity.revoked_at is not None:
                return False
            self._authorize(
                "VALIDATOR_REVOKE",
                {
                    "key_id": key_id, "validator_id": identity.validator_id,
                    "effective_at": timestamp,
                    "registration_version": identity.registration_version,
                },
                governance_certificate,
            )
            if not self.validator_registry.revoke(
                key_id, effective_at=timestamp,
                governance_certificate=governance_certificate,
            ):
                return False
        elif self.governance_required:
            raise IdentityDirectoryError("governance-required mode has no validator registry")
        with self._connect() as conn:
            cursor = conn.execute("""
                UPDATE validator_identities
                SET active=0, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE key_id=? AND active=1
            """, (key_id,))
            if cursor.rowcount:
                conn.execute(
                    "INSERT INTO identity_events (key_id, event_type, details_json) VALUES (?, ?, ?)",
                    (key_id, "REVOKED", json.dumps({
                        "effective_at": timestamp,
                        "registration_version": identity.registration_version if identity is not None else None,
                    })),
                )
                return True
            return False

    def build_registry(self) -> ValidatorRegistry:
        if self.validator_registry is not None:
            return self.validator_registry
        registry = ValidatorRegistry()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT validator_id, public_key, roles_json, active FROM validator_identities"
            ).fetchall()
        for row in rows:
            public_key = Ed25519PublicKey.from_public_bytes(bytes(row["public_key"]))
            key_id = registry.register(
                row["validator_id"], public_key, roles=set(json.loads(row["roles_json"]))
            )
            if not row["active"]:
                registry.revoke(key_id)
        return registry

    def events(self, key_id: str | None = None) -> list[dict[str, object]]:
        with self._connect() as conn:
            if key_id is None:
                rows = conn.execute(
                    "SELECT * FROM identity_events ORDER BY event_id"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM identity_events WHERE key_id=? ORDER BY event_id",
                    (key_id,),
                ).fetchall()
        return [dict(row) for row in rows]
