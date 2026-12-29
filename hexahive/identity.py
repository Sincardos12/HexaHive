"""Persistent local validator admission directory, separate from Hexagon transaction storage."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from hexahive.validation import ValidatorRegistry


class IdentityDirectory:
    """Administrative local trust directory with an append-only event trail.

    This is not decentralized identity, operator uniqueness, or Sybil resistance.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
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

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def admit(
        self,
        validator_id: str,
        public_key: Ed25519PublicKey,
        *,
        roles: set[str] | frozenset[str] = frozenset({"validator"}),
    ) -> str:
        # Reuse the registry's strict role/key validation before persistence.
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
                (key_id, "ADMITTED", json.dumps({"validator_id": validator_id, "roles": sorted(roles)})),
            )
        return key_id

    def revoke(self, key_id: str) -> bool:
        with self._connect() as conn:
            cursor = conn.execute("""
                UPDATE validator_identities
                SET active=0, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')
                WHERE key_id=? AND active=1
            """, (key_id,))
            if cursor.rowcount:
                conn.execute(
                    "INSERT INTO identity_events (key_id, event_type, details_json) VALUES (?, ?, '{}')",
                    (key_id, "REVOKED"),
                )
                return True
            return False

    def build_registry(self) -> ValidatorRegistry:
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
