"""SQLite-backed local storage. Hexagons are storage partitions, never validators."""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any


class HexagonStore:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS transactions (
                    transaction_id TEXT PRIMARY KEY,
                    payload_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    hexagon_id TEXT NOT NULL,
                    idempotency_key TEXT UNIQUE,
                    sender_key_id TEXT,
                    network_id TEXT,
                    nonce TEXT,
                    envelope_json TEXT,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(transactions)")}
            migrations = {
                "idempotency_key": "TEXT",
                "sender_key_id": "TEXT",
                "network_id": "TEXT",
                "nonce": "TEXT",
                "envelope_json": "TEXT",
            }
            for name, sql_type in migrations.items():
                if name not in columns:
                    conn.execute(f"ALTER TABLE transactions ADD COLUMN {name} {sql_type}")
            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_transactions_idempotency_key
                ON transactions(idempotency_key)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_transactions_hexagon
                ON transactions(hexagon_id)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS seen_nonces (
                    network_id TEXT NOT NULL,
                    sender_key_id TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    expires_at INTEGER NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    PRIMARY KEY (network_id, sender_key_id, nonce)
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def save(
        self,
        transaction_id: str,
        payload_json: str,
        payload_hash: str,
        hexagon_id: str,
        idempotency_key: str | None = None,
        *,
        sender_key_id: str | None = None,
        network_id: str | None = None,
        nonce: str | None = None,
        envelope_json: str | None = None,
    ) -> dict[str, Any]:
        with self._connect() as conn:
            conn.execute(
                """INSERT INTO transactions
                   (transaction_id, payload_json, payload_hash, hexagon_id, idempotency_key,
                    sender_key_id, network_id, nonce, envelope_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (transaction_id, payload_json, payload_hash, hexagon_id, idempotency_key,
                 sender_key_id, network_id, nonce, envelope_json),
            )
            row = conn.execute(
                "SELECT * FROM transactions WHERE transaction_id = ?", (transaction_id,)
            ).fetchone()
            return dict(row)

    def claim_nonce(
        self, network_id: str, sender_key_id: str, nonce: str, expires_at: int
    ) -> bool:
        """Atomically claim a replay identity. A claimed nonce is never silently reused."""
        try:
            with self._connect() as conn:
                conn.execute(
                    """INSERT INTO seen_nonces (network_id, sender_key_id, nonce, expires_at)
                       VALUES (?, ?, ?, ?)""",
                    (network_id, sender_key_id, nonce, expires_at),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def save_signed(
        self,
        transaction_id: str,
        payload_json: str,
        payload_hash: str,
        hexagon_id: str,
        *,
        network_id: str,
        sender_key_id: str,
        nonce: str,
        expires_at: int,
        envelope_json: str,
    ) -> dict[str, Any] | None:
        """Atomically claim a replay nonce and persist its signed transaction."""
        with self._connect() as conn:
            try:
                conn.execute(
                    """INSERT INTO seen_nonces (network_id, sender_key_id, nonce, expires_at)
                       VALUES (?, ?, ?, ?)""",
                    (network_id, sender_key_id, nonce, expires_at),
                )
            except sqlite3.IntegrityError:
                return None
            conn.execute(
                """INSERT INTO transactions
                   (transaction_id, payload_json, payload_hash, hexagon_id, sender_key_id,
                    network_id, nonce, envelope_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (transaction_id, payload_json, payload_hash, hexagon_id, sender_key_id,
                 network_id, nonce, envelope_json),
            )
            row = conn.execute(
                "SELECT * FROM transactions WHERE transaction_id = ?", (transaction_id,)
            ).fetchone()
            return dict(row)

    def get_by_idempotency_key(self, idempotency_key: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM transactions WHERE idempotency_key = ?", (idempotency_key,)
            ).fetchone()
            return dict(row) if row else None

    def get(self, transaction_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM transactions WHERE transaction_id = ?", (transaction_id,)
            ).fetchone()
            return dict(row) if row else None

    def audit(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """SELECT transaction_id, payload_hash, hexagon_id, sender_key_id,
                          network_id, created_at
                   FROM transactions ORDER BY created_at DESC, transaction_id LIMIT ?""",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]
