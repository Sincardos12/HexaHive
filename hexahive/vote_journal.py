"""Durable local journal for signed validation vote evidence.

This journal preserves evidence across restarts. It does not implement consensus,
distributed replication, or global finality.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any


class VoteJournal:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS validation_vote_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network_id TEXT NOT NULL,
                    round_id TEXT NOT NULL,
                    validator_key_id TEXT NOT NULL,
                    vote_json TEXT NOT NULL,
                    vote_fingerprint TEXT NOT NULL,
                    event_type TEXT NOT NULL CHECK(event_type IN ('RECORDED','DUPLICATE','EQUIVOCATION')),
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_vote_events_round
                ON validation_vote_events(network_id, round_id, event_id)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_vote_events_validator
                ON validation_vote_events(network_id, round_id, validator_key_id)
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def _fingerprint(vote: dict[str, Any]) -> str:
        import hashlib
        # The signed vote's exact JSON semantics are preserved; keys sorted for stable identity.
        encoded = json.dumps(vote, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        return hashlib.sha256(encoded.encode("utf-8")).hexdigest()

    def record(self, vote: dict[str, Any], registry, *, expected_network_id: str) -> str:
        """Verify cryptographic evidence before persisting it in the journal."""
        network_id = vote.get("network_id")
        round_id = vote.get("round_id")
        validator_key_id = vote.get("validator_key_id")
        if not all(isinstance(v, str) and v for v in (network_id, round_id, validator_key_id)):
            raise ValueError("vote requires network_id, round_id, and validator_key_id")
        from hexahive.validation import verify_vote
        verify_vote(vote, registry, expected_network_id=expected_network_id)
        fingerprint = self._fingerprint(vote)
        serialized = json.dumps(vote, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        with self._connect() as conn:
            # Acquire the SQLite write reservation before classifying the vote.
            # This serializes concurrent submissions for the same journal database.
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute("""
                SELECT vote_fingerprint FROM validation_vote_events
                WHERE network_id=? AND round_id=? AND validator_key_id=?
                AND event_type IN ('RECORDED','EQUIVOCATION')
                ORDER BY event_id
            """, (network_id, round_id, validator_key_id)).fetchall()
            prior = {row["vote_fingerprint"] for row in rows}
            if fingerprint in prior:
                event_type = "DUPLICATE"
            elif prior:
                event_type = "EQUIVOCATION"
            else:
                event_type = "RECORDED"
            conn.execute("""
                INSERT INTO validation_vote_events
                (network_id, round_id, validator_key_id, vote_json, vote_fingerprint, event_type)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (network_id, round_id, validator_key_id, serialized, fingerprint, event_type))
        return event_type

    def events(self, network_id: str, round_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT event_id, validator_key_id, vote_json, event_type, created_at
                FROM validation_vote_events
                WHERE network_id=? AND round_id=? ORDER BY event_id
            """, (network_id, round_id)).fetchall()
        return [{
            "event_id": row["event_id"],
            "validator_key_id": row["validator_key_id"],
            "vote": json.loads(row["vote_json"]),
            "event_type": row["event_type"],
            "created_at": row["created_at"],
        } for row in rows]
