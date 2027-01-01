"""Durable local journal for signed validation vote evidence.

This journal preserves evidence across restarts. It does not implement consensus,
distributed replication, or global finality.
"""
from __future__ import annotations

import json
import sqlite3
import hashlib
import time

import rfc8785
from pathlib import Path
from typing import Any


class VoteJournal:
    def __init__(
        self, db_path: str, *, governance_authority: object | None = None,
        governance_required: bool = False,
    ) -> None:
        if type(governance_required) is not bool:
            raise ValueError("governance_required must be a boolean")
        if governance_required and governance_authority is None:
            raise ValueError("governance_required needs an authority")
        if governance_authority is not None and not callable(
            getattr(governance_authority, "verify_certificate", None)
        ):
            raise TypeError("governance_authority must verify certificates")
        self.db_path = db_path
        self._governance_authority = governance_authority
        self._governance_required = governance_required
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
                    accepted_at INTEGER NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS validation_round_policies (
                    network_id TEXT NOT NULL,
                    round_id TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    policy_hash TEXT NOT NULL,
                    policy_json TEXT NOT NULL,
                    governance_certificate_json TEXT,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    PRIMARY KEY (network_id, round_id)
                )
            """)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(validation_vote_events)")}
            if "accepted_at" not in columns:
                conn.execute("ALTER TABLE validation_vote_events ADD COLUMN accepted_at INTEGER")
                conn.execute("""
                    UPDATE validation_vote_events
                    SET accepted_at = CAST(strftime('%s', created_at) AS INTEGER) * 1000
                    WHERE accepted_at IS NULL
                """)

            policy_columns = {row["name"] for row in conn.execute("PRAGMA table_info(validation_round_policies)")}
            if "governance_certificate_json" not in policy_columns:
                conn.execute(
                    "ALTER TABLE validation_round_policies ADD COLUMN governance_certificate_json TEXT"
                )
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS validation_round_policies_no_update
                BEFORE UPDATE ON validation_round_policies
                BEGIN SELECT RAISE(ABORT, 'round policies are immutable'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS validation_round_policies_no_delete
                BEFORE DELETE ON validation_round_policies
                BEGIN SELECT RAISE(ABORT, 'round policies are immutable'); END
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS validation_round_policy_event_applications (
                    event_hash TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                )
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS validation_round_policy_event_applications_no_update
                BEFORE UPDATE ON validation_round_policy_event_applications
                BEGIN SELECT RAISE(ABORT, 'round policy event applications are append-only'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS validation_round_policy_event_applications_no_delete
                BEFORE DELETE ON validation_round_policy_event_applications
                BEGIN SELECT RAISE(ABORT, 'round policy event applications are append-only'); END
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_vote_events_round
                ON validation_vote_events(network_id, round_id, event_id)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_vote_events_validator
                ON validation_vote_events(network_id, round_id, validator_key_id)
            """)


    def require_governance(self, authority: object) -> None:
        """Require governance certificates for every new round-policy binding."""
        if not callable(getattr(authority, "verify_certificate", None)):
            raise TypeError("authority must verify governance certificates")
        if self._governance_required and self._governance_authority is not authority:
            raise ValueError("vote journal governance authority is already pinned")
        self._governance_authority = authority
        self._governance_required = True

    def _verify_governance(
        self, certificate: object | None, payload: dict[str, Any], *,
        now: int | None = None, historical_time: int | None = None,
    ) -> None:
        if certificate is None:
            if self._governance_required:
                raise ValueError("a governance certificate is required to bind a round policy")
            return
        if self._governance_authority is None:
            raise ValueError("no governance authority is configured")
        try:
            if historical_time is not None:
                self._governance_authority.verify_historical_certificate(
                    certificate, action="ROUND_POLICY_BIND",
                    payload=payload, now=historical_time,
                )
            else:
                self._governance_authority.verify_certificate(
                    certificate, action="ROUND_POLICY_BIND", payload=payload, now=now,
                )
        except Exception as exc:
            raise ValueError("round policy binding is not authorized by governance") from exc

    def bind_round_policy(
        self, policy, *, governance_certificate: object | None = None,
        governance_event_hash: str | None = None,
        governance_event_time: int | None = None,
    ) -> str:
        """Persist the first immutable policy snapshot and optional event receipt."""
        snapshot = policy.snapshot()
        serialized = rfc8785.dumps(snapshot).decode("utf-8")
        policy_hash = hashlib.sha256(
            b"HexaHive:RoundPolicy:v1\x00" + serialized.encode("utf-8")
        ).hexdigest()
        if policy_hash != policy.policy_hash:
            raise ValueError("Round policy hash calculation mismatch")
        if governance_event_hash is not None and (
            not isinstance(governance_event_hash, str)
            or len(governance_event_hash) != 64
            or any(character not in "0123456789abcdef" for character in governance_event_hash)
        ):
            raise ValueError("governance_event_hash must be a lowercase SHA-256 hash")
        if governance_event_hash is not None and self.db_path == ":memory:":
            raise ValueError("round policy event application requires persistent journal storage")
        if governance_event_hash is not None and governance_event_time is None:
            raise ValueError("governance_event_time is required with a governance event hash")
        if governance_event_hash is None and governance_event_time is not None:
            raise ValueError("governance_event_time requires a governance event hash")
        if governance_event_time is not None and (
            type(governance_event_time) is not int or governance_event_time < 0
        ):
            raise ValueError("governance_event_time must be a non-negative UTC Unix millisecond timestamp")
        if governance_event_hash is not None and governance_certificate is None:
            raise ValueError("governance certificate is required with a governance event hash")

        authorization = {
            "network_id": policy.network_id, "round_id": policy.round_id,
            "epoch": policy.epoch, "policy_hash": policy_hash,
            "policy_snapshot": snapshot,
        }
        payload_hash = hashlib.sha256(
            b"HexaHive:RoundPolicyBindEvent:v1\x00" + rfc8785.dumps(authorization)
        ).hexdigest()
        certificate_json = None
        if governance_certificate is not None:
            certificate_json = rfc8785.dumps(
                governance_certificate.to_dict()
            ).decode("utf-8")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            if governance_event_hash is not None:
                receipt = conn.execute("""
                    SELECT action,payload_hash,result_json
                    FROM validation_round_policy_event_applications WHERE event_hash=?
                """, (governance_event_hash,)).fetchone()
                if receipt is not None:
                    if receipt["action"] != "ROUND_POLICY_BIND" or receipt["payload_hash"] != payload_hash:
                        raise ValueError("governance event hash conflicts with a different round policy binding")
                    return json.loads(receipt["result_json"])["policy_hash"]

            stored = conn.execute("""
                SELECT epoch, policy_hash, policy_json, governance_certificate_json
                FROM validation_round_policies
                WHERE network_id=? AND round_id=?
            """, (policy.network_id, policy.round_id)).fetchone()
            if stored is not None:
                if (
                    stored["epoch"] != policy.epoch
                    or stored["policy_hash"] != policy_hash
                    or stored["policy_json"] != serialized
                ):
                    raise ValueError("Round policy is immutable once bound to the journal")
                stored_certificate = None
                if stored["governance_certificate_json"] is not None:
                    from .governance import GovernanceCertificate
                    stored_certificate = GovernanceCertificate.from_dict(
                        json.loads(stored["governance_certificate_json"])
                    )
                if governance_event_hash is not None:
                    if (
                        stored_certificate is None
                        or stored_certificate.to_dict() != governance_certificate.to_dict()
                    ):
                        raise ValueError("stored round policy is not bound to this exact governance certificate")
                    self._verify_governance(
                        stored_certificate, authorization,
                        historical_time=governance_event_time,
                    )
                else:
                    self._verify_governance(
                        stored_certificate, authorization,
                        now=stored_certificate.issued_at if stored_certificate is not None else None,
                    )
                if governance_event_hash is not None:
                    result_json = json.dumps(
                        {"policy_hash": policy_hash}, sort_keys=True, separators=(",", ":")
                    )
                    conn.execute("""
                        INSERT INTO validation_round_policy_event_applications
                        (event_hash,action,payload_hash,result_json,applied_at)
                        VALUES(?,?,?,?,?)
                    """, (
                        governance_event_hash, "ROUND_POLICY_BIND", payload_hash,
                        result_json, int(time.time() * 1000),
                    ))
                return policy_hash

            self._verify_governance(
                governance_certificate, authorization,
                historical_time=governance_event_time,
            )
            conn.execute("""
                INSERT INTO validation_round_policies
                    (network_id, round_id, epoch, policy_hash, policy_json,
                     governance_certificate_json)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (
                policy.network_id, policy.round_id, policy.epoch,
                policy_hash, serialized, certificate_json,
            ))
            if governance_event_hash is not None:
                result_json = json.dumps(
                    {"policy_hash": policy_hash}, sort_keys=True, separators=(",", ":")
                )
                conn.execute("""
                    INSERT INTO validation_round_policy_event_applications
                    (event_hash,action,payload_hash,result_json,applied_at)
                    VALUES(?,?,?,?,?)
                """, (
                    governance_event_hash, "ROUND_POLICY_BIND", payload_hash,
                    result_json, int(time.time() * 1000),
                ))
        return policy_hash


    def round_policy(self, network_id: str, round_id: str) -> dict[str, Any] | None:
        """Return the persisted policy snapshot and hash for audit/recovery."""
        with self._connect() as conn:
            row = conn.execute("""
                SELECT epoch, policy_hash, policy_json, created_at
                FROM validation_round_policies
                WHERE network_id=? AND round_id=?
            """, (network_id, round_id)).fetchone()
        if row is None:
            return None
        return {
            "epoch": row["epoch"],
            "policy_hash": row["policy_hash"],
            "snapshot": json.loads(row["policy_json"]),
            "created_at": row["created_at"],
        }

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

    def record(
        self, vote: dict[str, Any], registry, *, expected_network_id: str,
        accepted_at: int | None = None,
    ) -> str:
        """Verify cryptographic evidence and persist its trusted acceptance time."""
        network_id = vote.get("network_id")
        round_id = vote.get("round_id")
        validator_key_id = vote.get("validator_key_id")
        if not all(isinstance(v, str) and v for v in (network_id, round_id, validator_key_id)):
            raise ValueError("vote requires network_id, round_id, and validator_key_id")
        from hexahive.validation import verify_vote
        timestamp = int(time.time() * 1000) if accepted_at is None else accepted_at
        if type(timestamp) is not int or timestamp < 0:
            raise ValueError("accepted_at must be a non-negative UTC Unix millisecond timestamp")
        verify_vote(
            vote, registry, expected_network_id=expected_network_id,
            verification_time=timestamp,
        )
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
                (network_id, round_id, validator_key_id, vote_json, vote_fingerprint, event_type, accepted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (network_id, round_id, validator_key_id, serialized, fingerprint, event_type, timestamp))
        return event_type

    def events(self, network_id: str, round_id: str) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT event_id, validator_key_id, vote_json, event_type, accepted_at, created_at
                FROM validation_vote_events
                WHERE network_id=? AND round_id=? ORDER BY event_id
            """, (network_id, round_id)).fetchall()
        return [{
            "event_id": row["event_id"],
            "validator_key_id": row["validator_key_id"],
            "vote": json.loads(row["vote_json"]),
            "event_type": row["event_type"],
            "accepted_at": row["accepted_at"],
            "created_at": row["created_at"],
        } for row in rows]
