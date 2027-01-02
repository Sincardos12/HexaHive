"""Durable local inbox for governance-certified event application.

The event log remains the verified source of ordered events. This inbox provides
recoverable at-least-once handler dispatch; handlers MUST be idempotent by
event.event_hash because a crash can occur after a handler's side effect and
before the inbox records APPLIED. It is not a distributed processor.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

import rfc8785

from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.governance import (
    GovernanceAuthority,
    GovernanceError,
    GovernanceEvent,
    GovernanceEventLog,
)

Handler = Callable[..., None]
_VALIDATOR_FENCED_ACTIONS = {
    "VALIDATOR_REGISTER", "VALIDATOR_REVOKE",
    "VALIDATOR_ROTATE", "VALIDATOR_ROLE_CHANGE",
}
_EVENT_ID_DOMAIN = b"HexaHive:GovernanceInboxEvent:v1\x00"


class GovernanceEventProcessor:
    """Persist events locally and dispatch registered handlers at least once."""

    def __init__(
        self,
        db_path: str,
        event_log: GovernanceEventLog,
        authority: GovernanceAuthority,
        handlers: dict[str, Handler] | None = None,
        *,
        claim_lease_ms: int = 30000,
    ) -> None:
        if not isinstance(db_path, str) or not db_path or db_path == ":memory:":
            raise ValueError("a persistent SQLite db_path is required")
        if not isinstance(event_log, GovernanceEventLog):
            raise TypeError("event_log must be a GovernanceEventLog")
        if not isinstance(authority, GovernanceAuthority):
            raise TypeError("authority must be a GovernanceAuthority")
        if handlers is not None and (
            not isinstance(handlers, dict)
            or any(not isinstance(key, str) or not key or not callable(value)
                   for key, value in handlers.items())
        ):
            raise ValueError("handlers must map non-empty action names to callables")
        self.db_path = db_path
        self.event_log = event_log
        self.authority = authority
        if type(claim_lease_ms) is not int or claim_lease_ms < 300:
            raise ValueError("claim_lease_ms must be an integer of at least 300")
        self.handlers = dict(handlers or {})
        self.worker_id = uuid.uuid4().hex
        self.claim_lease_ms = claim_lease_ms
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_event_inbox (
                    event_id TEXT PRIMARY KEY,
                    network_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    event_hash TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN (
                        'RECEIVED','APPLYING','APPLIED',
                        'FAILED_RETRYABLE','FAILED_PERMANENT'
                    )),
                    attempts INTEGER NOT NULL DEFAULT 0,
                    last_error TEXT,
                    received_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    worker_id TEXT,
                    claim_generation INTEGER NOT NULL DEFAULT 0,
                    lease_expires_at INTEGER,
                    UNIQUE(network_id, sequence),
                    UNIQUE(network_id, event_hash)
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS governance_event_inbox_pending
                ON governance_event_inbox(network_id, status, sequence)
            """)
            # Never steal APPLYING rows during construction: another processor may
            # still own a live handler. Expired claims are reclaimed atomically.
            columns = {row["name"] for row in conn.execute(
                "PRAGMA table_info(governance_event_inbox)").fetchall()}
            if "worker_id" not in columns:
                conn.execute("ALTER TABLE governance_event_inbox ADD COLUMN worker_id TEXT")
            if "claim_generation" not in columns:
                conn.execute("ALTER TABLE governance_event_inbox ADD COLUMN claim_generation INTEGER NOT NULL DEFAULT 0")
            if "lease_expires_at" not in columns:
                conn.execute("ALTER TABLE governance_event_inbox ADD COLUMN lease_expires_at INTEGER")

    @staticmethod
    def _now_ms() -> int:
        return int(time.time() * 1000)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def event_id(event: GovernanceEvent) -> str:
        material = rfc8785.dumps({
            "network_id": event.network_id,
            "sequence": event.sequence,
            "event_hash": event.event_hash,
        })
        return hashlib.sha256(_EVENT_ID_DOMAIN + material).hexdigest()

    def ingest(self, event: GovernanceEvent) -> str:
        """Verify and append to the source log, then durably enqueue the event.

        If the process stops between the source-log append and inbox insert,
        sync_from_log() reconstructs the missing inbox row on restart.
        """
        self.event_log.append(event, self.authority)
        serialized = rfc8785.dumps(event.to_dict()).decode("utf-8")
        identifier = self.event_id(event)
        now = self._now_ms()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("""
                SELECT event_id,event_hash,event_json FROM governance_event_inbox
                WHERE network_id=? AND sequence=?
            """, (event.network_id, event.sequence)).fetchone()
            if existing is not None:
                if existing["event_hash"] != event.event_hash or existing["event_json"] != serialized:
                    raise GovernanceError("conflicting event already occupies this inbox sequence")
                return existing["event_id"]
            conn.execute("""
                INSERT INTO governance_event_inbox
                (event_id,network_id,sequence,event_hash,event_json,status,received_at,updated_at)
                VALUES(?,?,?,?,?,'RECEIVED',?,?)
            """, (
                identifier, event.network_id, event.sequence, event.event_hash,
                serialized, now, now,
            ))
        return identifier

    def sync_from_log(self, network_id: str, *, batch_size: int = 1000) -> int:
        """Reconcile the inbox from the already verified append-only event log."""
        if not isinstance(network_id, str) or not network_id:
            raise ValueError("network_id is required")
        if type(batch_size) is not int or not 1 <= batch_size <= 10000:
            raise ValueError("batch_size must be between 1 and 10000")
        inserted = 0
        after = 0
        while True:
            batch = self.event_log.events(network_id, after_sequence=after, limit=batch_size)
            if not batch:
                break
            for event in batch:
                before = self.status(event.network_id, event.sequence)
                self.ingest(event)
                if before is None:
                    inserted += 1
                after = event.sequence
            if len(batch) < batch_size:
                break
        return inserted

    @staticmethod
    def _failure_status(exc: Exception) -> str:
        """Classify permanent domain/data conflicts separately from transient failures."""
        if isinstance(exc, sqlite3.OperationalError):
            code = getattr(exc, "sqlite_errorcode", None)
            if code is not None and (code & 0xFF) in (
                sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED,
            ):
                return "FAILED_RETRYABLE"
            message = str(exc).lower()
            if "database is locked" in message or "database is busy" in message:
                return "FAILED_RETRYABLE"
            return "FAILED_PERMANENT"
        if isinstance(exc, (ValueError, TypeError, sqlite3.DatabaseError)):
            return "FAILED_PERMANENT"
        return "FAILED_RETRYABLE"

    def _renew_claim(self, event_id: str, generation: int) -> bool:
        """Extend only a still-live claim owned by this processor generation."""
        now = self._now_ms()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute("""
                UPDATE governance_event_inbox
                SET lease_expires_at=?, updated_at=?
                WHERE event_id=? AND status='APPLYING' AND worker_id=?
                  AND claim_generation=? AND lease_expires_at>?
            """, (now + self.claim_lease_ms, now, event_id,
                  self.worker_id, generation, now))
        return cursor.rowcount == 1

    def _finish(
        self, event_id: str, status: str, error: str | None, generation: int,
    ) -> bool:
        """Finish only while this exact, unexpired fencing generation owns the event."""
        now = self._now_ms()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            cursor = conn.execute("""
                UPDATE governance_event_inbox
                SET status=?, last_error=?, updated_at=?,
                    worker_id=NULL, lease_expires_at=NULL
                WHERE event_id=? AND status='APPLYING' AND worker_id=?
                  AND claim_generation=? AND lease_expires_at>?
            """, (status, error, now, event_id, self.worker_id, generation, now))
        return cursor.rowcount == 1

    def process_next(self, network_id: str) -> dict[str, Any] | None:
        """Dispatch the earliest pending event under an atomic leased claim."""
        if not isinstance(network_id, str) or not network_id:
            raise ValueError("network_id is required")
        now = self._now_ms()
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("""
                SELECT * FROM governance_event_inbox
                WHERE network_id=? AND (
                    status IN ('RECEIVED','FAILED_RETRYABLE')
                    OR (status='APPLYING' AND
                        (lease_expires_at IS NULL OR lease_expires_at<=?))
                )
                ORDER BY sequence LIMIT 1
            """, (network_id, now)).fetchone()
            if row is None:
                return None
            generation = int(row["claim_generation"]) + 1
            cursor = conn.execute("""
                UPDATE governance_event_inbox
                SET status='APPLYING', attempts=attempts+1, last_error=NULL,
                    worker_id=?, claim_generation=?, lease_expires_at=?, updated_at=?
                WHERE event_id=? AND (
                    status IN ('RECEIVED','FAILED_RETRYABLE')
                    OR (status='APPLYING' AND
                        (lease_expires_at IS NULL OR lease_expires_at<=?))
                )
            """, (self.worker_id, generation, now + self.claim_lease_ms, now,
                  row["event_id"], now))
            if cursor.rowcount != 1:
                return None
            event_data = json.loads(row["event_json"])
            event_id = row["event_id"]
            action = event_data["action"]

        handler = self.handlers.get(action)
        heartbeat_stop = threading.Event()

        def heartbeat() -> None:
            interval = max(0.1, self.claim_lease_ms / 3000)
            while not heartbeat_stop.wait(interval):
                if not self._renew_claim(event_id, generation):
                    return

        heartbeat_thread = threading.Thread(
            target=heartbeat, name=f"governance-claim-{event_id[:8]}", daemon=True,
        )
        heartbeat_thread.start()
        try:
            if handler is None:
                self._finish(
                    event_id, "FAILED_PERMANENT",
                    f"no handler registered for action {action}", generation,
                )
            else:
                try:
                    event = GovernanceEvent.from_dict(event_data)
                    if action in _VALIDATOR_FENCED_ACTIONS:
                        context = GovernanceExecutionContext.from_event(
                            event, worker_id=self.worker_id,
                            claim_generation=generation,
                        )
                        registry = self.authority.registry
                        registry.install_execution_fence(context)
                        registry.validate_execution_fence(context)
                        handler(event, context)
                    else:
                        handler(event)
                except Exception as exc:
                    self._finish(
                        event_id, self._failure_status(exc),
                        f"{type(exc).__name__}: {exc}", generation,
                    )
                else:
                    self._finish(event_id, "APPLIED", None, generation)
        finally:
            heartbeat_stop.set()
            heartbeat_thread.join(timeout=max(1.0, self.claim_lease_ms / 1000))

        # A stale worker can observe the newer owner's state but cannot overwrite it.
        return self.get(event_id)

    def get(self, event_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM governance_event_inbox WHERE event_id=?", (event_id,)
            ).fetchone()
        return None if row is None else dict(row)

    def status(self, network_id: str, sequence: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("""
                SELECT * FROM governance_event_inbox
                WHERE network_id=? AND sequence=?
            """, (network_id, sequence)).fetchone()
        return None if row is None else dict(row)
