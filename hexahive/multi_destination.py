"""Fail-closed orchestration of epoch barriers across write destinations.

There is no cross-destination atomic transaction. This orchestrator records
per-destination acknowledgements durably and never reports readiness until
every configured destination has installed the requested epoch.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Protocol

from .coordination import LeaderRecord


class FencingDestination(Protocol):
    def install_epoch(self, coordinator_id: str, epoch: int) -> None: ...
    def current_fence(self) -> dict[str, object]: ...


class BarrierIncomplete(RuntimeError):
    def __init__(self, group_id: str, epoch: int, pending: tuple[str, ...]) -> None:
        self.group_id = group_id
        self.epoch = epoch
        self.pending = pending
        super().__init__(
            f"epoch barrier incomplete for group={group_id!r}, epoch={epoch}; "
            f"pending destinations: {', '.join(pending)}"
        )


class MultiDestinationFenceBarrier:
    """Install a leader epoch at every destination before enabling dispatch.

    Destination identifiers and their backing stores must be stable across
    restarts. The journal is operational metadata, not the authority: each
    destination's own atomic install_epoch transaction is authoritative.
    """

    def __init__(
        self,
        journal_path: str,
        destinations: dict[str, FencingDestination],
        *,
        group_id: str = "default",
    ) -> None:
        if journal_path == ":memory:":
            raise ValueError("barrier journal must be file-backed for restart recovery")
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        if not destinations:
            raise ValueError("at least one destination is required")
        if any(not isinstance(k, str) or not k.strip() or len(k) > 256 for k in destinations):
            raise ValueError("destination IDs must be non-empty strings of at most 256 characters")
        self.journal_path = journal_path
        self.destinations = dict(sorted(destinations.items()))
        self.group_id = group_id
        Path(journal_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS barrier_runs (
                    group_id TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    coordinator_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    membership_hash TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY(group_id, epoch)
                )
            """)
            columns = {row["name"] for row in conn.execute("PRAGMA table_info(barrier_runs)")}
            if "membership_hash" not in columns:
                conn.execute("ALTER TABLE barrier_runs ADD COLUMN membership_hash TEXT NOT NULL DEFAULT ''")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS barrier_destinations (
                    group_id TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    destination_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    error TEXT,
                    PRIMARY KEY(group_id, epoch, destination_id),
                    FOREIGN KEY(group_id, epoch)
                        REFERENCES barrier_runs(group_id, epoch)
                )
            """)

    def _membership_hash(self) -> str:
        manifest = json.dumps(sorted(self.destinations), separators=(",", ":"), ensure_ascii=True)
        return hashlib.sha256(manifest.encode("utf-8")).hexdigest()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.journal_path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def install(self, leader: LeaderRecord) -> tuple[str, ...]:
        """Install/retry barriers; return all destination IDs on full success.

        Raises BarrierIncomplete on any destination error. A caller must not
        dispatch commands unless this method returns successfully.
        """
        if not isinstance(leader, LeaderRecord):
            raise ValueError("leader must be a LeaderRecord")
        if leader.group_id != self.group_id:
            raise ValueError("leader belongs to a different barrier group")
        if not isinstance(leader.coordinator_id, str) or not leader.coordinator_id.strip():
            raise ValueError("leader coordinator_id is required")
        if isinstance(leader.epoch, bool) or not isinstance(leader.epoch, int) or leader.epoch < 1:
            raise ValueError("leader epoch must be a positive integer")

        membership_hash = self._membership_hash()
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT coordinator_id, membership_hash FROM barrier_runs WHERE group_id=? AND epoch=?",
                (self.group_id, leader.epoch),
            ).fetchone()
            if row is not None and row["coordinator_id"] != leader.coordinator_id:
                conn.rollback()
                raise ValueError("epoch is already assigned to another coordinator")
            if row is not None and row["membership_hash"] != membership_hash:
                conn.rollback()
                raise ValueError("destination membership changed for this epoch; start a controlled new epoch")
            conn.execute(
                "INSERT OR IGNORE INTO barrier_runs"
                "(group_id, epoch, coordinator_id, status, membership_hash) "
                "VALUES (?, ?, ?, 'PENDING', ?)",
                (self.group_id, leader.epoch, leader.coordinator_id, membership_hash),
            )
            for destination_id in self.destinations:
                conn.execute(
                    "INSERT OR IGNORE INTO barrier_destinations"
                    "(group_id, epoch, destination_id, status) VALUES (?, ?, ?, 'PENDING')",
                    (self.group_id, leader.epoch, destination_id),
                )
            conn.commit()

        pending: list[str] = []
        for destination_id, destination in self.destinations.items():
            with closing(self._connect()) as conn:
                row = conn.execute(
                    "SELECT status FROM barrier_destinations "
                    "WHERE group_id=? AND epoch=? AND destination_id=?",
                    (self.group_id, leader.epoch, destination_id),
                ).fetchone()
            if row["status"] == "INSTALLED":
                continue
            try:
                destination.install_epoch(leader.coordinator_id, leader.epoch)
            except Exception as exc:
                pending.append(destination_id)
                with closing(self._connect()) as conn:
                    conn.execute(
                        "UPDATE barrier_destinations SET status='PENDING', error=? "
                        "WHERE group_id=? AND epoch=? AND destination_id=?",
                        (f"{type(exc).__name__}: {exc}"[:1000], self.group_id, leader.epoch, destination_id),
                    )
                continue
            with closing(self._connect()) as conn:
                conn.execute(
                    "UPDATE barrier_destinations SET status='INSTALLED', error=NULL "
                    "WHERE group_id=? AND epoch=? AND destination_id=?",
                    (self.group_id, leader.epoch, destination_id),
                )

        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT destination_id, status FROM barrier_destinations "
                "WHERE group_id=? AND epoch=? ORDER BY destination_id",
                (self.group_id, leader.epoch),
            ).fetchall()
            pending = [r["destination_id"] for r in rows if r["status"] != "INSTALLED"]
            conn.execute(
                "UPDATE barrier_runs SET status=? WHERE group_id=? AND epoch=?",
                ("COMPLETE" if not pending else "INCOMPLETE", self.group_id, leader.epoch),
            )
        if pending:
            raise BarrierIncomplete(self.group_id, leader.epoch, tuple(pending))
        return tuple(self.destinations.keys())

    def is_ready(self, leader: LeaderRecord) -> bool:
        """True only if every currently configured destination is acknowledged."""
        if not isinstance(leader, LeaderRecord) or leader.group_id != self.group_id:
            return False
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT status, coordinator_id, membership_hash FROM barrier_runs WHERE group_id=? AND epoch=?",
                (self.group_id, leader.epoch),
            ).fetchone()
            if (row is None or row["status"] != "COMPLETE"
                or row["coordinator_id"] != leader.coordinator_id
                or row["membership_hash"] != self._membership_hash()):
                return False
            count = conn.execute(
                "SELECT COUNT(*) FROM barrier_destinations "
                "WHERE group_id=? AND epoch=? AND status='INSTALLED'",
                (self.group_id, leader.epoch),
            ).fetchone()[0]
        if count != len(self.destinations):
            return False
        # The journal is only an acknowledgement record. Re-read each
        # authoritative destination so a delayed old coordinator cannot
        # appear ready after a newer epoch has already fenced it out.
        for destination in self.destinations.values():
            try:
                fence = destination.current_fence()
            except Exception:
                return False
            if (fence.get("epoch") != leader.epoch
                or fence.get("coordinator_id") != leader.coordinator_id):
                return False
        return True

    def status(self, epoch: int) -> dict[str, object]:
        with closing(self._connect()) as conn:
            run = conn.execute(
                "SELECT coordinator_id, status, membership_hash FROM barrier_runs WHERE group_id=? AND epoch=?",
                (self.group_id, epoch),
            ).fetchone()
            rows = conn.execute(
                "SELECT destination_id, status, error FROM barrier_destinations "
                "WHERE group_id=? AND epoch=? ORDER BY destination_id",
                (self.group_id, epoch),
            ).fetchall()
        return {
            "coordinator_id": run["coordinator_id"] if run else None,
            "status": run["status"] if run else "UNKNOWN",
            "membership_hash": run["membership_hash"] if run else None,
            "destinations": [
                {"id": r["destination_id"], "status": r["status"], "error": r["error"]}
                for r in rows
            ],
        }
