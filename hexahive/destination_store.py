"""Destination-side fencing for a local SQLite authoritative write store.

A destination installs a coordinator epoch as a barrier. Every write checks
that epoch and coordinator identity in the same transaction as the mutation.
This is a local prototype; each independent destination needs its own barrier.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

from .fencing import StaleEpochError, CommandConflictError


class EpochRegressionError(ValueError):
    """A destination cannot move its accepted fencing epoch backwards."""


class DestinationFenceStore:
    """A minimal authoritative store enforcing fencing at its commit boundary."""

    def __init__(self, db_path: str, *, group_id: str = "default") -> None:
        if db_path == ":memory:":
            raise ValueError("DestinationFenceStore requires a file-backed SQLite database")
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        self.db_path = db_path
        self.group_id = group_id
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS destination_fence (
                    group_id TEXT PRIMARY KEY,
                    current_epoch INTEGER NOT NULL CHECK(current_epoch >= 0),
                    coordinator_id TEXT
                )
            """)
            conn.execute("""
                INSERT OR IGNORE INTO destination_fence
                    (group_id, current_epoch, coordinator_id)
                VALUES (?, 0, NULL)
            """, (group_id,))
            conn.execute("""
                CREATE TABLE IF NOT EXISTS destination_writes (
                    group_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    coordinator_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    PRIMARY KEY(group_id, command_id)
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    @staticmethod
    def _validate_identity(coordinator_id: str, epoch: int) -> None:
        if not isinstance(coordinator_id, str) or not coordinator_id.strip() or len(coordinator_id) > 256:
            raise ValueError("coordinator_id must be a non-empty string of at most 256 characters")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise ValueError("epoch must be a positive integer")

    def current_fence(self) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT current_epoch, coordinator_id FROM destination_fence WHERE group_id=?",
                (self.group_id,),
            ).fetchone()
        return {"epoch": row["current_epoch"], "coordinator_id": row["coordinator_id"]}

    def install_epoch(self, coordinator_id: str, epoch: int) -> None:
        """Atomically install a fencing barrier before the new leader dispatches."""
        self._validate_identity(coordinator_id, epoch)
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT current_epoch, coordinator_id FROM destination_fence WHERE group_id=?",
                (self.group_id,),
            ).fetchone()
            current_epoch = int(row["current_epoch"])
            current_id = row["coordinator_id"]
            if epoch < current_epoch:
                conn.rollback()
                raise EpochRegressionError("cannot install an older fencing epoch")
            if epoch == current_epoch:
                if current_id != coordinator_id:
                    conn.rollback()
                    raise StaleEpochError("epoch is already bound to another coordinator")
                conn.commit()
                return
            conn.execute(
                "UPDATE destination_fence SET current_epoch=?, coordinator_id=? WHERE group_id=?",
                (epoch, coordinator_id, self.group_id),
            )
            conn.commit()

    def write(
        self, coordinator_id: str, epoch: int, command_id: str,
        payload: dict[str, Any],
    ) -> int:
        """Write only if the installed epoch matches, checked atomically."""
        self._validate_identity(coordinator_id, epoch)
        if not isinstance(command_id, str) or not command_id.strip() or len(command_id) > 256:
            raise ValueError("command_id must be a non-empty string of at most 256 characters")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            fence = conn.execute(
                "SELECT current_epoch, coordinator_id FROM destination_fence WHERE group_id=?",
                (self.group_id,),
            ).fetchone()
            if fence["current_epoch"] != epoch or fence["coordinator_id"] != coordinator_id:
                conn.rollback()
                raise StaleEpochError("write rejected by destination fencing barrier")
            existing = conn.execute(
                "SELECT epoch, coordinator_id, payload_json FROM destination_writes "
                "WHERE group_id=? AND command_id=?",
                (self.group_id, command_id),
            ).fetchone()
            if existing is not None:
                if (existing["epoch"] == epoch and existing["coordinator_id"] == coordinator_id
                    and existing["payload_json"] == serialized):
                    conn.commit()
                    return 0
                conn.rollback()
                raise CommandConflictError("command_id was already used for a different write")
            conn.execute(
                "INSERT INTO destination_writes "
                "(group_id, command_id, epoch, coordinator_id, payload_json) VALUES (?, ?, ?, ?, ?)",
                (self.group_id, command_id, epoch, coordinator_id, serialized),
            )
            conn.commit()
            return 1

    def writes(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT command_id, epoch, coordinator_id, payload_json "
                "FROM destination_writes WHERE group_id=? ORDER BY rowid",
                (self.group_id,),
            ).fetchall()
        return [
            {"command_id": r["command_id"], "epoch": r["epoch"],
             "coordinator_id": r["coordinator_id"], "payload": json.loads(r["payload_json"])}
            for r in rows
        ]
