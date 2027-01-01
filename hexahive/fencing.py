"""Local SQLite fencing prototype for coordinator write authority.

This provides an atomic epoch check at the same SQLite transaction boundary as
protected writes. It is a single-database, single-host prototype, not a lease
service, leader-election protocol, distributed consensus, or HA deployment.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any


class FencingError(RuntimeError):
    """Base error for coordinator fencing failures."""


class StaleEpochError(FencingError):
    """The coordinator epoch or identity is no longer current."""


class EpochConflictError(FencingError):
    """The expected epoch changed before leadership could be claimed."""


class CommandConflictError(FencingError):
    """An idempotency key was reused for a different command."""


class CoordinatorFenceStore:
    """Atomic local epoch claims and fenced command journal.

    A new leader must present the epoch it observed. Concurrent claimants using
    the same expected epoch cannot both win. Every protected command checks both
    epoch and coordinator identity inside the same BEGIN IMMEDIATE transaction
    that appends the command record.
    """

    def __init__(self, db_path: str) -> None:
        if db_path == ":memory:":
            raise ValueError(
                "CoordinatorFenceStore requires a file-backed SQLite database; "
                "independent connections cannot share a plain :memory: database"
            )
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS coordinator_fence (
                    group_id TEXT PRIMARY KEY,
                    current_epoch INTEGER NOT NULL CHECK(current_epoch >= 0),
                    coordinator_id TEXT
                )
            """)
            conn.execute("""
                INSERT OR IGNORE INTO coordinator_fence
                    (group_id, current_epoch, coordinator_id)
                VALUES ('default', 0, NULL)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS command_checkpoints (
                    group_id TEXT NOT NULL,
                    consumer_id TEXT NOT NULL,
                    last_event_id INTEGER NOT NULL CHECK(last_event_id >= 0),
                    updated_at TEXT NOT NULL DEFAULT
                        (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    PRIMARY KEY(group_id, consumer_id)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS fenced_commands (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_id TEXT NOT NULL,
                    epoch INTEGER NOT NULL,
                    coordinator_id TEXT NOT NULL,
                    command_id TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT
                        (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    UNIQUE(group_id, command_id)
                )
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        return conn

    @staticmethod
    def _validate_id(value: str, field: str, max_length: int = 256) -> None:
        """Validate identifiers before they are used in persistent keys."""
        if not isinstance(value, str) or not value.strip() or len(value) > max_length:
            raise ValueError(
                f"{field} must be a non-empty string of at most {max_length} characters"
            )

    def current(self, group_id: str = "default") -> dict[str, Any]:
        self._validate_id(group_id, "group_id", 128)
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT current_epoch, coordinator_id FROM coordinator_fence WHERE group_id=?",
                (group_id,),
            ).fetchone()
        if row is None:
            return {"epoch": 0, "coordinator_id": None}
        return {"epoch": row["current_epoch"], "coordinator_id": row["coordinator_id"]}

    def claim(
        self, coordinator_id: str, *, expected_epoch: int, group_id: str = "default"
    ) -> int:
        self._validate_id(coordinator_id, "coordinator_id")
        self._validate_id(group_id, "group_id", 128)
        if isinstance(expected_epoch, bool) or not isinstance(expected_epoch, int) or expected_epoch < 0:
            raise ValueError("expected_epoch must be a non-negative integer")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                "INSERT OR IGNORE INTO coordinator_fence "
                "(group_id, current_epoch, coordinator_id) VALUES (?, 0, NULL)",
                (group_id,),
            )
            row = conn.execute(
                "SELECT current_epoch FROM coordinator_fence WHERE group_id=?",
                (group_id,),
            ).fetchone()
            if row["current_epoch"] != expected_epoch:
                conn.rollback()
                raise EpochConflictError(
                    f"Expected epoch {expected_epoch}, current epoch is {row['current_epoch']}"
                )
            new_epoch = expected_epoch + 1
            conn.execute(
                "UPDATE coordinator_fence SET current_epoch=?, coordinator_id=? WHERE group_id=?",
                (new_epoch, coordinator_id, group_id),
            )
            conn.commit()
            return new_epoch

    def append_command(
        self,
        coordinator_id: str,
        epoch: int,
        command_id: str,
        payload: dict[str, Any],
        *,
        group_id: str = "default",
    ) -> int:
        self._validate_id(coordinator_id, "coordinator_id")
        self._validate_id(command_id, "command_id")
        self._validate_id(group_id, "group_id", 128)
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise ValueError("epoch must be a positive integer")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        serialized = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
            allow_nan=False,
        )
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT current_epoch, coordinator_id FROM coordinator_fence WHERE group_id=?",
                (group_id,),
            ).fetchone()
            if row is None or row["current_epoch"] != epoch or row["coordinator_id"] != coordinator_id:
                conn.rollback()
                raise StaleEpochError("Coordinator identity or fencing epoch is not current")
            existing = conn.execute(
                "SELECT event_id, epoch, coordinator_id, payload_json FROM fenced_commands "
                "WHERE group_id=? AND command_id=?",
                (group_id, command_id),
            ).fetchone()
            if existing is not None:
                if (
                    existing["epoch"] == epoch
                    and existing["coordinator_id"] == coordinator_id
                    and existing["payload_json"] == serialized
                ):
                    conn.commit()
                    return existing["event_id"]
                conn.rollback()
                raise CommandConflictError("command_id was already used for a different command")
            cursor = conn.execute(
                "INSERT INTO fenced_commands "
                "(group_id, epoch, coordinator_id, command_id, payload_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (group_id, epoch, coordinator_id, command_id, serialized),
            )
            event_id = cursor.lastrowid
            conn.commit()
            return int(event_id)

    def checkpoint(self, consumer_id: str, group_id: str = "default") -> int:
        """Return the last acknowledged event for a consumer, or zero."""
        self._validate_id(consumer_id, "consumer_id")
        self._validate_id(group_id, "group_id", 128)
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT last_event_id FROM command_checkpoints WHERE group_id=? AND consumer_id=?",
                (group_id, consumer_id),
            ).fetchone()
        return 0 if row is None else int(row["last_event_id"])

    def acknowledge(
        self, consumer_id: str, event_id: int, *, group_id: str = "default"
    ) -> int:
        """Persist a monotonic consumer checkpoint after successful handling."""
        self._validate_id(consumer_id, "consumer_id")
        self._validate_id(group_id, "group_id", 128)
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1:
            raise ValueError("event_id must be a positive integer")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            event = conn.execute(
                "SELECT 1 FROM fenced_commands WHERE group_id=? AND event_id=?",
                (group_id, event_id),
            ).fetchone()
            if event is None:
                conn.rollback()
                raise ValueError("event_id does not exist in this command group")
            conn.execute(
                "INSERT INTO command_checkpoints (group_id, consumer_id, last_event_id) "
                "VALUES (?, ?, ?) ON CONFLICT(group_id, consumer_id) DO UPDATE SET "
                "last_event_id=MAX(command_checkpoints.last_event_id, excluded.last_event_id), "
                "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now')",
                (group_id, consumer_id, event_id),
            )
            row = conn.execute(
                "SELECT last_event_id FROM command_checkpoints WHERE group_id=? AND consumer_id=?",
                (group_id, consumer_id),
            ).fetchone()
            conn.commit()
        return int(row["last_event_id"])

    def commands(
        self,
        group_id: str = "default",
        *,
        after_event_id: int = 0,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Read a stable, ordered page from the durable command journal.

        Consumers resume by passing the last successfully handled event_id.
        Handling external side effects is at-least-once and must be idempotent.
        """
        self._validate_id(group_id, "group_id", 128)
        if isinstance(after_event_id, bool) or not isinstance(after_event_id, int) or after_event_id < 0:
            raise ValueError("after_event_id must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT event_id, epoch, coordinator_id, command_id, payload_json, created_at "
                "FROM fenced_commands WHERE group_id=? AND event_id>? ORDER BY event_id LIMIT ?",
                (group_id, after_event_id, limit),
            ).fetchall()
        return [
            {
                "event_id": row["event_id"],
                "epoch": row["epoch"],
                "coordinator_id": row["coordinator_id"],
                "command_id": row["command_id"],
                "payload": json.loads(row["payload_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]
