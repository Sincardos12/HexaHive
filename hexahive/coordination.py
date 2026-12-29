"""Coordination adapter boundary for coordinator leadership metadata.

Adapters expose leadership metadata only. They do not establish transaction
consensus or make a separate read/check atomic with an external state write.
Protected writes must still enforce fencing at their authoritative commit
boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from typing import Any, Protocol, runtime_checkable

from .fencing import (
    CoordinatorFenceStore,
    EpochConflictError,
    StaleEpochError,
)


class CoordinationUnavailable(RuntimeError):
    """The coordination authority cannot safely answer a request."""


@dataclass(frozen=True)
class LeaderRecord:
    group_id: str
    coordinator_id: str | None
    epoch: int
    lease_id: int | None = None


@runtime_checkable
class CoordinationAdapter(Protocol):
    """Minimal interface required by coordinator orchestration."""

    def read_leader(self, group_id: str = "default") -> LeaderRecord:
        """Return the authoritative leader record or fail closed."""

    def acquire_leadership(
        self, coordinator_id: str, *, expected_epoch: int,
        group_id: str = "default",
    ) -> LeaderRecord:
        """Atomically acquire leadership using compare-and-set semantics."""

    def assert_leader(self, record: LeaderRecord) -> None:
        """Reject unavailable, stale, or mismatched leadership metadata."""

    def renew_leadership(self, record: LeaderRecord) -> None:
        """Renew the active leader lease or fail closed."""

    def read_commands(
        self, group_id: str = "default", *, after_event_id: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Read a bounded, ordered page after the durable revision cursor."""

    def read_checkpoint(self, consumer_id: str, group_id: str = "default") -> int:
        """Read the last acknowledged command revision for a consumer."""

    def acknowledge_checkpoint(
        self, consumer_id: str, event_id: int, *, group_id: str = "default"
    ) -> int:
        """Advance a consumer checkpoint monotonically after successful handling."""

    def append_if_leader(
        self, record: LeaderRecord, command_id: str, payload: dict[str, Any]
    ) -> int:
        """Atomically verify leadership and append a command at this authority."""


class SQLiteCoordinationAdapter:
    """Adapter over the existing single-host SQLite fencing prototype.

    This is suitable for local integration tests only. It is not a distributed
    coordination service and assert_leader() is not an atomic write fence.
    """

    def __init__(self, store: CoordinatorFenceStore) -> None:
        self._store = store

    def read_leader(self, group_id: str = "default") -> LeaderRecord:
        current = self._store.current(group_id)
        return LeaderRecord(group_id, current["coordinator_id"], current["epoch"])

    def acquire_leadership(
        self, coordinator_id: str, *, expected_epoch: int,
        group_id: str = "default",
    ) -> LeaderRecord:
        epoch = self._store.claim(
            coordinator_id, expected_epoch=expected_epoch, group_id=group_id
        )
        return LeaderRecord(group_id, coordinator_id, epoch)

    def assert_leader(self, record: LeaderRecord) -> None:
        current = self.read_leader(record.group_id)
        if current != record:
            raise StaleEpochError("Leadership record is no longer current")

    def renew_leadership(self, record: LeaderRecord) -> None:
        # The local SQLite prototype has no time-based lease; it can only
        # confirm that the same fencing record remains current.
        self.assert_leader(record)

    def read_commands(
        self, group_id: str = "default", *, after_event_id: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        return self._store.commands(group_id, after_event_id=after_event_id, limit=limit)

    def read_checkpoint(self, consumer_id: str, group_id: str = "default") -> int:
        return self._store.checkpoint(consumer_id, group_id)

    def acknowledge_checkpoint(
        self, consumer_id: str, event_id: int, *, group_id: str = "default"
    ) -> int:
        return self._store.acknowledge(consumer_id, event_id, group_id=group_id)

    def append_if_leader(
        self, record: LeaderRecord, command_id: str, payload: dict[str, Any]
    ) -> int:
        if not isinstance(record, LeaderRecord):
            raise ValueError("record must be a LeaderRecord")
        if record.coordinator_id is None:
            raise StaleEpochError("A coordinator identity is required")
        return self._store.append_command(
            record.coordinator_id, record.epoch, command_id, payload,
            group_id=record.group_id,
        )


class DeterministicFakeCoordinationAdapter:
    """Thread-safe deterministic fake for adapter contract and failure tests.

    This fake is process-local test machinery, not a lease service or cluster.
    """

    def __init__(self) -> None:
        self._lock = RLock()
        self._leaders: dict[str, LeaderRecord] = {}
        self._commands: dict[tuple[str, str], tuple[str, int, str, int]] = {}
        self._checkpoints: dict[tuple[str, str], int] = {}
        self._next_event_id = 1
        self.available = True

    def _ensure_available(self) -> None:
        if not self.available:
            raise CoordinationUnavailable("Coordination authority unavailable")

    def read_leader(self, group_id: str = "default") -> LeaderRecord:
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        with self._lock:
            self._ensure_available()
            return self._leaders.get(group_id, LeaderRecord(group_id, None, 0))

    def acquire_leadership(
        self, coordinator_id: str, *, expected_epoch: int,
        group_id: str = "default",
    ) -> LeaderRecord:
        if not isinstance(coordinator_id, str) or not coordinator_id.strip() or len(coordinator_id) > 256:
            raise ValueError("coordinator_id must be a non-empty string of at most 256 characters")
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        if isinstance(expected_epoch, bool) or not isinstance(expected_epoch, int) or expected_epoch < 0:
            raise ValueError("expected_epoch must be a non-negative integer")
        with self._lock:
            self._ensure_available()
            current = self._leaders.get(group_id, LeaderRecord(group_id, None, 0))
            if current.epoch != expected_epoch:
                raise EpochConflictError(
                    f"Expected epoch {expected_epoch}, current epoch is {current.epoch}"
                )
            record = LeaderRecord(group_id, coordinator_id, expected_epoch + 1)
            self._leaders[group_id] = record
            return record

    def assert_leader(self, record: LeaderRecord) -> None:
        if not isinstance(record, LeaderRecord):
            raise ValueError("record must be a LeaderRecord")
        with self._lock:
            self._ensure_available()
            current = self._leaders.get(
                record.group_id, LeaderRecord(record.group_id, None, 0)
            )
            if current != record:
                raise StaleEpochError("Leadership record is no longer current")

    def renew_leadership(self, record: LeaderRecord) -> None:
        self.assert_leader(record)

    def read_commands(
        self, group_id: str = "default", *, after_event_id: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        import json

        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        if isinstance(after_event_id, bool) or not isinstance(after_event_id, int) or after_event_id < 0:
            raise ValueError("after_event_id must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        with self._lock:
            self._ensure_available()
            rows = []
            for (stored_group, command_id), (serialized, event_id, coordinator_id, epoch) in self._commands.items():
                if stored_group == group_id and event_id > after_event_id:
                    rows.append({
                        "event_id": event_id,
                        "epoch": epoch,
                        "coordinator_id": coordinator_id,
                        "command_id": command_id,
                        "payload": json.loads(serialized),
                    })
            return sorted(rows, key=lambda row: row["event_id"])[:limit]

    def read_checkpoint(self, consumer_id: str, group_id: str = "default") -> int:
        if not isinstance(consumer_id, str) or not consumer_id.strip() or len(consumer_id) > 256:
            raise ValueError("consumer_id must be a non-empty string of at most 256 characters")
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        with self._lock:
            self._ensure_available()
            return self._checkpoints.get((group_id, consumer_id), 0)

    def acknowledge_checkpoint(
        self, consumer_id: str, event_id: int, *, group_id: str = "default"
    ) -> int:
        if not isinstance(consumer_id, str) or not consumer_id.strip() or len(consumer_id) > 256:
            raise ValueError("consumer_id must be a non-empty string of at most 256 characters")
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1:
            raise ValueError("event_id must be a positive integer")
        with self._lock:
            self._ensure_available()
            exists = any(
                stored_group == group_id and stored_event == event_id
                for (stored_group, _), (_, stored_event, _, _) in self._commands.items()
            )
            if not exists:
                raise ValueError("event_id does not exist in this command group")
            key = (group_id, consumer_id)
            self._checkpoints[key] = max(self._checkpoints.get(key, 0), event_id)
            return self._checkpoints[key]

    def append_if_leader(
        self, record: LeaderRecord, command_id: str, payload: dict[str, Any]
    ) -> int:
        import json

        if not isinstance(record, LeaderRecord) or record.coordinator_id is None:
            raise ValueError("record must identify a coordinator")
        if not isinstance(command_id, str) or not command_id.strip() or len(command_id) > 256:
            raise ValueError("command_id must be a non-empty string of at most 256 characters")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        serialized = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        with self._lock:
            self._ensure_available()
            current = self._leaders.get(record.group_id, LeaderRecord(record.group_id, None, 0))
            if current != record:
                raise StaleEpochError("Coordinator identity or fencing epoch is not current")
            key = (record.group_id, command_id)
            existing = self._commands.get(key)
            if existing is not None:
                old_payload, old_event_id, old_coordinator, old_epoch = existing
                if (
                    old_payload != serialized
                    or old_coordinator != record.coordinator_id
                    or old_epoch != record.epoch
                ):
                    from .fencing import CommandConflictError
                    raise CommandConflictError("command_id was already used for a different command")
                return old_event_id
            event_id = self._next_event_id
            self._next_event_id += 1
            self._commands[key] = (serialized, event_id, record.coordinator_id, record.epoch)
            return event_id
