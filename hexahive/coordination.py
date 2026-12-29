"""Coordination adapter boundary for coordinator leadership metadata.

Adapters expose leadership metadata only. They do not establish transaction
consensus or make a separate read/check atomic with an external state write.
Protected writes must still enforce fencing at their authoritative commit
boundary.
"""
from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from typing import Protocol, runtime_checkable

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


class DeterministicFakeCoordinationAdapter:
    """Thread-safe deterministic fake for adapter contract and failure tests.

    This fake is process-local test machinery, not a lease service or cluster.
    """

    def __init__(self) -> None:
        self._lock = RLock()
        self._leaders: dict[str, LeaderRecord] = {}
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
