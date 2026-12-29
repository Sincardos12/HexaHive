"""Coordinator command dispatch with an authoritative atomic fencing check.

The adapter supplies leadership metadata; CoordinatorFenceStore remains the
authoritative local commit boundary and atomically checks epoch + identity
while appending each command.
"""
from __future__ import annotations

from typing import Any

from .coordination import CoordinationAdapter, LeaderRecord
from .fencing import CoordinatorFenceStore


class FencedCommandDispatcher:
    """Acquire coordinator authority and append only atomically fenced commands.

    This composes the adapter contract with the local SQLite fence journal.
    It is not distributed HA: the adapter and authoritative store must share
    a coherent authority model. In this prototype SQLiteCoordinationAdapter
    uses the same CoordinatorFenceStore instance/database for both operations.
    """

    def __init__(
        self,
        adapter: CoordinationAdapter,
        store: CoordinatorFenceStore,
        *,
        group_id: str = "default",
    ) -> None:
        store._validate_id(group_id, "group_id", 128)
        self.adapter = adapter
        self.store = store
        self.group_id = group_id

    def acquire(self, coordinator_id: str) -> LeaderRecord:
        """Acquire the next epoch using the adapter's current observed epoch."""
        current = self.adapter.read_leader(self.group_id)
        return self.adapter.acquire_leadership(
            coordinator_id,
            expected_epoch=current.epoch,
            group_id=self.group_id,
        )

    def dispatch(
        self,
        leader: LeaderRecord,
        command_id: str,
        payload: dict[str, Any],
    ) -> int:
        """Append a command; final authority check occurs inside the store txn."""
        if not isinstance(leader, LeaderRecord) or leader.group_id != self.group_id:
            raise ValueError("leader record belongs to a different command group")
        # Advisory early rejection only. Safety comes from append_command's
        # epoch + coordinator check in the same transaction as the insert.
        self.adapter.assert_leader(leader)
        return self.store.append_command(
            leader.coordinator_id or "",
            leader.epoch,
            command_id,
            payload,
            group_id=self.group_id,
        )
