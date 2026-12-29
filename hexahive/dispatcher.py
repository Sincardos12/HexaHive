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

    The adapter owns the atomic leader-check plus append boundary. The SQLite
    implementation uses one SQLite transaction; a future distributed adapter
    must implement the same operation inside its consensus-backed authority.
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
        # This is one adapter operation, not a read/assert followed by a
        # separate append. Production adapters must make the check and append
        # linearizable within the same authoritative consensus state machine.
        return self.adapter.append_if_leader(leader, command_id, payload)
