"""Coordinator command dispatch with an authoritative atomic fencing check.

The coordination adapter is the single authority for leadership and command
append. The dispatcher deliberately accepts no second store handle: passing a
different store could split leadership state from command state.
"""
from __future__ import annotations

from typing import Any

from .coordination import CoordinationAdapter, LeaderRecord


class FencedCommandDispatcher:
    """Acquire coordinator authority and append only atomically fenced commands.

    The adapter owns the atomic leader-check plus append boundary. The SQLite
    implementation uses one SQLite transaction; a future distributed adapter
    must implement the same operation inside its consensus-backed authority.
    """

    def __init__(
        self,
        adapter: CoordinationAdapter,
        *,
        group_id: str = "default",
    ) -> None:
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        self.adapter = adapter
        self.group_id = group_id

    def acquire(self, coordinator_id: str) -> LeaderRecord:
        """Acquire the next epoch using the adapter's current observed epoch."""
        current = self.adapter.read_leader(self.group_id)
        return self.adapter.acquire_leadership(
            coordinator_id,
            expected_epoch=current.epoch,
            group_id=self.group_id,
        )

    def renew(self, leader: LeaderRecord) -> None:
        """Renew the active coordinator lease before it expires."""
        if not isinstance(leader, LeaderRecord) or leader.group_id != self.group_id:
            raise ValueError("leader record belongs to a different command group")
        self.adapter.renew_leadership(leader)

    def read_commands(self, *, after_event_id: int = 0, limit: int = 100) -> list[dict[str, Any]]:
        return self.adapter.read_commands(
            self.group_id, after_event_id=after_event_id, limit=limit
        )

    def read_checkpoint(self, consumer_id: str) -> int:
        return self.adapter.read_checkpoint(consumer_id, self.group_id)

    def acknowledge_checkpoint(self, consumer_id: str, event_id: int) -> int:
        return self.adapter.acknowledge_checkpoint(
            consumer_id, event_id, group_id=self.group_id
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
