"""Deterministic fault-injection network simulator for HexaUnit vote messages.

This is a single-process event simulation. It models message timing and faults,
not real peer-to-peer networking, distributed storage, or Byzantine consensus.
"""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Any

from hexahive.validation import VoteError
from hexahive.validation_service import ValidationService


@dataclass(order=True)
class _Message:
    deliver_at: int
    sequence: int
    sender: str = field(compare=False)
    vote: dict[str, Any] = field(compare=False)


@dataclass
class Delivery:
    at: int
    sender: str
    outcome: str


class SimulatedVoteNetwork:
    """A deterministic message scheduler with delay, loss, partition, and crash faults."""

    def __init__(self, service: ValidationService, participants: set[str]) -> None:
        if not participants:
            raise ValueError("At least one participant is required")
        self.service = service
        self.participants = frozenset(participants)
        self.active = set(participants)
        self.partitioned: set[str] = set()
        self.coordinator_available = True
        self._queue: list[_Message] = []
        self._sequence = 0
        self.clock = 0
        self.deliveries: list[Delivery] = []

    def crash(self, participant: str) -> None:
        self._require_participant(participant)
        self.active.discard(participant)

    def recover(self, participant: str) -> None:
        self._require_participant(participant)
        self.active.add(participant)

    def partition_from_coordinator(self, participant: str, blocked: bool = True) -> None:
        self._require_participant(participant)
        if blocked:
            self.partitioned.add(participant)
        else:
            self.partitioned.discard(participant)

    def _require_participant(self, participant: str) -> None:
        if participant not in self.participants:
            raise ValueError("Unknown simulated participant")

    def send(
        self,
        sender: str,
        vote: dict[str, Any],
        *,
        delay: int = 0,
        drop: bool = False,
        duplicate_after: int | None = None,
    ) -> int:
        """Queue a signed vote; optional duplicate is a second network delivery."""
        self._require_participant(sender)
        if sender not in self.active:
            raise RuntimeError("Crashed participant cannot send")
        if type(delay) is not int or delay < 0:
            raise ValueError("delay must be a non-negative integer")
        if duplicate_after is not None and (
            type(duplicate_after) is not int or duplicate_after < 0
        ):
            raise ValueError("duplicate_after must be a non-negative integer")
        if drop:
            self.deliveries.append(Delivery(self.clock, sender, "DROPPED_AT_SOURCE"))
            return 0
        self._enqueue(sender, vote, self.clock + delay)
        count = 1
        if duplicate_after is not None:
            self._enqueue(sender, vote, self.clock + delay + duplicate_after)
            count += 1
        return count

    def _enqueue(self, sender: str, vote: dict[str, Any], deliver_at: int) -> None:
        self._sequence += 1
        heapq.heappush(
            self._queue,
            _Message(deliver_at, self._sequence, sender, dict(vote)),
        )

    def run(self, *, until: int | None = None) -> list[Delivery]:
        """Deliver all due messages in deterministic order and return new outcomes."""
        if until is not None and (type(until) is not int or until < self.clock):
            raise ValueError("until must be an integer not earlier than the current clock")
        start = len(self.deliveries)
        deferred: list[_Message] = []
        while self._queue and (until is None or self._queue[0].deliver_at <= until):
            message = heapq.heappop(self._queue)
            self.clock = max(self.clock, message.deliver_at)
            if message.sender in self.partitioned or not self.coordinator_available:
                # Keep undelivered messages queued; a later run can retry after recovery.
                deferred.append(message)
                continue
            try:
                outcome = self.service.submit(message.vote)
            except VoteError as exc:
                outcome = f"REJECTED:{exc}"
            self.deliveries.append(Delivery(self.clock, message.sender, outcome))
        for message in deferred:
            heapq.heappush(self._queue, message)
        if until is not None:
            self.clock = until
        return self.deliveries[start:]

    @property
    def pending_messages(self) -> int:
        return len(self._queue)
