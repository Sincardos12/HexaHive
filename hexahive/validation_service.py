"""Verified validation orchestration with durable local vote evidence.

This service composes local signature verification, fixed round membership,
equivocation tracking, and a SQLite journal. It is not distributed consensus.
"""
from __future__ import annotations

from typing import Any
import threading
import time

from hexahive.rounds import RoundPolicy, VoteRound
from hexahive.validation import ValidatorRegistry, VoteError, verify_vote
from hexahive.vote_journal import VoteJournal


class ValidationService:
    """Accept verified votes and rebuild provisional round state from the journal."""

    def __init__(
        self,
        policy: RoundPolicy,
        registry: ValidatorRegistry,
        journal: VoteJournal,
        *,
        governance_certificate: object | None = None,
    ) -> None:
        self.policy = policy
        self.registry = registry
        self.journal = journal
        # Bind immutable membership/quorum evidence before replaying any votes.
        self.policy_hash = self.journal.bind_round_policy(
            policy, governance_certificate=governance_certificate
        )
        self.round = VoteRound(policy, registry)
        self._transaction_binding: tuple[str, str, str] | None = None
        # TCP handlers may submit concurrently; serialize journal and round state.
        self._lock = threading.RLock()
        self._replay()

    def _check_policy(self, vote: dict[str, Any], *, verification_time: int | None = None) -> None:
        identity = verify_vote(
            vote,
            self.registry,
            expected_network_id=self.policy.network_id,
            expected_epoch=self.policy.epoch,
            expected_policy_hash=self.policy_hash,
            verification_time=verification_time,
        )
        key_id = vote["validator_key_id"]
        if key_id not in self.policy.eligible_validator_keys:
            raise VoteError("Validator is not a member of this round")
        if vote["round_id"] != self.policy.round_id:
            raise VoteError("Vote belongs to a different round")
        binding = (
            vote["transaction_id"],
            vote["payload_hash"],
            vote["state_version"],
        )
        if self._transaction_binding is not None and binding != self._transaction_binding:
            raise VoteError("Vote conflicts with the transaction binding for this round")

    def submit(self, vote: dict[str, Any]) -> str:
        """Verify, journal, then apply a vote atomically within this process."""
        with self._lock:
            accepted_at = int(time.time() * 1000)
            self._check_policy(vote, verification_time=accepted_at)
            binding = (
                vote["transaction_id"],
                vote["payload_hash"],
                vote["state_version"],
            )
            event_type = self.journal.record(
                vote, self.registry, expected_network_id=self.policy.network_id,
                accepted_at=accepted_at,
            )
            try:
                outcome = self.round.submit(vote, verification_time=accepted_at)
            except Exception as exc:
                # The journal is authoritative. If in-memory application fails after
                # commit, rebuild from durable evidence before returning control.
                try:
                    self._rebuild_from_journal()
                except Exception as replay_exc:
                    raise RuntimeError(
                        "Vote was journaled but in-memory state could not be rebuilt"
                    ) from replay_exc
                raise RuntimeError(
                    "Vote was journaled and round state was rebuilt after apply failure"
                ) from exc
            if self._transaction_binding is None:
                self._transaction_binding = binding
            if event_type == "EQUIVOCATION" and outcome != "EQUIVOCATION":
                raise RuntimeError("Journal and round evaluator disagree on equivocation")
            if event_type == "DUPLICATE" and outcome not in {"DUPLICATE", "RECORDED"}:
                raise RuntimeError("Journal and round evaluator disagree on duplicate vote")
            return event_type

    def result(self):
        with self._lock:
            return self.round.result()

    def _replay(self) -> None:
        """Rebuild the provisional result from cryptographically reverified evidence."""
        self._rebuild_from_journal()

    def _rebuild_from_journal(self) -> None:
        """Reset volatile state and replay the durable, verified journal."""
        self.round = VoteRound(self.policy, self.registry)
        self._transaction_binding = None
        events = self.journal.events(self.policy.network_id, self.policy.round_id)
        for event in events:
            if event["event_type"] == "DUPLICATE":
                continue
            vote = event["vote"]
            accepted_at = event["accepted_at"]
            self._check_policy(vote, verification_time=accepted_at)
            binding = (
                vote["transaction_id"],
                vote["payload_hash"],
                vote["state_version"],
            )
            self.round.submit(vote, verification_time=accepted_at)
            if self._transaction_binding is None:
                self._transaction_binding = binding
