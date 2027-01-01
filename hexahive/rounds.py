"""Deterministic local vote-round evaluator; not a distributed consensus protocol."""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
from typing import Any

import rfc8785

from hexahive.validation import ValidatorRegistry, VoteError, verify_vote


@dataclass(frozen=True)
class RoundPolicy:
    network_id: str
    round_id: str
    eligible_validator_keys: frozenset[str]
    quorum: int
    epoch: int = 0

    def __post_init__(self) -> None:
        if not self.network_id or not self.round_id:
            raise ValueError("network_id and round_id are required")
        if type(self.epoch) is not int or self.epoch < 0:
            raise ValueError("epoch must be a non-negative integer")
        if not self.eligible_validator_keys:
            raise ValueError("At least one eligible validator is required")
        if any(not isinstance(key, str) or len(key) != 64 for key in self.eligible_validator_keys):
            raise ValueError("Eligible validator keys must be 64-character key IDs")
        if type(self.quorum) is not int or not 1 <= self.quorum <= len(self.eligible_validator_keys):
            raise ValueError("quorum must be between 1 and eligible membership size")

    def snapshot(self) -> dict[str, Any]:
        """Return the immutable, deterministic policy snapshot for this round."""
        return {
            "schema_version": 1,
            "network_id": self.network_id,
            "round_id": self.round_id,
            "epoch": self.epoch,
            "eligible_validator_keys": sorted(self.eligible_validator_keys),
            "quorum": self.quorum,
        }

    @property
    def policy_hash(self) -> str:
        """SHA-256 of the RFC 8785 canonical round-policy snapshot."""
        return hashlib.sha256(
            b"HexaHive:RoundPolicy:v1\x00" + rfc8785.dumps(self.snapshot())
        ).hexdigest()


@dataclass
class RoundResult:
    status: str
    accepted: int
    rejected: int
    abstained: int
    missing: int
    equivocated: tuple[str, ...] = ()
    reason: str = ""


@dataclass
class VoteRound:
    policy: RoundPolicy
    registry: ValidatorRegistry
    _votes: dict[str, dict[str, Any]] = field(default_factory=dict)
    _equivocated: set[str] = field(default_factory=set)
    _transaction_binding: tuple[str, str, str] | None = None

    def submit(self, vote: dict[str, Any], *, verification_time: int | None = None) -> str:
        """Store one verified vote. Exact retry is idempotent; conflicting retry is equivocation."""
        verify_vote(
            vote,
            self.registry,
            expected_network_id=self.policy.network_id,
            expected_epoch=self.policy.epoch,
            expected_policy_hash=self.policy.policy_hash,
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

        previous = self._votes.get(key_id)
        if previous is None:
            self._votes[key_id] = dict(vote)
            if self._transaction_binding is None:
                self._transaction_binding = binding
            return "RECORDED"
        if previous == vote:
            return "DUPLICATE"
        self._equivocated.add(key_id)
        return "EQUIVOCATION"

    def result(self) -> RoundResult:
        """Evaluate only the explicit quorum threshold; no finality claim is made."""
        valid_votes = {
            key: vote for key, vote in self._votes.items()
            if key not in self._equivocated
        }
        accepted = sum(v["decision"] == "ACCEPT" for v in valid_votes.values())
        rejected = sum(v["decision"] == "REJECT" for v in valid_votes.values())
        abstained = sum(v["decision"] == "ABSTAIN" for v in valid_votes.values())
        missing = len(self.policy.eligible_validator_keys) - len(self._votes)
        if self._equivocated:
            status = "CONFLICT"
            reason = "Equivocation detected; affected votes excluded pending review"
        elif accepted >= self.policy.quorum:
            status = "QUORUM_ACCEPT"
            reason = "Explicit accept threshold reached; this is not global finality"
        elif rejected >= self.policy.quorum:
            status = "QUORUM_REJECT"
            reason = "Explicit reject threshold reached"
        elif len(self._votes) == len(self.policy.eligible_validator_keys):
            status = "NO_QUORUM"
            reason = "All eligible votes received but no decision threshold reached"
        else:
            status = "PENDING"
            reason = "Insufficient evidence for a decision"
        return RoundResult(
            status=status,
            accepted=accepted,
            rejected=rejected,
            abstained=abstained,
            missing=missing,
            equivocated=tuple(sorted(self._equivocated)),
            reason=reason,
        )
