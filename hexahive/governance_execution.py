"""Immutable execution metadata for fenced governance inbox handlers.

Worker ownership is deliberately kept separate from signed GovernanceEvent data.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any

import rfc8785


_HEX_64 = re.compile(r"^[0-9a-f]{64}$")


def canonical_governance_payload_hash(payload: dict[str, Any]) -> str:
    """Return the SHA-256 hash of an RFC 8785 canonical governance payload."""
    if not isinstance(payload, dict):
        raise TypeError("governance payload must be a dictionary")
    try:
        canonical = rfc8785.dumps(payload)
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise ValueError("governance payload cannot be canonically serialized") from exc
    return hashlib.sha256(canonical).hexdigest()


@dataclass(frozen=True, slots=True)
class GovernanceExecutionContext:
    """Immutable destination-fencing identity for one claimed governance event."""

    network_id: str
    event_hash: str
    worker_id: str
    claim_generation: int
    action: str
    payload_hash: str

    def __post_init__(self) -> None:
        if not isinstance(self.network_id, str) or not self.network_id or len(self.network_id) > 128:
            raise ValueError("network_id must contain 1..128 characters")
        if not isinstance(self.event_hash, str) or not _HEX_64.fullmatch(self.event_hash):
            raise ValueError("event_hash must be a lowercase SHA-256 hash")
        if not isinstance(self.worker_id, str) or not self.worker_id or len(self.worker_id) > 128:
            raise ValueError("worker_id must contain 1..128 characters")
        if type(self.claim_generation) is not int or self.claim_generation < 1:
            raise ValueError("claim_generation must be a positive integer")
        if not isinstance(self.action, str) or not self.action or len(self.action) > 128:
            raise ValueError("action must contain 1..128 characters")
        if not isinstance(self.payload_hash, str) or not _HEX_64.fullmatch(self.payload_hash):
            raise ValueError("payload_hash must be a lowercase SHA-256 hash")

    @classmethod
    def from_event(
        cls, event: Any, *, worker_id: str, claim_generation: int,
    ) -> "GovernanceExecutionContext":
        """Build context without modifying or wrapping signed event contents."""
        if not hasattr(event, "verify_integrity") or not event.verify_integrity():
            raise ValueError("governance event integrity is invalid")
        return cls(
            network_id=event.network_id,
            event_hash=event.event_hash,
            worker_id=worker_id,
            claim_generation=claim_generation,
            action=event.action,
            payload_hash=canonical_governance_payload_hash(event.payload),
        )
