"""Deterministic intake and routing primitives for the HexaHive prototype."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a JSON object deterministically; reject non-standard NaN/Infinity."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def verify_payload_hash(payload_json: str, expected_hash: str) -> bool:
    """Verify that stored canonical JSON still matches its recorded SHA-256 digest."""
    actual_hash = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
    return actual_hash == expected_hash


@dataclass(frozen=True)
class IntakeResult:
    payload_json: str
    payload_hash: str


class IntakeUnit:
    """Normalizes a transaction payload and calculates its SHA-256 digest."""

    def process(self, payload: dict[str, Any]) -> IntakeResult:
        normalized = canonical_json(payload)
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return IntakeResult(payload_json=normalized, payload_hash=digest)


class RoutingUnit:
    """Maps a transaction hash to a storage hexagon deterministically.

    This is partition routing only. It does not validate transaction legitimacy
    and must not be interpreted as a consensus or security mechanism.
    """

    def __init__(self, hexagon_count: int = 16) -> None:
        if hexagon_count < 1:
            raise ValueError("hexagon_count must be at least 1")
        self.hexagon_count = hexagon_count

    def route(self, payload_hash: str) -> str:
        slot = int(payload_hash[:16], 16) % self.hexagon_count
        return f"hexagon-{slot:04d}"
