"""Local multi-replica Hexagon storage prototype.

Each replica is a separate SQLite database file. This is not distributed storage,
network replication, consensus, or a durability guarantee across independent hosts.
"""
from __future__ import annotations

from dataclasses import dataclass
import sqlite3
from typing import Any

from hexahive.core import verify_payload_hash
from hexahive.store import HexagonStore


class ReplicationError(RuntimeError):
    def __init__(self, acknowledgements: int, required: int) -> None:
        self.acknowledgements = acknowledgements
        self.required = required
        super().__init__(
            f"Replica write quorum not reached: {acknowledgements}/{required} acknowledgements"
        )


@dataclass(frozen=True)
class ReplicaWriteResult:
    transaction_id: str
    acknowledgements: int
    required: int
    replica_ids: tuple[str, ...]


class ReplicatedHexagonStore:
    """Write to a fixed local replica set and repair damaged replicas on read."""

    def __init__(
        self,
        replicas: dict[str, HexagonStore],
        *,
        write_quorum: int,
    ) -> None:
        if not replicas:
            raise ValueError("At least one replica is required")
        if len(replicas) != len(set(replicas)):
            raise ValueError("Replica identifiers must be unique")
        if type(write_quorum) is not int or not 1 <= write_quorum <= len(replicas):
            raise ValueError("write_quorum must be within replica set size")
        self.replicas = dict(replicas)
        self.write_quorum = write_quorum

    @staticmethod
    def _same_record(existing: dict[str, Any], payload_json: str,
                     payload_hash: str, hexagon_id: str) -> bool:
        return (
            existing["payload_json"] == payload_json
            and existing["payload_hash"] == payload_hash
            and existing["hexagon_id"] == hexagon_id
            and verify_payload_hash(existing["payload_json"], existing["payload_hash"])
        )

    def put(
        self,
        transaction_id: str,
        payload_json: str,
        payload_hash: str,
        hexagon_id: str,
    ) -> ReplicaWriteResult:
        if not verify_payload_hash(payload_json, payload_hash):
            raise ValueError("Payload does not match supplied SHA-256 hash")
        acknowledgements: list[str] = []
        for replica_id, store in self.replicas.items():
            try:
                existing = store.get(transaction_id)
                if existing is not None:
                    if not self._same_record(existing, payload_json, payload_hash, hexagon_id):
                        continue
                else:
                    store.save(transaction_id, payload_json, payload_hash, hexagon_id)
                acknowledgements.append(replica_id)
            except (sqlite3.Error, OSError):
                # A failed replica does not count toward the fixed write quorum.
                continue
        if len(acknowledgements) < self.write_quorum:
            raise ReplicationError(len(acknowledgements), self.write_quorum)
        return ReplicaWriteResult(
            transaction_id, len(acknowledgements), self.write_quorum,
            tuple(acknowledgements),
        )

    def get(self, transaction_id: str) -> dict[str, Any] | None:
        valid_records: list[dict[str, Any]] = []
        observed: list[tuple[HexagonStore, dict[str, Any] | None]] = []
        for store in self.replicas.values():
            try:
                record = store.get(transaction_id)
            except (sqlite3.Error, OSError):
                continue
            observed.append((store, record))
            if record and verify_payload_hash(record["payload_json"], record["payload_hash"]):
                valid_records.append(record)
        if not valid_records:
            return None

        # Two different but individually hash-valid values are an unresolved conflict.
        identities = {
            (r["payload_json"], r["payload_hash"], r["hexagon_id"])
            for r in valid_records
        }
        if len(identities) != 1:
            return None
        valid = valid_records[0]

        # Best-effort repair is allowed only for missing or hash-corrupt copies.
        for store, current in observed:
            try:
                if current is not None and verify_payload_hash(
                    current["payload_json"], current["payload_hash"]
                ):
                    continue
                if current is None:
                    store.save(
                        valid["transaction_id"], valid["payload_json"],
                        valid["payload_hash"], valid["hexagon_id"],
                        valid.get("idempotency_key"),
                        sender_key_id=valid.get("sender_key_id"),
                        network_id=valid.get("network_id"),
                        nonce=valid.get("nonce"),
                        envelope_json=valid.get("envelope_json"),
                    )
                else:
                    with store._connect() as conn:
                        conn.execute(
                            """UPDATE transactions SET payload_json=?, payload_hash=?,
                               hexagon_id=?, idempotency_key=?, sender_key_id=?,
                               network_id=?, nonce=?, envelope_json=?
                               WHERE transaction_id=?""",
                            (valid["payload_json"], valid["payload_hash"], valid["hexagon_id"],
                             valid.get("idempotency_key"), valid.get("sender_key_id"),
                             valid.get("network_id"), valid.get("nonce"),
                             valid.get("envelope_json"), transaction_id),
                        )
            except (sqlite3.Error, OSError):
                continue
        return valid
