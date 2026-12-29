import sqlite3

import pytest

from hexahive.core import IntakeUnit
from hexahive.replication import ReplicatedHexagonStore, ReplicationError
from hexahive.store import HexagonStore


def make_store(tmp_path, count=3, quorum=2):
    replicas = {
        f"replica-{i}": HexagonStore(str(tmp_path / f"replica-{i}.db"))
        for i in range(count)
    }
    return ReplicatedHexagonStore(replicas, write_quorum=quorum), replicas


def test_write_reaches_fixed_replica_quorum(tmp_path):
    replicated, replicas = make_store(tmp_path)
    item = IntakeUnit().process({"amount": 12, "to": "hexahive"})
    result = replicated.put("tx-1", item.payload_json, item.payload_hash, "hexagon-0001")
    assert result.acknowledgements == 3
    assert all(store.get("tx-1") is not None for store in replicas.values())


def test_write_fails_closed_when_quorum_not_reached(tmp_path):
    replicated, replicas = make_store(tmp_path, count=2, quorum=2)
    item = IntakeUnit().process({"amount": 12})
    replicas["replica-1"].db_path = str(tmp_path / "missing" / "blocked.db")
    # Force the second replica to fail by replacing its save/get operations.
    class FailedReplica:
        def get(self, transaction_id):
            raise OSError("simulated storage outage")
    replicated.replicas["replica-1"] = FailedReplica()
    with pytest.raises(ReplicationError) as exc:
        replicated.put("tx-1", item.payload_json, item.payload_hash, "hexagon-0001")
    assert exc.value.acknowledgements == 1
    assert exc.value.required == 2


def test_read_detects_and_repairs_tampered_replica(tmp_path):
    replicated, replicas = make_store(tmp_path)
    item = IntakeUnit().process({"amount": 99})
    replicated.put("tx-2", item.payload_json, item.payload_hash, "hexagon-0002")
    with replicas["replica-0"]._connect() as conn:
        conn.execute(
            "UPDATE transactions SET payload_json=? WHERE transaction_id=?",
            ('{"amount":100}', "tx-2"),
        )
    restored = replicated.get("tx-2")
    assert restored["payload_json"] == item.payload_json
    for store in replicas.values():
        record = store.get("tx-2")
        assert record["payload_json"] == item.payload_json
        assert record["payload_hash"] == item.payload_hash


def test_read_repairs_missing_replica(tmp_path):
    replicated, replicas = make_store(tmp_path)
    item = IntakeUnit().process({"hello": "hive"})
    replicated.put("tx-3", item.payload_json, item.payload_hash, "hexagon-0003")
    with replicas["replica-2"]._connect() as conn:
        conn.execute("DELETE FROM transactions WHERE transaction_id=?", ("tx-3",))
    assert replicated.get("tx-3")["transaction_id"] == "tx-3"
    assert replicas["replica-2"].get("tx-3") is not None


def test_rejects_hash_mismatch_before_replication(tmp_path):
    replicated, _ = make_store(tmp_path)
    with pytest.raises(ValueError, match="SHA-256"):
        replicated.put("tx-4", '{"amount":1}', "0" * 64, "hexagon-0004")



def test_read_fails_closed_on_conflicting_hash_valid_replicas(tmp_path):
    replicated, replicas = make_store(tmp_path)
    intake = IntakeUnit()
    original = intake.process({"value": "original"})
    conflicting = intake.process({"value": "different"})
    replicated.put("tx-conflict", original.payload_json, original.payload_hash, "hexagon-0001")
    with replicas["replica-2"]._connect() as conn:
        conn.execute(
            "UPDATE transactions SET payload_json=?, payload_hash=? WHERE transaction_id=?",
            (conflicting.payload_json, conflicting.payload_hash, "tx-conflict"),
        )
    assert replicated.get("tx-conflict") is None
