import sqlite3

from fastapi.testclient import TestClient

from hexahive.api import create_app


def test_transaction_round_trip_and_audit(tmp_path, monkeypatch):
    db_path = tmp_path / "test.db"
    monkeypatch.setenv("HEXA_DB_PATH", str(db_path))
    client = TestClient(create_app())

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    created = client.post("/transactions", json={"payload": {"from": "a", "to": "b"}})
    assert created.status_code == 201
    record = created.json()
    assert record["payload_hash"]
    assert record["hexagon_id"].startswith("hexagon-")

    fetched = client.get(f"/transactions/{record['transaction_id']}")
    assert fetched.status_code == 200
    assert fetched.json()["payload_hash"] == record["payload_hash"]

    audit = client.get("/audit")
    assert audit.status_code == 200
    assert len(audit.json()) == 1


def test_tampered_stored_payload_is_rejected(tmp_path, monkeypatch):
    db_path = tmp_path / "tampered.db"
    monkeypatch.setenv("HEXA_DB_PATH", str(db_path))
    client = TestClient(create_app())

    created = client.post("/transactions", json={"payload": {"from": "alice", "to": "bob"}})
    transaction_id = created.json()["transaction_id"]

    with sqlite3.connect(db_path) as connection:
        connection.execute(
            "UPDATE transactions SET payload_json = ? WHERE transaction_id = ?",
            ('{"from":"mallory","to":"bob"}', transaction_id),
        )

    fetched = client.get(f"/transactions/{transaction_id}")
    assert fetched.status_code == 500
    assert fetched.json()["detail"] == "Stored transaction integrity check failed"


def test_missing_transaction_returns_404(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "missing.db"))
    client = TestClient(create_app())
    assert client.get("/transactions/not-real").status_code == 404
