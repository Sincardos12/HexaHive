from fastapi.testclient import TestClient

from hexahive.api import create_app
from hexahive.store import HexagonStore


def test_transaction_round_trip_and_audit(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "test.db"))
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


def test_missing_transaction_returns_404(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "missing.db"))
    client = TestClient(create_app())
    assert client.get("/transactions/not-real").status_code == 404
