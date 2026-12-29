import sqlite3

import pytest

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


def test_idempotency_key_returns_original_transaction_on_retry(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "idempotent.db"))
    client = TestClient(create_app())
    body = {"payload": {"from": "alice", "to": "bob", "amount": 7},
            "idempotency_key": "client-request-001"}

    first = client.post("/transactions", json=body)
    retry = client.post("/transactions", json=body)

    assert first.status_code == 201
    assert retry.status_code == 200
    assert retry.json()["transaction_id"] == first.json()["transaction_id"]
    assert len(client.get("/audit").json()) == 1


def test_idempotency_key_cannot_be_reused_for_different_payload(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "idempotency-conflict.db"))
    client = TestClient(create_app())
    first = client.post(
        "/transactions",
        json={"payload": {"amount": 7}, "idempotency_key": "same-key"},
    )
    conflict = client.post(
        "/transactions",
        json={"payload": {"amount": 8}, "idempotency_key": "same-key"},
    )

    assert first.status_code == 201
    assert conflict.status_code == 409
    assert len(client.get("/audit").json()) == 1


def test_payload_larger_than_limit_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "large.db"))
    client = TestClient(create_app())
    response = client.post("/transactions", json={"payload": {"data": "x" * (256 * 1024)}})
    assert response.status_code == 413


def test_non_standard_nan_json_value_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "nan.db"))
    client = TestClient(create_app())
    response = client.post(
        "/transactions",
        content='{"payload":{"amount":NaN}}',
        headers={"content-type": "application/json"},
    )
    assert response.status_code == 422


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


def test_existing_v01_database_is_migrated_with_unique_idempotency(tmp_path, monkeypatch):
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(db_path) as connection:
        connection.execute("""
            CREATE TABLE transactions (
                transaction_id TEXT PRIMARY KEY,
                payload_json TEXT NOT NULL,
                payload_hash TEXT NOT NULL,
                hexagon_id TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
    monkeypatch.setenv("HEXA_DB_PATH", str(db_path))
    client = TestClient(create_app())
    assert client.get("/health").status_code == 200

    body = {"payload": {"legacy": "compatible"}, "idempotency_key": "migrated-key"}
    first = client.post("/transactions", json=body)
    retry = client.post("/transactions", json=body)
    assert first.status_code == 201
    assert retry.status_code == 200
    assert retry.json()["transaction_id"] == first.json()["transaction_id"]

    with sqlite3.connect(db_path) as connection:
        columns = {row[1] for row in connection.execute("PRAGMA table_info(transactions)")}
        indexes = {row[1] for row in connection.execute("PRAGMA index_list(transactions)")}
    assert "idempotency_key" in columns
    assert "idx_transactions_idempotency_key" in indexes


def test_missing_transaction_returns_404(tmp_path, monkeypatch):
    monkeypatch.setenv("HEXA_DB_PATH", str(tmp_path / "missing.db"))
    client = TestClient(create_app())
    assert client.get("/transactions/not-real").status_code == 404


def test_signed_nonce_and_transaction_commit_are_atomic(tmp_path):
    from hexahive.store import HexagonStore

    store = HexagonStore(str(tmp_path / "atomic.db"))
    store.save_signed(
        "tx-1", "{}", "hash-1", "hexagon-0001",
        network_id="testnet", sender_key_id="sender-key", nonce="nonce-1",
        expires_at=2000, envelope_json="{}",
    )

    with pytest.raises(sqlite3.IntegrityError):
        store.save_signed(
            "tx-1", "{}", "hash-2", "hexagon-0002",
            network_id="testnet", sender_key_id="sender-key", nonce="nonce-2",
            expires_at=2000, envelope_json="{}",
        )

    recovered = store.save_signed(
        "tx-2", "{}", "hash-2", "hexagon-0002",
        network_id="testnet", sender_key_id="sender-key", nonce="nonce-2",
        expires_at=2000, envelope_json="{}",
    )
    assert recovered["transaction_id"] == "tx-2"
