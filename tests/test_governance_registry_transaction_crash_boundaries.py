"""Process-death tests for validator lifecycle/receipt transaction boundaries."""
import base64
import multiprocessing
import os
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.validation import ValidatorRegistry


class _CrashConnection(sqlite3.Connection):
    crash_point = ""

    def execute(self, sql, parameters=()):
        is_receipt_insert = "INSERT INTO validator_registry_event_applications" in sql
        if is_receipt_insert and self.crash_point == "before_receipt":
            os._exit(81)
        result = super().execute(sql, parameters)
        if is_receipt_insert and self.crash_point == "after_receipt":
            os._exit(82)
        return result

    def __exit__(self, exc_type, exc_value, traceback):
        result = super().__exit__(exc_type, exc_value, traceback)
        if exc_type is None and self.crash_point == "after_commit":
            os._exit(83)
        return result


def _persist_registration_then_crash(db_path, event, receipt, execution_context, crash_point):
    # Initialize schema and projection normally, then inject process death only
    # into the connection used by the target persistence transaction.
    registry = ValidatorRegistry(db_path)
    registry.install_execution_fence(execution_context)
    _CrashConnection.crash_point = crash_point
    def connect():
        conn = sqlite3.connect(
            db_path, timeout=10, factory=_CrashConnection,
        )
        conn.row_factory = sqlite3.Row
        return conn

    registry._connect = connect
    registry._persist_events(
        [event], applied_event=receipt, execution_context=execution_context,
    )


@pytest.mark.parametrize(
    ("crash_point", "exit_code", "expected_rows"),
    [
        ("before_receipt", 81, 0),
        ("after_receipt", 82, 0),
        ("after_commit", 83, 1),
    ],
)
def test_process_death_preserves_lifecycle_and_receipt_atomicity(
    tmp_path, crash_point, exit_code, expected_rows,
):
    db_path = str(tmp_path / "validator-registry.db")
    registry = ValidatorRegistry(db_path)
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    key_id = registry.key_id(public_key)
    event = {
        "event_type": "REGISTER",
        "validator_id": "crash-boundary-validator",
        "key_id": key_id,
        "public_key_b64": base64.b64encode(
            registry.public_key_bytes(public_key)
        ).decode("ascii"),
        "roles": ["validator"],
        "registration_version": 1,
        "effective_at": 100,
    }
    receipt = ("a" * 64, "VALIDATOR_REGISTER", "b" * 64, "{}")

    execution_context = GovernanceExecutionContext(
        network_id="crash-boundary-testnet", event_hash=receipt[0],
        worker_id="crash-injector", claim_generation=1,
        action=receipt[1], payload_hash=receipt[2],
    )
    context = multiprocessing.get_context("spawn")
    process = context.Process(
        target=_persist_registration_then_crash,
        args=(db_path, event, receipt, execution_context, crash_point),
    )
    process.start()
    process.join(timeout=30)
    assert not process.is_alive(), "crash-injection worker did not terminate"
    assert process.exitcode == exit_code

    with sqlite3.connect(db_path) as conn:
        lifecycle_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (receipt[0],),
        ).fetchone()[0]

    assert lifecycle_count == expected_rows
    assert receipt_count == expected_rows

    if expected_rows:
        reloaded = ValidatorRegistry(db_path)
        identity = reloaded.resolve(key_id, at_time=101)
        assert identity is not None
        assert identity.active is True
        assert identity.registration_version == 1
        assert [row["event_type"] for row in reloaded.history(key_id)] == ["REGISTER"]
