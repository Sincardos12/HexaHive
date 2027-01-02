"""Process-death tests for atomic validator role-change persistence."""
import multiprocessing
import os
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.validation import ValidatorRegistry


class _RoleCrashConnection(sqlite3.Connection):
    crash_point = ""

    def execute(self, sql, parameters=()):
        is_role_insert = "INSERT INTO validator_registry_role_events" in sql
        is_receipt_insert = "INSERT INTO validator_registry_event_applications" in sql
        result = super().execute(sql, parameters)
        if is_role_insert and self.crash_point == "after_role_insert":
            os._exit(84)
        if is_receipt_insert and self.crash_point == "after_receipt":
            os._exit(85)
        return result

    def __exit__(self, exc_type, exc_value, traceback):
        result = super().__exit__(exc_type, exc_value, traceback)
        if exc_type is None and self.crash_point == "after_commit":
            os._exit(86)
        return result


def _persist_role_change_then_crash(db_path, event, receipt, execution_context, crash_point):
    registry = ValidatorRegistry(db_path)
    registry.install_execution_fence(execution_context)
    _RoleCrashConnection.crash_point = crash_point

    def connect():
        conn = sqlite3.connect(
            db_path, timeout=10, factory=_RoleCrashConnection,
        )
        conn.row_factory = sqlite3.Row
        return conn

    registry._connect = connect
    registry._persist_role_change(
        event, applied_event=receipt, execution_context=execution_context,
    )


@pytest.mark.parametrize(
    ("crash_point", "exit_code", "expected_rows"),
    [
        ("after_role_insert", 84, 0),
        ("after_receipt", 85, 0),
        ("after_commit", 86, 1),
    ],
)
def test_role_change_process_death_preserves_role_and_receipt_atomicity(
    tmp_path, crash_point, exit_code, expected_rows,
):
    db_path = str(tmp_path / "validator-registry.db")
    registry = ValidatorRegistry(db_path)
    private_key = Ed25519PrivateKey.generate()
    key_id = registry.register(
        "role-crash-validator", private_key.public_key(),
        roles={"validator", "guardian"}, effective_at=100,
    )
    event = {
        "event_type": "ROLE_CHANGE",
        "validator_id": "role-crash-validator",
        "key_id": key_id,
        "roles": ["validator"],
        "registration_version": 1,
        "effective_at": 200,
        "created_at": 200,
    }
    receipt = ("c" * 64, "VALIDATOR_ROLE_CHANGE", "d" * 64, '{"changed":true}')

    execution_context = GovernanceExecutionContext(
        network_id="role-crash-testnet", event_hash=receipt[0],
        worker_id="role-crash-injector", claim_generation=1,
        action=receipt[1], payload_hash=receipt[2],
    )
    context = multiprocessing.get_context("spawn")
    process = context.Process(
        target=_persist_role_change_then_crash,
        args=(db_path, event, receipt, execution_context, crash_point),
    )
    process.start()
    process.join(timeout=30)
    assert not process.is_alive(), "crash-injection worker did not terminate"
    assert process.exitcode == exit_code

    with sqlite3.connect(db_path) as conn:
        role_rows = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_rows = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (receipt[0],),
        ).fetchone()[0]

    assert role_rows == expected_rows
    assert receipt_rows == expected_rows

    reloaded = ValidatorRegistry(db_path)
    identity = reloaded.resolve(key_id, at_time=201)
    assert identity is not None
    if expected_rows:
        assert identity.roles == frozenset({"validator"})
        assert [row["event_type"] for row in reloaded.history(key_id)] == [
            "REGISTER", "ROLE_CHANGE",
        ]
    else:
        assert identity.roles == frozenset({"validator", "guardian"})
        assert [row["event_type"] for row in reloaded.history(key_id)] == ["REGISTER"]
