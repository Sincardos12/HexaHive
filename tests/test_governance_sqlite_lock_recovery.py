import multiprocessing
import os
import sqlite3
import time

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.validation import ValidatorRegistry


def _persist_revocation_while_locked(
    db_path, event_row, applied_event, execution_context, ready_queue, result_queue,
):
    registry = ValidatorRegistry(db_path)
    ready_queue.put("attempting-persist")
    try:
        registry._persist_events(
        [event_row], applied_event=applied_event,
        execution_context=execution_context,
    )
        result_queue.put({"status": "committed"})
    except Exception as exc:
        result_queue.put({"error": f"{type(exc).__name__}: {exc}"})


def _revocation_fixture(tmp_path):
    db_path = str(tmp_path / "validators.db")
    registry = ValidatorRegistry(db_path)
    private = Ed25519PrivateKey.generate()
    key_id = registry.register(
        "lock-contention-validator",
        private.public_key(),
        roles={"validator", "assessor"},
        effective_at=0,
    )
    identity = registry.resolve(key_id)
    assert identity is not None
    event_row = {
        "event_type": "REVOKE",
        "validator_id": identity.validator_id,
        "key_id": key_id,
        "public_key_b64": registry.public_key_b64(identity.public_key),
        "roles": sorted(identity.roles),
        "registration_version": identity.registration_version,
        "effective_at": 10,
    }
    applied_event = (
        "a" * 64,
        "VALIDATOR_REVOKE",
        "b" * 64,
        '{"revoked":true}',
    )
    execution_context = GovernanceExecutionContext(
        network_id="sqlite-lock-testnet", event_hash=applied_event[0],
        worker_id="sqlite-lock-test-worker", claim_generation=1,
        action=applied_event[1], payload_hash=applied_event[2],
    )
    registry.install_execution_fence(execution_context)
    return db_path, key_id, event_row, applied_event, execution_context


def _assert_no_revocation_or_receipt(db_path, key_id, event_hash):
    with sqlite3.connect(db_path) as conn:
        revoke_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE event_type='REVOKE' AND key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications "
            "WHERE event_hash=?",
            (event_hash,),
        ).fetchone()[0]
    assert revoke_count == 0
    assert receipt_count == 0


def _assert_one_revocation_and_receipt(db_path, key_id, event_hash):
    with sqlite3.connect(db_path) as conn:
        revoke_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE event_type='REVOKE' AND key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_rows = conn.execute(
            "SELECT action,payload_hash FROM validator_registry_event_applications "
            "WHERE event_hash=?",
            (event_hash,),
        ).fetchall()
    assert revoke_count == 1
    assert receipt_rows == [("VALIDATOR_REVOKE", "b" * 64)]
    reopened = ValidatorRegistry(db_path)
    identity = reopened.resolve(key_id, at_time=11)
    assert identity is not None and identity.active is False


def test_registry_transaction_waits_for_begin_immediate_lock_and_commits_atomically(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    db_path, key_id, event_row, applied_event, execution_context = _revocation_fixture(tmp_path)
    ready_queue, result_queue = ctx.Queue(), ctx.Queue()

    lock_conn = sqlite3.connect(db_path, timeout=1, isolation_level=None)
    lock_conn.execute("BEGIN IMMEDIATE")
    worker = ctx.Process(
        target=_persist_revocation_while_locked,
        args=(db_path, event_row, applied_event, execution_context, ready_queue, result_queue),
    )
    worker.start()
    assert ready_queue.get(timeout=10) == "attempting-persist"
    time.sleep(0.25)
    assert worker.is_alive(), "worker should be waiting for the held SQLite write lock"

    lock_conn.execute("ROLLBACK")
    lock_conn.close()
    result = result_queue.get(timeout=15)
    worker.join(timeout=15)
    if worker.is_alive():
        worker.terminate()
        worker.join()
    assert worker.exitcode == 0
    assert result == {"status": "committed"}
    _assert_one_revocation_and_receipt(db_path, key_id, applied_event[0])


def test_process_termination_during_begin_immediate_wait_leaves_no_partial_mutation(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    db_path, key_id, event_row, applied_event, execution_context = _revocation_fixture(tmp_path)
    ready_queue, result_queue = ctx.Queue(), ctx.Queue()

    lock_conn = sqlite3.connect(db_path, timeout=1, isolation_level=None)
    lock_conn.execute("BEGIN IMMEDIATE")
    worker = ctx.Process(
        target=_persist_revocation_while_locked,
        args=(db_path, event_row, applied_event, execution_context, ready_queue, result_queue),
    )
    worker.start()
    assert ready_queue.get(timeout=10) == "attempting-persist"
    time.sleep(0.25)
    assert worker.is_alive(), "worker should be blocked by the held SQLite write lock"

    worker.terminate()
    worker.join(timeout=10)
    assert not worker.is_alive()
    assert worker.exitcode is not None and worker.exitcode != 0

    lock_conn.execute("ROLLBACK")
    lock_conn.close()
    _assert_no_revocation_or_receipt(db_path, key_id, applied_event[0])

    # A fresh registry instance reopens the same database and replays the
    # transaction. The lifecycle row and durable receipt must commit together.
    reopened = ValidatorRegistry(db_path)
    reopened._persist_events(
        [event_row], applied_event=applied_event,
        execution_context=execution_context,
    )
    _assert_one_revocation_and_receipt(db_path, key_id, applied_event[0])



def _crash_after_receipt_insert_before_commit(db_path, event_row, applied_event, execution_context, ready_queue):
    import os

    registry = ValidatorRegistry(db_path)
    registry.install_execution_fence(execution_context)
    original_connect = registry._connect

    class ExitAfterReceiptConnection:
        def __init__(self, connection):
            self.connection = connection

        def __enter__(self):
            self.connection.__enter__()
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return self.connection.__exit__(exc_type, exc_value, traceback)

        def execute(self, sql, parameters=()):
            cursor = self.connection.execute(sql, parameters)
            if "INSERT INTO validator_registry_event_applications" in sql:
                ready_queue.put("receipt-inserted-uncommitted")
                ready_queue.close()
                ready_queue.join_thread()
                os._exit(23)
            return cursor

    registry._connect = lambda: ExitAfterReceiptConnection(original_connect())
    registry._persist_events(
        [event_row], applied_event=applied_event,
        execution_context=execution_context,
    )
    os._exit(99)


def _replay_revocation_in_fresh_process(db_path, event_row, applied_event, execution_context, result_queue):
    registry = ValidatorRegistry(db_path)
    registry._persist_events(
        [event_row], applied_event=applied_event,
        execution_context=execution_context,
    )
    result_queue.put("replayed-and-committed")


def test_os_process_crash_after_receipt_insert_rolls_back_mutation_and_receipt(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    db_path, key_id, event_row, applied_event, execution_context = _revocation_fixture(tmp_path)
    ready_queue = ctx.Queue()
    crashing = ctx.Process(
        target=_crash_after_receipt_insert_before_commit,
        args=(db_path, event_row, applied_event, execution_context, ready_queue),
    )
    crashing.start()
    assert ready_queue.get(timeout=15) == "receipt-inserted-uncommitted"
    crashing.join(timeout=15)
    assert not crashing.is_alive()
    assert crashing.exitcode == 23

    # Both SQL INSERTs ran in the same still-open transaction. The OS process
    # exited before the connection context could commit.
    _assert_no_revocation_or_receipt(db_path, key_id, applied_event[0])

    # A separate OS process reopens the database and replays the event.
    result_queue = ctx.Queue()
    replay = ctx.Process(
        target=_replay_revocation_in_fresh_process,
        args=(db_path, event_row, applied_event, execution_context, result_queue),
    )
    replay.start()
    assert result_queue.get(timeout=15) == "replayed-and-committed"
    replay.join(timeout=15)
    assert not replay.is_alive()
    assert replay.exitcode == 0
    _assert_one_revocation_and_receipt(db_path, key_id, applied_event[0])


def _crash_at_persist_boundary(db_path, event_row, applied_event, execution_context, phase, ready_queue):
    registry = ValidatorRegistry(db_path)
    registry.install_execution_fence(execution_context)
    original_connect = registry._connect

    class ExitAtBoundaryConnection:
        def __init__(self, connection):
            self.connection = connection

        def __enter__(self):
            self.connection.__enter__()
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return self.connection.__exit__(exc_type, exc_value, traceback)

        def execute(self, sql, parameters=()):
            is_begin = sql.strip().upper() == "BEGIN IMMEDIATE"
            if phase == "before_begin" and is_begin:
                ready_queue.put("before-begin-immediate")
                ready_queue.close()
                ready_queue.join_thread()
                os._exit(31)

            cursor = self.connection.execute(sql, parameters)
            if phase == "after_begin" and is_begin:
                ready_queue.put("after-begin-immediate")
                ready_queue.close()
                ready_queue.join_thread()
                os._exit(32)
            if phase == "after_lifecycle_mutation" and (
                "INSERT INTO validator_registry_events" in sql
            ):
                ready_queue.put("after-lifecycle-row-before-receipt")
                ready_queue.close()
                ready_queue.join_thread()
                os._exit(33)
            return cursor

    registry._connect = lambda: ExitAtBoundaryConnection(original_connect())
    registry._persist_events(
        [event_row], applied_event=applied_event,
        execution_context=execution_context,
    )
    os._exit(99)


@pytest.mark.parametrize(
    ("phase", "marker", "exit_code"),
    [
        ("before_begin", "before-begin-immediate", 31),
        ("after_begin", "after-begin-immediate", 32),
        ("after_lifecycle_mutation", "after-lifecycle-row-before-receipt", 33),
    ],
)
def test_process_crash_at_transaction_boundary_rolls_back_then_replays_once(
    tmp_path, phase, marker, exit_code,
):
    ctx = multiprocessing.get_context("spawn")
    db_path, key_id, event_row, applied_event, execution_context = _revocation_fixture(tmp_path)
    ready_queue = ctx.Queue()
    crashing = ctx.Process(
        target=_crash_at_persist_boundary,
        args=(db_path, event_row, applied_event, execution_context, phase, ready_queue),
    )
    crashing.start()
    assert ready_queue.get(timeout=15) == marker
    crashing.join(timeout=15)
    assert not crashing.is_alive()
    assert crashing.exitcode == exit_code

    # Before-commit crashes must leave neither half of the atomic operation.
    _assert_no_revocation_or_receipt(db_path, key_id, applied_event[0])

    result_queue = ctx.Queue()
    replay = ctx.Process(
        target=_replay_revocation_in_fresh_process,
        args=(db_path, event_row, applied_event, execution_context, result_queue),
    )
    replay.start()
    assert result_queue.get(timeout=15) == "replayed-and-committed"
    replay.join(timeout=15)
    assert not replay.is_alive()
    assert replay.exitcode == 0
    _assert_one_revocation_and_receipt(db_path, key_id, applied_event[0])
