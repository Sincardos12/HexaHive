import multiprocessing
import sqlite3
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.validation import ValidatorRegistry


def _persist_revocation_while_locked(
    db_path, event_row, applied_event, ready_queue, result_queue,
):
    registry = ValidatorRegistry(db_path)
    ready_queue.put("attempting-persist")
    try:
        registry._persist_events([event_row], applied_event=applied_event)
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
    return db_path, key_id, event_row, applied_event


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
    db_path, key_id, event_row, applied_event = _revocation_fixture(tmp_path)
    ready_queue, result_queue = ctx.Queue(), ctx.Queue()

    lock_conn = sqlite3.connect(db_path, timeout=1, isolation_level=None)
    lock_conn.execute("BEGIN IMMEDIATE")
    worker = ctx.Process(
        target=_persist_revocation_while_locked,
        args=(db_path, event_row, applied_event, ready_queue, result_queue),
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
    db_path, key_id, event_row, applied_event = _revocation_fixture(tmp_path)
    ready_queue, result_queue = ctx.Queue(), ctx.Queue()

    lock_conn = sqlite3.connect(db_path, timeout=1, isolation_level=None)
    lock_conn.execute("BEGIN IMMEDIATE")
    worker = ctx.Process(
        target=_persist_revocation_while_locked,
        args=(db_path, event_row, applied_event, ready_queue, result_queue),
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
    reopened._persist_events([event_row], applied_event=applied_event)
    _assert_one_revocation_and_receipt(db_path, key_id, applied_event[0])
