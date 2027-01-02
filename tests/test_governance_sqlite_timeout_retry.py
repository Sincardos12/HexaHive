import multiprocessing
import sqlite3

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.validation import ValidatorRegistry


def _persist_event_worker(db_path, event_row, applied_event, execution_context, ready_queue, start_event, result_queue):
    registry = ValidatorRegistry(db_path)
    ready_queue.put("ready")
    if not start_event.wait(timeout=15):
        result_queue.put({"error": "start barrier timed out"})
        return
    try:
        replay = registry._persist_events(
            [event_row], applied_event=applied_event,
            execution_context=execution_context,
        )
        result_queue.put({"status": "committed", "replay": replay})
    except Exception as exc:
        result_queue.put({"error_type": type(exc).__name__, "error": str(exc)})


def _fixture(tmp_path):
    db_path = str(tmp_path / "validators.db")
    registry = ValidatorRegistry(db_path)
    private = Ed25519PrivateKey.generate()
    key_id = registry.register(
        "sqlite-timeout-validator",
        private.public_key(),
        roles={"validator", "assessor"},
        effective_at=0,
    )
    identity = registry.resolve(key_id)
    event_row = {
        "event_type": "REVOKE",
        "validator_id": identity.validator_id,
        "key_id": key_id,
        "public_key_b64": registry.public_key_b64(identity.public_key),
        "roles": sorted(identity.roles),
        "registration_version": identity.registration_version,
        "effective_at": 10,
    }
    return registry, key_id, event_row


def _execution_context(registry, application):
    context = GovernanceExecutionContext(
        network_id="sqlite-timeout-testnet", event_hash=application[0],
        worker_id="sqlite-timeout-test-worker", claim_generation=1,
        action=application[1], payload_hash=application[2],
    )
    registry.install_execution_fence(context)
    return context


def _application(event_hash, payload_hash):
    return (
        event_hash,
        "VALIDATOR_REVOKE",
        payload_hash,
        '{"revoked":true}',
    )


def _durable_counts(db_path, key_id):
    with sqlite3.connect(db_path) as conn:
        lifecycle = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE event_type='REVOKE' AND key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipts = conn.execute(
            "SELECT event_hash,action,payload_hash FROM validator_registry_event_applications "
            "WHERE action='VALIDATOR_REVOKE'",
        ).fetchall()
    return lifecycle, receipts


def test_builtin_ten_second_busy_timeout_rolls_back_then_same_event_can_retry(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    registry, key_id, event_row = _fixture(tmp_path)
    applied = _application("a" * 64, "b" * 64)
    execution_context = _execution_context(registry, applied)
    ready_queue, start_event, result_queue = ctx.Queue(), ctx.Event(), ctx.Queue()

    lock_conn = sqlite3.connect(registry.db_path, timeout=1, isolation_level=None)
    lock_conn.execute("BEGIN IMMEDIATE")
    worker = ctx.Process(
        target=_persist_event_worker,
        args=(registry.db_path, event_row, applied, execution_context, ready_queue, start_event, result_queue),
    )
    worker.start()
    assert ready_queue.get(timeout=15) == "ready"
    start_event.set()

    result = result_queue.get(timeout=20)
    worker.join(timeout=10)
    if worker.is_alive():
        worker.terminate()
        worker.join()
    assert worker.exitcode == 0
    assert result["error_type"] == "OperationalError"
    assert "locked" in result["error"].lower()
    assert _durable_counts(registry.db_path, key_id) == (0, [])

    lock_conn.execute("ROLLBACK")
    lock_conn.close()

    # Retry is explicit at the caller/test level; production code has no retry loop.
    assert registry._persist_events(
        [event_row], applied_event=applied,
        execution_context=execution_context,
    ) is None
    assert _durable_counts(registry.db_path, key_id) == (
        1, [("a" * 64, "VALIDATOR_REVOKE", "b" * 64)]
    )

    # An identical replay returns the durable result without another mutation.
    assert registry._persist_events(
        [event_row], applied_event=applied,
        execution_context=execution_context,
    ) == '{"revoked":true}'
    assert _durable_counts(registry.db_path, key_id) == (
        1, [("a" * 64, "VALIDATOR_REVOKE", "b" * 64)]
    )

    # Reusing the receipt hash with a different payload remains rejected.
    conflicting = _application("a" * 64, "c" * 64)
    try:
        registry._persist_events(
            [event_row], applied_event=conflicting,
            execution_context=execution_context,
        )
    except ValueError as exc:
        assert "execution context does not match the registry mutation" in str(exc)
    else:
        raise AssertionError("receipt payload mutation was accepted")
    assert _durable_counts(registry.db_path, key_id) == (
        1, [("a" * 64, "VALIDATOR_REVOKE", "b" * 64)]
    )


def test_two_distinct_revoke_events_for_same_registration_serialize_to_one_mutation(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    registry, key_id, event_row = _fixture(tmp_path)
    ready_queue, start_event, result_queue = ctx.Queue(), ctx.Event(), ctx.Queue()
    applications = [
        _application("1" * 64, "a" * 64),
        _application("2" * 64, "b" * 64),
    ]
    execution_contexts = [_execution_context(registry, app) for app in applications]
    workers = [
        ctx.Process(
            target=_persist_event_worker,
            args=(
                registry.db_path, event_row, application,
                execution_contexts[index], ready_queue, start_event, result_queue,
            ),
        )
        for index, application in enumerate(applications)
    ]
    for worker in workers:
        worker.start()
    assert [ready_queue.get(timeout=20) for _ in workers] == ["ready", "ready"]
    start_event.set()
    results = [result_queue.get(timeout=20) for _ in workers]
    for worker in workers:
        worker.join(timeout=20)
        if worker.is_alive():
            worker.terminate()
            worker.join()
        assert worker.exitcode == 0

    assert sum(result.get("status") == "committed" for result in results) == 1
    errors = [result for result in results if "error_type" in result]
    assert len(errors) == 1
    assert errors[0]["error_type"] == "ValueError"
    assert "no longer active" in errors[0]["error"]
    lifecycle_count, receipts = _durable_counts(registry.db_path, key_id)
    assert lifecycle_count == 1
    assert len(receipts) == 1
