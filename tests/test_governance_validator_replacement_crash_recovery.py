"""End-to-end destination crash recovery for fenced validator lifecycle actions."""

import multiprocessing
import os
import sqlite3
import time

import pytest

from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.governance_handlers import build_governance_handlers
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry
from tests.test_governance_revoke_handler import setup_revocation
from tests.test_governance_rotate_handler import setup_rotation
from tests.test_governance_role_change_handler import setup_role_change


def _crash_in_destination_transaction(processor, event, action):
    registry = processor.authority.registry
    original = processor.handlers[action]

    def crash_handler(item, execution_context):
        registry._now_ms = lambda: os._exit(47)
        original(item, execution_context)

    processor.handlers = {action: crash_handler}
    processor.process_next(event.network_id)
    os._exit(99)


def _action_setup(action, tmp_path):
    if action == "VALIDATOR_REVOKE":
        registry, authority, key_id, event, event_log = setup_revocation(tmp_path)
        return registry, authority, event, event_log, {"old_key_id": key_id}
    if action == "VALIDATOR_ROTATE":
        registry, authority, _, new_private, old_key_id, event, event_log = setup_rotation(tmp_path)
        return registry, authority, event, event_log, {
            "old_key_id": old_key_id,
            "new_key_id": registry.key_id(new_private.public_key()),
        }
    registry, authority, key_id, event, _, _, event_log, effective_at, *_ = setup_role_change(tmp_path)
    return registry, authority, event, event_log, {
        "old_key_id": key_id,
        "effective_at": effective_at,
    }


@pytest.mark.parametrize(
    "action",
    ["VALIDATOR_REVOKE", "VALIDATOR_ROTATE", "VALIDATOR_ROLE_CHANGE"],
)
def test_replacement_worker_recovers_each_validator_action_after_process_crash(
    tmp_path, action,
):
    registry, authority, event, event_log, details = _action_setup(action, tmp_path)
    inbox_path = str(tmp_path / "inbox.db")
    processor = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority),
        claim_lease_ms=3000,
    )
    event_id = processor.ingest(event)

    # This legacy injector passes a live processor object and therefore relies
    # on POSIX fork. CI currently runs on ubuntu-latest; the new race tests below
    # use spawn so their process orchestration is portable.
    crashed = multiprocessing.get_context("fork").Process(
        target=_crash_in_destination_transaction,
        args=(processor, event, action),
    )
    crashed.start()
    crashed.join(timeout=20)
    if crashed.is_alive():
        crashed.terminate()
        crashed.join(timeout=5)
    assert crashed.exitcode == 47

    interrupted = processor.get(event_id)
    assert interrupted["status"] == "APPLYING"
    assert interrupted["claim_generation"] == 1

    with sqlite3.connect(registry.db_path) as conn:
        old_rows = conn.execute(
            "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
            (details["old_key_id"],),
        ).fetchall()
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        fence = conn.execute(
            "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()

        if action == "VALIDATOR_ROTATE":
            new_rows = conn.execute(
                "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
                (details["new_key_id"],),
            ).fetchall()
        elif action == "VALIDATOR_ROLE_CHANGE":
            role_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
                (details["old_key_id"],),
            ).fetchone()[0]

    assert fence == (processor.worker_id, 1)
    assert receipt_count == 0
    assert old_rows == [("REGISTER",)]
    if action == "VALIDATOR_ROTATE":
        assert new_rows == []
    elif action == "VALIDATOR_ROLE_CHANGE":
        assert role_count == 0

    # A new processor takes generation 2 from the same authoritative inbox.
    with sqlite3.connect(inbox_path) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
            (event_id,),
        )
    replacement = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority),
        claim_lease_ms=300,
    )
    assert replacement.worker_id != processor.worker_id
    result = replacement.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    assert result["claim_generation"] == 2

    with sqlite3.connect(registry.db_path) as conn:
        old_rows = conn.execute(
            "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
            (details["old_key_id"],),
        ).fetchall()
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        fence = conn.execute(
            "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()

        if action == "VALIDATOR_ROTATE":
            new_rows = conn.execute(
                "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
                (details["new_key_id"],),
            ).fetchall()
        elif action == "VALIDATOR_ROLE_CHANGE":
            role_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
                (details["old_key_id"],),
            ).fetchone()[0]

    assert fence == (replacement.worker_id, 2)
    assert receipt_count == 1
    if action in {"VALIDATOR_REVOKE", "VALIDATOR_ROTATE"}:
        assert old_rows == [("REGISTER",), ("REVOKE",)]
    if action == "VALIDATOR_ROTATE":
        assert new_rows == [("REGISTER",)]
    elif action == "VALIDATOR_ROLE_CHANGE":
        assert old_rows == [("REGISTER",)]
        assert role_count == 1
        effective_at = details["effective_at"]
        assert registry.resolve(details["old_key_id"], at_time=effective_at - 1).roles == frozenset({"validator", "guardian"})
        assert registry.resolve(details["old_key_id"], at_time=effective_at + 1).roles == frozenset({"validator"})

    # The generation-1 worker is fenced out after generation 2 commits.
    stale_context = GovernanceExecutionContext.from_event(
        event, worker_id=processor.worker_id, claim_generation=1,
    )
    handler = build_governance_handlers(registry, authority)[action]
    with pytest.raises(ValueError, match="not the active destination fence"):
        handler(event, stale_context)

    # A later owner can replay the committed event; its receipt prevents duplicates.
    replay_context = GovernanceExecutionContext.from_event(
        event, worker_id="post-recovery-replay", claim_generation=3,
    )
    registry.install_execution_fence(replay_context)
    handler(event, replay_context)

    with sqlite3.connect(registry.db_path) as conn:
        replay_receipts = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        old_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (details["old_key_id"],),
        ).fetchone()[0]
        if action == "VALIDATOR_ROTATE":
            new_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
                (details["new_key_id"],),
            ).fetchone()[0]
        if action == "VALIDATOR_ROLE_CHANGE":
            final_role_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
                (details["old_key_id"],),
            ).fetchone()[0]

    assert replay_receipts == 1
    assert old_count == (2 if action in {"VALIDATOR_REVOKE", "VALIDATOR_ROTATE"} else 1)
    if action == "VALIDATOR_ROTATE":
        assert new_count == 1
    if action == "VALIDATOR_ROLE_CHANGE":
        assert final_role_count == 1


def _lease_race_worker(
    role, registry_path, governance_path, inbox_path, event_log_path,
    policy, genesis_signature, event, entered_transaction, release_transaction,
    fence_attempting, result_queue, fence_installed=None,
):
    """Run real revoke application with process barriers around its DB transaction."""
    from hexahive.governance import GovernanceAuthority, GovernanceEventLog
    from hexahive.governance_handlers import build_governance_handlers
    from hexahive.governance_processor import GovernanceEventProcessor

    registry = ValidatorRegistry(registry_path)
    authority = GovernanceAuthority(
        governance_path, policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)
    handlers = build_governance_handlers(registry, authority)

    if role == "A_STALE":
        original_applied = registry._applied_event

        def pause_after_receipt_probe(*args, **kwargs):
            result = original_applied(*args, **kwargs)
            entered_transaction.set()
            if not release_transaction.wait(timeout=30):
                raise RuntimeError("stale worker release timed out")
            return result

        registry._applied_event = pause_after_receipt_probe
    elif role in {"A", "A_CRASH"}:
        original_validate = registry._validate_execution_fence_in_transaction
        validation_calls = 0

        def pause_inside_transaction(conn, context):
            nonlocal validation_calls
            validation_calls += 1
            original_validate(conn, context)
            # The processor validates the installed fence first, then the handler
            # probes the receipt. Pause on call three, inside _persist_events
            # after its BEGIN IMMEDIATE has succeeded.
            if validation_calls == 3:
                entered_transaction.set()
                if not release_transaction.wait(timeout=30):
                    raise RuntimeError("lease race transaction release timed out")
                if role == "A_CRASH":
                    os._exit(47)

        registry._validate_execution_fence_in_transaction = pause_inside_transaction
    else:
        original_install = registry.install_execution_fence

        def signal_fence_attempt(context):
            fence_attempting.set()
            result = original_install(context)
            if fence_installed is not None:
                fence_installed.set()
            return result

        registry.install_execution_fence = signal_fence_attempt

    processor = GovernanceEventProcessor(
        inbox_path, GovernanceEventLog(event_log_path), authority,
        handlers, claim_lease_ms=300,
    )
    original_finish = processor._finish
    finish_results = []

    def record_finish(event_id, status, error, generation):
        result = original_finish(event_id, status, error, generation)
        finish_results.append((generation, result))
        return result

    processor._finish = record_finish
    try:
        result = processor.process_next(event.network_id)
        stale_finish = None
        if role in {"A", "A_STALE"}:
            stale_finish = processor._finish(
                processor.event_id(event), "FAILED_PERMANENT",
                "stale worker completion probe", 1,
            )
        result_queue.put({
            "role": role,
            "status": None if result is None else result["status"],
            "last_error": None if result is None else result.get("last_error"),
            "generation": None if result is None else result["claim_generation"],
            "worker_id": processor.worker_id,
            "finish_results": finish_results,
            "stale_finish": stale_finish,
        })
    except BaseException as exc:
        result_queue.put({"role": role, "error": f"{type(exc).__name__}: {exc}"})
        raise


def test_revoke_lease_expiry_waits_for_inflight_destination_transaction(tmp_path):
    """Generation 2 waits for A's real revoke+receipt transaction, then replays."""
    ctx = multiprocessing.get_context("spawn")
    registry, authority, key_id, event, event_log = setup_revocation(tmp_path)
    inbox_path = str(tmp_path / "inbox.db")
    processor = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority), claim_lease_ms=300,
    )
    event_id = processor.ingest(event)

    a_entered = ctx.Event()
    release_a = ctx.Event()
    b_fence_attempting = ctx.Event()
    results = ctx.Queue()
    args = (
        registry.db_path, authority.database_path, inbox_path,
        event_log.db_path, authority.policy, authority._genesis_signature,
        event, a_entered, release_a, b_fence_attempting, results,
    )
    worker_a = ctx.Process(target=_lease_race_worker, args=("A", *args))
    worker_b = ctx.Process(target=_lease_race_worker, args=("B", *args))

    try:
        worker_a.start()
        assert a_entered.wait(timeout=20), "worker A did not enter the lifecycle transaction"

        with sqlite3.connect(inbox_path) as conn:
            conn.execute(
                "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
                (event_id,),
            )
        worker_b.start()
        assert b_fence_attempting.wait(timeout=20), "worker B did not attempt fence transfer"

        deadline = time.monotonic() + 20
        row = None
        while time.monotonic() < deadline:
            with sqlite3.connect(inbox_path) as conn:
                row = conn.execute(
                    "SELECT worker_id,claim_generation,status FROM governance_event_inbox WHERE event_id=?",
                    (event_id,),
                ).fetchone()
            if row is not None and row[1] == 2:
                break
            time.sleep(0.01)
        assert row is not None
        assert row[1:] == (2, "APPLYING")
        assert row[0] is not None

        release_a.set()
        outcomes = [results.get(timeout=30) for _ in range(2)]
        worker_a.join(timeout=20)
        worker_b.join(timeout=20)
        assert not worker_a.is_alive()
        assert not worker_b.is_alive()
        assert worker_a.exitcode == 0
        assert worker_b.exitcode == 0

        by_role = {item["role"]: item for item in outcomes}
        assert by_role["B"]["status"] == "APPLIED", by_role
        assert by_role["A"]["stale_finish"] is False
        assert by_role["B"]["generation"] == 2

        with sqlite3.connect(registry.db_path) as conn:
            lifecycle = conn.execute(
                "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
                (key_id,),
            ).fetchall()
            receipt = conn.execute(
                "SELECT action FROM validator_registry_event_applications WHERE event_hash=?",
                (event.event_hash,),
            ).fetchall()
            fence = conn.execute(
                "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
                (event.event_hash,),
            ).fetchone()
        with sqlite3.connect(inbox_path) as conn:
            inbox = conn.execute(
                "SELECT status,worker_id,claim_generation FROM governance_event_inbox WHERE event_id=?",
                (event_id,),
            ).fetchone()

        assert lifecycle == [("REGISTER",), ("REVOKE",)]
        assert receipt == [("VALIDATOR_REVOKE",)]
        assert fence == (by_role["B"]["worker_id"], 2)
        assert inbox == ("APPLIED", None, 2)
        reopened_registry = ValidatorRegistry(registry.db_path)
        assert reopened_registry.resolve(
            key_id, at_time=event.payload["effective_at"] + 1,
        ).active is False
    finally:
        release_a.set()
        for process in (worker_a, worker_b):
            if process.pid is not None:
                process.join(timeout=5)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=5)
        results.close()
        results.join_thread()


def test_revoke_replacement_fence_recovers_when_old_worker_crashes_while_waited_on(
    tmp_path,
):
    """A dies inside the real revoke transaction; B installs generation 2 and recovers."""
    ctx = multiprocessing.get_context("spawn")
    registry, authority, key_id, event, event_log = setup_revocation(tmp_path)
    inbox_path = str(tmp_path / "inbox-crash.db")
    processor = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority), claim_lease_ms=300,
    )
    event_id = processor.ingest(event)

    a_entered = ctx.Event()
    release_a = ctx.Event()
    b_fence_attempting = ctx.Event()
    results = ctx.Queue()
    args = (
        registry.db_path, authority.database_path, inbox_path,
        event_log.db_path, authority.policy, authority._genesis_signature,
        event, a_entered, release_a, b_fence_attempting, results,
    )
    worker_a = ctx.Process(target=_lease_race_worker, args=("A_CRASH", *args))
    worker_b = ctx.Process(target=_lease_race_worker, args=("B", *args))

    try:
        worker_a.start()
        assert a_entered.wait(timeout=20), "worker A did not enter the final revoke transaction"
        with sqlite3.connect(inbox_path) as conn:
            conn.execute(
                "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
                (event_id,),
            )
        worker_b.start()
        assert b_fence_attempting.wait(timeout=20), "worker B did not attempt destination fence transfer"

        deadline = time.monotonic() + 20
        row = None
        while time.monotonic() < deadline:
            with sqlite3.connect(inbox_path) as conn:
                row = conn.execute(
                    "SELECT worker_id,claim_generation,status FROM governance_event_inbox WHERE event_id=?",
                    (event_id,),
                ).fetchone()
            if row is not None and row[1] == 2:
                break
            time.sleep(0.01)
        assert row is not None
        assert row[1:] == (2, "APPLYING")

        # A exits without committing its open lifecycle/receipt transaction.
        # SQLite recovery releases the write lock for B's fence installation.
        release_a.set()
        worker_a.join(timeout=20)
        assert not worker_a.is_alive()
        assert worker_a.exitcode == 47

        outcome = results.get(timeout=30)
        worker_b.join(timeout=20)
        assert not worker_b.is_alive()
        assert worker_b.exitcode == 0
        assert outcome["role"] == "B"
        assert outcome["status"] == "APPLIED"
        assert outcome["generation"] == 2

        with sqlite3.connect(registry.db_path) as conn:
            lifecycle = conn.execute(
                "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
                (key_id,),
            ).fetchall()
            receipt = conn.execute(
                "SELECT action FROM validator_registry_event_applications WHERE event_hash=?",
                (event.event_hash,),
            ).fetchall()
            fence = conn.execute(
                "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
                (event.event_hash,),
            ).fetchone()
        with sqlite3.connect(inbox_path) as conn:
            inbox = conn.execute(
                "SELECT status,worker_id,claim_generation FROM governance_event_inbox WHERE event_id=?",
                (event_id,),
            ).fetchone()

        assert lifecycle == [("REGISTER",), ("REVOKE",)]
        assert receipt == [("VALIDATOR_REVOKE",)]
        assert fence == (outcome["worker_id"], 2)
        assert inbox == ("APPLIED", None, 2)
        reopened_registry = ValidatorRegistry(registry.db_path)
        assert reopened_registry.resolve(
            key_id, at_time=event.payload["effective_at"] + 1,
        ).active is False
    finally:
        release_a.set()
        for process in (worker_a, worker_b):
            if process.pid is not None:
                process.join(timeout=5)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=5)
        results.close()
        results.join_thread()


def test_revoke_old_worker_is_rejected_after_generation_two_fence_commits(tmp_path):
    """A pauses after receipt probe; B commits generation 2 before A mutates."""
    ctx = multiprocessing.get_context("spawn")
    registry, authority, key_id, event, event_log = setup_revocation(tmp_path)
    inbox_path = str(tmp_path / "inbox-stale.db")
    processor = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority), claim_lease_ms=300,
    )
    event_id = processor.ingest(event)

    a_after_receipt = ctx.Event()
    release_a = ctx.Event()
    b_fence_attempting = ctx.Event()
    b_fence_installed = ctx.Event()
    results = ctx.Queue()
    args = (
        registry.db_path, authority.database_path, inbox_path,
        event_log.db_path, authority.policy, authority._genesis_signature,
        event, a_after_receipt, release_a, b_fence_attempting, results,
        b_fence_installed,
    )
    worker_a = ctx.Process(target=_lease_race_worker, args=("A_STALE", *args))
    worker_b = ctx.Process(target=_lease_race_worker, args=("B", *args))

    try:
        worker_a.start()
        assert a_after_receipt.wait(timeout=20), "worker A did not finish its early receipt probe"
        with sqlite3.connect(inbox_path) as conn:
            conn.execute(
                "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
                (event_id,),
            )
        worker_b.start()
        assert b_fence_attempting.wait(timeout=20), "worker B did not attempt fence transfer"
        assert b_fence_installed.wait(timeout=20), "worker B did not commit generation-2 fence"

        with sqlite3.connect(registry.db_path) as conn:
            active_fence = conn.execute(
                "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
                (event.event_hash,),
            ).fetchone()
        assert active_fence is not None
        assert active_fence[1] == 2

        # A now resumes only after the higher-generation fence is committed.
        release_a.set()
        outcomes = [results.get(timeout=30) for _ in range(2)]
        worker_a.join(timeout=20)
        worker_b.join(timeout=20)
        assert not worker_a.is_alive()
        assert not worker_b.is_alive()
        assert worker_a.exitcode == 0
        assert worker_b.exitcode == 0

        by_role = {item["role"]: item for item in outcomes}
        assert by_role["B"]["status"] == "APPLIED"
        assert by_role["B"]["generation"] == 2
        assert by_role["A_STALE"]["stale_finish"] is False

        with sqlite3.connect(registry.db_path) as conn:
            lifecycle = conn.execute(
                "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
                (key_id,),
            ).fetchall()
            receipt = conn.execute(
                "SELECT action FROM validator_registry_event_applications WHERE event_hash=?",
                (event.event_hash,),
            ).fetchall()
            final_fence = conn.execute(
                "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
                (event.event_hash,),
            ).fetchone()
        with sqlite3.connect(inbox_path) as conn:
            inbox = conn.execute(
                "SELECT status,worker_id,claim_generation FROM governance_event_inbox WHERE event_id=?",
                (event_id,),
            ).fetchone()

        assert lifecycle == [("REGISTER",), ("REVOKE",)]
        assert receipt == [("VALIDATOR_REVOKE",)]
        assert final_fence == (by_role["B"]["worker_id"], 2)
        assert inbox == ("APPLIED", None, 2)
    finally:
        release_a.set()
        for process in (worker_a, worker_b):
            if process.pid is not None:
                process.join(timeout=5)
                if process.is_alive():
                    process.terminate()
                    process.join(timeout=5)
        results.close()
        results.join_thread()
