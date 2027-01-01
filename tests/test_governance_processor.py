import multiprocessing
import os
import sqlite3
import time

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GOVERNANCE_EVENT_GENESIS_HASH,
    GovernanceApproval,
    GovernanceAuthority,
    GovernanceEvent,
    GovernanceEventLog,
    GovernancePolicy,
    GovernanceProposal,
    GovernanceError,
)
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry


def setup_processor(tmp_path, handlers=None):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register("genesis", genesis.public_key(), roles={"validator"}, effective_at=0)
    approvers = []
    for index, role in enumerate(("guardian", "coordinator", "assessor")):
        private = Ed25519PrivateKey.generate()
        registry.register(f"approver-{index}", private.public_key(), roles={"validator", role}, effective_at=0)
        approvers.append((private, role))
    policy = GovernancePolicy.create(
        network_id="processor-testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[registry.key_id(key.public_key()) for key, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    payload = {"membership_revision": "rev-1", "decision": "APPROVE"}
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=authority.policy, action="TEST_EVENT", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="processor-event", created_at=now, expires_at=now + 120000,
    )
    authority.submit_proposal(proposal)
    for private, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role, private_key=private, signed_at=now + 1,
            ), now=now + 2,
        )
    certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    event = GovernanceEvent.create(
        network_id=authority.policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH, action="TEST_EVENT",
        payload=payload, policy_hash=authority.policy.policy_hash,
        certificate=certificate, created_at=certificate.issued_at + 1,
    )
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority, handlers,
    )
    return processor, event, event_log, authority


def test_processor_ingest_and_dispatch_are_idempotent(tmp_path):
    seen = []
    processor, event, _, _ = setup_processor(tmp_path, {"TEST_EVENT": lambda item: seen.append(item.event_hash)})
    event_id = processor.ingest(event)
    assert processor.ingest(event) == event_id
    result = processor.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    assert result["attempts"] == 1
    assert seen == [event.event_hash]
    assert processor.process_next(event.network_id) is None


def test_processor_restarts_and_recovers_interrupted_dispatch(tmp_path):
    seen = []
    processor, event, event_log, authority = setup_processor(
        tmp_path, {"TEST_EVENT": lambda item: seen.append(item.event_hash)}
    )
    event_id = processor.ingest(event)
    with sqlite3.connect(processor.db_path) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET status='APPLYING' WHERE event_id=?", (event_id,)
        )
    restarted = GovernanceEventProcessor(
        processor.db_path, event_log, authority,
        {"TEST_EVENT": lambda item: seen.append(item.event_hash)},
    )
    assert restarted.status(event.network_id, 1)["status"] == "APPLYING"
    assert restarted.process_next(event.network_id)["status"] == "APPLIED"
    assert seen == [event.event_hash]


def test_processor_reconciles_event_log_after_interrupted_inbox_insert(tmp_path):
    processor, event, event_log, authority = setup_processor(tmp_path)
    event_log.append(event, authority)
    assert processor.status(event.network_id, 1) is None
    assert processor.sync_from_log(event.network_id) == 1
    assert processor.sync_from_log(event.network_id) == 0
    assert processor.status(event.network_id, 1)["status"] == "RECEIVED"


def test_processor_rejects_conflicting_inbox_sequence(tmp_path):
    processor, event, _, _ = setup_processor(tmp_path)
    processor.ingest(event)
    row = processor.status(event.network_id, 1)
    with sqlite3.connect(processor.db_path) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET event_json=? WHERE event_id=?",
            ('{"different":true}', row["event_id"]),
        )
    try:
        processor.ingest(event)
    except GovernanceError as exc:
        assert "conflicting event already occupies" in str(exc)
    else:
        raise AssertionError("conflicting inbox event was accepted")


def test_processor_marks_missing_handler_permanent(tmp_path):
    processor, event, _, _ = setup_processor(tmp_path)
    processor.ingest(event)
    result = processor.process_next(event.network_id)
    assert result["status"] == "FAILED_PERMANENT"
    assert "no handler registered" in result["last_error"]


def test_processor_retries_handler_failure(tmp_path):
    calls = []
    def flaky(event):
        calls.append(event.event_hash)
        if len(calls) == 1:
            raise RuntimeError("temporary")
    processor, event, _, _ = setup_processor(tmp_path, {"TEST_EVENT": flaky})
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "FAILED_RETRYABLE"
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert len(calls) == 2


def test_processor_recovers_crash_after_idempotent_handler_side_effect(tmp_path, monkeypatch):
    handler_invocations = []
    effect_db = str(tmp_path / "external-effects.db")

    def idempotent_handler(event):
        handler_invocations.append(event.event_hash)
        with sqlite3.connect(effect_db) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS applied_events (
                    event_hash TEXT PRIMARY KEY
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS external_effects (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_hash TEXT NOT NULL
                )
            """)
            inserted = conn.execute(
                "INSERT OR IGNORE INTO applied_events(event_hash) VALUES(?)",
                (event.event_hash,),
            )
            if inserted.rowcount == 1:
                conn.execute(
                    "INSERT INTO external_effects(event_hash) VALUES(?)",
                    (event.event_hash,),
                )

    processor, event, event_log, authority = setup_processor(
        tmp_path, {"TEST_EVENT": idempotent_handler}
    )
    processor.ingest(event)

    def crash_before_applied(*_args, **_kwargs):
        raise SystemExit("simulated process termination before APPLIED persistence")

    # The handler's separate durable effect commits, then the process dies
    # before GovernanceEventProcessor can persist APPLIED.
    monkeypatch.setattr(processor, "_finish", crash_before_applied)
    try:
        processor.process_next(event.network_id)
    except SystemExit:
        pass
    else:
        raise AssertionError("simulated process termination did not occur")

    interrupted = processor.status(event.network_id, 1)
    assert interrupted["status"] == "APPLYING"
    assert interrupted["attempts"] == 1
    # Model process death by expiring the abandoned lease before restart.
    with sqlite3.connect(processor.db_path) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
            (interrupted["event_id"],),
        )
    assert handler_invocations == [event.event_hash]

    # Restart can reclaim the expired APPLYING lease. The handler is invoked again,
    # while its durable idempotency key prevents a duplicate external effect.
    restarted = GovernanceEventProcessor(
        processor.db_path, event_log, authority,
        {"TEST_EVENT": idempotent_handler},
    )
    assert restarted.status(event.network_id, 1)["status"] == "APPLYING"
    result = restarted.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    assert result["attempts"] == 2
    assert handler_invocations == [event.event_hash, event.event_hash]

    with sqlite3.connect(effect_db) as conn:
        applied_count = conn.execute(
            "SELECT COUNT(*) FROM applied_events WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        effect_count = conn.execute(
            "SELECT COUNT(*) FROM external_effects WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert applied_count == 1
    assert effect_count == 1


def test_processor_marks_governance_domain_conflict_permanent(tmp_path):
    calls = []

    def conflict(event):
        calls.append(event.event_hash)
        raise GovernanceError("durable lifecycle conflict")

    processor, event, _, _ = setup_processor(tmp_path, {"TEST_EVENT": conflict})
    processor.ingest(event)
    result = processor.process_next(event.network_id)
    assert result["status"] == "FAILED_PERMANENT"
    assert result["attempts"] == 1
    assert "durable lifecycle conflict" in result["last_error"]
    assert processor.process_next(event.network_id) is None
    assert calls == [event.event_hash]


def test_processor_retries_sqlite_busy_failure_but_then_applies(tmp_path):
    calls = []

    def busy_once(event):
        calls.append(event.event_hash)
        if len(calls) == 1:
            raise sqlite3.OperationalError("database is locked")

    processor, event, _, _ = setup_processor(tmp_path, {"TEST_EVENT": busy_once})
    processor.ingest(event)
    first = processor.process_next(event.network_id)
    assert first["status"] == "FAILED_RETRYABLE"
    assert "database is locked" in first["last_error"]

    second = processor.process_next(event.network_id)
    assert second["status"] == "APPLIED"
    assert second["attempts"] == 2
    assert calls == [event.event_hash, event.event_hash]



@pytest.mark.parametrize(
    "error_code",
    [
        sqlite3.SQLITE_BUSY_SNAPSHOT,
        sqlite3.SQLITE_LOCKED_SHAREDCACHE,
        pytest.param(773, id="busy-timeout"),
        pytest.param(518, id="locked-vtab"),
    ],
)
def test_processor_classifies_extended_sqlite_lock_codes_as_retryable(error_code):
    error = sqlite3.OperationalError("extended SQLite lock failure")
    error.sqlite_errorcode = error_code
    assert GovernanceEventProcessor._failure_status(error) == "FAILED_RETRYABLE"


@pytest.mark.parametrize(
    "error_code",
    [
        sqlite3.SQLITE_IOERR_FSYNC,
        sqlite3.SQLITE_IOERR_WRITE,
        sqlite3.SQLITE_IOERR_READ,
        sqlite3.SQLITE_IOERR_LOCK,
        sqlite3.SQLITE_FULL,
        sqlite3.SQLITE_CORRUPT,
    ],
)
def test_processor_keeps_non_lock_sqlite_storage_errors_permanent(error_code):
    # These broad storage-failure classes are not blindly retried: the current
    # policy leaves them for operator diagnosis rather than risking a retry loop.
    error = sqlite3.OperationalError("SQLite storage failure")
    error.sqlite_errorcode = error_code
    assert GovernanceEventProcessor._failure_status(error) == "FAILED_PERMANENT"


# Deterministic regression coverage for two live processors sharing one inbox.
def _live_processor_worker_a(processor, entered, release, invocation_count, effect_db, results):
    def handler(event):
        with invocation_count.get_lock():
            invocation_count.value += 1
        entered.set()
        if not release.wait(20):
            raise RuntimeError("test did not release worker A")
        with sqlite3.connect(effect_db) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS applied_events (event_hash TEXT PRIMARY KEY)")
            conn.execute("INSERT OR IGNORE INTO applied_events(event_hash) VALUES(?)", (event.event_hash,))
    processor.handlers = {"TEST_EVENT": handler}
    results.put(processor.process_next("processor-testnet"))


def _live_processor_worker_b(db_path, event_log, authority, entered_b, invocation_count, effect_db, results):
    def handler(event):
        with invocation_count.get_lock():
            invocation_count.value += 1
        with sqlite3.connect(effect_db) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS applied_events (event_hash TEXT PRIMARY KEY)")
            conn.execute("INSERT OR IGNORE INTO applied_events(event_hash) VALUES(?)", (event.event_hash,))
    processor = GovernanceEventProcessor(
        db_path, event_log, authority, {"TEST_EVENT": handler},
    )
    # Publish the status observed immediately after constructor recovery and
    # before dispatch, so the parent can prove A is still inside its handler.
    results.put(("startup_status", processor.status("processor-testnet", 1)["status"]))
    entered_b.set()
    results.put(("dispatch_result", processor.process_next("processor-testnet")))


def test_second_live_processor_reclaims_and_concurrently_dispatches_active_event(tmp_path):
    import multiprocessing

    context = multiprocessing.get_context("fork")
    invocation_count = context.Value("i", 0)
    a_entered = context.Event()
    a_release = context.Event()
    b_entered = context.Event()
    results = context.Queue()
    effect_db = str(tmp_path / "live-processor-effects.db")

    processor, event, event_log, authority = setup_processor(tmp_path)
    event_id = processor.ingest(event)

    worker_a = context.Process(
        target=_live_processor_worker_a,
        args=(processor, a_entered, a_release, invocation_count, effect_db, results),
    )
    worker_a.start()
    try:
        assert a_entered.wait(10), "worker A did not enter its handler"
        assert processor.status(event.network_id, 1)["status"] == "APPLYING"

        worker_b = context.Process(
            target=_live_processor_worker_b,
            args=(
                processor.db_path, event_log, authority, b_entered,
                invocation_count, effect_db, results,
            ),
        )
        worker_b.start()
        try:
            assert b_entered.wait(10), "worker B did not finish processor startup"
            startup_status = results.get(timeout=10)
            assert startup_status == ("startup_status", "APPLYING")
            assert worker_a.is_alive(), "worker A unexpectedly left its paused handler"

            dispatch_result = results.get(timeout=10)
            assert dispatch_result[0] == "dispatch_result"
            assert dispatch_result[1] is None
            with invocation_count.get_lock():
                assert invocation_count.value == 1

            # B cannot reclaim A's live lease or enter the same handler.
            assert worker_a.is_alive()
            assert processor.get(event_id)["status"] == "APPLYING"
        finally:
            a_release.set()
            worker_b.join(10)
            if worker_b.is_alive():
                worker_b.terminate()
                worker_b.join(5)
            assert worker_b.exitcode == 0
    finally:
        a_release.set()
        worker_a.join(10)
        if worker_a.is_alive():
            worker_a.terminate()
            worker_a.join(5)

    assert worker_a.exitcode == 0
    with invocation_count.get_lock():
        assert invocation_count.value == 1
    with sqlite3.connect(effect_db) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM applied_events WHERE event_hash=?", (event.event_hash,)
        ).fetchone()[0] == 1
    assert processor.status(event.network_id, 1)["status"] == "APPLIED"
    assert processor.status(event.network_id, 1)["attempts"] == 1


def test_processor_reclaims_expired_claim_with_new_fencing_generation(tmp_path):
    calls = []
    processor, event, event_log, authority = setup_processor(
        tmp_path, {"TEST_EVENT": lambda item: calls.append(item.event_hash)}
    )
    event_id = processor.ingest(event)
    with sqlite3.connect(processor.db_path) as conn:
        conn.execute("""
            UPDATE governance_event_inbox
            SET status='APPLYING', worker_id='dead-worker',
                claim_generation=7, lease_expires_at=0
            WHERE event_id=?
        """, (event_id,))

    replacement = GovernanceEventProcessor(
        processor.db_path, event_log, authority,
        {"TEST_EVENT": lambda item: calls.append(item.event_hash)},
    )
    result = replacement.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    assert result["claim_generation"] == 8
    assert result["worker_id"] is None
    assert result["lease_expires_at"] is None
    assert calls == [event.event_hash]


def test_stale_fencing_generation_cannot_finish_new_owners_claim(tmp_path):
    processor, event, _, _ = setup_processor(tmp_path)
    event_id = processor.ingest(event)
    now = processor._now_ms()
    with sqlite3.connect(processor.db_path) as conn:
        conn.execute("""
            UPDATE governance_event_inbox
            SET status='APPLYING', worker_id=?, claim_generation=12,
                lease_expires_at=?
            WHERE event_id=?
        """, (processor.worker_id, now + 10000, event_id))

    # A delayed generation 11 completion must not overwrite generation 12.
    assert processor._finish(event_id, "APPLIED", None, 11) is False
    current = processor.get(event_id)
    assert current["status"] == "APPLYING"
    assert current["claim_generation"] == 12
    assert current["worker_id"] == processor.worker_id



def _stale_resume_worker_a(processor, entered, release, invocation_count, results):
    def handler(event):
        with invocation_count.get_lock():
            invocation_count.value += 1
        entered.set()
        if not release.wait(20):
            raise RuntimeError("test did not release stale worker A")

    processor.handlers = {"TEST_EVENT": handler}
    results.put(("worker_a", processor.process_next("processor-testnet")))


def _stale_resume_worker_b(
    db_path, event_log, authority, invocation_count, results,
):
    def handler(event):
        with invocation_count.get_lock():
            invocation_count.value += 1

    processor = GovernanceEventProcessor(
        db_path, event_log, authority, {"TEST_EVENT": handler},
        claim_lease_ms=300,
    )
    results.put(("worker_b", processor.process_next("processor-testnet")))


def test_stale_worker_resumes_after_reclaim_without_overwriting_new_owner(tmp_path):
    import multiprocessing

    context = multiprocessing.get_context("fork")
    invocation_count = context.Value("i", 0)
    a_entered = context.Event()
    a_release = context.Event()
    results = context.Queue()

    processor, event, event_log, authority = setup_processor(tmp_path)
    processor.claim_lease_ms = 300
    event_id = processor.ingest(event)

    worker_a = context.Process(
        target=_stale_resume_worker_a,
        args=(processor, a_entered, a_release, invocation_count, results),
    )
    worker_a.start()
    try:
        assert a_entered.wait(10), "worker A did not enter its paused handler"
        first_claim = processor.get(event_id)
        assert first_claim["status"] == "APPLYING"
        assert first_claim["claim_generation"] == 1

        # Force the lease to expire while A remains inside its handler.
        with sqlite3.connect(processor.db_path) as conn:
            conn.execute(
                "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
                (event_id,),
            )

        worker_b = context.Process(
            target=_stale_resume_worker_b,
            args=(processor.db_path, event_log, authority, invocation_count, results),
        )
        worker_b.start()
        try:
            label, b_result = results.get(timeout=10)
            assert label == "worker_b"
            assert b_result["status"] == "APPLIED"
            assert b_result["attempts"] == 2
            assert b_result["claim_generation"] == 2
            assert worker_a.is_alive(), "worker A unexpectedly left its paused handler"

            # B has committed while A is still paused. Now let stale A resume.
            a_release.set()
            label, a_result = results.get(timeout=10)
            assert label == "worker_a"
            assert a_result["status"] == "APPLIED"
            assert a_result["claim_generation"] == 2
        finally:
            a_release.set()
            worker_b.join(10)
            if worker_b.is_alive():
                worker_b.terminate()
                worker_b.join(5)
            assert worker_b.exitcode == 0
    finally:
        a_release.set()
        worker_a.join(10)
        if worker_a.is_alive():
            worker_a.terminate()
            worker_a.join(5)

    assert worker_a.exitcode == 0
    with invocation_count.get_lock():
        assert invocation_count.value == 2
    final = processor.get(event_id)
    assert final["status"] == "APPLIED"
    assert final["attempts"] == 2
    assert final["claim_generation"] == 2
    assert final["worker_id"] is None


def _crash_before_claim_commit(processor):
    original_connect = processor._connect

    class ExitBeforeCommit:
        def __init__(self, connection):
            self.connection = connection

        def __enter__(self):
            self.connection.__enter__()
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return self.connection.__exit__(exc_type, exc_value, traceback)

        def execute(self, sql, parameters=()):
            cursor = self.connection.execute(sql, parameters)
            normalized = " ".join(sql.split())
            if normalized.startswith("UPDATE governance_event_inbox") and "status='APPLYING'" in normalized:
                # The UPDATE has executed inside BEGIN IMMEDIATE, but the
                # connection context has not committed. OS exit forces rollback.
                os._exit(31)
            return cursor

    processor._connect = lambda: ExitBeforeCommit(original_connect())
    processor.process_next("processor-testnet")
    os._exit(99)  # The injected crash point must always terminate first.


def _crash_immediately_after_claim_commit(processor):
    processor.handlers = {"TEST_EVENT": lambda event: os._exit(32)}
    processor.process_next("processor-testnet")
    os._exit(99)  # Handler dispatch must terminate the child first.


def test_process_crash_before_claim_commit_leaves_no_partial_ownership(tmp_path):
    context = multiprocessing.get_context("fork")
    processor, event, _, _ = setup_processor(tmp_path)
    event_id = processor.ingest(event)

    worker = context.Process(target=_crash_before_claim_commit, args=(processor,))
    worker.start()
    worker.join(10)
    if worker.is_alive():
        worker.terminate()
        worker.join(5)

    assert worker.exitcode == 31
    row = processor.get(event_id)
    assert row["status"] == "RECEIVED"
    assert row["attempts"] == 0
    assert row["claim_generation"] == 0
    assert row["worker_id"] is None
    assert row["lease_expires_at"] is None


def test_process_crash_after_claim_commit_recovers_with_next_generation(tmp_path):
    context = multiprocessing.get_context("fork")
    processor, event, event_log, authority = setup_processor(tmp_path)
    processor.claim_lease_ms = 300
    event_id = processor.ingest(event)

    worker = context.Process(
        target=_crash_immediately_after_claim_commit, args=(processor,),
    )
    worker.start()
    worker.join(10)
    if worker.is_alive():
        worker.terminate()
        worker.join(5)

    assert worker.exitcode == 32
    claimed = processor.get(event_id)
    assert claimed["status"] == "APPLYING"
    assert claimed["attempts"] == 1
    assert claimed["claim_generation"] == 1
    assert claimed["worker_id"] == processor.worker_id
    assert claimed["lease_expires_at"] is not None

    # Deterministically expire the abandoned lease; recovery is performed by a
    # newly constructed processor with a distinct worker identity.
    with sqlite3.connect(processor.db_path) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
            (event_id,),
        )
    recovered = []
    replacement = GovernanceEventProcessor(
        processor.db_path, event_log, authority,
        {"TEST_EVENT": lambda item: recovered.append(item.event_hash)},
        claim_lease_ms=300,
    )
    assert replacement.worker_id != processor.worker_id
    result = replacement.process_next(event.network_id)

    assert result["status"] == "APPLIED"
    assert result["attempts"] == 2
    assert result["claim_generation"] == 2
    assert recovered == [event.event_hash]
    final = replacement.get(event_id)
    assert final["status"] == "APPLIED"
    assert final["worker_id"] is None
