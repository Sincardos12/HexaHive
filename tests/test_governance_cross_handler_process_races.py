import multiprocessing
import random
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
)
from hexahive.governance_handlers import build_governance_handlers
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry


def _setup_governance(tmp_path, network_id):
    registry_path = str(tmp_path / "validators.db")
    governance_path = str(tmp_path / "governance.db")
    registry = ValidatorRegistry(registry_path)

    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0,
    )
    target = Ed25519PrivateKey.generate()
    target_id = registry.register(
        "target-validator", target.public_key(),
        roles={"validator", "guardian"}, effective_at=0,
    )
    coordinator = Ed25519PrivateKey.generate()
    coordinator_id = registry.register(
        "coordinator", coordinator.public_key(),
        roles={"validator", "coordinator"}, effective_at=0,
    )
    assessor = Ed25519PrivateKey.generate()
    assessor_id = registry.register(
        "assessor", assessor.public_key(),
        roles={"validator", "assessor"}, effective_at=0,
    )

    policy = GovernancePolicy.create(
        network_id=network_id, epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[target_id, coordinator_id, assessor_id],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    genesis_signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    authority = GovernanceAuthority(
        governance_path, policy, registry, genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)
    approvals = [
        (target, "guardian"),
        (coordinator, "coordinator"),
        (assessor, "assessor"),
    ]
    return {
        "registry": registry,
        "registry_path": registry_path,
        "governance_path": governance_path,
        "authority": authority,
        "policy": policy,
        "genesis_signature": genesis_signature,
        "genesis": genesis,
        "target_key_id": target_id,
        "approvals": approvals,
    }


def _certified_event(context, action, payload, proposal_id, now):
    authority = context["authority"]
    policy = context["policy"]
    proposal = GovernanceProposal.create(
        policy=policy, action=action, payload=payload,
        proposer_key_id=policy.genesis_key_id,
        private_key=context["genesis"],
        proposal_id=proposal_id, created_at=now,
        expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private_key, role in context["approvals"]:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role,
                private_key=private_key, signed_at=now + 1,
            ),
            now=now + 2,
        )
    certificate = authority.certificate(proposal_id, now=now + 3)
    return GovernanceEvent.create(
        network_id=policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action=action, payload=payload, policy_hash=policy.policy_hash,
        certificate=certificate, created_at=now + 4,
    )


def _cross_handler_processor_worker(
    registry_path, governance_path, policy, genesis_signature, event,
    inbox_path, event_log_path, ready_queue, start_event, result_queue,
    start_delay=0.0,
):
    try:
        # Each worker owns a distinct registry projection, authority and processor.
        registry = ValidatorRegistry(registry_path)
        authority = GovernanceAuthority(
            governance_path, policy, registry,
            genesis_signature=genesis_signature,
        )
        registry.require_governance(authority)
        processor = GovernanceEventProcessor(
            inbox_path, GovernanceEventLog(event_log_path), authority,
            build_governance_handlers(registry, authority),
        )
        processor.ingest(event)
        ready_queue.put(event.action)
        if not start_event.wait(timeout=30):
            raise RuntimeError("cross-handler race start barrier timed out")
        if start_delay:
            time.sleep(start_delay)
        result = processor.process_next(event.network_id)
        result_queue.put({
            "action": event.action,
            "event_hash": event.event_hash,
            "status": result["status"] if result else None,
            "attempts": result["attempts"] if result else None,
            "last_error": result["last_error"] if result else None,
        })
    except Exception as exc:
        result_queue.put({"error": f"{type(exc).__name__}: {exc}"})


def _run_cross_handler_race(tmp_path, context, events, *, seed=None):
    ctx = multiprocessing.get_context("spawn")
    ready_queue = ctx.Queue()
    result_queue = ctx.Queue()
    start_event = ctx.Event()
    processes = []
    process_order = list(range(len(events)))
    start_delays = {event.action: 0.0 for event in events}
    if seed is not None:
        rng = random.Random(seed)
        rng.shuffle(process_order)
        start_delays = {event.action: rng.uniform(0.0, 0.03) for event in events}
    for index in process_order:
        event = events[index]
        process = ctx.Process(
            target=_cross_handler_processor_worker,
            args=(
                context["registry_path"], context["governance_path"],
                context["policy"], context["genesis_signature"], event,
                str(tmp_path / f"inbox-{index}.db"),
                str(tmp_path / f"event-log-{index}.db"),
                ready_queue, start_event, result_queue,
                start_delays[event.action],
            ),
        )
        process.start()
        processes.append(process)

    ready = [ready_queue.get(timeout=30) for _ in processes]
    assert sorted(ready) == sorted(event.action for event in events)
    start_event.set()
    results = [result_queue.get(timeout=30) for _ in processes]
    for process in processes:
        process.join(timeout=30)
        if process.is_alive():
            process.terminate()
            process.join()
        assert process.exitcode == 0
    assert not [item for item in results if "error" in item]
    return results


def test_concurrent_revoke_and_rotate_serialize_one_atomic_lifecycle_winner(tmp_path):
    context = _setup_governance(tmp_path, "cross-handler-revoke-rotate-race")
    registry = context["registry"]
    old_key_id = context["target_key_id"]
    replacement = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    effective_at = now + 10_000

    revoke_payload = {
        "key_id": old_key_id,
        "validator_id": "target-validator",
        "effective_at": effective_at,
        "registration_version": 1,
    }
    rotate_payload = registry.rotation_governance_payload(
        "target-validator", old_key_id, 1, replacement.public_key(),
        {"validator", "guardian"}, effective_at, 2,
    )
    events = [
        _certified_event(
            context, "VALIDATOR_REVOKE", revoke_payload,
            "cross-handler-revoke-race", now,
        ),
        _certified_event(
            context, "VALIDATOR_ROTATE", rotate_payload,
            "cross-handler-rotate-race", now,
        ),
    ]

    results = _run_cross_handler_race(tmp_path, context, events)
    applied = [item for item in results if item["status"] == "APPLIED"]
    rejected = [item for item in results if item["status"] == "FAILED_PERMANENT"]
    assert len(applied) == 1
    assert len(rejected) == 1
    assert rejected[0]["attempts"] == 1

    reopened = ValidatorRegistry(context["registry_path"])
    old_identity = reopened.resolve(old_key_id, at_time=effective_at + 1)
    assert old_identity is not None and old_identity.active is False
    assert [item["event_type"] for item in reopened.history(old_key_id)] == [
        "REGISTER", "REVOKE",
    ]
    new_key_id = registry.key_id(replacement.public_key())
    new_identity = reopened.resolve(new_key_id, at_time=effective_at + 1)

    with sqlite3.connect(context["registry_path"]) as conn:
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action IN ('VALIDATOR_REVOKE','VALIDATOR_ROTATE')",
        ).fetchall()
        old_revoke_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE key_id=? AND event_type='REVOKE'", (old_key_id,),
        ).fetchone()[0]
        replacement_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (new_key_id,),
        ).fetchone()[0]

    assert len(receipts) == 1
    assert receipts[0] == (applied[0]["event_hash"], applied[0]["action"])
    assert old_revoke_count == 1
    if applied[0]["action"] == "VALIDATOR_ROTATE":
        assert new_identity is not None and new_identity.active is True
        assert replacement_count == 1
        assert [item["event_type"] for item in reopened.history(new_key_id)] == ["REGISTER"]
    else:
        assert applied[0]["action"] == "VALIDATOR_REVOKE"
        assert new_identity is None
        assert replacement_count == 0


@pytest.mark.parametrize(
    ("role_offset_ms", "revoke_offset_ms", "expected_applied"),
    [(10_000, 20_000, 2), (20_000, 10_000, 1)],
)
def test_concurrent_role_change_and_revoke_follow_effective_time_order(
    tmp_path, role_offset_ms, revoke_offset_ms, expected_applied,
):
    context = _setup_governance(
        tmp_path, f"cross-handler-role-revoke-{role_offset_ms}-{revoke_offset_ms}",
    )
    registry = context["registry"]
    key_id = context["target_key_id"]
    now = int(time.time() * 1000)
    role_effective_at = now + role_offset_ms
    revoke_effective_at = now + revoke_offset_ms

    role_payload = registry.role_change_governance_payload(
        "target-validator", key_id, {"validator"}, role_effective_at, 1,
    )
    revoke_payload = {
        "key_id": key_id,
        "validator_id": "target-validator",
        "effective_at": revoke_effective_at,
        "registration_version": 1,
    }
    events = [
        _certified_event(
            context, "VALIDATOR_ROLE_CHANGE", role_payload,
            "cross-handler-role-change-race", now,
        ),
        _certified_event(
            context, "VALIDATOR_REVOKE", revoke_payload,
            "cross-handler-revoke-role-race", now,
        ),
    ]

    results = _run_cross_handler_race(tmp_path, context, events)
    applied = [item for item in results if item["status"] == "APPLIED"]
    rejected = [item for item in results if item["status"] == "FAILED_PERMANENT"]
    assert len(applied) == expected_applied
    assert len(rejected) == 2 - expected_applied

    reopened = ValidatorRegistry(context["registry_path"])
    identity_before_revoke = reopened.resolve(
        key_id, at_time=min(role_effective_at, revoke_effective_at) - 1,
    )
    assert identity_before_revoke is not None

    with sqlite3.connect(context["registry_path"]) as conn:
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action IN ('VALIDATOR_ROLE_CHANGE','VALIDATOR_REVOKE')",
        ).fetchall()
        role_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        revoke_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE key_id=? AND event_type='REVOKE'", (key_id,),
        ).fetchone()[0]

    assert len(receipts) == expected_applied
    assert {row[0] for row in receipts} == {item["event_hash"] for item in applied}
    assert role_count == sum(item["action"] == "VALIDATOR_ROLE_CHANGE" for item in applied)
    assert revoke_count == sum(item["action"] == "VALIDATOR_REVOKE" for item in applied)

    if role_effective_at < revoke_effective_at:
        assert {item["action"] for item in applied} == {
            "VALIDATOR_ROLE_CHANGE", "VALIDATOR_REVOKE",
        }
        assert reopened.resolve(key_id, at_time=role_effective_at + 1).roles == frozenset({"validator"})
        assert reopened.resolve(key_id, at_time=revoke_effective_at + 1).active is False
        assert [item["event_type"] for item in reopened.history(key_id)] == [
            "REGISTER", "ROLE_CHANGE", "REVOKE",
        ]
    else:
        assert len(applied) == 1
        if applied[0]["action"] == "VALIDATOR_ROLE_CHANGE":
            assert reopened.resolve(key_id, at_time=role_effective_at + 1).active is True
            assert reopened.resolve(key_id, at_time=role_effective_at + 1).roles == frozenset({"validator"})
            assert revoke_count == 0
        else:
            assert applied[0]["action"] == "VALIDATOR_REVOKE"
            assert reopened.resolve(key_id, at_time=revoke_effective_at + 1).active is False
            assert role_count == 0
        assert len(reopened.history(key_id)) == 2


@pytest.mark.parametrize(
    ("role_offset_ms", "rotate_offset_ms", "expected_applied"),
    [(10_000, 20_000, 2), (20_000, 10_000, 1)],
)
def test_concurrent_role_change_and_rotation_follow_effective_time_order(
    tmp_path, role_offset_ms, rotate_offset_ms, expected_applied,
):
    context = _setup_governance(
        tmp_path, f"cross-handler-role-rotate-{role_offset_ms}-{rotate_offset_ms}",
    )
    registry = context["registry"]
    old_key_id = context["target_key_id"]
    replacement = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    role_effective_at = now + role_offset_ms
    rotate_effective_at = now + rotate_offset_ms

    role_payload = registry.role_change_governance_payload(
        "target-validator", old_key_id, {"validator"},
        role_effective_at, 1,
    )
    rotate_payload = registry.rotation_governance_payload(
        "target-validator", old_key_id, 1, replacement.public_key(),
        {"validator"}, rotate_effective_at, 2,
    )
    events = [
        _certified_event(
            context, "VALIDATOR_ROLE_CHANGE", role_payload,
            "cross-handler-role-change-rotate-race", now,
        ),
        _certified_event(
            context, "VALIDATOR_ROTATE", rotate_payload,
            "cross-handler-rotate-role-race", now,
        ),
    ]

    results = _run_cross_handler_race(tmp_path, context, events)
    applied = [item for item in results if item["status"] == "APPLIED"]
    rejected = [item for item in results if item["status"] == "FAILED_PERMANENT"]
    assert len(applied) == expected_applied
    assert len(rejected) == 2 - expected_applied

    reopened = ValidatorRegistry(context["registry_path"])
    new_key_id = registry.key_id(replacement.public_key())
    new_identity = reopened.resolve(new_key_id, at_time=max(role_effective_at, rotate_effective_at) + 1)

    with sqlite3.connect(context["registry_path"]) as conn:
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action IN ('VALIDATOR_ROLE_CHANGE','VALIDATOR_ROTATE')",
        ).fetchall()
        role_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
            (old_key_id,),
        ).fetchone()[0]
        old_revoke_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE key_id=? AND event_type='REVOKE'", (old_key_id,),
        ).fetchone()[0]
        replacement_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (new_key_id,),
        ).fetchone()[0]

    assert len(receipts) == expected_applied
    assert {row[0] for row in receipts} == {item["event_hash"] for item in applied}
    assert role_count == sum(item["action"] == "VALIDATOR_ROLE_CHANGE" for item in applied)
    assert old_revoke_count == sum(item["action"] == "VALIDATOR_ROTATE" for item in applied)
    assert replacement_count == old_revoke_count

    if role_effective_at < rotate_effective_at:
        assert {item["action"] for item in applied} == {
            "VALIDATOR_ROLE_CHANGE", "VALIDATOR_ROTATE",
        }
        assert new_identity is not None and new_identity.active is True
        assert [item["event_type"] for item in reopened.history(old_key_id)] == [
            "REGISTER", "ROLE_CHANGE", "REVOKE",
        ]
        assert reopened.resolve(old_key_id, at_time=role_effective_at + 1).roles == frozenset({"validator"})
    else:
        assert len(applied) == 1
        if applied[0]["action"] == "VALIDATOR_ROLE_CHANGE":
            assert new_identity is None
            assert old_revoke_count == 0
            assert reopened.resolve(old_key_id, at_time=role_effective_at + 1).active is True
            assert reopened.resolve(old_key_id, at_time=role_effective_at + 1).roles == frozenset({"validator"})
        else:
            assert applied[0]["action"] == "VALIDATOR_ROTATE"
            assert new_identity is not None and new_identity.active is True
            assert role_count == 0
        assert len(reopened.history(old_key_id)) == 2


def test_concurrent_registration_and_rotation_cannot_claim_same_identity_version(tmp_path):
    context = _setup_governance(tmp_path, "cross-handler-registration-rotation-version")
    registry = context["registry"]
    old_key_id = context["target_key_id"]
    replacement_for_rotation = Ed25519PrivateKey.generate()
    replacement_for_registration = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    effective_at = now + 10_000

    registration_payload = registry.registration_governance_payload(
        "target-validator", replacement_for_registration.public_key(),
        {"validator", "guardian"}, effective_at, 2,
    )
    rotation_payload = registry.rotation_governance_payload(
        "target-validator", old_key_id, 1,
        replacement_for_rotation.public_key(),
        {"validator", "guardian"}, effective_at, 2,
    )
    events = [
        _certified_event(
            context, "VALIDATOR_REGISTER", registration_payload,
            "cross-handler-register-version-race", now,
        ),
        _certified_event(
            context, "VALIDATOR_ROTATE", rotation_payload,
            "cross-handler-rotate-version-race", now,
        ),
    ]

    results = _run_cross_handler_race(tmp_path, context, events)
    applied = [item for item in results if item["status"] == "APPLIED"]
    rejected = [item for item in results if item["status"] == "FAILED_PERMANENT"]
    assert len(applied) == 1, f"expected one applied event, results={results!r}"
    assert len(rejected) == 1, f"expected one rejected event, results={results!r}"

    reopened = ValidatorRegistry(context["registry_path"])
    rotation_key_id = registry.key_id(replacement_for_rotation.public_key())
    registration_key_id = registry.key_id(replacement_for_registration.public_key())
    with sqlite3.connect(context["registry_path"]) as conn:
        version_two_rows = conn.execute(
            "SELECT key_id FROM validator_registry_events "
            "WHERE validator_id='target-validator' AND event_type='REGISTER' "
            "AND registration_version=2",
        ).fetchall()
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action IN ('VALIDATOR_REGISTER','VALIDATOR_ROTATE')",
        ).fetchall()

    assert len(version_two_rows) == 1
    assert len(receipts) == 1
    assert receipts[0] == (applied[0]["event_hash"], applied[0]["action"])
    if applied[0]["action"] == "VALIDATOR_ROTATE":
        assert reopened.resolve(rotation_key_id, at_time=effective_at + 1).active is True
        assert reopened.resolve(registration_key_id) is None
        assert reopened.resolve(old_key_id, at_time=effective_at + 1).active is False
    else:
        assert applied[0]["action"] == "VALIDATOR_REGISTER"
        assert reopened.resolve(registration_key_id, at_time=effective_at + 1).active is True
        assert reopened.resolve(rotation_key_id) is None
        assert reopened.resolve(old_key_id, at_time=effective_at + 1).active is True


def _crash_after_registry_commit_worker(
    registry_path, governance_path, policy, genesis_signature, event,
    inbox_path, event_log_path, committed_event,
):
    registry = ValidatorRegistry(registry_path)
    authority = GovernanceAuthority(
        governance_path, policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)
    processor = GovernanceEventProcessor(
        inbox_path, GovernanceEventLog(event_log_path), authority,
        build_governance_handlers(registry, authority), claim_lease_ms=3000,
    )
    processor.ingest(event)
    handler = processor.handlers[event.action]

    def commit_then_terminate(item, execution_context):
        handler(item, execution_context)
        committed_event.set()
        import os
        os._exit(73)

    processor.handlers[event.action] = commit_then_terminate
    processor.process_next(event.network_id)



def _crash_during_receipt_replay_worker(
    registry_path, governance_path, policy, genesis_signature, event,
    inbox_path, event_log_path, replayed_event,
):
    registry = ValidatorRegistry(registry_path)
    authority = GovernanceAuthority(
        governance_path, policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)
    processor = GovernanceEventProcessor(
        inbox_path, GovernanceEventLog(event_log_path), authority,
        build_governance_handlers(registry, authority), claim_lease_ms=300,
    )
    handler = processor.handlers[event.action]

    def replay_receipt_then_terminate(item, execution_context):
        # The durable receipt already exists. The handler must return its
        # recorded result without inserting a second lifecycle mutation.
        handler(item, execution_context)
        replayed_event.put("receipt-replayed-before-inbox-applied")
        replayed_event.close()
        replayed_event.join_thread()
        import os
        os._exit(74)

    processor.handlers[event.action] = replay_receipt_then_terminate
    processor.process_next(event.network_id)


def test_cross_handler_conflict_and_crash_after_commit_replay_once(tmp_path):
    context = _setup_governance(tmp_path, "cross-handler-crash-replay")
    registry = context["registry"]
    old_key_id = context["target_key_id"]
    replacement = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    effective_at = now + 10_000

    revoke_payload = {
        "key_id": old_key_id,
        "validator_id": "target-validator",
        "effective_at": effective_at,
        "registration_version": 1,
    }
    rotate_payload = registry.rotation_governance_payload(
        "target-validator", old_key_id, 1, replacement.public_key(),
        {"validator", "guardian"}, effective_at, 2,
    )
    revoke_event = _certified_event(
        context, "VALIDATOR_REVOKE", revoke_payload,
        "cross-handler-crash-revoke", now,
    )
    rotate_event = _certified_event(
        context, "VALIDATOR_ROTATE", rotate_payload,
        "cross-handler-crash-rotate", now,
    )

    ctx = multiprocessing.get_context("spawn")
    committed_event = ctx.Event()
    revoke_inbox = str(tmp_path / "crash-revoke-inbox.db")
    revoke_event_log = str(tmp_path / "crash-revoke-event-log.db")
    crashing_process = ctx.Process(
        target=_crash_after_registry_commit_worker,
        args=(
            context["registry_path"], context["governance_path"],
            context["policy"], context["genesis_signature"], revoke_event,
            revoke_inbox, revoke_event_log, committed_event,
        ),
    )
    crashing_process.start()
    assert committed_event.wait(timeout=30)
    crashing_process.join(timeout=30)
    assert not crashing_process.is_alive()
    assert crashing_process.exitcode == 73

    ready_queue = ctx.Queue()
    result_queue = ctx.Queue()
    start_event = ctx.Event()
    rotation_process = ctx.Process(
        target=_cross_handler_processor_worker,
        args=(
            context["registry_path"], context["governance_path"],
            context["policy"], context["genesis_signature"], rotate_event,
            str(tmp_path / "crash-rotate-inbox.db"),
            str(tmp_path / "crash-rotate-event-log.db"),
            ready_queue, start_event, result_queue,
        ),
    )
    rotation_process.start()
    assert ready_queue.get(timeout=30) == "VALIDATOR_ROTATE"
    start_event.set()
    rotation_result = result_queue.get(timeout=30)
    rotation_process.join(timeout=30)
    assert not rotation_process.is_alive()
    assert rotation_process.exitcode == 0
    assert rotation_result["status"] == "FAILED_PERMANENT"

    # Restart the crashed revoke processor. Its APPLYING inbox row is recovered
    # to FAILED_RETRYABLE; the handler sees the durable receipt and replays once.
    reopened_registry = ValidatorRegistry(context["registry_path"])
    reopened_authority = GovernanceAuthority(
        context["governance_path"], context["policy"], reopened_registry,
        genesis_signature=context["genesis_signature"],
    )
    reopened_registry.require_governance(reopened_authority)
    restarted_processor = GovernanceEventProcessor(
        revoke_inbox, GovernanceEventLog(revoke_event_log), reopened_authority,
        build_governance_handlers(reopened_registry, reopened_authority),
    )
    with sqlite3.connect(revoke_inbox) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
            (GovernanceEventProcessor.event_id(revoke_event),),
        )
    before_retry = restarted_processor.status(revoke_event.network_id, 1)
    assert before_retry is not None
    assert before_retry["status"] == "APPLYING"
    assert before_retry["attempts"] == 1

    replay_crash_queue = ctx.Queue()
    replay_crashing_process = ctx.Process(
        target=_crash_during_receipt_replay_worker,
        args=(
            context["registry_path"], context["governance_path"],
            context["policy"], context["genesis_signature"], revoke_event,
            revoke_inbox, revoke_event_log, replay_crash_queue,
        ),
    )
    replay_crashing_process.start()
    assert replay_crash_queue.get(timeout=30) == "receipt-replayed-before-inbox-applied"
    replay_crashing_process.join(timeout=30)
    assert not replay_crashing_process.is_alive()
    assert replay_crashing_process.exitcode == 74

    # A second interruption during receipt-based replay is also recoverable.
    final_registry_projection = ValidatorRegistry(context["registry_path"])
    final_authority = GovernanceAuthority(
        context["governance_path"], context["policy"], final_registry_projection,
        genesis_signature=context["genesis_signature"],
    )
    final_registry_projection.require_governance(final_authority)
    final_processor = GovernanceEventProcessor(
        revoke_inbox, GovernanceEventLog(revoke_event_log), final_authority,
        build_governance_handlers(final_registry_projection, final_authority),
    )
    with sqlite3.connect(revoke_inbox) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
            (GovernanceEventProcessor.event_id(revoke_event),),
        )
    after_replay_crash = final_processor.status(revoke_event.network_id, 1)
    assert after_replay_crash is not None
    assert after_replay_crash["status"] == "APPLYING"
    assert after_replay_crash["attempts"] == 2
    replay_result = final_processor.process_next(revoke_event.network_id)
    assert replay_result is not None
    assert replay_result["status"] == "APPLIED"
    assert replay_result["attempts"] == 3

    final_registry = ValidatorRegistry(context["registry_path"])
    old_identity = final_registry.resolve(old_key_id, at_time=effective_at + 1)
    assert old_identity is not None and old_identity.active is False
    new_key_id = registry.key_id(replacement.public_key())
    assert final_registry.resolve(new_key_id) is None
    assert [item["event_type"] for item in final_registry.history(old_key_id)] == [
        "REGISTER", "REVOKE",
    ]

    with sqlite3.connect(context["registry_path"]) as conn:
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action IN ('VALIDATOR_REVOKE','VALIDATOR_ROTATE')",
        ).fetchall()
        old_revoke_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE key_id=? AND event_type='REVOKE'", (old_key_id,),
        ).fetchone()[0]
        replacement_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (new_key_id,),
        ).fetchone()[0]

    assert receipts == [(revoke_event.event_hash, "VALIDATOR_REVOKE")]
    assert old_revoke_count == 1
    assert replacement_count == 0


def test_repeated_cross_handler_races_are_reproducible_and_leave_reloadable_state(tmp_path):
    """Repeat each lifecycle race with seeded process order and post-barrier jitter."""
    seed = 20270101
    rng = random.Random(seed)
    scenarios = [
        "revoke_rotate", "role_revoke", "role_rotate", "register_rotate",
    ] * 2
    rng.shuffle(scenarios)

    for iteration, scenario in enumerate(scenarios):
        iteration_dir = tmp_path / f"iteration-{iteration:02d}-{scenario}"
        iteration_dir.mkdir()
        context = _setup_governance(
            iteration_dir, f"cross-handler-stress-{seed}-{iteration}-{scenario}",
        )
        registry = context["registry"]
        old_key_id = context["target_key_id"]
        now = int(time.time() * 1000)
        first_effective = now + 5_000
        later_effective = now + 10_000
        events = []
        rotation_key_id = None
        registration_key_id = None

        if scenario == "revoke_rotate":
            replacement = Ed25519PrivateKey.generate()
            revoke_payload = {
                "key_id": old_key_id, "validator_id": "target-validator",
                "effective_at": later_effective, "registration_version": 1,
            }
            rotate_payload = registry.rotation_governance_payload(
                "target-validator", old_key_id, 1, replacement.public_key(),
                {"validator", "guardian"}, later_effective, 2,
            )
            events = [
                _certified_event(
                    context, "VALIDATOR_REVOKE", revoke_payload,
                    f"stress-{iteration}-revoke", now,
                ),
                _certified_event(
                    context, "VALIDATOR_ROTATE", rotate_payload,
                    f"stress-{iteration}-rotate", now,
                ),
            ]
            rotation_key_id = registry.key_id(replacement.public_key())
            expected_applied = 1
        elif scenario == "role_revoke":
            role_payload = registry.role_change_governance_payload(
                "target-validator", old_key_id, {"validator"},
                first_effective, 1,
            )
            revoke_payload = {
                "key_id": old_key_id, "validator_id": "target-validator",
                "effective_at": later_effective, "registration_version": 1,
            }
            events = [
                _certified_event(
                    context, "VALIDATOR_ROLE_CHANGE", role_payload,
                    f"stress-{iteration}-role", now,
                ),
                _certified_event(
                    context, "VALIDATOR_REVOKE", revoke_payload,
                    f"stress-{iteration}-revoke", now,
                ),
            ]
            expected_applied = 2
        elif scenario == "role_rotate":
            replacement = Ed25519PrivateKey.generate()
            role_payload = registry.role_change_governance_payload(
                "target-validator", old_key_id, {"validator"},
                first_effective, 1,
            )
            rotate_payload = registry.rotation_governance_payload(
                "target-validator", old_key_id, 1, replacement.public_key(),
                {"validator"}, later_effective, 2,
            )
            events = [
                _certified_event(
                    context, "VALIDATOR_ROLE_CHANGE", role_payload,
                    f"stress-{iteration}-role", now,
                ),
                _certified_event(
                    context, "VALIDATOR_ROTATE", rotate_payload,
                    f"stress-{iteration}-rotate", now,
                ),
            ]
            rotation_key_id = registry.key_id(replacement.public_key())
            expected_applied = 2
        else:
            replacement_for_rotation = Ed25519PrivateKey.generate()
            replacement_for_registration = Ed25519PrivateKey.generate()
            registration_payload = registry.registration_governance_payload(
                "target-validator", replacement_for_registration.public_key(),
                {"validator", "guardian"}, later_effective, 2,
            )
            rotate_payload = registry.rotation_governance_payload(
                "target-validator", old_key_id, 1,
                replacement_for_rotation.public_key(),
                {"validator", "guardian"}, later_effective, 2,
            )
            events = [
                _certified_event(
                    context, "VALIDATOR_REGISTER", registration_payload,
                    f"stress-{iteration}-register", now,
                ),
                _certified_event(
                    context, "VALIDATOR_ROTATE", rotate_payload,
                    f"stress-{iteration}-rotate", now,
                ),
            ]
            rotation_key_id = registry.key_id(replacement_for_rotation.public_key())
            registration_key_id = registry.key_id(replacement_for_registration.public_key())
            expected_applied = 1

        results = _run_cross_handler_race(
            iteration_dir, context, events, seed=seed + iteration,
        )
        applied = [item for item in results if item["status"] == "APPLIED"]
        rejected = [item for item in results if item["status"] == "FAILED_PERMANENT"]
        assert len(applied) == expected_applied, (
            f"seed={seed} iteration={iteration} scenario={scenario} "
            f"unexpected applied results: {results!r}"
        )
        assert len(rejected) == 2 - expected_applied, (
            f"seed={seed} iteration={iteration} scenario={scenario} "
            f"unexpected rejected results: {results!r}"
        )

        reopened = ValidatorRegistry(context["registry_path"])
        # Force full lifecycle reconstruction for every identity touched by the race.
        touched_keys = {old_key_id}
        if rotation_key_id:
            touched_keys.add(rotation_key_id)
        if registration_key_id:
            touched_keys.add(registration_key_id)
        for key_id in touched_keys:
            reopened.history(key_id)

        with sqlite3.connect(context["registry_path"]) as conn:
            receipts = conn.execute(
                "SELECT event_hash,action FROM validator_registry_event_applications "
                "WHERE action IN ('VALIDATOR_REVOKE','VALIDATOR_ROTATE',"
                "'VALIDATOR_ROLE_CHANGE','VALIDATOR_REGISTER')",
            ).fetchall()
            duplicate_versions = conn.execute(
                "SELECT validator_id,registration_version,COUNT(*) "
                "FROM validator_registry_events "
                "WHERE validator_id='target-validator' AND event_type='REGISTER' "
                "GROUP BY validator_id,registration_version HAVING COUNT(*) > 1",
            ).fetchall()
            old_revokes = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_events "
                "WHERE key_id=? AND event_type='REVOKE'", (old_key_id,),
            ).fetchone()[0]
            rotation_rows = (
                conn.execute(
                    "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
                    (rotation_key_id,),
                ).fetchone()[0] if rotation_key_id else 0
            )
            registration_rows = (
                conn.execute(
                    "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
                    (registration_key_id,),
                ).fetchone()[0] if registration_key_id else 0
            )

        expected_receipts = {(item["event_hash"], item["action"]) for item in applied}
        assert set(receipts) == expected_receipts, (
            f"seed={seed} iteration={iteration} scenario={scenario} "
            f"receipt mismatch: {receipts!r} vs {expected_receipts!r}"
        )
        assert len(receipts) == expected_applied
        assert duplicate_versions == [], (
            f"seed={seed} iteration={iteration} scenario={scenario} "
            f"duplicate validator versions: {duplicate_versions!r}"
        )
        assert old_revokes == sum(
            item["action"] == "VALIDATOR_ROTATE" for item in applied
        ) + sum(
            item["action"] == "VALIDATOR_REVOKE" for item in applied
        )
        assert rotation_rows == sum(
            item["action"] == "VALIDATOR_ROTATE" for item in applied
        )
        assert registration_rows == sum(
            item["action"] == "VALIDATOR_REGISTER" for item in applied
        )

        if scenario == "role_revoke":
            assert [item["event_type"] for item in reopened.history(old_key_id)] == [
                "REGISTER", "ROLE_CHANGE", "REVOKE",
            ]
        elif scenario == "role_rotate":
            assert [item["event_type"] for item in reopened.history(old_key_id)] == [
                "REGISTER", "ROLE_CHANGE", "REVOKE",
            ]
        elif scenario == "revoke_rotate":
            assert [item["event_type"] for item in reopened.history(old_key_id)] == [
                "REGISTER", "REVOKE",
            ]
        else:
            assert len(reopened.history(old_key_id)) == (
                2 if any(item["action"] == "VALIDATOR_ROTATE" for item in applied) else 1
            )
            assert len(reopened.history(rotation_key_id)) == (
                1 if any(item["action"] == "VALIDATOR_ROTATE" for item in applied) else 0
            )
            assert len(reopened.history(registration_key_id)) == (
                1 if any(item["action"] == "VALIDATOR_REGISTER" for item in applied) else 0
            )



def test_registration_and_registration_for_same_version_serialize_one_winner(tmp_path):
    context = _setup_governance(tmp_path, "cross-handler-register-register-version")
    registry = context["registry"]
    old_key_id = context["target_key_id"]
    first_key = Ed25519PrivateKey.generate()
    second_key = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    effective_at = now + 10_000

    payloads = [
        registry.registration_governance_payload(
            "target-validator", key.public_key(), {"validator", "guardian"},
            effective_at, 2,
        )
        for key in (first_key, second_key)
    ]
    events = [
        _certified_event(
            context, "VALIDATOR_REGISTER", payload,
            f"cross-handler-register-register-{index}", now,
        )
        for index, payload in enumerate(payloads)
    ]

    results = _run_cross_handler_race(tmp_path, context, events)
    applied = [item for item in results if item["status"] == "APPLIED"]
    rejected = [item for item in results if item["status"] == "FAILED_PERMANENT"]
    assert len(applied) == 1, f"registration race results={results!r}"
    assert len(rejected) == 1, f"registration race results={results!r}"

    reopened = ValidatorRegistry(context["registry_path"])
    key_ids = [registry.key_id(key.public_key()) for key in (first_key, second_key)]
    winner = next(
        key_id for key_id in key_ids
        if reopened.resolve(key_id, at_time=effective_at + 1) is not None
    )
    loser = next(key_id for key_id in key_ids if key_id != winner)
    assert reopened.resolve(winner, at_time=effective_at + 1).active is True
    assert reopened.resolve(loser) is None
    assert reopened.resolve(old_key_id, at_time=effective_at + 1).active is True

    with sqlite3.connect(context["registry_path"]) as conn:
        version_two = conn.execute(
            "SELECT key_id FROM validator_registry_events "
            "WHERE validator_id='target-validator' AND registration_version=2 "
            "AND event_type='REGISTER'",
        ).fetchall()
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action='VALIDATOR_REGISTER'",
        ).fetchall()
    assert version_two == [(winner,)]
    assert receipts == [(applied[0]["event_hash"], "VALIDATOR_REGISTER")]


def test_registration_of_next_version_and_revoke_of_previous_version_both_apply(tmp_path):
    context = _setup_governance(tmp_path, "cross-handler-register-revoke-next-version")
    registry = context["registry"]
    old_key_id = context["target_key_id"]
    replacement = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    effective_at = now + 10_000

    registration_payload = registry.registration_governance_payload(
        "target-validator", replacement.public_key(),
        {"validator", "guardian"}, effective_at, 2,
    )
    revoke_payload = {
        "key_id": old_key_id, "validator_id": "target-validator",
        "effective_at": effective_at, "registration_version": 1,
    }
    events = [
        _certified_event(
            context, "VALIDATOR_REGISTER", registration_payload,
            "cross-handler-register-next-version", now,
        ),
        _certified_event(
            context, "VALIDATOR_REVOKE", revoke_payload,
            "cross-handler-revoke-previous-version", now,
        ),
    ]

    results = _run_cross_handler_race(tmp_path, context, events)
    applied = [item for item in results if item["status"] == "APPLIED"]
    assert len(applied) == 2, f"registration/revoke race results={results!r}"

    reopened = ValidatorRegistry(context["registry_path"])
    new_key_id = registry.key_id(replacement.public_key())
    old_identity = reopened.resolve(old_key_id, at_time=effective_at + 1)
    new_identity = reopened.resolve(new_key_id, at_time=effective_at + 1)
    assert old_identity is not None and old_identity.active is False
    assert new_identity is not None and new_identity.active is True
    assert [item["event_type"] for item in reopened.history(old_key_id)] == [
        "REGISTER", "REVOKE",
    ]
    assert [item["event_type"] for item in reopened.history(new_key_id)] == ["REGISTER"]

    with sqlite3.connect(context["registry_path"]) as conn:
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action IN ('VALIDATOR_REGISTER','VALIDATOR_REVOKE')",
        ).fetchall()
    assert set(receipts) == {(item["event_hash"], item["action"]) for item in applied}
    assert len(receipts) == 2


def test_registration_of_next_version_and_role_change_of_previous_version_both_apply(tmp_path):
    context = _setup_governance(tmp_path, "cross-handler-register-role-next-version")
    registry = context["registry"]
    old_key_id = context["target_key_id"]
    replacement = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    role_effective_at = now + 5_000
    registration_effective_at = now + 10_000

    role_payload = registry.role_change_governance_payload(
        "target-validator", old_key_id, {"validator"}, role_effective_at, 1,
    )
    registration_payload = registry.registration_governance_payload(
        "target-validator", replacement.public_key(),
        {"validator", "guardian"}, registration_effective_at, 2,
    )
    events = [
        _certified_event(
            context, "VALIDATOR_ROLE_CHANGE", role_payload,
            "cross-handler-role-change-previous-version", now,
        ),
        _certified_event(
            context, "VALIDATOR_REGISTER", registration_payload,
            "cross-handler-register-next-version-role", now,
        ),
    ]

    results = _run_cross_handler_race(tmp_path, context, events)
    applied = [item for item in results if item["status"] == "APPLIED"]
    assert len(applied) == 2, f"registration/role race results={results!r}"

    reopened = ValidatorRegistry(context["registry_path"])
    new_key_id = registry.key_id(replacement.public_key())
    old_identity = reopened.resolve(old_key_id, at_time=role_effective_at + 1)
    new_identity = reopened.resolve(new_key_id, at_time=registration_effective_at + 1)
    assert old_identity is not None and old_identity.active is True
    assert old_identity.roles == frozenset({"validator"})
    assert new_identity is not None and new_identity.active is True
    assert new_identity.roles == frozenset({"validator", "guardian"})
    assert [item["event_type"] for item in reopened.history(old_key_id)] == [
        "REGISTER", "ROLE_CHANGE",
    ]
    assert [item["event_type"] for item in reopened.history(new_key_id)] == ["REGISTER"]

    with sqlite3.connect(context["registry_path"]) as conn:
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action IN ('VALIDATOR_REGISTER','VALIDATOR_ROLE_CHANGE')",
        ).fetchall()
    assert set(receipts) == {(item["event_hash"], item["action"]) for item in applied}
    assert len(receipts) == 2
