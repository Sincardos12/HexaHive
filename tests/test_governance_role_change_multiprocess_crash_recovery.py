import multiprocessing
import os
import sqlite3
import time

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


def _role_change_process(
    registry_path, governance_path, policy, genesis_signature, event,
    inbox_path, event_log_path, ready_queue, start_event, result_queue,
    crash_after_durable_apply=False,
):
    registry = ValidatorRegistry(registry_path)
    authority = GovernanceAuthority(
        governance_path, policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)
    handlers = build_governance_handlers(registry, authority)
    if crash_after_durable_apply:
        apply = handlers["VALIDATOR_ROLE_CHANGE"]

        def crash_after_apply(item):
            apply(item)
            # The role history row and event receipt are durable before exit.
            os._exit(23)

        handlers["VALIDATOR_ROLE_CHANGE"] = crash_after_apply

    processor = GovernanceEventProcessor(
        inbox_path, GovernanceEventLog(event_log_path), authority, handlers,
        claim_lease_ms=300,
    )
    processor.ingest(event)
    ready_queue.put("ready")
    if not start_event.wait(timeout=15):
        raise RuntimeError("role-change crash-recovery start barrier timed out")
    if not crash_after_durable_apply:
        status = processor.status(event.network_id, event.sequence)
        result_queue.put({
            "recovered_status": status["status"] if status else None,
            "recovered_attempts": status["attempts"] if status else None,
        })
        if status and status["status"] == "APPLYING":
            # The prior process died without releasing its short test lease.
            time.sleep(0.4)
        result = processor.process_next(event.network_id)
        result_queue.put({
            "status": result["status"] if result else None,
            "attempts": result["attempts"] if result else None,
            "last_error": result["last_error"] if result else None,
        })
    else:
        processor.process_next(event.network_id)
        result_queue.put({"unexpected": "crashing worker returned"})


def test_concurrent_role_change_crash_and_process_restart_recover_one_durable_effect(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    registry_path = str(tmp_path / "validators.db")
    governance_path = str(tmp_path / "governance.db")
    registry = ValidatorRegistry(registry_path)

    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0,
    )
    target = Ed25519PrivateKey.generate()
    target_id = registry.register(
        "target-guardian", target.public_key(),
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
        network_id="governance-role-change-crash-multiprocess-testnet",
        epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[target_id, coordinator_id, assessor_id],
        threshold=3,
        required_roles=["guardian", "coordinator", "assessor"],
    )
    genesis_signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    authority = GovernanceAuthority(
        governance_path, policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)

    now = int(time.time() * 1000)
    effective_at = now + 1_000
    payload = registry.role_change_governance_payload(
        "target-guardian", target_id, {"validator"}, effective_at, 1,
    )
    proposal = GovernanceProposal.create(
        policy=policy,
        action="VALIDATOR_ROLE_CHANGE",
        payload=payload,
        proposer_key_id=genesis_id,
        private_key=genesis,
        proposal_id="crash-recovered-concurrent-validator-role-change",
        created_at=now,
        expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, role in (
        (target, "guardian"),
        (coordinator, "coordinator"),
        (assessor, "assessor"),
    ):
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal,
                approver_role=role,
                private_key=private,
                signed_at=now + 1,
            ),
            now=now + 2,
        )
    certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    event = GovernanceEvent.create(
        network_id=policy.network_id,
        sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="VALIDATOR_ROLE_CHANGE",
        payload=payload,
        policy_hash=policy.policy_hash,
        certificate=certificate,
        created_at=now + 4,
    )

    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    crash_inbox = str(tmp_path / "crash-inbox.db")
    crash_event_log = str(tmp_path / "crash-event-log.db")
    normal_inbox = str(tmp_path / "normal-inbox.db")
    normal_event_log = str(tmp_path / "normal-event-log.db")

    crashing = ctx.Process(
        target=_role_change_process,
        args=(
            registry_path, governance_path, policy, genesis_signature, event,
            crash_inbox, crash_event_log, ready_queue, start_event,
            result_queue, True,
        ),
    )
    normal = ctx.Process(
        target=_role_change_process,
        args=(
            registry_path, governance_path, policy, genesis_signature, event,
            normal_inbox, normal_event_log, ready_queue, start_event,
            result_queue, False,
        ),
    )

    normal.start()
    crashing.start()
    assert [ready_queue.get(timeout=20) for _ in range(2)] == ["ready", "ready"]
    start_event.set()

    crashing.join(timeout=20)
    normal.join(timeout=20)
    if crashing.is_alive():
        crashing.terminate()
        crashing.join()
    if normal.is_alive():
        normal.terminate()
        normal.join()
    assert crashing.exitcode == 23
    assert normal.exitcode == 0

    normal_results = [result_queue.get(timeout=20) for _ in range(2)]
    assert normal_results[0]["recovered_status"] in {"RECEIVED", "APPLYING"}
    assert normal_results[1] == {
        "status": "APPLIED", "attempts": 1, "last_error": None,
    }

    restarted_results = ctx.Queue()
    restart_ready = ctx.Queue()
    restart_start = ctx.Event()
    restart_start.set()
    restarted = ctx.Process(
        target=_role_change_process,
        args=(
            registry_path, governance_path, policy, genesis_signature, event,
            crash_inbox, crash_event_log, restart_ready, restart_start,
            restarted_results, False,
        ),
    )
    restarted.start()
    assert restart_ready.get(timeout=20) == "ready"
    recovered = [restarted_results.get(timeout=20) for _ in range(2)]
    restarted.join(timeout=20)
    if restarted.is_alive():
        restarted.terminate()
        restarted.join()
    assert restarted.exitcode == 0
    assert recovered == [
        {"recovered_status": "APPLYING", "recovered_attempts": 1},
        {"status": "APPLIED", "attempts": 2, "last_error": None},
    ]

    durable_registry = ValidatorRegistry(registry_path)
    before = durable_registry.resolve(target_id, at_time=effective_at - 1)
    after = durable_registry.resolve(target_id, at_time=effective_at + 1)
    assert before is not None
    assert before.roles == frozenset({"validator", "guardian"})
    assert after is not None
    assert after.roles == frozenset({"validator"})
    assert [item["event_type"] for item in durable_registry.history(target_id)] == [
        "REGISTER", "ROLE_CHANGE",
    ]
    with sqlite3.connect(registry_path) as conn:
        receipt_rows = conn.execute(
            """
            SELECT event_hash,action FROM validator_registry_event_applications
            WHERE event_hash=?
            """,
            (event.event_hash,),
        ).fetchall()
        role_change_count = conn.execute(
            """
            SELECT COUNT(*) FROM validator_registry_role_events
            WHERE key_id=? AND effective_at=?
            """,
            (target_id, effective_at),
        ).fetchone()[0]
    assert receipt_rows == [(event.event_hash, "VALIDATOR_ROLE_CHANGE")]
    assert role_change_count == 1
