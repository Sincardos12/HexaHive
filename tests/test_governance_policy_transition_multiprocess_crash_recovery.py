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


def _policy_transition_process(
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
        apply = handlers["GOVERNANCE_POLICY_TRANSITION"]

        def crash_after_apply(item):
            apply(item)
            # Policy history, current binding, audit entry and event receipt
            # have committed before the processor can persist inbox APPLIED.
            os._exit(23)

        handlers["GOVERNANCE_POLICY_TRANSITION"] = crash_after_apply

    processor = GovernanceEventProcessor(
        inbox_path, GovernanceEventLog(event_log_path), authority, handlers,
        claim_lease_ms=300,
    )
    processor.ingest(event)
    ready_queue.put("ready")
    if not start_event.wait(timeout=15):
        raise RuntimeError("policy-transition crash-recovery start barrier timed out")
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


def test_concurrent_policy_transition_crash_and_restart_recover_one_durable_effect(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    registry_path = str(tmp_path / "validators.db")
    governance_path = str(tmp_path / "governance.db")
    registry = ValidatorRegistry(registry_path)

    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0,
    )
    approvers = []
    for index, role in enumerate(("guardian", "coordinator", "assessor")):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(
            f"approver-{index}", private.public_key(),
            roles={"validator", role}, effective_at=0,
        )
        approvers.append((private, role, key_id))

    old_policy = GovernancePolicy.create(
        network_id="governance-policy-transition-crash-multiprocess-testnet",
        epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, _, key_id in approvers],
        threshold=3,
        required_roles=["guardian", "coordinator", "assessor"],
    )
    old_genesis_signature = GovernanceAuthority.sign_genesis_policy(old_policy, genesis)
    authority = GovernanceAuthority(
        governance_path, old_policy, registry,
        genesis_signature=old_genesis_signature,
    )
    registry.require_governance(authority)

    new_policy = GovernancePolicy.create(
        network_id=old_policy.network_id,
        epoch=2,
        genesis_key_id=genesis_id,
        approver_key_ids=old_policy.approver_key_ids,
        threshold=old_policy.threshold,
        required_roles=old_policy.required_roles,
    )
    new_genesis_signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
    now = int(time.time() * 1000)
    effective_at = now + 1_000
    payload = {
        "previous_policy_hash": old_policy.policy_hash,
        "new_policy_snapshot": new_policy.snapshot(),
        "new_policy_hash": new_policy.policy_hash,
        "new_genesis_signature": new_genesis_signature,
        "effective_at": effective_at,
    }
    proposal = GovernanceProposal.create(
        policy=old_policy,
        action="GOVERNANCE_POLICY_TRANSITION",
        payload=payload,
        proposer_key_id=genesis_id,
        private_key=genesis,
        proposal_id="crash-recovered-concurrent-policy-transition",
        created_at=now,
        expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, role, _ in approvers:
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
        network_id=old_policy.network_id,
        sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="GOVERNANCE_POLICY_TRANSITION",
        payload=payload,
        policy_hash=old_policy.policy_hash,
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
        target=_policy_transition_process,
        args=(
            registry_path, governance_path, old_policy, old_genesis_signature, event,
            crash_inbox, crash_event_log, ready_queue, start_event,
            result_queue, True,
        ),
    )
    normal = ctx.Process(
        target=_policy_transition_process,
        args=(
            registry_path, governance_path, old_policy, old_genesis_signature, event,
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

    # The durable policy has advanced. Restart must initialize against the
    # new policy snapshot while replaying the old-policy-certified event.
    restarted_results = ctx.Queue()
    restart_ready = ctx.Queue()
    restart_start = ctx.Event()
    restart_start.set()
    restarted = ctx.Process(
        target=_policy_transition_process,
        args=(
            registry_path, governance_path, new_policy, new_genesis_signature, event,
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

    reopened_registry = ValidatorRegistry(registry_path)
    reopened_authority = GovernanceAuthority(
        governance_path, new_policy, reopened_registry,
        genesis_signature=new_genesis_signature,
    )
    reopened_registry.require_governance(reopened_authority)
    assert reopened_authority.policy.policy_hash == new_policy.policy_hash
    assert [row["policy_hash"] for row in reopened_authority.policy_history()] == [
        old_policy.policy_hash, new_policy.policy_hash,
    ]
    with sqlite3.connect(governance_path) as conn:
        receipt_rows = conn.execute(
            """
            SELECT event_hash,action FROM governance_policy_event_applications
            WHERE event_hash=?
            """,
            (event.event_hash,),
        ).fetchall()
        history_count = conn.execute(
            "SELECT COUNT(*) FROM governance_policy_history WHERE policy_hash=?",
            (new_policy.policy_hash,),
        ).fetchone()[0]
        binding = conn.execute(
            "SELECT policy_hash FROM governance_policy_binding WHERE singleton=1"
        ).fetchone()
    assert receipt_rows == [(event.event_hash, "GOVERNANCE_POLICY_TRANSITION")]
    assert history_count == 1
    assert binding == (new_policy.policy_hash,)
