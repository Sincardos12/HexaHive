import multiprocessing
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


def _apply_conflicting_role_change_worker(
    registry_path, governance_path, policy, genesis_signature, event,
    inbox_path, event_log_path, ready_queue, start_event, result_queue,
):
    try:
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
        ready_queue.put("ready")
        if not start_event.wait(timeout=15):
            raise RuntimeError("role-change conflict start barrier timed out")

        first = processor.process_next(event.network_id)
        retry = None
        if first and first["status"] == "FAILED_RETRYABLE":
            retry = processor.process_next(event.network_id)
        result_queue.put({
            "event_hash": event.event_hash,
            "first_status": first["status"] if first else None,
            "first_attempts": first["attempts"] if first else None,
            "retry_status": retry["status"] if retry else None,
            "retry_attempts": retry["attempts"] if retry else None,
            "last_error": (retry or first)["last_error"] if (retry or first) else None,
        })
    except Exception as exc:
        result_queue.put({"error": f"{type(exc).__name__}: {exc}"})


def test_conflicting_certified_role_changes_are_serialized_across_processes(tmp_path):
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
    approvers = []
    for index, role in enumerate(("guardian", "coordinator", "assessor")):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(
            f"approver-{index}", private.public_key(),
            roles={"validator", role}, effective_at=0,
        )
        approvers.append((private, key_id, role))

    policy = GovernancePolicy.create(
        network_id="governance-role-change-conflict-multiprocess-testnet",
        epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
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
    event_roles = ({"validator"}, {"validator", "assessor"})
    events = []
    for index, roles in enumerate(event_roles):
        payload = registry.role_change_governance_payload(
            "target-guardian", target_id, roles, effective_at, 1,
        )
        proposal = GovernanceProposal.create(
            policy=policy,
            action="VALIDATOR_ROLE_CHANGE",
            payload=payload,
            proposer_key_id=genesis_id,
            private_key=genesis,
            proposal_id=f"conflicting-role-change-{index}",
            created_at=now,
            expires_at=now + 120_000,
        )
        authority.submit_proposal(proposal)
        for private, role in (
            (approvers[0][0], "guardian"),
            (approvers[1][0], "coordinator"),
            (approvers[2][0], "assessor"),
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
        events.append(GovernanceEvent.create(
            network_id=policy.network_id,
            sequence=1,
            previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
            action="VALIDATOR_ROLE_CHANGE",
            payload=payload,
            policy_hash=policy.policy_hash,
            certificate=certificate,
            created_at=now + 4,
        ))

    assert events[0].event_hash != events[1].event_hash
    assert events[0].payload != events[1].payload
    assert events[0].payload["effective_at"] == events[1].payload["effective_at"]

    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    processes = [
        ctx.Process(
            target=_apply_conflicting_role_change_worker,
            args=(
                registry_path, governance_path, policy, genesis_signature, event,
                str(tmp_path / f"inbox-{index}.db"),
                str(tmp_path / f"event-log-{index}.db"),
                ready_queue, start_event, result_queue,
            ),
        )
        for index, event in enumerate(events)
    ]
    for process in processes:
        process.start()

    assert [ready_queue.get(timeout=20) for _ in processes] == ["ready", "ready"]
    start_event.set()
    results = [result_queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join()
        assert process.exitcode == 0

    assert all("error" not in result for result in results)
    applied = [result for result in results if result["first_status"] == "APPLIED"]
    rejected = [result for result in results if result["first_status"] == "FAILED_RETRYABLE"]
    assert len(applied) == 1
    assert len(rejected) == 1
    assert applied[0]["first_attempts"] == 1
    assert applied[0]["retry_status"] is None
    assert rejected[0]["first_attempts"] == 1
    assert rejected[0]["retry_status"] == "FAILED_RETRYABLE"
    assert rejected[0]["retry_attempts"] == 2
    assert rejected[0]["last_error"]

    winning_event = next(event for event in events if event.event_hash == applied[0]["event_hash"])
    losing_event = next(event for event in events if event.event_hash == rejected[0]["event_hash"])
    durable_registry = ValidatorRegistry(registry_path)
    before = durable_registry.resolve(target_id, at_time=effective_at - 1)
    after = durable_registry.resolve(target_id, at_time=effective_at + 1)
    assert before is not None
    assert before.roles == frozenset({"validator", "guardian"})
    assert after is not None
    assert after.roles == frozenset(winning_event.payload["roles"])
    assert [item["event_type"] for item in durable_registry.history(target_id)] == [
        "REGISTER", "ROLE_CHANGE",
    ]

    with sqlite3.connect(registry_path) as conn:
        receipt_rows = conn.execute(
            """
            SELECT event_hash,action FROM validator_registry_event_applications
            WHERE action='VALIDATOR_ROLE_CHANGE'
            """
        ).fetchall()
        role_change_rows = conn.execute(
            """
            SELECT roles_json,effective_at FROM validator_registry_role_events
            WHERE key_id=?
            """,
            (target_id,),
        ).fetchall()
    assert receipt_rows == [(winning_event.event_hash, "VALIDATOR_ROLE_CHANGE")]
    assert len(role_change_rows) == 1
    assert role_change_rows[0][1] == effective_at
    assert losing_event.event_hash != receipt_rows[0][0]
