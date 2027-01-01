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


def _apply_conflicting_policy_transition_worker(
    registry_path, governance_path, old_policy, old_genesis_signature, event,
    inbox_path, event_log_path, ready_queue, start_event, result_queue,
):
    try:
        registry = ValidatorRegistry(registry_path)
        authority = GovernanceAuthority(
            governance_path, old_policy, registry,
            genesis_signature=old_genesis_signature,
        )
        registry.require_governance(authority)
        processor = GovernanceEventProcessor(
            inbox_path, GovernanceEventLog(event_log_path), authority,
            build_governance_handlers(registry, authority),
        )
        processor.ingest(event)
        ready_queue.put("ready")
        if not start_event.wait(timeout=15):
            raise RuntimeError("policy-transition conflict start barrier timed out")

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


def test_conflicting_certified_policy_transitions_are_serialized_across_processes(tmp_path):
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
        approvers.append((private, key_id, role))
    extra = Ed25519PrivateKey.generate()
    extra_id = registry.register(
        "additional-approver", extra.public_key(),
        roles={"validator"}, effective_at=0,
    )

    old_policy = GovernancePolicy.create(
        network_id="governance-policy-transition-conflict-multiprocess-testnet",
        epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3,
        required_roles=["guardian", "coordinator", "assessor"],
    )
    old_genesis_signature = GovernanceAuthority.sign_genesis_policy(old_policy, genesis)
    authority = GovernanceAuthority(
        governance_path, old_policy, registry,
        genesis_signature=old_genesis_signature,
    )
    registry.require_governance(authority)

    new_policies = [
        GovernancePolicy.create(
            network_id=old_policy.network_id,
            epoch=2,
            genesis_key_id=genesis_id,
            approver_key_ids=[key_id for _, key_id, _ in approvers],
            threshold=3,
            required_roles=old_policy.required_roles,
        ),
        GovernancePolicy.create(
            network_id=old_policy.network_id,
            epoch=2,
            genesis_key_id=genesis_id,
            approver_key_ids=[key_id for _, key_id, _ in approvers] + [extra_id],
            threshold=3,
            required_roles=old_policy.required_roles,
        ),
    ]
    assert new_policies[0].policy_hash != new_policies[1].policy_hash

    now = int(time.time() * 1000)
    effective_at = now + 1_000
    events = []
    signatures = {}
    for index, new_policy in enumerate(new_policies):
        new_signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
        signatures[new_policy.policy_hash] = new_signature
        payload = {
            "previous_policy_hash": old_policy.policy_hash,
            "new_policy_snapshot": new_policy.snapshot(),
            "new_policy_hash": new_policy.policy_hash,
            "new_genesis_signature": new_signature,
            "effective_at": effective_at,
        }
        # Certify each competing transition on an isolated governance replica.
        # This models a split-brain certification window while the processors
        # below still contend on one shared durable policy database.
        certification_registry = ValidatorRegistry(registry_path)
        certification_authority = GovernanceAuthority(
            str(tmp_path / f"certification-{index}.db"),
            old_policy,
            certification_registry,
            genesis_signature=old_genesis_signature,
        )
        certification_registry.require_governance(certification_authority)
        proposal = GovernanceProposal.create(
            policy=old_policy,
            action="GOVERNANCE_POLICY_TRANSITION",
            payload=payload,
            proposer_key_id=genesis_id,
            private_key=genesis,
            proposal_id=f"conflicting-policy-transition-{index}",
            created_at=now,
            expires_at=now + 120_000,
        )
        certification_authority.submit_proposal(proposal)
        for private, _, role in approvers:
            certification_authority.approve(
                GovernanceApproval.create(
                    proposal=proposal,
                    approver_role=role,
                    private_key=private,
                    signed_at=now + 1,
                ),
                now=now + 2,
            )
        certificate = certification_authority.certificate(proposal.proposal_id, now=now + 3)
        events.append(GovernanceEvent.create(
            network_id=old_policy.network_id,
            sequence=1,
            previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
            action="GOVERNANCE_POLICY_TRANSITION",
            payload=payload,
            policy_hash=old_policy.policy_hash,
            certificate=certificate,
            created_at=now + 4,
        ))

    assert events[0].event_hash != events[1].event_hash
    assert events[0].payload["previous_policy_hash"] == events[1].payload["previous_policy_hash"]
    assert events[0].payload["new_policy_hash"] != events[1].payload["new_policy_hash"]

    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    processes = [
        ctx.Process(
            target=_apply_conflicting_policy_transition_worker,
            args=(
                registry_path, governance_path, old_policy, old_genesis_signature, event,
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
    winning_policy = next(
        policy for policy in new_policies
        if policy.policy_hash == winning_event.payload["new_policy_hash"]
    )
    winning_signature = signatures[winning_policy.policy_hash]

    with sqlite3.connect(governance_path) as conn:
        receipt_rows = conn.execute(
            """
            SELECT event_hash,action FROM governance_policy_event_applications
            WHERE action='GOVERNANCE_POLICY_TRANSITION'
            """
        ).fetchall()
        history_rows = conn.execute(
            "SELECT policy_hash FROM governance_policy_history ORDER BY rowid"
        ).fetchall()
        binding = conn.execute(
            "SELECT policy_hash FROM governance_policy_binding WHERE singleton=1"
        ).fetchone()
    assert receipt_rows == [(winning_event.event_hash, "GOVERNANCE_POLICY_TRANSITION")]
    assert [row[0] for row in history_rows] == [
        old_policy.policy_hash, winning_policy.policy_hash,
    ]
    assert binding == (winning_policy.policy_hash,)
    assert losing_event.event_hash != receipt_rows[0][0]

    reopened_registry = ValidatorRegistry(registry_path)
    reopened_authority = GovernanceAuthority(
        governance_path, winning_policy, reopened_registry,
        genesis_signature=winning_signature,
    )
    reopened_registry.require_governance(reopened_authority)
    assert reopened_authority.policy.policy_hash == winning_policy.policy_hash
