import multiprocessing
import sqlite3
import threading
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GOVERNANCE_EVENT_GENESIS_HASH,
    GovernanceApproval,
    GovernanceAuthority,
    GovernanceCertificate,
    GovernanceEvent,
    GovernanceEventLog,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.governance_handlers import build_governance_handlers
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry


def _apply_policy_transition_worker(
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

        verification_errors = []
        verification_count = []

        def verify_during_transition():
            if not start_event.wait(timeout=15):
                verification_errors.append("certificate verification start barrier timed out")
                return
            for _ in range(8):
                try:
                    authority.verify_historical_certificate(
                        GovernanceCertificate.from_dict(event.certificate),
                        action="GOVERNANCE_POLICY_TRANSITION",
                        payload=event.payload,
                        now=event.created_at,
                    )
                    verification_count.append(1)
                except Exception as exc:
                    verification_errors.append(f"{type(exc).__name__}: {exc}")

        verifier = threading.Thread(target=verify_during_transition)
        verifier.start()
        ready_queue.put("ready")
        if not start_event.wait(timeout=15):
            raise RuntimeError("policy-transition start barrier timed out")
        result = processor.process_next(event.network_id)
        verifier.join(timeout=20)
        if verifier.is_alive():
            raise RuntimeError("concurrent certificate verifier did not finish")
        # Refresh after both racing paths complete and expose the process-local
        # active projection for the assertion in the parent process.
        verified_history = authority._verified_policy_history()
        result_queue.put({
            "status": result["status"] if result else None,
            "attempts": result["attempts"] if result else None,
            "last_error": result["last_error"] if result else None,
            "certificate_verifications": len(verification_count),
            "verification_errors": verification_errors,
            "active_epoch": verified_history[-1]["policy"].epoch,
        })
    except Exception as exc:
        result_queue.put({"error": f"{type(exc).__name__}: {exc}"})


def test_two_independent_processors_apply_same_policy_transition_once(tmp_path):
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
        registry.register(
            f"approver-{index}", private.public_key(),
            roles={"validator", role}, effective_at=0,
        )
        approvers.append((private, role))

    old_policy = GovernancePolicy.create(
        network_id="governance-policy-transition-multiprocess-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[ValidatorRegistry.key_id(key.public_key()) for key, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    old_genesis_signature = GovernanceAuthority.sign_genesis_policy(old_policy, genesis)
    authority = GovernanceAuthority(
        governance_path, old_policy, registry,
        genesis_signature=old_genesis_signature,
    )
    registry.require_governance(authority)

    new_policy = GovernancePolicy.create(
        network_id=old_policy.network_id, epoch=2,
        genesis_key_id=genesis_id,
        approver_key_ids=old_policy.approver_key_ids,
        threshold=old_policy.threshold,
        required_roles=old_policy.required_roles,
    )
    new_genesis_signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
    now = int(time.time() * 1000)
    effective_at = now + 20
    payload = {
        "previous_policy_hash": old_policy.policy_hash,
        "new_policy_snapshot": new_policy.snapshot(),
        "new_policy_hash": new_policy.policy_hash,
        "new_genesis_signature": new_genesis_signature,
        "effective_at": effective_at,
    }
    proposal = GovernanceProposal.create(
        policy=old_policy, action="GOVERNANCE_POLICY_TRANSITION",
        payload=payload, proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="concurrent-governance-policy-transition",
        created_at=now, expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role,
                private_key=private, signed_at=now + 1,
            ),
            now=now + 2,
        )
    certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    event = GovernanceEvent.create(
        network_id=old_policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="GOVERNANCE_POLICY_TRANSITION", payload=payload,
        policy_hash=old_policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )

    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    processes = [
        ctx.Process(
            target=_apply_policy_transition_worker,
            args=(
                registry_path, governance_path, old_policy, old_genesis_signature, event,
                str(tmp_path / f"inbox-{index}.db"),
                str(tmp_path / f"event-log-{index}.db"),
                ready_queue, start_event, result_queue,
            ),
        )
        for index in range(4)
    ]
    for process in processes:
        process.start()

    assert [ready_queue.get(timeout=20) for _ in processes] == ["ready"] * len(processes)
    start_event.set()
    results = [result_queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        if process.is_alive():
            process.terminate()
            process.join()
        assert process.exitcode == 0

    assert results == [
        {
            "status": "APPLIED", "attempts": 1, "last_error": None,
            "certificate_verifications": 8, "verification_errors": [],
            "active_epoch": 2,
        }
        for _ in processes
    ]

    reopened_registry = ValidatorRegistry(registry_path)
    reopened_authority = GovernanceAuthority(
        governance_path, new_policy, reopened_registry,
        genesis_signature=new_genesis_signature,
    )
    reopened_registry.require_governance(reopened_authority)
    history = reopened_authority.policy_history()
    assert [row["policy_hash"] for row in history] == [
        old_policy.policy_hash, new_policy.policy_hash,
    ]

    with sqlite3.connect(governance_path) as conn:
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM governance_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        history_count = conn.execute(
            "SELECT COUNT(*) FROM governance_policy_history WHERE policy_hash=?",
            (new_policy.policy_hash,),
        ).fetchone()[0]
        binding = conn.execute(
            "SELECT policy_hash FROM governance_policy_binding WHERE singleton=1",
        ).fetchone()
    assert receipt_count == 1
    assert history_count == 1
    assert binding == (new_policy.policy_hash,)
