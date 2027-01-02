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


def _apply_rotation_worker(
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
            raise RuntimeError("rotation start barrier timed out")
        result = processor.process_next(event.network_id)
        result_queue.put({
            "status": result["status"] if result else None,
            "attempts": result["attempts"] if result else None,
            "last_error": result["last_error"] if result else None,
        })
    except Exception as exc:
        result_queue.put({"error": f"{type(exc).__name__}: {exc}"})


def test_two_independent_processors_apply_same_validator_rotation_once(tmp_path):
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
    old_private = Ed25519PrivateKey.generate()
    old_key_id = registry.register(
        "target-validator", old_private.public_key(),
        roles={"validator", "assessor"}, effective_at=0,
    )
    new_private = Ed25519PrivateKey.generate()

    policy = GovernancePolicy.create(
        network_id="governance-rotate-multiprocess-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, _, key_id in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    genesis_signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    authority = GovernanceAuthority(
        governance_path, policy, registry, genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)

    now = int(time.time() * 1000)
    effective_at = now + 10
    payload = registry.rotation_governance_payload(
        "target-validator", old_key_id, 1, new_private.public_key(),
        {"validator", "guardian"}, effective_at, 2,
    )
    proposal = GovernanceProposal.create(
        policy=policy, action="VALIDATOR_ROTATE", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="concurrent-validator-rotation",
        created_at=now, expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, role, _ in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role,
                private_key=private, signed_at=now + 1,
            ),
            now=now + 2,
        )
    certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    event = GovernanceEvent.create(
        network_id=policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="VALIDATOR_ROTATE", payload=payload,
        policy_hash=policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )

    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    processes = [
        ctx.Process(
            target=_apply_rotation_worker,
            args=(
                registry_path, governance_path, policy, genesis_signature, event,
                str(tmp_path / "shared-inbox.db"),
                str(tmp_path / "shared-event-log.db"),
                ready_queue, start_event, result_queue,
            ),
        )
        for index in range(2)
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

    assert sum(item.get("status") == "APPLIED" for item in results) == 1
    assert sum(item.get("status") is None for item in results) == 1
    assert not [item for item in results if "error" in item]

    new_key_id = ValidatorRegistry.key_id(new_private.public_key())
    durable_registry = ValidatorRegistry(registry_path)
    old_identity = durable_registry.resolve(old_key_id, at_time=effective_at + 1)
    new_identity = durable_registry.resolve(new_key_id, at_time=effective_at + 1)
    assert old_identity is not None and old_identity.active is False
    assert new_identity is not None and new_identity.active is True
    assert [item["event_type"] for item in durable_registry.history(old_key_id)] == [
        "REGISTER", "REVOKE",
    ]
    assert [item["event_type"] for item in durable_registry.history(new_key_id)] == [
        "REGISTER",
    ]

    with sqlite3.connect(registry_path) as conn:
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        old_revoke_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE event_type='REVOKE' AND key_id=?",
            (old_key_id,),
        ).fetchone()[0]
        new_register_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events "
            "WHERE event_type='REGISTER' AND key_id=?",
            (new_key_id,),
        ).fetchone()[0]
    assert receipt_count == 1
    assert old_revoke_count == 1
    assert new_register_count == 1
