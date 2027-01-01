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
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry
from hexahive.vote_journal import VoteJournal


def _apply_round_policy_worker(
    registry_path, governance_path, vote_journal_path, governance_policy,
    genesis_signature, round_policy, event, inbox_path, event_log_path,
    ready_queue, start_event, result_queue,
):
    try:
        registry = ValidatorRegistry(registry_path)
        authority = GovernanceAuthority(
            governance_path, governance_policy, registry,
            genesis_signature=genesis_signature,
        )
        journal = VoteJournal(
            vote_journal_path, governance_authority=authority,
            governance_required=True,
        )
        processor = GovernanceEventProcessor(
            inbox_path, GovernanceEventLog(event_log_path), authority,
            build_governance_handlers(
                registry, authority, vote_journal=journal,
            ),
        )
        processor.ingest(event)
        ready_queue.put("ready")
        if not start_event.wait(timeout=15):
            raise RuntimeError("round-policy start barrier timed out")
        result = processor.process_next(event.network_id)
        result_queue.put({
            "status": result["status"] if result else None,
            "attempts": result["attempts"] if result else None,
            "last_error": result["last_error"] if result else None,
        })
    except Exception as exc:
        result_queue.put({"error": f"{type(exc).__name__}: {exc}"})


def test_two_independent_processors_apply_same_round_policy_bind_once(tmp_path):
    ctx = multiprocessing.get_context("spawn")
    registry_path = str(tmp_path / "validators.db")
    governance_path = str(tmp_path / "governance.db")
    vote_journal_path = str(tmp_path / "votes.db")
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

    governance_policy = GovernancePolicy.create(
        network_id="governance-round-policy-multiprocess-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    genesis_signature = GovernanceAuthority.sign_genesis_policy(governance_policy, genesis)
    authority = GovernanceAuthority(
        governance_path, governance_policy, registry,
        genesis_signature=genesis_signature,
    )

    round_policy = RoundPolicy(
        governance_policy.network_id, "concurrent-round-policy",
        frozenset(key_id for _, key_id, _ in approvers), 2, epoch=4,
    )
    now = int(time.time() * 1000)
    payload = {
        "network_id": round_policy.network_id,
        "round_id": round_policy.round_id,
        "epoch": round_policy.epoch,
        "policy_hash": round_policy.policy_hash,
        "policy_snapshot": round_policy.snapshot(),
    }
    proposal = GovernanceProposal.create(
        policy=governance_policy, action="ROUND_POLICY_BIND", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="concurrent-round-policy-bind",
        created_at=now, expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, _, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role,
                private_key=private, signed_at=now + 1,
            ),
            now=now + 2,
        )
    certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    event = GovernanceEvent.create(
        network_id=governance_policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="ROUND_POLICY_BIND", payload=payload,
        policy_hash=governance_policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )

    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    processes = [
        ctx.Process(
            target=_apply_round_policy_worker,
            args=(
                registry_path, governance_path, vote_journal_path,
                governance_policy, genesis_signature, round_policy, event,
                str(tmp_path / f"inbox-{index}.db"),
                str(tmp_path / f"event-log-{index}.db"),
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

    assert results == [
        {"status": "APPLIED", "attempts": 1, "last_error": None},
        {"status": "APPLIED", "attempts": 1, "last_error": None},
    ]

    durable_journal = VoteJournal(
        vote_journal_path, governance_authority=authority,
        governance_required=True,
    )
    stored = durable_journal.round_policy(
        round_policy.network_id, round_policy.round_id,
    )
    assert stored is not None
    assert stored["policy_hash"] == round_policy.policy_hash
    assert stored["snapshot"] == round_policy.snapshot()

    with sqlite3.connect(vote_journal_path) as conn:
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validation_round_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        policy_count = conn.execute(
            "SELECT COUNT(*) FROM validation_round_policies WHERE network_id=? AND round_id=?",
            (round_policy.network_id, round_policy.round_id),
        ).fetchone()[0]
    assert receipt_count == 1
    assert policy_count == 1
