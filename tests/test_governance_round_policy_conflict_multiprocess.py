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


def _apply_conflicting_round_policy_worker(
    registry_path, governance_path, vote_journal_path, governance_policy,
    genesis_signature, event, inbox_path, event_log_path,
    ready_queue, start_event, result_queue,
):
    try:
        registry = ValidatorRegistry(registry_path)
        authority = GovernanceAuthority(
            governance_path, governance_policy, registry,
            genesis_signature=genesis_signature,
        )
        journal = VoteJournal(
            vote_journal_path,
            governance_authority=authority,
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
            raise RuntimeError("round-policy conflict start barrier timed out")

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


def test_conflicting_certified_round_policy_binds_are_serialized_across_processes(tmp_path):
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
        network_id="governance-round-policy-conflict-multiprocess-testnet",
        epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3,
        required_roles=["guardian", "coordinator", "assessor"],
    )
    genesis_signature = GovernanceAuthority.sign_genesis_policy(governance_policy, genesis)
    authority = GovernanceAuthority(
        governance_path, governance_policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)

    eligible = frozenset(key_id for _, key_id, _ in approvers)
    round_policies = [
        RoundPolicy(
            governance_policy.network_id, "conflicting-round-policy",
            eligible, 2, epoch=4,
        ),
        RoundPolicy(
            governance_policy.network_id, "conflicting-round-policy",
            eligible, 3, epoch=4,
        ),
    ]
    assert round_policies[0].policy_hash != round_policies[1].policy_hash

    now = int(time.time() * 1000)
    events = []
    for index, round_policy in enumerate(round_policies):
        payload = {
            "network_id": round_policy.network_id,
            "round_id": round_policy.round_id,
            "epoch": round_policy.epoch,
            "policy_hash": round_policy.policy_hash,
            "policy_snapshot": round_policy.snapshot(),
        }
        proposal = GovernanceProposal.create(
            policy=governance_policy,
            action="ROUND_POLICY_BIND",
            payload=payload,
            proposer_key_id=genesis_id,
            private_key=genesis,
            proposal_id=f"conflicting-round-policy-bind-{index}",
            created_at=now,
            expires_at=now + 120_000,
        )
        authority.submit_proposal(proposal)
        for private, _, role in approvers:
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
            network_id=governance_policy.network_id,
            sequence=1,
            previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
            action="ROUND_POLICY_BIND",
            payload=payload,
            policy_hash=governance_policy.policy_hash,
            certificate=certificate,
            created_at=now + 4,
        ))

    assert events[0].event_hash != events[1].event_hash
    assert events[0].payload["round_id"] == events[1].payload["round_id"]
    assert events[0].payload["policy_hash"] != events[1].payload["policy_hash"]

    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    processes = [
        ctx.Process(
            target=_apply_conflicting_round_policy_worker,
            args=(
                registry_path, governance_path, vote_journal_path,
                governance_policy, genesis_signature, event,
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
        policy for policy in round_policies
        if policy.policy_hash == winning_event.payload["policy_hash"]
    )

    with sqlite3.connect(vote_journal_path) as conn:
        receipt_rows = conn.execute(
            """
            SELECT event_hash,action FROM validation_round_policy_event_applications
            WHERE action='ROUND_POLICY_BIND'
            """
        ).fetchall()
        policy_rows = conn.execute(
            """
            SELECT network_id,round_id,epoch,policy_hash
            FROM validation_round_policies
            """
        ).fetchall()
    assert receipt_rows == [(winning_event.event_hash, "ROUND_POLICY_BIND")]
    assert policy_rows == [(
        winning_policy.network_id, winning_policy.round_id,
        winning_policy.epoch, winning_policy.policy_hash,
    )]
    assert losing_event.event_hash != receipt_rows[0][0]

    reopened_journal = VoteJournal(
        vote_journal_path,
        governance_authority=authority,
        governance_required=True,
    )
    durable = reopened_journal.round_policy(
        winning_policy.network_id, winning_policy.round_id,
    )
    assert durable is not None
    assert durable["policy_hash"] == winning_policy.policy_hash
    assert durable["snapshot"] == winning_policy.snapshot()
