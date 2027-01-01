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
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry
from hexahive.vote_journal import VoteJournal


def _round_policy_process(
    registry_path, governance_path, vote_journal_path, governance_policy,
    genesis_signature, event, inbox_path, event_log_path,
    ready_queue, start_event, result_queue,
    crash_after_durable_apply=False,
):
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
    handlers = build_governance_handlers(
        registry, authority, vote_journal=journal,
    )
    if crash_after_durable_apply:
        apply = handlers["ROUND_POLICY_BIND"]

        def crash_after_apply(item):
            apply(item)
            # The immutable round-policy row and event receipt are durable.
            # Exit before the processor can persist inbox APPLIED.
            os._exit(23)

        handlers["ROUND_POLICY_BIND"] = crash_after_apply

    processor = GovernanceEventProcessor(
        inbox_path, GovernanceEventLog(event_log_path), authority, handlers,
        claim_lease_ms=300,
    )
    processor.ingest(event)
    ready_queue.put("ready")
    if not start_event.wait(timeout=15):
        raise RuntimeError("round-policy crash-recovery start barrier timed out")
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


def test_concurrent_round_policy_crash_and_process_restart_recover_one_durable_effect(tmp_path):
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
        network_id="governance-round-policy-crash-multiprocess-testnet",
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

    round_policy = RoundPolicy(
        governance_policy.network_id,
        "crash-recovered-round-policy",
        frozenset(key_id for _, key_id, _ in approvers),
        2,
        epoch=4,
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
        policy=governance_policy,
        action="ROUND_POLICY_BIND",
        payload=payload,
        proposer_key_id=genesis_id,
        private_key=genesis,
        proposal_id="crash-recovered-concurrent-round-policy-bind",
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
    event = GovernanceEvent.create(
        network_id=governance_policy.network_id,
        sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="ROUND_POLICY_BIND",
        payload=payload,
        policy_hash=governance_policy.policy_hash,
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
        target=_round_policy_process,
        args=(
            registry_path, governance_path, vote_journal_path,
            governance_policy, genesis_signature, event,
            crash_inbox, crash_event_log, ready_queue, start_event,
            result_queue, True,
        ),
    )
    normal = ctx.Process(
        target=_round_policy_process,
        args=(
            registry_path, governance_path, vote_journal_path,
            governance_policy, genesis_signature, event,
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
        target=_round_policy_process,
        args=(
            registry_path, governance_path, vote_journal_path,
            governance_policy, genesis_signature, event,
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

    reopened_journal = VoteJournal(
        vote_journal_path,
        governance_authority=authority,
        governance_required=True,
    )
    durable = reopened_journal.round_policy(
        round_policy.network_id, round_policy.round_id,
    )
    assert durable is not None
    assert durable["policy_hash"] == round_policy.policy_hash
    assert durable["snapshot"] == round_policy.snapshot()
    with sqlite3.connect(vote_journal_path) as conn:
        receipt_rows = conn.execute(
            """
            SELECT event_hash,action FROM validation_round_policy_event_applications
            WHERE event_hash=?
            """,
            (event.event_hash,),
        ).fetchall()
        policy_count = conn.execute(
            """
            SELECT COUNT(*) FROM validation_round_policies
            WHERE network_id=? AND round_id=? AND policy_hash=?
            """,
            (round_policy.network_id, round_policy.round_id, round_policy.policy_hash),
        ).fetchone()[0]
    assert receipt_rows == [(event.event_hash, "ROUND_POLICY_BIND")]
    assert policy_count == 1
