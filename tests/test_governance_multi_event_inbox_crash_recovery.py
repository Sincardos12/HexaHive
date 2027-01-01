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


def _multi_event_registration_worker(
    registry_path, governance_path, policy, genesis_signature, events,
    inbox_path, event_log_path, ready_queue, start_event, result_queue,
    crash_after_first=False,
):
    registry = ValidatorRegistry(registry_path)
    authority = GovernanceAuthority(
        governance_path, policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)
    handlers = build_governance_handlers(registry, authority)
    if crash_after_first:
        apply = handlers["VALIDATOR_REGISTER"]

        def crash_after_first_durable_apply(item):
            apply(item)
            if item.event_hash == events[0].event_hash:
                # First registration and receipt are durable; event 1 has not
                # been marked APPLIED and event 2 remains queued in this inbox.
                os._exit(23)

        handlers["VALIDATOR_REGISTER"] = crash_after_first_durable_apply

    processor = GovernanceEventProcessor(
        inbox_path, GovernanceEventLog(event_log_path), authority, handlers,
        claim_lease_ms=300,
    )
    for event in events:
        processor.ingest(event)
    ready_queue.put("ready")
    if not start_event.wait(timeout=15):
        raise RuntimeError("multi-event inbox start barrier timed out")

    if crash_after_first:
        processor.process_next(events[0].network_id)
        result_queue.put({"unexpected": "crashing worker returned"})
        return

    results = []
    for _ in events:
        result = processor.process_next(events[0].network_id)
        results.append({
            "status": result["status"] if result else None,
            "attempts": result["attempts"] if result else None,
            "event_hash": result["event_hash"] if result else None,
            "last_error": result["last_error"] if result else None,
        })
    result_queue.put(results)


def test_multiple_events_in_one_inbox_recover_in_order_after_os_process_crash(tmp_path):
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

    policy = GovernancePolicy.create(
        network_id="governance-multi-event-inbox-crash-testnet",
        epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, _, key_id in approvers],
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
    target_keys = [
        ("validator-one", Ed25519PrivateKey.generate()),
        ("validator-two", Ed25519PrivateKey.generate()),
    ]
    events = []
    for index, (validator_id, private_key) in enumerate(target_keys):
        effective_at = now + 1_000 + index
        payload = registry.registration_governance_payload(
            validator_id, private_key.public_key(),
            {"validator", "assessor"}, effective_at, 1,
        )
        proposal = GovernanceProposal.create(
            policy=policy,
            action="VALIDATOR_REGISTER",
            payload=payload,
            proposer_key_id=genesis_id,
            private_key=genesis,
            proposal_id=f"multi-event-registration-{index}",
            created_at=now + index * 10,
            expires_at=now + 120_000,
        )
        authority.submit_proposal(proposal)
        for approver_private, role, _ in approvers:
            authority.approve(
                GovernanceApproval.create(
                    proposal=proposal,
                    approver_role=role,
                    private_key=approver_private,
                    signed_at=now + index * 10 + 1,
                ),
                now=now + index * 10 + 2,
            )
        certificate = authority.certificate(
            proposal.proposal_id, now=now + index * 10 + 3,
        )
        events.append(GovernanceEvent.create(
            network_id=policy.network_id,
            sequence=index + 1,
            previous_hash=(
                GOVERNANCE_EVENT_GENESIS_HASH if index == 0 else events[-1].event_hash
            ),
            action="VALIDATOR_REGISTER",
            payload=payload,
            policy_hash=policy.policy_hash,
            certificate=certificate,
            created_at=now + index * 10 + 4,
        ))

    assert events[1].previous_hash == events[0].event_hash
    ready_queue, result_queue = ctx.Queue(), ctx.Queue()
    start_event = ctx.Event()
    crash_inbox = str(tmp_path / "crash-inbox.db")
    crash_event_log = str(tmp_path / "crash-event-log.db")
    normal_inbox = str(tmp_path / "normal-inbox.db")
    normal_event_log = str(tmp_path / "normal-event-log.db")

    crashing = ctx.Process(
        target=_multi_event_registration_worker,
        args=(
            registry_path, governance_path, policy, genesis_signature, events,
            crash_inbox, crash_event_log, ready_queue, start_event,
            result_queue, True,
        ),
    )
    normal = ctx.Process(
        target=_multi_event_registration_worker,
        args=(
            registry_path, governance_path, policy, genesis_signature, events,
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

    normal_results = result_queue.get(timeout=20)
    assert normal_results == [
        {
            "status": "APPLIED", "attempts": 1,
            "event_hash": events[0].event_hash, "last_error": None,
        },
        {
            "status": "APPLIED", "attempts": 1,
            "event_hash": events[1].event_hash, "last_error": None,
        },
    ]

    # Repeat the OS-level crash/restart boundary twice more. The first
    # registration receipt is already durable, so each retry must replay
    # idempotently and crash again before the inbox can record APPLIED.
    for crash_cycle in range(2):
        time.sleep(0.4)  # let the previous crashed worker's lease expire
        cycle_ready = ctx.Queue()
        cycle_results = ctx.Queue()
        cycle_start = ctx.Event()
        cycle_start.set()
        repeated_crash = ctx.Process(
            target=_multi_event_registration_worker,
            args=(
                registry_path, governance_path, policy, genesis_signature, events,
                crash_inbox, crash_event_log, cycle_ready, cycle_start,
                cycle_results, True,
            ),
        )
        repeated_crash.start()
        assert cycle_ready.get(timeout=20) == "ready"
        repeated_crash.join(timeout=20)
        if repeated_crash.is_alive():
            repeated_crash.terminate()
            repeated_crash.join()
        assert repeated_crash.exitcode == 23

    time.sleep(0.4)  # let the final crashed worker's lease expire
    restart_ready, restart_results = ctx.Queue(), ctx.Queue()
    restart_start = ctx.Event()
    restart_start.set()
    restarted = ctx.Process(
        target=_multi_event_registration_worker,
        args=(
            registry_path, governance_path, policy, genesis_signature, events,
            crash_inbox, crash_event_log, restart_ready, restart_start,
            restart_results, False,
        ),
    )
    restarted.start()
    assert restart_ready.get(timeout=20) == "ready"
    recovered = restart_results.get(timeout=20)
    restarted.join(timeout=20)
    if restarted.is_alive():
        restarted.terminate()
        restarted.join()
    assert restarted.exitcode == 0
    assert recovered == [
        {
            "status": "APPLIED", "attempts": 4,
            "event_hash": events[0].event_hash, "last_error": None,
        },
        {
            "status": "APPLIED", "attempts": 1,
            "event_hash": events[1].event_hash, "last_error": None,
        },
    ]

    durable_registry = ValidatorRegistry(registry_path)
    for (validator_id, private_key), event in zip(target_keys, events):
        key_id = ValidatorRegistry.key_id(private_key.public_key())
        identity = durable_registry.resolve(key_id, at_time=event.payload["effective_at"] + 1)
        assert identity is not None and identity.active is True
        assert identity.roles == frozenset({"validator", "assessor"})
        assert [row["event_type"] for row in durable_registry.history(key_id)] == ["REGISTER"]

    with sqlite3.connect(registry_path) as conn:
        receipts = conn.execute(
            """
            SELECT event_hash,action FROM validator_registry_event_applications
            WHERE event_hash IN (?,?) ORDER BY event_hash
            """,
            (events[0].event_hash, events[1].event_hash),
        ).fetchall()
        counts = conn.execute(
            """
            SELECT key_id,COUNT(*) FROM validator_registry_events
            WHERE event_type='REGISTER' AND key_id IN (?,?)
            GROUP BY key_id ORDER BY key_id
            """,
            tuple(sorted(
                ValidatorRegistry.key_id(private_key.public_key())
                for _, private_key in target_keys
            )),
        ).fetchall()
    assert sorted(receipts) == sorted([
        (events[0].event_hash, "VALIDATOR_REGISTER"),
        (events[1].event_hash, "VALIDATOR_REGISTER"),
    ])
    assert sorted(count for _, count in counts) == [1, 1]
