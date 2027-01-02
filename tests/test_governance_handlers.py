import multiprocessing
import os
import sqlite3
import threading
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GOVERNANCE_EVENT_GENESIS_HASH,
    GovernanceApproval,
    GovernanceAuthority,
    GovernanceCertificate,
    GovernanceError,
    GovernanceEvent,
    GovernanceEventLog,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.governance_handlers import (
    build_governance_handlers,
    validator_register_handler,
)
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.governance_execution import (
    GovernanceExecutionContext, canonical_governance_payload_hash,
)
from hexahive.validation import ValidatorRegistry


def direct_context(registry, event, *, generation=1):
    context = GovernanceExecutionContext.from_event(
        event, worker_id="direct-test-worker", claim_generation=generation,
    )
    registry.install_execution_fence(context)
    registry.validate_execution_fence(context)
    return context


def direct_apply(registry, authority, event):
    context = direct_context(registry, event)
    validator_register_handler(registry, authority)(event, context)
    return context


def setup_registration(tmp_path):
    registry_path = str(tmp_path / "validators.db")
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
    policy = GovernancePolicy.create(
        network_id="register-handler-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[registry.key_id(key.public_key()) for key, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    registry.require_governance(authority)

    target = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    payload = registry.registration_governance_payload(
        "new-validator", target.public_key(), {"validator"}, now + 10, 1,
    )
    proposal = GovernanceProposal.create(
        policy=policy, action="VALIDATOR_REGISTER", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="register-handler-1", created_at=now,
        expires_at=now + 120_000,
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
        network_id=policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="VALIDATOR_REGISTER", payload=payload,
        policy_hash=policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    return registry, authority, target, event, event_log



def _fenced_registration_worker(
    registry_path, governance_path, policy, genesis_signature,
    event, execution_context, owner_ready, owner_released, result_queue,
    worker_label,
):
    registry = ValidatorRegistry(registry_path)
    authority = GovernanceAuthority(
        governance_path, policy, registry,
        genesis_signature=genesis_signature,
    )
    registry.require_governance(authority)
    handler = validator_register_handler(registry, authority)

    if worker_label == "A":
        registry.install_execution_fence(execution_context)
        owner_ready.set()
        if not owner_released.wait(timeout=20):
            result_queue.put({"worker": "A", "status": "TIMEOUT"})
            return
        try:
            handler(event, execution_context)
        except Exception as exc:
            result_queue.put({
                "worker": "A", "status": "REJECTED",
                "error": f"{type(exc).__name__}: {exc}",
            })
        else:
            result_queue.put({"worker": "A", "status": "UNEXPECTED_APPLY"})
        return

    if not owner_ready.wait(timeout=20):
        result_queue.put({"worker": "B", "status": "TIMEOUT"})
        owner_released.set()
        return
    try:
        registry.install_execution_fence(execution_context)
        handler(event, execution_context)
        result_queue.put({"worker": "B", "status": "APPLIED"})
    except Exception as exc:
        result_queue.put({
            "worker": "B", "status": "ERROR",
            "error": f"{type(exc).__name__}: {exc}",
        })
    finally:
        owner_released.set()


def test_validator_register_handler_applies_and_persists_event_receipt(tmp_path):
    registry, authority, target, event, event_log = setup_registration(tmp_path)
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        build_governance_handlers(registry, authority),
    )
    event_id = processor.ingest(event)
    result = processor.process_next(event.network_id)
    assert result["event_id"] == event_id
    assert result["status"] == "APPLIED"
    key_id = registry.key_id(target.public_key())
    assert registry.resolve(key_id, at_time=event.payload["effective_at"] + 1).active is True
    assert [item["event_type"] for item in registry.history(key_id)] == ["REGISTER"]
    with sqlite3.connect(registry.db_path) as conn:
        rows = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications"
        ).fetchall()
    assert rows == [(event.event_hash, "VALIDATOR_REGISTER")]



def test_stale_worker_is_rejected_after_destination_ownership_transfer(tmp_path):
    registry, authority, target, event, _ = setup_registration(tmp_path)
    ctx = multiprocessing.get_context("spawn")
    owner_ready, owner_released, results = ctx.Event(), ctx.Event(), ctx.Queue()
    context_a = GovernanceExecutionContext.from_event(
        event, worker_id="worker-A", claim_generation=1,
    )
    context_b = GovernanceExecutionContext.from_event(
        event, worker_id="worker-B", claim_generation=2,
    )

    worker_a = ctx.Process(
        target=_fenced_registration_worker,
        args=(
            registry.db_path, authority.database_path, authority.policy,
            authority._genesis_signature, event, context_a,
            owner_ready, owner_released, results, "A",
        ),
    )
    worker_b = ctx.Process(
        target=_fenced_registration_worker,
        args=(
            registry.db_path, authority.database_path, authority.policy,
            authority._genesis_signature, event, context_b,
            owner_ready, owner_released, results, "B",
        ),
    )
    worker_a.start()
    worker_b.start()
    outcomes = [results.get(timeout=30) for _ in range(2)]
    for worker in (worker_a, worker_b):
        worker.join(timeout=30)
        if worker.is_alive():
            worker.terminate()
            worker.join()
        assert worker.exitcode == 0

    assert {item["worker"]: item["status"] for item in outcomes} == {
        "A": "REJECTED", "B": "APPLIED",
    }
    stale = next(item for item in outcomes if item["worker"] == "A")
    assert "not the active destination fence" in stale["error"]

    key_id = registry.key_id(target.public_key())
    with sqlite3.connect(registry.db_path) as conn:
        lifecycle_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert lifecycle_count == 1
    assert receipt_count == 1


def test_final_registry_transaction_rechecks_fence_after_early_receipt_check(
    tmp_path, monkeypatch,
):
    registry, authority, target, event, _ = setup_registration(tmp_path)
    context_a = direct_context(registry, event)
    context_b = GovernanceExecutionContext.from_event(
        event, worker_id="replacement-worker", claim_generation=2,
    )
    original_persist = registry._persist_events

    def transfer_before_final_transaction(*args, **kwargs):
        registry.install_execution_fence(context_b)
        return original_persist(*args, **kwargs)

    monkeypatch.setattr(registry, "_persist_events", transfer_before_final_transaction)
    with pytest.raises(ValueError, match="not the active destination fence"):
        validator_register_handler(registry, authority)(event, context_a)

    key_id = registry.key_id(target.public_key())
    with sqlite3.connect(registry.db_path) as conn:
        lifecycle_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert lifecycle_count == 0
    assert receipt_count == 0



def test_receipt_lookup_serializes_with_destination_fence_transfer(tmp_path, monkeypatch):
    registry, authority, target, event, _ = setup_registration(tmp_path)
    context_a = direct_context(registry, event)
    validator_register_handler(registry, authority)(event, context_a)
    context_b = GovernanceExecutionContext.from_event(
        event, worker_id="replacement-receipt-worker", claim_generation=2,
    )

    fence_checked = threading.Event()
    release_lookup = threading.Event()
    transfer_started = threading.Event()
    transfer_completed = threading.Event()
    lookup_result = {}
    original_validate = registry._validate_execution_fence_in_transaction

    def pause_after_fence_validation(conn, context):
        original_validate(conn, context)
        fence_checked.set()
        if not release_lookup.wait(timeout=10):
            raise RuntimeError("receipt lookup test release timed out")

    monkeypatch.setattr(
        registry, "_validate_execution_fence_in_transaction",
        pause_after_fence_validation,
    )

    def lookup_receipt():
        lookup_result["receipt"] = registry._applied_event(
            event.event_hash, context_a, event.action,
            canonical_governance_payload_hash(event.payload),
        )

    def transfer_fence():
        transfer_started.set()
        registry.install_execution_fence(context_b)
        transfer_completed.set()

    lookup_thread = threading.Thread(target=lookup_receipt)
    lookup_thread.start()
    assert fence_checked.wait(timeout=10)
    transfer_thread = threading.Thread(target=transfer_fence)
    transfer_thread.start()
    assert transfer_started.wait(timeout=10)
    # The receipt lookup holds BEGIN IMMEDIATE. Verify the write reservation
    # directly instead of inferring it from a timing-based sleep.
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        with sqlite3.connect(registry.db_path, timeout=0) as probe:
            probe.execute("BEGIN IMMEDIATE")
    assert not transfer_completed.is_set(), "fence transfer must wait for the receipt read transaction"

    release_lookup.set()
    lookup_thread.join(timeout=10)
    transfer_thread.join(timeout=10)
    assert not lookup_thread.is_alive()
    assert not transfer_thread.is_alive()
    assert lookup_result["receipt"] is not None
    assert transfer_completed.is_set()
    registry.validate_execution_fence(context_b)


def test_validator_register_handler_recovers_crash_after_registry_commit(tmp_path):
    registry, authority, target, event, event_log = setup_registration(tmp_path)
    apply = validator_register_handler(registry, authority)
    calls = []

    def crash_once(item, context):
        apply(item, context)
        calls.append(item.event_hash)
        if len(calls) == 1:
            raise RuntimeError("simulated crash after registry transaction committed")

    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        {"VALIDATOR_REGISTER": crash_once},
    )
    processor.ingest(event)
    first = processor.process_next(event.network_id)
    assert first["status"] == "FAILED_RETRYABLE"
    second = processor.process_next(event.network_id)
    assert second["status"] == "APPLIED"
    assert calls == [event.event_hash, event.event_hash]
    key_id = registry.key_id(target.public_key())
    assert [item["event_type"] for item in registry.history(key_id)] == ["REGISTER"]
    with sqlite3.connect(registry.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1


def test_validator_register_handler_rejects_tampered_key_bytes(tmp_path):
    registry, authority, _, event, _ = setup_registration(tmp_path)
    changed_payload = dict(event.payload)
    changed_payload["public_key_b64"] = registry.public_key_b64(
        Ed25519PrivateKey.generate().public_key()
    )
    changed_event = GovernanceEvent.create(
        network_id=event.network_id, sequence=event.sequence,
        previous_hash=event.previous_hash, action=event.action,
        payload=changed_payload, policy_hash=event.policy_hash,
        certificate=GovernanceCertificate.from_dict(event.certificate),
        created_at=event.created_at,
    )
    context = direct_context(registry, changed_event)
    with pytest.raises(GovernanceError):
        validator_register_handler(registry, authority)(changed_event, context)


def test_validator_register_event_receipt_survives_registry_restart(tmp_path):
    registry, authority, target, event, _ = setup_registration(tmp_path)
    direct_apply(registry, authority, event)

    reopened_registry = ValidatorRegistry(registry.db_path)
    reopened_authority = GovernanceAuthority(
        authority.database_path, authority.policy, reopened_registry,
        genesis_signature=authority._genesis_signature,
    )
    reopened_registry.require_governance(reopened_authority)
    context = GovernanceExecutionContext.from_event(
        event, worker_id="direct-test-worker", claim_generation=2,
    )
    reopened_registry.install_execution_fence(context)
    validator_register_handler(reopened_registry, reopened_authority)(event, context)

    key_id = reopened_registry.key_id(target.public_key())
    assert [item["event_type"] for item in reopened_registry.history(key_id)] == ["REGISTER"]
    with sqlite3.connect(reopened_registry.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1

def test_validator_register_rejects_reused_event_hash_with_different_payload(tmp_path):
    registry, authority, target, event, _ = setup_registration(tmp_path)
    context = direct_apply(registry, authority, event)

    with pytest.raises(ValueError, match="governance execution context does not match the registry mutation"):
        registry.register(
            "new-validator", target.public_key(),
            roles={"validator", "assessor"},
            effective_at=event.payload["effective_at"],
            governance_certificate=GovernanceCertificate.from_dict(event.certificate),
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_registration_version=event.payload["registration_version"],
            governance_execution_context=context,
        )



def test_stale_registry_instance_cannot_register_a_durably_registered_key(tmp_path):
    registry, authority, target, event, _ = setup_registration(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)
    direct_apply(registry, authority, event)

    key_id = stale_registry.key_id(target.public_key())
    stale_event = {
        "event_type": "REGISTER",
        "validator_id": event.payload["validator_id"],
        "key_id": key_id,
        "public_key_b64": event.payload["public_key_b64"],
        "roles": event.payload["roles"],
        "registration_version": event.payload["registration_version"],
        "effective_at": event.payload["effective_at"],
    }

    stale_context = GovernanceExecutionContext(
        network_id=event.network_id, event_hash="9" * 64,
        worker_id="stale-registry-test", claim_generation=1,
        action="VALIDATOR_REGISTER", payload_hash="8" * 64,
    )
    stale_registry.install_execution_fence(stale_context)
    with pytest.raises(
        ValueError,
        match="validator key already has a durable lifecycle record",
    ):
        stale_registry._persist_events(
            [stale_event],
            applied_event=(
                "9" * 64,
                "VALIDATOR_REGISTER",
                "8" * 64,
                '{"registered":true}',
            ),
            execution_context=stale_context,
        )

    with sqlite3.connect(registry.db_path) as conn:
        lifecycle_rows = conn.execute(
            "SELECT event_type,key_id FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchall()
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action='VALIDATOR_REGISTER'",
        ).fetchall()

    assert lifecycle_rows == [("REGISTER", key_id)]
    assert receipts == [(event.event_hash, "VALIDATOR_REGISTER")]



def test_registration_transaction_crash_rolls_back_lifecycle_and_receipt_but_keeps_fence(tmp_path, monkeypatch):
    registry, authority, target, event, _ = setup_registration(tmp_path)
    context = direct_context(registry, event)

    def crash_before_receipt():
        raise RuntimeError("simulated crash after lifecycle write before receipt")

    monkeypatch.setattr(registry, "_now_ms", crash_before_receipt)
    with pytest.raises(RuntimeError, match="after lifecycle write"):
        validator_register_handler(registry, authority)(event, context)

    registry.validate_execution_fence(context)
    key_id = registry.key_id(target.public_key())
    with sqlite3.connect(registry.db_path) as conn:
        lifecycle_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert lifecycle_count == 0
    assert receipt_count == 0



def _crash_register_after_lifecycle_insert(processor, event):
    registry = processor.authority.registry
    original_handler = processor.handlers["VALIDATOR_REGISTER"]

    def crash_handler(item, execution_context):
        # The processor has already committed the generation-1 destination
        # fence. Exit only when the persistence transaction asks for the
        # receipt timestamp, after inserting the lifecycle row but before
        # the receipt can be inserted or the transaction can commit.
        registry._now_ms = lambda: os._exit(47)
        original_handler(item, execution_context)

    processor.handlers = {"VALIDATOR_REGISTER": crash_handler}
    processor.process_next(event.network_id)
    os._exit(99)  # The injected transaction crash must always terminate first.


def test_replacement_generation_recovers_destination_crash_and_replay_is_idempotent(tmp_path):
    registry, authority, target, event, event_log = setup_registration(tmp_path)
    inbox_path = str(tmp_path / "inbox.db")
    processor = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority),
        claim_lease_ms=3000,
    )
    event_id = processor.ingest(event)

    # This legacy injector passes a live processor object into the child and
    # therefore relies on POSIX fork. GitHub Actions currently runs on Ubuntu;
    # the new lease/fence race tests use spawn for portable process startup.
    context = multiprocessing.get_context("fork")
    crashed_worker = context.Process(
        target=_crash_register_after_lifecycle_insert,
        args=(processor, event),
    )
    crashed_worker.start()
    crashed_worker.join(timeout=20)
    if crashed_worker.is_alive():
        crashed_worker.terminate()
        crashed_worker.join(timeout=5)
    assert crashed_worker.exitcode == 47

    interrupted = processor.get(event_id)
    assert interrupted["status"] == "APPLYING"
    assert interrupted["claim_generation"] == 1
    assert interrupted["worker_id"] == processor.worker_id

    key_id = registry.key_id(target.public_key())
    with sqlite3.connect(registry.db_path) as conn:
        lifecycle_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        fence = conn.execute(
            "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert lifecycle_count == 0
    assert receipt_count == 0
    assert fence == (processor.worker_id, 1)

    # Model lease expiry after process death. The replacement uses the same
    # authoritative inbox and destination registry, but a distinct worker ID.
    with sqlite3.connect(inbox_path) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
            (event_id,),
        )
    replacement = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority),
        claim_lease_ms=300,
    )
    assert replacement.worker_id != processor.worker_id
    recovered = replacement.process_next(event.network_id)
    assert recovered["status"] == "APPLIED"
    assert recovered["claim_generation"] == 2

    with sqlite3.connect(registry.db_path) as conn:
        lifecycle_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        fence = conn.execute(
            "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert lifecycle_count == 1
    assert receipt_count == 1
    assert fence == (replacement.worker_id, 2)

    # Advance ownership once more and replay the already committed event.
    # The receipt must suppress a duplicate lifecycle mutation.
    replay_context = GovernanceExecutionContext.from_event(
        event, worker_id="post-commit-replay-worker", claim_generation=3,
    )
    registry.install_execution_fence(replay_context)
    validator_register_handler(registry, authority)(event, replay_context)
    with sqlite3.connect(registry.db_path) as conn:
        lifecycle_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert lifecycle_count == 1
    assert receipt_count == 1
