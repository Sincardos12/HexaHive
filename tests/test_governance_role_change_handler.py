import sqlite3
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
    validator_role_change_handler,
)
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.validation import ValidatorRegistry


def direct_context(registry, event, *, generation=1):
    context = GovernanceExecutionContext.from_event(
        event, worker_id="direct-test-worker", claim_generation=generation,
    )
    registry.install_execution_fence(context)
    registry.validate_execution_fence(context)
    return context


def setup_role_change(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0,
    )
    target = Ed25519PrivateKey.generate()
    target_id = registry.register(
        "target-guardian", target.public_key(),
        roles={"validator", "guardian"}, effective_at=0,
    )
    coordinator = Ed25519PrivateKey.generate()
    coordinator_id = registry.register(
        "coordinator", coordinator.public_key(),
        roles={"validator", "coordinator"}, effective_at=0,
    )
    assessor = Ed25519PrivateKey.generate()
    assessor_id = registry.register(
        "assessor", assessor.public_key(),
        roles={"validator", "assessor"}, effective_at=0,
    )
    policy = GovernancePolicy.create(
        network_id="role-change-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[target_id, coordinator_id, assessor_id],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    registry.require_governance(authority)
    now = int(time.time() * 1000)

    proof_payload = {"purpose": "historical-role-proof"}
    proof_proposal = GovernanceProposal.create(
        policy=policy, action="TEST_ROLE_HISTORY", payload=proof_payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="role-history-proof", created_at=now,
        expires_at=now + 120_000,
    )
    authority.submit_proposal(proof_proposal)
    for private, role in (
        (target, "guardian"), (coordinator, "coordinator"), (assessor, "assessor"),
    ):
        authority.approve(
            GovernanceApproval.create(
                proposal=proof_proposal, approver_role=role,
                private_key=private, signed_at=now + 1,
            ),
            now=now + 2,
        )
    proof_certificate = authority.certificate(proof_proposal.proposal_id, now=now + 3)

    effective_at = now + 20
    payload = registry.role_change_governance_payload(
        "target-guardian", target_id, {"validator"}, effective_at, 1,
    )
    proposal = GovernanceProposal.create(
        policy=policy, action="VALIDATOR_ROLE_CHANGE", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="role-change-1", created_at=now + 4,
        expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, role in (
        (target, "guardian"), (coordinator, "coordinator"), (assessor, "assessor"),
    ):
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role,
                private_key=private, signed_at=now + 5,
            ),
            now=now + 6,
        )
    certificate = authority.certificate(proposal.proposal_id, now=now + 7)
    event = GovernanceEvent.create(
        network_id=policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="VALIDATOR_ROLE_CHANGE", payload=payload,
        policy_hash=policy.policy_hash, certificate=certificate,
        created_at=now + 8,
    )
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    return registry, authority, target_id, event, proof_payload, proof_certificate, event_log, effective_at, genesis, target


def test_validator_role_change_is_time_aware_and_persistent(tmp_path):
    registry, authority, key_id, event, proof_payload, proof_certificate, event_log, effective_at, _, _ = setup_role_change(tmp_path)
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        build_governance_handlers(registry, authority),
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "APPLIED"

    before = registry.resolve(key_id, at_time=effective_at - 1)
    after = registry.resolve(key_id, at_time=effective_at + 1)
    assert before.roles == frozenset({"validator", "guardian"})
    assert after.roles == frozenset({"validator"})
    assert [item["event_type"] for item in registry.history(key_id)] == ["REGISTER", "ROLE_CHANGE"]

    authority.verify_historical_certificate(
        proof_certificate, action="TEST_ROLE_HISTORY",
        payload=proof_payload, now=proof_certificate.issued_at,
    )

    reopened = ValidatorRegistry(registry.db_path)
    assert reopened.resolve(key_id, at_time=effective_at - 1).roles == frozenset({"validator", "guardian"})
    assert reopened.resolve(key_id, at_time=effective_at + 1).roles == frozenset({"validator"})
    with sqlite3.connect(registry.db_path) as conn:
        row = conn.execute(
            "SELECT action FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row == ("VALIDATOR_ROLE_CHANGE",)


def test_removed_role_cannot_authorize_future_governance_approval(tmp_path):
    registry, authority, key_id, event, _, _, event_log, effective_at, genesis, target = setup_role_change(tmp_path)
    context = direct_context(registry, event, generation=1)
    validator_role_change_handler(registry, authority)(event, context)
    future_payload = {"purpose": "post-role-change"}
    future_proposal = GovernanceProposal.create(
        policy=authority.policy, action="TEST_AFTER_ROLE_CHANGE",
        payload=future_payload, proposer_key_id=authority.policy.genesis_key_id,
        private_key=genesis,
        proposal_id="post-role-change-proposal",
        created_at=effective_at + 1, expires_at=effective_at + 120_000,
    )
    authority.submit_proposal(future_proposal)
    with pytest.raises(GovernanceError):
        authority.approve(
            GovernanceApproval.create(
                proposal=future_proposal, approver_role="guardian",
                private_key=target,
                signed_at=effective_at + 2,
            ),
            now=effective_at + 3,
        )


def test_validator_role_change_retry_after_commit_is_idempotent(tmp_path):
    registry, authority, key_id, event, _, _, event_log, effective_at, _, _ = setup_role_change(tmp_path)
    apply = validator_role_change_handler(registry, authority)
    calls = []

    def crash_once(item, context):
        apply(item, context)
        calls.append(item.event_hash)
        if len(calls) == 1:
            raise RuntimeError("simulated crash after durable role change")

    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        {"VALIDATOR_ROLE_CHANGE": crash_once},
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "FAILED_RETRYABLE"
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert calls == [event.event_hash, event.event_hash]
    assert registry.resolve(key_id, at_time=effective_at + 1).roles == frozenset({"validator"})
    assert [item["event_type"] for item in registry.history(key_id)] == ["REGISTER", "ROLE_CHANGE"]
    with sqlite3.connect(registry.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1


def test_role_change_handler_rejects_stale_context_after_receipt_commit(tmp_path):
    setup = setup_role_change(tmp_path)
    registry, authority, event = setup[0], setup[1], setup[3]
    context_a = direct_context(registry, event)
    validator_role_change_handler(registry, authority)(event, context_a)
    context_b = GovernanceExecutionContext.from_event(
        event, worker_id="replacement-worker", claim_generation=2,
    )
    registry.install_execution_fence(context_b)

    with pytest.raises(ValueError, match="not the active destination fence"):
        validator_role_change_handler(registry, authority)(event, context_a)


def test_role_change_final_transaction_rechecks_destination_fence(tmp_path, monkeypatch):
    registry, authority, key_id, event, *_ = setup_role_change(tmp_path)
    context_a = direct_context(registry, event)
    context_b = GovernanceExecutionContext.from_event(
        event, worker_id="replacement-role-worker", claim_generation=2,
    )
    original_persist = registry._persist_role_change

    def transfer_before_final_transaction(*args, **kwargs):
        registry.install_execution_fence(context_b)
        return original_persist(*args, **kwargs)

    monkeypatch.setattr(registry, "_persist_role_change", transfer_before_final_transaction)
    with pytest.raises(ValueError, match="not the active destination fence"):
        validator_role_change_handler(registry, authority)(event, context_a)

    with sqlite3.connect(registry.db_path) as conn:
        role_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert role_count == 0
    assert receipt_count == 0


def test_validator_role_change_rejects_certificate_payload_tampering(tmp_path):
    registry, authority, _, event, _, _, _, _, _, _ = setup_role_change(tmp_path)
    changed_payload = dict(event.payload)
    changed_payload["roles"] = ["assessor", "validator"]
    tampered = GovernanceEvent.create(
        network_id=event.network_id, sequence=event.sequence,
        previous_hash=event.previous_hash, action=event.action,
        payload=changed_payload, policy_hash=event.policy_hash,
        certificate=GovernanceCertificate.from_dict(event.certificate),
        created_at=event.created_at,
    )
    context = direct_context(registry, tampered)
    with pytest.raises(GovernanceError):
        validator_role_change_handler(registry, authority)(tampered, context)


def test_validator_role_change_rejects_reused_event_hash_with_different_payload(tmp_path):
    registry, authority, key_id, event, _, _, _, _, _, _ = setup_role_change(tmp_path)
    context = direct_context(registry, event, generation=2)
    validator_role_change_handler(registry, authority)(event, context)

    with pytest.raises(ValueError, match="governance execution context does not match the registry mutation"):
        registry.change_roles(
            key_id, {"validator", "coordinator"},
            effective_at=event.payload["effective_at"] + 1,
            governance_certificate=GovernanceCertificate.from_dict(event.certificate),
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_execution_context=context,
        )



def test_stale_registry_instance_cannot_apply_a_second_role_change(tmp_path):
    registry, authority, key_id, event, _, _, _, _, _, _ = setup_role_change(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)
    context = direct_context(registry, event, generation=3)
    validator_role_change_handler(registry, authority)(event, context)

    stale_identity = stale_registry.resolve(key_id)
    assert stale_identity is not None
    assert stale_identity.roles == frozenset({"validator", "guardian"})
    stale_role_event = {
        "event_type": "ROLE_CHANGE",
        "validator_id": stale_identity.validator_id,
        "key_id": key_id,
        "roles": ["validator", "assessor"],
        "registration_version": stale_identity.registration_version,
        "effective_at": event.payload["effective_at"],
    }

    stale_context = GovernanceExecutionContext(
        network_id=event.network_id, event_hash="e" * 64,
        worker_id="stale-registry-test", claim_generation=1,
        action="VALIDATOR_ROLE_CHANGE", payload_hash="f" * 64,
    )
    stale_registry.install_execution_fence(stale_context)
    # The durable row already occupies this key/timestamp pair. A stale
    # instance cannot append a duplicate transition at the same effective time.
    with pytest.raises(
        ValueError,
        match="validator role change conflicts with durable registry lifecycle state",
    ):
        stale_registry._persist_role_change(
            stale_role_event,
            execution_context=stale_context,
            applied_event=(
                "e" * 64,
                "VALIDATOR_ROLE_CHANGE",
                "f" * 64,
                '{"roles":["validator","assessor"]}',
            ),
        )

    with sqlite3.connect(registry.db_path) as conn:
        role_rows = conn.execute(
            "SELECT roles_json,effective_at FROM validator_registry_role_events WHERE key_id=?",
            (key_id,),
        ).fetchall()
        receipts = conn.execute(
            "SELECT event_hash,action FROM validator_registry_event_applications "
            "WHERE action='VALIDATOR_ROLE_CHANGE'",
        ).fetchall()

    assert role_rows == [('["validator"]', event.payload["effective_at"])]
    assert receipts == [(event.event_hash, "VALIDATOR_ROLE_CHANGE")]


def test_role_change_transaction_crash_rolls_back_role_and_receipt_but_keeps_fence(tmp_path, monkeypatch):
    registry, authority, key_id, event, *_ = setup_role_change(tmp_path)
    context = direct_context(registry, event)

    def crash_before_receipt():
        raise RuntimeError("simulated crash after lifecycle write before receipt")

    monkeypatch.setattr(registry, "_now_ms", crash_before_receipt)
    with pytest.raises(RuntimeError, match="after lifecycle write"):
        validator_role_change_handler(registry, authority)(event, context)

    registry.validate_execution_fence(context)
    with sqlite3.connect(registry.db_path) as conn:
        role_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
            (key_id,),
        ).fetchone()[0]
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert role_count == 0
    assert receipt_count == 0
