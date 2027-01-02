import base64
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
    validator_rotate_handler,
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


def setup_rotation(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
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
    old_private = Ed25519PrivateKey.generate()
    old_key_id = registry.register(
        "target-validator", old_private.public_key(),
        roles={"validator", "assessor"}, effective_at=0,
    )
    new_private = Ed25519PrivateKey.generate()
    policy = GovernancePolicy.create(
        network_id="rotate-handler-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[registry.key_id(key.public_key()) for key, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    registry.require_governance(authority)
    now = int(time.time() * 1000)
    payload = registry.rotation_governance_payload(
        "target-validator", old_key_id, 1, new_private.public_key(),
        {"validator", "guardian"}, now + 10, 2,
    )
    proposal = GovernanceProposal.create(
        policy=policy, action="VALIDATOR_ROTATE", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="rotate-handler-1", created_at=now,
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
        action="VALIDATOR_ROTATE", payload=payload,
        policy_hash=policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    return registry, authority, old_private, new_private, old_key_id, event, event_log


def test_validator_rotate_handler_applies_atomic_key_replacement(tmp_path):
    registry, authority, old_private, new_private, old_key_id, event, event_log = setup_rotation(tmp_path)
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        build_governance_handlers(registry, authority),
    )
    processor.ingest(event)
    result = processor.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    new_key_id = registry.key_id(new_private.public_key())
    assert registry.resolve(old_key_id, at_time=event.payload["effective_at"] + 1).active is False
    assert registry.resolve(new_key_id, at_time=event.payload["effective_at"] + 1).active is True
    assert [item["event_type"] for item in registry.history(old_key_id)] == ["REGISTER", "REVOKE"]
    assert [item["event_type"] for item in registry.history(new_key_id)] == ["REGISTER"]
    with sqlite3.connect(registry.db_path) as conn:
        row = conn.execute(
            "SELECT action FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row == ("VALIDATOR_ROTATE",)


def test_validator_rotate_handler_retry_after_commit_is_idempotent(tmp_path):
    registry, authority, _, new_private, old_key_id, event, event_log = setup_rotation(tmp_path)
    apply = validator_rotate_handler(registry, authority)
    calls = []

    def crash_once(item, context):
        apply(item, context)
        calls.append(item.event_hash)
        if len(calls) == 1:
            raise RuntimeError("simulated crash after atomic key rotation")

    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        {"VALIDATOR_ROTATE": crash_once},
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "FAILED_RETRYABLE"
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert calls == [event.event_hash, event.event_hash]
    new_key_id = registry.key_id(new_private.public_key())
    assert [item["event_type"] for item in registry.history(old_key_id)] == ["REGISTER", "REVOKE"]
    assert [item["event_type"] for item in registry.history(new_key_id)] == ["REGISTER"]
    with sqlite3.connect(registry.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1



def test_rotate_handler_rejects_stale_context_after_receipt_commit(tmp_path):
    setup = setup_rotation(tmp_path)
    registry, authority, event = setup[0], setup[1], setup[5]
    context_a = direct_context(registry, event)
    validator_rotate_handler(registry, authority)(event, context_a)
    context_b = GovernanceExecutionContext.from_event(
        event, worker_id="replacement-worker", claim_generation=2,
    )
    registry.install_execution_fence(context_b)

    with pytest.raises(ValueError, match="not the active destination fence"):
        validator_rotate_handler(registry, authority)(event, context_a)


def test_validator_rotate_handler_rejects_replacement_key_tampering(tmp_path):
    registry, authority, _, _, _, event, _ = setup_rotation(tmp_path)
    changed_payload = dict(event.payload)
    changed_payload["new_public_key_b64"] = registry.public_key_b64(
        Ed25519PrivateKey.generate().public_key()
    )
    tampered = GovernanceEvent.create(
        network_id=event.network_id, sequence=event.sequence,
        previous_hash=event.previous_hash, action=event.action,
        payload=changed_payload, policy_hash=event.policy_hash,
        certificate=GovernanceCertificate.from_dict(event.certificate),
        created_at=event.created_at,
    )
    context = direct_context(registry, tampered)
    with pytest.raises(GovernanceError):
        validator_rotate_handler(registry, authority)(tampered, context)


def test_stale_registry_instance_cannot_apply_a_second_rotation(tmp_path):
    registry, authority, _, new_private, old_key_id, event, _ = setup_rotation(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)
    context = direct_context(registry, event, generation=1)
    validator_rotate_handler(registry, authority)(event, context)

    stale_old = stale_registry.resolve(old_key_id)
    assert stale_old is not None and stale_old.active is True
    new_key_id = stale_registry.key_id(new_private.public_key())
    old_public_b64 = stale_registry.public_key_b64(stale_old.public_key)
    new_public_b64 = stale_registry.public_key_b64(new_private.public_key())
    events = [
        {
            "event_type": "REVOKE", "validator_id": stale_old.validator_id,
            "key_id": old_key_id, "public_key_b64": old_public_b64,
            "roles": sorted(stale_old.roles),
            "registration_version": stale_old.registration_version,
            "effective_at": event.payload["effective_at"],
        },
        {
            "event_type": "REGISTER", "validator_id": stale_old.validator_id,
            "key_id": new_key_id, "public_key_b64": new_public_b64,
            "roles": event.payload["roles"],
            "registration_version": event.payload["new_registration_version"],
            "effective_at": event.payload["effective_at"],
        },
    ]
    stale_context = GovernanceExecutionContext(
        network_id=event.network_id, event_hash="c" * 64,
        worker_id="stale-registry-test", claim_generation=1,
        action="VALIDATOR_ROTATE", payload_hash="d" * 64,
    )
    stale_registry.install_execution_fence(stale_context)
    with pytest.raises(ValueError, match="conflicts with durable registry lifecycle state"):
        stale_registry._persist_events(
            events,
            execution_context=stale_context,
            applied_event=("c" * 64, "VALIDATOR_ROTATE", "d" * 64, '{"new_key_id":"x"}'),
        )
    with sqlite3.connect(registry.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (new_key_id,),
        ).fetchone()[0]
    assert count == 1


def test_validator_rotate_rejects_reused_event_hash_with_different_payload(tmp_path):
    registry, authority, _, _, old_key_id, event, _ = setup_rotation(tmp_path)
    context = direct_context(registry, event, generation=2)
    validator_rotate_handler(registry, authority)(event, context)

    with pytest.raises(ValueError, match="governance execution context does not match the registry mutation"):
        registry.rotate(
            old_key_id, Ed25519PrivateKey.generate().public_key(),
            roles={"validator", "guardian"},
            effective_at=event.payload["effective_at"],
            governance_certificate=GovernanceCertificate.from_dict(event.certificate),
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_execution_context=context,
            governance_new_registration_version=event.payload["new_registration_version"],
        )


def test_rotate_transaction_crash_rolls_back_both_lifecycle_rows_and_receipt_but_keeps_fence(tmp_path, monkeypatch):
    registry, authority, _, new_private, old_key_id, event, _ = setup_rotation(tmp_path)
    context = direct_context(registry, event)
    new_key_id = registry.key_id(new_private.public_key())

    def crash_before_receipt():
        raise RuntimeError("simulated crash after lifecycle write before receipt")

    monkeypatch.setattr(registry, "_now_ms", crash_before_receipt)
    with pytest.raises(RuntimeError, match="after lifecycle write"):
        validator_rotate_handler(registry, authority)(event, context)

    registry.validate_execution_fence(context)
    with sqlite3.connect(registry.db_path) as conn:
        old_lifecycle = conn.execute(
            "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
            (old_key_id,),
        ).fetchall()
        new_lifecycle = conn.execute(
            "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
            (new_key_id,),
        ).fetchall()
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert old_lifecycle == [("REGISTER",)]
    assert new_lifecycle == []
    assert receipt_count == 0
