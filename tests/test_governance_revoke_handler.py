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
    validator_revoke_handler,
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


def setup_revocation(tmp_path):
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
    target = Ed25519PrivateKey.generate()
    key_id = registry.register(
        "target-validator", target.public_key(),
        roles={"validator", "assessor"}, effective_at=0,
    )
    policy = GovernancePolicy.create(
        network_id="revoke-handler-testnet", epoch=1,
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
    payload = {
        "key_id": key_id, "validator_id": "target-validator",
        "effective_at": now + 10, "registration_version": 1,
    }
    proposal = GovernanceProposal.create(
        policy=policy, action="VALIDATOR_REVOKE", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="revoke-handler-1", created_at=now,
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
        action="VALIDATOR_REVOKE", payload=payload,
        policy_hash=policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    return registry, authority, key_id, event, event_log


def test_validator_revoke_handler_applies_and_persists_receipt(tmp_path):
    registry, authority, key_id, event, event_log = setup_revocation(tmp_path)
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        build_governance_handlers(registry, authority),
    )
    processor.ingest(event)
    result = processor.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    assert registry.resolve(
        key_id, at_time=event.payload["effective_at"] + 1,
    ).active is False
    assert [item["event_type"] for item in registry.history(key_id)] == ["REGISTER", "REVOKE"]
    with sqlite3.connect(registry.db_path) as conn:
        row = conn.execute(
            "SELECT action,payload_hash FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row is not None
    assert row[0] == "VALIDATOR_REVOKE"


def test_validator_revoke_handler_retry_after_registry_commit_is_idempotent(tmp_path):
    registry, authority, key_id, event, event_log = setup_revocation(tmp_path)
    apply = validator_revoke_handler(registry, authority)
    calls = []

    def crash_once(item, context):
        apply(item, context)
        calls.append(item.event_hash)
        if len(calls) == 1:
            raise RuntimeError("simulated crash after durable revocation commit")

    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        {"VALIDATOR_REVOKE": crash_once},
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "FAILED_RETRYABLE"
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert calls == [event.event_hash, event.event_hash]
    assert [item["event_type"] for item in registry.history(key_id)] == ["REGISTER", "REVOKE"]
    with sqlite3.connect(registry.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1



def test_revoke_handler_rejects_stale_context_after_receipt_commit(tmp_path):
    setup = setup_revocation(tmp_path)
    registry, authority, event = setup[0], setup[1], setup[3]
    context_a = direct_context(registry, event)
    validator_revoke_handler(registry, authority)(event, context_a)
    context_b = GovernanceExecutionContext.from_event(
        event, worker_id="replacement-worker", claim_generation=2,
    )
    registry.install_execution_fence(context_b)

    with pytest.raises(ValueError, match="not the active destination fence"):
        validator_revoke_handler(registry, authority)(event, context_a)


def test_validator_revoke_handler_rejects_certificate_payload_tampering(tmp_path):
    registry, authority, _, event, _ = setup_revocation(tmp_path)
    changed_payload = dict(event.payload)
    changed_payload["registration_version"] = 2
    tampered = GovernanceEvent.create(
        network_id=event.network_id, sequence=event.sequence,
        previous_hash=event.previous_hash, action=event.action,
        payload=changed_payload, policy_hash=event.policy_hash,
        certificate=GovernanceCertificate.from_dict(event.certificate),
        created_at=event.created_at,
    )
    context = direct_context(registry, tampered)
    with pytest.raises(GovernanceError):
        validator_revoke_handler(registry, authority)(tampered, context)


def test_stale_registry_instance_cannot_apply_a_second_revocation(tmp_path):
    registry, authority, key_id, event, _ = setup_revocation(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)
    context = direct_context(registry, event, generation=1)
    validator_revoke_handler(registry, authority)(event, context)

    stale_identity = stale_registry.resolve(key_id)
    assert stale_identity is not None and stale_identity.active is True
    revoke_row = {
        "event_type": "REVOKE", "validator_id": stale_identity.validator_id,
        "key_id": key_id,
        "public_key_b64": stale_registry.public_key_b64(stale_identity.public_key),
        "roles": sorted(stale_identity.roles),
        "registration_version": stale_identity.registration_version,
        "effective_at": event.payload["effective_at"],
    }
    stale_context = GovernanceExecutionContext(
        network_id=event.network_id, event_hash="a" * 64,
        worker_id="stale-registry-test", claim_generation=1,
        action="VALIDATOR_REVOKE", payload_hash="b" * 64,
    )
    stale_registry.install_execution_fence(stale_context)
    with pytest.raises(ValueError, match="no longer active in the durable registry"):
        stale_registry._persist_events(
            [revoke_row],
            execution_context=stale_context,
            applied_event=("a" * 64, "VALIDATOR_REVOKE", "b" * 64, '{"revoked":true}'),
        )
    with sqlite3.connect(registry.db_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=? AND event_type='REVOKE'",
            (key_id,),
        ).fetchone()[0]
    assert count == 1

def test_validator_revoke_rejects_reused_event_hash_with_different_payload(tmp_path):
    registry, authority, key_id, event, _ = setup_revocation(tmp_path)
    context = direct_context(registry, event, generation=2)
    validator_revoke_handler(registry, authority)(event, context)

    with pytest.raises(ValueError, match="governance execution context does not match the registry mutation"):
        registry.revoke(
            key_id,
            effective_at=event.payload["effective_at"] + 1,
            governance_certificate=GovernanceCertificate.from_dict(event.certificate),
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_execution_context=context,
        )


def test_revoke_transaction_crash_rolls_back_lifecycle_and_receipt_but_keeps_fence(tmp_path, monkeypatch):
    registry, authority, key_id, event, _ = setup_revocation(tmp_path)
    context = direct_context(registry, event)

    def crash_before_receipt():
        raise RuntimeError("simulated crash after lifecycle write before receipt")

    monkeypatch.setattr(registry, "_now_ms", crash_before_receipt)
    with pytest.raises(RuntimeError, match="after lifecycle write"):
        validator_revoke_handler(registry, authority)(event, context)

    registry.validate_execution_fence(context)
    with sqlite3.connect(registry.db_path) as conn:
        lifecycle = conn.execute(
            "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
            (key_id,),
        ).fetchall()
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert lifecycle == [("REGISTER",)]
    assert receipt_count == 0
