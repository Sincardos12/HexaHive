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
    governance_policy_transition_handler,
)
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry


def setup_policy_transition(tmp_path):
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
    old_policy = GovernancePolicy.create(
        network_id="policy-transition-handler-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[registry.key_id(key.public_key()) for key, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    governance_path = str(tmp_path / "governance.db")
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
        proposal_id="policy-transition-event-1", created_at=now,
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
        network_id=old_policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="GOVERNANCE_POLICY_TRANSITION", payload=payload,
        policy_hash=old_policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    return registry, authority, new_policy, new_genesis_signature, event, event_log, governance_path


def test_policy_transition_handler_applies_and_persists_receipt(tmp_path):
    registry, authority, new_policy, new_signature, event, event_log, governance_path = setup_policy_transition(tmp_path)
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        build_governance_handlers(registry, authority),
    )
    processor.ingest(event)
    result = processor.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    assert authority.policy.policy_hash == new_policy.policy_hash
    history = authority.policy_history()
    assert [row["policy_hash"] for row in history] == [
        event.payload["previous_policy_hash"], new_policy.policy_hash,
    ]
    with sqlite3.connect(governance_path) as conn:
        row = conn.execute(
            "SELECT action,payload_hash FROM governance_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row is not None
    assert row[0] == "GOVERNANCE_POLICY_TRANSITION"


def test_policy_transition_handler_retry_after_commit_and_restart_is_idempotent(tmp_path):
    registry, authority, new_policy, new_signature, event, event_log, governance_path = setup_policy_transition(tmp_path)
    apply = governance_policy_transition_handler(authority)
    calls = []

    def crash_once(item):
        apply(item)
        calls.append(item.event_hash)
        if len(calls) == 1:
            raise RuntimeError("simulated crash after atomic policy transition")

    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        {"GOVERNANCE_POLICY_TRANSITION": crash_once},
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "FAILED_RETRYABLE"
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert calls == [event.event_hash, event.event_hash]
    with sqlite3.connect(governance_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM governance_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1

    reopened_registry = ValidatorRegistry(registry.db_path)
    reopened = GovernanceAuthority(
        governance_path, new_policy, reopened_registry,
        genesis_signature=new_signature,
    )
    reopened_registry.require_governance(reopened)
    reopened.apply_policy_transition_event(event)
    assert reopened.policy.policy_hash == new_policy.policy_hash


def test_policy_transition_handler_rejects_tampered_snapshot_and_receipt_conflict(tmp_path):
    registry, authority, new_policy, new_signature, event, _, _ = setup_policy_transition(tmp_path)
    changed_payload = dict(event.payload)
    changed_snapshot = dict(changed_payload["new_policy_snapshot"])
    changed_snapshot["epoch"] = 3
    changed_payload["new_policy_snapshot"] = changed_snapshot
    tampered = GovernanceEvent.create(
        network_id=event.network_id, sequence=event.sequence,
        previous_hash=event.previous_hash, action=event.action,
        payload=changed_payload, policy_hash=event.policy_hash,
        certificate=GovernanceCertificate.from_dict(event.certificate),
        created_at=event.created_at,
    )
    with pytest.raises(GovernanceError):
        authority.apply_policy_transition_event(tampered)

    handler = governance_policy_transition_handler(authority)
    handler(event)
    conflicting_payload = dict(event.payload)
    conflicting_payload["effective_at"] += 1
    with pytest.raises(GovernanceError, match="conflicts with a different policy transition"):
        authority.transition_policy(
            new_policy, GovernanceCertificate.from_dict(event.certificate),
            new_genesis_signature=new_signature,
            effective_at=event.payload["effective_at"],
            governance_event_hash=event.event_hash,
            governance_event_payload=conflicting_payload,
            governance_event_time=event.created_at,
        )

def test_policy_transition_receipt_is_append_only(tmp_path):
    registry, authority, new_policy, new_signature, event, _, governance_path = setup_policy_transition(tmp_path)
    governance_policy_transition_handler(authority)(event)

    with sqlite3.connect(governance_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "UPDATE governance_policy_event_applications SET result_json='{}' WHERE event_hash=?",
                (event.event_hash,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "DELETE FROM governance_policy_event_applications WHERE event_hash=?",
                (event.event_hash,),
            )
        row = conn.execute(
            "SELECT action FROM governance_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row == ("GOVERNANCE_POLICY_TRANSITION",)



def test_stale_authority_refreshes_policy_when_replaying_committed_transition(tmp_path):
    registry, authority, new_policy, new_signature, event, _, governance_path = setup_policy_transition(tmp_path)
    stale_authority = GovernanceAuthority(
        governance_path,
        authority.policy,
        registry,
        genesis_signature=authority._genesis_signature,
    )
    old_policy_hash = stale_authority.policy.policy_hash
    assert old_policy_hash == event.payload["previous_policy_hash"]

    governance_policy_transition_handler(authority)(event)
    assert authority.policy.policy_hash == new_policy.policy_hash
    # The second object deliberately retains its old in-memory projection.
    assert stale_authority.policy.policy_hash == old_policy_hash

    stale_authority.apply_policy_transition_event(event)
    assert stale_authority.policy.policy_hash == new_policy.policy_hash
    assert [
        row["policy_hash"] for row in stale_authority.policy_history()
    ] == [old_policy_hash, new_policy.policy_hash]
