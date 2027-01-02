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
from hexahive.governance_handlers import validator_register_handler
from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.validation import ValidatorRegistry


def setup_old_policy_registration(tmp_path):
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
        network_id="historical-testnet", epoch=1, genesis_key_id=genesis_id,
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

    target = Ed25519PrivateKey.generate()
    now = int(time.time() * 1000)
    payload = registry.registration_governance_payload(
        "historical-validator", target.public_key(), {"validator"}, now + 5, 1,
    )
    proposal = GovernanceProposal.create(
        policy=old_policy, action="VALIDATOR_REGISTER", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="historical-registration", created_at=now,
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
    registration_certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    event = GovernanceEvent.create(
        network_id=old_policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="VALIDATOR_REGISTER", payload=payload,
        policy_hash=old_policy.policy_hash,
        certificate=registration_certificate, created_at=now + 4,
    )

    new_policy = GovernancePolicy.create(
        network_id=old_policy.network_id, epoch=2,
        genesis_key_id=genesis_id,
        approver_key_ids=old_policy.approver_key_ids,
        threshold=old_policy.threshold,
        required_roles=old_policy.required_roles,
    )
    new_genesis_signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
    effective_at = now + 20
    transition_payload = {
        "previous_policy_hash": old_policy.policy_hash,
        "new_policy_snapshot": new_policy.snapshot(),
        "new_policy_hash": new_policy.policy_hash,
        "new_genesis_signature": new_genesis_signature,
        "effective_at": effective_at,
    }
    transition_proposal = GovernanceProposal.create(
        policy=old_policy, action="GOVERNANCE_POLICY_TRANSITION",
        payload=transition_payload, proposer_key_id=genesis_id,
        private_key=genesis, proposal_id="historical-policy-transition",
        created_at=now + 6, expires_at=now + 120_000,
    )
    authority.submit_proposal(transition_proposal)
    for private, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=transition_proposal, approver_role=role,
                private_key=private, signed_at=now + 7,
            ),
            now=now + 8,
        )
    transition_certificate = authority.certificate(
        transition_proposal.proposal_id, now=now + 9,
    )
    authority.transition_policy(
        new_policy, transition_certificate,
        new_genesis_signature=new_genesis_signature,
        effective_at=effective_at,
    )
    return registry, authority, target, event, payload, old_policy, new_policy


def test_historical_certificate_and_register_event_verify_after_policy_transition(tmp_path):
    registry, authority, target, event, payload, old_policy, new_policy = setup_old_policy_registration(tmp_path)

    with pytest.raises(GovernanceError):
        authority.verify_certificate(
            GovernanceCertificate.from_dict(event.certificate),
            action=event.action, payload=payload, now=event.created_at,
        )
    authority.verify_historical_certificate(
        GovernanceCertificate.from_dict(event.certificate),
        action=event.action, payload=payload, now=event.created_at,
    )

    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    event_log.append(event, authority)
    execution_context = GovernanceExecutionContext.from_event(
        event, worker_id="historical-test-worker", claim_generation=1,
    )
    registry.install_execution_fence(execution_context)
    validator_register_handler(registry, authority)(event, execution_context)
    key_id = registry.key_id(target.public_key())
    assert registry.resolve(key_id, at_time=payload["effective_at"] + 1).active is True
    assert [entry["event_type"] for entry in registry.history(key_id)] == ["REGISTER"]
    assert authority.policy.policy_hash == new_policy.policy_hash
    assert old_policy.policy_hash != new_policy.policy_hash


def test_historical_certificate_rejects_broken_policy_history_chain(tmp_path):
    registry, authority, _, event, payload, _, new_policy = setup_old_policy_registration(tmp_path)
    with sqlite3.connect(authority.database_path) as conn:
        conn.execute("DROP TRIGGER governance_policy_history_no_update")
        conn.execute(
            "UPDATE governance_policy_history SET previous_policy_hash=? WHERE policy_hash=?",
            ("f" * 64, new_policy.policy_hash),
        )
    with pytest.raises(GovernanceError, match="history chain is broken"):
        authority.verify_historical_certificate(
            GovernanceCertificate.from_dict(event.certificate),
            action=event.action, payload=payload, now=event.created_at,
        )
