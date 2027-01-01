import copy
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GovernanceApproval,
    GovernanceAuthority,
    GovernanceError,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.validation import ValidatorRegistry


def governance_setup(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register("genesis", genesis.public_key(), roles={"validator"}, effective_at=0)
    roles = ["guardian", "coordinator", "assessor"]
    approvers = []
    for index, role in enumerate(roles):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(
            f"approver-{index}", private.public_key(), roles={"validator", role}, effective_at=0
        )
        approvers.append((private, key_id, role))
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3, required_roles=roles,
    )
    genesis_signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=genesis_signature,
    )
    proposal = GovernanceProposal.create(
        policy=policy, action="VALIDATOR_REGISTER",
        payload={"validator_id": "new-validator", "roles": ["validator"]},
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="proposal-001", created_at=100, expires_at=10000,
    )
    authority.submit_proposal(proposal)
    return authority, policy, registry, proposal, approvers


def test_genesis_policy_requires_explicit_trusted_signature(tmp_path):
    authority, policy, registry, _, _ = governance_setup(tmp_path)
    other = Ed25519PrivateKey.generate()
    with pytest.raises(GovernanceError, match="genesis key does not match"):
        GovernanceAuthority.sign_genesis_policy(policy, other)


def test_governance_certificate_requires_threshold_and_distinct_role_coverage(tmp_path):
    authority, policy, registry, proposal, approvers = governance_setup(tmp_path)
    for private, _, role in approvers[:2]:
        approval = GovernanceApproval.create(
            proposal=proposal, approver_role=role, private_key=private, signed_at=200,
        )
        authority.approve(approval, now=300)
    with pytest.raises(GovernanceError, match="threshold"):
        authority.certificate(proposal.proposal_id, now=400)

    private, _, role = approvers[2]
    authority.approve(
        GovernanceApproval.create(
            proposal=proposal, approver_role=role, private_key=private, signed_at=250,
        ),
        now=300,
    )
    certificate = authority.certificate(proposal.proposal_id, now=400)
    authority.verify_certificate(
        certificate, action="VALIDATOR_REGISTER", payload=proposal.payload, now=500,
    )
    assert certificate.approval_key_ids == tuple(sorted(key for _, key, _ in approvers))
    assert authority.verify_audit_chain()


def test_governance_certificate_is_bound_to_exact_action_and_payload(tmp_path):
    authority, _, _, proposal, approvers = governance_setup(tmp_path)
    for private, _, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role, private_key=private, signed_at=200,
            ),
            now=300,
        )
    certificate = authority.certificate(proposal.proposal_id, now=400)
    with pytest.raises(GovernanceError, match="exact action"):
        authority.verify_certificate(
            certificate, action="VALIDATOR_REVOKE", payload=proposal.payload, now=500,
        )
    with pytest.raises(GovernanceError, match="exact action"):
        authority.verify_certificate(
            certificate, action="VALIDATOR_REGISTER",
            payload={"validator_id": "attacker", "roles": ["validator"]}, now=500,
        )


def test_governance_approval_rejects_duplicate_identity_and_wrong_policy(tmp_path):
    authority, policy, registry, proposal, approvers = governance_setup(tmp_path)
    private, _, role = approvers[0]
    approval = GovernanceApproval.create(
        proposal=proposal, approver_role=role, private_key=private, signed_at=200,
    )
    authority.approve(approval, now=300)
    with pytest.raises(GovernanceError, match="already voted|already approved"):
        authority.approve(approval, now=300)

    from dataclasses import replace
    changed_approval = replace(
        approval, governance_epoch=policy.epoch + 1,
        policy_hash="f" * 64,
    )
    with pytest.raises(GovernanceError, match="another proposal, epoch, or policy"):
        authority.approve(changed_approval, now=300)


def test_rejection_vetoes_governance_certificate(tmp_path):
    authority, _, _, proposal, approvers = governance_setup(tmp_path)
    private, _, role = approvers[0]
    authority.approve(
        GovernanceApproval.create(
            proposal=proposal, approver_role=role, private_key=private,
            decision="REJECT", signed_at=200,
        ),
        now=300,
    )
    with pytest.raises(GovernanceError, match="rejection vetoes"):
        authority.certificate(proposal.proposal_id, now=400)


def test_expired_proposal_cannot_be_approved_or_certified(tmp_path):
    authority, _, _, proposal, approvers = governance_setup(tmp_path)
    private, _, role = approvers[0]
    approval = GovernanceApproval.create(
        proposal=proposal, approver_role=role, private_key=private, signed_at=200,
    )
    with pytest.raises(GovernanceError, match="expired"):
        authority.approve(approval, now=10000)
    with pytest.raises(GovernanceError, match="expired"):
        authority.certificate(proposal.proposal_id, now=10000)


def test_governance_audit_rejects_update_and_delete(tmp_path):
    authority, _, _, _, _ = governance_setup(tmp_path)
    with sqlite3.connect(authority.database_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE governance_audit SET event_type='TAMPERED'")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM governance_audit")



def test_two_keys_for_same_validator_identity_do_not_count_twice(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register("genesis", genesis.public_key(), roles={"validator"}, effective_at=0)
    first = Ed25519PrivateKey.generate()
    second = Ed25519PrivateKey.generate()
    third = Ed25519PrivateKey.generate()
    first_id = registry.register("same-person", first.public_key(), roles={"validator", "guardian"}, effective_at=0)
    second_id = registry.register("same-person", second.public_key(), roles={"validator", "coordinator"}, effective_at=0)
    third_id = registry.register("other-person", third.public_key(), roles={"validator", "coordinator"}, effective_at=0)
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[first_id, second_id, third_id], threshold=2,
        required_roles=["guardian", "coordinator"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    proposal = GovernanceProposal.create(
        policy=policy, action="CHANGE_QUORUM", payload={"quorum": 5},
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="same-identity", created_at=100, expires_at=10000,
    )
    authority.submit_proposal(proposal)
    authority.approve(
        GovernanceApproval.create(
            proposal=proposal, approver_role="guardian",
            private_key=first, signed_at=200,
        ),
        now=300,
    )
    with pytest.raises(GovernanceError, match="identity has already approved"):
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role="coordinator",
                private_key=second, signed_at=250,
            ),
            now=300,
        )


def test_governance_policy_binding_is_immutable_on_database_reopen(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register("genesis", genesis.public_key(), roles={"validator"}, effective_at=0)
    approver = Ed25519PrivateKey.generate()
    approver_id = registry.register(
        "approver", approver.public_key(), roles={"validator", "guardian"}, effective_at=0
    )
    db_path = str(tmp_path / "governance.db")
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[approver_id], threshold=1, required_roles=["guardian"],
    )
    signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    GovernanceAuthority(db_path, policy, registry, genesis_signature=signature)

    changed = GovernancePolicy.create(
        network_id="testnet", epoch=2, genesis_key_id=genesis_id,
        approver_key_ids=[approver_id], threshold=1, required_roles=["guardian"],
    )
    changed_signature = GovernanceAuthority.sign_genesis_policy(changed, genesis)
    with pytest.raises(GovernanceError, match="policy is immutable"):
        GovernanceAuthority(db_path, changed, registry, genesis_signature=changed_signature)


def test_certificate_carries_verifiable_signed_approval_evidence(tmp_path):
    authority, _, _, proposal, approvers = governance_setup(tmp_path)
    for private, _, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role, private_key=private, signed_at=200,
            ),
            now=300,
        )
    certificate = authority.certificate(proposal.proposal_id, now=400)
    tampered = copy.deepcopy(certificate)
    altered = dict(tampered.approvals[0])
    altered["signature"] = "A" * 86
    altered_approvals = (altered,) + tampered.approvals[1:]
    tampered = type(certificate)(
        tampered.proposal_id, tampered.network_id, tampered.governance_epoch,
        tampered.policy_hash, tampered.action, tampered.payload_hash,
        tampered.approval_key_ids, altered_approvals,
        tampered.issued_at, tampered.expires_at, tampered.certificate_hash,
    )
    with pytest.raises(GovernanceError):
        authority.verify_certificate(
            tampered, action=proposal.action, payload=proposal.payload, now=500,
        )



def test_certificate_expires_with_its_proposal(tmp_path):
    authority, _, _, proposal, approvers = governance_setup(tmp_path)
    for private, _, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role, private_key=private, signed_at=200,
            ),
            now=300,
        )
    certificate = authority.certificate(proposal.proposal_id, now=400)
    assert certificate.expires_at == proposal.expires_at
    with pytest.raises(GovernanceError, match="another governance policy|exact action|certificate"):
        authority.verify_certificate(
            certificate, action=proposal.action, payload=proposal.payload, now=proposal.expires_at,
        )



def test_governance_proposal_and_approval_records_are_immutable(tmp_path):
    authority, _, _, proposal, approvers = governance_setup(tmp_path)
    private, _, role = approvers[0]
    authority.approve(
        GovernanceApproval.create(
            proposal=proposal, approver_role=role, private_key=private, signed_at=200,
        ),
        now=300,
    )
    with sqlite3.connect(authority.database_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "UPDATE governance_proposals SET proposal_json='{}' WHERE proposal_id=?",
                (proposal.proposal_id,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "DELETE FROM governance_approvals WHERE proposal_id=?",
                (proposal.proposal_id,),
            )



def test_governance_approval_signed_before_but_received_after_revocation_is_rejected(tmp_path):
    import time

    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register("genesis", genesis.public_key(), roles={"validator"}, effective_at=0)
    approver = Ed25519PrivateKey.generate()
    approver_id = registry.register(
        "approver", approver.public_key(), roles={"validator", "guardian"}, effective_at=0
    )
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[approver_id], threshold=1, required_roles=["guardian"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=policy, action="TEST_ACTION", payload={"value": 1},
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="late-approval", created_at=now, expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    approval = GovernanceApproval.create(
        proposal=proposal, approver_role="guardian",
        private_key=approver, signed_at=now + 1,
    )
    assert registry.revoke(approver_id, effective_at=now + 2) is True
    with pytest.raises(GovernanceError, match="acceptance time"):
        authority.approve(approval, now=now + 3)


def test_governance_approval_accepted_before_revocation_remains_verifiable(tmp_path):
    import time

    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register("genesis", genesis.public_key(), roles={"validator"}, effective_at=0)
    approver = Ed25519PrivateKey.generate()
    approver_id = registry.register(
        "approver", approver.public_key(), roles={"validator", "guardian"}, effective_at=0
    )
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[approver_id], threshold=1, required_roles=["guardian"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=policy, action="TEST_ACTION", payload={"value": 1},
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="early-approval", created_at=now, expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    approval = GovernanceApproval.create(
        proposal=proposal, approver_role="guardian",
        private_key=approver, signed_at=now + 1,
    )
    authority.approve(approval, now=now + 2)
    assert registry.revoke(approver_id, effective_at=now + 3) is True
    certificate = authority.certificate(proposal.proposal_id, now=now + 4)
    authority.verify_certificate(
        certificate, action="TEST_ACTION", payload={"value": 1}, now=now + 5,
    )
    assert certificate.approvals[0]["accepted_at"] == now + 2


def test_governance_approval_acceptance_receipts_are_append_only(tmp_path):
    import sqlite3

    authority, _, _, proposal, approvers = governance_setup(tmp_path)
    private, _, role = approvers[0]
    authority.approve(
        GovernanceApproval.create(
            proposal=proposal, approver_role=role, private_key=private, signed_at=200,
        ),
        now=300,
    )
    with sqlite3.connect(authority.database_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "UPDATE governance_approval_receipts SET accepted_at=1 WHERE proposal_id=?",
                (proposal.proposal_id,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "DELETE FROM governance_approval_receipts WHERE proposal_id=?",
                (proposal.proposal_id,),
            )



def test_legacy_governance_approval_receipt_is_recovered_from_audit(tmp_path):
    import sqlite3
    import time

    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register("genesis", genesis.public_key(), roles={"validator"}, effective_at=0)
    approver = Ed25519PrivateKey.generate()
    approver_id = registry.register(
        "approver", approver.public_key(), roles={"validator", "guardian"}, effective_at=0
    )
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[approver_id], threshold=1, required_roles=["guardian"],
    )
    db_path = str(tmp_path / "governance.db")
    signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    authority = GovernanceAuthority(
        db_path, policy, registry, genesis_signature=signature,
    )
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=policy, action="TEST_ACTION", payload={"value": 2},
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="receipt-recovery", created_at=now, expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    authority.approve(
        GovernanceApproval.create(
            proposal=proposal, approver_role="guardian",
            private_key=approver, signed_at=now + 1,
        ),
        now=now + 2,
    )
    with sqlite3.connect(db_path) as conn:
        conn.execute("DROP TRIGGER governance_approval_receipts_no_update")
        conn.execute("DROP TRIGGER governance_approval_receipts_no_delete")
        conn.execute(
            "DELETE FROM governance_approval_receipts WHERE proposal_id=?",
            (proposal.proposal_id,),
        )

    reopened = GovernanceAuthority(
        db_path, policy, registry, genesis_signature=signature,
    )
    certificate = reopened.certificate(proposal.proposal_id, now=now + 4)
    reopened.verify_certificate(
        certificate, action="TEST_ACTION", payload={"value": 2}, now=now + 5,
    )
    assert certificate.approvals[0]["accepted_at"] == now + 2
