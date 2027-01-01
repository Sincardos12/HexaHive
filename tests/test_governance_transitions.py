import sqlite3
import time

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


def transition_setup(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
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
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    db_path = str(tmp_path / "governance.db")
    signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    authority = GovernanceAuthority(
        db_path, policy, registry, genesis_signature=signature,
    )
    return db_path, authority, registry, genesis, genesis_id, approvers, policy


def transition_certificate(authority, genesis, genesis_id, approvers, new_policy, new_signature):
    now = int(time.time() * 1000)
    effective_at = now + 10
    payload = {
        "previous_policy_hash": authority.policy.policy_hash,
        "new_policy_snapshot": new_policy.snapshot(),
        "new_policy_hash": new_policy.policy_hash,
        "new_genesis_signature": new_signature,
        "effective_at": effective_at,
    }
    proposal = GovernanceProposal.create(
        policy=authority.policy, action="GOVERNANCE_POLICY_TRANSITION",
        payload=payload, proposer_key_id=genesis_id, private_key=genesis,
        proposal_id=f"policy-transition-{now}", created_at=now,
        expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, _, role in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role,
                private_key=private, signed_at=now + 1,
            ),
            now=now + 2,
        )
    return authority.certificate(proposal.proposal_id, now=now + 3), effective_at


def test_governance_policy_transition_requires_old_policy_quorum_and_survives_restart(tmp_path):
    db_path, authority, registry, genesis, genesis_id, approvers, old_policy = transition_setup(tmp_path)
    new_policy = GovernancePolicy.create(
        network_id="testnet", epoch=2, genesis_key_id=genesis_id,
        approver_key_ids=old_policy.approver_key_ids,
        threshold=3, required_roles=old_policy.required_roles,
    )
    new_signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
    certificate, effective_at = transition_certificate(
        authority, genesis, genesis_id, approvers, new_policy, new_signature,
    )

    result = authority.transition_policy(
        new_policy, certificate,
        new_genesis_signature=new_signature, effective_at=effective_at,
    )
    assert result["previous_policy_hash"] == old_policy.policy_hash
    assert result["policy_hash"] == new_policy.policy_hash
    assert authority.policy.epoch == 2
    history = authority.policy_history()
    assert [entry["policy_hash"] for entry in history] == [
        old_policy.policy_hash, new_policy.policy_hash,
    ]
    assert history[1]["previous_policy_hash"] == old_policy.policy_hash
    assert history[1]["transition_certificate"]["certificate_hash"] == certificate.certificate_hash
    assert authority.verify_audit_chain()

    reopened = GovernanceAuthority(
        db_path, new_policy, registry, genesis_signature=new_signature,
    )
    assert reopened.policy.epoch == 2
    with pytest.raises(GovernanceError, match="immutable"):
        GovernanceAuthority(
            db_path, old_policy, registry,
            genesis_signature=GovernanceAuthority.sign_genesis_policy(old_policy, genesis),
        )


def test_governance_policy_transition_rejects_epoch_skip_and_network_change(tmp_path):
    _, authority, _, genesis, genesis_id, approvers, old_policy = transition_setup(tmp_path)
    epoch_skip = GovernancePolicy.create(
        network_id="testnet", epoch=3, genesis_key_id=genesis_id,
        approver_key_ids=old_policy.approver_key_ids,
        threshold=3, required_roles=old_policy.required_roles,
    )
    signature = GovernanceAuthority.sign_genesis_policy(epoch_skip, genesis)
    certificate, effective_at = transition_certificate(
        authority, genesis, genesis_id, approvers, epoch_skip, signature,
    )
    with pytest.raises(GovernanceError, match="advance exactly one epoch"):
        authority.transition_policy(
            epoch_skip, certificate, new_genesis_signature=signature,
            effective_at=effective_at,
        )

    wrong_network = GovernancePolicy.create(
        network_id="other-network", epoch=2, genesis_key_id=genesis_id,
        approver_key_ids=old_policy.approver_key_ids,
        threshold=3, required_roles=old_policy.required_roles,
    )
    wrong_signature = GovernanceAuthority.sign_genesis_policy(wrong_network, genesis)
    with pytest.raises(GovernanceError, match="cannot change network_id"):
        authority.transition_policy(
            wrong_network, certificate, new_genesis_signature=wrong_signature,
            effective_at=effective_at,
        )


def test_governance_policy_transition_rejects_inactive_or_insufficient_new_approvers(tmp_path):
    _, authority, registry, genesis, genesis_id, approvers, old_policy = transition_setup(tmp_path)
    inactive = Ed25519PrivateKey.generate()
    inactive_id = registry.register(
        "inactive-approver", inactive.public_key(),
        roles={"validator", "guardian"}, effective_at=int(time.time() * 1000) + 60_000,
    )
    new_policy = GovernancePolicy.create(
        network_id="testnet", epoch=2, genesis_key_id=genesis_id,
        approver_key_ids=[approvers[0][1], approvers[1][1], inactive_id],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
    certificate, effective_at = transition_certificate(
        authority, genesis, genesis_id, approvers, new_policy, signature,
    )
    with pytest.raises(GovernanceError, match="not active at transition time"):
        authority.transition_policy(
            new_policy, certificate, new_genesis_signature=signature,
            effective_at=effective_at,
        )


def test_governance_policy_history_is_append_only(tmp_path):
    _, authority, _, _, _, _, _ = transition_setup(tmp_path)
    with sqlite3.connect(authority.database_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "UPDATE governance_policy_history SET policy_hash=?",
                ("f" * 64,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM governance_policy_history")


def test_policy_transition_does_not_count_two_keys_for_one_validator_identity(tmp_path):
    _, authority, registry, genesis, genesis_id, approvers, old_policy = transition_setup(tmp_path)
    duplicate_key = Ed25519PrivateKey.generate()
    duplicate_id = registry.register(
        "approver-0", duplicate_key.public_key(),
        roles={"validator", "guardian"}, effective_at=0,
    )
    new_policy = GovernancePolicy.create(
        network_id="testnet", epoch=2, genesis_key_id=genesis_id,
        approver_key_ids=[approvers[0][1], approvers[1][1], duplicate_id],
        threshold=3, required_roles=["guardian", "coordinator"],
    )
    signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
    certificate, effective_at = transition_certificate(
        authority, genesis, genesis_id, approvers, new_policy, signature,
    )
    with pytest.raises(GovernanceError, match="fewer distinct active validator identities"):
        authority.transition_policy(
            new_policy, certificate, new_genesis_signature=signature,
            effective_at=effective_at,
        )



def test_governance_policy_requires_strict_majority(tmp_path):
    with pytest.raises(GovernanceError, match="strict majority"):
        GovernancePolicy.create(
            network_id="testnet", epoch=1, genesis_key_id="a" * 64,
            approver_key_ids=["b" * 64, "c" * 64, "d" * 64, "e" * 64],
            threshold=2, required_roles=["guardian"],
        )


def test_genesis_policy_cannot_count_multiple_keys_for_same_validator_identity(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0,
    )
    approvers = []
    for validator_id, role in (
        ("identity-a", "guardian"),
        ("identity-a", "coordinator"),
        ("identity-b", "assessor"),
        ("identity-b", "validator"),
    ):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(
            validator_id, private.public_key(),
            roles={"validator", role}, effective_at=0,
        )
        approvers.append(key_id)
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=approvers, threshold=3,
        required_roles=["guardian", "coordinator", "assessor"],
    )
    signature = GovernanceAuthority.sign_genesis_policy(policy, genesis)
    with pytest.raises(GovernanceError, match="fewer distinct active validator identities"):
        GovernanceAuthority(
            str(tmp_path / "governance.db"), policy, registry,
            genesis_signature=signature,
        )


def test_validator_cannot_approve_competing_policy_transitions_in_same_epoch(tmp_path):
    _, authority, _, genesis, genesis_id, approvers, old_policy = transition_setup(tmp_path)
    new_policy = GovernancePolicy.create(
        network_id="testnet", epoch=2, genesis_key_id=genesis_id,
        approver_key_ids=old_policy.approver_key_ids,
        threshold=3, required_roles=old_policy.required_roles,
    )
    new_signature = GovernanceAuthority.sign_genesis_policy(new_policy, genesis)
    now = int(time.time() * 1000)

    def make_transition(proposal_id, effective_at):
        payload = {
            "previous_policy_hash": old_policy.policy_hash,
            "new_policy_snapshot": new_policy.snapshot(),
            "new_policy_hash": new_policy.policy_hash,
            "new_genesis_signature": new_signature,
            "effective_at": effective_at,
        }
        proposal = GovernanceProposal.create(
            policy=old_policy, action="GOVERNANCE_POLICY_TRANSITION",
            payload=payload, proposer_key_id=genesis_id, private_key=genesis,
            proposal_id=proposal_id, created_at=now, expires_at=now + 120_000,
        )
        authority.submit_proposal(proposal)
        return proposal

    first = make_transition("transition-first", now + 10)
    second = make_transition("transition-second", now + 20)
    guardian, _, guardian_role = approvers[0]
    coordinator, _, coordinator_role = approvers[1]
    assessor, _, assessor_role = approvers[2]

    authority.approve(
        GovernanceApproval.create(
            proposal=first, approver_role=guardian_role,
            private_key=guardian, signed_at=now + 1,
        ),
        now=now + 2,
    )
    with pytest.raises(GovernanceError, match="competing policy transition"):
        authority.approve(
            GovernanceApproval.create(
                proposal=second, approver_role=guardian_role,
                private_key=guardian, signed_at=now + 3,
            ),
            now=now + 4,
        )

    authority.approve(
        GovernanceApproval.create(
            proposal=first, approver_role=coordinator_role,
            private_key=coordinator, decision="REJECT", signed_at=now + 5,
        ),
        now=now + 6,
    )
    # A rejected proposal releases the epoch lock for a replacement proposal.
    authority.approve(
        GovernanceApproval.create(
            proposal=second, approver_role=guardian_role,
            private_key=guardian, signed_at=now + 7,
        ),
        now=now + 8,
    )
    authority.approve(
        GovernanceApproval.create(
            proposal=second, approver_role=coordinator_role,
            private_key=coordinator, signed_at=now + 9,
        ),
        now=now + 10,
    )
    authority.approve(
        GovernanceApproval.create(
            proposal=second, approver_role=assessor_role,
            private_key=assessor, signed_at=now + 11,
        ),
        now=now + 12,
    )
    certificate = authority.certificate(second.proposal_id, now=now + 13)
    authority.verify_certificate(
        certificate, action="GOVERNANCE_POLICY_TRANSITION",
        payload=second.payload, now=now + 14,
    )
