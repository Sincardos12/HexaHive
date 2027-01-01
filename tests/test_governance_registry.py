import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GovernanceApproval,
    GovernanceAuthority,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.validation import ValidatorRegistry, VoteError


def setup_authority(registry, tmp_path):
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0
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
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[registry.key_id(private.public_key()) for private, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    registry.require_governance(authority)
    return authority, genesis, genesis_id, approvers


def issue_certificate(authority, genesis, genesis_id, approvers, action, payload):
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=authority.policy, action=action, payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id=f"proposal-{action}-{now}", created_at=now,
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
    return authority.certificate(proposal.proposal_id, now=now + 3)


def test_governance_required_registry_rejects_direct_register_and_accepts_certificate(tmp_path):
    registry = ValidatorRegistry()
    authority, genesis, genesis_id, approvers = setup_authority(registry, tmp_path)
    new_key = Ed25519PrivateKey.generate()
    effective_at = int(time.time() * 1000)
    key_id = registry.key_id(new_key.public_key())
    payload = registry.registration_governance_payload(
        "new-node", new_key.public_key(), {"validator"}, effective_at, 1,
    )
    with pytest.raises(VoteError, match="governance certificate is required"):
        registry.register(
            "new-node", new_key.public_key(), roles={"validator"},
            effective_at=effective_at,
        )
    certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_REGISTER", payload,
    )
    assert registry.register(
        "new-node", new_key.public_key(), roles={"validator"},
        effective_at=effective_at, governance_certificate=certificate,
    ) == key_id


def test_governance_required_registry_rejects_direct_revoke_and_accepts_certificate(tmp_path):
    registry = ValidatorRegistry()
    target = Ed25519PrivateKey.generate()
    target_id = registry.register(
        "target", target.public_key(), roles={"validator"}, effective_at=0,
    )
    authority, genesis, genesis_id, approvers = setup_authority(registry, tmp_path)
    effective_at = int(time.time() * 1000)
    payload = {
        "key_id": target_id, "validator_id": "target",
        "effective_at": effective_at, "registration_version": 1,
    }
    with pytest.raises(VoteError, match="governance certificate is required"):
        registry.revoke(target_id, effective_at=effective_at)
    certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_REVOKE", payload,
    )
    assert registry.revoke(
        target_id, effective_at=effective_at, governance_certificate=certificate,
    ) is True


def test_governance_required_registry_rejects_direct_rotation_and_accepts_certificate(tmp_path):
    registry = ValidatorRegistry()
    old_key = Ed25519PrivateKey.generate()
    old_id = registry.register(
        "target", old_key.public_key(), roles={"validator"}, effective_at=0,
    )
    authority, genesis, genesis_id, approvers = setup_authority(registry, tmp_path)
    new_key = Ed25519PrivateKey.generate()
    new_id = registry.key_id(new_key.public_key())
    effective_at = int(time.time() * 1000)
    payload = registry.rotation_governance_payload(
        "target", old_id, 1, new_key.public_key(),
        {"assessor", "validator"}, effective_at, 2,
    )
    with pytest.raises(VoteError, match="governance certificate is required"):
        registry.rotate(
            old_id, new_key.public_key(), roles={"validator", "assessor"},
            effective_at=effective_at,
        )
    certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_ROTATE", payload,
    )
    assert registry.rotate(
        old_id, new_key.public_key(), roles={"validator", "assessor"},
        effective_at=effective_at, governance_certificate=certificate,
    ) == new_id


def test_registry_governance_certificate_cannot_be_reused_for_another_mutation(tmp_path):
    registry = ValidatorRegistry()
    authority, genesis, genesis_id, approvers = setup_authority(registry, tmp_path)
    first = Ed25519PrivateKey.generate()
    effective_at = int(time.time() * 1000)
    first_id = registry.key_id(first.public_key())
    payload = registry.registration_governance_payload(
        "first", first.public_key(), {"validator"}, effective_at, 1,
    )
    certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_REGISTER", payload,
    )
    second = Ed25519PrivateKey.generate()
    with pytest.raises(VoteError, match="not authorized by governance"):
        registry.register(
            "second", second.public_key(), roles={"validator"},
            effective_at=effective_at, governance_certificate=certificate,
        )


def test_registration_certificate_rejects_mismatched_public_key_bytes(tmp_path):
    registry = ValidatorRegistry()
    authority, genesis, genesis_id, approvers = setup_authority(registry, tmp_path)
    approved_key = Ed25519PrivateKey.generate()
    other_key = Ed25519PrivateKey.generate()
    effective_at = int(time.time() * 1000)
    payload = registry.registration_governance_payload(
        "approved-validator", approved_key.public_key(), {"validator"},
        effective_at, 1,
    )
    payload["public_key_b64"] = registry.public_key_b64(other_key.public_key())
    certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_REGISTER", payload,
    )
    with pytest.raises(VoteError, match="not authorized by governance"):
        registry.register(
            "approved-validator", approved_key.public_key(), roles={"validator"},
            effective_at=effective_at, governance_certificate=certificate,
        )


def test_rotation_certificate_binds_replacement_public_key_bytes(tmp_path):
    registry = ValidatorRegistry()
    old_key = Ed25519PrivateKey.generate()
    old_id = registry.register(
        "target", old_key.public_key(), roles={"validator"}, effective_at=0,
    )
    authority, genesis, genesis_id, approvers = setup_authority(registry, tmp_path)
    approved_new_key = Ed25519PrivateKey.generate()
    substituted_key = Ed25519PrivateKey.generate()
    effective_at = int(time.time() * 1000)
    payload = registry.rotation_governance_payload(
        "target", old_id, 1, approved_new_key.public_key(),
        {"validator", "assessor"}, effective_at, 2,
    )
    payload["new_public_key_b64"] = registry.public_key_b64(substituted_key.public_key())
    certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_ROTATE", payload,
    )
    with pytest.raises(VoteError, match="not authorized by governance"):
        registry.rotate(
            old_id, approved_new_key.public_key(), roles={"validator", "assessor"},
            effective_at=effective_at, governance_certificate=certificate,
        )
