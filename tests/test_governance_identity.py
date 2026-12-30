import sqlite3
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GovernanceApproval,
    GovernanceAuthority,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.identity import IdentityDirectory, IdentityDirectoryError
from hexahive.validation import ValidatorRegistry, VoteError


def setup_authority(tmp_path):
    registry = ValidatorRegistry()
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
        approvers.append((private, role))
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[registry.key_id(key.public_key()) for key, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    return registry, authority, genesis, genesis_id, approvers


def issue_certificate(authority, genesis, genesis_id, approvers, action, payload):
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=authority.policy, action=action, payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id=f"{action}-{now}", created_at=now, expires_at=now + 120_000,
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


def test_governance_required_identity_directory_rejects_direct_admission_and_revocation(tmp_path):
    registry, authority, genesis, genesis_id, approvers = setup_authority(tmp_path)
    directory = IdentityDirectory(
        str(tmp_path / "identity.db"), validator_registry=registry,
        governance_authority=authority, governance_required=True,
    )
    new_key = Ed25519PrivateKey.generate()
    key_id = registry.key_id(new_key.public_key())
    effective_at = int(time.time() * 1000)
    registration = {
        "validator_id": "new-validator", "key_id": key_id,
        "roles": ["validator"], "effective_at": effective_at,
        "registration_version": 1,
    }
    with pytest.raises(IdentityDirectoryError, match="certificate is required"):
        directory.admit(
            "new-validator", new_key.public_key(), roles={"validator"},
            effective_at=effective_at,
        )
    register_certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_REGISTER", registration,
    )
    assert directory.admit(
        "new-validator", new_key.public_key(), roles={"validator"},
        effective_at=effective_at, governance_certificate=register_certificate,
    ) == key_id
    assert directory.build_registry() is registry

    revoke_at = int(time.time() * 1000)
    revoke_payload = {
        "key_id": key_id, "validator_id": "new-validator",
        "effective_at": revoke_at, "registration_version": 1,
    }
    with pytest.raises(IdentityDirectoryError, match="certificate is required"):
        directory.revoke(key_id, effective_at=revoke_at)
    revoke_certificate = issue_certificate(
        authority, genesis, genesis_id, approvers, "VALIDATOR_REVOKE", revoke_payload,
    )
    assert directory.revoke(
        key_id, effective_at=revoke_at, governance_certificate=revoke_certificate,
    ) is True
    assert registry.resolve(key_id, at_time=revoke_at + 1).active is False
    assert [event["event_type"] for event in directory.events(key_id)] == ["ADMITTED", "REVOKED"]


def test_governance_required_identity_directory_protects_registry_from_direct_bypass(tmp_path):
    registry, authority, _, _, _ = setup_authority(tmp_path)
    directory = IdentityDirectory(
        str(tmp_path / "identity.db"), validator_registry=registry,
        governance_authority=authority, governance_required=True,
    )
    key = Ed25519PrivateKey.generate()
    key_id = registry.key_id(key.public_key())
    with pytest.raises(VoteError, match="governance certificate is required"):
        registry.register("bypass", key.public_key())
    assert directory.build_registry() is registry
    assert registry.resolve(key_id) is None


def test_identity_directory_rejects_authority_bound_to_another_registry(tmp_path):
    registry, authority, _, _, _ = setup_authority(tmp_path)
    other_registry = ValidatorRegistry()
    with pytest.raises(ValueError, match="identity directory's registry"):
        IdentityDirectory(
            str(tmp_path / "identity.db"), validator_registry=other_registry,
            governance_authority=authority,
        )


def test_identity_directory_event_log_is_append_only(tmp_path):
    directory = IdentityDirectory(str(tmp_path / "identity.db"))
    key_id = directory.admit(
        "validator-1", Ed25519PrivateKey.generate().public_key(),
    )
    with sqlite3.connect(directory.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE identity_events SET event_type='TAMPERED' WHERE key_id=?", (key_id,))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM identity_events WHERE key_id=?", (key_id,))
