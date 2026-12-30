import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GovernanceApproval,
    GovernanceAuthority,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry
from hexahive.validation_service import ValidationService
from hexahive.vote_journal import VoteJournal


def setup_round_governance(tmp_path):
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
    governance_policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), governance_policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(governance_policy, genesis),
    )
    round_policy = RoundPolicy(
        "testnet", "governed-round", frozenset(key_id for _, key_id, _ in approvers), 2, epoch=4,
    )
    return registry, authority, genesis, genesis_id, approvers, round_policy


def issue_round_certificate(authority, genesis, genesis_id, approvers, policy):
    now = int(time.time() * 1000)
    payload = {
        "network_id": policy.network_id, "round_id": policy.round_id,
        "epoch": policy.epoch, "policy_hash": policy.policy_hash,
        "policy_snapshot": policy.snapshot(),
    }
    proposal = GovernanceProposal.create(
        policy=authority.policy, action="ROUND_POLICY_BIND", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id=f"round-policy-{now}", created_at=now, expires_at=now + 120_000,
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
    return authority.certificate(proposal.proposal_id, now=now + 3)


def test_governance_required_round_policy_rejects_direct_binding(tmp_path):
    registry, authority, _, _, _, policy = setup_round_governance(tmp_path)
    journal = VoteJournal(
        str(tmp_path / "votes.db"), governance_authority=authority,
        governance_required=True,
    )
    with pytest.raises(ValueError, match="certificate is required"):
        journal.bind_round_policy(policy)


def test_round_policy_binding_requires_certificate_for_exact_epoch_quorum_and_membership(tmp_path):
    registry, authority, genesis, genesis_id, approvers, policy = setup_round_governance(tmp_path)
    journal = VoteJournal(
        str(tmp_path / "votes.db"), governance_authority=authority,
        governance_required=True,
    )
    certificate = issue_round_certificate(
        authority, genesis, genesis_id, approvers, policy,
    )
    service = ValidationService(
        policy, registry, journal, governance_certificate=certificate,
    )
    assert service.policy_hash == policy.policy_hash

    changed = RoundPolicy(
        policy.network_id, policy.round_id, policy.eligible_validator_keys,
        3, epoch=policy.epoch,
    )
    with pytest.raises(ValueError, match="immutable"):
        journal.bind_round_policy(changed, governance_certificate=certificate)


def test_governance_bound_round_policy_replays_after_restart_without_new_certificate(tmp_path):
    registry, authority, genesis, genesis_id, approvers, policy = setup_round_governance(tmp_path)
    path = str(tmp_path / "votes.db")
    certificate = issue_round_certificate(
        authority, genesis, genesis_id, approvers, policy,
    )
    first = VoteJournal(path, governance_authority=authority, governance_required=True)
    ValidationService(policy, registry, first, governance_certificate=certificate)

    reopened = VoteJournal(path, governance_authority=authority, governance_required=True)
    service = ValidationService(policy, registry, reopened)
    assert service.policy_hash == policy.policy_hash
    stored = reopened.round_policy(policy.network_id, policy.round_id)
    assert stored["policy_hash"] == policy.policy_hash


def test_legacy_unapproved_round_policy_cannot_be_promoted_to_governed_mode(tmp_path):
    registry, authority, _, _, _, policy = setup_round_governance(tmp_path)
    path = str(tmp_path / "votes.db")
    legacy = VoteJournal(path)
    legacy.bind_round_policy(policy)

    governed = VoteJournal(path, governance_authority=authority, governance_required=True)
    with pytest.raises(ValueError, match="certificate is required"):
        governed.bind_round_policy(policy)


def test_governance_round_policy_certificate_cannot_be_reused_for_another_round(tmp_path):
    registry, authority, genesis, genesis_id, approvers, policy = setup_round_governance(tmp_path)
    certificate = issue_round_certificate(
        authority, genesis, genesis_id, approvers, policy,
    )
    other_policy = RoundPolicy(
        policy.network_id, "other-round", policy.eligible_validator_keys,
        policy.quorum, epoch=policy.epoch,
    )
    journal = VoteJournal(
        str(tmp_path / "votes.db"), governance_authority=authority,
        governance_required=True,
    )
    with pytest.raises(ValueError, match="not authorized by governance"):
        journal.bind_round_policy(other_policy, governance_certificate=certificate)



def test_vote_journal_migrates_existing_round_policy_table(tmp_path):
    import sqlite3

    path = str(tmp_path / "legacy-votes.db")
    with sqlite3.connect(path) as conn:
        conn.execute("""
            CREATE TABLE validation_round_policies (
                network_id TEXT NOT NULL,
                round_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                policy_hash TEXT NOT NULL,
                policy_json TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                PRIMARY KEY (network_id, round_id)
            )
        """)
    journal = VoteJournal(path)
    with sqlite3.connect(path) as conn:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(validation_round_policies)")}
    assert "governance_certificate_json" in columns
    assert journal.round_policy("testnet", "missing") is None


def test_round_policy_journal_rows_are_immutable(tmp_path):
    import sqlite3

    _, _, _, _, _, policy = setup_round_governance(tmp_path)
    path = str(tmp_path / "votes.db")
    journal = VoteJournal(path)
    journal.bind_round_policy(policy)
    with sqlite3.connect(path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "UPDATE validation_round_policies SET policy_json='{}' WHERE network_id=? AND round_id=?",
                (policy.network_id, policy.round_id),
            )
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            conn.execute(
                "DELETE FROM validation_round_policies WHERE network_id=? AND round_id=?",
                (policy.network_id, policy.round_id),
            )
