import sqlite3
import time
from dataclasses import replace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GOVERNANCE_EVENT_GENESIS_HASH,
    GovernanceApproval,
    GovernanceAuthority,
    GovernanceError,
    GovernanceEvent,
    GovernanceEventLog,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.validation import ValidatorRegistry


def setup_event_authority(tmp_path):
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
        approvers.append((private, role))
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[
            registry.key_id(private.public_key()) for private, _ in approvers
        ],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    return authority, genesis, genesis_id, approvers


def issue_event_certificate(authority, genesis, genesis_id, approvers, action, payload):
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=authority.policy, action=action, payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id=f"event-{now}", created_at=now, expires_at=now + 120_000,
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


def make_event(authority, certificate, payload, *, sequence=1, previous_hash=GOVERNANCE_EVENT_GENESIS_HASH, policy_hash=None):
    return GovernanceEvent.create(
        network_id=authority.policy.network_id,
        sequence=sequence,
        previous_hash=previous_hash,
        action=certificate.action,
        payload=payload,
        policy_hash=authority.policy.policy_hash if policy_hash is None else policy_hash,
        certificate=certificate,
        created_at=certificate.issued_at + 1,
    )


def test_governance_event_replicates_to_independent_local_logs_and_is_idempotent(tmp_path):
    authority, genesis, genesis_id, approvers = setup_event_authority(tmp_path)
    payload = {"membership_revision": "revision-1", "decision": "APPROVE"}
    certificate = issue_event_certificate(
        authority, genesis, genesis_id, approvers, "TEST_EVENT", payload,
    )
    event = make_event(authority, certificate, payload)
    first = GovernanceEventLog(str(tmp_path / "peer-a.db"))
    second = GovernanceEventLog(str(tmp_path / "peer-b.db"))

    first_id = first.append(event, authority)
    second_id = second.append(event, authority)
    retry_id = first.append(event, authority)

    assert first_id == retry_id == 1
    assert second_id == 1
    assert first.head("testnet") == second.head("testnet")
    assert first.verify_chain("testnet") is True
    assert second.verify_chain("testnet") is True
    assert first.events("testnet")[0].to_dict() == event.to_dict()


def test_governance_event_log_rejects_tampering_and_wrong_policy(tmp_path):
    authority, genesis, genesis_id, approvers = setup_event_authority(tmp_path)
    payload = {"value": "original"}
    certificate = issue_event_certificate(
        authority, genesis, genesis_id, approvers, "TEST_EVENT", payload,
    )
    event = make_event(authority, certificate, payload)
    log = GovernanceEventLog(str(tmp_path / "events.db"))

    tampered = replace(event, payload={"value": "tampered"})
    with pytest.raises(GovernanceError, match="integrity check failed"):
        log.append(tampered, authority)

    wrong_policy = make_event(
        authority, certificate, payload, policy_hash="f" * 64,
    )
    with pytest.raises(GovernanceError, match="not bound to the current policy"):
        log.append(wrong_policy, authority)


def test_governance_event_log_rejects_sequence_gaps_and_wrong_previous_hash(tmp_path):
    authority, genesis, genesis_id, approvers = setup_event_authority(tmp_path)
    payload = {"value": 1}
    certificate = issue_event_certificate(
        authority, genesis, genesis_id, approvers, "TEST_EVENT", payload,
    )
    log = GovernanceEventLog(str(tmp_path / "events.db"))

    gap = make_event(authority, certificate, payload, sequence=2)
    with pytest.raises(GovernanceError, match="sequence is missing or out of order"):
        log.append(gap, authority)

    wrong_previous = make_event(
        authority, certificate, payload, previous_hash="f" * 64,
    )
    with pytest.raises(GovernanceError, match="previous_hash"):
        log.append(wrong_previous, authority)


def test_governance_event_log_rejects_conflicting_event_at_same_sequence(tmp_path):
    authority, genesis, genesis_id, approvers = setup_event_authority(tmp_path)
    first_payload = {"value": 1}
    second_payload = {"value": 2}
    first_certificate = issue_event_certificate(
        authority, genesis, genesis_id, approvers, "TEST_EVENT", first_payload,
    )
    second_certificate = issue_event_certificate(
        authority, genesis, genesis_id, approvers, "TEST_EVENT", second_payload,
    )
    log = GovernanceEventLog(str(tmp_path / "events.db"))
    log.append(make_event(authority, first_certificate, first_payload), authority)

    conflict = make_event(authority, second_certificate, second_payload)
    with pytest.raises(GovernanceError, match="conflicting governance event"):
        log.append(conflict, authority)


def test_governance_event_log_rows_are_append_only(tmp_path):
    authority, genesis, genesis_id, approvers = setup_event_authority(tmp_path)
    payload = {"value": 3}
    certificate = issue_event_certificate(
        authority, genesis, genesis_id, approvers, "TEST_EVENT", payload,
    )
    log = GovernanceEventLog(str(tmp_path / "events.db"))
    log.append(make_event(authority, certificate, payload), authority)
    with sqlite3.connect(log.db_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE governance_events SET event_hash=? ", ("a" * 64,))
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM governance_events")
