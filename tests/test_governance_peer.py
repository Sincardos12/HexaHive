import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GOVERNANCE_EVENT_GENESIS_HASH,
    GovernanceApproval,
    GovernanceAuthority,
    GovernanceEvent,
    GovernanceEventLog,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.governance_peer import GovernancePeerSync, GovernancePeerSyncError
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry


def make_peer_environment(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    genesis = Ed25519PrivateKey.generate()
    genesis_id = registry.register(
        "genesis", genesis.public_key(), roles={"validator"}, effective_at=0,
    )
    approvers = []
    for index, role in enumerate(("guardian", "coordinator", "assessor")):
        key = Ed25519PrivateKey.generate()
        key_id = registry.register(
            f"approver-{index}", key.public_key(),
            roles={"validator", role}, effective_at=0,
        )
        approvers.append((key, role, key_id))
    peer_a_key = Ed25519PrivateKey.generate()
    peer_b_key = Ed25519PrivateKey.generate()
    peer_a_id = registry.register(
        "peer-a", peer_a_key.public_key(), roles={"validator"}, effective_at=0,
    )
    peer_b_id = registry.register(
        "peer-b", peer_b_key.public_key(), roles={"validator"}, effective_at=0,
    )
    policy = GovernancePolicy.create(
        network_id="peer-sync-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, _, key_id in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )

    def make_sync(name, key):
        event_log = GovernanceEventLog(str(tmp_path / f"{name}-events.db"))
        processor = GovernanceEventProcessor(
            str(tmp_path / f"{name}-inbox.db"), event_log, authority, {},
        )
        return GovernancePeerSync(
            key, registry, authority, event_log, processor,
            str(tmp_path / f"{name}-peer.db"),
        )

    peer_a = make_sync("peer-a", peer_a_key)
    peer_b = make_sync("peer-b", peer_b_key)
    return registry, authority, genesis, genesis_id, approvers, peer_a, peer_b


def make_certified_event(authority, genesis, genesis_id, approvers, *, payload=None):
    now = int(time.time() * 1000)
    payload = payload or {"proposal": "peer-sync-test", "decision": "ACCEPT"}
    proposal = GovernanceProposal.create(
        policy=authority.policy, action="TEST_EVENT", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id=f"peer-sync-{now}", created_at=now,
        expires_at=now + 120_000,
    )
    authority.submit_proposal(proposal)
    for private, role, _ in approvers:
        authority.approve(
            GovernanceApproval.create(
                proposal=proposal, approver_role=role,
                private_key=private, signed_at=now + 1,
            ),
            now=now + 2,
        )
    certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    return GovernanceEvent.create(
        network_id=authority.policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="TEST_EVENT", payload=payload,
        policy_hash=authority.policy.policy_hash,
        certificate=certificate, created_at=now + 4,
    )


def test_authenticated_peer_sync_transfers_verified_events_to_inbox(tmp_path):
    _, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)

    request = peer_b.create_request(peer_a.peer_key_id)
    response = peer_a.serve_request(request)
    result = peer_b.accept_response(response, request)

    assert result["events_received"] == 1
    assert result["inbox_rows_added"] == 1
    assert peer_b.event_log.head(authority.policy.network_id) == {
        "sequence": 1, "event_hash": event.event_hash,
    }
    assert peer_b.processor.status(authority.policy.network_id, 1)["status"] == "RECEIVED"


def test_peer_sync_rejects_replayed_request_nonce(tmp_path):
    _, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)
    request = peer_b.create_request(peer_a.peer_key_id)
    peer_a.serve_request(request)
    with pytest.raises(GovernancePeerSyncError, match="nonce was already used"):
        peer_a.serve_request(request)


def test_peer_sync_rejects_tampered_request_and_response_signatures(tmp_path):
    _, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)
    request = peer_b.create_request(peer_a.peer_key_id)
    tampered_request = dict(request)
    tampered_request["limit"] = request["limit"] - 1
    with pytest.raises(GovernancePeerSyncError, match="signature verification failed"):
        peer_a.serve_request(tampered_request)

    response = peer_a.serve_request(request)
    tampered_response = dict(response)
    tampered_response["remote_head"] = {"sequence": 0, "event_hash": "0" * 64}
    with pytest.raises(GovernancePeerSyncError, match="signature verification failed"):
        peer_b.accept_response(tampered_response, request)


def test_peer_sync_rejects_response_for_another_outstanding_request(tmp_path):
    _, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)
    request = peer_b.create_request(peer_a.peer_key_id)
    response = peer_a.serve_request(request)
    another_request = peer_b.create_request(peer_a.peer_key_id)
    with pytest.raises(GovernancePeerSyncError, match="does not match the outstanding request"):
        peer_b.accept_response(response, another_request)


def test_peer_sync_rejects_divergent_known_chain_head(tmp_path):
    _, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)
    request = peer_b.create_request(peer_a.peer_key_id)
    response = peer_a.serve_request(request)
    conflicting_event = make_certified_event(
        authority, genesis, genesis_id, approvers,
        payload={"proposal": "peer-b-different-history", "decision": "REJECT"},
    )
    peer_b.event_log.append(conflicting_event, authority)
    with pytest.raises(GovernancePeerSyncError, match="local governance chain changed"):
        peer_b.accept_response(response, request)


def test_peer_sync_response_replay_is_rejected_after_successful_import(tmp_path):
    _, authority, genesis, genesis_id, approvers, peer_a, peer_b = make_peer_environment(tmp_path)
    event = make_certified_event(authority, genesis, genesis_id, approvers)
    peer_a.event_log.append(event, authority)
    request = peer_b.create_request(peer_a.peer_key_id)
    response = peer_a.serve_request(request)
    peer_b.accept_response(response, request)
    with pytest.raises(GovernancePeerSyncError, match="nonce was already processed"):
        peer_b.accept_response(response, request)
