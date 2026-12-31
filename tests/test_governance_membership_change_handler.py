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
    membership_change_handler,
)
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.membership import MembershipLedger


def setup_membership_change(tmp_path):
    from hexahive.validation import ValidatorRegistry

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
        network_id="membership-change-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    now = int(time.time() * 1000)
    payload = {
        "group_id": "test-group",
        "revision_id": "membership-change-event-1",
        "coordinator_epoch": 3,
        "active_destinations": ["destination-a", "destination-b"],
        "fencing_destinations": [
            "destination-a", "destination-b", "destination-c",
        ],
        "actor": "governance",
        "reason": "Add a new destination and preserve the complete fencing set",
    }
    proposal = GovernanceProposal.create(
        policy=policy, action="MEMBERSHIP_CHANGE", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="membership-change-proposal", created_at=now,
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
    certificate = authority.certificate(proposal.proposal_id, now=now + 3)
    event = GovernanceEvent.create(
        network_id=policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="MEMBERSHIP_CHANGE", payload=payload,
        policy_hash=policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )
    return registry, authority, ledger, event


def test_membership_change_handler_creates_governed_preparing_revision(tmp_path):
    registry, authority, ledger, event = setup_membership_change(tmp_path)
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        build_governance_handlers(
            registry, authority, membership_ledger=ledger,
        ),
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    revision = ledger.get_revision_by_id(event.payload["revision_id"])
    assert revision["status"] == "PREPARING"
    assert revision["active_destinations"] == event.payload["active_destinations"]
    assert revision["fencing_destinations"] == event.payload["fencing_destinations"]
    with sqlite3.connect(ledger.database_path) as conn:
        row = conn.execute(
            "SELECT action,payload_hash FROM membership_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row is not None
    assert row[0] == "MEMBERSHIP_CHANGE"


def test_membership_change_handler_retry_and_restart_are_idempotent(tmp_path):
    registry, authority, ledger, event = setup_membership_change(tmp_path)
    apply = membership_change_handler(ledger, authority)
    calls = []

    def crash_once(item):
        apply(item)
        calls.append(item.event_hash)
        if len(calls) == 1:
            raise RuntimeError("simulated crash after atomic membership proposal")

    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        {"MEMBERSHIP_CHANGE": crash_once},
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "FAILED_RETRYABLE"
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert calls == [event.event_hash, event.event_hash]

    reopened = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    membership_change_handler(reopened, authority)(event)
    assert reopened.get_revision_by_id(event.payload["revision_id"])["status"] == "PREPARING"
    with sqlite3.connect(ledger.database_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM membership_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1


def test_membership_change_handler_rejects_tampered_revision_payload(tmp_path):
    registry, authority, ledger, event = setup_membership_change(tmp_path)
    changed_payload = dict(event.payload)
    changed_payload["reason"] = "tampered reason"
    tampered = GovernanceEvent.create(
        network_id=event.network_id, sequence=event.sequence,
        previous_hash=event.previous_hash, action=event.action,
        payload=changed_payload, policy_hash=event.policy_hash,
        certificate=GovernanceCertificate.from_dict(event.certificate),
        created_at=event.created_at,
    )
    with pytest.raises(GovernanceError):
        membership_change_handler(ledger, authority)(tampered)
