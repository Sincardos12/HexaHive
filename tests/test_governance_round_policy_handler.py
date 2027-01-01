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
    round_policy_bind_handler,
)
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry
from hexahive.vote_journal import VoteJournal


def setup_round_policy_event(tmp_path):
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
        network_id="round-policy-event-testnet", epoch=1,
        genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), governance_policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(governance_policy, genesis),
    )
    round_policy = RoundPolicy(
        governance_policy.network_id, "round-policy-event-1",
        frozenset(key_id for _, key_id, _ in approvers), 2, epoch=4,
    )
    now = int(time.time() * 1000)
    payload = {
        "network_id": round_policy.network_id,
        "round_id": round_policy.round_id,
        "epoch": round_policy.epoch,
        "policy_hash": round_policy.policy_hash,
        "policy_snapshot": round_policy.snapshot(),
    }
    proposal = GovernanceProposal.create(
        policy=governance_policy, action="ROUND_POLICY_BIND", payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id="round-policy-event-proposal", created_at=now,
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
        network_id=round_policy.network_id, sequence=1,
        previous_hash=GOVERNANCE_EVENT_GENESIS_HASH,
        action="ROUND_POLICY_BIND", payload=payload,
        policy_hash=governance_policy.policy_hash, certificate=certificate,
        created_at=now + 4,
    )
    return registry, authority, round_policy, certificate, event


def test_round_policy_bind_handler_persists_policy_and_event_receipt(tmp_path):
    registry, authority, policy, certificate, event = setup_round_policy_event(tmp_path)
    journal = VoteJournal(
        str(tmp_path / "votes.db"), governance_authority=authority,
        governance_required=True,
    )
    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        build_governance_handlers(registry, authority, vote_journal=journal),
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert journal.round_policy(policy.network_id, policy.round_id)["policy_hash"] == policy.policy_hash
    with sqlite3.connect(journal.db_path) as conn:
        row = conn.execute(
            "SELECT action,payload_hash FROM validation_round_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row is not None
    assert row[0] == "ROUND_POLICY_BIND"


def test_round_policy_bind_handler_retry_and_restart_are_idempotent(tmp_path):
    registry, authority, policy, certificate, event = setup_round_policy_event(tmp_path)
    journal_path = str(tmp_path / "votes.db")
    journal = VoteJournal(journal_path, governance_authority=authority, governance_required=True)
    apply = round_policy_bind_handler(journal, authority)
    calls = []

    def crash_once(item):
        apply(item)
        calls.append(item.event_hash)
        if len(calls) == 1:
            raise RuntimeError("simulated crash after durable round policy binding")

    event_log = GovernanceEventLog(str(tmp_path / "events.db"))
    processor = GovernanceEventProcessor(
        str(tmp_path / "inbox.db"), event_log, authority,
        {"ROUND_POLICY_BIND": crash_once},
    )
    processor.ingest(event)
    assert processor.process_next(event.network_id)["status"] == "FAILED_RETRYABLE"
    assert processor.process_next(event.network_id)["status"] == "APPLIED"
    assert calls == [event.event_hash, event.event_hash]

    reopened = VoteJournal(
        journal_path, governance_authority=authority, governance_required=True,
    )
    round_policy_bind_handler(reopened, authority)(event)
    assert reopened.round_policy(policy.network_id, policy.round_id)["policy_hash"] == policy.policy_hash
    with sqlite3.connect(journal_path) as conn:
        count = conn.execute(
            "SELECT COUNT(*) FROM validation_round_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
    assert count == 1


def test_round_policy_bind_handler_rejects_tampering_and_event_hash_conflict(tmp_path):
    registry, authority, policy, certificate, event = setup_round_policy_event(tmp_path)
    journal = VoteJournal(
        str(tmp_path / "votes.db"), governance_authority=authority,
        governance_required=True,
    )
    changed_payload = dict(event.payload)
    changed_snapshot = dict(changed_payload["policy_snapshot"])
    changed_snapshot["quorum"] = 1
    changed_payload["policy_snapshot"] = changed_snapshot
    tampered = GovernanceEvent.create(
        network_id=event.network_id, sequence=event.sequence,
        previous_hash=event.previous_hash, action=event.action,
        payload=changed_payload, policy_hash=event.policy_hash,
        certificate=GovernanceCertificate.from_dict(event.certificate),
        created_at=event.created_at,
    )
    handler = round_policy_bind_handler(journal, authority)
    with pytest.raises(GovernanceError):
        handler(tampered)

    handler(event)
    changed_policy = RoundPolicy(
        policy.network_id, policy.round_id, policy.eligible_validator_keys,
        1, epoch=policy.epoch,
    )
    with pytest.raises(ValueError, match="conflicts with a different round policy binding"):
        journal.bind_round_policy(
            changed_policy, governance_certificate=certificate,
            governance_event_hash=event.event_hash,
            governance_event_time=event.created_at,
        )

def test_round_policy_receipt_is_append_only(tmp_path):
    registry, authority, policy, certificate, event = setup_round_policy_event(tmp_path)
    journal_path = str(tmp_path / "votes.db")
    journal = VoteJournal(
        journal_path, governance_authority=authority, governance_required=True,
    )
    round_policy_bind_handler(journal, authority)(event)

    with sqlite3.connect(journal_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "UPDATE validation_round_policy_event_applications SET result_json='{}' WHERE event_hash=?",
                (event.event_hash,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "DELETE FROM validation_round_policy_event_applications WHERE event_hash=?",
                (event.event_hash,),
            )
        row = conn.execute(
            "SELECT action FROM validation_round_policy_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()
    assert row == ("ROUND_POLICY_BIND",)
