import hashlib
import time
from datetime import datetime, timezone
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GovernanceApproval,
    GovernanceAuthority,
    GovernancePolicy,
    GovernanceProposal,
)
from hexahive.membership import MembershipError, MembershipLedger
from hexahive.validation import ValidatorRegistry


def governance_setup(tmp_path):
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
        approvers.append((private, key_id, role))
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=[key_id for _, key_id, _ in approvers],
        threshold=3, required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    return authority, policy, genesis, genesis_id, approvers


def issue_certificate(authority, policy, genesis, genesis_id, approvers, action, payload):
    now = int(time.time() * 1000)
    proposal = GovernanceProposal.create(
        policy=policy, action=action, payload=payload,
        proposer_key_id=genesis_id, private_key=genesis,
        proposal_id=f"{action}-{now}", created_at=now, expires_at=now + 120_000,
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


def propose_membership(ledger, authority, policy, genesis, genesis_id, approvers):
    payload = {
        "group_id": ledger.group_id, "revision_id": "membership-1",
        "coordinator_epoch": 1, "active_destinations": ["a"],
        "fencing_destinations": ["a"], "actor": "operator",
        "reason": "bootstrap membership",
    }
    certificate = issue_certificate(
        authority, policy, genesis, genesis_id, approvers,
        "MEMBERSHIP_PROPOSE", payload,
    )
    return ledger.propose(
        "membership-1", coordinator_epoch=1,
        active_destinations=["a"], fencing_destinations=["a"],
        actor="operator", reason="bootstrap membership",
        governance_certificate=certificate,
    )


def commit_payload(ledger, revision, actor="reviewer"):
    return {
        "group_id": ledger.group_id, "revision_id": revision["revision_id"],
        "revision_hash": revision["revision_hash"],
        "coordinator_epoch": revision["coordinator_epoch"], "actor": actor,
    }



def mark_ready_via_barrier(ledger):
    from hexahive.coordination import LeaderRecord

    class Barrier:
        def status(self, epoch):
            return {
                "status": "COMPLETE", "coordinator_id": "coordinator",
                "destinations": [{"id": "a", "status": "INSTALLED"}],
            }

        def is_ready(self, leader):
            return True

    barrier = Barrier()
    ledger.set_fencing_barrier(barrier)
    ledger.mark_ready_from_barrier(
        "membership-1", barrier,
        LeaderRecord(ledger.group_id, "coordinator", 1),
    )
    return barrier


def test_governance_required_membership_rejects_direct_proposal_and_accepts_certificate(tmp_path):
    authority, policy, genesis, genesis_id, approvers = governance_setup(tmp_path)
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    with pytest.raises(MembershipError, match="certificate is required"):
        ledger.propose(
            "membership-1", coordinator_epoch=1, active_destinations=["a"],
            fencing_destinations=["a"], actor="operator", reason="bootstrap membership",
        )
    revision = propose_membership(ledger, authority, policy, genesis, genesis_id, approvers)
    assert revision["status"] == "PREPARING"


def test_governance_required_membership_rejects_direct_commit_and_accepts_certificate(tmp_path):
    authority, policy, genesis, genesis_id, approvers = governance_setup(tmp_path)
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    revision = propose_membership(ledger, authority, policy, genesis, genesis_id, approvers)
    with pytest.raises(MembershipError, match="direct READY transitions are disabled"):
        ledger.mark_ready("membership-1", installed_fencing_destinations=["a"])
    trusted_barrier = mark_ready_via_barrier(ledger)
    from hexahive.coordination import LeaderRecord
    with pytest.raises(MembershipError, match="not the trusted configured destination barrier"):
        ledger.mark_ready_from_barrier(
            "membership-1", type(trusted_barrier)(),
            LeaderRecord(ledger.group_id, "coordinator", 1),
        )
    with pytest.raises(MembershipError, match="direct membership commit is disabled"):
        ledger.commit("membership-1", actor="reviewer")
    payload = commit_payload(ledger, revision)
    certificate = issue_certificate(
        authority, policy, genesis, genesis_id, approvers,
        "MEMBERSHIP_COMMIT", payload,
    )
    with pytest.raises(MembershipError, match="direct membership commit is disabled"):
        ledger.commit(
            "membership-1", actor="reviewer", governance_certificate=certificate,
        )


def test_governance_required_membership_rejects_direct_abort_and_accepts_certificate(tmp_path):
    authority, policy, genesis, genesis_id, approvers = governance_setup(tmp_path)
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    revision = propose_membership(ledger, authority, policy, genesis, genesis_id, approvers)
    with pytest.raises(MembershipError, match="certificate is required"):
        ledger.abort("membership-1", actor="operator", reason="cancel")
    payload = {
        "group_id": ledger.group_id, "revision_id": revision["revision_id"],
        "revision_hash": revision["revision_hash"], "actor": "operator",
        "reason": "cancel",
    }
    certificate = issue_certificate(
        authority, policy, genesis, genesis_id, approvers,
        "MEMBERSHIP_ABORT", payload,
    )
    assert ledger.abort(
        "membership-1", actor="operator", reason="cancel",
        governance_certificate=certificate,
    )["status"] == "ABORTED"


def test_membership_command_projection_reverifies_embedded_governance_certificate(tmp_path):
    authority, policy, genesis, genesis_id, approvers = governance_setup(tmp_path)
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    revision = propose_membership(ledger, authority, policy, genesis, genesis_id, approvers)
    mark_ready_via_barrier(ledger)
    authorization = commit_payload(ledger, revision)
    certificate = issue_certificate(
        authority, policy, genesis, genesis_id, approvers,
        "MEMBERSHIP_COMMIT", authorization,
    )
    command_digest = hashlib.sha256(
        f"{ledger.group_id}:membership-1".encode("utf-8")
    ).hexdigest()
    event = {
        "event_id": 1, "epoch": 1,
        "command_id": f"membership-commit-{command_digest}",
        "created_at": datetime.fromtimestamp((certificate.issued_at + 10) / 1000, timezone.utc).isoformat(),
        "payload": {
            "type": "MEMBERSHIP_COMMIT", "group_id": ledger.group_id,
            "revision": revision["revision"], "revision_id": "membership-1",
            "revision_hash": revision["revision_hash"], "coordinator_epoch": 1,
            "active_destinations": ["a"], "fencing_destinations": ["a"],
            "actor": "reviewer", "governance_certificate": certificate.to_dict(),
        },
    }
    class CommandSource:
        def commands(self, group_id, *, after_event_id=0, limit=100):
            return [event] if event["event_id"] > after_event_id else []

    ledger.set_command_source(CommandSource())
    assert ledger.apply_commit_event(event)["status"] == "COMMITTED"


def test_membership_projection_rejects_missing_or_tampered_governance_certificate(tmp_path):
    authority, policy, genesis, genesis_id, approvers = governance_setup(tmp_path)
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    revision = propose_membership(ledger, authority, policy, genesis, genesis_id, approvers)
    mark_ready_via_barrier(ledger)
    command_digest = hashlib.sha256(
        f"{ledger.group_id}:membership-1".encode("utf-8")
    ).hexdigest()
    base_payload = {
        "type": "MEMBERSHIP_COMMIT", "group_id": ledger.group_id,
        "revision": revision["revision"], "revision_id": "membership-1",
        "revision_hash": revision["revision_hash"], "coordinator_epoch": 1,
        "active_destinations": ["a"], "fencing_destinations": ["a"],
        "actor": "reviewer",
    }
    event = {
        "event_id": 1, "epoch": 1,
        "command_id": f"membership-commit-{command_digest}",
        "payload": base_payload,
    }
    class CommandSource:
        def commands(self, group_id, *, after_event_id=0, limit=100):
            return [event] if event["event_id"] > after_event_id else []

    ledger.set_command_source(CommandSource())
    with pytest.raises(MembershipError, match="certificate is required"):
        ledger.apply_commit_event(event)


def test_fenced_dispatcher_carries_governance_certificate_into_command_journal(tmp_path):
    from datetime import datetime, timezone
    from hexahive.coordination import LeaderRecord

    authority, policy, genesis, genesis_id, approvers = governance_setup(tmp_path)
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    revision = propose_membership(ledger, authority, policy, genesis, genesis_id, approvers)
    authorization = commit_payload(ledger, revision)
    certificate = issue_certificate(
        authority, policy, genesis, genesis_id, approvers,
        "MEMBERSHIP_COMMIT", authorization,
    )

    class Barrier:
        def status(self, epoch):
            return {
                "status": "COMPLETE", "coordinator_id": "coordinator",
                "destinations": [{"id": "a", "status": "INSTALLED"}],
            }

        def is_ready(self, leader):
            return True

    class Dispatcher:
        group_id = "test-group"

        def __init__(self):
            self.payload = None

        def dispatch(self, leader, command_id, payload):
            self.payload = payload
            self.event = {
                "event_id": 17, "epoch": leader.epoch,
                "coordinator_id": leader.coordinator_id,
                "command_id": command_id, "payload": payload,
                "created_at": datetime.fromtimestamp(
                    (certificate.issued_at + 10) / 1000, timezone.utc
                ).isoformat(),
            }
            return 17

        def read_commands(self, *, after_event_id=0, limit=100):
            return [self.event] if self.event["event_id"] > after_event_id else []

    dispatcher = Dispatcher()
    barrier = Barrier()
    ledger.set_fencing_barrier(barrier)
    ledger.set_dispatcher(dispatcher)
    leader = LeaderRecord("test-group", "coordinator", 1)
    result = ledger.commit_via_dispatcher(
        "membership-1", actor="reviewer", dispatcher=dispatcher,
        barrier=barrier, leader=leader, governance_certificate=certificate,
    )
    assert result["status"] == "COMMITTED"
    assert dispatcher.payload["governance_certificate"] == certificate.to_dict()
    assert ledger.audit_events()[-1]["event"]["details"]["command_event_id"] == 17


def test_governance_membership_projection_rejects_fabricated_command_without_trusted_source(tmp_path):
    authority, policy, genesis, genesis_id, approvers = governance_setup(tmp_path)
    ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="test-group",
        governance_authority=authority, governance_required=True,
    )
    revision = propose_membership(ledger, authority, policy, genesis, genesis_id, approvers)
    mark_ready_via_barrier(ledger)
    authorization = commit_payload(ledger, revision)
    certificate = issue_certificate(
        authority, policy, genesis, genesis_id, approvers,
        "MEMBERSHIP_COMMIT", authorization,
    )
    event = {
        "event_id": 1, "epoch": 1, "coordinator_id": "coordinator",
        "command_id": "membership-commit-" + hashlib.sha256(
            f"{ledger.group_id}:membership-1".encode("utf-8")
        ).hexdigest(),
        "created_at": datetime.fromtimestamp(
            (certificate.issued_at + 10) / 1000, timezone.utc
        ).isoformat(),
        "payload": {
            "type": "MEMBERSHIP_COMMIT", "group_id": ledger.group_id,
            "revision": revision["revision"], "revision_id": "membership-1",
            "revision_hash": revision["revision_hash"], "coordinator_epoch": 1,
            "active_destinations": ["a"], "fencing_destinations": ["a"],
            "actor": "reviewer", "governance_certificate": certificate.to_dict(),
        },
    }
    with pytest.raises(MembershipError, match="trusted command journal source"):
        ledger.apply_commit_event(event)

    class ForgedSource:
        def commands(self, group_id, *, after_event_id=0, limit=100):
            altered = dict(event)
            altered["payload"] = dict(event["payload"], actor="forged-actor")
            return [altered]

    ledger.set_command_source(ForgedSource())
    with pytest.raises(MembershipError, match="does not match the trusted command journal"):
        ledger.apply_commit_event(event)
