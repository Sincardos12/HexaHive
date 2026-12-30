import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.governance import (
    GovernanceAuthority,
    GovernanceError,
    GovernancePolicy,
    GovernanceRuntime,
)
from hexahive.identity import IdentityDirectory, IdentityDirectoryError
from hexahive.membership import MembershipError, MembershipLedger
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry, VoteError
from hexahive.vote_journal import VoteJournal


class FakeBarrier:
    def status(self, epoch):
        return {"status": "COMPLETE", "coordinator_id": "coordinator", "destinations": []}

    def is_ready(self, leader):
        return True


class FakeDispatcher:
    group_id = "testnet"

    def dispatch(self, leader, command_id, payload):
        return 1

    def read_commands(self, *, after_event_id=0, limit=100):
        return []


class FakeCommandSource:
    def commands(self, group_id, *, after_event_id=0, limit=100):
        return []


def setup_runtime(tmp_path):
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
        approvers.append(key_id)
    policy = GovernancePolicy.create(
        network_id="testnet", epoch=1, genesis_key_id=genesis_id,
        approver_key_ids=approvers, threshold=3,
        required_roles=["guardian", "coordinator", "assessor"],
    )
    authority = GovernanceAuthority(
        str(tmp_path / "governance.db"), policy, registry,
        genesis_signature=GovernanceAuthority.sign_genesis_policy(policy, genesis),
    )
    identity_directory = IdentityDirectory(str(tmp_path / "identity.db"))
    membership_ledger = MembershipLedger(
        str(tmp_path / "membership.db"), group_id="testnet",
    )
    vote_journal = VoteJournal(str(tmp_path / "votes.db"))
    runtime = GovernanceRuntime(
        registry=registry, authority=authority,
        identity_directory=identity_directory,
        membership_ledger=membership_ledger, vote_journal=vote_journal,
        fencing_barrier=FakeBarrier(), dispatcher=FakeDispatcher(),
        command_source=FakeCommandSource(),
    )
    return runtime, registry, identity_directory, membership_ledger, vote_journal, approvers


def test_governance_runtime_activates_all_mutation_gates_fail_closed(tmp_path):
    runtime, registry, identity_directory, membership_ledger, vote_journal, approvers = setup_runtime(tmp_path)
    with pytest.raises(GovernanceError, match="not been activated"):
        runtime.assert_active()

    assert runtime.activate() is runtime
    runtime.assert_active()
    assert runtime.active is True
    assert registry._governance_required is True
    assert identity_directory.governance_required is True
    assert identity_directory.validator_registry is registry
    assert membership_ledger._governance_required is True
    assert vote_journal._governance_required is True

    new_key = Ed25519PrivateKey.generate()
    with pytest.raises(VoteError, match="governance certificate is required"):
        registry.register("unauthorized", new_key.public_key())
    with pytest.raises(IdentityDirectoryError, match="certificate is required"):
        identity_directory.admit("unauthorized", new_key.public_key())
    with pytest.raises(MembershipError, match="certificate is required"):
        membership_ledger.propose(
            "unauthorized-membership", coordinator_epoch=1,
            active_destinations=["a"], fencing_destinations=["a"],
            actor="coordinator", reason="unauthorized",
        )
    policy = RoundPolicy("testnet", "unauthorized-round", frozenset(approvers), 2)
    with pytest.raises(ValueError, match="certificate is required"):
        vote_journal.bind_round_policy(policy)


def test_governance_runtime_preflights_dependencies_before_enabling_gates(tmp_path):
    runtime, registry, identity_directory, membership_ledger, vote_journal, _ = setup_runtime(tmp_path)
    runtime.dispatcher = object()
    with pytest.raises(GovernanceError, match="read-back capable fenced dispatcher"):
        runtime.activate()
    assert runtime.active is False
    assert registry._governance_required is False
    assert identity_directory.governance_required is False
    assert membership_ledger._governance_required is False
    assert vote_journal._governance_required is False



def test_governance_runtime_prevents_trusted_authority_replacement(tmp_path):
    runtime, registry, identity_directory, membership_ledger, vote_journal, _ = setup_runtime(tmp_path)
    runtime.activate()

    class ReplacementAuthority:
        def __init__(self, bound_registry):
            self.registry = bound_registry

        def verify_certificate(self, certificate, *, action, payload, now=None):
            return True

    replacement = ReplacementAuthority(registry)
    with pytest.raises(ValueError, match="already pinned"):
        registry.require_governance(replacement)
    with pytest.raises(IdentityDirectoryError, match="already pinned"):
        identity_directory.require_governance(replacement, registry)
    with pytest.raises(MembershipError, match="already pinned"):
        membership_ledger.require_governance(replacement)
    with pytest.raises(ValueError, match="already pinned"):
        vote_journal.require_governance(replacement)
