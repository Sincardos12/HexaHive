import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.rounds import RoundPolicy
from hexahive.validation import VoteError, ValidatorRegistry, sign_vote
from hexahive.validation_service import ValidationService
from hexahive.vote_journal import VoteJournal


def setup(tmp_path):
    registry = ValidatorRegistry()
    members = []
    for i in range(3):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(f"validator-{i}", private.public_key())
        members.append((private, key_id))
    policy = RoundPolicy("testnet", "round-1", frozenset(k for _, k in members), 2)
    journal = VoteJournal(str(tmp_path / "votes.db"))
    return registry, members, policy, journal


def make_vote(private, key_id, decision="ACCEPT", transaction_id="tx-1", *, policy_hash):
    return sign_vote(private, network_id="testnet", transaction_id=transaction_id,
        payload_hash="a" * 64, round_id="round-1", validator_key_id=key_id,
        decision=decision, reason_codes=[], state_version="state-1", issued_at=10,
        epoch=0, policy_hash=policy_hash)


def test_service_verifies_and_reaches_provisional_quorum(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    assert service.submit(make_vote(*members[0], policy_hash=policy.policy_hash)) == "RECORDED"
    assert service.submit(make_vote(*members[1], policy_hash=policy.policy_hash)) == "RECORDED"
    assert service.result().status == "QUORUM_ACCEPT"


def test_invalid_signature_is_never_journaled(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    vote = make_vote(*members[0], policy_hash=policy.policy_hash)
    vote["decision"] = "REJECT"
    with pytest.raises(VoteError, match="signature"):
        service.submit(vote)
    assert journal.events("testnet", "round-1") == []


def test_revoked_key_is_never_journaled(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    registry.revoke(members[0][1])
    service = ValidationService(policy, registry, journal)
    with pytest.raises(VoteError, match="revoked"):
        service.submit(make_vote(*members[0], policy_hash=policy.policy_hash))
    assert journal.events("testnet", "round-1") == []


def test_conflicting_transaction_binding_is_rejected(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    service.submit(make_vote(*members[0], policy_hash=policy.policy_hash))
    with pytest.raises(VoteError, match="transaction binding"):
        service.submit(make_vote(*members[1], transaction_id="tx-other", policy_hash=policy.policy_hash))
    assert len(journal.events("testnet", "round-1")) == 1


def test_restart_replays_verified_votes_and_equivocation(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    first = make_vote(*members[0], "ACCEPT", policy_hash=policy.policy_hash)
    second = make_vote(*members[0], "REJECT", policy_hash=policy.policy_hash)
    service = ValidationService(policy, registry, journal)
    assert service.submit(first) == "RECORDED"
    assert service.submit(second) == "EQUIVOCATION"
    restarted = ValidationService(policy, registry, journal)
    assert restarted.result().status == "CONFLICT"
    assert restarted.result().equivocated == (members[0][1],)


def test_duplicate_retry_survives_restart(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    vote = make_vote(*members[0], policy_hash=policy.policy_hash)
    service = ValidationService(policy, registry, journal)
    assert service.submit(vote) == "RECORDED"
    assert service.submit(vote) == "DUPLICATE"
    restarted = ValidationService(policy, registry, journal)
    assert restarted.result().accepted == 1


def test_concurrent_submissions_keep_journal_and_round_state_consistent(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    votes = [make_vote(*member, policy_hash=policy.policy_hash) for member in members]
    with ThreadPoolExecutor(max_workers=3) as pool:
        outcomes = list(pool.map(service.submit, votes))

    assert outcomes == ["RECORDED", "RECORDED", "RECORDED"]
    assert service.result().status == "QUORUM_ACCEPT"
    assert len(journal.events("testnet", "round-1")) == 3


def test_journal_commit_followed_by_round_apply_failure_rebuilds_consistent_state(tmp_path, monkeypatch):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    vote = make_vote(*members[0], policy_hash=policy.policy_hash)
    original_submit = service.round.submit
    calls = {"count": 0}

    def fail_once(candidate, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            raise RuntimeError("simulated in-memory apply failure")
        return original_submit(candidate, **kwargs)

    monkeypatch.setattr(service.round, "submit", fail_once)
    with pytest.raises(RuntimeError, match="state was rebuilt"):
        service.submit(vote)

    assert len(journal.events("testnet", "round-1")) == 1
    assert service.result().accepted == 1
    assert service.submit(vote) == "DUPLICATE"
    assert service.result().accepted == 1


def test_replay_preserves_quorum_and_equivocation_after_restart(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    service.submit(make_vote(*members[0], "ACCEPT", policy_hash=policy.policy_hash))
    service.submit(make_vote(*members[0], "REJECT", policy_hash=policy.policy_hash))
    service.submit(make_vote(*members[1], "ACCEPT", policy_hash=policy.policy_hash))
    restarted = ValidationService(policy, registry, journal)
    result = restarted.result()
    assert result.status == "CONFLICT"
    # Only the equivocating validator is excluded; the independent ACCEPT vote remains counted.
    assert result.accepted == 1
    assert result.rejected == 0
    assert result.missing == 1
    assert result.equivocated == (members[0][1],)

def test_service_persists_round_policy_before_accepting_votes(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    persisted = journal.round_policy("testnet", "round-1")
    assert persisted is not None
    assert persisted["policy_hash"] == service.policy_hash
    assert persisted["snapshot"] == policy.snapshot()


def test_service_restart_rejects_changed_membership_for_same_round(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    ValidationService(policy, registry, journal)
    changed = RoundPolicy(
        "testnet", "round-1",
        frozenset(key for _, key in members[:2]), 2,
    )
    with pytest.raises(ValueError, match="immutable"):
        ValidationService(changed, registry, journal)


def test_service_rejects_vote_bound_to_another_policy(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    vote = make_vote(*members[0], policy_hash="f" * 64)
    with pytest.raises(VoteError, match="different round policy"):
        service.submit(vote)
    assert journal.events("testnet", "round-1") == []


def test_service_rejects_vote_from_another_epoch(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    vote = sign_vote(
        members[0][0], network_id="testnet", transaction_id="tx-1",
        payload_hash="a" * 64, round_id="round-1",
        validator_key_id=members[0][1], decision="ACCEPT",
        reason_codes=[], state_version="state-1", issued_at=10,
        epoch=1, policy_hash=policy.policy_hash,
    )
    with pytest.raises(VoteError, match="different policy epoch"):
        service.submit(vote)
    assert journal.events("testnet", "round-1") == []


def test_service_refuses_legacy_schema_one_evidence_during_replay(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    legacy = sign_vote(
        members[0][0], network_id="testnet", transaction_id="tx-1",
        payload_hash="a" * 64, round_id="round-1",
        validator_key_id=members[0][1], decision="ACCEPT",
        reason_codes=[], state_version="state-1", issued_at=10,
    )
    assert journal.record(legacy, registry, expected_network_id="testnet") == "RECORDED"
    with pytest.raises(VoteError, match="Legacy vote schema 1"):
        ValidationService(policy, registry, journal)


def test_service_rejects_policy_bound_vote_for_another_round(tmp_path):
    registry, members, policy, journal = setup(tmp_path)
    service = ValidationService(policy, registry, journal)
    vote = sign_vote(
        members[0][0], network_id="testnet", transaction_id="tx-1",
        payload_hash="a" * 64, round_id="round-other",
        validator_key_id=members[0][1], decision="ACCEPT",
        reason_codes=[], state_version="state-1", issued_at=10,
        epoch=policy.epoch, policy_hash=policy.policy_hash,
    )
    with pytest.raises(VoteError, match="different round"):
        service.submit(vote)
    assert journal.events("testnet", "round-1") == []


def test_historical_vote_remains_valid_after_effective_key_revocation(tmp_path):
    registry_path = str(tmp_path / "validators.db")
    journal_path = str(tmp_path / "votes.db")
    registry = ValidatorRegistry(registry_path)
    members = []
    for index in range(3):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(f"historical-validator-{index}", private.public_key())
        members.append((private, key_id))
    policy = RoundPolicy("testnet", "round-history", frozenset(key for _, key in members), 2)
    journal = VoteJournal(journal_path)
    service = ValidationService(policy, registry, journal)
    vote = sign_vote(
        members[0][0], network_id="testnet", transaction_id="tx-history",
        payload_hash="a" * 64, round_id="round-history",
        validator_key_id=members[0][1], decision="ACCEPT",
        reason_codes=[], state_version="state-1", issued_at=10,
        epoch=policy.epoch, policy_hash=policy.policy_hash,
    )
    assert service.submit(vote) == "RECORDED"
    accepted_at = journal.events("testnet", "round-history")[0]["accepted_at"]
    assert registry.revoke(members[0][1], effective_at=accepted_at + 10) is True

    reopened_registry = ValidatorRegistry(registry_path)
    reopened_journal = VoteJournal(journal_path)
    restarted = ValidationService(policy, reopened_registry, reopened_journal)
    assert restarted.result().accepted == 1

    import time
    time.sleep(0.02)
    later_vote = sign_vote(
        members[0][0], network_id="testnet", transaction_id="tx-history",
        payload_hash="a" * 64, round_id="round-history",
        validator_key_id=members[0][1], decision="REJECT",
        reason_codes=[], state_version="state-1", issued_at=11,
        epoch=policy.epoch, policy_hash=policy.policy_hash,
    )
    with pytest.raises(VoteError, match="revoked"):
        restarted.submit(later_vote)
