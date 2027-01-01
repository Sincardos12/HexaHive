import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.rounds import RoundPolicy, VoteRound
from hexahive.validation import VoteError, ValidatorRegistry, sign_vote


def member(registry, number):
    private = Ed25519PrivateKey.generate()
    key_id = registry.register(f"validator-{number}", private.public_key())
    return private, key_id


def vote(private, key_id, decision="ACCEPT", round_id="round-1",
         transaction_id="tx-1", payload_hash="a" * 64, state_version="state-1",
         *, policy_hash):
    return sign_vote(private, network_id="testnet", transaction_id=transaction_id,
        payload_hash=payload_hash, round_id=round_id, validator_key_id=key_id,
        decision=decision, reason_codes=[], state_version=state_version, issued_at=100,
        epoch=0, policy_hash=policy_hash)


def test_quorum_accept_is_not_finality():
    registry = ValidatorRegistry()
    members = [member(registry, i) for i in range(3)]
    round_ = VoteRound(RoundPolicy("testnet", "round-1", frozenset(k for _, k in members), 2), registry)
    assert round_.submit(vote(*members[0], policy_hash=round_.policy.policy_hash)) == "RECORDED"
    assert round_.submit(vote(*members[1], policy_hash=round_.policy.policy_hash)) == "RECORDED"
    result = round_.result()
    assert result.status == "QUORUM_ACCEPT"
    assert result.accepted == 2 and result.missing == 1
    assert "not global finality" in result.reason


def test_exact_retry_is_idempotent():
    registry = ValidatorRegistry()
    private, key = member(registry, 1)
    round_ = VoteRound(RoundPolicy("testnet", "round-1", frozenset({key}), 1), registry)
    signed = vote(private, key, policy_hash=round_.policy.policy_hash)
    assert round_.submit(signed) == "RECORDED"
    assert round_.submit(signed) == "DUPLICATE"
    assert round_.result().accepted == 1


def test_conflicting_vote_is_equivocation_and_excluded():
    registry = ValidatorRegistry()
    private, key = member(registry, 1)
    round_ = VoteRound(RoundPolicy("testnet", "round-1", frozenset({key}), 1), registry)
    assert round_.submit(vote(private, key, "ACCEPT", policy_hash=round_.policy.policy_hash)) == "RECORDED"
    assert round_.submit(vote(private, key, "REJECT", policy_hash=round_.policy.policy_hash)) == "EQUIVOCATION"
    result = round_.result()
    assert result.status == "CONFLICT"
    assert result.accepted == result.rejected == 0
    assert result.equivocated == (key,)


def test_round_rejects_votes_for_a_different_transaction_binding():
    registry = ValidatorRegistry()
    members = [member(registry, i) for i in range(2)]
    round_ = VoteRound(
        RoundPolicy("testnet", "round-1", frozenset(k for _, k in members), 2),
        registry,
    )
    assert round_.submit(vote(*members[0], policy_hash=round_.policy.policy_hash)) == "RECORDED"
    with pytest.raises(VoteError, match="transaction binding"):
        round_.submit(vote(*members[1], transaction_id="tx-other", policy_hash=round_.policy.policy_hash))
    result = round_.result()
    assert result.status == "PENDING"
    assert result.accepted == 1
    assert result.missing == 1


@pytest.mark.parametrize("field,value", [
    ("transaction_id", "tx-other"),
    ("payload_hash", "b" * 64),
    ("state_version", "state-other"),
])
def test_round_binds_all_votes_to_transaction_payload_and_state(field, value):
    registry = ValidatorRegistry()
    members = [member(registry, i) for i in range(2)]
    round_ = VoteRound(
        RoundPolicy("testnet", "round-1", frozenset(k for _, k in members), 2),
        registry,
    )
    assert round_.submit(vote(*members[0], policy_hash=round_.policy.policy_hash)) == "RECORDED"
    kwargs = {field: value}
    with pytest.raises(VoteError, match="transaction binding"):
        round_.submit(vote(*members[1], **kwargs, policy_hash=round_.policy.policy_hash))


def test_non_member_is_rejected():
    registry = ValidatorRegistry()
    private, key = member(registry, 1)
    round_ = VoteRound(RoundPolicy("testnet", "round-1", frozenset({"f" * 64}), 1), registry)
    with pytest.raises(VoteError, match="not a member"):
        round_.submit(vote(private, key, policy_hash=round_.policy.policy_hash))


def test_wrong_round_is_rejected():
    registry = ValidatorRegistry()
    private, key = member(registry, 1)
    round_ = VoteRound(RoundPolicy("testnet", "round-1", frozenset({key}), 1), registry)
    with pytest.raises(VoteError, match="different round"):
        round_.submit(vote(private, key, round_id="round-2", policy_hash=round_.policy.policy_hash))


def test_full_round_without_threshold_is_no_quorum():
    registry = ValidatorRegistry()
    members = [member(registry, i) for i in range(3)]
    round_ = VoteRound(RoundPolicy("testnet", "round-1", frozenset(k for _, k in members), 3), registry)
    round_.submit(vote(*members[0], "ACCEPT", policy_hash=round_.policy.policy_hash))
    round_.submit(vote(*members[1], "REJECT", policy_hash=round_.policy.policy_hash))
    round_.submit(vote(*members[2], "ABSTAIN", policy_hash=round_.policy.policy_hash))
    assert round_.result().status == "NO_QUORUM"
