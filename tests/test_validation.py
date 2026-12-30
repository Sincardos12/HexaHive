import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.validation import VoteError, ValidatorRegistry, sign_vote, verify_vote


def setup_vote():
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    key_id = registry.register("validator-1", private_key.public_key())
    vote = sign_vote(
        private_key,
        network_id="testnet",
        transaction_id="tx-123",
        payload_hash="a" * 64,
        round_id="round-7",
        validator_key_id=key_id,
        decision="ACCEPT",
        reason_codes=["SCHEMA_VALID"],
        state_version="state-12",
        issued_at=1000,
    )
    return private_key, registry, vote


def test_signed_vote_verifies_and_is_bound_to_round_and_payload():
    _, registry, vote = setup_vote()
    identity = verify_vote(vote, registry, expected_network_id="testnet")
    assert identity.validator_id == "validator-1"


@pytest.mark.parametrize("field,value", [
    ("network_id", "other-network"),
    ("transaction_id", "tx-other"),
    ("payload_hash", "b" * 64),
    ("round_id", "round-other"),
    ("decision", "MAYBE"),
])
def test_modified_vote_fields_are_rejected(field, value):
    _, registry, vote = setup_vote()
    changed = copy.deepcopy(vote)
    changed[field] = value
    with pytest.raises(VoteError):
        verify_vote(changed, registry, expected_network_id="testnet")


def test_unknown_validator_is_rejected():
    _, _, vote = setup_vote()
    with pytest.raises(VoteError, match="Unknown validator"):
        verify_vote(vote, ValidatorRegistry(), expected_network_id="testnet")


def test_vote_rejects_extra_fields():
    _, registry, vote = setup_vote()
    vote["hexagon_id"] = "hexagon-3"
    with pytest.raises(VoteError, match="fields"):
        verify_vote(vote, registry, expected_network_id="testnet")


def test_key_without_validator_role_cannot_submit_vote():
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    key_id = registry.register("guardian-1", private_key.public_key(), roles={"guardian"})
    vote = sign_vote(
        private_key,
        network_id="testnet",
        transaction_id="tx-123",
        payload_hash="a" * 64,
        round_id="round-7",
        validator_key_id=key_id,
        decision="ACCEPT",
        reason_codes=[],
        state_version="state-12",
        issued_at=1000,
    )
    with pytest.raises(VoteError, match="lacks validator role"):
        verify_vote(vote, registry, expected_network_id="testnet")


def test_revoked_validator_key_cannot_submit_vote():
    _, registry, vote = setup_vote()
    key_id = vote["validator_key_id"]
    assert registry.revoke(key_id) is True
    with pytest.raises(VoteError, match="revoked"):
        verify_vote(vote, registry, expected_network_id="testnet")


def test_registry_rejects_duplicate_key_under_different_identity():
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    registry.register("validator-1", private_key.public_key())
    with pytest.raises(ValueError, match="another validator"):
        registry.register("validator-2", private_key.public_key())


def test_registry_rejects_non_set_roles():
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    with pytest.raises(ValueError, match="roles must be"):
        registry.register("validator-1", private_key.public_key(), roles=["validator"])


def test_policy_bound_vote_schema_v2_verifies_epoch_and_policy_hash():
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    key_id = registry.register("validator-v2", private_key.public_key())
    policy_hash = "c" * 64
    vote = sign_vote(
        private_key, network_id="testnet", transaction_id="tx-123",
        payload_hash="a" * 64, round_id="round-7", validator_key_id=key_id,
        decision="ACCEPT", reason_codes=["SCHEMA_VALID"],
        state_version="state-12", issued_at=1000, epoch=4,
        policy_hash=policy_hash,
    )
    assert vote["schema_version"] == 2
    assert verify_vote(
        vote, registry, expected_network_id="testnet",
        expected_epoch=4, expected_policy_hash=policy_hash,
    ).validator_id == "validator-v2"


@pytest.mark.parametrize("field,value", [
    ("epoch", 5),
    ("policy_hash", "d" * 64),
    ("round_id", "round-other"),
])
def test_policy_bound_vote_rejects_tampered_signed_fields(field, value):
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    key_id = registry.register("validator-v2", private_key.public_key())
    vote = sign_vote(
        private_key, network_id="testnet", transaction_id="tx-123",
        payload_hash="a" * 64, round_id="round-7", validator_key_id=key_id,
        decision="ACCEPT", reason_codes=[], state_version="state-12",
        issued_at=1000, epoch=4, policy_hash="c" * 64,
    )
    changed = copy.deepcopy(vote)
    changed[field] = value
    with pytest.raises(VoteError):
        verify_vote(
            changed, registry, expected_network_id="testnet",
            expected_epoch=4, expected_policy_hash="c" * 64,
        )


def test_legacy_vote_remains_verifiable_but_not_policy_acceptable():
    _, registry, vote = setup_vote()
    assert verify_vote(vote, registry, expected_network_id="testnet")
    with pytest.raises(VoteError, match="Legacy vote schema 1"):
        verify_vote(
            vote, registry, expected_network_id="testnet",
            expected_epoch=0, expected_policy_hash="c" * 64,
        )
