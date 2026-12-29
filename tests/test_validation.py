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
