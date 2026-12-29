import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.identity import IdentityDirectory
from hexahive.validation import VoteError, sign_vote, verify_vote


def test_directory_persists_admission_and_roles(tmp_path):
    path = str(tmp_path / "identity.db")
    private = Ed25519PrivateKey.generate()
    directory = IdentityDirectory(path)
    key_id = directory.admit("validator-1", private.public_key(), roles={"validator", "assessor"})

    restored = IdentityDirectory(path).build_registry()
    vote = sign_vote(private, network_id="testnet", transaction_id="tx-1",
        payload_hash="a" * 64, round_id="round-1", validator_key_id=key_id,
        decision="ACCEPT", reason_codes=[], state_version="v1", issued_at=1)
    assert verify_vote(vote, restored, expected_network_id="testnet").validator_id == "validator-1"


def test_revocation_survives_directory_reload(tmp_path):
    path = str(tmp_path / "identity.db")
    private = Ed25519PrivateKey.generate()
    directory = IdentityDirectory(path)
    key_id = directory.admit("validator-1", private.public_key())
    assert directory.revoke(key_id) is True

    restored = IdentityDirectory(path).build_registry()
    vote = sign_vote(private, network_id="testnet", transaction_id="tx-1",
        payload_hash="a" * 64, round_id="round-1", validator_key_id=key_id,
        decision="ACCEPT", reason_codes=[], state_version="v1", issued_at=1)
    with pytest.raises(VoteError, match="revoked"):
        verify_vote(vote, restored, expected_network_id="testnet")


def test_directory_audits_admission_and_revocation(tmp_path):
    directory = IdentityDirectory(str(tmp_path / "identity.db"))
    private = Ed25519PrivateKey.generate()
    key_id = directory.admit("validator-1", private.public_key())
    directory.revoke(key_id)
    assert [event["event_type"] for event in directory.events(key_id)] == ["ADMITTED", "REVOKED"]


def test_directory_rejects_key_identity_reassignment(tmp_path):
    directory = IdentityDirectory(str(tmp_path / "identity.db"))
    private = Ed25519PrivateKey.generate()
    directory.admit("validator-1", private.public_key())
    with pytest.raises(ValueError, match="another validator"):
        directory.admit("validator-2", private.public_key())
