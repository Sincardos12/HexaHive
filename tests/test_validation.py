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


def test_persistent_registry_reloads_key_state_and_audit_history(tmp_path):
    import time

    path = str(tmp_path / "validators.db")
    now = int(time.time() * 1000)
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry(path)
    key_id = registry.register(
        "durable-validator", private_key.public_key(), effective_at=now - 1000
    )
    assert registry.resolve(key_id, at_time=now).active is True
    assert registry.revoke(key_id, effective_at=now + 1000) is True

    reopened = ValidatorRegistry(path)
    assert reopened.resolve(key_id, at_time=now).active is True
    assert reopened.resolve(key_id, at_time=now + 1000).active is False
    history = reopened.history(key_id)
    assert [event["event_type"] for event in history] == ["REGISTER", "REVOKE"]
    assert history[0]["registration_version"] == 1


def test_persistent_registry_rotates_keys_atomically_and_versions_identity(tmp_path):
    import time

    path = str(tmp_path / "validators.db")
    now = int(time.time() * 1000)
    old_private = Ed25519PrivateKey.generate()
    new_private = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry(path)
    old_key_id = registry.register(
        "rotating-validator", old_private.public_key(), effective_at=now - 1000
    )
    new_key_id = registry.rotate(old_key_id, new_private.public_key(), effective_at=now + 1000)

    reopened = ValidatorRegistry(path)
    assert reopened.resolve(old_key_id, at_time=now).active is True
    assert reopened.resolve(old_key_id, at_time=now + 1000).active is False
    assert reopened.resolve(new_key_id, at_time=now).active is False
    assert reopened.resolve(new_key_id, at_time=now + 1000).active is True
    assert reopened.resolve(new_key_id).registration_version == 2
    assert [event["event_type"] for event in reopened.history(old_key_id)] == ["REGISTER", "REVOKE"]


def test_persistent_registry_audit_events_reject_update_and_delete(tmp_path):
    import sqlite3

    path = str(tmp_path / "validators.db")
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry(path)
    key_id = registry.register("audit-validator", private_key.public_key())
    with sqlite3.connect(path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "UPDATE validator_registry_events SET validator_id=? WHERE key_id=?",
                ("tampered", key_id),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM validator_registry_events WHERE key_id=?", (key_id,))


def test_registration_governance_payload_binds_canonical_public_key_bytes():
    first = Ed25519PrivateKey.generate().public_key()
    second = Ed25519PrivateKey.generate().public_key()
    payload = ValidatorRegistry.registration_governance_payload(
        "validator-payload", first, {"validator", "guardian"}, 1234, 1,
    )
    assert payload["public_key_b64"] == ValidatorRegistry.public_key_b64(first)
    assert payload["key_id"] == ValidatorRegistry.key_id(first)
    assert payload["public_key_b64"] != ValidatorRegistry.public_key_b64(second)
    assert payload["key_id"] != ValidatorRegistry.key_id(second)


def test_registration_governance_payload_rejects_noncanonical_key_input():
    with pytest.raises(TypeError, match="Ed25519 public key"):
        ValidatorRegistry.registration_governance_payload(
            "validator-payload", b"not-a-key", {"validator"}, 1234, 1,
        )



def test_persistent_registry_governance_receipts_reject_update_and_delete(tmp_path):
    import sqlite3

    path = str(tmp_path / "validators.db")
    private_key = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry(path)
    key_id = registry.register("receipt-validator", private_key.public_key())
    identity = registry.resolve(key_id)
    assert identity is not None
    event_row = {
        "event_type": "REVOKE",
        "validator_id": identity.validator_id,
        "key_id": key_id,
        "public_key_b64": registry.public_key_b64(identity.public_key),
        "roles": sorted(identity.roles),
        "registration_version": identity.registration_version,
        "effective_at": identity.registered_at + 1,
    }
    from hexahive.governance_execution import GovernanceExecutionContext
    event_hash = "c" * 64
    execution_context = GovernanceExecutionContext(
        network_id="validation-receipt-testnet", event_hash=event_hash,
        worker_id="validation-receipt-test-worker", claim_generation=1,
        action="VALIDATOR_REVOKE", payload_hash="d" * 64,
    )
    registry.install_execution_fence(execution_context)
    registry._persist_events(
        [event_row],
        applied_event=(
            event_hash,
            "VALIDATOR_REVOKE",
            "d" * 64,
            '{"revoked":true}',
        ),
        execution_context=execution_context,
    )

    with sqlite3.connect(path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "UPDATE validator_registry_event_applications "
                "SET result_json='{}' WHERE event_hash=?",
                (event_hash,),
            )
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute(
                "DELETE FROM validator_registry_event_applications WHERE event_hash=?",
                (event_hash,),
            )
        row = conn.execute(
            "SELECT action,payload_hash FROM validator_registry_event_applications "
            "WHERE event_hash=?",
            (event_hash,),
        ).fetchone()
    assert row == ("VALIDATOR_REVOKE", "d" * 64)
