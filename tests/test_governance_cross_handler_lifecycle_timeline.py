import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.validation import ValidatorRegistry


def _registered_target(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    target = Ed25519PrivateKey.generate()
    key_id = registry.register(
        "timeline-target", target.public_key(),
        roles={"validator"}, effective_at=100,
    )
    return registry, key_id


def test_stale_revoke_cannot_precede_durable_role_change_effective_time(tmp_path):
    registry, key_id = _registered_target(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)

    registry.change_roles(key_id, {"validator", "guardian"}, effective_at=300)

    with pytest.raises(ValueError, match="conflicts with durable role history"):
        stale_registry.revoke(key_id, effective_at=200)

    reopened = ValidatorRegistry(registry.db_path)
    assert reopened.resolve(key_id, at_time=250).roles == frozenset({"validator"})
    assert reopened.resolve(key_id, at_time=350).roles == frozenset({"validator", "guardian"})
    assert reopened.resolve(key_id, at_time=350).active is True
    assert [item["event_type"] for item in reopened.history(key_id)] == [
        "REGISTER", "ROLE_CHANGE",
    ]


def test_role_change_before_revoke_remains_valid_when_committed_after_revoke(tmp_path):
    registry, key_id = _registered_target(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)

    stale_registry.revoke(key_id, effective_at=300)
    assert registry.change_roles(
        key_id, {"validator", "guardian"}, effective_at=200,
    ) is True

    reopened = ValidatorRegistry(registry.db_path)
    assert reopened.resolve(key_id, at_time=250).roles == frozenset({"validator", "guardian"})
    assert reopened.resolve(key_id, at_time=350).active is False
    assert [item["event_type"] for item in reopened.history(key_id)] == [
        "REGISTER", "REVOKE", "ROLE_CHANGE",
    ]


def test_stale_rotation_cannot_precede_durable_role_change_effective_time(tmp_path):
    registry, key_id = _registered_target(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)
    replacement = Ed25519PrivateKey.generate()

    registry.change_roles(key_id, {"validator", "guardian"}, effective_at=300)

    with pytest.raises(ValueError, match="conflicts with durable role history"):
        stale_registry.rotate(
            key_id, replacement.public_key(),
            roles={"validator"}, effective_at=200,
        )

    reopened = ValidatorRegistry(registry.db_path)
    assert reopened.resolve(key_id, at_time=350).active is True
    assert [item["event_type"] for item in reopened.history(key_id)] == [
        "REGISTER", "ROLE_CHANGE",
    ]
    assert reopened.resolve(reopened.key_id(replacement.public_key())) is None


def test_role_change_before_rotation_remains_valid_when_committed_after_rotation(tmp_path):
    registry, key_id = _registered_target(tmp_path)
    stale_registry = ValidatorRegistry(registry.db_path)
    replacement = Ed25519PrivateKey.generate()

    stale_registry.rotate(
        key_id, replacement.public_key(),
        roles={"validator"}, effective_at=300,
    )
    assert registry.change_roles(
        key_id, {"validator", "guardian"}, effective_at=200,
    ) is True

    reopened = ValidatorRegistry(registry.db_path)
    assert reopened.resolve(key_id, at_time=250).roles == frozenset({"validator", "guardian"})
    assert reopened.resolve(key_id, at_time=350).active is False
    assert [item["event_type"] for item in reopened.history(key_id)] == [
        "REGISTER", "REVOKE", "ROLE_CHANGE",
    ]
