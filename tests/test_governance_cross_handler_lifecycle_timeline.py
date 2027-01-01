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
        "REGISTER", "ROLE_CHANGE", "REVOKE",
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
        "REGISTER", "ROLE_CHANGE", "REVOKE",
    ]



def test_sequential_rotations_advance_versions_and_reject_stale_projections(tmp_path):
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    first_key = Ed25519PrivateKey.generate()
    second_key = Ed25519PrivateKey.generate()
    third_key = Ed25519PrivateKey.generate()
    stale_projection = None

    first_key_id = registry.register(
        "rotation-chain-target", first_key.public_key(),
        roles={"validator", "guardian"}, effective_at=100,
    )
    stale_projection = ValidatorRegistry(registry.db_path)

    second_key_id = registry.rotate(
        first_key_id, second_key.public_key(),
        roles={"validator", "assessor"}, effective_at=200,
    )

    # A projection opened before version 2 existed cannot rotate a key it has
    # never loaded. Refreshing from the durable event history is required.
    with pytest.raises(ValueError, match="old validator key must exist"):
        stale_projection.rotate(
            second_key_id, third_key.public_key(),
            roles={"validator"}, effective_at=300,
        )

    # The same stale projection still sees version 1 as active locally, but
    # the durable lifecycle rejects a second branch from the revoked version.
    alternate_key = Ed25519PrivateKey.generate()
    with pytest.raises(ValueError, match="conflicts with durable registry lifecycle state"):
        stale_projection.rotate(
            first_key_id, alternate_key.public_key(),
            roles={"validator"}, effective_at=250,
        )

    refreshed = ValidatorRegistry(registry.db_path)
    third_key_id = refreshed.rotate(
        second_key_id, third_key.public_key(),
        roles={"validator"}, effective_at=300,
    )

    final_registry = ValidatorRegistry(registry.db_path)
    assert final_registry.resolve(first_key_id, at_time=350).active is False
    assert final_registry.resolve(second_key_id, at_time=350).active is False
    assert final_registry.resolve(third_key_id, at_time=350).active is True
    assert [
        item["registration_version"]
        for item in final_registry.history(first_key_id)
        if item["event_type"] == "REGISTER"
    ] == [1]
    assert [
        item["registration_version"]
        for item in final_registry.history(second_key_id)
        if item["event_type"] == "REGISTER"
    ] == [2]
    assert [
        item["registration_version"]
        for item in final_registry.history(third_key_id)
        if item["event_type"] == "REGISTER"
    ] == [3]
    assert [item["event_type"] for item in final_registry.history(first_key_id)] == [
        "REGISTER", "REVOKE",
    ]
    assert [item["event_type"] for item in final_registry.history(second_key_id)] == [
        "REGISTER", "REVOKE",
    ]
    assert [item["event_type"] for item in final_registry.history(third_key_id)] == [
        "REGISTER",
    ]
