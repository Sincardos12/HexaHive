import dataclasses

import pytest

from hexahive.governance_execution import (
    GovernanceExecutionContext,
    canonical_governance_payload_hash,
)


def test_governance_execution_context_is_immutable():
    context = GovernanceExecutionContext(
        network_id="testnet",
        event_hash="a" * 64,
        worker_id="worker-a",
        claim_generation=1,
        action="VALIDATOR_REGISTER",
        payload_hash="b" * 64,
    )
    with pytest.raises(dataclasses.FrozenInstanceError):
        context.claim_generation = 2


@pytest.mark.parametrize(
    "changes",
    [
        {"network_id": ""},
        {"event_hash": "A" * 64},
        {"worker_id": ""},
        {"claim_generation": 0},
        {"claim_generation": True},
        {"action": ""},
        {"payload_hash": "not-a-hash"},
    ],
)
def test_governance_execution_context_rejects_invalid_fields(changes):
    values = {
        "network_id": "testnet",
        "event_hash": "a" * 64,
        "worker_id": "worker-a",
        "claim_generation": 1,
        "action": "VALIDATOR_REGISTER",
        "payload_hash": "b" * 64,
    }
    values.update(changes)
    with pytest.raises(ValueError):
        GovernanceExecutionContext(**values)


def test_canonical_governance_payload_hash_is_order_independent():
    first = {"z": 1, "a": {"y": True, "x": "value"}}
    second = {"a": {"x": "value", "y": True}, "z": 1}
    assert canonical_governance_payload_hash(first) == canonical_governance_payload_hash(second)


def test_canonical_governance_payload_hash_rejects_non_object():
    with pytest.raises(TypeError, match="dictionary"):
        canonical_governance_payload_hash([])


def test_destination_fence_installation_is_idempotent_and_monotonic(tmp_path):
    from hexahive.validation import ValidatorRegistry

    registry = ValidatorRegistry(str(tmp_path / "registry.db"))
    first = GovernanceExecutionContext(
        network_id="testnet", event_hash="a" * 64, worker_id="worker-a",
        claim_generation=1, action="VALIDATOR_REGISTER", payload_hash="b" * 64,
    )
    registry.install_execution_fence(first)
    registry.install_execution_fence(first)
    registry.validate_execution_fence(first)
    second = dataclasses.replace(first, worker_id="worker-b", claim_generation=2)
    registry.install_execution_fence(second)
    registry.validate_execution_fence(second)
    with pytest.raises(ValueError, match="active destination fence"):
        registry.validate_execution_fence(first)
    with pytest.raises(ValueError, match="stale"):
        registry.install_execution_fence(first)


def test_destination_fence_rejects_same_generation_worker_conflict(tmp_path):
    from hexahive.validation import ValidatorRegistry

    registry = ValidatorRegistry(str(tmp_path / "registry.db"))
    first = GovernanceExecutionContext(
        network_id="testnet", event_hash="c" * 64, worker_id="worker-a",
        claim_generation=4, action="VALIDATOR_REVOKE", payload_hash="d" * 64,
    )
    registry.install_execution_fence(first)
    with pytest.raises(ValueError, match="another worker"):
        registry.install_execution_fence(dataclasses.replace(first, worker_id="worker-b"))


@pytest.mark.parametrize("field,value", [
    ("network_id", "othernet"),
    ("action", "VALIDATOR_ROTATE"),
    ("payload_hash", "e" * 64),
])
def test_destination_fence_rejects_conflicting_event_binding(tmp_path, field, value):
    from hexahive.validation import ValidatorRegistry

    registry = ValidatorRegistry(str(tmp_path / "registry.db"))
    first = GovernanceExecutionContext(
        network_id="testnet", event_hash="f" * 64, worker_id="worker-a",
        claim_generation=1, action="VALIDATOR_REGISTER", payload_hash="b" * 64,
    )
    registry.install_execution_fence(first)
    with pytest.raises(ValueError, match="immutable event binding"):
        registry.install_execution_fence(dataclasses.replace(first, **{field: value}))
