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
