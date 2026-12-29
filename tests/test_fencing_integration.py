"""End-to-end local failover and destination-fencing integration tests."""

import pytest

from hexahive.coordination import SQLiteCoordinationAdapter
from hexahive.destination_store import DestinationFenceStore
from hexahive.dispatcher import FencedCommandDispatcher
from hexahive.fencing import CoordinatorFenceStore, StaleEpochError
from hexahive.multi_destination import MultiDestinationFenceBarrier


def test_takeover_fences_old_coordinator_at_dispatch_and_destination(tmp_path):
    control_store = CoordinatorFenceStore(str(tmp_path / "control.db"))
    adapter = SQLiteCoordinationAdapter(control_store)
    dispatcher = FencedCommandDispatcher(adapter, control_store)

    destination = DestinationFenceStore(str(tmp_path / "destination.db"))
    barrier_journal = str(tmp_path / "barrier.db")

    old_leader = dispatcher.acquire("coordinator-old")
    old_barrier = MultiDestinationFenceBarrier(
        barrier_journal, {"hexagon-store-a": destination}
    )
    assert old_barrier.install(old_leader) == ("hexagon-store-a",)
    assert old_barrier.is_ready(old_leader)

    assert destination.write(
        old_leader.coordinator_id, old_leader.epoch,
        "old-before-takeover", {"value": "accepted before takeover"},
    ) == 1

    new_leader = dispatcher.acquire("coordinator-new")
    new_barrier = MultiDestinationFenceBarrier(
        barrier_journal, {"hexagon-store-a": destination}
    )
    assert new_barrier.install(new_leader) == ("hexagon-store-a",)
    assert new_barrier.is_ready(new_leader)
    assert old_barrier.is_ready(old_leader) is False

    # Both the coordinator journal and the actual destination reject stale work.
    with pytest.raises(StaleEpochError):
        dispatcher.dispatch(old_leader, "old-after-takeover", {"value": "reject"})
    with pytest.raises(StaleEpochError):
        destination.write(
            old_leader.coordinator_id, old_leader.epoch,
            "old-destination-write", {"value": "reject"},
        )

    assert dispatcher.dispatch(
        new_leader, "new-command", {"value": "accepted"}
    ) == 1
    assert destination.write(
        new_leader.coordinator_id, new_leader.epoch,
        "new-destination-write", {"value": "accepted"},
    ) == 1

    assert [row["command_id"] for row in control_store.commands()] == ["old-before-takeover", "new-command"]
    assert [row["command_id"] for row in destination.writes()] == [
        "old-before-takeover", "new-destination-write"
    ]
