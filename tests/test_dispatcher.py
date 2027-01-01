import pytest

from hexahive.coordination import (
    CoordinationUnavailable,
    DeterministicFakeCoordinationAdapter,
    SQLiteCoordinationAdapter,
)
from hexahive.dispatcher import FencedCommandDispatcher
from hexahive.fencing import CoordinatorFenceStore, StaleEpochError


def test_dispatcher_acquires_and_atomically_fences_commands(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    adapter = SQLiteCoordinationAdapter(store)
    dispatcher = FencedCommandDispatcher(adapter)

    leader = dispatcher.acquire("coord-a")
    event_id = dispatcher.dispatch(leader, "cmd-1", {"action": "store"})
    assert event_id == 1
    assert store.commands()[0]["coordinator_id"] == "coord-a"


def test_dispatcher_rejects_stale_leader_after_takeover(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    adapter = SQLiteCoordinationAdapter(store)
    dispatcher = FencedCommandDispatcher(adapter)

    old = dispatcher.acquire("coord-old")
    new = dispatcher.acquire("coord-new")
    with pytest.raises(StaleEpochError):
        dispatcher.dispatch(old, "old-command", {"action": "must-not-commit"})
    assert dispatcher.dispatch(new, "new-command", {"action": "commit"}) == 1
    assert [row["command_id"] for row in store.commands()] == ["new-command"]


def test_dispatcher_fails_closed_when_coordination_is_unavailable(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    adapter = DeterministicFakeCoordinationAdapter()
    dispatcher = FencedCommandDispatcher(adapter)
    adapter.available = False

    with pytest.raises(CoordinationUnavailable):
        dispatcher.acquire("coord-a")
    assert store.commands() == []


def test_dispatcher_rejects_wrong_group_leader_record(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    adapter = SQLiteCoordinationAdapter(store)
    dispatcher = FencedCommandDispatcher(adapter)
    leader = dispatcher.acquire("coord-a")

    from hexahive.coordination import LeaderRecord
    wrong_group = LeaderRecord("other", leader.coordinator_id, leader.epoch)
    with pytest.raises(ValueError, match="different command group"):
        dispatcher.dispatch(wrong_group, "cmd-1", {"action": "commit"})
    assert store.commands() == []


def test_dispatcher_uses_fake_adapter_as_single_command_authority():
    adapter = DeterministicFakeCoordinationAdapter()
    dispatcher = FencedCommandDispatcher(adapter)
    leader = dispatcher.acquire("coord-fake")

    event_id = dispatcher.dispatch(leader, "fake-command", {"action": "test"})
    assert event_id == 1
    assert adapter.append_if_leader(leader, "fake-command", {"action": "test"}) == event_id


def test_dispatcher_validates_group_without_secondary_store(tmp_path):
    adapter = SQLiteCoordinationAdapter(
        CoordinatorFenceStore(str(tmp_path / "group.db"))
    )
    with pytest.raises(ValueError, match="group_id"):
        FencedCommandDispatcher(adapter, group_id="")


def test_dispatcher_renews_active_leadership(tmp_path):
    adapter = SQLiteCoordinationAdapter(
        CoordinatorFenceStore(str(tmp_path / "renew.db"))
    )
    dispatcher = FencedCommandDispatcher(adapter)
    leader = dispatcher.acquire("coord-renew")
    dispatcher.renew(leader)
    assert dispatcher.dispatch(leader, "renewed-command", {"ok": True}) == 1
