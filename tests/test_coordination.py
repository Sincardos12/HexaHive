from concurrent.futures import ThreadPoolExecutor
import threading

import pytest

from hexahive.coordination import (
    CoordinationAdapter,
    CoordinationUnavailable,
    DeterministicFakeCoordinationAdapter,
    LeaderRecord,
    SQLiteCoordinationAdapter,
)
from hexahive.fencing import (
    CoordinatorFenceStore,
    EpochConflictError,
    StaleEpochError,
)


def test_fake_adapter_satisfies_contract_and_increments_epochs():
    adapter = DeterministicFakeCoordinationAdapter()
    assert isinstance(adapter, CoordinationAdapter)
    first = adapter.acquire_leadership("coord-a", expected_epoch=0)
    assert first == LeaderRecord("default", "coord-a", 1)
    adapter.assert_leader(first)
    second = adapter.acquire_leadership("coord-b", expected_epoch=1)
    assert second.epoch == 2
    with pytest.raises(StaleEpochError):
        adapter.assert_leader(first)


def test_fake_adapter_serializes_concurrent_candidates():
    adapter = DeterministicFakeCoordinationAdapter()
    barrier = threading.Barrier(6)

    def attempt(index):
        barrier.wait(timeout=5)
        try:
            return adapter.acquire_leadership(f"coord-{index}", expected_epoch=0)
        except EpochConflictError:
            return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(attempt, range(6)))
    assert sum(result is not None for result in results) == 1


def test_fake_adapter_fails_closed_when_unavailable():
    adapter = DeterministicFakeCoordinationAdapter()
    adapter.available = False
    with pytest.raises(CoordinationUnavailable):
        adapter.read_leader()
    with pytest.raises(CoordinationUnavailable):
        adapter.acquire_leadership("coord-a", expected_epoch=0)
    with pytest.raises(CoordinationUnavailable):
        adapter.assert_leader(LeaderRecord("default", "coord-a", 1))


def test_fake_adapter_validates_inputs():
    adapter = DeterministicFakeCoordinationAdapter()
    with pytest.raises(ValueError):
        adapter.acquire_leadership("", expected_epoch=0)
    with pytest.raises(ValueError):
        adapter.acquire_leadership("coord-a", expected_epoch=True)


def test_sqlite_adapter_wraps_existing_fencing_store(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "adapter.db"))
    adapter = SQLiteCoordinationAdapter(store)
    assert isinstance(adapter, CoordinationAdapter)
    assert adapter.read_leader() == LeaderRecord("default", None, 0)
    leader = adapter.acquire_leadership("coord-a", expected_epoch=0)
    assert leader == LeaderRecord("default", "coord-a", 1)
    adapter.assert_leader(leader)
    with pytest.raises(StaleEpochError):
        adapter.assert_leader(LeaderRecord("default", "coord-b", 1))


def test_sqlite_adapter_preserves_compare_and_set_conflict(tmp_path):
    adapter = SQLiteCoordinationAdapter(
        CoordinatorFenceStore(str(tmp_path / "adapter.db"))
    )
    adapter.acquire_leadership("coord-a", expected_epoch=0)
    with pytest.raises(EpochConflictError):
        adapter.acquire_leadership("coord-b", expected_epoch=0)


def test_sqlite_adapter_append_if_leader_is_atomic_and_idempotent(tmp_path):
    from hexahive.fencing import CommandConflictError

    store = CoordinatorFenceStore(str(tmp_path / "atomic-append.db"))
    adapter = SQLiteCoordinationAdapter(store)
    leader = adapter.acquire_leadership("coord-a", expected_epoch=0)
    first = adapter.append_if_leader(leader, "command-1", {"value": 7})
    retry = adapter.append_if_leader(leader, "command-1", {"value": 7})
    assert retry == first
    with pytest.raises(CommandConflictError):
        adapter.append_if_leader(leader, "command-1", {"value": 8})
    assert len(store.commands()) == 1


def test_sqlite_adapter_append_rejects_stale_epoch_at_commit_boundary(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "stale-append.db"))
    adapter = SQLiteCoordinationAdapter(store)
    old = adapter.acquire_leadership("coord-old", expected_epoch=0)
    new = adapter.acquire_leadership("coord-new", expected_epoch=1)
    with pytest.raises(StaleEpochError):
        adapter.append_if_leader(old, "old-command", {"value": "blocked"})
    assert adapter.append_if_leader(new, "new-command", {"value": "accepted"}) == 1
    assert [row["command_id"] for row in store.commands()] == ["new-command"]


def test_fake_adapter_append_fails_closed_and_rejects_stale_leader():
    adapter = DeterministicFakeCoordinationAdapter()
    old = adapter.acquire_leadership("coord-old", expected_epoch=0)
    new = adapter.acquire_leadership("coord-new", expected_epoch=1)
    with pytest.raises(StaleEpochError):
        adapter.append_if_leader(old, "old-command", {"value": 1})
    adapter.available = False
    with pytest.raises(CoordinationUnavailable):
        adapter.append_if_leader(new, "new-command", {"value": 2})


def test_fake_adapter_append_is_idempotent_and_rejects_payload_conflict():
    from hexahive.fencing import CommandConflictError

    adapter = DeterministicFakeCoordinationAdapter()
    leader = adapter.acquire_leadership("coord-a", expected_epoch=0)
    event_id = adapter.append_if_leader(leader, "cmd", {"value": 1})
    assert adapter.append_if_leader(leader, "cmd", {"value": 1}) == event_id
    with pytest.raises(CommandConflictError):
        adapter.append_if_leader(leader, "cmd", {"value": 2})


def test_fake_adapter_does_not_replay_command_across_leader_epochs():
    from hexahive.fencing import CommandConflictError

    adapter = DeterministicFakeCoordinationAdapter()
    old = adapter.acquire_leadership("coord-old", expected_epoch=0)
    event_id = adapter.append_if_leader(old, "stable-command", {"value": 1})
    new = adapter.acquire_leadership("coord-new", expected_epoch=1)
    with pytest.raises(CommandConflictError):
        adapter.append_if_leader(new, "stable-command", {"value": 1})
    assert adapter.append_if_leader(new, "new-command", {"value": 2}) > event_id
