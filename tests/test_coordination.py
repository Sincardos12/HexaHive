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
