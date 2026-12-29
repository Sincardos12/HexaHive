import pytest

from hexahive.destination_store import DestinationFenceStore, EpochRegressionError
from hexahive.fencing import CommandConflictError, StaleEpochError


def test_destination_requires_epoch_barrier_before_write(tmp_path):
    store = DestinationFenceStore(str(tmp_path / "destination.db"))
    with pytest.raises(StaleEpochError):
        store.write("coord-a", 1, "cmd-1", {"v": 1})
    store.install_epoch("coord-a", 1)
    assert store.write("coord-a", 1, "cmd-1", {"v": 1}) == 1
    assert len(store.writes()) == 1


def test_installing_new_epoch_fences_old_coordinator_atomically(tmp_path):
    store = DestinationFenceStore(str(tmp_path / "destination.db"))
    store.install_epoch("coord-old", 1)
    store.write("coord-old", 1, "before-takeover", {"v": 1})

    # This transaction is the destination's takeover barrier.
    store.install_epoch("coord-new", 2)
    with pytest.raises(StaleEpochError):
        store.write("coord-old", 1, "late-old-write", {"v": 2})
    assert store.write("coord-new", 2, "new-write", {"v": 3}) == 1
    assert [w["command_id"] for w in store.writes()] == [
        "before-takeover", "new-write"
    ]


def test_epoch_cannot_regress_or_be_rebound_to_another_coordinator(tmp_path):
    store = DestinationFenceStore(str(tmp_path / "destination.db"))
    store.install_epoch("coord-a", 4)
    with pytest.raises(EpochRegressionError):
        store.install_epoch("coord-a", 3)
    with pytest.raises(StaleEpochError):
        store.install_epoch("coord-b", 4)
    assert store.current_fence() == {"epoch": 4, "coordinator_id": "coord-a"}


def test_same_epoch_install_is_idempotent_for_same_coordinator(tmp_path):
    store = DestinationFenceStore(str(tmp_path / "destination.db"))
    store.install_epoch("coord-a", 1)
    store.install_epoch("coord-a", 1)
    assert store.current_fence() == {"epoch": 1, "coordinator_id": "coord-a"}


def test_destination_write_retry_is_idempotent_and_conflicts_are_rejected(tmp_path):
    store = DestinationFenceStore(str(tmp_path / "destination.db"))
    store.install_epoch("coord-a", 1)
    assert store.write("coord-a", 1, "cmd-1", {"v": 1}) == 1
    assert store.write("coord-a", 1, "cmd-1", {"v": 1}) == 0
    with pytest.raises(CommandConflictError):
        store.write("coord-a", 1, "cmd-1", {"v": 2})


def test_invalid_payload_is_rejected_without_write(tmp_path):
    store = DestinationFenceStore(str(tmp_path / "destination.db"))
    store.install_epoch("coord-a", 1)
    with pytest.raises(ValueError):
        store.write("coord-a", 1, "cmd-1", {"v": float("nan")})
    assert store.writes() == []
