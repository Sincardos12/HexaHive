import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from hexahive.fencing import (
    CommandConflictError,
    CoordinatorFenceStore,
    EpochConflictError,
    StaleEpochError,
)


def test_claim_increments_epoch_and_persists_across_restart(tmp_path):
    path = str(tmp_path / "fence.db")
    store = CoordinatorFenceStore(path)
    assert store.claim("coord-a", expected_epoch=0) == 1
    assert CoordinatorFenceStore(path).current() == {
        "epoch": 1,
        "coordinator_id": "coord-a",
    }


def test_expected_epoch_prevents_late_candidate_from_claiming(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    assert store.claim("coord-a", expected_epoch=0) == 1
    with pytest.raises(EpochConflictError):
        store.claim("coord-b", expected_epoch=0)
    assert store.current()["coordinator_id"] == "coord-a"


def test_only_one_of_concurrent_candidates_can_claim_same_epoch(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    barrier = threading.Barrier(8)

    def attempt(index):
        barrier.wait(timeout=5)
        try:
            return store.claim(f"coord-{index}", expected_epoch=0)
        except EpochConflictError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(attempt, range(8)))
    assert results.count(1) == 1
    assert results.count(None) == 7
    assert store.current()["epoch"] == 1


def test_stale_coordinator_cannot_write_after_new_epoch(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    old_epoch = store.claim("coord-old", expected_epoch=0)
    new_epoch = store.claim("coord-new", expected_epoch=old_epoch)
    with pytest.raises(StaleEpochError):
        store.append_command("coord-old", old_epoch, "cmd-old", {"op": "commit"})
    event_id = store.append_command(
        "coord-new", new_epoch, "cmd-new", {"op": "commit"}
    )
    assert event_id == 1
    assert [row["command_id"] for row in store.commands()] == ["cmd-new"]


def test_command_retry_is_idempotent_for_current_epoch(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    epoch = store.claim("coord-a", expected_epoch=0)
    first = store.append_command("coord-a", epoch, "cmd-1", {"value": 7})
    retry = store.append_command("coord-a", epoch, "cmd-1", {"value": 7})
    assert first == retry
    assert len(store.commands()) == 1


def test_command_id_cannot_be_reused_for_different_payload(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    epoch = store.claim("coord-a", expected_epoch=0)
    store.append_command("coord-a", epoch, "cmd-1", {"value": 7})
    with pytest.raises(CommandConflictError):
        store.append_command("coord-a", epoch, "cmd-1", {"value": 8})


def test_invalid_non_finite_payload_is_rejected(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    epoch = store.claim("coord-a", expected_epoch=0)
    with pytest.raises(ValueError):
        store.append_command("coord-a", epoch, "cmd-1", {"value": float("nan")})
    assert store.commands() == []



def test_identifiers_are_bounded_and_validated(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    with pytest.raises(ValueError):
        store.claim(" ", expected_epoch=0)
    with pytest.raises(ValueError):
        store.claim("coord-a", expected_epoch=0, group_id="")
    with pytest.raises(ValueError):
        store.claim("x" * 257, expected_epoch=0)
    epoch = store.claim("coord-a", expected_epoch=0)
    with pytest.raises(ValueError):
        store.append_command("", epoch, "cmd-1", {"op": "commit"})
    with pytest.raises(ValueError):
        store.append_command("coord-a", epoch, " " * 1, {"op": "commit"})
    with pytest.raises(ValueError):
        store.commands("x" * 129)


def test_fence_groups_have_independent_epochs(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    assert store.claim("coord-a", expected_epoch=0, group_id="alpha") == 1
    assert store.claim("coord-b", expected_epoch=0, group_id="beta") == 1
    assert store.current("alpha")["coordinator_id"] == "coord-a"
    assert store.current("beta")["coordinator_id"] == "coord-b"



def test_command_journal_paginates_without_skipping_events(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    epoch = store.claim("coord-a", expected_epoch=0)
    first = store.append_command("coord-a", epoch, "cmd-1", {"n": 1})
    second = store.append_command("coord-a", epoch, "cmd-2", {"n": 2})
    third = store.append_command("coord-a", epoch, "cmd-3", {"n": 3})

    page_one = store.commands(limit=2)
    assert [row["event_id"] for row in page_one] == [first, second]
    page_two = store.commands(after_event_id=page_one[-1]["event_id"], limit=2)
    assert [row["event_id"] for row in page_two] == [third]
    assert store.commands(after_event_id=third) == []


@pytest.mark.parametrize(
    ("after_event_id", "limit"),
    [(-1, 10), (True, 10), (0, 0), (0, 1001), (0, True)],
)
def test_command_journal_rejects_invalid_pagination(after_event_id, limit, tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    with pytest.raises(ValueError):
        store.commands(after_event_id=after_event_id, limit=limit)



def test_consumer_checkpoint_persists_and_only_moves_forward(tmp_path):
    path = str(tmp_path / "fence.db")
    store = CoordinatorFenceStore(path)
    epoch = store.claim("coord-a", expected_epoch=0)
    first = store.append_command("coord-a", epoch, "cmd-1", {"n": 1})
    second = store.append_command("coord-a", epoch, "cmd-2", {"n": 2})

    assert store.checkpoint("worker-a") == 0
    assert store.acknowledge("worker-a", second) == second
    assert store.acknowledge("worker-a", first) == second
    assert CoordinatorFenceStore(path).checkpoint("worker-a") == second


def test_consumer_checkpoint_rejects_unknown_or_other_group_event(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    epoch = store.claim("coord-a", expected_epoch=0, group_id="alpha")
    event_id = store.append_command(
        "coord-a", epoch, "cmd-1", {"n": 1}, group_id="alpha"
    )
    with pytest.raises(ValueError):
        store.acknowledge("worker-a", event_id, group_id="beta")
    with pytest.raises(ValueError):
        store.acknowledge("worker-a", 999)


def test_consumer_checkpoint_rejects_invalid_values(tmp_path):
    store = CoordinatorFenceStore(str(tmp_path / "fence.db"))
    with pytest.raises(ValueError):
        store.checkpoint("")
    with pytest.raises(ValueError):
        store.acknowledge("worker-a", True)
    with pytest.raises(ValueError):
        store.acknowledge("worker-a", 0)


def test_plain_in_memory_database_is_rejected_explicitly():
    with pytest.raises(ValueError, match="file-backed"):
        CoordinatorFenceStore(":memory:")
