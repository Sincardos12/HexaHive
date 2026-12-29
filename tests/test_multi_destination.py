import pytest

from hexahive.coordination import LeaderRecord
from hexahive.destination_store import DestinationFenceStore
from hexahive.multi_destination import BarrierIncomplete, MultiDestinationFenceBarrier


class FailsOnce:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.fail = True

    def install_epoch(self, coordinator_id, epoch):
        if self.fail:
            self.fail = False
            raise OSError("temporary destination outage")
        self.wrapped.install_epoch(coordinator_id, epoch)

    def current_fence(self):
        return self.wrapped.current_fence()


def test_all_destinations_must_install_before_barrier_is_ready(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    b = DestinationFenceStore(str(tmp_path / "b.db"))
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), {"a": a, "b": b}
    )
    leader = LeaderRecord("default", "coord-a", 1)

    assert not barrier.is_ready(leader)
    assert barrier.install(leader) == ("a", "b")
    assert barrier.is_ready(leader)
    assert a.current_fence() == {"epoch": 1, "coordinator_id": "coord-a"}
    assert b.current_fence() == {"epoch": 1, "coordinator_id": "coord-a"}


def test_partial_failure_fails_closed_and_can_resume(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    b_store = DestinationFenceStore(str(tmp_path / "b.db"))
    flaky_b = FailsOnce(b_store)
    journal = str(tmp_path / "barrier.db")
    leader = LeaderRecord("default", "coord-a", 7)

    first = MultiDestinationFenceBarrier(journal, {"a": a, "b": flaky_b})
    with pytest.raises(BarrierIncomplete) as exc:
        first.install(leader)
    assert exc.value.pending == ("b",)
    assert not first.is_ready(leader)
    assert a.current_fence() == {"epoch": 7, "coordinator_id": "coord-a"}
    assert b_store.current_fence() == {"epoch": 0, "coordinator_id": None}

    # Simulate restart: same journal, same stable destination IDs.
    resumed = MultiDestinationFenceBarrier(journal, {"a": a, "b": flaky_b})
    assert resumed.install(leader) == ("a", "b")
    assert resumed.is_ready(leader)
    assert b_store.current_fence() == {"epoch": 7, "coordinator_id": "coord-a"}


def test_partial_barrier_does_not_allow_dispatch_readiness(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    failing = FailsOnce(DestinationFenceStore(str(tmp_path / "b.db")))
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), {"a": a, "b": failing}
    )
    leader = LeaderRecord("default", "coord-a", 2)
    with pytest.raises(BarrierIncomplete):
        barrier.install(leader)
    assert barrier.status(2)["status"] == "INCOMPLETE"
    assert barrier.is_ready(leader) is False


def test_epoch_cannot_be_reassigned_to_another_leader_in_journal(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    barrier = MultiDestinationFenceBarrier(str(tmp_path / "barrier.db"), {"a": a})
    barrier.install(LeaderRecord("default", "coord-a", 1))
    with pytest.raises(ValueError, match="another coordinator"):
        barrier.install(LeaderRecord("default", "coord-b", 1))


def test_wrong_group_is_rejected(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), {"a": a}, group_id="default"
    )
    with pytest.raises(ValueError, match="different barrier group"):
        barrier.install(LeaderRecord("other", "coord-a", 1))



def test_destination_membership_is_immutable_for_an_epoch(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    b = DestinationFenceStore(str(tmp_path / "b.db"))
    journal = str(tmp_path / "barrier.db")
    leader = LeaderRecord("default", "coord-a", 11)

    original = MultiDestinationFenceBarrier(journal, {"a": a})
    assert original.install(leader) == ("a",)
    assert original.is_ready(leader)

    changed = MultiDestinationFenceBarrier(journal, {"a": a, "b": b})
    with pytest.raises(ValueError, match="membership changed"):
        changed.install(leader)
    assert changed.is_ready(leader) is False
    assert b.current_fence() == {"epoch": 0, "coordinator_id": None}



class InstallsThenLosesAck:
    def __init__(self, wrapped):
        self.wrapped = wrapped
        self.lose_ack = True

    def install_epoch(self, coordinator_id, epoch):
        self.wrapped.install_epoch(coordinator_id, epoch)
        if self.lose_ack:
            self.lose_ack = False
            raise OSError("destination installed epoch but acknowledgement was lost")

    def current_fence(self):
        return self.wrapped.current_fence()


def test_lost_install_ack_is_reconciled_idempotently_after_restart(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    b_store = DestinationFenceStore(str(tmp_path / "b.db"))
    journal = str(tmp_path / "barrier.db")
    leader = LeaderRecord("default", "coord-a", 31)

    first = MultiDestinationFenceBarrier(
        journal, {"a": a, "b": InstallsThenLosesAck(b_store)}
    )
    with pytest.raises(BarrierIncomplete) as exc:
        first.install(leader)
    assert exc.value.pending == ("b",)
    # The destination committed its fence even though the coordinator lost the ACK.
    assert b_store.current_fence() == {"epoch": 31, "coordinator_id": "coord-a"}
    assert first.is_ready(leader) is False

    # Restart with the real destination handle. Re-installing the same epoch is idempotent.
    resumed = MultiDestinationFenceBarrier(journal, {"a": a, "b": b_store})
    assert resumed.install(leader) == ("a", "b")
    assert resumed.is_ready(leader)
    assert resumed.status(31)["status"] == "COMPLETE"



def test_old_barrier_is_not_ready_after_newer_epoch_fences_destination(tmp_path):
    destination = DestinationFenceStore(str(tmp_path / "destination.db"))
    journal = str(tmp_path / "barrier.db")
    old_leader = LeaderRecord("default", "coord-old", 40)
    new_leader = LeaderRecord("default", "coord-new", 41)

    old_barrier = MultiDestinationFenceBarrier(journal, {"dest": destination})
    assert old_barrier.install(old_leader) == ("dest",)
    assert old_barrier.is_ready(old_leader)

    new_barrier = MultiDestinationFenceBarrier(journal, {"dest": destination})
    assert new_barrier.install(new_leader) == ("dest",)
    assert new_barrier.is_ready(new_leader)

    # Old journal acknowledgement remains COMPLETE, but destination authority
    # has moved forward. The old coordinator must no longer be considered ready.
    assert old_barrier.status(40)["status"] == "COMPLETE"
    assert old_barrier.is_ready(old_leader) is False
