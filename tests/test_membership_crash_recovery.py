"""Crash-injection coverage for the local coordinator/membership chain."""
import hashlib

import pytest

from hexahive.coordination import SQLiteCoordinationAdapter
from hexahive.destination_store import DestinationFenceStore
from hexahive.dispatcher import FencedCommandDispatcher
from hexahive.fencing import CoordinatorFenceStore
from hexahive.membership import MembershipLedger
from hexahive.membership_projection import MembershipProjectionConsumer
from hexahive.multi_destination import BarrierIncomplete, MultiDestinationFenceBarrier


class FlakyDestination:
    def __init__(self, store):
        self.store = store
        self.fail_once = True

    def install_epoch(self, coordinator_id, epoch):
        if self.fail_once:
            self.fail_once = False
            raise RuntimeError("injected crash during destination install")
        self.store.install_epoch(coordinator_id, epoch)

    def current_fence(self):
        return self.store.current_fence()


def setup_chain(tmp_path, destination_map=None):
    control = CoordinatorFenceStore(str(tmp_path / "control.db"))
    dispatcher = FencedCommandDispatcher(SQLiteCoordinationAdapter(control), control)
    leader = dispatcher.acquire("coordinator-a")
    real = DestinationFenceStore(str(tmp_path / "destination.db"))
    destinations = destination_map or {"destination-a": real}
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), destinations
    )
    return control, dispatcher, leader, real, barrier


def append_membership_commit(tmp_path, control, dispatcher, leader, barrier):
    barrier.install(leader)
    ledger = MembershipLedger(str(tmp_path / "membership.db"))
    revision_id = "crash-recovery-revision"
    revision = ledger.propose(
        revision_id, coordinator_epoch=leader.epoch,
        active_destinations=["destination-a"],
        fencing_destinations=["destination-a"],
        actor="operator", reason="crash injection",
    )
    ledger.mark_ready_from_barrier(revision_id, barrier, leader)
    command_id = "membership-commit-" + hashlib.sha256(
        f"default:{revision_id}".encode()
    ).hexdigest()
    payload = {
        "type": "MEMBERSHIP_COMMIT", "group_id": "default",
        "revision": revision["revision"], "revision_id": revision_id,
        "revision_hash": revision["revision_hash"],
        "coordinator_epoch": leader.epoch,
        "active_destinations": ["destination-a"],
        "fencing_destinations": ["destination-a"], "actor": "operator",
    }
    event_id = dispatcher.dispatch(leader, command_id, payload)
    return ledger, revision_id, event_id


def test_partial_destination_fencing_recovers_on_retry(tmp_path):
    real = DestinationFenceStore(str(tmp_path / "destination.db"))
    flaky = FlakyDestination(real)
    control, dispatcher, leader, _, _ = setup_chain(
        tmp_path, {"destination-a": flaky}
    )
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), {"destination-a": flaky}
    )
    with pytest.raises(BarrierIncomplete):
        barrier.install(leader)
    assert barrier.is_ready(leader) is False
    assert barrier.install(leader) == ("destination-a",)
    assert barrier.is_ready(leader) is True


def test_crash_after_projection_before_checkpoint_replays_safely(tmp_path):
    control, dispatcher, leader, _, barrier = setup_chain(tmp_path)
    ledger, revision_id, event_id = append_membership_commit(
        tmp_path, control, dispatcher, leader, barrier
    )
    consumer = MembershipProjectionConsumer(control, ledger, "crash-window")
    original_acknowledge = control.acknowledge

    def crash_before_ack(*args, **kwargs):
        raise RuntimeError("injected crash before checkpoint")

    control.acknowledge = crash_before_ack
    with pytest.raises(RuntimeError, match="injected crash"):
        consumer.run_once()
    assert control.checkpoint("crash-window") == 0
    assert ledger.get_revision_by_id(revision_id)["status"] == "COMMITTED"
    assert len([e for e in ledger.audit_events() if e["event_type"] == "COMMITTED"]) == 1

    control.acknowledge = original_acknowledge
    restarted = MembershipProjectionConsumer(control, ledger, "crash-window")
    assert restarted.run_once() == 1
    assert control.checkpoint("crash-window") == event_id
    assert len([e for e in ledger.audit_events() if e["event_type"] == "COMMITTED"]) == 1


def test_takeover_after_authorized_append_does_not_duplicate_projection(tmp_path):
    control, dispatcher, leader, _, barrier = setup_chain(tmp_path)
    ledger, revision_id, event_id = append_membership_commit(
        tmp_path, control, dispatcher, leader, barrier
    )
    # The command was appended while the old epoch was authoritative. A new
    # coordinator takes over before projection; the immutable journal event
    # remains replayable and is projected exactly once.
    new_leader = dispatcher.acquire("coordinator-b")
    assert new_leader.epoch == leader.epoch + 1
    consumer = MembershipProjectionConsumer(control, ledger, "takeover-replay")
    assert consumer.run_once() == 1
    assert ledger.get_revision_by_id(revision_id)["status"] == "COMMITTED"
    assert control.checkpoint("takeover-replay") == event_id
    assert ledger.verify_audit_chain() is True
