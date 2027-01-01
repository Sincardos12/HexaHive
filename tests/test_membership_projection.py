import hashlib

import pytest

from hexahive.coordination import LeaderRecord, SQLiteCoordinationAdapter
from hexahive.destination_store import DestinationFenceStore
from hexahive.dispatcher import FencedCommandDispatcher
from hexahive.fencing import CoordinatorFenceStore
from hexahive.membership import MembershipError, MembershipLedger
from hexahive.membership_projection import MembershipProjectionConsumer
from hexahive.multi_destination import MultiDestinationFenceBarrier


def prepared_membership(tmp_path, revision_id="replay-me"):
    control = CoordinatorFenceStore(str(tmp_path / "control.db"))
    dispatcher = FencedCommandDispatcher(SQLiteCoordinationAdapter(control))
    leader = dispatcher.acquire("coord-a")
    destination = DestinationFenceStore(str(tmp_path / "destination.db"))
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), {"dest": destination}
    )
    barrier.install(leader)
    ledger = MembershipLedger(str(tmp_path / "membership.db"))
    revision = ledger.propose(
        revision_id, coordinator_epoch=leader.epoch,
        active_destinations=["dest"], fencing_destinations=["dest"],
        actor="operator", reason="projection replay test",
    )
    ledger.mark_ready_from_barrier(revision_id, barrier, leader)
    digest = hashlib.sha256(f"default:{revision_id}".encode()).hexdigest()
    command_id = f"membership-commit-{digest}"
    payload = {
        "type": "MEMBERSHIP_COMMIT", "group_id": "default",
        "revision": revision["revision"], "revision_id": revision_id,
        "revision_hash": revision["revision_hash"],
        "coordinator_epoch": leader.epoch,
        "active_destinations": ["dest"], "fencing_destinations": ["dest"],
        "actor": "reviewer",
    }
    event_id = dispatcher.dispatch(leader, command_id, payload)
    event = control.commands()[0]
    assert event["event_id"] == event_id
    return control, ledger, event


def test_projection_consumer_recovers_command_appended_before_projection(tmp_path):
    control, ledger, event = prepared_membership(tmp_path)
    assert ledger.get_revision_by_id("replay-me")["status"] == "READY"

    consumer = MembershipProjectionConsumer(control, ledger, "membership-projection")
    assert consumer.run_once() == 1
    assert ledger.get_revision_by_id("replay-me")["status"] == "COMMITTED"
    committed = [item for item in ledger.audit_events() if item["event_type"] == "COMMITTED"]
    assert len(committed) == 1
    assert committed[0]["event"]["details"]["command_event_id"] == event["event_id"]
    assert control.checkpoint("membership-projection") == event["event_id"]


def test_projection_is_idempotent_for_same_event(tmp_path):
    control, ledger, event = prepared_membership(tmp_path)
    first = ledger.apply_commit_event(event)
    second = ledger.apply_commit_event(event)
    assert first["status"] == second["status"] == "COMMITTED"
    assert len([e for e in ledger.audit_events() if e["event_type"] == "COMMITTED"]) == 1


def test_invalid_membership_event_is_not_checkpointed(tmp_path):
    control, ledger, event = prepared_membership(tmp_path)
    bad = dict(event)
    bad_payload = dict(event["payload"])
    bad_payload["revision_hash"] = "f" * 64
    bad["payload"] = bad_payload
    # A bad event in the journal blocks this consumer rather than advancing
    # past it; an operator must repair/quarantine the source event.
    original = control.commands
    control.commands = lambda *args, **kwargs: [bad]
    consumer = MembershipProjectionConsumer(control, ledger, "strict-projection")
    with pytest.raises(MembershipError, match="does not match"):
        consumer.run_once()
    assert control.checkpoint("strict-projection") == 0
    control.commands = original


def test_consumer_ignores_unrelated_commands_and_checkpoints_them(tmp_path):
    control, ledger, event = prepared_membership(tmp_path)
    # A normal non-membership command is allowed to share the ordered journal.
    control.append_command(
        event["coordinator_id"], event["epoch"], "unrelated-command",
        {"type": "HEALTH_MARKER"}, group_id="default",
    )
    consumer = MembershipProjectionConsumer(control, ledger, "projection", batch_size=10)
    assert consumer.run_once() == 2
    assert ledger.get_revision_by_id("replay-me")["status"] == "COMMITTED"
    assert control.checkpoint("projection") == control.commands()[-1]["event_id"]


def test_projection_consumer_resumes_after_restart_and_respects_page_limit(tmp_path):
    control, ledger, event = prepared_membership(tmp_path)
    control.append_command(
        event["coordinator_id"], event["epoch"], "after-membership",
        {"type": "HEALTH_MARKER"}, group_id="default",
    )

    first_process = MembershipProjectionConsumer(
        control, ledger, "restartable-projection", batch_size=1
    )
    assert first_process.run_once() == 1
    assert control.checkpoint("restartable-projection") == event["event_id"]
    assert ledger.get_revision_by_id("replay-me")["status"] == "COMMITTED"

    # A new consumer instance with the same durable identity resumes after
    # the last acknowledged event; it does not replay the committed event.
    restarted_process = MembershipProjectionConsumer(
        control, ledger, "restartable-projection", batch_size=1
    )
    assert restarted_process.run_once() == 1
    assert control.checkpoint("restartable-projection") == event["event_id"] + 1
    assert restarted_process.run_once() == 0
    assert len([
        item for item in ledger.audit_events()
        if item["event_type"] == "COMMITTED"
    ]) == 1



def test_two_membership_ledger_instances_read_shared_revision_state(tmp_path):
    path = str(tmp_path / "shared-membership.db")
    ledger_a = MembershipLedger(path, group_id="shared-group")
    ledger_b = MembershipLedger(path, group_id="shared-group")

    created = ledger_b.propose(
        "shared-revision-1",
        coordinator_epoch=4,
        active_destinations=["destination-a"],
        fencing_destinations=["destination-a", "destination-b"],
        actor="governance-test",
        reason="two-instance durable read regression",
    )

    # A separate, already-open ledger instance must read durable state rather
    # than relying on a process-local revision cache.
    observed = ledger_a.get_revision_by_id("shared-revision-1")
    assert observed["revision"] == created["revision"]
    assert observed["revision_hash"] == created["revision_hash"]
    assert observed["status"] == "PREPARING"
    assert observed["active_destinations"] == ["destination-a"]
    assert observed["fencing_destinations"] == ["destination-a", "destination-b"]
    assert ledger_a.current() is None

    # Restarting another instance must preserve the same revision and status.
    restarted = MembershipLedger(path, group_id="shared-group")
    recovered = restarted.get_revision_by_id("shared-revision-1")
    assert recovered["revision"] == observed["revision"]
    assert recovered["revision_hash"] == observed["revision_hash"]
    assert recovered["status"] == "PREPARING"
    assert restarted.verify_audit_chain()



def test_projection_consumer_commits_across_two_ledger_instances_and_restart(tmp_path):
    control, ledger_a, event = prepared_membership(tmp_path, revision_id="shared-projection")
    ledger_b = MembershipLedger(str(tmp_path / "membership.db"), group_id="default")

    first_consumer = MembershipProjectionConsumer(
        control, ledger_b, "shared-ledger-projection", batch_size=1
    )
    assert first_consumer.run_once() == 1

    # The independently opened ledger sees the durable projection and audit.
    observed = ledger_a.get_revision_by_id("shared-projection")
    assert observed["status"] == "COMMITTED"
    assert ledger_a.current()["revision_id"] == "shared-projection"
    committed = [
        item for item in ledger_a.audit_events()
        if item["event_type"] == "COMMITTED"
    ]
    assert len(committed) == 1
    assert committed[0]["event"]["details"]["command_event_id"] == event["event_id"]
    assert ledger_a.verify_audit_chain()

    # A restarted consumer with the same durable identity resumes from its
    # checkpoint, without applying a second COMMITTED event.
    restarted_consumer = MembershipProjectionConsumer(
        control, ledger_a, "shared-ledger-projection", batch_size=1
    )
    assert restarted_consumer.run_once() == 0
    assert control.checkpoint("shared-ledger-projection") == event["event_id"]
    assert len([
        item for item in ledger_a.audit_events()
        if item["event_type"] == "COMMITTED"
    ]) == 1
    assert ledger_a.verify_audit_chain()
