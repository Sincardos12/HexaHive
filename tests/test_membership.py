import hashlib
import sqlite3

import pytest

from hexahive.membership import GENESIS_HASH, MembershipError, MembershipLedger
from hexahive.coordination import LeaderRecord, SQLiteCoordinationAdapter
from hexahive.destination_store import DestinationFenceStore
from hexahive.dispatcher import FencedCommandDispatcher
from hexahive.fencing import CoordinatorFenceStore, StaleEpochError
from hexahive.multi_destination import MultiDestinationFenceBarrier


def ledger(tmp_path):
    return MembershipLedger(str(tmp_path / "membership.db"))


def test_revision_requires_exact_fencing_set_before_commit(tmp_path):
    store = ledger(tmp_path)
    proposed = store.propose(
        "rev-a", coordinator_epoch=1,
        active_destinations=["a", "b"], fencing_destinations=["a", "b", "retiring-c"],
        actor="operator", reason="add b and drain c",
    )
    assert proposed["revision"] == 1
    assert proposed["status"] == "PREPARING"
    with pytest.raises(MembershipError, match="all and only"):
        store.mark_ready("rev-a", installed_fencing_destinations=["a", "b"])
    with pytest.raises(MembershipError, match="cannot commit"):
        store.commit("rev-a", actor="operator")

    ready = store.mark_ready(
        "rev-a", installed_fencing_destinations=["a", "b", "retiring-c"]
    )
    assert ready["status"] == "READY"
    committed = store.commit("rev-a", actor="guardian-review")
    assert committed["status"] == "COMMITTED"
    assert store.current()["active_destinations"] == ["a", "b"]
    assert store.current()["fencing_destinations"] == ["a", "b", "retiring-c"]
    assert store.verify_audit_chain()


def test_addition_requires_new_destination_in_fencing_and_active_sets(tmp_path):
    store = ledger(tmp_path)
    store.propose(
        "bootstrap", coordinator_epoch=1, active_destinations=["a"],
        fencing_destinations=["a"], actor="system", reason="bootstrap",
    )
    store.mark_ready("bootstrap", installed_fencing_destinations=["a"])
    store.commit("bootstrap", actor="system")

    store.propose(
        "add-b", coordinator_epoch=2, active_destinations=["a", "b"],
        fencing_destinations=["a", "b"], actor="operator", reason="admit b",
    )
    with pytest.raises(MembershipError):
        store.mark_ready("add-b", installed_fencing_destinations=["a"])
    store.mark_ready("add-b", installed_fencing_destinations=["a", "b"])
    assert store.commit("add-b", actor="reviewer")["revision"] == 2
    assert store.current()["previous_hash"] == store.get_revision(1)["revision_hash"]


def test_retiring_destination_remains_fencing_participant_until_later_revision(tmp_path):
    store = ledger(tmp_path)
    store.propose(
        "bootstrap", coordinator_epoch=1, active_destinations=["a", "b"],
        fencing_destinations=["a", "b"], actor="system", reason="bootstrap",
    )
    store.mark_ready("bootstrap", installed_fencing_destinations=["a", "b"])
    store.commit("bootstrap", actor="system")

    store.propose(
        "drain-b", coordinator_epoch=2, active_destinations=["a"],
        fencing_destinations=["a", "b"], actor="operator", reason="stop new routing to b; drain",
    )
    assert store.get_revision(2)["active_destinations"] == ["a"]
    assert store.get_revision(2)["fencing_destinations"] == ["a", "b"]
    store.mark_ready("drain-b", installed_fencing_destinations=["a", "b"])
    store.commit("drain-b", actor="reviewer")

    store.propose(
        "remove-b-after-drain", coordinator_epoch=3, active_destinations=["a"],
        fencing_destinations=["a"], actor="operator", reason="b drained and isolated",
    )
    store.mark_ready("remove-b-after-drain", installed_fencing_destinations=["a"])
    store.commit("remove-b-after-drain", actor="reviewer")
    assert store.current()["fencing_destinations"] == ["a"]


def test_only_one_pending_revision_and_revision_ids_are_unique(tmp_path):
    store = ledger(tmp_path)
    store.propose(
        "same-id", coordinator_epoch=1, active_destinations=["a"],
        fencing_destinations=["a"], actor="operator", reason="first",
    )
    with pytest.raises(MembershipError, match="pending"):
        store.propose(
            "second", coordinator_epoch=2, active_destinations=["a"],
            fencing_destinations=["a"], actor="operator", reason="second",
        )
    store.abort("same-id", actor="operator", reason="cancel")
    with pytest.raises(MembershipError, match="revision ID already exists"):
        store.propose(
            "same-id", coordinator_epoch=2, active_destinations=["a"],
            fencing_destinations=["a"], actor="operator", reason="reused id",
        )
    store.propose(
        "next-id", coordinator_epoch=2, active_destinations=["a"],
        fencing_destinations=["a"], actor="operator", reason="new proposal",
    )
    assert store.get_revision(2)["revision_id"] == "next-id"


@pytest.mark.parametrize(
    "active,fencing",
    [
        (["a", "a"], ["a"]),
        (["b"], ["a"]),
        ([], ["a"]),
    ],
)
def test_invalid_destination_manifests_are_rejected(tmp_path, active, fencing):
    with pytest.raises(ValueError):
        ledger(tmp_path).propose(
            "bad", coordinator_epoch=1, active_destinations=active,
            fencing_destinations=fencing, actor="operator", reason="invalid",
        )


def test_aborted_revision_remains_audited_and_revision_sequence_advances(tmp_path):
    store = ledger(tmp_path)
    store.propose(
        "aborted", coordinator_epoch=1, active_destinations=["a"],
        fencing_destinations=["a"], actor="operator", reason="test",
    )
    store.abort("aborted", actor="operator", reason="cancel")
    store.propose(
        "next", coordinator_epoch=2, active_destinations=["a"],
        fencing_destinations=["a"], actor="operator", reason="new proposal",
    )
    assert store.get_revision(2)["revision_id"] == "next"


def test_audit_is_append_only_and_hash_chain_verifies(tmp_path):
    store = ledger(tmp_path)
    store.propose(
        "rev", coordinator_epoch=1, active_destinations=["a"],
        fencing_destinations=["a"], actor="operator", reason="bootstrap",
    )
    store.mark_ready("rev", installed_fencing_destinations=["a"])
    store.commit("rev", actor="reviewer")
    events = store.audit_events()
    assert [event["event_type"] for event in events] == ["PROPOSED", "READY", "COMMITTED"]
    assert events[0]["previous_event_hash"] == GENESIS_HASH
    assert store.verify_audit_chain()

    with sqlite3.connect(store.database_path) as conn:
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("UPDATE membership_audit SET event_type='TAMPERED' WHERE event_id=1")
        with pytest.raises(sqlite3.IntegrityError, match="append-only"):
            conn.execute("DELETE FROM membership_audit WHERE event_id=1")


def test_revision_and_audit_survive_restart(tmp_path):
    path = str(tmp_path / "membership.db")
    first = MembershipLedger(path)
    first.propose(
        "rev", coordinator_epoch=8, active_destinations=["x"],
        fencing_destinations=["x", "retiring-y"], actor="operator", reason="restart test",
    )
    first.mark_ready("rev", installed_fencing_destinations=["x", "retiring-y"])

    restarted = MembershipLedger(path)
    assert restarted.get_revision(1)["status"] == "READY"
    assert restarted.verify_audit_chain()
    assert restarted.commit("rev", actor="reviewer")["status"] == "COMMITTED"


def test_revision_idempotent_ready_retry_requires_same_evidence(tmp_path):
    store = ledger(tmp_path)
    store.propose(
        "rev", coordinator_epoch=1, active_destinations=["a"],
        fencing_destinations=["a"], actor="operator", reason="test",
    )
    store.mark_ready("rev", installed_fencing_destinations=["a"])
    assert store.mark_ready("rev", installed_fencing_destinations=["a"])["status"] == "READY"
    with pytest.raises(MembershipError, match="differs"):
        store.mark_ready("rev", installed_fencing_destinations=["a", "b"])



def test_ready_is_derived_from_actual_destination_barrier(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    b = DestinationFenceStore(str(tmp_path / "b.db"))
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), {"a": a, "b": b}
    )
    leader = LeaderRecord("default", "coord-a", 21)
    store = ledger(tmp_path)
    store.propose(
        "barrier-backed", coordinator_epoch=21,
        active_destinations=["a", "b"], fencing_destinations=["a", "b"],
        actor="operator", reason="bind readiness to barrier",
    )
    with pytest.raises(MembershipError, match="not complete"):
        store.mark_ready_from_barrier("barrier-backed", barrier, leader)

    assert barrier.install(leader) == ("a", "b")
    ready = store.mark_ready_from_barrier("barrier-backed", barrier, leader)
    assert ready["status"] == "READY"
    assert store.commit("barrier-backed", actor="reviewer")["status"] == "COMMITTED"


def test_barrier_backed_readiness_rejects_manifest_mismatch(tmp_path):
    a = DestinationFenceStore(str(tmp_path / "a.db"))
    b = DestinationFenceStore(str(tmp_path / "b.db"))
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), {"a": a, "b": b}
    )
    leader = LeaderRecord("default", "coord-a", 22)
    barrier.install(leader)
    store = ledger(tmp_path)
    store.propose(
        "mismatch", coordinator_epoch=22,
        active_destinations=["a"], fencing_destinations=["a"],
        actor="operator", reason="incorrect manifest should fail",
    )
    with pytest.raises(MembershipError, match="destination set differs"):
        store.mark_ready_from_barrier("mismatch", barrier, leader)



def test_old_ready_membership_revision_cannot_commit_after_new_epoch(tmp_path):
    destination = DestinationFenceStore(str(tmp_path / "dest.db"))
    journal = str(tmp_path / "barrier.db")
    old_leader = LeaderRecord("default", "coord-old", 51)
    new_leader = LeaderRecord("default", "coord-new", 52)
    old_barrier = MultiDestinationFenceBarrier(journal, {"dest": destination})
    assert old_barrier.install(old_leader) == ("dest",)

    store = ledger(tmp_path)
    store.propose(
        "old-epoch", coordinator_epoch=51, active_destinations=["dest"],
        fencing_destinations=["dest"], actor="operator", reason="old epoch attempt",
    )
    assert store.mark_ready_from_barrier("old-epoch", old_barrier, old_leader)["status"] == "READY"

    new_barrier = MultiDestinationFenceBarrier(journal, {"dest": destination})
    assert new_barrier.install(new_leader) == ("dest",)
    with pytest.raises(MembershipError, match="not complete"):
        store.commit_from_barrier(
            "old-epoch", actor="reviewer", barrier=old_barrier, leader=old_leader
        )




def test_membership_commit_is_ordered_by_fenced_command_journal(tmp_path):
    control = CoordinatorFenceStore(str(tmp_path / "control.db"))
    dispatcher = FencedCommandDispatcher(SQLiteCoordinationAdapter(control), control)
    leader = dispatcher.acquire("coord-a")
    destination = DestinationFenceStore(str(tmp_path / "dest.db"))
    barrier = MultiDestinationFenceBarrier(str(tmp_path / "barrier.db"), {"dest": destination})
    barrier.install(leader)

    store = ledger(tmp_path)
    store.propose(
        "commit-through-log", coordinator_epoch=leader.epoch,
        active_destinations=["dest"], fencing_destinations=["dest"],
        actor="operator", reason="authoritative membership commit",
    )
    store.mark_ready_from_barrier("commit-through-log", barrier, leader)

    committed = store.commit_via_dispatcher(
        "commit-through-log", actor="reviewer", dispatcher=dispatcher,
        barrier=barrier, leader=leader,
    )
    assert committed["status"] == "COMMITTED"
    command = control.commands()[0]
    assert command["command_id"].startswith("membership-commit-")
    assert command["payload"]["type"] == "MEMBERSHIP_COMMIT"
    assert command["payload"]["revision_hash"] == committed["revision_hash"]
    committed_event = store.audit_events()[-1]
    assert committed_event["event_type"] == "COMMITTED"
    assert committed_event["event"]["details"]["command_event_id"] == command["event_id"]


def test_stale_coordinator_cannot_commit_membership_after_leadership_takeover(tmp_path):
    control = CoordinatorFenceStore(str(tmp_path / "control.db"))
    dispatcher = FencedCommandDispatcher(SQLiteCoordinationAdapter(control), control)
    old_leader = dispatcher.acquire("coord-old")
    destination = DestinationFenceStore(str(tmp_path / "dest.db"))
    barrier = MultiDestinationFenceBarrier(str(tmp_path / "barrier.db"), {"dest": destination})
    barrier.install(old_leader)

    store = ledger(tmp_path)
    store.propose(
        "stale-membership-commit", coordinator_epoch=old_leader.epoch,
        active_destinations=["dest"], fencing_destinations=["dest"],
        actor="operator", reason="must be fenced by command journal",
    )
    store.mark_ready_from_barrier("stale-membership-commit", barrier, old_leader)

    # Leadership changes, but the new destination barrier has not yet been
    # installed. The old destination view alone is insufficient authority:
    # the coordinator command journal must reject the stale epoch atomically.
    dispatcher.acquire("coord-new")
    with pytest.raises(StaleEpochError):
        store.commit_via_dispatcher(
            "stale-membership-commit", actor="reviewer", dispatcher=dispatcher,
            barrier=barrier, leader=old_leader,
        )
    assert store.get_revision_by_id("stale-membership-commit")["status"] == "READY"
    assert control.commands() == []



def test_membership_commit_retry_projects_existing_command_after_crash(tmp_path):
    control = CoordinatorFenceStore(str(tmp_path / "control.db"))
    dispatcher = FencedCommandDispatcher(SQLiteCoordinationAdapter(control), control)
    leader = dispatcher.acquire("coord-a")
    destination = DestinationFenceStore(str(tmp_path / "dest.db"))
    barrier = MultiDestinationFenceBarrier(str(tmp_path / "barrier.db"), {"dest": destination})
    barrier.install(leader)

    store = ledger(tmp_path)
    revision = store.propose(
        "crash-window", coordinator_epoch=leader.epoch,
        active_destinations=["dest"], fencing_destinations=["dest"],
        actor="operator", reason="simulate crash after command append",
    )
    store.mark_ready_from_barrier("crash-window", barrier, leader)

    # Simulate the process stopping after the authoritative command append,
    # but before it can update the local membership projection.
    digest = hashlib.sha256(b"default:crash-window").hexdigest()
    command_id = f"membership-commit-{digest}"
    payload = {
        "type": "MEMBERSHIP_COMMIT",
        "group_id": "default",
        "revision": revision["revision"],
        "revision_id": "crash-window",
        "revision_hash": revision["revision_hash"],
        "coordinator_epoch": leader.epoch,
        "active_destinations": ["dest"],
        "fencing_destinations": ["dest"],
        "actor": "reviewer",
    }
    first_event_id = dispatcher.dispatch(leader, command_id, payload)
    assert store.get_revision_by_id("crash-window")["status"] == "READY"

    # Restart/retry: the deterministic command ID returns the existing event;
    # then the local audit projection can be completed.
    committed = store.commit_via_dispatcher(
        "crash-window", actor="reviewer", dispatcher=dispatcher,
        barrier=barrier, leader=leader,
    )
    assert committed["status"] == "COMMITTED"
    assert len(control.commands()) == 1
    assert control.commands()[0]["event_id"] == first_event_id
    assert store.audit_events()[-1]["event"]["details"]["command_event_id"] == first_event_id
