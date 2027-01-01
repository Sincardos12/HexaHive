"""Three-member etcd quorum, leader failover, and recovery integration tests."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import socket
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import time
import threading
import tempfile
import uuid

import pytest

from hexahive.etcd_coordination import EtcdCoordinationAdapter
from hexahive.dispatcher import FencedCommandDispatcher
from hexahive.consumer import CoordinationCommandConsumer
from hexahive.destination_store import DestinationFenceStore
from hexahive.etcd_destination_store import EtcdDestinationFenceStore
from hexahive.membership import MembershipLedger
from hexahive.multi_destination import BarrierIncomplete, MultiDestinationFenceBarrier
from hexahive.fencing import CommandConflictError, EpochConflictError, StaleEpochError
from hexahive.coordination import CoordinationAdapter, CoordinationUnavailable
from hexahive.backup_manifest import BackupManifest, BackupPolicy, verify_generation
from hexahive.backup_store import BackupGenerationStore
from hexahive.etcd_snapshot_backup import (
    EtcdSnapshotBackup,
    EtcdSnapshotConfig,
    SnapshotCaptureError,
    SnapshotCredentials,
)
from hexahive.backup_audit import BackupAuditLog
from hexahive.backup_runner import BackupRunCoordinator
from hexahive.backup_schedule import BackupSchedule
from hexahive.backup_service import EtcdBackupService
from hexahive.backup_restore import EtcdSnapshotRestore, SnapshotRestoreConfig
from hexahive.restore_supervisor import EtcdRestoreProcessSupervisor, EtcdV3RestoreProbe, RestoreProcessConfig, RestoreSupervisorError
from hexahive.recovery_metrics import RecoveryMarker, measure_recovery
from hexahive.object_storage import RemoteBackupRepository, S3ObjectStore

requests = pytest.importorskip("requests", reason="install requirements-etcd-pilot.txt for live etcd tests")
etcd_auth = pytest.importorskip("hexahive.etcd_auth", reason="install requirements-etcd-pilot.txt for live etcd tests")
EtcdJWTSession = etcd_auth.EtcdJWTSession
etcd3gw_client = pytest.importorskip("etcd3gw.client", reason="install requirements-etcd-pilot.txt for live etcd tests")
etcd3gw_exceptions = pytest.importorskip("etcd3gw.exceptions", reason="install requirements-etcd-pilot.txt for live etcd tests")
Etcd3Client = etcd3gw_client.Etcd3Client
Etcd3Exception = etcd3gw_exceptions.Etcd3Exception


@pytest.fixture(scope="module")
def cluster_config():
    names = os.environ.get("ETCD_PILOT_CONTAINERS", "").split(",")
    ports = os.environ.get("ETCD_PILOT_NODE_PORTS", "").split(",")
    if len(names) != 3 or len(ports) != 3 or not all(names) or not all(ports):
        pytest.skip("three-member cluster environment is only configured by the cluster pilot workflow")

    endpoint = os.environ["ETCD_PILOT_ENDPOINT"]
    ca = os.environ["ETCD_PILOT_CA"]
    cert = os.environ["ETCD_PILOT_CLIENT_CERT"]
    key = os.environ["ETCD_PILOT_CLIENT_KEY"]

    def token_for(user: str, password: str) -> str:
        response = requests.post(
            endpoint + "/v3/auth/authenticate",
            json={"name": user, "password": password},
            verify=ca,
            cert=(cert, key),
            timeout=5,
        )
        response.raise_for_status()
        return response.json()["token"]

    return {
        "endpoint": endpoint,
        "ca": ca,
        "cert": cert,
        "key": key,
        "app_token": token_for(os.environ["ETCD_PILOT_USER"], os.environ["ETCD_PILOT_PASSWORD"]),
        "root_token": token_for(os.environ["ETCD_PILOT_ROOT_USER"], os.environ["ETCD_PILOT_ROOT_PASSWORD"]),
        "ports": [int(port) for port in ports],
        "containers": names,
    }


def _client(config, *, root: bool = False, port: int | None = None, timeout: int = 5):
    session = requests.Session()
    if port is None:
        session.verify = config["ca"]
        session.cert = (config["cert"], config["key"])
        session.headers["Authorization"] = config["root_token" if root else "app_token"]
        return Etcd3Client(
            host="127.0.0.1",
            port=2379,
            protocol="https",
            api_path="/v3/",
            timeout=timeout,
            session=session,
        )

    # Direct node status checks are confined to loopback in this disposable CI
    # environment. External application traffic always goes through mTLS proxy.
    session.headers["Authorization"] = config["root_token"]
    return Etcd3Client(
        host="127.0.0.1",
        port=port,
        protocol="http",
        api_path="/v3/",
        timeout=timeout,
        session=session,
    )


def _docker(*args: str) -> str:
    result = subprocess.run(
        ["docker", *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )
    return result.stdout.strip()


def _statuses(config, ports=None):
    selected = ports if ports is not None else config["ports"]
    result = []
    for port in selected:
        status = _client(config, root=True, port=port, timeout=2).status()
        result.append({
            "port": port,
            "member_id": str(status["header"]["member_id"]),
            "leader_id": str(status.get("leader", "0")),
        })
    return result


def _wait_for_consistent_leader(config, ports, *, different_from=None, timeout=30):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            statuses = _statuses(config, ports)
            leaders = {item["leader_id"] for item in statuses}
            if len(leaders) == 1:
                leader_id = next(iter(leaders))
                if leader_id not in {"", "0"} and leader_id != different_from:
                    return statuses, leader_id
        except Exception as exc:  # transient election / unavailable member
            last_error = exc
        time.sleep(1)
    raise AssertionError(f"cluster did not converge to a leader; last_error={last_error!r}")


def _wait_for_app_write(config, key: bytes, value: bytes, timeout=30):
    deadline = time.monotonic() + timeout
    last_error = None
    client = _client(config, timeout=3)
    while time.monotonic() < deadline:
        try:
            client.put(key, value)
            if client.get(key) == [value]:
                return
        except Exception as exc:
            last_error = exc
        time.sleep(1)
    raise AssertionError(f"cluster did not accept/read a committed write; last_error={last_error!r}")


def test_cluster_has_three_members_and_one_consistent_leader(cluster_config):
    statuses, leader_id = _wait_for_consistent_leader(cluster_config, cluster_config["ports"])
    assert len(statuses) == 3
    assert len({item["member_id"] for item in statuses}) == 3
    assert all(item["leader_id"] == leader_id for item in statuses)
    assert len(_client(cluster_config, root=True).members()) == 3


def test_stopping_leader_elects_new_leader_and_majority_keeps_writing(cluster_config):
    statuses, old_leader_id = _wait_for_consistent_leader(cluster_config, cluster_config["ports"])
    leader_port = next(item["port"] for item in statuses if item["member_id"] == old_leader_id)
    leader_index = cluster_config["ports"].index(leader_port)
    leader_container = cluster_config["containers"][leader_index]
    remaining_ports = [port for port in cluster_config["ports"] if port != leader_port]

    _docker("stop", leader_container)
    try:
        _, new_leader_id = _wait_for_consistent_leader(
            cluster_config, remaining_ports, different_from=old_leader_id
        )
        assert new_leader_id != old_leader_id
        key = f"/hexahive/cluster-failover/{uuid.uuid4().hex}".encode()
        _wait_for_app_write(cluster_config, key, b"committed-after-leader-stop")
    finally:
        _docker("start", leader_container)

    _wait_for_consistent_leader(cluster_config, cluster_config["ports"])
    assert _client(cluster_config).get(key) == [b"committed-after-leader-stop"]


def test_cluster_fails_closed_without_quorum_and_recovers(cluster_config):
    containers = cluster_config["containers"]
    stopped = containers[:2]
    key = f"/hexahive/no-quorum/{uuid.uuid4().hex}".encode()
    client = _client(cluster_config, timeout=3)

    try:
        for name in stopped:
            _docker("stop", name)
        time.sleep(2)

        with pytest.raises((Etcd3Exception, requests.exceptions.RequestException)):
            client.put(key, b"must-not-commit-without-majority")
    finally:
        for name in stopped:
            _docker("start", name)

    _wait_for_consistent_leader(cluster_config, cluster_config["ports"], timeout=45)
    assert client.get(key) == []
    recovery_key = f"/hexahive/recovery/{uuid.uuid4().hex}".encode()
    _wait_for_app_write(cluster_config, recovery_key, b"cluster-recovered")


def test_live_etcd_adapter_claims_renews_and_appends_atomically(cluster_config):
    group_id = f"adapter-{uuid.uuid4().hex}"
    adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=10)
    assert isinstance(adapter, CoordinationAdapter)
    dispatcher = FencedCommandDispatcher(adapter, group_id=group_id)
    assert adapter.read_leader(group_id).epoch == 0

    leader = dispatcher.acquire("hexahive-coord-a")
    assert leader.lease_id is not None
    assert adapter.read_leader(group_id) == leader
    adapter.assert_leader(leader)
    dispatcher.renew(leader)

    event_id = dispatcher.dispatch(leader, "command-1", {"value": 7})
    assert event_id > 0
    assert dispatcher.dispatch(leader, "command-1", {"value": 7}) == event_id
    with pytest.raises(CommandConflictError):
        dispatcher.dispatch(leader, "command-1", {"value": 8})

    # Read the durable command journal after leadership has been released.
    events = adapter.read_commands(group_id, after_event_id=0, limit=10)
    assert [event["command_id"] for event in events] == ["command-1"]
    assert events[0]["event_id"] == event_id

    handled = []
    consumer = CoordinationCommandConsumer(
        adapter, "projection-worker", handled.append, group_id=group_id
    )
    assert consumer.run_once() == 1
    assert handled[0]["command_id"] == "command-1"
    assert adapter.read_checkpoint("projection-worker", group_id) == event_id
    assert consumer.run_once() == 0

    adapter.revoke_leadership(leader)
    assert adapter.read_leader(group_id).coordinator_id is None
    assert adapter.read_leader(group_id).epoch == 1


def test_live_etcd_adapter_rejects_stale_epoch_after_lease_revoke(cluster_config):
    group_id = f"stale-{uuid.uuid4().hex}"
    adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=10)
    old = adapter.acquire_leadership("old-coordinator", expected_epoch=0, group_id=group_id)
    adapter.revoke_leadership(old)
    new = adapter.acquire_leadership("new-coordinator", expected_epoch=1, group_id=group_id)

    with pytest.raises(StaleEpochError):
        adapter.append_if_leader(old, "old-command", {"must": "be-rejected"})
    assert adapter.append_if_leader(new, "new-command", {"accepted": True}) > 0



def test_live_etcd_lease_expiry_takeover_fences_resumed_old_coordinator(cluster_config):
    """An unrenewed coordinator lease expires; resumed old process cannot append."""
    group_id = f"crash-takeover-{uuid.uuid4().hex}"
    old_adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=5)
    old_leader = old_adapter.acquire_leadership(
        "coordinator-before-crash", expected_epoch=0, group_id=group_id
    )

    # Simulate abrupt process death: do not call revoke or renew. A separate
    # adapter instance represents the replacement process after lease expiry.
    deadline = time.monotonic() + 25
    inactive = None
    last_error = None
    while time.monotonic() < deadline:
        try:
            observed = old_adapter.read_leader(group_id)
            if observed.coordinator_id is None and observed.epoch == old_leader.epoch:
                inactive = observed
                break
        except Exception as exc:
            last_error = exc
        time.sleep(0.5)
    assert inactive is not None, (
        f"old coordinator lease did not expire; last_error={last_error!r}"
    )

    new_adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    new_leader = new_adapter.acquire_leadership(
        "replacement-coordinator", expected_epoch=old_leader.epoch, group_id=group_id
    )
    assert new_leader.epoch == old_leader.epoch + 1
    assert new_adapter.read_leader(group_id) == new_leader

    def stale_attempt(index):
        try:
            return old_adapter.append_if_leader(
                old_leader,
                f"stale-after-restart-{index}",
                {"origin": "old-process", "index": index},
            )
        except StaleEpochError:
            return "FENCED"

    def replacement_append(index):
        return new_adapter.append_if_leader(
            new_leader,
            f"replacement-command-{index}",
            {"origin": "replacement-process", "index": index},
        )

    # Race old in-memory credentials against the replacement's valid epoch.
    # No command from the old coordinator may enter the authoritative journal.
    with ThreadPoolExecutor(max_workers=12) as pool:
        stale_results = list(pool.map(stale_attempt, range(6)))
        new_revisions = list(pool.map(replacement_append, range(6)))

    assert stale_results == ["FENCED"] * 6
    assert len(set(new_revisions)) == 6
    journal = new_adapter.read_commands(group_id, after_event_id=0, limit=100)
    assert len(journal) == 6
    assert {event["command_id"] for event in journal} == {
        f"replacement-command-{index}" for index in range(6)
    }
    assert all(event["coordinator_id"] == new_leader.coordinator_id for event in journal)
    assert all(event["epoch"] == new_leader.epoch for event in journal)

    new_adapter.revoke_leadership(new_leader)


def test_live_etcd_adapter_serializes_concurrent_claims(cluster_config):
    group_id = f"race-{uuid.uuid4().hex}"
    start = __import__("threading").Barrier(5)

    def attempt(index):
        adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=10)
        start.wait(timeout=10)
        try:
            record = adapter.acquire_leadership(
                f"racing-coordinator-{index}",
                expected_epoch=0,
                group_id=group_id,
            )
            return adapter, record
        except EpochConflictError:
            return None

    with ThreadPoolExecutor(max_workers=5) as pool:
        results = list(pool.map(attempt, range(5)))
    winners = [item for item in results if item is not None]
    assert len(winners) == 1
    winner_adapter, winner_record = winners[0]
    assert winner_adapter.read_leader(group_id) == winner_record
    winner_adapter.revoke_leadership(winner_record)




def test_live_etcd_adapter_serializes_concurrent_dispatches_and_duplicate_retries(cluster_config):
    """Concurrent HexaUnit-style dispatchers must not duplicate command identities."""
    group_id = f"concurrent-dispatch-{uuid.uuid4().hex}"
    leader_adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    leader = leader_adapter.acquire_leadership(
        "concurrent-coordinator", expected_epoch=0, group_id=group_id
    )

    duplicate_id = "same-logical-command"
    duplicate_payload = {"transaction_hash": "a" * 64, "decision": "ACCEPT"}

    def append_duplicate(_):
        adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
        return adapter.append_if_leader(leader, duplicate_id, duplicate_payload)

    # All callers race to append one logical command. Every successful retry
    # must resolve to the same immutable etcd create revision.
    with ThreadPoolExecutor(max_workers=10) as pool:
        duplicate_revisions = list(pool.map(append_duplicate, range(10)))
    assert len(set(duplicate_revisions)) == 1

    command_ids = [f"hex unit command {index}" for index in range(12)]

    def append_unique(command_id):
        adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
        return adapter.append_if_leader(
            leader,
            command_id,
            {"transaction_index": int(command_id.rsplit(" ", 1)[1]), "decision": "ACCEPT"},
        )

    with ThreadPoolExecutor(max_workers=8) as pool:
        unique_revisions = list(pool.map(append_unique, command_ids))

    assert len(set(unique_revisions)) == len(command_ids)
    assert not (set(unique_revisions) & set(duplicate_revisions))

    with pytest.raises(CommandConflictError):
        leader_adapter.append_if_leader(
            leader, duplicate_id, {"transaction_hash": "b" * 64, "decision": "ACCEPT"}
        )

    journal = leader_adapter.read_commands(group_id, after_event_id=0, limit=100)
    assert len(journal) == 1 + len(command_ids)
    assert len({event["command_id"] for event in journal}) == len(journal)
    assert {event["command_id"] for event in journal} == {duplicate_id, *command_ids}
    assert all(event["coordinator_id"] == leader.coordinator_id for event in journal)
    assert all(event["epoch"] == leader.epoch for event in journal)

    leader_adapter.revoke_leadership(leader)


def test_jwt_session_refreshes_before_local_token_deadline(cluster_config):
    session = EtcdJWTSession(
        cluster_config["endpoint"],
        os.environ["ETCD_PILOT_USER"],
        os.environ["ETCD_PILOT_PASSWORD"],
        verify=cluster_config["ca"],
        cert=(cluster_config["cert"], cluster_config["key"]),
        token_ttl_seconds=1,
        refresh_margin_seconds=0.2,
    )
    client = Etcd3Client(
        host="127.0.0.1",
        port=2379,
        protocol="https",
        api_path="/v3/",
        timeout=5,
        session=session,
    )
    key = f"/hexahive/token-refresh/{uuid.uuid4().hex}".encode()
    client.put(key, b"before-refresh")
    assert session.refresh_count == 1

    time.sleep(0.9)
    assert client.get(key) == [b"before-refresh"]
    assert session.refresh_count == 2

    # Simulate a server-rejected cached token. The session must re-authenticate
    # once on HTTP 401 and retry the original request with the new JWT.
    session._token = "deliberately-invalid-stale-token"
    assert client.get(key) == [b"before-refresh"]
    assert session.refresh_count == 3
    session.clear_credentials()


def test_jwt_session_fails_closed_when_authentication_fails(cluster_config):
    session = EtcdJWTSession(
        cluster_config["endpoint"],
        os.environ["ETCD_PILOT_USER"],
        "deliberately-invalid-password",
        verify=cluster_config["ca"],
        cert=(cluster_config["cert"], cluster_config["key"]),
        token_ttl_seconds=60,
        refresh_margin_seconds=5,
    )
    client = Etcd3Client(
        host="127.0.0.1",
        port=2379,
        protocol="https",
        api_path="/v3/",
        timeout=5,
        session=session,
    )
    with pytest.raises(CoordinationUnavailable):
        client.get(b"/hexahive/token-refresh/should-not-be-requested")
    session.clear_credentials()


def test_live_etcd_membership_commit_and_projection_replay(cluster_config, tmp_path):
    group_id = f"membership-{uuid.uuid4().hex}"
    adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    dispatcher = FencedCommandDispatcher(adapter, group_id=group_id)
    leader = dispatcher.acquire("membership-coordinator")

    destinations = {
        "destination-a": DestinationFenceStore(str(tmp_path / "destination-a.db")),
        "destination-b": DestinationFenceStore(str(tmp_path / "destination-b.db")),
    }
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "barrier.db"), destinations, group_id=group_id
    )
    barrier.install(leader)
    ledger = MembershipLedger(str(tmp_path / "membership.db"), group_id=group_id)

    first_id = "membership-revision-1"
    first = ledger.propose(
        first_id,
        coordinator_epoch=leader.epoch,
        active_destinations=["destination-a", "destination-b"],
        fencing_destinations=["destination-a", "destination-b"],
        actor="operator",
        reason="initial live etcd membership commit",
    )
    ledger.mark_ready_from_barrier(first_id, barrier, leader)
    committed = ledger.commit_via_dispatcher(
        first_id,
        actor="guardian-review",
        dispatcher=dispatcher,
        barrier=barrier,
        leader=leader,
    )
    assert committed["status"] == "COMMITTED"
    assert committed["revision_hash"] == first["revision_hash"]

    # Simulate a process crash after the authoritative etcd command append but
    # before the local membership projection is updated.
    second_id = "membership-revision-2"
    second = ledger.propose(
        second_id,
        coordinator_epoch=leader.epoch,
        active_destinations=["destination-a"],
        fencing_destinations=["destination-a", "destination-b"],
        actor="operator",
        reason="drain destination-b while retaining its fencing role",
    )
    ledger.mark_ready_from_barrier(second_id, barrier, leader)
    digest = hashlib.sha256(f"{group_id}:{second_id}".encode("utf-8")).hexdigest()
    command_id = f"membership-commit-{digest}"
    payload = {
        "type": "MEMBERSHIP_COMMIT",
        "group_id": group_id,
        "revision": second["revision"],
        "revision_id": second_id,
        "revision_hash": second["revision_hash"],
        "coordinator_epoch": leader.epoch,
        "active_destinations": second["active_destinations"],
        "fencing_destinations": second["fencing_destinations"],
        "actor": "operator",
    }
    event_id = dispatcher.dispatch(leader, command_id, payload)
    assert ledger.get_revision_by_id(second_id)["status"] == "READY"

    consumer = CoordinationCommandConsumer(
        adapter,
        "membership-projection",
        ledger.apply_commit_event,
        group_id=group_id,
        batch_size=10,
    )
    assert consumer.run_once() == 2
    assert ledger.get_revision_by_id(second_id)["status"] == "COMMITTED"
    assert adapter.read_checkpoint("membership-projection", group_id) == event_id
    assert consumer.run_once() == 0



def test_live_etcd_takeover_blocks_stale_membership_commit(cluster_config, tmp_path):
    """An old READY membership revision cannot commit after etcd leadership moves."""
    group_id = f"membership-takeover-{uuid.uuid4().hex}"
    old_adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    old_dispatcher = FencedCommandDispatcher(old_adapter, group_id=group_id)
    old_leader = old_dispatcher.acquire("membership-coordinator-old")

    destinations = {
        "destination-a": DestinationFenceStore(str(tmp_path / "takeover-a.db")),
        "destination-b": DestinationFenceStore(str(tmp_path / "takeover-b.db")),
    }
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "takeover-barrier.db"), destinations, group_id=group_id
    )
    barrier.install(old_leader)
    ledger = MembershipLedger(str(tmp_path / "takeover-membership.db"), group_id=group_id)
    revision_id = "revision-held-by-old-coordinator"
    ledger.propose(
        revision_id,
        coordinator_epoch=old_leader.epoch,
        active_destinations=["destination-a", "destination-b"],
        fencing_destinations=["destination-a", "destination-b"],
        actor="operator",
        reason="verify stale coordinator cannot commit READY membership",
    )
    ledger.mark_ready_from_barrier(revision_id, barrier, old_leader)
    assert barrier.is_ready(old_leader)

    # Move the authoritative etcd leader epoch while the old local barrier
    # remains ready. The old coordinator must still be rejected at append.
    old_adapter.revoke_leadership(old_leader)
    new_adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    new_dispatcher = FencedCommandDispatcher(new_adapter, group_id=group_id)
    new_leader = new_adapter.acquire_leadership(
        "membership-coordinator-new", expected_epoch=old_leader.epoch, group_id=group_id
    )
    assert new_leader.epoch == old_leader.epoch + 1

    with pytest.raises(StaleEpochError):
        ledger.commit_via_dispatcher(
            revision_id,
            actor="stale-old-coordinator",
            dispatcher=old_dispatcher,
            barrier=barrier,
            leader=old_leader,
        )

    assert ledger.get_revision_by_id(revision_id)["status"] == "READY"
    assert new_adapter.read_commands(group_id, after_event_id=0, limit=20) == []
    accepted = new_dispatcher.dispatch(
        new_leader, "new-coordinator-health-check", {"epoch": new_leader.epoch}
    )
    assert accepted > 0
    journal = new_adapter.read_commands(group_id, after_event_id=0, limit=20)
    assert len(journal) == 1
    assert journal[0]["coordinator_id"] == new_leader.coordinator_id
    assert journal[0]["epoch"] == new_leader.epoch
    assert journal[0]["command_id"] == "new-coordinator-health-check"
    new_adapter.revoke_leadership(new_leader)




def test_live_etcd_concurrent_old_appends_are_linearized_before_or_fenced_by_takeover(cluster_config):
    """Concurrent old-epoch appends may precede revoke, but never follow new leadership."""
    group_id = f"takeover-race-{uuid.uuid4().hex}"
    owner = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    old_leader = owner.acquire_leadership(
        "coordinator-race-old", expected_epoch=0, group_id=group_id
    )
    worker_adapters = [
        EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
        for _ in range(12)
    ]
    start = threading.Barrier(len(worker_adapters) + 1)

    def old_append(index):
        start.wait(timeout=10)
        try:
            event_id = worker_adapters[index].append_if_leader(
                old_leader,
                f"racing-old-command-{index}",
                {"writer": index, "epoch": old_leader.epoch},
            )
            return ("COMMITTED", event_id)
        except StaleEpochError:
            return ("FENCED", None)

    with ThreadPoolExecutor(max_workers=len(worker_adapters)) as pool:
        futures = [pool.submit(old_append, index) for index in range(len(worker_adapters))]
        start.wait(timeout=10)
        # Revoke while all twelve writers are released from the same barrier.
        owner.revoke_leadership(old_leader)
        new_adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
        new_leader = new_adapter.acquire_leadership(
            "coordinator-race-new", expected_epoch=old_leader.epoch, group_id=group_id
        )
        outcomes = [future.result(timeout=15) for future in futures]

    assert all(status in {"COMMITTED", "FENCED"} for status, _ in outcomes)
    committed_old_ids = [event_id for status, event_id in outcomes if status == "COMMITTED"]
    assert len(committed_old_ids) + sum(status == "FENCED" for status, _ in outcomes) == 12

    new_event_id = new_adapter.append_if_leader(
        new_leader, "new-epoch-after-race", {"epoch": new_leader.epoch}
    )
    journal = new_adapter.read_commands(group_id, after_event_id=0, limit=100)
    assert len(journal) == len(committed_old_ids) + 1
    old_events = [event for event in journal if event["coordinator_id"] == old_leader.coordinator_id]
    assert len(old_events) == len(committed_old_ids)
    assert all(event["epoch"] == old_leader.epoch for event in old_events)
    assert all(event["event_id"] < new_event_id for event in old_events)
    assert journal[-1]["command_id"] == "new-epoch-after-race"
    assert journal[-1]["coordinator_id"] == new_leader.coordinator_id
    assert journal[-1]["epoch"] == new_leader.epoch
    new_adapter.revoke_leadership(new_leader)




def test_live_etcd_destinations_fence_writes_at_the_commit_boundary(cluster_config):
    """Destinations reject old writers immediately and require new barrier installation."""
    group_id = f"remote-destinations-{uuid.uuid4().hex}"
    authority = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    old_leader = authority.acquire_leadership(
        "destination-coordinator-old", expected_epoch=0, group_id=group_id
    )
    destinations = {
        name: EtcdDestinationFenceStore(
            _client(cluster_config), group_id=group_id, destination_id=name
        )
        for name in ("hexagon-store-a", "hexagon-store-b")
    }

    for destination in destinations.values():
        assert destination.current_fence() == {"epoch": 0, "coordinator_id": None}
        destination.install_epoch(old_leader.coordinator_id, old_leader.epoch)

    first_id = destinations["hexagon-store-a"].write(
        old_leader.coordinator_id, old_leader.epoch, "old-write-1", {"value": "before-takeover"}
    )
    assert first_id > 0
    assert destinations["hexagon-store-a"].write(
        old_leader.coordinator_id, old_leader.epoch, "old-write-1", {"value": "before-takeover"}
    ) == first_id
    with pytest.raises(CommandConflictError):
        destinations["hexagon-store-a"].write(
            old_leader.coordinator_id, old_leader.epoch, "old-write-1", {"value": "changed"}
        )

    authority.revoke_leadership(old_leader)
    new_leader = authority.acquire_leadership(
        "destination-coordinator-new", expected_epoch=old_leader.epoch, group_id=group_id
    )

    # Even before either destination receives the new barrier, its atomic
    # global-leader comparison blocks direct writes from the old coordinator.
    with pytest.raises(StaleEpochError):
        destinations["hexagon-store-a"].write(
            old_leader.coordinator_id, old_leader.epoch, "old-write-after-takeover", {"value": "reject"}
        )
    # New writes are also blocked until each destination installs the new epoch.
    with pytest.raises(StaleEpochError):
        destinations["hexagon-store-a"].write(
            new_leader.coordinator_id, new_leader.epoch, "new-write-before-barrier", {"value": "wait"}
        )

    destinations["hexagon-store-a"].install_epoch(
        new_leader.coordinator_id, new_leader.epoch
    )
    new_a = destinations["hexagon-store-a"].write(
        new_leader.coordinator_id, new_leader.epoch, "new-write-a", {"value": "after-barrier-a"}
    )
    assert new_a > first_id

    # A partially installed barrier is not enough to authorize writes elsewhere.
    with pytest.raises(StaleEpochError):
        destinations["hexagon-store-b"].write(
            new_leader.coordinator_id, new_leader.epoch, "new-write-before-b-barrier", {"value": "wait"}
        )
    destinations["hexagon-store-b"].install_epoch(
        new_leader.coordinator_id, new_leader.epoch
    )
    new_b = destinations["hexagon-store-b"].write(
        new_leader.coordinator_id, new_leader.epoch, "new-write-b", {"value": "after-barrier-b"}
    )
    assert new_b > 0

    for destination in destinations.values():
        with pytest.raises(StaleEpochError):
            destination.install_epoch(old_leader.coordinator_id, old_leader.epoch)
        with pytest.raises(StaleEpochError):
            destination.write(
                old_leader.coordinator_id, old_leader.epoch,
                f"late-old-{destination.destination_id}", {"must": "be-rejected"}
            )

    writes_a = destinations["hexagon-store-a"].writes()
    writes_b = destinations["hexagon-store-b"].writes()
    assert [item["command_id"] for item in writes_a] == ["old-write-1", "new-write-a"]
    assert [item["command_id"] for item in writes_b] == ["new-write-b"]
    assert all(item["epoch"] == new_leader.epoch for item in writes_a[1:] + writes_b)
    authority.revoke_leadership(new_leader)




def test_live_membership_barrier_orchestrates_etcd_destinations_end_to_end(cluster_config, tmp_path):
    """Run membership commit and coordinator takeover through real etcd destinations."""
    group_id = f"etcd-destination-barrier-{uuid.uuid4().hex}"
    adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    dispatcher = FencedCommandDispatcher(adapter, group_id=group_id)
    leader = adapter.acquire_leadership(
        "barrier-coordinator-one", expected_epoch=0, group_id=group_id
    )
    destinations = {
        name: EtcdDestinationFenceStore(
            _client(cluster_config), group_id=group_id, destination_id=name
        )
        for name in ("hexagon-a", "hexagon-b")
    }
    barrier = MultiDestinationFenceBarrier(
        str(tmp_path / "etcd-destination-barrier.db"), destinations, group_id=group_id
    )
    assert barrier.install(leader) == ("hexagon-a", "hexagon-b")
    assert barrier.is_ready(leader)

    ledger = MembershipLedger(
        str(tmp_path / "etcd-destination-membership.db"), group_id=group_id
    )
    revision = ledger.propose(
        "etcd-destination-revision-1",
        coordinator_epoch=leader.epoch,
        active_destinations=["hexagon-a", "hexagon-b"],
        fencing_destinations=["hexagon-a", "hexagon-b"],
        actor="operator",
        reason="activate etcd-backed destination stores",
    )
    ledger.mark_ready_from_barrier("etcd-destination-revision-1", barrier, leader)
    committed = ledger.commit_via_dispatcher(
        "etcd-destination-revision-1",
        actor="guardian-review",
        dispatcher=dispatcher,
        barrier=barrier,
        leader=leader,
    )
    assert committed["status"] == "COMMITTED"
    assert committed["revision_hash"] == revision["revision_hash"]

    for name, destination in destinations.items():
        destination.write(
            leader.coordinator_id, leader.epoch, f"before-takeover-{name}",
            {"membership_revision": 1, "destination": name},
        )

    adapter.revoke_leadership(leader)
    next_adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    next_dispatcher = FencedCommandDispatcher(next_adapter, group_id=group_id)
    next_leader = next_adapter.acquire_leadership(
        "barrier-coordinator-two", expected_epoch=leader.epoch, group_id=group_id
    )

    assert not barrier.is_ready(next_leader)
    for name, destination in destinations.items():
        with pytest.raises(StaleEpochError):
            destination.write(
                leader.coordinator_id, leader.epoch, f"stale-after-takeover-{name}",
                {"must": "be-rejected"},
            )
        with pytest.raises(StaleEpochError):
            destination.write(
                next_leader.coordinator_id, next_leader.epoch, f"new-before-barrier-{name}",
                {"must": "wait-for-barrier"},
            )

    assert barrier.install(next_leader) == ("hexagon-a", "hexagon-b")
    assert barrier.is_ready(next_leader)
    assert not barrier.is_ready(leader)
    for name, destination in destinations.items():
        destination.write(
            next_leader.coordinator_id, next_leader.epoch, f"after-takeover-{name}",
            {"membership_revision": 1, "destination": name},
        )
        first_page = destination.writes(limit=1)
        assert len(first_page) == 1
        assert first_page[0]["command_id"] == f"before-takeover-{name}"
        second_page = destination.writes(
            after_event_id=first_page[0]["event_id"], limit=1
        )
        assert len(second_page) == 1
        assert second_page[0]["command_id"] == f"after-takeover-{name}"
        assert first_page[0]["epoch"] == leader.epoch
        assert second_page[0]["epoch"] == next_leader.epoch

    next_dispatcher.dispatch(
        next_leader, "post-barrier-control-command", {"barrier_ready": True}
    )
    next_adapter.revoke_leadership(next_leader)




def test_live_etcd_destination_barrier_resumes_partial_install_after_restart(cluster_config, tmp_path):
    """A partial remote destination install is fail-closed and resumable."""
    group_id = f"etcd-barrier-restart-{uuid.uuid4().hex}"
    adapter = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    leader = adapter.acquire_leadership(
        "barrier-restart-coordinator", expected_epoch=0, group_id=group_id
    )
    stores = {
        name: EtcdDestinationFenceStore(
            _client(cluster_config), group_id=group_id, destination_id=name
        )
        for name in ("hexagon-restart-a", "hexagon-restart-b")
    }
    failure_state = {"triggered": False}

    class FailOnceDestination:
        def __init__(self, destination_id):
            self.destination_id = destination_id

        def current_fence(self):
            return stores[self.destination_id].current_fence()

        def install_epoch(self, coordinator_id, epoch):
            if self.destination_id == "hexagon-restart-b" and not failure_state["triggered"]:
                failure_state["triggered"] = True
                raise RuntimeError("simulated transient destination outage")
            stores[self.destination_id].install_epoch(coordinator_id, epoch)

    wrapped = {
        name: FailOnceDestination(name)
        for name in ("hexagon-restart-a", "hexagon-restart-b")
    }
    journal_path = str(tmp_path / "etcd-barrier-restart.db")
    first_process = MultiDestinationFenceBarrier(
        journal_path, wrapped, group_id=group_id
    )
    with pytest.raises(BarrierIncomplete) as failure:
        first_process.install(leader)
    assert failure.value.pending == ("hexagon-restart-b",)
    assert stores["hexagon-restart-a"].current_fence() == {
        "epoch": leader.epoch, "coordinator_id": leader.coordinator_id
    }
    assert stores["hexagon-restart-b"].current_fence() == {
        "epoch": 0, "coordinator_id": None
    }
    assert not first_process.is_ready(leader)

    # Recreate the orchestrator as if the process restarted. The durable
    # journal preserves the completed destination and retries only the pending one.
    restarted = MultiDestinationFenceBarrier(
        journal_path, wrapped, group_id=group_id
    )
    assert restarted.install(leader) == ("hexagon-restart-a", "hexagon-restart-b")
    assert restarted.is_ready(leader)
    assert all(
        store.current_fence() == {
            "epoch": leader.epoch, "coordinator_id": leader.coordinator_id
        }
        for store in stores.values()
    )

    ledger = MembershipLedger(
        str(tmp_path / "etcd-barrier-restart-membership.db"), group_id=group_id
    )
    dispatcher = FencedCommandDispatcher(adapter, group_id=group_id)
    ledger.propose(
        "revision-after-barrier-restart",
        coordinator_epoch=leader.epoch,
        active_destinations=["hexagon-restart-a", "hexagon-restart-b"],
        fencing_destinations=["hexagon-restart-a", "hexagon-restart-b"],
        actor="operator",
        reason="commit only after remote destination barrier recovery",
    )
    ledger.mark_ready_from_barrier(
        "revision-after-barrier-restart", restarted, leader
    )
    committed = ledger.commit_via_dispatcher(
        "revision-after-barrier-restart",
        actor="guardian-review",
        dispatcher=dispatcher,
        barrier=restarted,
        leader=leader,
    )
    assert committed["status"] == "COMMITTED"
    adapter.revoke_leadership(leader)




def test_live_etcd_destination_writes_are_linearized_against_takeover(cluster_config):
    """Old destination writes either commit before revoke or fail after it."""
    group_id = f"destination-takeover-race-{uuid.uuid4().hex}"
    authority = EtcdCoordinationAdapter(_client(cluster_config), lease_ttl=15)
    old_leader = authority.acquire_leadership(
        "destination-race-old", expected_epoch=0, group_id=group_id
    )
    destination_id = "hexagon-concurrent-race"
    owner_store = EtcdDestinationFenceStore(
        _client(cluster_config), group_id=group_id, destination_id=destination_id
    )
    owner_store.install_epoch(old_leader.coordinator_id, old_leader.epoch)
    workers = [
        EtcdDestinationFenceStore(
            _client(cluster_config), group_id=group_id, destination_id=destination_id
        )
        for _ in range(12)
    ]
    start = threading.Barrier(len(workers) + 1)

    def old_write(index):
        start.wait(timeout=10)
        try:
            event_id = workers[index].write(
                old_leader.coordinator_id,
                old_leader.epoch,
                f"racing-destination-old-{index}",
                {"writer": index, "epoch": old_leader.epoch},
            )
            return ("COMMITTED", event_id)
        except StaleEpochError:
            return ("FENCED", None)

    with ThreadPoolExecutor(max_workers=len(workers)) as pool:
        futures = [pool.submit(old_write, index) for index in range(len(workers))]
        start.wait(timeout=10)
        authority.revoke_leadership(old_leader)
        new_leader = authority.acquire_leadership(
            "destination-race-new", expected_epoch=old_leader.epoch, group_id=group_id
        )
        outcomes = [future.result(timeout=15) for future in futures]

    assert all(status in {"COMMITTED", "FENCED"} for status, _ in outcomes)
    committed_old = [event_id for status, event_id in outcomes if status == "COMMITTED"]
    assert len(committed_old) + sum(status == "FENCED" for status, _ in outcomes) == 12

    # A new epoch must be installed before the new destination accepts writes.
    with pytest.raises(StaleEpochError):
        owner_store.write(
            new_leader.coordinator_id, new_leader.epoch,
            "new-destination-before-barrier", {"must": "wait"},
        )
    owner_store.install_epoch(new_leader.coordinator_id, new_leader.epoch)
    new_event_id = owner_store.write(
        new_leader.coordinator_id, new_leader.epoch,
        "new-destination-after-barrier", {"epoch": new_leader.epoch},
    )

    journal = owner_store.writes(limit=100)
    old_events = [event for event in journal if event["coordinator_id"] == old_leader.coordinator_id]
    assert len(old_events) == len(committed_old)
    assert all(event["epoch"] == old_leader.epoch for event in old_events)
    assert all(event["event_id"] < new_event_id for event in old_events)
    assert journal[-1]["command_id"] == "new-destination-after-barrier"
    assert journal[-1]["epoch"] == new_leader.epoch
    authority.revoke_leadership(new_leader)



def _docker_result(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=False, capture_output=True, text=True, timeout=15)


def _start_egress_netem(container: str, *, profile: str = "total_loss") -> str:
    """Start a persistent NET_ADMIN sidecar with a named egress fault profile."""
    profiles = {
        "total_loss": "loss 100%",
        "delay_jitter_loss": "delay 80ms 20ms distribution normal loss 2%",
    }
    if profile not in profiles:
        raise ValueError(f"unknown netem profile: {profile}")
    sidecar = f"hexahive-netem-{uuid.uuid4().hex[:12]}"
    command = (
        "apk add --no-cache iproute2 >/dev/null && "
        f"tc qdisc replace dev eth0 root netem {profiles[profile]} && sleep 3600"
    )
    result = subprocess.run(
        [
            "docker", "run", "-d", "--name", sidecar,
            "--network", f"container:{container}", "--cap-add=NET_ADMIN",
            "alpine:3.20", "sh", "-ec", command,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=90,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"could not enable {profile} egress impairment for {container}: "
            f"{result.stderr[-2000:]}"
        )
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        state = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", sidecar],
            check=False, capture_output=True, text=True, timeout=10,
        )
        if state.returncode == 0 and state.stdout.strip() == "true":
            return sidecar
        time.sleep(0.25)
    logs = subprocess.run(
        ["docker", "logs", sidecar], check=False, capture_output=True,
        text=True, timeout=10,
    )
    subprocess.run(["docker", "rm", "-f", sidecar], check=False, capture_output=True)
    raise RuntimeError(f"egress impairment sidecar did not stay alive: {logs.stderr[-2000:]}")

def _stop_egress_packet_loss(sidecar: str) -> None:
    """Remove qdisc using the already-running sidecar, then remove that sidecar."""
    try:
        result = subprocess.run(
            ["docker", "exec", sidecar, "tc", "qdisc", "del", "dev", "eth0", "root"],
            check=False, capture_output=True, text=True, timeout=20,
        )
        if result.returncode != 0 and "No such file" not in result.stderr:
            raise RuntimeError(f"could not remove egress impairment: {result.stderr[-2000:]}")
    finally:
        subprocess.run(["docker", "rm", "-f", sidecar], check=False, capture_output=True, text=True, timeout=20)


def test_isolated_member_cannot_commit_but_majority_keeps_writing_and_recovers(cluster_config):
    statuses, leader_id = _wait_for_consistent_leader(cluster_config, cluster_config["ports"])
    isolated = next(item for item in statuses if item["member_id"] != leader_id)
    index = cluster_config["ports"].index(isolated["port"])
    container = cluster_config["containers"][index]
    majority_ports = [p for i, p in enumerate(cluster_config["ports"]) if i != index]
    client = _client(cluster_config, timeout=3)
    minority_key = f"/hexahive/partition/minority-{uuid.uuid4().hex}".encode()
    majority_key = f"/hexahive/partition/majority-{uuid.uuid4().hex}".encode()
    network = os.environ["ETCD_PILOT_NETWORK"]

    _docker("network", "disconnect", network, container)
    try:
        time.sleep(3)
        attempt = _docker_result(
            "exec", container, "etcdctl", "--endpoints=http://127.0.0.1:2379",
            "--user=root:hh-root-ci-password", "--dial-timeout=2s",
            "--command-timeout=4s", "put", minority_key.decode(), "must-not-commit",
        )
        assert attempt.returncode != 0, "isolated member accepted a write without quorum"
        _wait_for_app_write(cluster_config, majority_key, b"majority-continues", timeout=20)
        assert client.get(minority_key) == []
        assert client.get(majority_key) == [b"majority-continues"]
        majority, leader = _wait_for_consistent_leader(cluster_config, majority_ports, timeout=20)
        assert len(majority) == 2
        assert leader in {item["member_id"] for item in majority}
    finally:
        # Reattach with the original static address because peer names resolve
        # through fixed /etc/hosts entries created by the pilot script.
        _docker(
            "network", "connect", "--ip", f"172.29.240.{10 + index}",
            network, container,
        )

    recovered, leader = _wait_for_consistent_leader(cluster_config, cluster_config["ports"], timeout=45)
    assert len(recovered) == 3
    assert all(item["leader_id"] == leader for item in recovered)
    assert client.get(minority_key) == []
    recovery_key = f"/hexahive/partition/recovered-{uuid.uuid4().hex}".encode()
    _wait_for_app_write(cluster_config, recovery_key, b"partition-healed", timeout=20)


def test_asymmetric_egress_partition_preserves_majority_and_recovers(cluster_config):
    """Drop all outbound packets from one follower while inbound packets still arrive."""
    statuses, leader_id = _wait_for_consistent_leader(cluster_config, cluster_config["ports"])
    isolated = next(item for item in statuses if item["member_id"] != leader_id)
    index = cluster_config["ports"].index(isolated["port"])
    container = cluster_config["containers"][index]
    majority_ports = [port for i, port in enumerate(cluster_config["ports"]) if i != index]
    isolated_key = f"/hexahive/asymmetric/isolated-{uuid.uuid4().hex}".encode()
    majority_key = f"/hexahive/asymmetric/majority-{uuid.uuid4().hex}".encode()
    sidecar = None

    try:
        sidecar = _start_egress_netem(container, profile="total_loss")
        time.sleep(5)

        # The remaining two members must retain a common leader and commit
        # through a direct healthy-member endpoint, independent of proxy retry.
        majority, majority_leader = _wait_for_consistent_leader(
            cluster_config, majority_ports, timeout=25
        )
        assert len(majority) == 2
        assert majority_leader in {item["member_id"] for item in majority}

        healthy_client = _client(
            cluster_config, root=True, port=majority_ports[0], timeout=4
        )
        _wait_for_direct_write(
            healthy_client, majority_key, b"majority-survives-one-way-loss", timeout=20
        )

        # A local write on the impaired member cannot reach a quorum. The
        # client request is loopback-only, so it tests the member's own view.
        attempt = _docker_result(
            "exec", container, "etcdctl", "--endpoints=http://127.0.0.1:2379",
            "--user=root:hh-root-ci-password", "--dial-timeout=2s",
            "--command-timeout=4s", "put", isolated_key.decode(), "must-not-commit",
        )
        assert attempt.returncode != 0, "one-way isolated member accepted a write without quorum"
        assert healthy_client.get(isolated_key) == []
        assert healthy_client.get(majority_key) == [b"majority-survives-one-way-loss"]
    finally:
        if sidecar is not None:
            _stop_egress_packet_loss(sidecar)

    recovered, recovered_leader = _wait_for_consistent_leader(
        cluster_config, cluster_config["ports"], timeout=45
    )
    assert len(recovered) == 3
    assert all(item["leader_id"] == recovered_leader for item in recovered)
    recovery_client = _client(
        cluster_config, root=True, port=cluster_config["ports"][0], timeout=4
    )
    recovery_key = f"/hexahive/asymmetric/recovered-{uuid.uuid4().hex}".encode()
    _wait_for_direct_write(recovery_client, recovery_key, b"one-way-link-restored", timeout=20)


def test_delayed_jittery_follower_with_packet_loss_preserves_majority_and_recovers(cluster_config):
    """Apply bounded delay/jitter and random loss to one follower's egress."""
    statuses, leader_id = _wait_for_consistent_leader(cluster_config, cluster_config["ports"])
    impaired = next(item for item in statuses if item["member_id"] != leader_id)
    index = cluster_config["ports"].index(impaired["port"])
    container = cluster_config["containers"][index]
    majority_ports = [port for i, port in enumerate(cluster_config["ports"]) if i != index]
    sidecar = None
    value = f"committed-during-jitter-{uuid.uuid4().hex}".encode()
    key = f"/hexahive/netem/jitter-{uuid.uuid4().hex}".encode()

    try:
        sidecar = _start_egress_netem(container, profile="delay_jitter_loss")
        time.sleep(8)

        majority, majority_leader = _wait_for_consistent_leader(
            cluster_config, majority_ports, timeout=25
        )
        assert len(majority) == 2
        assert majority_leader in {item["member_id"] for item in majority}

        # Commit through a healthy majority endpoint, then verify read-after-write.
        majority_client = _client(
            cluster_config, root=True, port=majority_ports[0], timeout=5
        )
        _wait_for_direct_write(majority_client, key, value, timeout=25)
        assert majority_client.get(key) == [value]
    finally:
        if sidecar is not None:
            _stop_egress_packet_loss(sidecar)

    recovered, recovered_leader = _wait_for_consistent_leader(
        cluster_config, cluster_config["ports"], timeout=45
    )
    assert len(recovered) == 3
    assert all(item["leader_id"] == recovered_leader for item in recovered)

    # Every member must serve the committed value after the impaired link heals.
    for port in cluster_config["ports"]:
        member_client = _client(cluster_config, root=True, port=port, timeout=5)
        assert member_client.get(key) == [value]


def _wait_for_direct_write(client, key: bytes, value: bytes, *, timeout: int) -> None:
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        try:
            client.put(key, value)
            if client.get(key) == [value]:
                return
        except Exception as exc:
            last_error = exc
        time.sleep(1)
    raise AssertionError(f"healthy member did not commit/read write; last_error={last_error!r}")


def test_stopped_follower_catches_up_after_restart(cluster_config):
    """A follower that misses committed writes while stopped must catch up after restart."""
    statuses, leader_id = _wait_for_consistent_leader(
        cluster_config, cluster_config["ports"]
    )
    follower = next(item for item in statuses if item["member_id"] != leader_id)
    follower_index = cluster_config["ports"].index(follower["port"])
    follower_container = cluster_config["containers"][follower_index]
    remaining_ports = [
        port for port in cluster_config["ports"] if port != follower["port"]
    ]
    client = _client(cluster_config, timeout=4)
    committed = {
        f"/hexahive/follower-recovery/{uuid.uuid4().hex}".encode():
        f"committed-while-follower-stopped-{i}".encode()
        for i in range(5)
    }

    _docker("stop", follower_container)
    try:
        majority, majority_leader = _wait_for_consistent_leader(
            cluster_config, remaining_ports, different_from=None, timeout=25
        )
        assert len(majority) == 2
        assert majority_leader in {item["member_id"] for item in majority}

        for key, value in committed.items():
            _wait_for_direct_write(client, key, value, timeout=20)
            assert client.get(key) == [value]
    finally:
        _docker("start", follower_container)

    recovered, recovered_leader = _wait_for_consistent_leader(
        cluster_config, cluster_config["ports"], timeout=45
    )
    assert len(recovered) == 3
    assert all(item["leader_id"] == recovered_leader for item in recovered)

    # Read directly from the restarted follower, not through the proxy.
    follower_client = _client(
        cluster_config, root=True, port=follower["port"], timeout=5
    )
    for key, value in committed.items():
        assert follower_client.get(key) == [value]


@pytest.mark.parametrize("payload_size_bytes", [16 * 1024, 128 * 1024, 512 * 1024])
def test_snapshot_can_be_created_verified_and_restored(tmp_path, cluster_config, payload_size_bytes):
    """Create an authenticated cluster snapshot and restore it into a fresh data dir."""
    statuses, leader_id = _wait_for_consistent_leader(
        cluster_config, cluster_config["ports"]
    )
    source_index = cluster_config["ports"].index(statuses[0]["port"])
    source_container = cluster_config["containers"][source_index]
    snapshot_path = f"/tmp/hexahive-snapshot-{uuid.uuid4().hex}.db"
    restore_dir = f"/tmp/hexahive-restore-{uuid.uuid4().hex}"
    key = f"/hexahive/backup-restore/{uuid.uuid4().hex}"
    value = f"snapshot-value-{uuid.uuid4().hex}".encode() + b"x" * payload_size_bytes
    post_snapshot_key = f"/hexahive/backup-restore-after/{uuid.uuid4().hex}"
    post_snapshot_value = f"post-snapshot-value-{uuid.uuid4().hex}".encode()
    source_client = _client(cluster_config, root=True)
    source_client.put(key.encode(), value)
    marker_one_acknowledged_at = datetime.now(timezone.utc)

    def source_marker_revision(marker_key):
        response = requests.post(
            cluster_config["endpoint"] + "/v3/kv/range",
            json={"key": base64.b64encode(marker_key).decode()},
            headers={"Authorization": cluster_config["root_token"]},
            verify=cluster_config["ca"],
            cert=(cluster_config["cert"], cluster_config["key"]),
            timeout=5,
        )
        response.raise_for_status()
        kvs = response.json().get("kvs", [])
        assert kvs, f"source marker missing after acknowledged write: {marker_key!r}"
        return int(kvs[0]["mod_revision"])

    marker_one = RecoveryMarker(
        marker_id="marker-before-snapshot", sequence=1,
        key=key.encode(), value=value,
        acknowledged_at=marker_one_acknowledged_at,
        revision=source_marker_revision(key.encode()),
    )

    # Snapshot is taken through the authenticated etcd endpoint from inside
    # the disposable member container, then verified with etcdutl.
    _docker(
        "exec", source_container, "etcdctl",
        "--endpoints=http://127.0.0.1:2379",
        "--user=root:hh-root-ci-password",
        "--dial-timeout=3s", "--command-timeout=15s",
        "snapshot", "save", snapshot_path,
    )
    status = _docker(
        "exec", source_container, "etcdutl", "snapshot", "status",
        "--write-out=json", snapshot_path,
    )
    assert '"revision":' in status
    assert '"totalKey":' in status

    # Materialize the source snapshot as a normal immutable backup generation,
    # then use the production restore adapter against a new host-side directory.
    host_snapshot = tmp_path / "source-snapshot.db"
    _docker("cp", f"{source_container}:{snapshot_path}", str(host_snapshot))
    snapshot_status = json.loads(status)
    snapshot_bytes = host_snapshot.read_bytes()

    source_client.put(post_snapshot_key.encode(), post_snapshot_value)
    marker_two = RecoveryMarker(
        marker_id="marker-after-snapshot", sequence=2,
        key=post_snapshot_key.encode(), value=post_snapshot_value,
        acknowledged_at=datetime.now(timezone.utc),
        revision=source_marker_revision(post_snapshot_key.encode()),
    )
    assert marker_one.revision <= snapshot_status["revision"]
    assert marker_two.revision > snapshot_status["revision"]
    generation_id = f"restore-pilot-{uuid.uuid4().hex}"
    manifest = BackupManifest(
        schema_version=1,
        generation_id=generation_id,
        created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        etcd_version="3.7.5",
        environment="ci",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(snapshot_bytes),
        snapshot_sha256=hashlib.sha256(snapshot_bytes).hexdigest(),
        revision=snapshot_status["revision"],
        total_key=snapshot_status["totalKey"],
        total_size_bytes=snapshot_status["totalSize"],
        snapshot_status_hash=snapshot_status.get("hash"),
    )
    backup_store = BackupGenerationStore(
        tmp_path / "restore-pilot-backup-store",
        BackupPolicy(interval_seconds=300, retention_generations=2, max_snapshot_bytes=64 * 1024 * 1024),
    )
    generation = backup_store.publish(host_snapshot, manifest)
    original_generation = generation
    remote_audit = None

    # Exercise the actual etcd snapshot through remote S3-compatible storage
    # before the process supervisor restores it into its isolated data dir.
    if os.environ.get("HEXAHIVE_S3_ENDPOINT"):
        import boto3

        s3_endpoint = os.environ["HEXAHIVE_S3_ENDPOINT"]
        s3_access_key = os.environ["HEXAHIVE_S3_ACCESS_KEY"]
        s3_secret_key = os.environ["HEXAHIVE_S3_SECRET_KEY"]
        s3_bucket = os.environ.get("HEXAHIVE_S3_BUCKET", "hexahive-etcd-pilot")
        s3_client = boto3.client(
            "s3",
            endpoint_url=s3_endpoint,
            region_name="us-east-1",
            aws_access_key_id=s3_access_key,
            aws_secret_access_key=s3_secret_key,
        )
        try:
            s3_client.create_bucket(Bucket=s3_bucket)
        except s3_client.exceptions.BucketAlreadyOwnedByYou:
            pass
        remote_audit = BackupAuditLog(tmp_path / "remote-backup-audit.jsonl")
        remote_store = S3ObjectStore.from_credentials(
            endpoint_url=s3_endpoint,
            region_name="us-east-1",
            credential_provider=lambda: {
                "aws_access_key_id": s3_access_key,
                "aws_secret_access_key": s3_secret_key,
            },
        )
        remote_repository = RemoteBackupRepository(
            remote_store,
            bucket=s3_bucket,
            prefix="hexahive-etcd-pilot",
            max_snapshot_bytes=64 * 1024 * 1024,
            audit=remote_audit,
        )
        assert remote_repository.publish_generation(generation) == generation_id
        remote_restore_store = BackupGenerationStore(
            tmp_path / "remote-restored-backup-store",
            BackupPolicy(
                interval_seconds=300,
                retention_generations=2,
                max_snapshot_bytes=64 * 1024 * 1024,
            ),
        )
        generation = remote_repository.restore_generation(
            generation_id, remote_restore_store
        )
        assert (generation / "snapshot.db").read_bytes() == snapshot_bytes
        assert [event["event_type"] for event in remote_audit.read_events()] == [
            "backup_started", "backup_completed", "restore_started", "restore_completed"
        ]

    host_restore_dir = tmp_path / "isolated-restored-data"
    client_reservation = socket.socket()
    peer_reservation = socket.socket()
    client_reservation.bind(("127.0.0.1", 0))
    peer_reservation.bind(("127.0.0.1", 0))
    client_port = client_reservation.getsockname()[1]
    peer_port = peer_reservation.getsockname()[1]
    while peer_port == client_port:
        peer_reservation.close()
        peer_reservation = socket.socket()
        peer_reservation.bind(("127.0.0.1", 0))
        peer_port = peer_reservation.getsockname()[1]

    restore_audit = BackupAuditLog(tmp_path / "restore-pilot-audit.jsonl")
    restore_adapter = EtcdSnapshotRestore(
        SnapshotRestoreConfig(
            etcdutl=os.environ["ETCD_PILOT_ETCDUTL"],
            command_timeout_seconds=20,
            member_name="hexahive-restore-check",
            peer_url=f"http://127.0.0.1:{peer_port}",
        )
    )

    class DockerContainerProcess:
        def __init__(self, name):
            self.name = name
            self.exit_code = None
            self.diagnostic = ""

        def poll(self):
            result = subprocess.run(
                ["docker", "inspect", "--format={{.State.Running}} {{.State.ExitCode}}", self.name],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode != 0:
                return self.exit_code if self.exit_code is not None else 0
            running, code = result.stdout.strip().split(maxsplit=1)
            if running.lower() == "true":
                return None
            self.exit_code = int(code)
            return self.exit_code

        def terminate(self):
            result = subprocess.run(
                ["docker", "stop", "--time=5", self.name],
                capture_output=True, text=True, timeout=8,
            )
            if result.returncode != 0 and self.poll() is None:
                raise OSError("docker could not gracefully stop restored etcd container")

        def kill(self):
            result = subprocess.run(
                ["docker", "kill", self.name],
                capture_output=True, text=True, timeout=5,
            )
            if result.returncode != 0 and self.poll() is None:
                raise OSError("docker could not kill restored etcd container")

        def wait(self, timeout):
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if self.poll() is not None:
                    logs = subprocess.run(
                        ["docker", "logs", self.name],
                        check=False, capture_output=True, text=True, timeout=5,
                    )
                    self.diagnostic = (logs.stdout + logs.stderr)[-4000:]
                    subprocess.run(
                        ["docker", "rm", "-f", self.name],
                        check=False, capture_output=True, text=True, timeout=5,
                    )
                    return self.exit_code or 0
                time.sleep(0.1)
            raise subprocess.TimeoutExpired("docker-managed-etcd", timeout)

    managed_processes = []

    def start_docker_etcd(command, **kwargs):
        client_reservation.close()
        peer_reservation.close()
        container_name = f"hexahive-restore-supervisor-{uuid.uuid4().hex[:12]}"
        image = _docker("inspect", "--format={{.Config.Image}}", source_container)
        private_key = tmp_path / f"{container_name}-auth-private.pem"
        public_key = tmp_path / f"{container_name}-auth-public.pem"
        _docker("cp", f"{source_container}:/certs/auth-private.pem", str(private_key))
        _docker("cp", f"{source_container}:/certs/auth-public.pem", str(public_key))
        host_data_arg = next(arg for arg in command if arg.startswith("--data-dir="))
        host_data_dir = host_data_arg.split("=", 1)[1]
        translated = [
            "--data-dir=/var/lib/etcd" if arg == host_data_arg else arg
            for arg in command
        ]
        try:
            _docker(
                "run", "-d", "--name", container_name, "--network", "host",
                "--volume", f"{host_data_dir}:/var/lib/etcd",
                "--volume", f"{private_key}:/certs/auth-private.pem:ro",
                "--volume", f"{public_key}:/certs/auth-public.pem:ro",
                image, *translated,
            )
        except Exception:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                check=False, capture_output=True, text=True, timeout=5,
            )
            raise
        process = DockerContainerProcess(container_name)
        managed_processes.append(process)
        return process

    class RecoveryMetricsProbe:
        def __init__(self):
            self.base = EtcdV3RestoreProbe()
            self.restored_marker = None

        def verify(self, endpoint, *, username, password, marker_key, marker_value, timeout):
            if not self.base.verify(
                endpoint, username=username, password=password,
                marker_key=marker_key, marker_value=marker_value, timeout=timeout,
            ):
                return False
            try:
                auth = requests.post(
                    endpoint + "/v3/auth/authenticate",
                    json={"name": username, "password": password},
                    timeout=timeout,
                )
                auth.raise_for_status()
                token = auth.json()["token"]
                headers = {"Authorization": token}
                def read_marker(read_key):
                    result = requests.post(
                        endpoint + "/v3/kv/range",
                        json={"key": base64.b64encode(read_key).decode()},
                        headers=headers, timeout=timeout,
                    )
                    result.raise_for_status()
                    values = result.json().get("kvs", [])
                    return values[0] if values else None

                restored = read_marker(marker_key)
                if restored is None or read_marker(post_snapshot_key.encode()) is not None:
                    return False
                restored_value = base64.b64decode(restored["value"], validate=True)
                if restored_value != marker_value:
                    return False
                self.restored_marker = RecoveryMarker(
                    marker_id=marker_one.marker_id,
                    sequence=marker_one.sequence,
                    key=marker_key,
                    value=restored_value,
                    acknowledged_at=marker_one.acknowledged_at,
                    revision=int(restored["mod_revision"]),
                )
                return True
            except (requests.RequestException, ValueError, KeyError, TypeError):
                return False

    recovery_probe = RecoveryMetricsProbe()
    supervisor = EtcdRestoreProcessSupervisor(
        restore_adapter,
        RestoreProcessConfig(
            etcd="etcd",
            member_name="hexahive-restore-check",
            client_url=f"http://127.0.0.1:{client_port}",
            peer_url=f"http://127.0.0.1:{peer_port}",
            startup_timeout_seconds=25,
            health_timeout_seconds=2,
            shutdown_timeout_seconds=10,
            extra_args=(
                "--auth-token=jwt,priv-key=/certs/auth-private.pem,"
                "pub-key=/certs/auth-public.pem,sign-method=RS256,ttl=10m",
            ),
        ),
        recovery_probe,
        audit=restore_audit,
        process_factory=start_docker_etcd,
        credential_provider=lambda: (
            os.environ["ETCD_PILOT_ROOT_USER"], os.environ["ETCD_PILOT_ROOT_PASSWORD"]
        ),
    )
    try:
        restored_path, restored_manifest, restored_verification = supervisor.restore_and_verify(
            generation, host_restore_dir, marker_key=key.encode(), marker_value=value
        )
    except Exception as exc:
        diagnostic = managed_processes[-1].diagnostic if managed_processes else "no process container was created"
        raise AssertionError(f"supervised restore failed; etcd container diagnostic: {diagnostic}") from exc
    assert restored_manifest.generation_id == generation_id
    assert restored_verification.sha256 == manifest.snapshot_sha256
    assert not restored_path.exists()
    assert managed_processes and managed_processes[0].poll() is not None
    restore_events = restore_audit.read_events()
    assert [event["event_type"] for event in restore_events] == [
        "restore_started", "restore_completed"
    ]
    assert restore_events[-1]["generation_id"] == generation_id
    assert restore_events[-1]["snapshot_revision"] == manifest.revision
    assert restore_events[-1]["snapshot_sha256"] == manifest.snapshot_sha256
    assert restore_events[-1]["elapsed_ms"] >= 0
    assert recovery_probe.restored_marker is not None
    restore_started_at = datetime.fromisoformat(restore_events[0]["timestamp"].replace("Z", "+00:00"))
    restore_completed_at = datetime.fromisoformat(restore_events[1]["timestamp"].replace("Z", "+00:00"))
    report = measure_recovery(
        [marker_one, marker_two],
        [recovery_probe.restored_marker],
        snapshot_revision=snapshot_status["revision"],
        snapshot_size_bytes=len(snapshot_bytes),
        restore_started_at=restore_started_at,
        restore_completed_at=restore_completed_at,
    )
    measured_event = restore_audit.record(
        "recovery_measured",
        operation_id=f"recovery-{generation_id}",
        result="measured",
        generation_id=generation_id,
        **report.to_audit_fields(),
    )
    assert report.rpo_ms > 0
    assert report.rto_ms > 0
    assert measured_event["source_latest_revision"] == marker_two.revision
    assert measured_event["restored_latest_revision"] == marker_one.revision
    print(
        f"RECOVERY_METRICS payload_size_bytes={payload_size_bytes} snapshot_size_bytes={report.snapshot_size_bytes} "
        f"rpo_ms={report.rpo_ms} rto_ms={report.rto_ms} "
        f"snapshot_revision={report.snapshot_revision} "
        f"source_latest_revision={report.source_latest_revision} "
        f"restored_latest_revision={report.restored_latest_revision}"
    )
    if remote_audit is not None:
        remote_events = remote_audit.read_events()
        remote_backup_completed = next(event for event in remote_events if event["event_type"] == "backup_completed")
        remote_restore_started = next(event for event in remote_events if event["event_type"] == "restore_started")
        remote_restore_completed = next(event for event in remote_events if event["event_type"] == "restore_completed")
        remote_restore_started_at = datetime.fromisoformat(
            remote_restore_started["timestamp"].replace("Z", "+00:00")
        )
        end_to_end_remote_rto_ms = max(
            0, int((restore_completed_at - remote_restore_started_at).total_seconds() * 1000)
        )
        print(
            f"REMOTE_RECOVERY_METRICS payload_size_bytes={payload_size_bytes} "
            f"snapshot_size_bytes={report.snapshot_size_bytes} "
            f"upload_ms={remote_backup_completed['elapsed_ms']} "
            f"download_verify_publish_ms={remote_restore_completed['elapsed_ms']} "
            f"end_to_end_rto_ms={end_to_end_remote_rto_ms} "
            f"marker_rpo_ms={report.rpo_ms}"
        )
    assert (original_generation / "snapshot.db").read_bytes() == snapshot_bytes
    assert (generation / "snapshot.db").read_bytes() == snapshot_bytes

    def assert_live_restore_failure(case_name, *, expected_value=value, username="root",
                                    password="hh-root-ci-password", extra_args=(),
                                    startup_timeout=2):
        failure_dir = tmp_path / f"failed-restore-{case_name}"
        failure_audit = BackupAuditLog(tmp_path / f"restore-failure-{case_name}.jsonl")
        failure_supervisor = EtcdRestoreProcessSupervisor(
            restore_adapter,
            RestoreProcessConfig(
                etcd="etcd",
                member_name=f"hexahive-restore-failure-{case_name}",
                client_url=f"http://127.0.0.1:{client_port}",
                peer_url=f"http://127.0.0.1:{peer_port}",
                startup_timeout_seconds=startup_timeout,
                health_timeout_seconds=0.5,
                shutdown_timeout_seconds=10,
                extra_args=(
                    "--auth-token=jwt,priv-key=/certs/auth-private.pem,"
                    "pub-key=/certs/auth-public.pem,sign-method=RS256,ttl=10m",
                    *extra_args,
                ),
            ),
            EtcdV3RestoreProbe(),
            audit=failure_audit,
            process_factory=start_docker_etcd,
            credential_provider=lambda: (username, password),
        )
        with pytest.raises(RestoreSupervisorError):
            failure_supervisor.restore_and_verify(
                generation, failure_dir, marker_key=key.encode(), marker_value=expected_value
            )
        assert not failure_dir.exists()
        assert [event["event_type"] for event in failure_audit.read_events()] == [
            "restore_started", "restore_failed"
        ]
        assert managed_processes[-1].poll() is not None
        assert (original_generation / "snapshot.db").read_bytes() == snapshot_bytes
        assert (generation / "snapshot.db").read_bytes() == snapshot_bytes

    # Keep the live failure injections to one (largest) snapshot cycle.
    if payload_size_bytes == 512 * 1024:
        assert_live_restore_failure(
            "invalid-credentials", password="not-the-root-password", startup_timeout=1.5
        )
        assert_live_restore_failure(
            "marker-mismatch", expected_value=b"deliberately-wrong-marker", startup_timeout=1.5
        )
        assert_live_restore_failure(
            "process-crash", extra_args=("--unknown-pilot-flag=true",), startup_timeout=3
        )

    # A truncated copy must be rejected by both snapshot inspection and
    # restore. Keep the original running cluster readable to prove the
    # negative test does not mutate or interrupt its source data.
    with tempfile.TemporaryDirectory(prefix="hexahive-corrupt-snapshot-") as temp_dir:
        host_snapshot = os.path.join(temp_dir, "snapshot.db")
        corrupt_snapshot = f"{snapshot_path}.truncated"
        _docker("cp", f"{source_container}:{snapshot_path}", host_snapshot)

        original_size = os.path.getsize(host_snapshot)
        assert original_size > 1024
        with open(host_snapshot, "r+b") as snapshot_file:
            snapshot_file.truncate(original_size // 2)

        _docker("cp", host_snapshot, f"{source_container}:{corrupt_snapshot}")

        status_result = subprocess.run(
            [
                "docker", "exec", source_container, "etcdutl", "snapshot",
                "status", "--write-out=json", corrupt_snapshot,
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert status_result.returncode != 0, (
            "etcdutl unexpectedly accepted a truncated snapshot; "
            f"stdout={status_result.stdout!r}; stderr={status_result.stderr!r}"
        )

        corrupt_restore_dir = f"{restore_dir}-corrupt"
        restore_result = subprocess.run(
            [
                "docker", "exec", source_container, "etcdutl", "snapshot",
                "restore", corrupt_snapshot,
                f"--data-dir={corrupt_restore_dir}",
                "--name=hexahive-corrupt-restore-check",
                "--initial-cluster=hexahive-corrupt-restore-check=http://127.0.0.1:12381",
                "--initial-advertise-peer-urls=http://127.0.0.1:12381",
            ],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert restore_result.returncode != 0, (
            "etcdutl unexpectedly restored a truncated snapshot; "
            f"stdout={restore_result.stdout!r}; stderr={restore_result.stderr!r}"
        )

        # The source cluster must remain healthy and retain the original bytes.
        source_value = _client(cluster_config, timeout=5).get(key)
        assert source_value == [value], (
            f"source etcd value changed or became unreadable: {source_value!r}"
        )



def test_live_authenticated_snapshot_adapter_publishes_verified_generation(tmp_path, cluster_config):
    from pathlib import Path

    key = f"/hexahive/backup-adapter/{uuid.uuid4().hex}"
    value = f"snapshot-marker-{uuid.uuid4().hex}".encode()
    client = _client(cluster_config, root=True)
    client.put(key, value)
    assert client.get(key) == [value]

    config = EtcdSnapshotConfig(
        endpoint=os.environ["ETCD_PILOT_SNAPSHOT_ENDPOINT"],
        ca_file=Path(cluster_config["ca"]),
        client_cert_file=Path(cluster_config["cert"]),
        client_key_file=Path(cluster_config["key"]),
        etcd_version="3.7.5",
        environment="ci",
        command_timeout_seconds=20,
    )
    store = BackupGenerationStore(
        tmp_path / "live-backups",
        BackupPolicy(interval_seconds=300, retention_generations=2, max_snapshot_bytes=64 * 1024 * 1024),
    )
    adapter = EtcdSnapshotBackup(
        config,
        lambda: SnapshotCredentials(
            os.environ["ETCD_PILOT_ROOT_USER"],
            os.environ["ETCD_PILOT_ROOT_PASSWORD"],
        ),
        store,
        etcdctl=os.environ["ETCD_PILOT_ETCDCTL"],
        etcdutl=os.environ["ETCD_PILOT_ETCDUTL"],
    )

    audit = BackupAuditLog(tmp_path / "live-audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "live-run", audit)
    service = EtcdBackupService(adapter, BackupSchedule(300), coordinator, audit)

    generation = service.run_if_due(now=datetime.now(timezone.utc))
    assert generation is not None
    manifest, verification = verify_generation(generation)

    assert manifest.revision > 0
    assert manifest.total_key >= 1
    assert verification.size_bytes > 0
    assert (generation / "snapshot.db").is_file()
    events = audit.read_events()
    assert [event["event_type"] for event in events] == ["backup_started", "backup_completed"]
    assert events[-1]["generation_id"] == manifest.generation_id
    assert events[-1]["snapshot_revision"] == manifest.revision
    assert events[-1]["snapshot_sha256"] == verification.sha256


def test_live_snapshot_adapter_rejects_wrong_credentials_without_publication(tmp_path, cluster_config):
    from pathlib import Path

    config = EtcdSnapshotConfig(
        endpoint=cluster_config["endpoint"],
        ca_file=Path(cluster_config["ca"]),
        client_cert_file=Path(cluster_config["cert"]),
        client_key_file=Path(cluster_config["key"]),
        etcd_version="3.7.5",
        environment="ci",
        command_timeout_seconds=10,
    )
    store = BackupGenerationStore(
        tmp_path / "wrong-auth-backups",
        BackupPolicy(interval_seconds=300, retention_generations=1, max_snapshot_bytes=64 * 1024 * 1024),
    )
    adapter = EtcdSnapshotBackup(
        config,
        lambda: SnapshotCredentials(os.environ["ETCD_PILOT_ROOT_USER"], "definitely-wrong-password"),
        store,
        etcdctl=os.environ["ETCD_PILOT_ETCDCTL"],
        etcdutl=os.environ["ETCD_PILOT_ETCDUTL"],
    )

    with pytest.raises(SnapshotCaptureError, match="exit="):
        adapter.create(generation_id="wrong-auth")
    assert list(store.generations_dir.glob("*")) == []
    assert list(store.staging_dir.glob("*")) == []
