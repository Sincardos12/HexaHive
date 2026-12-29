from __future__ import annotations

import base64
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from hexahive.coordination import (
    CoordinationAdapter,
    CoordinationUnavailable,
    LeaderRecord,
)
from hexahive.etcd_coordination import EtcdCoordinationAdapter
from hexahive.fencing import (
    CommandConflictError,
    EpochConflictError,
    StaleEpochError,
)


class FakeLease:
    def __init__(self, client, lease_id: int, ttl: int):
        self.client = client
        self.id = lease_id
        self.ttl = ttl
        self.active = True

    def refresh(self):
        return self.ttl if self.active else -1

    def revoke(self):
        self.client.expire_lease(self.id)
        self.active = False
        return True


class FakeEtcdGateway:
    """Small linearizable transaction model for adapter unit tests."""

    def __init__(self):
        self.lock = threading.RLock()
        self.kvs = {}
        self.revision = 1
        self.next_lease = 100
        self.leases = {}

    def get_url(self, path: str) -> str:
        return "/v3" + path

    def lease(self, *, ttl: int):
        with self.lock:
            lease = FakeLease(self, self.next_lease, ttl)
            self.next_lease += 1
            self.leases[lease.id] = lease
            return lease

    def expire_lease(self, lease_id: int):
        with self.lock:
            deleted = [
                key for key, value in self.kvs.items()
                if value["lease"] == lease_id
            ]
            for key in deleted:
                del self.kvs[key]
            if deleted:
                self.revision += 1

    @staticmethod
    def _decode(value: str) -> bytes:
        return base64.b64decode(value)

    @staticmethod
    def _encode(value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    def _compare(self, item: dict) -> bool:
        key = self._decode(item["key"])
        current = self.kvs.get(key)
        target = item["target"]
        if target == "CREATE":
            actual = current["create_revision"] if current else 0
            expected = int(item["create_revision"])
        elif target == "VALUE":
            actual = current["value"] if current else b""
            expected = self._decode(item["value"])
        else:
            raise AssertionError(f"unsupported fake compare target: {target}")
        return actual == expected if item["result"] == "EQUAL" else actual != expected

    def _range(self, request: dict) -> dict:
        key = self._decode(request["key"])
        if "range_end" in request:
            range_end = self._decode(request["range_end"])
            items = [
                (stored_key, value)
                for stored_key, value in self.kvs.items()
                if key <= stored_key < range_end
            ]
        else:
            current = self.kvs.get(key)
            items = [] if current is None else [(key, current)]
        minimum = int(request.get("min_mod_revision", 0))
        maximum = int(request.get("max_mod_revision", 0))
        if minimum:
            items = [(k, v) for k, v in items if v["mod_revision"] >= minimum]
        if maximum:
            items = [(k, v) for k, v in items if v["mod_revision"] <= maximum]
        if request.get("sort_target") == "CREATE":
            items.sort(key=lambda item: item[1]["create_revision"])
        limit = int(request.get("limit", 0))
        if limit:
            items = items[:limit]
        return {
            "response_range": {
                "kvs": [{
                    "key": self._encode(stored_key),
                    "value": self._encode(value["value"]),
                    "create_revision": str(value["create_revision"]),
                    "mod_revision": str(value["mod_revision"]),
                    "lease": str(value["lease"]),
                } for stored_key, value in items]
            }
        }

    def post(self, url: str, *, json: dict):
        assert url == "/v3/kv/txn"
        with self.lock:
            succeeded = all(self._compare(item) for item in json.get("compare", []))
            responses = []
            if succeeded:
                writes = [
                    op for op in json.get("success", [])
                    if "request_put" in op or "request_delete_range" in op
                ]
                if writes:
                    self.revision += 1
                for operation in json.get("success", []):
                    if "request_range" in operation:
                        responses.append(self._range(operation["request_range"]))
                    elif "request_put" in operation:
                        put = operation["request_put"]
                        key = self._decode(put["key"])
                        value = self._decode(put["value"])
                        old = self.kvs.get(key)
                        lease_id = int(put.get("lease", 0))
                        self.kvs[key] = {
                            "value": value,
                            "create_revision": old["create_revision"] if old else self.revision,
                            "mod_revision": self.revision,
                            "lease": lease_id,
                        }
                        responses.append({"response_put": {"header": {"revision": str(self.revision)}}})
                    elif "request_delete_range" in operation:
                        key = self._decode(operation["request_delete_range"]["key"])
                        self.kvs.pop(key, None)
                        responses.append({"response_delete_range": {"deleted": "1"}})
            else:
                for operation in json.get("failure", []):
                    if "request_range" in operation:
                        responses.append(self._range(operation["request_range"]))
            result = {"header": {"revision": str(self.revision)}, "responses": responses}
            if succeeded:
                result["succeeded"] = True
            return result


def test_etcd_adapter_satisfies_contract_and_persists_epoch_after_lease_release():
    client = FakeEtcdGateway()
    adapter = EtcdCoordinationAdapter(client, lease_ttl=10)
    assert isinstance(adapter, CoordinationAdapter)
    assert adapter.read_leader() == LeaderRecord("default", None, 0)

    first = adapter.acquire_leadership("coord-a", expected_epoch=0)
    assert first.epoch == 1
    assert first.lease_id is not None
    assert adapter.read_leader() == first
    adapter.assert_leader(first)
    adapter.renew_leadership(first)

    adapter.revoke_leadership(first)
    assert adapter.read_leader() == LeaderRecord("default", None, 1)
    second = adapter.acquire_leadership("coord-b", expected_epoch=1)
    assert second.epoch == 2


def test_etcd_adapter_atomic_append_is_idempotent_and_conflict_safe():
    adapter = EtcdCoordinationAdapter(FakeEtcdGateway())
    leader = adapter.acquire_leadership("coord-a", expected_epoch=0)
    event_id = adapter.append_if_leader(leader, "command-1", {"value": 7})
    assert event_id > 0
    assert adapter.append_if_leader(leader, "command-1", {"value": 7}) == event_id
    with pytest.raises(CommandConflictError):
        adapter.append_if_leader(leader, "command-1", {"value": 8})


def test_etcd_adapter_rejects_stale_leader_after_lease_revocation():
    adapter = EtcdCoordinationAdapter(FakeEtcdGateway())
    old = adapter.acquire_leadership("coord-old", expected_epoch=0)
    adapter.revoke_leadership(old)
    new = adapter.acquire_leadership("coord-new", expected_epoch=1)
    with pytest.raises(StaleEpochError):
        adapter.append_if_leader(old, "old-command", {"value": "blocked"})
    assert adapter.append_if_leader(new, "new-command", {"value": "accepted"}) > 0


def test_etcd_adapter_fails_closed_when_lease_handle_is_lost_or_expired():
    client = FakeEtcdGateway()
    adapter = EtcdCoordinationAdapter(client)
    leader = adapter.acquire_leadership("coord-a", expected_epoch=0)

    restarted_process = EtcdCoordinationAdapter(client)
    with pytest.raises(CoordinationUnavailable):
        restarted_process.renew_leadership(leader)

    client.expire_lease(leader.lease_id)
    with pytest.raises(StaleEpochError):
        adapter.renew_leadership(leader)
    assert adapter.read_leader() == LeaderRecord("default", None, 1)


def test_etcd_adapter_serializes_concurrent_leadership_claims():
    client = FakeEtcdGateway()
    barrier = threading.Barrier(6)

    def attempt(index):
        adapter = EtcdCoordinationAdapter(client)
        barrier.wait(timeout=5)
        try:
            return adapter.acquire_leadership(f"coord-{index}", expected_epoch=0)
        except EpochConflictError:
            return None

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(attempt, range(6)))
    winners = [item for item in results if item is not None]
    assert len(winners) == 1
    assert client.kvs


def test_etcd_adapter_rejects_noncanonical_payloads():
    adapter = EtcdCoordinationAdapter(FakeEtcdGateway())
    leader = adapter.acquire_leadership("coord-a", expected_epoch=0)
    with pytest.raises(ValueError):
        adapter.append_if_leader(leader, "bad-payload", {"not-finite": float("nan")})


def test_etcd_adapter_command_pages_and_monotonic_checkpoints():
    adapter = EtcdCoordinationAdapter(FakeEtcdGateway())
    leader = adapter.acquire_leadership("coord-a", expected_epoch=0, group_id="journal")
    first = adapter.append_if_leader(leader, "command-1", {"n": 1})
    second = adapter.append_if_leader(leader, "command-2", {"n": 2})
    third = adapter.append_if_leader(leader, "command-3", {"n": 3})

    page = adapter.read_commands("journal", after_event_id=0, limit=2)
    assert [item["event_id"] for item in page] == [first, second]
    assert adapter.read_commands("journal", after_event_id=second, limit=2)[0]["event_id"] == third

    assert adapter.read_checkpoint("consumer-a", "journal") == 0
    assert adapter.acknowledge_checkpoint("consumer-a", second, group_id="journal") == second
    assert adapter.acknowledge_checkpoint("consumer-a", first, group_id="journal") == second
    assert adapter.read_checkpoint("consumer-a", "journal") == second
    with pytest.raises(ValueError):
        adapter.acknowledge_checkpoint("consumer-a", 999, group_id="journal")
