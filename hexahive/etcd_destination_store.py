"""etcd-backed destination fence with an atomic write boundary.

Unlike DestinationFenceStore, this prototype stores the installed epoch and
destination writes in etcd. The fence comparison and write append occur in
one etcd transaction, so an old coordinator cannot commit after a newer epoch
has been installed. It is an integration prototype, not an independent-host
deployment or a complete storage engine.
"""
from __future__ import annotations

import hashlib
from typing import Any

from .core import canonical_json
from .destination_store import EpochRegressionError
from .etcd_coordination import EtcdCoordinationAdapter
from .fencing import CommandConflictError, StaleEpochError


class EtcdDestinationFenceStore:
    """Destination-side epoch fencing backed by an etcd v3 KV authority."""

    def __init__(
        self,
        client: Any,
        *,
        group_id: str = "default",
        destination_id: str,
        key_prefix: str = "/hexahive/control/v1",
    ) -> None:
        EtcdCoordinationAdapter._validate_id(group_id, "group_id", 128)
        EtcdCoordinationAdapter._validate_id(destination_id, "destination_id", 256)
        self.group_id = group_id
        self.destination_id = destination_id
        self._authority = EtcdCoordinationAdapter(client, key_prefix=key_prefix)
        _, _, commands_prefix = self._authority._keys(group_id)
        group_prefix = commands_prefix.rsplit(b"/", 1)[0]
        destination_token = self._authority._b64(destination_id.encode("utf-8")).rstrip("=")
        self._prefix = group_prefix + b"/destinations/" + destination_token.encode("ascii")
        self._fence_key = self._prefix + b"/fence"
        self._writes_prefix = self._prefix + b"/writes"

    @staticmethod
    def _validate_identity(coordinator_id: str, epoch: int) -> None:
        EtcdCoordinationAdapter._validate_id(coordinator_id, "coordinator_id")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise ValueError("epoch must be a positive integer")

    def _fence_value(self, coordinator_id: str, epoch: int) -> bytes:
        return canonical_json(
            {"coordinator_id": coordinator_id, "epoch": epoch}
        ).encode("utf-8")

    def current_fence(self) -> dict[str, Any]:
        response = self._authority._transaction({
            "compare": [],
            "success": [{"request_range": {
                "key": self._authority._b64(self._fence_key)
            }}],
            "failure": [],
        })
        kvs = self._authority._range_kvs(response, 0)
        if not kvs:
            return {"epoch": 0, "coordinator_id": None}
        try:
            import json
            value = json.loads(self._authority._unb64(kvs[0]["value"]).decode("utf-8"))
            epoch = value["epoch"]
            coordinator_id = value["coordinator_id"]
            if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
                raise ValueError("invalid epoch")
            if not isinstance(coordinator_id, str) or not coordinator_id:
                raise ValueError("invalid coordinator identity")
            return {"epoch": epoch, "coordinator_id": coordinator_id}
        except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
            from .etcd_coordination import CoordinationUnavailable
            raise CoordinationUnavailable("destination fence record is malformed") from exc

    def install_epoch(self, coordinator_id: str, epoch: int) -> None:
        """Install a strictly newer epoch with compare-and-set semantics."""
        self._validate_identity(coordinator_id, epoch)
        desired = self._fence_value(coordinator_id, epoch)
        _, leader_key, _ = self._authority._keys(self.group_id)
        for _ in range(16):
            current_leader = self._authority.read_leader(self.group_id)
            if (
                current_leader.coordinator_id != coordinator_id
                or current_leader.epoch != epoch
            ):
                raise StaleEpochError("only the active coordinator may install a destination epoch")
            current = self.current_fence()
            current_epoch = current["epoch"]
            current_id = current["coordinator_id"]
            if epoch < current_epoch:
                raise EpochRegressionError("cannot install an older fencing epoch")
            if epoch == current_epoch:
                if current_id != coordinator_id:
                    raise StaleEpochError("epoch is already bound to another coordinator")
                return

            fence_compare = (
                {
                    "key": self._authority._b64(self._fence_key),
                    "target": "CREATE",
                    "result": "EQUAL",
                    "create_revision": 0,
                }
                if current_epoch == 0
                else {
                    "key": self._authority._b64(self._fence_key),
                    "target": "VALUE",
                    "result": "EQUAL",
                    "value": self._authority._b64(
                        self._fence_value(current_id, current_epoch)
                    ),
                }
            )
            result = self._authority._transaction({
                "compare": [
                    {
                        "key": self._authority._b64(leader_key),
                        "target": "VALUE",
                        "result": "EQUAL",
                        "value": self._authority._b64(
                            self._authority._leader_value(current_leader)
                        ),
                    },
                    fence_compare,
                ],
                "success": [{"request_put": {
                    "key": self._authority._b64(self._fence_key),
                    "value": self._authority._b64(desired),
                }}],
                "failure": [],
            })
            if result.get("succeeded", False):
                return
            if self._authority.read_leader(self.group_id) != current_leader:
                raise StaleEpochError("destination epoch installation raced coordinator takeover")
        from .etcd_coordination import CoordinationUnavailable
        raise CoordinationUnavailable("destination fence changed repeatedly during epoch installation")

    def write(
        self,
        coordinator_id: str,
        epoch: int,
        command_id: str,
        payload: dict[str, Any],
    ) -> int:
        """Append only when the installed fence matches in the same txn."""
        self._validate_identity(coordinator_id, epoch)
        EtcdCoordinationAdapter._validate_id(command_id, "command_id")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        expected_fence = self._fence_value(coordinator_id, epoch)
        digest = hashlib.sha256(command_id.encode("utf-8")).hexdigest()
        write_key = self._writes_prefix + b"/" + digest.encode("ascii")
        serialized = canonical_json({
            "command_id": command_id,
            "coordinator_id": coordinator_id,
            "destination_id": self.destination_id,
            "epoch": epoch,
            "group_id": self.group_id,
            "payload": payload,
        }).encode("utf-8")
        _, leader_key, _ = self._authority._keys(self.group_id)
        for _ in range(4):
            # Read the lease-bound global leader record, then compare that exact
            # value in the same transaction as the destination write. The
            # compare closes the read/commit race if leadership changes.
            current_leader = self._authority.read_leader(self.group_id)
            if (
                current_leader.coordinator_id != coordinator_id
                or current_leader.epoch != epoch
            ):
                raise StaleEpochError("destination rejected a coordinator that is no longer globally active")
            leader_value = self._authority._leader_value(current_leader)
            comparisons = [
                {
                    "key": self._authority._b64(leader_key),
                    "target": "VALUE",
                    "result": "EQUAL",
                    "value": self._authority._b64(leader_value),
                },
                {
                    "key": self._authority._b64(self._fence_key),
                    "target": "VALUE",
                    "result": "EQUAL",
                    "value": self._authority._b64(expected_fence),
                },
                {
                    "key": self._authority._b64(write_key),
                    "target": "CREATE",
                    "result": "EQUAL",
                    "create_revision": 0,
                },
            ]
            result = self._authority._transaction({
                "compare": comparisons,
                "success": [{"request_put": {
                    "key": self._authority._b64(write_key),
                    "value": self._authority._b64(serialized),
                }}],
                "failure": [],
            })
            if result.get("succeeded", False):
                try:
                    return int(result["header"]["revision"])
                except (KeyError, ValueError, TypeError) as exc:
                    from .etcd_coordination import CoordinationUnavailable
                    raise CoordinationUnavailable("etcd omitted destination write revision") from exc

            # If leadership changed after the read, reject even if this
            # destination has not yet received the new barrier epoch.
            current_after = self._authority.read_leader(self.group_id)
            if current_after != current_leader:
                raise StaleEpochError("destination write raced coordinator takeover")
            fence_check = self._authority._transaction({
                "compare": [
                    {
                        "key": self._authority._b64(leader_key),
                        "target": "VALUE",
                        "result": "EQUAL",
                        "value": self._authority._b64(leader_value),
                    },
                    {
                        "key": self._authority._b64(self._fence_key),
                        "target": "VALUE",
                        "result": "EQUAL",
                        "value": self._authority._b64(expected_fence),
                    },
                ],
                "success": [{"request_range": {
                    "key": self._authority._b64(write_key)
                }}],
                "failure": [],
            })
            if not fence_check.get("succeeded", False):
                raise StaleEpochError("destination rejected a stale coordinator epoch")
            kvs = self._authority._range_kvs(fence_check, 0)
            if kvs:
                stored = self._authority._unb64(kvs[0]["value"])
                if stored != serialized:
                    raise CommandConflictError("destination command_id was used for a different write")
                return int(kvs[0]["create_revision"])
        from .etcd_coordination import CoordinationUnavailable
        raise CoordinationUnavailable("destination write could not be resolved after transaction retries")

    def writes(
        self, *, after_event_id: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Read a bounded page of immutable destination writes by create revision."""
        import json
        if isinstance(after_event_id, bool) or not isinstance(after_event_id, int) or after_event_id < 0:
            raise ValueError("after_event_id must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        prefix = self._writes_prefix + b"/"
        request_range = {
            "key": self._authority._b64(prefix),
            "range_end": self._authority._b64(self._authority._prefix_end(prefix)),
            "sort_order": "ASCEND",
            "sort_target": "CREATE",
            "limit": str(limit),
        }
        if after_event_id:
            request_range["min_mod_revision"] = str(after_event_id + 1)
        response = self._authority._transaction({
            "compare": [],
            "success": [{"request_range": request_range}],
            "failure": [],
        })
        rows = []
        for kv in self._authority._range_kvs(response, 0):
            try:
                envelope = json.loads(self._authority._unb64(kv["value"]).decode("utf-8"))
                rows.append({
                    "event_id": int(kv["create_revision"]),
                    "command_id": envelope["command_id"],
                    "epoch": envelope["epoch"],
                    "coordinator_id": envelope["coordinator_id"],
                    "destination_id": envelope["destination_id"],
                    "payload": envelope["payload"],
                })
            except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
                from .etcd_coordination import CoordinationUnavailable
                raise CoordinationUnavailable("destination write record is malformed") from exc
        return rows
