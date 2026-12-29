"""etcd-backed coordinator authority using atomic v3 transactions.

The adapter accepts an already-configured etcd3gw-compatible client. The caller
owns TLS/mTLS, JWT authentication and token refresh. This is an integration
prototype; production rollout still requires independent-host testing and
destination-side fencing.
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

from .coordination import (
    CoordinationUnavailable,
    LeaderRecord,
)
from .core import canonical_json
from .fencing import (
    CommandConflictError,
    EpochConflictError,
    StaleEpochError,
)


class EtcdCoordinationAdapter:
    """Atomic leader/epoch/command adapter over an etcd v3 KV authority.

    The client must be a configured etcd3gw-compatible client. The adapter uses
    the public JSON POST path for transactions rather than the convenience
    transaction method, whose request content type was unsuitable in the
    pinned live pilot.

    Leases are renewed explicitly by the coordinator via renew_leadership().
    The lease handle is process-local: after a process restart, the old process
    cannot renew its former lease and must reacquire a new epoch.
    """

    def __init__(
        self,
        client: Any,
        *,
        lease_ttl: int = 15,
        key_prefix: str = "/hexahive/control/v1",
    ) -> None:
        if not callable(getattr(client, "post", None)) or not callable(
            getattr(client, "get_url", None)
        ):
            raise ValueError("client must expose post() and get_url()")
        if isinstance(lease_ttl, bool) or not isinstance(lease_ttl, int) or not 5 <= lease_ttl <= 3600:
            raise ValueError("lease_ttl must be an integer between 5 and 3600 seconds")
        if (
            not isinstance(key_prefix, str)
            or not key_prefix.startswith("/")
            or key_prefix == "/"
            or key_prefix.endswith("/")
            or "//" in key_prefix
        ):
            raise ValueError("key_prefix must be an absolute non-root path without a trailing slash")
        self._client = client
        self.lease_ttl = lease_ttl
        self.key_prefix = key_prefix
        self._leases: dict[tuple[str, str, int, int], Any] = {}

    @staticmethod
    def _validate_id(value: str, field: str, max_length: int = 256) -> None:
        if not isinstance(value, str) or not value.strip() or len(value) > max_length:
            raise ValueError(
                f"{field} must be a non-empty string of at most {max_length} characters"
            )

    @staticmethod
    def _b64(value: bytes) -> str:
        return base64.b64encode(value).decode("ascii")

    @staticmethod
    def _unb64(value: str) -> bytes:
        try:
            return base64.b64decode(value, validate=True)
        except Exception as exc:
            raise CoordinationUnavailable("etcd returned an invalid base64 value") from exc

    def _keys(self, group_id: str) -> tuple[bytes, bytes, bytes]:
        self._validate_id(group_id, "group_id", 128)
        group_token = base64.urlsafe_b64encode(group_id.encode("utf-8")).decode("ascii").rstrip("=")
        prefix = f"{self.key_prefix}/groups/{group_token}".encode("utf-8")
        return prefix + b"/epoch", prefix + b"/leader", prefix + b"/commands"

    @staticmethod
    def _prefix_end(prefix: bytes) -> bytes:
        end = bytearray(prefix)
        for index in range(len(end) - 1, -1, -1):
            if end[index] < 0xFF:
                end[index] += 1
                return bytes(end[: index + 1])
        return b"\\x00"

    def _checkpoint_key(self, group_id: str, consumer_id: str) -> bytes:
        self._validate_id(consumer_id, "consumer_id")
        _, _, commands_prefix = self._keys(group_id)
        token = base64.urlsafe_b64encode(consumer_id.encode("utf-8")).decode("ascii").rstrip("=")
        return commands_prefix.rsplit(b"/", 1)[0] + b"/checkpoints/" + token.encode("ascii")

    def _transaction(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            url = self._client.get_url("/kv/txn")
            result = self._client.post(url, json=payload)
        except Exception as exc:
            raise CoordinationUnavailable(
                "etcd transaction failed or its outcome is unknown; retry with the same command ID"
            ) from exc
        if not isinstance(result, dict):
            raise CoordinationUnavailable("etcd returned a non-object transaction response")
        return result

    @staticmethod
    def _range_kvs(response: dict[str, Any], index: int) -> list[dict[str, Any]]:
        try:
            return response["responses"][index]["response_range"].get("kvs", [])
        except (KeyError, IndexError, TypeError) as exc:
            raise CoordinationUnavailable("etcd transaction response omitted a range result") from exc

    def _leader_value(self, record: LeaderRecord) -> bytes:
        return canonical_json(
            {
                "coordinator_id": record.coordinator_id,
                "epoch": record.epoch,
                "group_id": record.group_id,
                "lease_id": record.lease_id,
            }
        ).encode("utf-8")

    def read_leader(self, group_id: str = "default") -> LeaderRecord:
        epoch_key, leader_key, _ = self._keys(group_id)
        response = self._transaction(
            {
                "compare": [],
                "success": [
                    {"request_range": {"key": self._b64(epoch_key)}},
                    {"request_range": {"key": self._b64(leader_key)}},
                ],
                "failure": [],
            }
        )
        epoch_kvs = self._range_kvs(response, 0)
        leader_kvs = self._range_kvs(response, 1)
        epoch = 0
        if epoch_kvs:
            try:
                epoch = int(self._unb64(epoch_kvs[0]["value"]).decode("ascii"))
            except (KeyError, ValueError, UnicodeDecodeError) as exc:
                raise CoordinationUnavailable("etcd epoch record is malformed") from exc
        if not leader_kvs:
            return LeaderRecord(group_id, None, epoch)
        try:
            payload = json.loads(self._unb64(leader_kvs[0]["value"]).decode("utf-8"))
            record = LeaderRecord(
                group_id=payload["group_id"],
                coordinator_id=payload["coordinator_id"],
                epoch=int(payload["epoch"]),
                lease_id=int(payload["lease_id"]),
            )
        except (KeyError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CoordinationUnavailable("etcd leader record is malformed") from exc
        if record.group_id != group_id or record.epoch != epoch or not record.coordinator_id:
            raise CoordinationUnavailable("etcd leader record conflicts with the epoch register")
        return record

    def acquire_leadership(
        self,
        coordinator_id: str,
        *,
        expected_epoch: int,
        group_id: str = "default",
    ) -> LeaderRecord:
        self._validate_id(coordinator_id, "coordinator_id")
        if isinstance(expected_epoch, bool) or not isinstance(expected_epoch, int) or expected_epoch < 0:
            raise ValueError("expected_epoch must be a non-negative integer")
        epoch_key, leader_key, _ = self._keys(group_id)
        current = self.read_leader(group_id)
        if current.epoch != expected_epoch or current.coordinator_id is not None:
            raise EpochConflictError(
                f"Expected an inactive epoch {expected_epoch}; current leader is "
                f"{current.coordinator_id!r} at epoch {current.epoch}"
            )

        try:
            lease = self._client.lease(ttl=self.lease_ttl)
        except Exception as exc:
            raise CoordinationUnavailable("etcd could not grant a coordinator lease") from exc
        lease_id = getattr(lease, "id", None)
        if isinstance(lease_id, bool) or not isinstance(lease_id, int) or lease_id <= 0:
            try:
                lease.revoke()
            except Exception:
                pass
            raise CoordinationUnavailable("etcd returned an invalid lease ID")

        record = LeaderRecord(group_id, coordinator_id, expected_epoch + 1, lease_id)
        if expected_epoch == 0:
            epoch_compare = {
                "key": self._b64(epoch_key),
                "target": "CREATE",
                "result": "EQUAL",
                "create_revision": 0,
            }
        else:
            epoch_compare = {
                "key": self._b64(epoch_key),
                "target": "VALUE",
                "result": "EQUAL",
                "value": self._b64(str(expected_epoch).encode("ascii")),
            }
        txn = {
            "compare": [
                epoch_compare,
                {
                    "key": self._b64(leader_key),
                    "target": "CREATE",
                    "result": "EQUAL",
                    "create_revision": 0,
                },
            ],
            "success": [
                {
                    "request_put": {
                        "key": self._b64(epoch_key),
                        "value": self._b64(str(record.epoch).encode("ascii")),
                    }
                },
                {
                    "request_put": {
                        "key": self._b64(leader_key),
                        "value": self._b64(self._leader_value(record)),
                        "lease": str(lease_id),
                    }
                },
            ],
            "failure": [],
        }
        try:
            result = self._transaction(txn)
            if result.get("succeeded", False):
                self._leases[(group_id, coordinator_id, record.epoch, lease_id)] = lease
                return record
        except Exception:
            try:
                lease.revoke()
            except Exception:
                pass
            raise

        try:
            lease.revoke()
        except Exception:
            # The lease expires automatically if revocation cannot be confirmed.
            pass
        raise EpochConflictError("Another coordinator changed the epoch or holds the leader key")

    def assert_leader(self, record: LeaderRecord) -> None:
        if not isinstance(record, LeaderRecord) or record.coordinator_id is None:
            raise ValueError("record must identify a coordinator")
        current = self.read_leader(record.group_id)
        if current != record:
            raise StaleEpochError("Coordinator identity, epoch, or lease is no longer current")

    def renew_leadership(self, record: LeaderRecord) -> None:
        if not isinstance(record, LeaderRecord) or record.coordinator_id is None or record.lease_id is None:
            raise ValueError("record must include a coordinator identity and lease ID")
        lease_key = (record.group_id, record.coordinator_id, record.epoch, record.lease_id)
        lease = self._leases.get(lease_key)
        if lease is None:
            raise CoordinationUnavailable(
                "this process does not own the lease handle; reacquire leadership after restart"
            )
        try:
            ttl = lease.refresh()
        except Exception as exc:
            self._leases.pop(lease_key, None)
            raise CoordinationUnavailable("etcd lease renewal could not be confirmed") from exc
        if not isinstance(ttl, int) or ttl <= 0:
            self._leases.pop(lease_key, None)
            raise StaleEpochError("etcd lease has expired or was revoked")
        try:
            self.assert_leader(record)
        except Exception:
            self._leases.pop(lease_key, None)
            raise

    def revoke_leadership(self, record: LeaderRecord) -> None:
        """Gracefully release leadership while retaining the persistent epoch register."""
        if not isinstance(record, LeaderRecord) or record.coordinator_id is None or record.lease_id is None:
            raise ValueError("record must include a coordinator identity and lease ID")
        lease_key = (record.group_id, record.coordinator_id, record.epoch, record.lease_id)
        lease = self._leases.get(lease_key)
        if lease is None:
            raise CoordinationUnavailable("this process does not own the lease handle")
        try:
            self.assert_leader(record)
            lease.revoke()
        except StaleEpochError:
            self._leases.pop(lease_key, None)
            raise
        except Exception as exc:
            # Keep the handle so a transient control-plane failure can be retried.
            raise CoordinationUnavailable("etcd leadership release could not be confirmed") from exc
        self._leases.pop(lease_key, None)

    def read_commands(
        self, group_id: str = "default", *, after_event_id: int = 0, limit: int = 100
    ) -> list[dict[str, Any]]:
        self._validate_id(group_id, "group_id", 128)
        if isinstance(after_event_id, bool) or not isinstance(after_event_id, int) or after_event_id < 0:
            raise ValueError("after_event_id must be a non-negative integer")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1000:
            raise ValueError("limit must be an integer between 1 and 1000")
        _, _, commands_prefix = self._keys(group_id)
        prefix = commands_prefix + b"/"
        range_request: dict[str, Any] = {
            "key": self._b64(prefix),
            "range_end": self._b64(self._prefix_end(prefix)),
            "sort_order": "ASCEND",
            "sort_target": "CREATE",
            "limit": str(limit),
        }
        if after_event_id:
            # Command records are immutable, so mod_revision equals create_revision.
            range_request["min_mod_revision"] = str(after_event_id + 1)
        response = self._transaction({
            "compare": [],
            "success": [{"request_range": range_request}],
            "failure": [],
        })
        rows = []
        for kv in self._range_kvs(response, 0):
            try:
                envelope = json.loads(self._unb64(kv["value"]).decode("utf-8"))
                event_id = int(kv["create_revision"])
                if envelope["group_id"] != group_id or event_id <= after_event_id:
                    raise ValueError("command record does not match its journal key")
                rows.append({
                    "event_id": event_id,
                    "epoch": int(envelope["epoch"]),
                    "coordinator_id": envelope["coordinator_id"],
                    "command_id": envelope["command_id"],
                    "payload": envelope["payload"],
                })
            except (KeyError, ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise CoordinationUnavailable("etcd command journal record is malformed") from exc
        return rows

    def read_checkpoint(self, consumer_id: str, group_id: str = "default") -> int:
        key = self._checkpoint_key(group_id, consumer_id)
        response = self._transaction({
            "compare": [],
            "success": [{"request_range": {"key": self._b64(key)}}],
            "failure": [],
        })
        kvs = self._range_kvs(response, 0)
        if not kvs:
            return 0
        try:
            return int(self._unb64(kvs[0]["value"]).decode("ascii"))
        except (KeyError, ValueError, UnicodeDecodeError) as exc:
            raise CoordinationUnavailable("etcd consumer checkpoint is malformed") from exc

    def acknowledge_checkpoint(
        self, consumer_id: str, event_id: int, *, group_id: str = "default"
    ) -> int:
        self._validate_id(group_id, "group_id", 128)
        self._validate_id(consumer_id, "consumer_id")
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1:
            raise ValueError("event_id must be a positive integer")
        _, _, commands_prefix = self._keys(group_id)
        prefix = commands_prefix + b"/"
        event_response = self._transaction({
            "compare": [],
            "success": [{
                "request_range": {
                    "key": self._b64(prefix),
                    "range_end": self._b64(self._prefix_end(prefix)),
                    "min_mod_revision": str(event_id),
                    "max_mod_revision": str(event_id),
                    "limit": "1",
                }
            }],
            "failure": [],
        })
        if not self._range_kvs(event_response, 0):
            raise ValueError("event_id does not exist in this command group")

        checkpoint_key = self._checkpoint_key(group_id, consumer_id)
        for _ in range(8):
            current_response = self._transaction({
                "compare": [],
                "success": [{"request_range": {"key": self._b64(checkpoint_key)}}],
                "failure": [],
            })
            current_kvs = self._range_kvs(current_response, 0)
            current = 0
            if current_kvs:
                try:
                    current = int(self._unb64(current_kvs[0]["value"]).decode("ascii"))
                except (KeyError, ValueError, UnicodeDecodeError) as exc:
                    raise CoordinationUnavailable("etcd consumer checkpoint is malformed") from exc
            if event_id <= current:
                return current
            if current_kvs:
                compare = {
                    "key": self._b64(checkpoint_key),
                    "target": "VALUE",
                    "result": "EQUAL",
                    "value": self._b64(str(current).encode("ascii")),
                }
            else:
                compare = {
                    "key": self._b64(checkpoint_key),
                    "target": "CREATE",
                    "result": "EQUAL",
                    "create_revision": 0,
                }
            result = self._transaction({
                "compare": [compare],
                "success": [{
                    "request_put": {
                        "key": self._b64(checkpoint_key),
                        "value": self._b64(str(event_id).encode("ascii")),
                    }
                }],
                "failure": [],
            })
            if result.get("succeeded", False):
                return event_id
        raise CoordinationUnavailable("consumer checkpoint could not advance after repeated compare conflicts")

    def append_if_leader(
        self,
        record: LeaderRecord,
        command_id: str,
        payload: dict[str, Any],
    ) -> int:
        if not isinstance(record, LeaderRecord) or record.coordinator_id is None or record.lease_id is None:
            raise ValueError("record must include a coordinator identity and lease ID")
        self._validate_id(command_id, "command_id")
        if not isinstance(payload, dict):
            raise ValueError("payload must be a JSON object")
        _, leader_key, commands_prefix = self._keys(record.group_id)
        command_digest = hashlib.sha256(command_id.encode("utf-8")).hexdigest()
        command_key = commands_prefix + b"/" + command_digest.encode("ascii")
        command_value = canonical_json(
            {
                "command_id": command_id,
                "coordinator_id": record.coordinator_id,
                "epoch": record.epoch,
                "group_id": record.group_id,
                "payload": payload,
            }
        ).encode("utf-8")
        txn = {
            "compare": [
                {
                    "key": self._b64(leader_key),
                    "target": "VALUE",
                    "result": "EQUAL",
                    "value": self._b64(self._leader_value(record)),
                },
                {
                    "key": self._b64(command_key),
                    "target": "CREATE",
                    "result": "EQUAL",
                    "create_revision": 0,
                },
            ],
            "success": [
                {
                    "request_put": {
                        "key": self._b64(command_key),
                        "value": self._b64(command_value),
                    }
                }
            ],
            "failure": [],
        }
        result = self._transaction(txn)
        if result.get("succeeded", False):
            try:
                return int(result["header"]["revision"])
            except (KeyError, ValueError, TypeError) as exc:
                raise CoordinationUnavailable("etcd omitted the command commit revision") from exc

        # A failed compare may mean either stale leadership or an idempotent
        # retry. Resolve both in one more linearizable transaction.
        existing = self._transaction(
            {
                "compare": [
                    {
                        "key": self._b64(leader_key),
                        "target": "VALUE",
                        "result": "EQUAL",
                        "value": self._b64(self._leader_value(record)),
                    }
                ],
                "success": [{"request_range": {"key": self._b64(command_key)}}],
                "failure": [],
            }
        )
        if not existing.get("succeeded", False):
            raise StaleEpochError("Coordinator identity, epoch, or lease is no longer current")
        kvs = self._range_kvs(existing, 0)
        if not kvs:
            raise CoordinationUnavailable("etcd rejected command append but no existing command was found")
        stored = self._unb64(kvs[0]["value"])
        if stored != command_value:
            raise CommandConflictError("command_id was already used for a different command")
        try:
            return int(kvs[0]["create_revision"])
        except (KeyError, ValueError, TypeError) as exc:
            raise CoordinationUnavailable("etcd command record omitted its creation revision") from exc
