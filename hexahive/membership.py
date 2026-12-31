"""Versioned, auditable destination-membership revisions (local prototype).

The ledger separates destinations eligible for new routing (active) from all
destinations that must participate in coordinator fencing. A revision can be
committed only after the caller supplies the complete installed fencing set.
This SQLite ledger is not distributed consensus and its caller-supplied
installation evidence must be backed by the authoritative destination stores.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from contextlib import closing
from pathlib import Path
from typing import Any, Iterable


GENESIS_HASH = "0" * 64
REVISION_STATES = {"PREPARING", "READY", "COMMITTED", "ABORTED"}


class MembershipError(RuntimeError):
    """Invalid or unsafe membership transition."""


class MembershipLedger:
    """Persistent local membership revision and append-only audit ledger."""

    def __init__(
        self, database_path: str, *, group_id: str = "default",
        governance_authority: object | None = None,
        governance_required: bool = False,
    ) -> None:
        if database_path == ":memory:":
            raise ValueError("membership ledger must be file-backed")
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        if type(governance_required) is not bool:
            raise ValueError("governance_required must be a boolean")
        if governance_required and governance_authority is None:
            raise ValueError("governance_required needs an authority")
        if governance_authority is not None and not callable(
            getattr(governance_authority, "verify_certificate", None)
        ):
            raise TypeError("governance_authority must verify certificates")
        self.database_path = database_path
        self.group_id = group_id
        self._governance_authority = governance_authority
        self._governance_required = governance_required
        self._command_source: object | None = None
        self._trusted_barrier: object | None = None
        self._trusted_dispatcher: object | None = None
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS membership_revisions (
                    group_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    revision_id TEXT NOT NULL,
                    coordinator_epoch INTEGER NOT NULL,
                    active_json TEXT NOT NULL,
                    fencing_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    revision_hash TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    PRIMARY KEY(group_id, revision),
                    UNIQUE(group_id, revision_id)
                );
                CREATE UNIQUE INDEX IF NOT EXISTS one_pending_membership_revision
                    ON membership_revisions(group_id)
                    WHERE status IN ('PREPARING', 'READY');
                CREATE TABLE IF NOT EXISTS membership_audit (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_id TEXT NOT NULL,
                    revision INTEGER NOT NULL,
                    event_type TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    previous_event_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    FOREIGN KEY(group_id, revision)
                        REFERENCES membership_revisions(group_id, revision)
                );
                CREATE TRIGGER IF NOT EXISTS membership_audit_no_update
                    BEFORE UPDATE ON membership_audit
                    BEGIN SELECT RAISE(ABORT, 'membership audit is append-only'); END;
                CREATE TRIGGER IF NOT EXISTS membership_audit_no_delete
                    BEFORE DELETE ON membership_audit
                    BEGIN SELECT RAISE(ABORT, 'membership audit is append-only'); END;
                CREATE TABLE IF NOT EXISTS membership_event_applications (
                    event_hash TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                );
                CREATE TRIGGER IF NOT EXISTS membership_event_applications_no_update
                    BEFORE UPDATE ON membership_event_applications
                    BEGIN SELECT RAISE(ABORT, 'membership event applications are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS membership_event_applications_no_delete
                    BEFORE DELETE ON membership_event_applications
                    BEGIN SELECT RAISE(ABORT, 'membership event applications are append-only'); END;
            """)

    def require_governance(self, authority: object) -> None:
        """Enable fail-closed authorization after the governance genesis is ready."""
        if not callable(getattr(authority, "verify_certificate", None)):
            raise TypeError("authority must verify governance certificates")
        if self._governance_required and self._governance_authority is not authority:
            raise MembershipError("membership ledger governance authority is already pinned")
        self._governance_authority = authority
        self._governance_required = True

    def set_dispatcher(self, dispatcher: object) -> None:
        """Pin the fenced dispatcher allowed to append governance-protected commits."""
        if not callable(getattr(dispatcher, "dispatch", None)) or not callable(
            getattr(dispatcher, "read_commands", None)
        ):
            raise TypeError("dispatcher must expose dispatch and read_commands")
        if self._trusted_dispatcher is not None and self._trusted_dispatcher is not dispatcher:
            raise MembershipError("a different fenced dispatcher is already configured")
        self._trusted_dispatcher = dispatcher

    def set_fencing_barrier(self, barrier: object) -> None:
        """Pin the destination barrier instance trusted by governance-required operations."""
        if not callable(getattr(barrier, "status", None)) or not callable(
            getattr(barrier, "is_ready", None)
        ):
            raise TypeError("barrier must expose status(epoch) and is_ready(leader)")
        if self._trusted_barrier is not None and self._trusted_barrier is not barrier:
            raise MembershipError("a different fencing barrier is already configured")
        self._trusted_barrier = barrier

    def set_command_source(self, command_source: object) -> None:
        """Bind the trusted fenced journal used to verify projection events."""
        if not callable(getattr(command_source, "commands", None)) and not callable(
            getattr(command_source, "read_commands", None)
        ):
            raise TypeError("command_source must expose commands or read_commands")
        if self._command_source is not None and self._command_source is not command_source:
            raise MembershipError("a different command source is already configured")
        self._command_source = command_source

    def _authorize_governance(
        self, action: str, payload: dict[str, Any],
        certificate: object | None, *, now: int | None = None,
        historical_time: int | None = None,
    ) -> None:
        if certificate is None:
            if self._governance_required:
                raise MembershipError("a governance certificate is required for membership mutation")
            return
        if self._governance_authority is None:
            raise MembershipError("no governance authority is configured")
        try:
            if historical_time is not None:
                self._governance_authority.verify_historical_certificate(
                    certificate, action=action, payload=payload, now=historical_time,
                )
            else:
                self._governance_authority.verify_certificate(
                    certificate, action=action, payload=payload, now=now
                )
        except Exception as exc:
            raise MembershipError("membership mutation is not authorized by governance") from exc


    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.database_path, timeout=15, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 15000")
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    @staticmethod
    def _ids(values: Iterable[str], field: str) -> tuple[str, ...]:
        if isinstance(values, (str, bytes)):
            raise ValueError(f"{field} must be a collection of destination IDs")
        try:
            result = tuple(values)
        except TypeError as exc:
            raise ValueError(f"{field} must be iterable") from exc
        if any(not isinstance(x, str) or not x.strip() or len(x) > 256 for x in result):
            raise ValueError(f"{field} must contain non-empty destination IDs of at most 256 characters")
        if len(set(result)) != len(result):
            raise ValueError(f"{field} contains duplicate destination IDs")
        return tuple(sorted(result))

    @staticmethod
    def _json(value: object) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

    def _append_event(
        self, conn: sqlite3.Connection, revision: int, event_type: str, details: dict[str, object]
    ) -> None:
        previous = conn.execute(
            "SELECT event_hash FROM membership_audit WHERE group_id=? ORDER BY event_id DESC LIMIT 1",
            (self.group_id,),
        ).fetchone()
        previous_hash = previous["event_hash"] if previous else GENESIS_HASH
        event_json = self._json({"type": event_type, "details": details})
        event_hash = hashlib.sha256(
            (previous_hash + event_json).encode("utf-8")
        ).hexdigest()
        conn.execute(
            "INSERT INTO membership_audit(group_id, revision, event_type, event_json, "
            "previous_event_hash, event_hash) VALUES (?, ?, ?, ?, ?, ?)",
            (self.group_id, revision, event_type, event_json, previous_hash, event_hash),
        )

    def _latest_committed(self, conn: sqlite3.Connection) -> sqlite3.Row | None:
        return conn.execute(
            "SELECT revision, revision_hash, active_json, fencing_json "
            "FROM membership_revisions WHERE group_id=? AND status='COMMITTED' "
            "ORDER BY revision DESC LIMIT 1",
            (self.group_id,),
        ).fetchone()

    def propose(
        self,
        revision_id: str,
        *,
        coordinator_epoch: int,
        active_destinations: Iterable[str],
        fencing_destinations: Iterable[str],
        actor: str,
        reason: str,
        governance_certificate: object | None = None,
        governance_action: str = "MEMBERSHIP_PROPOSE",
        governance_event_hash: str | None = None,
        governance_event_time: int | None = None,
    ) -> dict[str, object]:
        if not isinstance(revision_id, str) or not revision_id.strip() or len(revision_id) > 128:
            raise ValueError("revision_id must be a non-empty string of at most 128 characters")
        if isinstance(coordinator_epoch, bool) or not isinstance(coordinator_epoch, int) or coordinator_epoch < 1:
            raise ValueError("coordinator_epoch must be a positive integer")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 256:
            raise ValueError("actor must be a non-empty string of at most 256 characters")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
            raise ValueError("reason must be a non-empty string of at most 2000 characters")
        if governance_action not in {"MEMBERSHIP_PROPOSE", "MEMBERSHIP_CHANGE"}:
            raise ValueError("unsupported membership governance action")
        if governance_event_hash is not None and (
            not isinstance(governance_event_hash, str) or len(governance_event_hash) != 64
            or any(character not in "0123456789abcdef" for character in governance_event_hash)
        ):
            raise ValueError("governance_event_hash must be a lowercase SHA-256 hash")
        if governance_event_hash is not None and governance_action != "MEMBERSHIP_CHANGE":
            raise ValueError("governance event receipts are reserved for MEMBERSHIP_CHANGE")
        if governance_event_hash is not None and (
            governance_certificate is None or governance_event_time is None
        ):
            raise ValueError("governance certificate and event time are required with an event hash")
        if governance_event_hash is None and governance_event_time is not None:
            raise ValueError("governance_event_time requires a governance event hash")
        if governance_event_time is not None and (
            type(governance_event_time) is not int or governance_event_time < 0
        ):
            raise ValueError("governance_event_time must be a non-negative UTC Unix millisecond timestamp")

        active = self._ids(active_destinations, "active_destinations")
        fencing = self._ids(fencing_destinations, "fencing_destinations")
        if not active:
            raise ValueError("at least one active destination is required")
        if not set(active).issubset(fencing):
            raise ValueError("every active destination must be a fencing participant")

        authorization = {
            "group_id": self.group_id, "revision_id": revision_id,
            "coordinator_epoch": coordinator_epoch,
            "active_destinations": list(active),
            "fencing_destinations": list(fencing),
            "actor": actor, "reason": reason,
        }
        active_json, fencing_json = self._json(active), self._json(fencing)
        payload_hash = hashlib.sha256(
            b"HexaHive:MembershipChangeEvent:v1\\x00" + self._json(authorization).encode("utf-8")
        ).hexdigest()
        self._authorize_governance(
            governance_action, authorization, governance_certificate,
            historical_time=governance_event_time,
        )
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            if governance_event_hash is not None:
                receipt = conn.execute("""
                    SELECT action,payload_hash,result_json FROM membership_event_applications
                    WHERE event_hash=?
                """, (governance_event_hash,)).fetchone()
                if receipt is not None:
                    if receipt["action"] != governance_action or receipt["payload_hash"] != payload_hash:
                        conn.rollback()
                        raise MembershipError("governance event hash conflicts with a different membership change")
                    result = json.loads(receipt["result_json"])
                    conn.commit()
                    return self.get_revision_by_id(result["revision_id"])
            pending = conn.execute(
                "SELECT revision_id FROM membership_revisions WHERE group_id=? "
                "AND status IN ('PREPARING','READY')", (self.group_id,)
            ).fetchone()
            if pending:
                conn.rollback()
                raise MembershipError("another membership revision is still pending")
            latest = self._latest_committed(conn)
            last_number = conn.execute(
                "SELECT COALESCE(MAX(revision), 0) FROM membership_revisions WHERE group_id=?",
                (self.group_id,),
            ).fetchone()[0]
            revision = last_number + 1
            previous_hash = latest["revision_hash"] if latest else GENESIS_HASH
            material = {
                "group_id": self.group_id, "revision": revision, "revision_id": revision_id,
                "coordinator_epoch": coordinator_epoch, "active": active,
                "fencing": fencing, "previous_hash": previous_hash,
                "actor": actor, "reason": reason,
            }
            revision_hash = hashlib.sha256(self._json(material).encode("utf-8")).hexdigest()
            try:
                conn.execute(
                    "INSERT INTO membership_revisions(group_id, revision, revision_id, "
                    "coordinator_epoch, active_json, fencing_json, previous_hash, "
                    "revision_hash, actor, reason, status) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PREPARING')",
                    (self.group_id, revision, revision_id, coordinator_epoch, active_json,
                     fencing_json, previous_hash, revision_hash, actor, reason),
                )
            except sqlite3.IntegrityError as exc:
                conn.rollback()
                raise MembershipError("revision ID already exists or another revision is pending") from exc
            self._append_event(conn, revision, "PROPOSED", material)
            if governance_event_hash is not None:
                result_json = json.dumps(
                    {"revision_id": revision_id, "revision": revision},
                    sort_keys=True, separators=(",", ":"),
                )
                conn.execute("""
                    INSERT INTO membership_event_applications
                    (event_hash,action,payload_hash,result_json)
                    VALUES(?,?,?,?)
                """, (governance_event_hash, governance_action, payload_hash, result_json))
            conn.commit()
        return self.get_revision(revision)


    def mark_ready(self, revision_id: str, *, installed_fencing_destinations: Iterable[str]) -> dict[str, object]:
        if self._governance_required:
            raise MembershipError("direct READY transitions are disabled; use mark_ready_from_barrier")
        return self._mark_ready(
            revision_id, installed_fencing_destinations=installed_fencing_destinations
        )

    def _mark_ready(self, revision_id: str, *, installed_fencing_destinations: Iterable[str]) -> dict[str, object]:
        installed = self._ids(installed_fencing_destinations, "installed_fencing_destinations")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT revision, fencing_json, status FROM membership_revisions "
                "WHERE group_id=? AND revision_id=?", (self.group_id, revision_id)
            ).fetchone()
            if row is None:
                conn.rollback()
                raise MembershipError("unknown revision")
            expected = tuple(json.loads(row["fencing_json"]))
            if row["status"] == "READY":
                if installed != expected:
                    conn.rollback()
                    raise MembershipError("installed fencing set differs from revision manifest")
                conn.commit()
                return self.get_revision(row["revision"])
            if row["status"] != "PREPARING":
                conn.rollback()
                raise MembershipError("only a PREPARING revision can become READY")
            if installed != expected:
                conn.rollback()
                raise MembershipError("all and only fencing participants must install the epoch")
            conn.execute(
                "UPDATE membership_revisions SET status='READY' WHERE group_id=? AND revision=?",
                (self.group_id, row["revision"]),
            )
            self._append_event(conn, row["revision"], "READY", {"installed_fencing_destinations": installed})
            conn.commit()
        return self.get_revision(row["revision"])

    def mark_ready_from_barrier(self, revision_id: str, barrier: object, leader: object) -> dict[str, object]:
        """Mark READY only from a matching, fully installed destination barrier.

        The barrier must expose status(epoch) and is_ready(leader). Its
        destination IDs must exactly match this revision's fencing manifest.
        This binds the local membership workflow to the existing barrier
        implementation instead of trusting an arbitrary ID list.
        """
        from .coordination import LeaderRecord

        if not isinstance(leader, LeaderRecord) or leader.group_id != self.group_id:
            raise MembershipError("leader group does not match membership ledger")
        if not callable(getattr(barrier, "status", None)) or not callable(
            getattr(barrier, "is_ready", None)
        ):
            raise ValueError("barrier must expose status(epoch) and is_ready(leader)")
        if self._governance_required and barrier is not self._trusted_barrier:
            raise MembershipError("barrier is not the trusted configured destination barrier")
        revision = self.get_revision_by_id(revision_id)
        if revision["coordinator_epoch"] != leader.epoch:
            raise MembershipError("leader epoch does not match membership revision")
        status = barrier.status(leader.epoch)
        if status.get("status") == "UNKNOWN":
            raise MembershipError("destination fencing barrier is not complete")
        barrier_coordinator = status.get("coordinator_id")
        if barrier_coordinator is not None and barrier_coordinator != leader.coordinator_id:
            raise MembershipError("barrier coordinator does not match leader")
        configured = tuple(sorted(item["id"] for item in status.get("destinations", [])))
        expected = tuple(revision["fencing_destinations"])
        if configured != expected:
            raise MembershipError("barrier destination set differs from revision fencing manifest")
        if status.get("status") != "COMPLETE" or not barrier.is_ready(leader):
            raise MembershipError("destination fencing barrier is not complete")
        installed = tuple(sorted(
            item["id"] for item in status["destinations"] if item.get("status") == "INSTALLED"
        ))
        return self._mark_ready(revision_id, installed_fencing_destinations=installed)

    def get_revision_by_id(self, revision_id: str) -> dict[str, object]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT revision FROM membership_revisions WHERE group_id=? AND revision_id=?",
                (self.group_id, revision_id),
            ).fetchone()
        if row is None:
            raise MembershipError("unknown revision")
        return self.get_revision(row["revision"])

    def commit_via_dispatcher(
        self, revision_id: str, *, actor: str, dispatcher: object,
        barrier: object, leader: object,
        governance_certificate: object | None = None,
    ) -> dict[str, object]:
        """Commit membership as a command at the coordinator's fenced boundary.

        The dispatcher command journal is the authoritative commit order. Its
        append checks the current leader epoch atomically with the command
        insert. The local membership ledger is a projection: if the process
        crashes after append but before projection update, retrying the same
        deterministic command ID is idempotent and completes the projection.
        """
        from .coordination import LeaderRecord

        if not isinstance(leader, LeaderRecord):
            raise MembershipError("leader must be a LeaderRecord")
        if getattr(dispatcher, "group_id", None) != self.group_id:
            raise MembershipError("dispatcher group does not match membership ledger")
        if self._governance_required and barrier is not self._trusted_barrier:
            raise MembershipError("commit requires the trusted configured destination barrier")
        if self._governance_required and dispatcher is not self._trusted_dispatcher:
            raise MembershipError("commit requires the trusted configured fenced dispatcher")
        dispatch = getattr(dispatcher, "dispatch", None)
        if not callable(dispatch):
            raise ValueError("dispatcher must expose dispatch(leader, command_id, payload)")
        revision = self.get_revision_by_id(revision_id)
        if revision["status"] == "COMMITTED":
            return revision
        self.mark_ready_from_barrier(revision_id, barrier, leader)
        revision = self.get_revision_by_id(revision_id)
        if revision["status"] != "READY":
            raise MembershipError("revision must be READY before authoritative commit")
        command_digest = hashlib.sha256(
            f"{self.group_id}:{revision_id}".encode("utf-8")
        ).hexdigest()
        command_id = f"membership-commit-{command_digest}"
        commit_authorization = {
            "group_id": self.group_id, "revision_id": revision_id,
            "revision_hash": revision["revision_hash"],
            "coordinator_epoch": leader.epoch, "actor": actor,
        }
        self._authorize_governance(
            "MEMBERSHIP_COMMIT", commit_authorization, governance_certificate
        )
        payload = {
            "type": "MEMBERSHIP_COMMIT",
            "group_id": self.group_id,
            "revision": revision["revision"],
            "revision_id": revision_id,
            "revision_hash": revision["revision_hash"],
            "coordinator_epoch": leader.epoch,
            "active_destinations": revision["active_destinations"],
            "fencing_destinations": revision["fencing_destinations"],
            "actor": actor,
        }
        if governance_certificate is not None:
            payload["governance_certificate"] = governance_certificate.to_dict()
        event_id = dispatch(leader, command_id, payload)
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1:
            raise MembershipError("dispatcher returned an invalid command event ID")
        if self._governance_required:
            read_commands = getattr(dispatcher, "read_commands", None)
            if not callable(read_commands):
                raise MembershipError("governance-protected dispatcher must read back its fenced command")
            recorded = read_commands(after_event_id=event_id - 1, limit=1)
            if not any(
                item.get("event_id") == event_id
                and item.get("epoch") == leader.epoch
                and item.get("coordinator_id") == leader.coordinator_id
                and item.get("command_id") == command_id
                and item.get("payload") == payload
                for item in recorded
            ):
                raise MembershipError("dispatcher did not persist the exact governance-approved command")
        return self._commit(
            revision_id, actor=actor, command_event_id=event_id,
            governance_certificate=governance_certificate,
        )

    def apply_commit_event(self, event: dict[str, object]) -> dict[str, object]:
        """Idempotently project one authoritative MEMBERSHIP_COMMIT journal event.

        The caller must supply an event read from this group's fenced command
        journal. This method validates the event binding and applies the local
        projection in one SQLite transaction. It does not independently prove
        that a remote/distributed journal is authoritative.
        """
        if not isinstance(event, dict):
            raise MembershipError("command event must be an object")
        event_id = event.get("event_id")
        epoch = event.get("epoch")
        payload = event.get("payload")
        command_id = event.get("command_id")
        if isinstance(event_id, bool) or not isinstance(event_id, int) or event_id < 1:
            raise MembershipError("command event has an invalid event_id")
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 1:
            raise MembershipError("command event has an invalid epoch")
        if not isinstance(payload, dict) or payload.get("type") != "MEMBERSHIP_COMMIT":
            raise MembershipError("command event is not a MEMBERSHIP_COMMIT")
        if payload.get("group_id") != self.group_id:
            raise MembershipError("command event group does not match membership ledger")
        revision_id = payload.get("revision_id")
        if not isinstance(revision_id, str) or not revision_id.strip():
            raise MembershipError("command event has an invalid revision_id")
        digest = hashlib.sha256(f"{self.group_id}:{revision_id}".encode("utf-8")).hexdigest()
        if command_id != f"membership-commit-{digest}":
            raise MembershipError("command ID does not match membership revision")
        if payload.get("coordinator_epoch") != epoch:
            raise MembershipError("command event epoch binding is inconsistent")
        actor = payload.get("actor")
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 256:
            raise MembershipError("command event has an invalid actor")
        if self._governance_required:
            source = self._command_source
            if source is None:
                raise MembershipError("governance-protected projection requires a trusted command journal source")
            if callable(getattr(source, "commands", None)):
                recorded = source.commands(
                    self.group_id, after_event_id=event_id - 1, limit=1
                )
            else:
                recorded = source.read_commands(after_event_id=event_id - 1, limit=1)
            if not any(candidate == event for candidate in recorded):
                raise MembershipError("projection event does not match the trusted command journal")
        revision_for_auth = self.get_revision_by_id(revision_id)
        commit_authorization = {
            "group_id": self.group_id, "revision_id": revision_id,
            "revision_hash": revision_for_auth["revision_hash"],
            "coordinator_epoch": epoch, "actor": actor,
        }
        raw_certificate = payload.get("governance_certificate")
        certificate = None
        if raw_certificate is not None:
            from .governance import GovernanceCertificate
            try:
                certificate = GovernanceCertificate.from_dict(raw_certificate)
            except Exception as exc:
                raise MembershipError("command event contains an invalid governance certificate") from exc
        command_time: int | None = None
        if certificate is not None:
            created_at = event.get("created_at")
            if not isinstance(created_at, str):
                raise MembershipError("governance-protected command event requires created_at")
            try:
                parsed_time = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
                if parsed_time.tzinfo is None:
                    raise ValueError("timezone is required")
                command_time = int(parsed_time.astimezone(timezone.utc).timestamp() * 1000)
            except ValueError as exc:
                raise MembershipError("command event has an invalid created_at timestamp") from exc
        self._authorize_governance(
            "MEMBERSHIP_COMMIT", commit_authorization, certificate,
            now=command_time,
        )

        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT revision, coordinator_epoch, active_json, fencing_json, "
                "revision_hash, status FROM membership_revisions "
                "WHERE group_id=? AND revision_id=?",
                (self.group_id, revision_id),
            ).fetchone()
            if row is None:
                conn.rollback()
                raise MembershipError("command event references an unknown revision")
            expected_active = json.loads(row["active_json"])
            expected_fencing = json.loads(row["fencing_json"])
            if (
                payload.get("revision") != row["revision"]
                or payload.get("revision_hash") != row["revision_hash"]
                or epoch != row["coordinator_epoch"]
                or payload.get("active_destinations") != expected_active
                or payload.get("fencing_destinations") != expected_fencing
            ):
                conn.rollback()
                raise MembershipError("command event does not match the stored revision")
            if row["status"] == "COMMITTED":
                prior = conn.execute(
                    "SELECT event_json FROM membership_audit WHERE group_id=? "
                    "AND revision=? AND event_type='COMMITTED' ORDER BY event_id DESC LIMIT 1",
                    (self.group_id, row["revision"]),
                ).fetchone()
                if prior is None:
                    conn.rollback()
                    raise MembershipError("committed revision is missing its audit event")
                details = json.loads(prior["event_json"])["details"]
                if details.get("command_event_id") != event_id:
                    conn.rollback()
                    raise MembershipError("revision was committed by a different command event")
                conn.commit()
                return self.get_revision(row["revision"])
            if row["status"] != "READY":
                conn.rollback()
                raise MembershipError("only a READY revision can be projected as committed")
            conn.execute(
                "UPDATE membership_revisions SET status='COMMITTED' "
                "WHERE group_id=? AND revision=?",
                (self.group_id, row["revision"]),
            )
            self._append_event(
                conn, row["revision"], "COMMITTED",
                {"actor": actor, "revision_hash": row["revision_hash"],
                 "command_event_id": event_id},
            )
            conn.commit()
        return self.get_revision(row["revision"])

    def commit_from_barrier(
        self, revision_id: str, *, actor: str, barrier: object, leader: object,
        governance_certificate: object | None = None,
    ) -> dict[str, object]:
        """Revalidate the live barrier before commit (not cross-store atomic).

        A takeover can still race between the barrier read and this ledger's
        SQLite transaction. Production must move both under one consensus-
        backed serialization boundary.
        """
        self.mark_ready_from_barrier(revision_id, barrier, leader)
        return self.commit(
            revision_id, actor=actor, governance_certificate=governance_certificate
        )

    def commit(
        self, revision_id: str, *, actor: str, command_event_id: int | None = None,
        governance_certificate: object | None = None,
    ) -> dict[str, object]:
        if self._governance_required:
            raise MembershipError(
                "direct membership commit is disabled; use the fenced dispatcher or journal projection"
            )
        return self._commit(
            revision_id, actor=actor, command_event_id=command_event_id,
            governance_certificate=governance_certificate,
        )

    def _commit(
        self, revision_id: str, *, actor: str, command_event_id: int | None = None,
        governance_certificate: object | None = None,
    ) -> dict[str, object]:
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 256:
            raise ValueError("actor must be a non-empty string of at most 256 characters")
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT revision, coordinator_epoch, revision_hash, status FROM membership_revisions "
                "WHERE group_id=? AND revision_id=?", (self.group_id, revision_id)
            ).fetchone()
            if row is None:
                conn.rollback()
                raise MembershipError("unknown revision")
            if row["status"] != "READY":
                conn.rollback()
                raise MembershipError("revision cannot commit before the fencing barrier is READY")
            self._authorize_governance(
                "MEMBERSHIP_COMMIT",
                {
                    "group_id": self.group_id, "revision_id": revision_id,
                    "revision_hash": row["revision_hash"],
                    "coordinator_epoch": row["coordinator_epoch"], "actor": actor,
                },
                governance_certificate,
            )
            conn.execute(
                "UPDATE membership_revisions SET status='COMMITTED' WHERE group_id=? AND revision=?",
                (self.group_id, row["revision"]),
            )
            details: dict[str, object] = {
                "actor": actor, "revision_hash": row["revision_hash"]
            }
            if command_event_id is not None:
                if isinstance(command_event_id, bool) or not isinstance(command_event_id, int) or command_event_id < 1:
                    conn.rollback()
                    raise ValueError("command_event_id must be a positive integer")
                details["command_event_id"] = command_event_id
            self._append_event(conn, row["revision"], "COMMITTED", details)
            conn.commit()
        return self.get_revision(row["revision"])

    def abort(
        self, revision_id: str, *, actor: str, reason: str,
        governance_certificate: object | None = None,
    ) -> dict[str, object]:
        if not isinstance(actor, str) or not actor.strip() or len(actor) > 256:
            raise ValueError("actor must be a non-empty string of at most 256 characters")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
            raise ValueError("reason must be a non-empty string of at most 2000 characters")
        revision_for_auth = self.get_revision_by_id(revision_id)
        self._authorize_governance(
            "MEMBERSHIP_ABORT",
            {
                "group_id": self.group_id, "revision_id": revision_id,
                "revision_hash": revision_for_auth["revision_hash"],
                "actor": actor, "reason": reason,
            },
            governance_certificate,
        )
        with closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT revision, status FROM membership_revisions "
                "WHERE group_id=? AND revision_id=?", (self.group_id, revision_id)
            ).fetchone()
            if row is None:
                conn.rollback()
                raise MembershipError("unknown revision")
            if row["status"] not in {"PREPARING", "READY"}:
                conn.rollback()
                raise MembershipError("only a pending revision can be aborted")
            conn.execute(
                "UPDATE membership_revisions SET status='ABORTED' WHERE group_id=? AND revision=?",
                (self.group_id, row["revision"]),
            )
            self._append_event(conn, row["revision"], "ABORTED", {"actor": actor, "reason": reason})
            conn.commit()
        return self.get_revision(row["revision"])

    def get_revision(self, revision: int) -> dict[str, object]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM membership_revisions WHERE group_id=? AND revision=?",
                (self.group_id, revision),
            ).fetchone()
        if row is None:
            raise MembershipError("unknown revision")
        return {
            "group_id": row["group_id"], "revision": row["revision"],
            "revision_id": row["revision_id"], "coordinator_epoch": row["coordinator_epoch"],
            "active_destinations": json.loads(row["active_json"]),
            "fencing_destinations": json.loads(row["fencing_json"]),
            "previous_hash": row["previous_hash"], "revision_hash": row["revision_hash"],
            "actor": row["actor"], "reason": row["reason"], "status": row["status"],
            "created_at": row["created_at"],
        }

    def current(self) -> dict[str, object] | None:
        with closing(self._connect()) as conn:
            row = self._latest_committed(conn)
        return self.get_revision(row["revision"]) if row else None

    def audit_events(self) -> list[dict[str, object]]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT event_id, revision, event_type, event_json, previous_event_hash, "
                "event_hash, created_at FROM membership_audit WHERE group_id=? ORDER BY event_id",
                (self.group_id,),
            ).fetchall()
        return [{
            "event_id": r["event_id"], "revision": r["revision"],
            "event_type": r["event_type"], "event": json.loads(r["event_json"]),
            "previous_event_hash": r["previous_event_hash"],
            "event_hash": r["event_hash"], "created_at": r["created_at"],
        } for r in rows]

    def verify_audit_chain(self) -> bool:
        previous = GENESIS_HASH
        for event in self.audit_events():
            expected = hashlib.sha256(
                (previous + self._json(event["event"])).encode("utf-8")
            ).hexdigest()
            if event["previous_event_hash"] != previous or event["event_hash"] != expected:
                return False
            previous = event["event_hash"]
        return True
