"""Append-only local backup audit events and one-shot run coordination."""
from __future__ import annotations

import fcntl
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class BackupAuditError(RuntimeError):
    """Raised when an audit event cannot be safely persisted."""


class BackupAuditLog:
    """Append-only JSONL audit log with owner-only permissions and fsync.

    This is operational local logging, not tamper-proof or remotely replicated
    evidence. The API intentionally accepts only an allow-listed set of fields.
    """

    _EVENT_TYPES = frozenset({
        "backup_started", "backup_completed", "backup_failed", "backup_skipped",
        "restore_started", "restore_completed", "restore_failed", "recovery_measured",
        "generation_prune_started", "generation_prune_failed", "generation_prune_aborted",
        "generation_pruned",
    })

    def __init__(self, path: str | os.PathLike[str]) -> None:
        self.path = Path(path)

    def record(
        self,
        event_type: str,
        *,
        operation_id: str,
        result: str,
        generation_id: str | None = None,
        error_code: str | None = None,
        snapshot_revision: int | None = None,
        snapshot_sha256: str | None = None,
        elapsed_ms: int | None = None,
        rpo_ms: int | None = None,
        rto_ms: int | None = None,
        snapshot_size_bytes: int | None = None,
        source_latest_revision: int | None = None,
        restored_latest_revision: int | None = None,
        markers_written: int | None = None,
        markers_restored: int | None = None,
        source_latest_marker_id: str | None = None,
        restored_latest_marker_id: str | None = None,
        timestamp: datetime | None = None,
    ) -> dict[str, Any]:
        if event_type not in self._EVENT_TYPES:
            raise BackupAuditError("unsupported audit event type")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", operation_id):
            raise BackupAuditError("operation_id is invalid")
        if not isinstance(result, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", result):
            raise BackupAuditError("audit result is invalid")
        if generation_id is not None and not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", generation_id
        ):
            raise BackupAuditError("generation_id is invalid")
        if error_code is not None and not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_code):
            raise BackupAuditError("error_code is invalid")
        if snapshot_revision is not None and (
            isinstance(snapshot_revision, bool) or not isinstance(snapshot_revision, int)
            or snapshot_revision < 0
        ):
            raise BackupAuditError("snapshot_revision is invalid")
        if snapshot_sha256 is not None and not re.fullmatch(r"[0-9a-f]{64}", snapshot_sha256):
            raise BackupAuditError("snapshot_sha256 is invalid")
        if elapsed_ms is not None and (
            isinstance(elapsed_ms, bool) or not isinstance(elapsed_ms, int) or elapsed_ms < 0
        ):
            raise BackupAuditError("elapsed_ms is invalid")
        for field, value in (
            ("rpo_ms", rpo_ms), ("rto_ms", rto_ms), ("snapshot_size_bytes", snapshot_size_bytes),
            ("source_latest_revision", source_latest_revision),
            ("restored_latest_revision", restored_latest_revision),
            ("markers_written", markers_written), ("markers_restored", markers_restored),
        ):
            minimum = 1 if field == "snapshot_size_bytes" else 0
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < minimum
            ):
                raise BackupAuditError(f"{field} is invalid")
        for field, value in (
            ("source_latest_marker_id", source_latest_marker_id),
            ("restored_latest_marker_id", restored_latest_marker_id),
        ):
            if value is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", value):
                raise BackupAuditError(f"{field} is invalid")

        event_time = timestamp or datetime.now(timezone.utc)
        if event_time.tzinfo is None or event_time.utcoffset() != timezone.utc.utcoffset(event_time):
            raise BackupAuditError("audit timestamp must be timezone-aware UTC")
        event: dict[str, Any] = {
            "timestamp": event_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
            "operation_id": operation_id,
            "event_type": event_type,
            "result": result,
        }
        optional = {
            "generation_id": generation_id,
            "error_code": error_code,
            "snapshot_revision": snapshot_revision,
            "snapshot_sha256": snapshot_sha256,
            "elapsed_ms": elapsed_ms,
            "rpo_ms": rpo_ms,
            "rto_ms": rto_ms,
            "snapshot_size_bytes": snapshot_size_bytes,
            "source_latest_revision": source_latest_revision,
            "restored_latest_revision": restored_latest_revision,
            "markers_written": markers_written,
            "markers_restored": markers_restored,
            "source_latest_marker_id": source_latest_marker_id,
            "restored_latest_marker_id": restored_latest_marker_id,
        }
        event.update({key: value for key, value in optional.items() if value is not None})
        line = (json.dumps(event, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()

        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.path.parent.is_symlink() or not self.path.parent.is_dir():
            raise BackupAuditError("audit directory must be a real directory")
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.path, flags, 0o600)
        except OSError as exc:
            raise BackupAuditError("cannot safely open audit log") from exc
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) & 0o077:
                raise BackupAuditError("audit log must be a private regular file")
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            view = memoryview(line)
            while view:
                written = os.write(descriptor, view)
                if written <= 0:
                    raise BackupAuditError("audit log write made no progress")
                view = view[written:]
            os.fsync(descriptor)
        except OSError as exc:
            raise BackupAuditError("cannot persist audit event") from exc
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)
        return event

    def read_events(self) -> tuple[dict[str, Any], ...]:
        if not self.path.exists():
            return ()
        if self.path.is_symlink():
            raise BackupAuditError("refusing symlinked audit log")
        try:
            descriptor = os.open(self.path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
                events = []
                for line_number, line in enumerate(stream, start=1):
                    try:
                        value = json.loads(line)
                    except json.JSONDecodeError as exc:
                        raise BackupAuditError(f"audit log is malformed at line {line_number}") from exc
                    if not isinstance(value, dict):
                        raise BackupAuditError(f"audit event at line {line_number} is not an object")
                    events.append(value)
                return tuple(events)
        except OSError as exc:
            raise BackupAuditError("cannot read audit log") from exc
