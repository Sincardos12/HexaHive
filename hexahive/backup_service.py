"""One-shot etcd backup service joining schedule, adapter, store runner, and audit."""
from __future__ import annotations

from datetime import datetime, timezone
import uuid
from pathlib import Path
from typing import Protocol

from .backup_audit import BackupAuditError, BackupAuditLog
from .backup_runner import BackupRunCoordinator
from .backup_schedule import BackupSchedule, BackupScheduleError
from .backup_store import BackupGenerationStore, BackupStoreError


class SnapshotBackupAdapter(Protocol):
    def create(self, *, generation_id: str | None = None) -> Path: ...


class BackupServiceError(RuntimeError):
    """Raised when persisted audit schedule state cannot be interpreted."""


class EtcdBackupService:
    """Run an adapter once when due; an external scheduler calls run_if_due()."""

    def __init__(
        self,
        adapter: SnapshotBackupAdapter,
        schedule: BackupSchedule,
        coordinator: BackupRunCoordinator,
        audit: BackupAuditLog,
        retention_store: BackupGenerationStore | None = None,
    ) -> None:
        self.adapter = adapter
        self.schedule = schedule
        self.coordinator = coordinator
        self.audit = audit
        inferred_store = getattr(adapter, "store", None)
        self.retention_store = retention_store or (
            inferred_store if isinstance(inferred_store, BackupGenerationStore) else None
        )

    def _last_success(self) -> datetime | None:
        try:
            events = self.audit.read_events()
        except BackupAuditError as exc:
            raise BackupServiceError("cannot read backup audit schedule state") from exc
        for event in reversed(events):
            if event.get("event_type") == "backup_completed" and event.get("result") == "success":
                try:
                    value = datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
                except (KeyError, TypeError, ValueError) as exc:
                    raise BackupServiceError("latest successful backup audit timestamp is invalid") from exc
                if value.tzinfo is None or value.utcoffset() is None:
                    raise BackupServiceError("latest successful backup audit timestamp is not timezone-aware")
                return value.astimezone(timezone.utc)
        return None

    def run_if_due(self, *, now: datetime | None = None) -> Path | None:
        current = now or datetime.now(timezone.utc)
        last_success = self._last_success()
        try:
            due = self.schedule.is_due(now=current, last_success_at=last_success)
        except BackupScheduleError as exc:
            raise BackupServiceError("backup schedule evaluation failed") from exc
        if not due:
            return None
        generation = self.coordinator.run_once(self.adapter.create)
        if generation is None or self.retention_store is None:
            return generation
        retention_operation_id = f"retention-{uuid.uuid4().hex}"
        try:
            self.retention_store.prune_verified_generations(
                audit=self.audit,
                operation_id=retention_operation_id,
            )
        except Exception as exc:
            error_code = type(exc).__name__
            if not isinstance(error_code, str) or not error_code.isidentifier():
                error_code = "RetentionFailed"
            try:
                self.audit.record(
                    "generation_prune_aborted",
                    operation_id=retention_operation_id,
                    result="aborted",
                    error_code=error_code,
                )
            except BackupAuditError:
                pass
            raise BackupServiceError(
                "backup completed and verified, but automatic retention was aborted"
            ) from exc
        return generation
