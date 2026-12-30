from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

from hexahive.backup_audit import BackupAuditLog
from hexahive.backup_manifest import BackupManifest, BackupPolicy
from hexahive.backup_runner import BackupRunCoordinator
from hexahive.backup_schedule import BackupSchedule
from hexahive.backup_service import EtcdBackupService
from hexahive.backup_store import BackupGenerationStore


PAYLOAD = b"service integration snapshot"


class FakeAdapter:
    def __init__(self, store, *, clock):
        self.store = store
        self.clock = clock
        self.counter = 0

    def create(self, *, generation_id=None):
        self.counter += 1
        identifier = generation_id or f"service-generation-{self.counter}"
        source = self.store.root.parent / f"{identifier}.source"
        source.write_bytes(PAYLOAD)
        manifest = BackupManifest(
            schema_version=1,
            generation_id=identifier,
            created_at=self.clock().isoformat().replace("+00:00", "Z"),
            etcd_version="3.7.5",
            environment="test",
            snapshot_file="snapshot.db",
            snapshot_size_bytes=len(PAYLOAD),
            snapshot_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
            revision=self.counter,
            total_key=1,
            total_size_bytes=len(PAYLOAD),
        )
        return self.store.publish(source, manifest)


def test_service_runs_immediately_then_only_when_interval_is_due(tmp_path):
    current = datetime.now(timezone.utc)
    clock = lambda: current
    store = BackupGenerationStore(
        tmp_path / "store",
        BackupPolicy(interval_seconds=60, retention_generations=3, max_snapshot_bytes=1024),
    )
    adapter = FakeAdapter(store, clock=clock)
    audit = BackupAuditLog(tmp_path / "audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "run", audit)
    service = EtcdBackupService(adapter, BackupSchedule(60), coordinator, audit)

    first = service.run_if_due(now=current)
    assert first is not None
    assert adapter.counter == 1

    first_success = datetime.fromisoformat(
        next(event for event in audit.read_events() if event["event_type"] == "backup_completed")["timestamp"].replace("Z", "+00:00")
    )
    assert service.run_if_due(now=first_success + timedelta(seconds=59)) is None
    assert adapter.counter == 1

    second = service.run_if_due(now=first_success + timedelta(seconds=60))
    assert second is not None
    assert adapter.counter == 2

    events = audit.read_events()
    completed = [event for event in events if event["event_type"] == "backup_completed"]
    assert len(completed) == 2


def test_service_does_not_burst_after_long_scheduler_outage(tmp_path):
    current = datetime.now(timezone.utc)
    store = BackupGenerationStore(
        tmp_path / "store",
        BackupPolicy(interval_seconds=60, retention_generations=3, max_snapshot_bytes=1024),
    )
    adapter = FakeAdapter(store, clock=lambda: current)
    audit = BackupAuditLog(tmp_path / "audit.jsonl")
    service = EtcdBackupService(
        adapter,
        BackupSchedule(60),
        BackupRunCoordinator(tmp_path / "run", audit),
        audit,
    )

    service.run_if_due(now=current)
    first_success = datetime.fromisoformat(
        next(event for event in audit.read_events() if event["event_type"] == "backup_completed")["timestamp"].replace("Z", "+00:00")
    )
    late = first_success + timedelta(hours=5)
    service.run_if_due(now=late)
    assert adapter.counter == 2
    latest_success = [
        datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        for event in audit.read_events()
        if event["event_type"] == "backup_completed"
    ][-1]
    assert service.run_if_due(now=latest_success + timedelta(seconds=1)) is None
    assert adapter.counter == 2
