from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from hexahive.backup_audit import BackupAuditLog
from hexahive.backup_manifest import BackupManifest, BackupPolicy
from hexahive.backup_runner import BackupRunCoordinator
from hexahive.backup_schedule import BackupSchedule
from hexahive.backup_service import BackupServiceError, EtcdBackupService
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



def test_service_runs_audited_retention_after_verified_backup_success(tmp_path):
    current = datetime.now(timezone.utc)
    store = BackupGenerationStore(
        tmp_path / "store",
        BackupPolicy(interval_seconds=60, retention_generations=1, max_snapshot_bytes=1024),
    )
    adapter = FakeAdapter(store, clock=lambda: current)
    audit = BackupAuditLog(tmp_path / "audit.jsonl")
    service = EtcdBackupService(
        adapter, BackupSchedule(60), BackupRunCoordinator(tmp_path / "run", audit), audit
    )

    first = service.run_if_due(now=current)
    first_success = datetime.fromisoformat(
        next(event for event in audit.read_events() if event["event_type"] == "backup_completed")["timestamp"].replace("Z", "+00:00")
    )
    second = service.run_if_due(now=first_success + timedelta(seconds=60))
    second_success = [
        datetime.fromisoformat(event["timestamp"].replace("Z", "+00:00"))
        for event in audit.read_events()
        if event["event_type"] == "backup_completed"
    ][-1]
    third = service.run_if_due(now=second_success + timedelta(seconds=60))

    assert first is not None and second is not None and third is not None
    assert adapter.counter == 3
    assert {path.name for path in store.generations_dir.iterdir()} == {third.name}
    events = audit.read_events()
    completed_positions = [
        index for index, event in enumerate(events)
        if event["event_type"] == "backup_completed"
    ]
    assert len(completed_positions) == 3
    assert [events[index + 1]["event_type"] for index in completed_positions[1:]] == [
        "generation_prune_started", "generation_prune_started",
    ]
    assert [event["event_type"] for event in events if event["event_type"] == "generation_pruned"] == [
        "generation_pruned", "generation_pruned",
    ]


def test_service_aborts_retention_without_deleting_when_generation_is_corrupt(tmp_path):
    current = datetime.now(timezone.utc)
    store = BackupGenerationStore(
        tmp_path / "store",
        BackupPolicy(interval_seconds=60, retention_generations=1, max_snapshot_bytes=1024),
    )
    adapter = FakeAdapter(store, clock=lambda: current)
    audit = BackupAuditLog(tmp_path / "audit.jsonl")
    service = EtcdBackupService(
        adapter, BackupSchedule(60), BackupRunCoordinator(tmp_path / "run", audit), audit
    )
    first = service.run_if_due(now=current)
    assert first is not None
    (first / "snapshot.db").write_bytes(b"corrupted")
    first_success = datetime.fromisoformat(
        next(event for event in audit.read_events() if event["event_type"] == "backup_completed")["timestamp"].replace("Z", "+00:00")
    )

    with pytest.raises(BackupServiceError, match="backup completed and verified"):
        service.run_if_due(now=first_success + timedelta(seconds=60))

    assert adapter.counter == 2
    assert first.exists()
    assert len(list(store.generations_dir.iterdir())) == 2
    events = audit.read_events()
    assert events[-1]["event_type"] == "generation_prune_aborted"
    assert events[-1]["result"] == "aborted"



def test_interrupted_backup_keeps_last_good_generation_and_skips_retention(tmp_path):
    current = datetime.now(timezone.utc)
    store = BackupGenerationStore(
        tmp_path / "store",
        BackupPolicy(interval_seconds=60, retention_generations=1, max_snapshot_bytes=1024),
    )

    class InterruptingAdapter(FakeAdapter):
        interrupt = False

        def create(self):
            if self.interrupt:
                partial = self.store.staging_dir / "interrupted-backup"
                partial.mkdir(parents=True, exist_ok=True)
                (partial / "snapshot.db").write_bytes(b"partial snapshot bytes")
                raise TimeoutError("simulated interrupted snapshot capture")
            return super().create()

    adapter = InterruptingAdapter(store, clock=lambda: current)
    audit = BackupAuditLog(tmp_path / "audit.jsonl")
    service = EtcdBackupService(
        adapter, BackupSchedule(60), BackupRunCoordinator(tmp_path / "run", audit), audit
    )
    last_good = service.run_if_due(now=current)
    assert last_good is not None
    last_success = datetime.fromisoformat(
        next(event for event in audit.read_events() if event["event_type"] == "backup_completed")["timestamp"].replace("Z", "+00:00")
    )

    adapter.interrupt = True
    with pytest.raises(TimeoutError, match="interrupted snapshot capture"):
        service.run_if_due(now=last_success + timedelta(seconds=60))

    assert {path.name for path in store.generations_dir.iterdir()} == {last_good.name}
    assert (store.staging_dir / "interrupted-backup" / "snapshot.db").read_bytes() == b"partial snapshot bytes"
    events = audit.read_events()
    assert events[-1]["event_type"] == "backup_failed"
    assert not any(event["event_type"].startswith("generation_prune_") for event in events)
