from __future__ import annotations

import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import Event, Thread

import pytest

from hexahive.backup_audit import BackupAuditError, BackupAuditLog
from hexahive.backup_manifest import BackupManifest, BackupPolicy
from hexahive.backup_runner import BackupRunCoordinator
from hexahive.backup_schedule import BackupSchedule, BackupScheduleError
from hexahive.backup_store import BackupGenerationStore


PAYLOAD = b"audited backup fixture"


def make_generation(tmp_path, generation_id="audit-generation"):
    source = tmp_path / f"{generation_id}.source"
    source.write_bytes(PAYLOAD)
    store = BackupGenerationStore(
        tmp_path / "store",
        BackupPolicy(interval_seconds=300, retention_generations=2, max_snapshot_bytes=1024),
    )
    manifest = BackupManifest(
        schema_version=1,
        generation_id=generation_id,
        created_at="2026-12-30T07:00:00Z",
        etcd_version="3.7.5",
        environment="test",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(PAYLOAD),
        snapshot_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
        revision=17,
        total_key=4,
        total_size_bytes=len(PAYLOAD),
    )
    return store.publish(source, manifest)


def test_schedule_is_immediately_due_without_previous_success():
    schedule = BackupSchedule(interval_seconds=300)
    now = datetime(2026, 12, 30, 7, 0, tzinfo=timezone.utc)

    assert schedule.is_due(now=now, last_success_at=None)
    assert schedule.next_due(now=now, last_success_at=None) == now


def test_schedule_respects_interval_and_one_catchup_due_time():
    schedule = BackupSchedule(interval_seconds=300)
    last = datetime(2026, 12, 30, 7, 0, tzinfo=timezone.utc)

    assert not schedule.is_due(now=last + timedelta(seconds=299), last_success_at=last)
    assert schedule.is_due(now=last + timedelta(seconds=300), last_success_at=last)
    # A late invocation produces one due run, not a series of missed-run bursts.
    assert schedule.is_due(now=last + timedelta(hours=4), last_success_at=last)
    assert schedule.next_due(now=last + timedelta(hours=4), last_success_at=last) == last + timedelta(seconds=300)


def test_schedule_rejects_naive_datetime_and_invalid_interval():
    with pytest.raises(BackupScheduleError, match="timezone-aware"):
        BackupSchedule(60).is_due(
            now=datetime(2026, 12, 30, 7, 0),
            last_success_at=None,
        )
    with pytest.raises(BackupScheduleError, match="positive integer"):
        BackupSchedule(1.5)


def test_audit_log_appends_allowlisted_secret_free_events(tmp_path):
    log = BackupAuditLog(tmp_path / "audit" / "events.jsonl")
    event = log.record(
        "backup_completed",
        operation_id="operation-1",
        result="success",
        generation_id="generation-1",
        snapshot_revision=12,
        snapshot_sha256="a" * 64,
        elapsed_ms=125,
    )

    assert event["event_type"] == "backup_completed"
    assert log.read_events() == (event,)
    raw = (tmp_path / "audit" / "events.jsonl").read_text(encoding="utf-8")
    assert "password" not in raw
    assert (tmp_path / "audit" / "events.jsonl").stat().st_mode & 0o077 == 0


def test_audit_log_rejects_unknown_event_and_invalid_digest(tmp_path):
    log = BackupAuditLog(tmp_path / "events.jsonl")
    with pytest.raises(BackupAuditError, match="unsupported"):
        log.record("arbitrary", operation_id="op", result="success")
    with pytest.raises(BackupAuditError, match="sha256"):
        log.record(
            "backup_completed",
            operation_id="op",
            result="success",
            snapshot_sha256="not-a-digest",
        )


def test_audit_log_serializes_concurrent_appends(tmp_path):
    log = BackupAuditLog(tmp_path / "events.jsonl")

    def append(index):
        log.record("backup_started", operation_id=f"op-{index}", result="started")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(append, range(40)))

    events = log.read_events()
    assert len(events) == 40
    assert len({event["operation_id"] for event in events}) == 40


def test_audit_log_rejects_symlinked_file(tmp_path):
    target = tmp_path / "outside.jsonl"
    target.write_text("", encoding="utf-8")
    link = tmp_path / "audit.jsonl"
    link.symlink_to(target)

    with pytest.raises(BackupAuditError, match="safely open"):
        BackupAuditLog(link).record("backup_started", operation_id="op", result="started")


def test_run_coordinator_audits_verified_success(tmp_path):
    generation = make_generation(tmp_path)
    log = BackupAuditLog(tmp_path / "audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "run-root", log)

    result = coordinator.run_once(lambda: generation)

    assert result == generation
    events = log.read_events()
    assert [event["event_type"] for event in events] == ["backup_started", "backup_completed"]
    assert events[-1]["generation_id"] == "audit-generation"
    assert events[-1]["snapshot_revision"] == 17
    assert events[-1]["snapshot_sha256"] == hashlib.sha256(PAYLOAD).hexdigest()


def test_run_coordinator_audits_failure_without_leaking_exception_text(tmp_path):
    log = BackupAuditLog(tmp_path / "audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "run-root", log)

    def fail():
        raise RuntimeError("private-password=do-not-log")

    with pytest.raises(RuntimeError, match="private-password"):
        coordinator.run_once(fail)

    events = log.read_events()
    assert [event["event_type"] for event in events] == ["backup_started", "backup_failed"]
    assert events[-1]["error_code"] == "RuntimeError"
    assert "do-not-log" not in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")


def test_run_coordinator_skips_overlapping_invocation(tmp_path):
    generation = make_generation(tmp_path)
    log = BackupAuditLog(tmp_path / "audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "run-root", log)
    entered = Event()
    release = Event()

    def slow_operation():
        entered.set()
        assert release.wait(timeout=5)
        return generation

    first_result = []
    worker = Thread(target=lambda: first_result.append(coordinator.run_once(slow_operation)))
    worker.start()
    assert entered.wait(timeout=5)

    skipped = coordinator.run_once(lambda: generation)
    release.set()
    worker.join(timeout=5)

    assert not worker.is_alive()
    assert skipped is None
    assert first_result == [generation]
    assert any(event["event_type"] == "backup_skipped" for event in log.read_events())


def test_run_coordinator_refuses_unverified_generation(tmp_path):
    log = BackupAuditLog(tmp_path / "audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "run-root", log)
    invalid = tmp_path / "not-a-generation"
    invalid.mkdir()

    with pytest.raises(Exception):
        coordinator.run_once(lambda: invalid)

    events = log.read_events()
    assert events[-1]["event_type"] == "backup_failed"
