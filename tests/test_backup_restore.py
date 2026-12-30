from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from hexahive.backup_manifest import BackupManifest, BackupPolicy
from hexahive.backup_audit import BackupAuditLog
from hexahive.backup_restore import (
    EtcdSnapshotRestore,
    SnapshotRestoreConfig,
    SnapshotRestoreError,
)
from hexahive.backup_store import BackupGenerationStore


PAYLOAD = b"snapshot fixture for isolated restore"


def publish_generation(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    manifest = BackupManifest(
        schema_version=1,
        generation_id="restore-fixture",
        created_at="2026-12-30T08:00:00Z",
        etcd_version="3.7.5",
        environment="test",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(PAYLOAD),
        snapshot_sha256=hashlib.sha256(PAYLOAD).hexdigest(),
        revision=22,
        total_key=3,
        total_size_bytes=len(PAYLOAD),
    )
    store = BackupGenerationStore(
        tmp_path / "backup-store",
        BackupPolicy(interval_seconds=60, retention_generations=2, max_snapshot_bytes=1024),
    )
    return store.publish(source, manifest)


def test_restore_verifies_generation_and_invokes_etcdutl_in_new_directory(tmp_path):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "isolated" / "restored-data"
    destination.parent.mkdir()
    captured = {"commands": []}

    def runner(command, **kwargs):
        captured["commands"].append(command)
        captured["kwargs"] = kwargs
        if "status" in command:
            return subprocess.CompletedProcess(
                command, 0,
                json.dumps({"revision": 22, "totalKey": 3, "totalSize": len(PAYLOAD)}), ""
            )
        captured["command"] = command
        data_dir = Path(next(arg.split("=", 1)[1] for arg in command if arg.startswith("--data-dir=")))
        (data_dir / "member").mkdir()
        return subprocess.CompletedProcess(command, 0, "", "")

    audit = BackupAuditLog(tmp_path / "restore-audit.jsonl")
    restore = EtcdSnapshotRestore(
        SnapshotRestoreConfig(etcdutl="/usr/bin/etcdutl", member_name="restore-ci",
                              peer_url="http://127.0.0.1:22380", command_timeout_seconds=9),
        runner=runner,
        audit=audit,
    )
    path, manifest, verification = restore.restore(generation, destination)

    assert path == destination
    assert manifest.generation_id == "restore-fixture"
    assert verification.sha256 == hashlib.sha256(PAYLOAD).hexdigest()
    assert len(captured["commands"]) == 2
    assert captured["commands"][0][1:3] == ["snapshot", "status"]
    assert captured["command"][:3] == ["/usr/bin/etcdutl", "snapshot", "restore"]
    assert f"--data-dir={destination}" in captured["command"]
    assert captured["kwargs"]["timeout"] == 9
    assert captured["kwargs"]["env"].keys() == {"PATH"}
    assert destination.stat().st_mode & 0o777 == 0o700
    events = audit.read_events()
    assert [event["event_type"] for event in events] == ["restore_started", "restore_completed"]
    assert events[-1]["generation_id"] == "restore-fixture"
    assert events[-1]["snapshot_revision"] == 22
    assert events[-1]["snapshot_sha256"] == verification.sha256


def test_restore_rejects_nonempty_destination_without_modifying_it(tmp_path):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "not-empty"
    destination.mkdir()
    marker = destination / "keep"
    marker.write_text("untouched")

    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))
    with pytest.raises(SnapshotRestoreError, match="empty"):
        restore.restore(generation, destination)
    assert marker.read_text() == "untouched"


def test_restore_rejects_symlink_destination(tmp_path):
    generation = publish_generation(tmp_path)
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "linked"
    link.symlink_to(real, target_is_directory=True)

    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))
    with pytest.raises(SnapshotRestoreError, match="new real directory"):
        restore.restore(generation, link)


def test_restore_rejects_destination_inside_backup_generation(tmp_path):
    generation = publish_generation(tmp_path)
    destination = generation / "restore-data"
    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))

    with pytest.raises(SnapshotRestoreError, match="outside the backup generation"):
        restore.restore(generation, destination)


def test_restore_rejects_corrupt_snapshot_before_creating_destination(tmp_path):
    generation = publish_generation(tmp_path)
    snapshot = generation / "snapshot.db"
    snapshot.write_bytes(b"tampered")
    destination = tmp_path / "restore-target"

    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))
    with pytest.raises(SnapshotRestoreError, match="verification"):
        restore.restore(generation, destination)
    assert not destination.exists()


def test_restore_cleans_up_destination_after_tool_failure(tmp_path):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "restore-failed"

    calls = 0

    def runner(command, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return subprocess.CompletedProcess(
                command, 0,
                json.dumps({"revision": 22, "totalKey": 3, "totalSize": len(PAYLOAD)}), ""
            )
        (destination / "partial").write_text("partial")
        return subprocess.CompletedProcess(command, 1, "", "corrupt snapshot")

    restore = EtcdSnapshotRestore(runner=runner)
    with pytest.raises(SnapshotRestoreError, match="exit=1"):
        restore.restore(generation, destination)
    assert not destination.exists()
    assert generation.is_dir()
    assert (generation / "snapshot.db").read_bytes() == PAYLOAD


def test_restore_cleans_up_after_timeout_and_missing_executable(tmp_path):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "restore-timeout"

    def timeout_runner(*args, **kwargs):
        raise subprocess.TimeoutExpired(args[0], kwargs["timeout"])

    restore = EtcdSnapshotRestore(runner=timeout_runner)
    with pytest.raises(SnapshotRestoreError, match="timed out"):
        restore.restore(generation, destination)
    assert not destination.exists()

    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: (_ for _ in ()).throw(FileNotFoundError()))
    with pytest.raises(SnapshotRestoreError, match="could not be started"):
        restore.restore(generation, destination)
    assert not destination.exists()


def test_restore_rejects_invalid_cluster_and_config(tmp_path):
    with pytest.raises(ValueError, match="loopback"):
        SnapshotRestoreConfig(peer_url="http://0.0.0.0:2380")
    generation = publish_generation(tmp_path)
    destination = tmp_path / "restore-invalid-cluster"
    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))
    with pytest.raises(SnapshotRestoreError, match="initial_cluster"):
        restore.restore(generation, destination, initial_cluster=",")
    assert not destination.exists()


def test_restore_rejects_snapshot_status_mismatch_and_preserves_backup(tmp_path):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "restore-status-mismatch"
    calls = 0

    def runner(command, **kwargs):
        nonlocal calls
        calls += 1
        return subprocess.CompletedProcess(
            command, 0,
            json.dumps({"revision": 999, "totalKey": 3, "totalSize": len(PAYLOAD)}), ""
        )

    restore = EtcdSnapshotRestore(runner=runner)
    with pytest.raises(SnapshotRestoreError, match="does not match"):
        restore.restore(generation, destination)
    assert calls == 1
    assert not destination.exists()
    assert (generation / "snapshot.db").read_bytes() == PAYLOAD


def test_restore_rejects_missing_snapshot_and_malformed_manifest(tmp_path):
    generation = publish_generation(tmp_path)
    snapshot = generation / "snapshot.db"
    snapshot.unlink()
    destination = tmp_path / "missing-snapshot-restore"
    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))
    with pytest.raises(SnapshotRestoreError, match="verification"):
        restore.restore(generation, destination)
    assert not destination.exists()

    generation = publish_generation(tmp_path / "second")
    (generation / "manifest.json").write_text("{broken", encoding="utf-8")
    destination = tmp_path / "malformed-manifest-restore"
    with pytest.raises(SnapshotRestoreError, match="verification"):
        restore.restore(generation, destination)
    assert not destination.exists()


def test_restore_audits_failed_attempt_and_does_not_publish_destination(tmp_path):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "status-invalid"
    audit = BackupAuditLog(tmp_path / "restore-audit.jsonl")

    def invalid_status(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "not-json", "")

    restore = EtcdSnapshotRestore(runner=invalid_status, audit=audit)
    with pytest.raises(SnapshotRestoreError, match="invalid snapshot status"):
        restore.restore(generation, destination)

    assert not destination.exists()
    events = audit.read_events()
    assert [event["event_type"] for event in events] == ["restore_started", "restore_failed"]
    assert events[-1]["error_code"] == "SnapshotRestoreError"


def test_restore_fails_closed_when_start_audit_cannot_be_written(tmp_path):
    generation = publish_generation(tmp_path)
    audit_target = tmp_path / "audit-target.jsonl"
    audit_target.write_text("", encoding="utf-8")
    audit_path = tmp_path / "restore-audit.jsonl"
    audit_path.symlink_to(audit_target)
    destination = tmp_path / "no-restore-without-audit"
    restore = EtcdSnapshotRestore(
        runner=lambda *args, **kwargs: pytest.fail("restore must not start"),
        audit=BackupAuditLog(audit_path),
    )

    from hexahive.backup_audit import BackupAuditError
    with pytest.raises(BackupAuditError, match="safely open"):
        restore.restore(generation, destination)
    assert not destination.exists()


def test_restore_reports_partial_directory_cleanup_failure(tmp_path, monkeypatch):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "partial-cleanup"
    calls = 0

    def runner(command, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return subprocess.CompletedProcess(
                command, 0,
                json.dumps({"revision": 22, "totalKey": 3, "totalSize": len(PAYLOAD)}), ""
            )
        (destination / "partial").write_text("partial")
        return subprocess.CompletedProcess(command, 1, "", "restore failed")

    def fail_cleanup(path):
        raise OSError("simulated cleanup failure")

    monkeypatch.setattr("hexahive.backup_restore.shutil.rmtree", fail_cleanup)
    restore = EtcdSnapshotRestore(runner=runner)
    with pytest.raises(SnapshotRestoreError, match="cleanup failed"):
        restore.restore(generation, destination)
    assert (destination / "partial").read_text() == "partial"


def test_restore_removes_data_if_completion_audit_fails(tmp_path, monkeypatch):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "audit-completion-failure"
    audit = BackupAuditLog(tmp_path / "restore-audit.jsonl")
    original_record = audit.record

    def failing_record(event_type, **kwargs):
        if event_type == "restore_completed":
            raise OSError("simulated audit disk failure")
        return original_record(event_type, **kwargs)

    monkeypatch.setattr(audit, "record", failing_record)

    def runner(command, **kwargs):
        if "status" in command:
            return subprocess.CompletedProcess(
                command, 0,
                json.dumps({"revision": 22, "totalKey": 3, "totalSize": len(PAYLOAD)}), ""
            )
        (destination / "member").mkdir()
        return subprocess.CompletedProcess(command, 0, "", "")

    restore = EtcdSnapshotRestore(runner=runner, audit=audit)
    with pytest.raises(SnapshotRestoreError, match="completion audit failed"):
        restore.restore(generation, destination)
    assert not destination.exists()
    assert [event["event_type"] for event in audit.read_events()] == ["restore_started"]


def test_restore_rejects_empty_existing_destination_and_backup_store_overlap(tmp_path):
    generation = publish_generation(tmp_path)
    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))
    empty_destination = tmp_path / "empty-existing"
    empty_destination.mkdir()
    with pytest.raises(SnapshotRestoreError, match="must not already exist"):
        restore.restore(generation, empty_destination)

    backup_root = generation.parents[1]
    overlapping_destination = backup_root / "restore-output"
    with pytest.raises(SnapshotRestoreError, match="overlap the backup store root"):
        restore.restore(generation, overlapping_destination)
    assert empty_destination.is_dir()
    assert not overlapping_destination.exists()


def test_restore_rejects_symlinked_parent_and_invalid_peer_url(tmp_path):
    generation = publish_generation(tmp_path)
    real_parent = tmp_path / "real-parent"
    real_parent.mkdir()
    linked_parent = tmp_path / "linked-parent"
    linked_parent.symlink_to(real_parent, target_is_directory=True)
    restore = EtcdSnapshotRestore(runner=lambda *args, **kwargs: pytest.fail("must not run"))
    with pytest.raises(SnapshotRestoreError, match="symlink components"):
        restore.restore(generation, linked_parent / "restored")

    with pytest.raises(ValueError, match="valid loopback HTTP URL"):
        SnapshotRestoreConfig(peer_url="http://127.0.0.1:99999")


def test_restore_rejects_invalid_etcd_snapshot_status_hash(tmp_path):
    generation = publish_generation(tmp_path)
    destination = tmp_path / "invalid-status-hash"

    def runner(command, **kwargs):
        return subprocess.CompletedProcess(
            command, 0,
            json.dumps({
                "revision": 22, "totalKey": 3, "totalSize": len(PAYLOAD), "hash": True
            }), ""
        )

    restore = EtcdSnapshotRestore(runner=runner)
    with pytest.raises(SnapshotRestoreError, match="invalid hash"):
        restore.restore(generation, destination)
    assert not destination.exists()
