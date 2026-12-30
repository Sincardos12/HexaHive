from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path

import pytest

from hexahive.backup_manifest import BackupManifest, BackupPolicy
from hexahive.backup_restore import (
    EtcdSnapshotRestore,
    SnapshotRestoreConfig,
    SnapshotRestoreError,
)
from hexahive.backup_store import BackupGenerationStore


PAYLOAD = b"snapshot fixture for isolated restore"


def publish_generation(tmp_path: Path) -> Path:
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

    restore = EtcdSnapshotRestore(
        SnapshotRestoreConfig(etcdutl="/usr/bin/etcdutl", member_name="restore-ci",
                              peer_url="http://127.0.0.1:22380", command_timeout_seconds=9),
        runner=runner,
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
