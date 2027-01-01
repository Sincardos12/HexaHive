from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from hexahive.backup_manifest import BackupPolicy, verify_generation
from hexahive.backup_store import BackupGenerationStore
from hexahive.etcd_snapshot_backup import (
    EtcdSnapshotBackup,
    EtcdSnapshotConfig,
    SnapshotCaptureError,
    SnapshotCredentials,
)


def setup_backup(tmp_path, runner):
    ca = tmp_path / "ca.pem"
    cert = tmp_path / "client.pem"
    key = tmp_path / "client-key.pem"
    for path in (ca, cert, key):
        path.write_text("test fixture", encoding="utf-8")
    config = EtcdSnapshotConfig(
        endpoint="https://127.0.0.1:2379",
        ca_file=ca,
        client_cert_file=cert,
        client_key_file=key,
        etcd_version="3.7.5",
        environment="ci",
        command_timeout_seconds=3,
    )
    store = BackupGenerationStore(
        tmp_path / "backups",
        BackupPolicy(interval_seconds=300, retention_generations=2, max_snapshot_bytes=1024),
    )
    adapter = EtcdSnapshotBackup(
        config,
        lambda: SnapshotCredentials("backup-user", "secret-password"),
        store,
        runner=runner,
    )
    return adapter, store


def test_snapshot_is_authenticated_verified_and_published(tmp_path):
    payload = b"etcd snapshot test fixture"

    def runner(command, **kwargs):
        assert kwargs["env"]["ETCDCTL_USER"] == "backup-user:secret-password"
        assert "PATH" in kwargs["env"]
        assert set(kwargs["env"]) == {"PATH", "ETCDCTL_USER"}
        assert all("secret-password" not in str(argument) for argument in command)
        assert kwargs["timeout"] == 3
        if command[0] == "etcdctl":
            Path(command[-1]).write_bytes(payload)
            return subprocess.CompletedProcess(command, 0, "snapshot saved", "")
        return subprocess.CompletedProcess(
            command, 0,
            json.dumps({"revision": 42, "totalKey": 3, "totalSize": len(payload), "hash": 123}),
            "",
        )

    adapter, store = setup_backup(tmp_path, runner)
    generation = adapter.create(generation_id="backup-42")
    manifest, verified = verify_generation(generation)

    assert manifest.revision == 42
    assert manifest.total_key == 3
    assert verified.size_bytes == len(payload)
    assert (generation / "snapshot.db").read_bytes() == payload


def test_wrong_authentication_fails_without_publishing(tmp_path):
    def runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 1, "", "invalid credentials for secret-password")

    adapter, store = setup_backup(tmp_path, runner)
    with pytest.raises(SnapshotCaptureError, match="exit=1") as error:
        adapter.create(generation_id="bad-auth")
    assert "invalid credentials" in str(error.value)
    assert "secret-password" not in str(error.value)
    assert list(store.generations_dir.glob("*")) == []


def test_snapshot_timeout_fails_without_publishing(tmp_path):
    def runner(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs["timeout"])

    adapter, store = setup_backup(tmp_path, runner)
    with pytest.raises(SnapshotCaptureError, match="timed out"):
        adapter.create(generation_id="timeout")
    assert list(store.generations_dir.glob("*")) == []


def test_missing_snapshot_is_rejected(tmp_path):
    def runner(command, **kwargs):
        return subprocess.CompletedProcess(command, 0, "ok", "")

    adapter, store = setup_backup(tmp_path, runner)
    with pytest.raises(SnapshotCaptureError, match="non-empty regular snapshot"):
        adapter.create(generation_id="missing")
    assert list(store.generations_dir.glob("*")) == []


def test_invalid_snapshot_status_is_rejected(tmp_path):
    def runner(command, **kwargs):
        if command[0] == "etcdctl":
            Path(command[-1]).write_bytes(b"snapshot")
            return subprocess.CompletedProcess(command, 0, "", "")
        return subprocess.CompletedProcess(
            command, 0,
            json.dumps({"revision": "bad", "totalKey": 1, "totalSize": 8}),
            "",
        )

    adapter, store = setup_backup(tmp_path, runner)
    with pytest.raises(SnapshotCaptureError, match="invalid revision"):
        adapter.create(generation_id="bad-status")
    assert list(store.generations_dir.glob("*")) == []


def test_failed_capture_does_not_overwrite_existing_generation(tmp_path):
    payload = b"valid snapshot"

    def runner(command, **kwargs):
        if command[0] == "etcdctl":
            Path(command[-1]).write_bytes(payload)
            return subprocess.CompletedProcess(command, 0, "", "")
        return subprocess.CompletedProcess(
            command, 0,
            json.dumps({"revision": 1, "totalKey": 1, "totalSize": len(payload)}),
            "",
        )

    adapter, store = setup_backup(tmp_path, runner)
    first = adapter.create(generation_id="stable")
    before = (first / "snapshot.db").read_bytes()
    with pytest.raises(SnapshotCaptureError, match="could not be published"):
        adapter.create(generation_id="stable")
    assert (first / "snapshot.db").read_bytes() == before
    assert len(list(store.generations_dir.iterdir())) == 1



def test_snapshot_credentials_reject_ambiguous_username():
    with pytest.raises(ValueError, match="without ':'"):
        SnapshotCredentials("user:name", "password")


def test_snapshot_config_rejects_non_integer_timeout(tmp_path):
    ca = tmp_path / "ca.pem"
    cert = tmp_path / "client.pem"
    key = tmp_path / "client-key.pem"
    for path in (ca, cert, key):
        path.write_text("test fixture", encoding="utf-8")
    with pytest.raises(ValueError, match="positive integer"):
        EtcdSnapshotConfig(
            endpoint="https://127.0.0.1:2379",
            ca_file=ca,
            client_cert_file=cert,
            client_key_file=key,
            etcd_version="3.7.5",
            environment="ci",
            command_timeout_seconds=1.5,
        )
