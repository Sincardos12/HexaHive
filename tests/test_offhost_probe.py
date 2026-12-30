from __future__ import annotations

import hashlib
import json

import pytest

from hexahive import offhost_probe
from hexahive.backup_audit import BackupAuditLog
from hexahive.object_storage import ObjectAlreadyExists, RemoteBackupRepository


class MemoryObjectStore:
    def __init__(self):
        self.objects = {}

    def put_file_if_absent(self, bucket, key, source, *, metadata):
        identity = (bucket, key)
        if identity in self.objects:
            raise ObjectAlreadyExists("exists")
        self.objects[identity] = (source.read_bytes(), dict(metadata))

    def download_file(self, bucket, key, destination):
        payload, _ = self.objects[(bucket, key)]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(payload)

    def head_object(self, bucket, key):
        payload, metadata = self.objects[(bucket, key)]
        return {"ContentLength": len(payload), "Metadata": dict(metadata)}

    def delete_object(self, bucket, key):
        del self.objects[(bucket, key)]


def configure_probe(monkeypatch, tmp_path):
    store = MemoryObjectStore()
    monkeypatch.setenv("GITHUB_RUN_ID", "123456")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    monkeypatch.setenv("HEXAHIVE_S3_ENDPOINT", "https://objects.example.invalid")
    monkeypatch.setenv("HEXAHIVE_S3_BUCKET", "hexahive-test-bucket")
    monkeypatch.setenv("HEXAHIVE_S3_PREFIX", "hexahive-tests/run-123456")
    monkeypatch.setenv("HEXAHIVE_S3_REGION", "us-east-1")
    monkeypatch.setenv("HEXAHIVE_S3_ACCESS_KEY", "not-a-real-access-key")
    monkeypatch.setenv("HEXAHIVE_S3_SECRET_KEY", "not-a-real-secret")
    monkeypatch.setattr(
        offhost_probe,
        "_repository",
        lambda *, prefix, audit: RemoteBackupRepository(
            store,
            bucket="hexahive-test-bucket",
            prefix=prefix,
            max_snapshot_bytes=64 * 1024 * 1024,
            audit=audit,
        ),
    )
    return store


def test_publish_and_restore_probe_verifies_exact_marker_on_fresh_store(monkeypatch, tmp_path):
    store = configure_probe(monkeypatch, tmp_path)
    monkeypatch.setattr(offhost_probe.platform, "node", lambda: "backup-runner-host")
    metadata_path = tmp_path / "artifact" / "recovery-metadata.json"
    backup_result = offhost_probe.publish_probe(metadata_path, tmp_path / "backup")
    metadata_text = metadata_path.read_text(encoding="utf-8")

    assert backup_result["generation_id"].startswith("offhost-123456-2-")
    assert "not-a-real-secret" not in metadata_text
    assert "not-a-real-access-key" not in metadata_text
    assert len(store.objects) == 2

    monkeypatch.setattr(offhost_probe.platform, "node", lambda: "restore-runner-host")
    restore_result = offhost_probe.restore_probe(metadata_path, tmp_path / "restore")
    assert restore_result["marker_bytes_verified"] is True
    assert restore_result["backup_runner_fingerprint"] != restore_result["recovery_runner_fingerprint"]
    assert restore_result["generation_id"] == backup_result["generation_id"]
    assert restore_result["snapshot_sha256"] == backup_result["snapshot_sha256"]
    assert restore_result["snapshot_size_bytes"] == backup_result["snapshot_size_bytes"]
    assert len(store.objects) == 2
    events = BackupAuditLog(tmp_path / "restore" / "restore-audit.jsonl").read_events()
    assert [event["event_type"] for event in events] == ["restore_started", "restore_completed"]


def test_restore_probe_rejects_marker_metadata_tampering(monkeypatch, tmp_path):
    configure_probe(monkeypatch, tmp_path)
    monkeypatch.setattr(offhost_probe.platform, "node", lambda: "backup-runner-host")
    metadata_path = tmp_path / "metadata.json"
    offhost_probe.publish_probe(metadata_path, tmp_path / "backup")
    monkeypatch.setattr(offhost_probe.platform, "node", lambda: "restore-runner-host")
    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    metadata["marker_value_b64"] = "dGFtcGVyZWQ="
    metadata_path.write_text(json.dumps(metadata), encoding="utf-8")

    with pytest.raises(offhost_probe.OffhostProbeError, match="exactly match"):
        offhost_probe.restore_probe(metadata_path, tmp_path / "restore")


@pytest.mark.parametrize(
    "change",
    [
        {"generation_id": "../escape"},
        {"prefix": "../escape"},
        {"snapshot_sha256": "z" * 64},
        {"snapshot_size_bytes": True},
        {"marker_key_b64": "%%%"},
        {"marker_value_b64": ""},
    ],
)
def test_metadata_validation_rejects_unsafe_or_malformed_fields(tmp_path, change):
    metadata = {
        "schema_version": 1,
        "generation_id": "offhost-123456-1-abcd1234",
        "bucket": "hexahive-test-bucket",
        "prefix": "hexahive-tests/run-123456",
        "snapshot_sha256": hashlib.sha256(b"snapshot").hexdigest(),
        "snapshot_size_bytes": 8,
        "snapshot_revision": 1,
        "marker_key_b64": "L2tleQ==",
        "marker_value_b64": "dmFsdWU=",
        "backup_runner_fingerprint": "a" * 64,
    }
    metadata.update(change)
    path = tmp_path / "metadata.json"
    path.write_text(json.dumps(metadata), encoding="utf-8")

    with pytest.raises(offhost_probe.OffhostProbeError):
        offhost_probe._read_metadata(path)



def test_s3_repository_rejects_plain_http_endpoint_before_client_creation(monkeypatch, tmp_path):
    monkeypatch.setenv("HEXAHIVE_S3_ENDPOINT", "http://objects.example.invalid")
    monkeypatch.setenv("HEXAHIVE_S3_BUCKET", "hexahive-test-bucket")
    monkeypatch.setenv("HEXAHIVE_S3_ACCESS_KEY", "access")
    monkeypatch.setenv("HEXAHIVE_S3_SECRET_KEY", "secret")

    with pytest.raises(offhost_probe.OffhostProbeError, match="HTTPS"):
        offhost_probe._repository(
            prefix="hexahive-tests/run-1",
            audit=BackupAuditLog(tmp_path / "audit.jsonl"),
        )



def test_restore_probe_rejects_same_runner_host(monkeypatch, tmp_path):
    configure_probe(monkeypatch, tmp_path)
    monkeypatch.setattr(offhost_probe.platform, "node", lambda: "same-runner")
    metadata_path = tmp_path / "metadata.json"
    offhost_probe.publish_probe(metadata_path, tmp_path / "backup")

    with pytest.raises(offhost_probe.OffhostProbeError, match="same runner host"):
        offhost_probe.restore_probe(metadata_path, tmp_path / "restore")
