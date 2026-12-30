from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path
from threading import Lock

import pytest

from hexahive.backup_audit import BackupAuditLog
from hexahive.backup_manifest import BackupManifest, BackupPolicy
from hexahive.backup_store import BackupGenerationStore
from hexahive.object_storage import (
    ObjectAlreadyExists,
    ObjectStorageError,
    RemoteBackupRepository,
    S3ObjectStore,
)

PAYLOAD = b"immutable remote HexaHive snapshot fixture"


class FakeClientError(Exception):
    def __init__(self, code: str):
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeS3Client:
    def __init__(self):
        self.objects: dict[tuple[str, str], tuple[bytes, dict[str, str], str | None]] = {}
        self.fail_put_key: str | None = None
        self.corrupt_get_key: str | None = None
        self.expire_get_key: str | None = None
        self.interrupt_get_key: str | None = None
        self.interrupted_body = None
        self.calls: list[tuple[str, str]] = []
        self._lock = Lock()

    def put_object(self, *, Bucket, Key, Body, Metadata, IfNoneMatch, **kwargs):
        assert IfNoneMatch == "*"
        with self._lock:
            if Key == self.fail_put_key:
                raise OSError("injected upload interruption")
            self.calls.append(("put", Key))
            identity = (Bucket, Key)
            if identity in self.objects:
                raise FakeClientError("PreconditionFailed")
            self.objects[identity] = (Body.read(), dict(Metadata), kwargs.get("ServerSideEncryption"))

    def get_object(self, *, Bucket, Key):
        payload, _, _ = self.objects[(Bucket, Key)]
        if Key == self.expire_get_key:
            raise FakeClientError("ExpiredToken")
        if Key == self.corrupt_get_key:
            payload = b"corrupted read-back"
        self.calls.append(("get", Key))
        if Key == self.interrupt_get_key:
            class InterruptedBody:
                def __init__(self, value):
                    self.stream = BytesIO(value)
                    self.read_calls = 0
                    self.closed = False

                def read(self, size=-1):
                    self.read_calls += 1
                    if self.read_calls == 1:
                        return self.stream.read(min(size, 8))
                    raise OSError("injected interrupted remote download")

                def close(self):
                    self.closed = True
                    self.stream.close()

            self.interrupted_body = InterruptedBody(payload)
            return {"Body": self.interrupted_body}
        return {"Body": BytesIO(payload)}

    def head_object(self, *, Bucket, Key):
        payload, metadata, encryption = self.objects[(Bucket, Key)]
        result = {"ContentLength": len(payload), "Metadata": metadata}
        if encryption:
            result["ServerSideEncryption"] = encryption
        return result

    def delete_object(self, *, Bucket, Key):
        self.calls.append(("delete", Key))
        self.objects.pop((Bucket, Key), None)


def make_manifest(payload: bytes = PAYLOAD, generation_id: str = "remote-generation-001"):
    return BackupManifest(
        schema_version=1,
        generation_id=generation_id,
        created_at="2026-12-30T06:16:00Z",
        etcd_version="3.7.5",
        environment="test",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(payload),
        snapshot_sha256=hashlib.sha256(payload).hexdigest(),
        revision=17,
        total_key=3,
        total_size_bytes=len(payload),
    )


def make_local_generation(tmp_path: Path):
    root = tmp_path / "source-store"
    store = BackupGenerationStore(root, BackupPolicy(60, 3, 1024 * 1024))
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    return store.publish(source, make_manifest())


def make_repository(client: FakeS3Client, *, audit=None):
    return RemoteBackupRepository(
        S3ObjectStore(client),
        bucket="hexahive-test-bucket",
        prefix="backups",
        max_snapshot_bytes=1024 * 1024,
        audit=audit,
    )


def test_s3_credentials_are_injected_and_not_retained():
    captured = {}

    def factory(**kwargs):
        captured.update(kwargs)
        return FakeS3Client()

    adapter = S3ObjectStore.from_credentials(
        endpoint_url="http://127.0.0.1:9000",
        region_name="us-east-1",
        credential_provider=lambda: {
            "aws_access_key_id": "test-access",
            "aws_secret_access_key": "test-secret",
        },
        server_side_encryption="AES256",
        client_factory=factory,
    )

    assert isinstance(adapter, S3ObjectStore)
    assert captured["aws_access_key_id"] == "test-access"
    assert captured["aws_secret_access_key"] == "test-secret"
    assert not hasattr(adapter, "credentials")


def test_s3_credentials_reject_unknown_fields():
    with pytest.raises(ValueError, match="unsupported fields"):
        S3ObjectStore.from_credentials(
            endpoint_url=None,
            region_name="us-east-1",
            credential_provider=lambda: {"password": "do-not-accept"},
            client_factory=lambda **kwargs: FakeS3Client(),
        )


def test_remote_publication_uploads_snapshot_before_manifest_and_reads_back(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    audit = BackupAuditLog(tmp_path / "audit.jsonl")
    repository = make_repository(client, audit=audit)

    result = repository.publish_generation(generation)

    assert result == "remote-generation-001"
    assert client.calls[:2] == [
        ("put", "backups/remote-generation-001/snapshot.db"),
        ("get", "backups/remote-generation-001/snapshot.db"),
    ]
    assert client.calls.index(("put", "backups/remote-generation-001/manifest.json")) > client.calls.index(("get", "backups/remote-generation-001/snapshot.db"))
    assert ("hexahive-test-bucket", "backups/remote-generation-001/snapshot.db") in client.objects
    assert ("hexahive-test-bucket", "backups/remote-generation-001/manifest.json") in client.objects
    assert [event["event_type"] for event in audit.read_events()] == [
        "backup_started", "backup_completed"
    ]


def test_remote_generation_is_immutable_and_existing_data_is_preserved(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    repository = make_repository(client)
    repository.publish_generation(generation)
    original = dict(client.objects)

    with pytest.raises(ObjectAlreadyExists):
        repository.publish_generation(generation)

    assert client.objects == original


def test_manifest_is_not_published_when_snapshot_upload_fails(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    client.fail_put_key = "backups/remote-generation-001/snapshot.db"
    repository = make_repository(client)

    with pytest.raises(ObjectStorageError, match="upload failed"):
        repository.publish_generation(generation)

    assert client.objects == {}


def test_partial_snapshot_is_removed_when_manifest_upload_fails(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    client.fail_put_key = "backups/remote-generation-001/manifest.json"
    repository = make_repository(client)

    with pytest.raises(ObjectStorageError, match="upload failed"):
        repository.publish_generation(generation)

    assert client.objects == {}


def test_remote_restore_verifies_and_publishes_to_new_local_store(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    source_repository = make_repository(client)
    source_repository.publish_generation(generation)
    audit = BackupAuditLog(tmp_path / "restore-audit.jsonl")
    destination = BackupGenerationStore(
        tmp_path / "independent-local-store",
        BackupPolicy(60, 3, 1024 * 1024),
    )

    restored = make_repository(client, audit=audit).restore_generation(
        "remote-generation-001", destination
    )

    assert restored == destination.generations_dir / "remote-generation-001"
    assert (restored / "snapshot.db").read_bytes() == PAYLOAD
    assert [event["event_type"] for event in audit.read_events()] == [
        "restore_started", "restore_completed"
    ]


def test_corrupt_remote_snapshot_is_rejected_without_local_publication(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    repository = make_repository(client)
    repository.publish_generation(generation)
    key = ("hexahive-test-bucket", "backups/remote-generation-001/snapshot.db")
    client.objects[key] = (b"tampered remote bytes", client.objects[key][1], None)
    destination = BackupGenerationStore(
        tmp_path / "empty-destination",
        BackupPolicy(60, 3, 1024 * 1024),
    )

    with pytest.raises(Exception):
        repository.restore_generation("remote-generation-001", destination)

    assert list(destination.generations_dir.glob("*")) == []


def test_remote_manifest_generation_mismatch_is_rejected(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    repository = make_repository(client)
    repository.publish_generation(generation)
    key = ("hexahive-test-bucket", "backups/remote-generation-001/manifest.json")
    original, metadata, encryption = client.objects[key]
    wrong = make_manifest(generation_id="different-generation").to_json().encode()
    client.objects[key] = (wrong, {"sha256": hashlib.sha256(wrong).hexdigest()}, encryption)
    destination = BackupGenerationStore(
        tmp_path / "empty-destination",
        BackupPolicy(60, 3, 1024 * 1024),
    )

    with pytest.raises(ObjectStorageError, match="generation ID"):
        repository.restore_generation("remote-generation-001", destination)

    assert list(destination.generations_dir.glob("*")) == []



def test_corrupt_remote_readback_prevents_manifest_publication_and_cleans_snapshot(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    client.corrupt_get_key = "backups/remote-generation-001/snapshot.db"
    repository = make_repository(client)

    with pytest.raises(ObjectStorageError, match="read-back integrity"):
        repository.publish_generation(generation)

    assert client.objects == {}
    assert client.calls[-1] == ("delete", "backups/remote-generation-001/snapshot.db")


def test_s3_server_side_encryption_is_applied_and_verified():
    client = FakeS3Client()
    adapter = S3ObjectStore(client, server_side_encryption="AES256")
    import tempfile

    with tempfile.TemporaryDirectory() as directory:
        source = Path(directory) / "snapshot.db"
        source.write_bytes(PAYLOAD)
        adapter.put_file_if_absent(
            "hexahive-test-bucket", "backups/generation/snapshot.db",
            source, metadata={"sha256": hashlib.sha256(PAYLOAD).hexdigest()},
        )
        assert adapter.head_object(
            "hexahive-test-bucket", "backups/generation/snapshot.db"
        )["ServerSideEncryption"] == "AES256"



def test_remote_manifest_corruption_is_detected_before_snapshot_download(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    repository = make_repository(client)
    repository.publish_generation(generation)
    key = ("hexahive-test-bucket", "backups/remote-generation-001/manifest.json")
    original, metadata, encryption = client.objects[key]
    client.objects[key] = (original + b" ", metadata, encryption)
    destination = BackupGenerationStore(
        tmp_path / "empty-destination",
        BackupPolicy(60, 3, 1024 * 1024),
    )

    with pytest.raises(ObjectStorageError, match="manifest read-back integrity"):
        repository.restore_generation("remote-generation-001", destination)

    assert list(destination.generations_dir.glob("*")) == []



def test_unavailable_object_store_endpoint_fails_closed():
    class UnavailableClient:
        def head_object(self, **kwargs):
            raise ConnectionError("endpoint unavailable")

    adapter = S3ObjectStore(UnavailableClient())
    with pytest.raises(ObjectStorageError, match="metadata lookup failed"):
        adapter.head_object("hexahive-test-bucket", "backups/generation/snapshot.db")


def test_audit_never_contains_injected_credentials(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    audit = BackupAuditLog(tmp_path / "remote-audit.jsonl")
    adapter = S3ObjectStore.from_credentials(
        endpoint_url="http://127.0.0.1:9000",
        region_name="us-east-1",
        credential_provider=lambda: {
            "aws_access_key_id": "test-access",
            "aws_secret_access_key": "test-secret",
        },
        client_factory=lambda **kwargs: client,
    )
    repository = RemoteBackupRepository(
        adapter, bucket="hexahive-test-bucket", prefix="backups",
        max_snapshot_bytes=1024 * 1024, audit=audit,
    )
    repository.publish_generation(generation)

    audit_content = audit.path.read_text(encoding="utf-8")
    assert "test-access" not in audit_content
    assert "test-secret" not in audit_content



def test_concurrent_publication_of_same_generation_has_one_winner(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    repository = make_repository(client)

    def publish():
        try:
            return repository.publish_generation(generation)
        except ObjectAlreadyExists:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(lambda _: publish(), range(2)))

    assert results.count("remote-generation-001") == 1
    assert results.count("conflict") == 1
    assert set(client.objects) == {
        ("hexahive-test-bucket", "backups/remote-generation-001/snapshot.db"),
        ("hexahive-test-bucket", "backups/remote-generation-001/manifest.json"),
    }


@pytest.mark.parametrize(
    "key",
    ["/absolute/key", "backups/../escape", "backups//empty", "backups/with\x00nul"],
)
def test_s3_object_keys_reject_unsafe_paths(key):
    with pytest.raises(ValueError, match="object key"):
        S3ObjectStore._validate_location("hexahive-test-bucket", key)



def test_download_rejects_symlinked_parent_directory(tmp_path):
    real_directory = tmp_path / "real"
    real_directory.mkdir()
    link_directory = tmp_path / "linked"
    link_directory.symlink_to(real_directory, target_is_directory=True)
    adapter = S3ObjectStore(FakeS3Client())

    with pytest.raises(ObjectStorageError, match="symlinks"):
        adapter.download_file(
            "hexahive-test-bucket", "backups/generation/snapshot.db",
            link_directory / "snapshot.db",
        )


def test_download_does_not_remove_racing_destination_and_closes_response(tmp_path, monkeypatch):
    from io import BytesIO

    body = BytesIO(PAYLOAD)

    class Client:
        def get_object(self, **kwargs):
            return {"Body": body}

    destination = tmp_path / "raced-download.db"

    def racing_open(path, flags, mode=0o777):
        Path(path).write_bytes(b"created-by-another-writer")
        raise FileExistsError("destination appeared after the initial check")

    monkeypatch.setattr("hexahive.object_storage.os.open", racing_open)
    adapter = S3ObjectStore(Client())

    with pytest.raises(ObjectStorageError, match="download failed"):
        adapter.download_file(
            "hexahive-test-bucket", "backups/generation/snapshot.db", destination
        )

    assert destination.read_bytes() == b"created-by-another-writer"
    assert body.closed



def test_download_does_not_create_directories_through_symlinked_parent(tmp_path):
    real_directory = tmp_path / "real-parent"
    real_directory.mkdir()
    link_directory = tmp_path / "linked-parent"
    link_directory.symlink_to(real_directory, target_is_directory=True)
    adapter = S3ObjectStore(FakeS3Client())

    with pytest.raises(ObjectStorageError, match="symlinks"):
        adapter.download_file(
            "hexahive-test-bucket", "backups/generation/snapshot.db",
            link_directory / "new-subdirectory" / "snapshot.db",
        )

    assert not (real_directory / "new-subdirectory").exists()



def test_expired_s3_credentials_fail_closed_without_local_publication(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    repository = make_repository(client)
    repository.publish_generation(generation)
    client.expire_get_key = "backups/remote-generation-001/manifest.json"
    audit = BackupAuditLog(tmp_path / "expired-token-audit.jsonl")
    destination = BackupGenerationStore(
        tmp_path / "expired-token-destination",
        BackupPolicy(60, 3, 1024 * 1024),
    )

    with pytest.raises(ObjectStorageError, match="download failed"):
        make_repository(client, audit=audit).restore_generation(
            "remote-generation-001", destination
        )

    assert list(destination.generations_dir.glob("*")) == []
    assert [event["event_type"] for event in audit.read_events()] == [
        "restore_started", "restore_failed"
    ]


def test_interrupted_remote_download_removes_partial_file_and_local_generation(tmp_path):
    generation = make_local_generation(tmp_path)
    client = FakeS3Client()
    repository = make_repository(client)
    repository.publish_generation(generation)
    client.interrupt_get_key = "backups/remote-generation-001/snapshot.db"
    destination = BackupGenerationStore(
        tmp_path / "interrupted-download-destination",
        BackupPolicy(60, 3, 1024 * 1024),
    )

    with pytest.raises(ObjectStorageError, match="download failed"):
        repository.restore_generation("remote-generation-001", destination)

    assert client.interrupted_body is not None
    assert client.interrupted_body.closed
    assert list(destination.generations_dir.glob("*")) == []
