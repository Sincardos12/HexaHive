"""Same-host S3-compatible integration test; not an independent failure-domain test."""
from __future__ import annotations

import hashlib
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path

import pytest

from hexahive.backup_manifest import BackupManifest, BackupPolicy
from hexahive.backup_store import BackupGenerationStore
from hexahive.object_storage import ObjectAlreadyExists, ObjectStorageError, RemoteBackupRepository, S3ObjectStore

pytestmark = pytest.mark.skipif(
    not os.getenv("HEXAHIVE_S3_ENDPOINT"),
    reason="MinIO integration environment is not configured",
)


def test_minio_remote_backup_readback_and_restore(tmp_path: Path):
    import boto3

    endpoint = os.environ["HEXAHIVE_S3_ENDPOINT"]
    access_key = os.environ["HEXAHIVE_S3_ACCESS_KEY"]
    secret_key = os.environ["HEXAHIVE_S3_SECRET_KEY"]
    bucket = os.getenv("HEXAHIVE_S3_BUCKET", "hexahive-integration")
    client = boto3.client(
        "s3",
        endpoint_url=endpoint,
        region_name="us-east-1",
        aws_access_key_id=access_key,
        aws_secret_access_key=secret_key,
    )
    try:
        client.create_bucket(Bucket=bucket)
    except client.exceptions.BucketAlreadyOwnedByYou:
        pass

    payload = b"HexaHive MinIO integration snapshot marker\x00\xff"
    source = tmp_path / "source.db"
    source.write_bytes(payload)
    manifest = BackupManifest(
        schema_version=1,
        generation_id="minio-integration-generation",
        created_at="2026-12-30T00:00:00Z",
        etcd_version="3.7.5",
        environment="minio-integration",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(payload),
        snapshot_sha256=hashlib.sha256(payload).hexdigest(),
        revision=21,
        total_key=1,
        total_size_bytes=len(payload),
    )
    local_source = BackupGenerationStore(
        tmp_path / "source-store", BackupPolicy(60, 2, 1024 * 1024)
    )
    generation = local_source.publish(source, manifest)

    remote = S3ObjectStore.from_credentials(
        endpoint_url=endpoint,
        region_name="us-east-1",
        credential_provider=lambda: {
            "aws_access_key_id": access_key,
            "aws_secret_access_key": secret_key,
        },
    )
    repository = RemoteBackupRepository(
        remote, bucket=bucket, prefix="hexahive-ci",
        max_snapshot_bytes=1024 * 1024,
    )
    assert repository.publish_generation(generation) == manifest.generation_id

    restored_store = BackupGenerationStore(
        tmp_path / "independent-local-destination",
        BackupPolicy(60, 2, 1024 * 1024),
    )
    restored = repository.restore_generation(manifest.generation_id, restored_store)
    assert (restored / "snapshot.db").read_bytes() == payload
    with pytest.raises(ObjectAlreadyExists):
        repository.publish_generation(generation)

    concurrent_manifest = BackupManifest(
        schema_version=1,
        generation_id="minio-concurrent-generation",
        created_at="2026-12-30T00:01:00Z",
        etcd_version="3.7.5",
        environment="minio-integration",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(payload),
        snapshot_sha256=hashlib.sha256(payload).hexdigest(),
        revision=22,
        total_key=1,
        total_size_bytes=len(payload),
    )
    concurrent_generation = local_source.publish(source, concurrent_manifest)

    def publish_concurrently():
        try:
            return repository.publish_generation(concurrent_generation)
        except ObjectAlreadyExists:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as executor:
        concurrent_results = list(executor.map(lambda _: publish_concurrently(), range(2)))
    assert concurrent_results.count(concurrent_manifest.generation_id) == 1
    assert concurrent_results.count("conflict") == 1

    # A real MinIO authentication rejection must fail closed before local publication.
    invalid_credentials = S3ObjectStore.from_credentials(
        endpoint_url=endpoint,
        region_name="us-east-1",
        credential_provider=lambda: {
            "aws_access_key_id": "invalid-access",
            "aws_secret_access_key": "invalid-secret",
        },
    )
    invalid_destination = BackupGenerationStore(
        tmp_path / "invalid-credential-destination",
        BackupPolicy(60, 2, 1024 * 1024),
    )
    invalid_repository = RemoteBackupRepository(
        invalid_credentials, bucket=bucket, prefix="hexahive-ci",
        max_snapshot_bytes=1024 * 1024,
    )
    with pytest.raises(ObjectStorageError):
        invalid_repository.restore_generation(
            manifest.generation_id, invalid_destination
        )
    assert list(invalid_destination.generations_dir.glob("*")) == []

    unavailable = S3ObjectStore.from_credentials(
        endpoint_url="http://127.0.0.1:1",
        region_name="us-east-1",
        credential_provider=lambda: {
            "aws_access_key_id": access_key,
            "aws_secret_access_key": secret_key,
        },
    )
    unavailable_destination = BackupGenerationStore(
        tmp_path / "unavailable-endpoint-destination",
        BackupPolicy(60, 2, 1024 * 1024),
    )
    unavailable_repository = RemoteBackupRepository(
        unavailable, bucket=bucket, prefix="hexahive-ci",
        max_snapshot_bytes=1024 * 1024,
    )
    with pytest.raises(ObjectStorageError):
        unavailable_repository.restore_generation(
            manifest.generation_id, unavailable_destination
        )
    assert list(unavailable_destination.generations_dir.glob("*")) == []
