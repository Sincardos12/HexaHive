from __future__ import annotations

import hashlib
import os
import stat
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from hexahive.backup_manifest import (
    BackupIntegrityError,
    BackupManifest,
    BackupPolicy,
)
from hexahive.backup_store import BackupGenerationStore, BackupStoreError


PAYLOAD = b"small local snapshot fixture for HexaHive"


def make_manifest(payload: bytes = PAYLOAD, generation_id: str = "generation-001"):
    return BackupManifest(
        schema_version=1,
        generation_id=generation_id,
        created_at="2026-12-30T06:16:00Z",
        etcd_version="3.7.5",
        environment="test",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(payload),
        snapshot_sha256=hashlib.sha256(payload).hexdigest(),
        revision=9,
        total_key=2,
        total_size_bytes=len(payload),
    )


def make_store(tmp_path, *, max_snapshot_bytes=1024 * 1024):
    return BackupGenerationStore(
        tmp_path / "backup-root",
        BackupPolicy(
            interval_seconds=300,
            retention_generations=3,
            max_snapshot_bytes=max_snapshot_bytes,
        ),
    )


def test_publish_creates_verified_immutable_generation(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path)

    generation = store.publish(source, make_manifest())

    assert generation == tmp_path / "backup-root" / "generations" / "generation-001"
    assert (generation / "snapshot.db").read_bytes() == PAYLOAD
    assert (generation / "manifest.json").is_file()
    assert stat.S_IMODE(generation.stat().st_mode) == 0o700
    assert stat.S_IMODE((generation / "snapshot.db").stat().st_mode) == 0o600
    assert stat.S_IMODE((generation / "manifest.json").stat().st_mode) == 0o600
    assert store.list_incomplete_staging() == ()


def test_publish_refuses_to_overwrite_existing_generation(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path)
    manifest = make_manifest()
    first = store.publish(source, manifest)

    with pytest.raises(BackupStoreError, match="already exists"):
        store.publish(source, manifest)

    assert (first / "snapshot.db").read_bytes() == PAYLOAD


def test_publish_rejects_snapshot_digest_mismatch_and_cleans_stage(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path)
    wrong = make_manifest(payload=b"other bytes")

    with pytest.raises(BackupIntegrityError, match="digest"):
        store.publish(source, wrong)

    assert list(store.generations_dir.glob("*")) == []
    assert list(store.staging_dir.glob("*")) == []


def test_publish_rejects_snapshot_size_mismatch(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path)
    wrong = make_manifest(payload=b"short")

    with pytest.raises(BackupIntegrityError, match="size"):
        store.publish(source, wrong)

    assert list(store.generations_dir.glob("*")) == []


def test_publish_rejects_source_symlink(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    link = tmp_path / "link.db"
    try:
        link.symlink_to(source)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")

    with pytest.raises(BackupStoreError, match="symlink"):
        make_store(tmp_path).publish(link, make_manifest())


def test_publish_rejects_missing_source(tmp_path):
    with pytest.raises(BackupStoreError, match="cannot safely open"):
        make_store(tmp_path).publish(tmp_path / "missing.db", make_manifest())


def test_publish_enforces_configured_snapshot_size_limit(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    with pytest.raises(BackupStoreError, match="size"):
        make_store(tmp_path, max_snapshot_bytes=len(PAYLOAD) - 1).publish(
            source, make_manifest()
        )


def test_store_reports_crash_left_staging_without_promoting_or_deleting(tmp_path):
    store = make_store(tmp_path)
    store._ensure_layout()
    stale = store.staging_dir / ".staging-interrupted-run"
    stale.mkdir()
    (stale / "partial.db").write_bytes(b"partial")

    reported = store.list_incomplete_staging()

    assert reported == (stale,)
    assert stale.exists()
    assert list(store.generations_dir.iterdir()) == []


def test_store_serializes_concurrent_publication_for_same_generation(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path)
    manifest = make_manifest()
    barrier = Barrier(2)

    def publish():
        barrier.wait()
        try:
            return ("published", store.publish(source, manifest))
        except BackupStoreError as exc:
            return ("rejected", str(exc))

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: publish(), range(2)))

    assert sorted(result[0] for result in results) == ["published", "rejected"]
    assert len(list(store.generations_dir.iterdir())) == 1
    assert list(store.staging_dir.iterdir()) == []


def test_store_rejects_symlinked_lock_file(tmp_path):
    store = make_store(tmp_path)
    store._ensure_layout()
    target = tmp_path / "outside-lock"
    target.write_text("not a lock", encoding="utf-8")
    store.lock_path.symlink_to(target)

    with pytest.raises(BackupStoreError, match="lock"):
        store.list_incomplete_staging()
