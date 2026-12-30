from __future__ import annotations

import hashlib
import stat
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest

from hexahive.backup_audit import BackupAuditError, BackupAuditLog
from hexahive.backup_manifest import (
    BackupIntegrityError,
    BackupManifest,
    BackupPolicy,
)
from hexahive.backup_store import BackupGenerationStore, BackupStoreError


PAYLOAD = b"small local snapshot fixture for HexaHive"


def make_manifest(
    payload: bytes = PAYLOAD,
    generation_id: str = "generation-001",
    created_at: str = "2026-12-30T06:16:00Z",
):
    return BackupManifest(
        schema_version=1,
        generation_id=generation_id,
        created_at=created_at,
        etcd_version="3.7.5",
        environment="test",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(payload),
        snapshot_sha256=hashlib.sha256(payload).hexdigest(),
        revision=9,
        total_key=2,
        total_size_bytes=len(payload),
    )


def make_store(tmp_path, *, max_snapshot_bytes=1024 * 1024, retention_generations=3):
    return BackupGenerationStore(
        tmp_path / "backup-root",
        BackupPolicy(
            interval_seconds=300,
            retention_generations=retention_generations,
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
    wrong = make_manifest(payload=b"X" + PAYLOAD[1:])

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



def test_retention_keeps_newest_verified_generations(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=2)
    for index in range(4):
        store.publish(
            source,
            make_manifest(
                generation_id=f"generation-{index}",
                created_at=f"2026-12-30T06:1{index}:00Z",
            ),
        )

    removed = store.prune_verified_generations()

    assert set(removed) == {"generation-0", "generation-1"}
    remaining = {path.name for path in store.generations_dir.iterdir()}
    assert remaining == {"generation-2", "generation-3"}


def test_retention_never_removes_the_only_verified_generation(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    store.publish(source, make_manifest())

    assert store.prune_verified_generations() == ()
    assert len(list(store.generations_dir.iterdir())) == 1


def test_retention_fails_closed_if_any_generation_is_corrupt(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    for index in range(3):
        store.publish(
            source,
            make_manifest(
                generation_id=f"generation-{index}",
                created_at=f"2026-12-30T06:1{index}:00Z",
            ),
        )
    corrupt = store.generations_dir / "generation-0" / "snapshot.db"
    corrupt.write_bytes(b"X" + PAYLOAD[1:])

    with pytest.raises(BackupStoreError, match="retention aborted"):
        store.prune_verified_generations()

    assert len(list(store.generations_dir.iterdir())) == 3


def test_retention_fails_closed_on_symlink_entry(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    store.publish(source, make_manifest())
    target = tmp_path / "outside"
    target.mkdir()
    link = store.generations_dir / "unexpected-link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")

    with pytest.raises(BackupStoreError, match="unsafe entry"):
        store.prune_verified_generations()

    assert (store.generations_dir / "generation-001").exists()
    assert target.exists()


def test_retention_rejects_directory_name_manifest_id_mismatch(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    published = store.publish(source, make_manifest())
    mismatched = store.generations_dir / "generation-999"
    published.rename(mismatched)

    with pytest.raises(BackupStoreError, match="ID does not match"):
        store.prune_verified_generations()

    assert mismatched.exists()



def test_retention_audits_each_generation_deletion(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    for index in range(3):
        store.publish(
            source,
            make_manifest(
                generation_id=f"generation-{index}",
                created_at=f"2026-12-30T06:1{index}:00Z",
            ),
        )
    audit = BackupAuditLog(tmp_path / "retention-audit.jsonl")

    removed = store.prune_verified_generations(audit=audit, operation_id="retention-operation")

    assert removed == ("generation-1", "generation-0")
    events = audit.read_events()
    assert [event["event_type"] for event in events] == [
        "generation_prune_started", "generation_pruned",
        "generation_prune_started", "generation_pruned",
    ]
    assert [event["generation_id"] for event in events] == [
        "generation-1", "generation-1", "generation-0", "generation-0",
    ]
    assert all(event["operation_id"] == "retention-operation" for event in events)


def test_retention_fails_closed_when_prune_start_audit_fails(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    for index in range(2):
        store.publish(
            source,
            make_manifest(
                generation_id=f"generation-{index}",
                created_at=f"2026-12-30T06:1{index}:00Z",
            ),
        )
    class BrokenAudit:
        def record(self, *args, **kwargs):
            raise BackupAuditError("audit unavailable")

    with pytest.raises(BackupStoreError, match="audit failed"):
        store.prune_verified_generations(audit=BrokenAudit(), operation_id="retention-fail")
    assert {path.name for path in store.generations_dir.iterdir()} == {
        "generation-0", "generation-1"
    }


def test_retention_reports_deletion_failure_without_claiming_success(tmp_path, monkeypatch):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    for index in range(2):
        store.publish(
            source,
            make_manifest(
                generation_id=f"generation-{index}",
                created_at=f"2026-12-30T06:1{index}:00Z",
            ),
        )
    audit = BackupAuditLog(tmp_path / "retention-audit.jsonl")
    def fail_delete(path):
        raise OSError("injected delete failure")
    monkeypatch.setattr("hexahive.backup_store.shutil.rmtree", fail_delete)

    with pytest.raises(BackupStoreError, match="deletion failed"):
        store.prune_verified_generations(audit=audit, operation_id="retention-delete-fail")
    events = audit.read_events()
    assert [event["event_type"] for event in events] == [
        "generation_prune_started", "generation_prune_failed"
    ]
    assert events[-1]["error_code"] == "OSError"
    assert len(list(store.generations_dir.iterdir())) == 2



def test_retention_surfaces_completion_audit_failure_after_irreversible_delete(tmp_path):
    source = tmp_path / "source.db"
    source.write_bytes(PAYLOAD)
    store = make_store(tmp_path, retention_generations=1)
    for index in range(2):
        store.publish(
            source,
            make_manifest(
                generation_id=f"generation-{index}",
                created_at=f"2026-12-30T06:1{index}:00Z",
            ),
        )
    attempted = []
    class CompletionAuditFailure:
        def record(self, event_type, **kwargs):
            attempted.append(event_type)
            if event_type == "generation_pruned":
                raise BackupAuditError("completion audit unavailable")

    with pytest.raises(BackupStoreError, match="completion audit failed"):
        store.prune_verified_generations(
            audit=CompletionAuditFailure(), operation_id="retention-audit-completion-fail"
        )
    assert attempted == ["generation_prune_started", "generation_pruned"]
    assert {path.name for path in store.generations_dir.iterdir()} == {"generation-1"}
