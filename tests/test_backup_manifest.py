from __future__ import annotations

import hashlib
import json
import os

import pytest

from hexahive.backup_manifest import (
    BackupIntegrityError,
    BackupManifest,
    BackupManifestError,
    BackupPolicy,
    verify_generation,
    verify_snapshot_file,
)


PAYLOAD = b"hexahive snapshot test payload\x00with-bytes"


def manifest_for(payload: bytes = PAYLOAD, **overrides) -> BackupManifest:
    values = {
        "schema_version": 1,
        "generation_id": "20261230T061600Z-test01",
        "created_at": "2026-12-30T06:16:00Z",
        "etcd_version": "3.7.5",
        "environment": "ci",
        "snapshot_file": "snapshot.db",
        "snapshot_size_bytes": len(payload),
        "snapshot_sha256": hashlib.sha256(payload).hexdigest(),
        "revision": 42,
        "total_key": 7,
        "total_size_bytes": len(payload),
    }
    values.update(overrides)
    return BackupManifest(**values)


def test_manifest_json_round_trip_is_stable():
    manifest = manifest_for(snapshot_status_hash=1234)
    encoded = manifest.to_json()
    assert BackupManifest.from_json(encoded) == manifest
    assert encoded == BackupManifest.from_json(encoded).to_json()


@pytest.mark.parametrize(
    "overrides",
    [
        {"schema_version": 2},
        {"generation_id": "../outside"},
        {"environment": "../outside"},
        {"created_at": "2026-12-30T06:16:00"},
        {"created_at": "2026-12-30T07:16:00+01:00"},
        {"snapshot_file": "../snapshot.db"},
        {"snapshot_size_bytes": True},
        {"revision": -1},
        {"total_key": 1.5},
        {"snapshot_sha256": "not-a-digest"},
        {"snapshot_status_hash": -1},
    ],
)
def test_manifest_rejects_invalid_fields(overrides):
    with pytest.raises(BackupManifestError):
        manifest_for(**overrides)


def test_manifest_rejects_missing_and_unknown_fields():
    values = manifest_for().to_dict()
    values.pop("revision")
    with pytest.raises(BackupManifestError, match="missing fields"):
        BackupManifest.from_dict(values)

    values = manifest_for().to_dict()
    values["unexpected"] = "value"
    with pytest.raises(BackupManifestError, match="unknown fields"):
        BackupManifest.from_dict(values)


def test_manifest_rejects_duplicate_keys_and_non_finite_json():
    encoded = manifest_for().to_json()
    duplicate = encoded[:-1] + ',"revision":43}'
    with pytest.raises(BackupManifestError, match="duplicate"):
        BackupManifest.from_json(duplicate)

    with pytest.raises(BackupManifestError, match="non-finite"):
        BackupManifest.from_json('{"value":NaN}')


@pytest.mark.parametrize(
    "kwargs",
    [
        {"interval_seconds": 0, "retention_generations": 1},
        {"interval_seconds": True, "retention_generations": 1},
        {"interval_seconds": 60, "retention_generations": 0},
        {"interval_seconds": 60, "retention_generations": 2, "max_snapshot_bytes": -1},
    ],
)
def test_backup_policy_rejects_invalid_values(kwargs):
    with pytest.raises(BackupManifestError):
        BackupPolicy(**kwargs)


def test_backup_policy_accepts_valid_values():
    assert BackupPolicy(interval_seconds=300, retention_generations=4).max_snapshot_bytes > 0


def test_snapshot_verification_accepts_exact_content(tmp_path):
    snapshot = tmp_path / "snapshot.db"
    snapshot.write_bytes(PAYLOAD)
    result = verify_snapshot_file(snapshot, manifest_for())
    assert result.size_bytes == len(PAYLOAD)
    assert result.sha256 == hashlib.sha256(PAYLOAD).hexdigest()


def test_snapshot_verification_rejects_truncation(tmp_path):
    snapshot = tmp_path / "snapshot.db"
    snapshot.write_bytes(PAYLOAD[:-3])
    with pytest.raises(BackupIntegrityError, match="size mismatch"):
        verify_snapshot_file(snapshot, manifest_for())


def test_snapshot_verification_rejects_same_size_bit_flip(tmp_path):
    snapshot = tmp_path / "snapshot.db"
    snapshot.write_bytes(b"X" + PAYLOAD[1:])
    with pytest.raises(BackupIntegrityError, match="SHA-256"):
        verify_snapshot_file(snapshot, manifest_for())


def test_snapshot_verification_rejects_missing_file(tmp_path):
    with pytest.raises(BackupIntegrityError, match="cannot safely open"):
        verify_snapshot_file(tmp_path / "missing.db", manifest_for())


def test_snapshot_verification_rejects_symlink(tmp_path):
    target = tmp_path / "target.db"
    target.write_bytes(PAYLOAD)
    link = tmp_path / "snapshot.db"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")
    with pytest.raises(BackupIntegrityError, match="symlink"):
        verify_snapshot_file(link, manifest_for())


def test_snapshot_verification_enforces_size_limit(tmp_path):
    snapshot = tmp_path / "snapshot.db"
    snapshot.write_bytes(PAYLOAD)
    with pytest.raises(BackupIntegrityError, match="size limit"):
        verify_snapshot_file(snapshot, manifest_for(), max_snapshot_bytes=len(PAYLOAD) - 1)


def test_generation_verification_checks_manifest_and_snapshot(tmp_path):
    generation = tmp_path / "generation"
    generation.mkdir()
    (generation / "snapshot.db").write_bytes(PAYLOAD)
    (generation / "manifest.json").write_text(manifest_for().to_json(), encoding="utf-8")

    manifest, result = verify_generation(generation)
    assert manifest == manifest_for()
    assert result.size_bytes == len(PAYLOAD)


def test_generation_verification_rejects_missing_manifest(tmp_path):
    generation = tmp_path / "generation"
    generation.mkdir()
    with pytest.raises(BackupIntegrityError, match="cannot safely open"):
        verify_generation(generation)


def test_generation_verification_rejects_symlinked_directory(tmp_path):
    target = tmp_path / "real-generation"
    target.mkdir()
    link = tmp_path / "generation-link"
    try:
        link.symlink_to(target, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")
    with pytest.raises(BackupIntegrityError, match="real directory"):
        verify_generation(link)


def test_generation_verification_rejects_oversized_manifest(tmp_path):
    generation = tmp_path / "generation"
    generation.mkdir()
    (generation / "manifest.json").write_text(" " * 100, encoding="utf-8")
    with pytest.raises(BackupIntegrityError, match="size limit"):
        verify_generation(generation, max_manifest_bytes=10)
