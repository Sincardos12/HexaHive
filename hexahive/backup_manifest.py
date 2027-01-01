"""Strict backup manifest validation and snapshot integrity verification.

This module is deliberately filesystem-local. It does not create backups,
schedule jobs, invoke etcd, or delete generations.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any


class BackupManifestError(ValueError):
    """Raised when backup metadata is malformed or unsafe."""


class BackupIntegrityError(ValueError):
    """Raised when a snapshot does not match its verified manifest."""


@dataclass(frozen=True)
class BackupPolicy:
    """Validated, side-effect-free backup policy values."""

    interval_seconds: int
    retention_generations: int
    max_snapshot_bytes: int = 16 * 1024 * 1024 * 1024

    def __post_init__(self) -> None:
        for name, value, minimum in (
            ("interval_seconds", self.interval_seconds, 1),
            ("retention_generations", self.retention_generations, 1),
            ("max_snapshot_bytes", self.max_snapshot_bytes, 1),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise BackupManifestError(f"{name} must be an integer >= {minimum}")


@dataclass(frozen=True)
class SnapshotVerification:
    size_bytes: int
    sha256: str


@dataclass(frozen=True)
class BackupManifest:
    schema_version: int
    generation_id: str
    created_at: str
    etcd_version: str
    environment: str
    snapshot_file: str
    snapshot_size_bytes: int
    snapshot_sha256: str
    revision: int
    total_key: int
    total_size_bytes: int
    snapshot_status_hash: int | None = None

    _REQUIRED = frozenset({
        "schema_version",
        "generation_id",
        "created_at",
        "etcd_version",
        "environment",
        "snapshot_file",
        "snapshot_size_bytes",
        "snapshot_sha256",
        "revision",
        "total_key",
        "total_size_bytes",
    })
    _OPTIONAL = frozenset({"snapshot_status_hash"})

    def __post_init__(self) -> None:
        if self.schema_version != 1 or isinstance(self.schema_version, bool):
            raise BackupManifestError("unsupported manifest schema_version")
        if not isinstance(self.generation_id, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.generation_id
        ) or self.generation_id in {".", ".."}:
            raise BackupManifestError("generation_id is invalid")
        if not isinstance(self.environment, str) or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", self.environment
        ):
            raise BackupManifestError("environment label is invalid")
        if not isinstance(self.created_at, str):
            raise BackupManifestError("created_at must be an ISO-8601 UTC timestamp")
        try:
            timestamp = datetime.fromisoformat(self.created_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise BackupManifestError("created_at must be an ISO-8601 UTC timestamp") from exc
        if timestamp.tzinfo is None or timestamp.utcoffset() != timedelta(0):
            raise BackupManifestError("created_at must include a UTC timezone")
        if not isinstance(self.etcd_version, str) or not self.etcd_version.strip() or len(self.etcd_version) > 64:
            raise BackupManifestError("etcd_version is invalid")
        if self.snapshot_file != "snapshot.db":
            raise BackupManifestError("snapshot_file must be the fixed filename 'snapshot.db'")
        if not isinstance(self.snapshot_sha256, str) or not re.fullmatch(
            r"[0-9a-f]{64}", self.snapshot_sha256
        ):
            raise BackupManifestError("snapshot_sha256 must be a lowercase SHA-256 hex digest")
        for name, value, minimum in (
            ("snapshot_size_bytes", self.snapshot_size_bytes, 1),
            ("revision", self.revision, 0),
            ("total_key", self.total_key, 0),
            ("total_size_bytes", self.total_size_bytes, 0),
        ):
            if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
                raise BackupManifestError(f"{name} must be an integer >= {minimum}")
        if self.snapshot_status_hash is not None and (
            isinstance(self.snapshot_status_hash, bool)
            or not isinstance(self.snapshot_status_hash, int)
            or self.snapshot_status_hash < 0
        ):
            raise BackupManifestError("snapshot_status_hash must be a non-negative integer")

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "BackupManifest":
        if not isinstance(value, dict):
            raise BackupManifestError("manifest must be a JSON object")
        keys = set(value)
        missing = cls._REQUIRED - keys
        unknown = keys - cls._REQUIRED - cls._OPTIONAL
        if missing:
            raise BackupManifestError(f"manifest is missing fields: {', '.join(sorted(missing))}")
        if unknown:
            raise BackupManifestError(f"manifest has unknown fields: {', '.join(sorted(unknown))}")
        return cls(**value)

    @classmethod
    def from_json(cls, content: str) -> "BackupManifest":
        def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, value in pairs:
                if key in result:
                    raise BackupManifestError(f"duplicate manifest key: {key}")
                result[key] = value
            return result

        def reject_constant(value: str) -> None:
            raise BackupManifestError(f"non-finite JSON value is not permitted: {value}")

        try:
            value = json.loads(
                content,
                object_pairs_hook=unique_object,
                parse_constant=reject_constant,
            )
        except BackupManifestError:
            raise
        except (json.JSONDecodeError, TypeError) as exc:
            raise BackupManifestError("manifest is not valid JSON") from exc
        return cls.from_dict(value)

    def to_dict(self) -> dict[str, Any]:
        result = {
            "schema_version": self.schema_version,
            "generation_id": self.generation_id,
            "created_at": self.created_at,
            "etcd_version": self.etcd_version,
            "environment": self.environment,
            "snapshot_file": self.snapshot_file,
            "snapshot_size_bytes": self.snapshot_size_bytes,
            "snapshot_sha256": self.snapshot_sha256,
            "revision": self.revision,
            "total_key": self.total_key,
            "total_size_bytes": self.total_size_bytes,
        }
        if self.snapshot_status_hash is not None:
            result["snapshot_status_hash"] = self.snapshot_status_hash
        return result

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)


def _open_regular_file(path: Path, *, max_bytes: int | None = None) -> tuple[int, os.stat_result]:
    if path.is_symlink():
        raise BackupIntegrityError(f"refusing symlinked file: {path.name}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise BackupIntegrityError(f"cannot safely open file {path.name}: {exc}") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise BackupIntegrityError(f"expected a regular file: {path.name}")
        if max_bytes is not None and info.st_size > max_bytes:
            raise BackupIntegrityError(f"file exceeds configured size limit: {path.name}")
        return descriptor, info
    except Exception:
        os.close(descriptor)
        raise


def verify_snapshot_file(
    snapshot_path: str | os.PathLike[str],
    manifest: BackupManifest,
    *,
    max_snapshot_bytes: int | None = None,
) -> SnapshotVerification:
    """Stream and verify a regular snapshot file against its manifest."""
    path = Path(snapshot_path)
    descriptor, info = _open_regular_file(path, max_bytes=max_snapshot_bytes)
    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(descriptor, "rb") as stream:
            while chunk := stream.read(1024 * 1024):
                total += len(chunk)
                if max_snapshot_bytes is not None and total > max_snapshot_bytes:
                    raise BackupIntegrityError("snapshot exceeds configured size limit")
                digest.update(chunk)
    except BackupIntegrityError:
        raise
    except OSError as exc:
        raise BackupIntegrityError(f"cannot read snapshot {path.name}: {exc}") from exc

    actual_digest = digest.hexdigest()
    if total != manifest.snapshot_size_bytes or info.st_size != manifest.snapshot_size_bytes:
        raise BackupIntegrityError(
            f"snapshot size mismatch: expected {manifest.snapshot_size_bytes}, got {total}"
        )
    if actual_digest != manifest.snapshot_sha256:
        raise BackupIntegrityError("snapshot SHA-256 digest does not match manifest")
    return SnapshotVerification(size_bytes=total, sha256=actual_digest)


def verify_generation(
    generation_dir: str | os.PathLike[str],
    *,
    max_manifest_bytes: int = 64 * 1024,
    max_snapshot_bytes: int | None = None,
) -> tuple[BackupManifest, SnapshotVerification]:
    """Validate a completed generation directory without modifying it."""
    directory = Path(generation_dir)
    if directory.is_symlink() or not directory.is_dir():
        raise BackupIntegrityError("generation path must be a real directory")
    manifest_path = directory / "manifest.json"
    descriptor, _ = _open_regular_file(manifest_path, max_bytes=max_manifest_bytes)
    try:
        with os.fdopen(descriptor, "r", encoding="utf-8") as stream:
            manifest_content = stream.read(max_manifest_bytes + 1)
    except (OSError, UnicodeError) as exc:
        raise BackupIntegrityError(f"cannot read manifest: {exc}") from exc
    if len(manifest_content.encode("utf-8")) > max_manifest_bytes:
        raise BackupIntegrityError("manifest exceeds configured size limit")
    manifest = BackupManifest.from_json(manifest_content)
    snapshot_path = directory / manifest.snapshot_file
    verification = verify_snapshot_file(
        snapshot_path,
        manifest,
        max_snapshot_bytes=max_snapshot_bytes,
    )
    return manifest, verification
