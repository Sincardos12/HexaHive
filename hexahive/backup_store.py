"""Atomic local storage for verified backup generations.

This component only publishes already-created snapshot files. It does not
contact etcd, schedule backups, or apply retention.
"""
from __future__ import annotations

import fcntl
import hashlib
import os
import shutil
import stat
import tempfile
import uuid
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Iterator

from hexahive.backup_audit import BackupAuditError, BackupAuditLog
from hexahive.backup_manifest import (
    BackupIntegrityError,
    BackupManifest,
    BackupPolicy,
    verify_generation,
    verify_snapshot_file,
)


class BackupStoreError(RuntimeError):
    """Raised when a backup generation cannot be safely stored."""


class BackupGenerationStore:
    """Publish immutable, integrity-checked generations on one filesystem."""

    def __init__(self, root: str | os.PathLike[str], policy: BackupPolicy):
        self.root = Path(root)
        self.policy = policy
        self.generations_dir = self.root / "generations"
        self.staging_dir = self.root / "staging"
        self.lock_path = self.root / ".backup.lock"

    def _ensure_layout(self) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.root.is_symlink() or not self.root.is_dir():
            raise BackupStoreError("backup root must be a real directory")
        for directory in (self.generations_dir, self.staging_dir):
            directory.mkdir(mode=0o700, exist_ok=True)
            if directory.is_symlink() or not directory.is_dir():
                raise BackupStoreError(f"backup directory must be a real directory: {directory.name}")

    @contextmanager
    def _locked(self) -> Iterator[int]:
        self._ensure_layout()
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise BackupStoreError(f"cannot safely open backup lock: {exc}") from exc
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise BackupStoreError("backup lock path is not a regular file")
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            yield descriptor
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)

    @staticmethod
    def _fsync_directory(path: Path) -> None:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def publish(
        self,
        snapshot_source: str | os.PathLike[str],
        manifest: BackupManifest,
    ) -> Path:
        """Copy, verify, and atomically publish one immutable generation."""
        source = Path(snapshot_source)
        if source.is_symlink():
            raise BackupStoreError("snapshot source must not be a symlink")
        try:
            source_fd = os.open(
                source,
                os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0),
            )
        except OSError as exc:
            raise BackupStoreError(f"cannot safely open snapshot source: {exc}") from exc

        staging_path: Path | None = None
        published = False
        with os.fdopen(source_fd, "rb") as source_stream:
            source_info = os.fstat(source_stream.fileno())
            if not stat.S_ISREG(source_info.st_mode):
                raise BackupStoreError("snapshot source must be a regular file")
            if source_info.st_size <= 0 or source_info.st_size > self.policy.max_snapshot_bytes:
                raise BackupStoreError("snapshot source size is outside configured limits")
            if source_info.st_size != manifest.snapshot_size_bytes:
                raise BackupIntegrityError("snapshot source size does not match manifest")

            with self._locked():
                final_path = self.generations_dir / manifest.generation_id
                if final_path.exists() or final_path.is_symlink():
                    raise BackupStoreError("generation ID already exists; refusing to overwrite")

                staging_path = Path(tempfile.mkdtemp(prefix=".staging-", dir=self.staging_dir))
                os.chmod(staging_path, 0o700)
                snapshot_path = staging_path / manifest.snapshot_file
                digest = hashlib.sha256()
                copied = 0
                try:
                    descriptor = os.open(
                        snapshot_path,
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                    )
                    with os.fdopen(descriptor, "wb") as target_stream:
                        while chunk := source_stream.read(1024 * 1024):
                            copied += len(chunk)
                            if copied > self.policy.max_snapshot_bytes:
                                raise BackupStoreError("snapshot source grew beyond configured size limit")
                            digest.update(chunk)
                            target_stream.write(chunk)
                        target_stream.flush()
                        os.fsync(target_stream.fileno())

                    if copied != source_info.st_size or copied != manifest.snapshot_size_bytes:
                        raise BackupIntegrityError("snapshot source changed while it was being copied")
                    if digest.hexdigest() != manifest.snapshot_sha256:
                        raise BackupIntegrityError("snapshot source digest does not match manifest")

                    manifest_path = staging_path / "manifest.json"
                    manifest_fd = os.open(
                        manifest_path,
                        os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                        0o600,
                    )
                    with os.fdopen(manifest_fd, "w", encoding="utf-8") as manifest_stream:
                        manifest_stream.write(manifest.to_json())
                        manifest_stream.flush()
                        os.fsync(manifest_stream.fileno())

                    self._fsync_directory(staging_path)
                    verify_generation(
                        staging_path,
                        max_snapshot_bytes=self.policy.max_snapshot_bytes,
                    )
                    os.rename(staging_path, final_path)
                    self._fsync_directory(self.generations_dir)
                    published = True
                    return final_path
                finally:
                    if not published and staging_path.exists():
                        shutil.rmtree(staging_path, ignore_errors=True)

    def prune_verified_generations(
        self,
        *,
        audit: BackupAuditLog | None = None,
        operation_id: str | None = None,
    ) -> tuple[str, ...]:
        """Retain newest verified generations; audit each deletion when configured."""
        if audit is not None and operation_id is None:
            operation_id = uuid.uuid4().hex
        if audit is None and operation_id is not None:
            raise ValueError("operation_id requires an audit log")
        with self._locked():
            verified = []
            for entry in self.generations_dir.iterdir():
                if entry.is_symlink() or not entry.is_dir():
                    raise BackupStoreError(
                        f"unexpected or unsafe entry in generations directory: {entry.name}"
                    )
                try:
                    manifest, _ = verify_generation(
                        entry,
                        max_snapshot_bytes=self.policy.max_snapshot_bytes,
                    )
                except (BackupIntegrityError, OSError, ValueError) as exc:
                    raise BackupStoreError(
                        f"retention aborted; generation is not verified: {entry.name}"
                    ) from exc
                if manifest.generation_id != entry.name:
                    raise BackupStoreError(
                        f"retention aborted; generation ID does not match directory: {entry.name}"
                    )
                created = datetime.fromisoformat(manifest.created_at.replace("Z", "+00:00"))
                verified.append((created, manifest.generation_id, entry))

            verified.sort(key=lambda item: (item[0], item[1]), reverse=True)
            keep_count = self.policy.retention_generations
            if len(verified) <= keep_count:
                return ()

            removed = []
            for _, generation_id, directory in verified[keep_count:]:
                if directory.is_symlink() or directory.parent != self.generations_dir:
                    raise BackupStoreError(
                        f"retention aborted; unsafe generation path: {generation_id}"
                    )
                if audit is not None:
                    try:
                        audit.record(
                            "generation_prune_started",
                            operation_id=operation_id,
                            result="started",
                            generation_id=generation_id,
                        )
                    except BackupAuditError as exc:
                        raise BackupStoreError("retention aborted because prune-start audit failed") from exc
                try:
                    shutil.rmtree(directory)
                    self._fsync_directory(self.generations_dir)
                except Exception as exc:
                    if audit is not None:
                        audit.record(
                            "generation_prune_failed",
                            operation_id=operation_id,
                            result="failure",
                            generation_id=generation_id,
                            error_code=type(exc).__name__,
                        )
                    raise BackupStoreError(f"retention deletion failed: {generation_id}") from exc
                removed.append(generation_id)
                if audit is not None:
                    try:
                        audit.record(
                            "generation_pruned",
                            operation_id=operation_id,
                            result="pruned",
                            generation_id=generation_id,
                        )
                    except BackupAuditError as exc:
                        raise BackupStoreError(
                            f"generation deleted but prune-completion audit failed: {generation_id}"
                        ) from exc

            return tuple(removed)

    def list_incomplete_staging(self) -> tuple[Path, ...]:
        """Report crash-left staging directories; never promote or delete them."""
        with self._locked():
            entries = []
            for entry in self.staging_dir.iterdir():
                if entry.name.startswith(".staging-") and entry.is_dir() and not entry.is_symlink():
                    entries.append(entry)
            return tuple(sorted(entries, key=lambda item: item.name))
