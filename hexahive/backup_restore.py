"""Fail-closed restoration of a verified etcd snapshot into a fresh data directory.

This first restore layer only runs etcdutl snapshot restore. Starting an etcd
process and validating application-level read-back are deliberately separate
steps, added by the integration harness rather than hidden side effects here.
"""
from __future__ import annotations

import os
import shutil
import stat
import subprocess
import json
import re
import time
import uuid
from urllib.parse import urlsplit
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .backup_audit import BackupAuditLog
from .backup_manifest import (
    BackupIntegrityError,
    BackupManifest,
    SnapshotVerification,
    verify_generation,
)


class SnapshotRestoreError(RuntimeError):
    """Raised when a snapshot cannot be safely restored."""


@dataclass(frozen=True)
class SnapshotRestoreConfig:
    etcdutl: str = "etcdutl"
    command_timeout_seconds: int = 60
    member_name: str = "hexahive-restore"
    peer_url: str = "http://127.0.0.1:2380"

    def __post_init__(self) -> None:
        if not isinstance(self.etcdutl, str) or not self.etcdutl.strip():
            raise ValueError("etcdutl executable is required")
        if (
            isinstance(self.command_timeout_seconds, bool)
            or not isinstance(self.command_timeout_seconds, int)
            or self.command_timeout_seconds < 1
        ):
            raise ValueError("command_timeout_seconds must be a positive integer")
        if (
            not isinstance(self.member_name, str)
            or not self.member_name
            or any(ch.isspace() for ch in self.member_name)
            or "=" in self.member_name
        ):
            raise ValueError("member_name is invalid")
        try:
            parsed_peer = urlsplit(self.peer_url)
            peer_port = parsed_peer.port
        except ValueError as exc:
            raise ValueError("peer_url must use a valid loopback HTTP URL") from exc
        if (
            parsed_peer.scheme != "http"
            or parsed_peer.hostname not in {"127.0.0.1", "localhost"}
            or peer_port is None
            or parsed_peer.path not in {"", "/"}
            or parsed_peer.query
            or parsed_peer.fragment
            or parsed_peer.username is not None
            or parsed_peer.password is not None
        ):
            raise ValueError("peer_url must use a valid loopback HTTP URL")


CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


class EtcdSnapshotRestore:
    """Verify a stored generation and restore it into a new isolated directory."""

    def __init__(
        self,
        config: SnapshotRestoreConfig = SnapshotRestoreConfig(),
        *,
        runner: CommandRunner = subprocess.run,
        audit: BackupAuditLog | None = None,
    ) -> None:
        self.config = config
        self.runner = runner
        self.audit = audit

    @staticmethod
    def _prepare_destination(destination: Path, generation: Path) -> None:
        if destination.exists() or destination.is_symlink():
            if destination.is_symlink() or not destination.is_dir():
                raise SnapshotRestoreError("restore destination must be a new real directory")
            try:
                if next(destination.iterdir(), None) is not None:
                    raise SnapshotRestoreError("restore destination must be empty")
            except OSError as exc:
                raise SnapshotRestoreError("restore destination cannot be inspected safely") from exc
            raise SnapshotRestoreError("restore destination must not already exist; provide a new path")

        parent = destination.parent
        if not parent.is_dir():
            raise SnapshotRestoreError("restore destination parent must be an existing real directory")
        absolute_parent = parent.absolute()
        cursor = Path(absolute_parent.anchor)
        for part in absolute_parent.parts[1:]:
            cursor = cursor / part
            try:
                if stat.S_ISLNK(cursor.lstat().st_mode):
                    raise SnapshotRestoreError("restore destination path cannot contain symlink components")
            except FileNotFoundError as exc:
                raise SnapshotRestoreError("restore destination parent must already exist") from exc
        resolved_parent = parent.resolve(strict=True)
        resolved_generation = generation.resolve(strict=True)
        candidate = resolved_parent / destination.name
        if candidate == resolved_generation or resolved_generation in candidate.parents:
            raise SnapshotRestoreError("restore destination must be outside the backup generation")
        if candidate == resolved_generation.parent or candidate in resolved_generation.parents:
            raise SnapshotRestoreError("restore destination cannot contain or replace the backup generation")
        if resolved_generation.parent.name == "generations":
            backup_root = resolved_generation.parent.parent
            if candidate == backup_root or backup_root in candidate.parents or candidate in backup_root.parents:
                raise SnapshotRestoreError("restore destination must not overlap the backup store root")

    def restore(
        self,
        generation_dir: str | os.PathLike[str],
        destination_dir: str | os.PathLike[str],
        *,
        initial_cluster: str | None = None,
    ) -> tuple[Path, BackupManifest, SnapshotVerification]:
        if self.audit is None:
            return self._restore_untracked(
                generation_dir, destination_dir, initial_cluster=initial_cluster
            )

        generation = Path(generation_dir)
        destination = Path(destination_dir)
        operation_id = uuid.uuid4().hex
        generation_id = generation.name
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", generation_id):
            generation_id = None
        started = time.monotonic()
        # If the start event cannot be durably appended, fail closed before restore.
        self.audit.record(
            "restore_started",
            operation_id=operation_id,
            result="started",
            generation_id=generation_id,
        )
        try:
            result = self._restore_untracked(
                generation_dir, destination_dir, initial_cluster=initial_cluster
            )
        except Exception as exc:
            try:
                self.audit.record(
                    "restore_failed",
                    operation_id=operation_id,
                    result="failed",
                    generation_id=generation_id,
                    error_code=type(exc).__name__,
                    elapsed_ms=max(0, int((time.monotonic() - started) * 1000)),
                )
            except Exception as audit_exc:
                raise SnapshotRestoreError(
                    "restore failed and failure audit event could not be persisted"
                ) from audit_exc
            raise

        restored_path, manifest, verification = result
        try:
            self.audit.record(
                "restore_completed",
                operation_id=operation_id,
                result="success",
                generation_id=manifest.generation_id,
                snapshot_revision=manifest.revision,
                snapshot_sha256=verification.sha256,
                elapsed_ms=max(0, int((time.monotonic() - started) * 1000)),
            )
        except Exception as audit_exc:
            try:
                if restored_path.is_symlink():
                    restored_path.unlink()
                elif restored_path.exists():
                    shutil.rmtree(restored_path)
            except OSError as cleanup_exc:
                raise SnapshotRestoreError(
                    "restore completed but audit failed and restored data cleanup also failed"
                ) from cleanup_exc
            raise SnapshotRestoreError(
                "restore completed but completion audit failed; restored data was removed"
            ) from audit_exc
        return result

    def _restore_untracked(
        self,
        generation_dir: str | os.PathLike[str],
        destination_dir: str | os.PathLike[str],
        *,
        initial_cluster: str | None = None,
    ) -> tuple[Path, BackupManifest, SnapshotVerification]:
        generation = Path(generation_dir)
        destination = Path(destination_dir)
        if not destination.name or destination.name in {".", ".."}:
            raise SnapshotRestoreError("restore destination path is invalid")

        try:
            manifest, verification = verify_generation(generation)
        except (BackupIntegrityError, OSError, ValueError) as exc:
            raise SnapshotRestoreError("backup generation failed manifest or snapshot verification") from exc

        cluster = initial_cluster or f"{self.config.member_name}={self.config.peer_url}"
        if (
            not isinstance(cluster, str)
            or not cluster
            or len(cluster) > 4096
        ):
            raise SnapshotRestoreError("initial_cluster is invalid")
        members = cluster.split(",")
        names = set()
        for member in members:
            if "=" not in member:
                raise SnapshotRestoreError("initial_cluster is invalid")
            name, peer = member.split("=", 1)
            try:
                parsed = urlsplit(peer)
                peer_port = parsed.port
            except ValueError as exc:
                raise SnapshotRestoreError("initial_cluster contains an invalid peer URL") from exc
            if (
                not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", name)
                or name in names
                or parsed.scheme != "http"
                or parsed.hostname not in {"127.0.0.1", "localhost"}
                or peer_port is None
                or parsed.path not in {"", "/"}
                or parsed.query
                or parsed.fragment
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise SnapshotRestoreError("initial_cluster must contain unique members on loopback peer URLs")
            names.add(name)
        if self.config.member_name not in names:
            raise SnapshotRestoreError("initial_cluster must include the configured restore member")

        self._prepare_destination(destination, generation)
        created = False
        try:
            destination.mkdir(mode=0o700, parents=False, exist_ok=False)
            created = True
            if destination.is_symlink() or not stat.S_ISDIR(destination.lstat().st_mode):
                raise SnapshotRestoreError("restore destination was not created as a real directory")
            snapshot_path = str(generation / manifest.snapshot_file)
            env = {"PATH": os.environ.get("PATH", os.defpath)}
            status_command = [
                self.config.etcdutl, "snapshot", "status", "--write-out=json", snapshot_path
            ]
            try:
                status_result = self.runner(
                    status_command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=self.config.command_timeout_seconds,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                raise SnapshotRestoreError("etcd snapshot status inspection timed out") from exc
            except OSError as exc:
                raise SnapshotRestoreError("etcdutl status tool could not be started") from exc
            if status_result.returncode != 0:
                diagnostic = (status_result.stderr or "").strip()[:400]
                suffix = f"; diagnostic={diagnostic}" if diagnostic else ""
                raise SnapshotRestoreError(
                    f"etcd snapshot status inspection failed (exit={status_result.returncode}){suffix}"
                )
            try:
                status = json.loads(status_result.stdout)
                actual = (status["revision"], status["totalKey"], status["totalSize"])
            except (json.JSONDecodeError, KeyError, TypeError) as exc:
                raise SnapshotRestoreError("etcdutl returned invalid snapshot status metadata") from exc
            expected = (manifest.revision, manifest.total_key, manifest.total_size_bytes)
            if any(isinstance(value, bool) or not isinstance(value, int) or value < 0 for value in actual):
                raise SnapshotRestoreError("etcd snapshot status contains invalid numeric metadata")
            if actual != expected:
                raise SnapshotRestoreError("etcd snapshot status does not match the backup manifest")
            status_hash = status.get("hash")
            if status_hash is not None and (
                isinstance(status_hash, bool)
                or not isinstance(status_hash, int)
                or status_hash < 0
            ):
                raise SnapshotRestoreError("etcd snapshot status contains an invalid hash")
            if manifest.snapshot_status_hash is not None and status_hash != manifest.snapshot_status_hash:
                raise SnapshotRestoreError("etcd snapshot status hash does not match the backup manifest")

            command = [
                self.config.etcdutl,
                "snapshot",
                "restore",
                snapshot_path,
                f"--data-dir={destination}",
                f"--name={self.config.member_name}",
                f"--initial-cluster={cluster}",
                f"--initial-advertise-peer-urls={self.config.peer_url}",
            ]
            try:
                result = self.runner(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=self.config.command_timeout_seconds,
                    env=env,
                )
            except subprocess.TimeoutExpired as exc:
                raise SnapshotRestoreError("etcd snapshot restore timed out") from exc
            except OSError as exc:
                raise SnapshotRestoreError("etcdutl restore tool could not be started") from exc
            if result.returncode != 0:
                diagnostic = (result.stderr or "").strip()[:400]
                suffix = f"; diagnostic={diagnostic}" if diagnostic else ""
                raise SnapshotRestoreError(
                    f"etcd snapshot restore failed (exit={result.returncode}){suffix}"
                )
            if not destination.is_dir() or destination.is_symlink():
                raise SnapshotRestoreError("etcdutl did not leave a valid restore directory")
            return destination, manifest, verification
        except Exception:
            if created and destination.exists():
                try:
                    if destination.is_symlink():
                        destination.unlink()
                    else:
                        shutil.rmtree(destination)
                except OSError as cleanup_exc:
                    raise SnapshotRestoreError(
                        "restore failed and partial destination cleanup failed"
                    ) from cleanup_exc
            raise
