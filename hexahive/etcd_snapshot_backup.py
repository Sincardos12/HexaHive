"""Authenticated etcd snapshot capture and verified local publication.

Credentials are injected at call time and supplied to etcdctl through its
ETCDCTL_USER environment variable (not command-line arguments). Environment
variables may still be observable to privileged processes; this is a pilot
adapter, not a production secret-isolation boundary.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping, Protocol

from .backup_manifest import BackupIntegrityError, BackupManifest
from .backup_store import BackupGenerationStore, BackupStoreError


class SnapshotCaptureError(RuntimeError):
    """Raised when an authenticated snapshot cannot be safely captured."""


@dataclass(frozen=True)
class SnapshotCredentials:
    username: str
    password: str

    def __post_init__(self) -> None:
        if not self.username or not self.username.strip() or ":" in self.username or not self.password:
            raise ValueError("snapshot credentials must contain a username without ':' and a non-empty password")


class CredentialProvider(Protocol):
    def __call__(self) -> SnapshotCredentials: ...


@dataclass(frozen=True)
class EtcdSnapshotConfig:
    endpoint: str
    ca_file: Path
    client_cert_file: Path
    client_key_file: Path
    etcd_version: str
    environment: str
    command_timeout_seconds: int = 60

    def __post_init__(self) -> None:
        if not isinstance(self.endpoint, str) or not self.endpoint.startswith("https://"):
            raise ValueError("snapshot endpoint must use HTTPS")
        if not self.etcd_version.strip() or not self.environment.strip():
            raise ValueError("etcd_version and environment are required")
        if (
            isinstance(self.command_timeout_seconds, bool)
            or not isinstance(self.command_timeout_seconds, int)
            or self.command_timeout_seconds < 1
        ):
            raise ValueError("command_timeout_seconds must be a positive integer")
        for name, path in (("CA", self.ca_file), ("client certificate", self.client_cert_file),
                           ("client key", self.client_key_file)):
            if not Path(path).is_file():
                raise ValueError(f"{name} file does not exist")


CommandRunner = Callable[..., subprocess.CompletedProcess[str]]


class EtcdSnapshotBackup:
    """Capture a TLS-authenticated etcd snapshot and publish it as a verified generation."""

    def __init__(
        self,
        config: EtcdSnapshotConfig,
        credential_provider: CredentialProvider,
        store: BackupGenerationStore,
        *,
        etcdctl: str = "etcdctl",
        etcdutl: str = "etcdutl",
        runner: CommandRunner = subprocess.run,
    ) -> None:
        self.config = config
        self.credential_provider = credential_provider
        self.store = store
        self.etcdctl = etcdctl
        self.etcdutl = etcdutl
        self.runner = runner

    def _run(self, command: list[str], env: Mapping[str, str]) -> str:
        try:
            result = self.runner(
                command,
                check=False,
                capture_output=True,
                text=True,
                timeout=self.config.command_timeout_seconds,
                env=dict(env),
            )
        except subprocess.TimeoutExpired as exc:
            raise SnapshotCaptureError("etcd snapshot command timed out") from exc
        except OSError as exc:
            raise SnapshotCaptureError("etcd snapshot tool could not be started") from exc
        if result.returncode != 0:
            # Include only bounded, sanitized stderr to aid diagnosis. Never log
            # stdout, command arguments, or credential material.
            diagnostic = (result.stderr or "").strip()
            for secret in env.values():
                if secret:
                    for component in secret.split(":"):
                        if component:
                            diagnostic = diagnostic.replace(component, "[REDACTED]")
            diagnostic = diagnostic[:1600]
            suffix = f"; diagnostic={diagnostic}" if diagnostic else ""
            raise SnapshotCaptureError(
                f"etcd snapshot command failed (exit={result.returncode}){suffix}"
            )
        return result.stdout

    def create(self, *, generation_id: str | None = None) -> Path:
        generation = generation_id or (
            datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:12]
        )
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", generation):
            raise ValueError("generation_id is invalid")

        credentials = self.credential_provider()
        if not isinstance(credentials, SnapshotCredentials):
            raise SnapshotCaptureError("credential provider returned an invalid credential object")

        # Pass only the executable search path and the credential etcdctl needs.
        # Avoid forwarding unrelated CI/service secrets into the child process.
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "ETCDCTL_USER": f"{credentials.username}:{credentials.password}",
        }
        common = [
            f"--endpoints={self.config.endpoint}",
            f"--cacert={self.config.ca_file}",
            f"--cert={self.config.client_cert_file}",
            f"--key={self.config.client_key_file}",
            f"--command-timeout={self.config.command_timeout_seconds}s",
        ]

        with tempfile.TemporaryDirectory(prefix="hexahive-etcd-snapshot-") as temp:
            snapshot = Path(temp) / "snapshot.db"
            self._run([self.etcdctl, *common, "snapshot", "save", str(snapshot)], env)
            if not snapshot.is_file() or snapshot.is_symlink() or snapshot.stat().st_size <= 0:
                raise SnapshotCaptureError("etcdctl did not produce a non-empty regular snapshot")

            status_output = self._run(
                [self.etcdutl, "snapshot", "status", str(snapshot), "--write-out=json"],
                env,
            )
            try:
                status = json.loads(status_output)
                revision = status["revision"]
                total_key = status["totalKey"]
                total_size = status["totalSize"]
                snapshot_hash = status.get("hash")
            except (json.JSONDecodeError, KeyError, TypeError) as exc:
                raise SnapshotCaptureError("etcdutl returned invalid snapshot status metadata") from exc
            for name, value in (("revision", revision), ("totalKey", total_key), ("totalSize", total_size)):
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise SnapshotCaptureError(f"etcd snapshot status has invalid {name}")
            if snapshot_hash is not None and (
                isinstance(snapshot_hash, bool) or not isinstance(snapshot_hash, int) or snapshot_hash < 0
            ):
                raise SnapshotCaptureError("etcd snapshot status has invalid hash")

            digest = hashlib.sha256()
            size = 0
            with snapshot.open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                    size += len(chunk)
            manifest = BackupManifest(
                schema_version=1,
                generation_id=generation,
                created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                etcd_version=self.config.etcd_version,
                environment=self.config.environment,
                snapshot_file="snapshot.db",
                snapshot_size_bytes=size,
                snapshot_sha256=digest.hexdigest(),
                revision=revision,
                total_key=total_key,
                total_size_bytes=total_size,
                snapshot_status_hash=snapshot_hash,
            )
            try:
                return self.store.publish(snapshot, manifest)
            except (BackupIntegrityError, BackupStoreError) as exc:
                raise SnapshotCaptureError("verified snapshot could not be published") from exc
