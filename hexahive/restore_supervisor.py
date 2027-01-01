"""Supervise an isolated etcd restore through authenticated marker read-back.

The supervisor is an operational pilot component. It does not provide a
cross-host process manager, durable distributed lock, or production secret
isolation.
"""
from __future__ import annotations

import base64
import fcntl
import json
import os
import shutil
import ssl
import subprocess
import stat
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Protocol
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from urllib.parse import urlsplit

from .backup_audit import BackupAuditLog
from .backup_manifest import BackupManifest, SnapshotVerification
from .backup_restore import EtcdSnapshotRestore, SnapshotRestoreError


class RestoreSupervisorError(RuntimeError):
    """Raised when a supervised restore cannot be verified safely."""


@dataclass(frozen=True)
class RestoreProcessConfig:
    etcd: str
    member_name: str
    client_url: str
    peer_url: str
    startup_timeout_seconds: float = 30.0
    health_timeout_seconds: float = 2.0
    shutdown_timeout_seconds: float = 5.0
    keep_successful_data: bool = False
    extra_args: tuple[str, ...] = ()
    coordination_lock_path: str | os.PathLike[str] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.etcd, str) or not self.etcd.strip():
            raise ValueError("etcd executable is required")
        if not isinstance(self.member_name, str) or not self.member_name or any(c.isspace() for c in self.member_name):
            raise ValueError("member_name is invalid")
        for field, value in (("client_url", self.client_url), ("peer_url", self.peer_url)):
            try:
                parsed = urlsplit(value)
                port = parsed.port
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{field} must be a valid loopback HTTP URL") from exc
            if (parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}
                    or port is None or parsed.path not in {"", "/"} or parsed.query
                    or parsed.fragment or parsed.username is not None or parsed.password is not None):
                raise ValueError(f"{field} must be a valid loopback HTTP URL")
        if self.client_url == self.peer_url:
            raise ValueError("client_url and peer_url must use separate ports")
        if not isinstance(self.extra_args, tuple) or any(not isinstance(arg, str) or not arg for arg in self.extra_args):
            raise ValueError("extra_args must be a tuple of non-empty strings")
        if self.coordination_lock_path is not None and not str(self.coordination_lock_path).strip():
            raise ValueError("coordination_lock_path must be a non-empty path")
        for name, value in (("startup_timeout_seconds", self.startup_timeout_seconds),
                            ("health_timeout_seconds", self.health_timeout_seconds),
                            ("shutdown_timeout_seconds", self.shutdown_timeout_seconds)):
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ValueError(f"{name} must be positive")


class RestoreProbe(Protocol):
    def verify(self, endpoint: str, *, username: str, password: str,
               marker_key: bytes, marker_value: bytes, timeout: float) -> bool: ...


class EtcdV3RestoreProbe:
    """stdlib HTTP probe: /health, JWT login, then exact etcd v3 KV read-back."""

    def __init__(self, *, ca_file: str | os.PathLike[str] | None = None,
                 client_cert_file: str | os.PathLike[str] | None = None,
                 client_key_file: str | os.PathLike[str] | None = None) -> None:
        self.context = ssl.create_default_context(cafile=str(ca_file) if ca_file else None)
        if client_cert_file or client_key_file:
            if not client_cert_file or not client_key_file:
                raise ValueError("both client certificate and key are required")
            self.context.load_cert_chain(str(client_cert_file), str(client_key_file))

    def _request(self, url: str, *, method: str = "GET", payload: dict | None = None,
                 token: str | None = None, timeout: float) -> dict:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = token
        body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode()
        request = Request(url, data=body, headers=headers, method=method)
        with urlopen(request, timeout=timeout, context=self.context) as response:
            raw = response.read(16 * 1024 * 1024)
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise RestoreSupervisorError("etcd endpoint returned a non-object response")
        return value

    def verify(self, endpoint: str, *, username: str, password: str,
               marker_key: bytes, marker_value: bytes, timeout: float) -> bool:
        try:
            health = self._request(endpoint + "/health", timeout=timeout)
            if str(health.get("health", "")).lower() not in {"true", "ok"}:
                return False
            auth = self._request(endpoint + "/v3/auth/authenticate", method="POST",
                                 payload={"name": username, "password": password}, timeout=timeout)
            token = auth.get("token")
            if not isinstance(token, str) or not token:
                return False
            result = self._request(endpoint + "/v3/kv/range", method="POST",
                                   payload={"key": base64.b64encode(marker_key).decode()},
                                   token=token, timeout=timeout)
            kvs = result.get("kvs", [])
            if not isinstance(kvs, list) or not kvs:
                return False
            if kvs[0].get("key") != base64.b64encode(marker_key).decode():
                return False
            if kvs[0].get("key") != base64.b64encode(marker_key).decode():
                return False
            actual = base64.b64decode(kvs[0].get("value", ""), validate=True)
            return actual == marker_value
        except (HTTPError, URLError, TimeoutError, OSError, ValueError, KeyError,
                json.JSONDecodeError, RestoreSupervisorError):
            return False


ProcessFactory = Callable[..., subprocess.Popen]


class EtcdRestoreProcessSupervisor:
    """Restore, start, authenticate, read a marker, and always stop/clean up."""

    def __init__(self, restore: EtcdSnapshotRestore, config: RestoreProcessConfig,
                 probe: RestoreProbe, *, audit: BackupAuditLog,
                 process_factory: ProcessFactory = subprocess.Popen,
                 credential_provider: Callable[[], tuple[str, str]],
                 sleep: Callable[[float], None] = time.sleep) -> None:
        if getattr(restore, "audit", None) is not None:
            raise ValueError("the supervisor must own restore audit lifecycle; configure adapter audit=None")
        if getattr(restore, "audit", None) is not None:
            raise ValueError("the supervisor must own restore audit lifecycle; configure adapter audit=None")
        adapter_config = getattr(restore, "config", None)
        adapter_peer_url = getattr(adapter_config, "peer_url", config.peer_url)
        if adapter_peer_url != config.peer_url:
            raise ValueError("supervisor peer_url must match the snapshot restore adapter peer_url")
        self.restore = restore
        self.config = config
        self.probe = probe
        self.audit = audit
        self.process_factory = process_factory
        self.credential_provider = credential_provider
        self.sleep = sleep
        self._lock = threading.Lock()

    def _acquire_coordination_lock(self) -> int | None:
        configured = self.config.coordination_lock_path
        if configured is None:
            return None
        path = Path(configured)
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if path.parent.is_symlink() or not path.parent.is_dir():
                raise RestoreSupervisorError("coordination lock parent must be a real directory")
            descriptor = os.open(
                path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600
            )
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                os.close(descriptor)
                raise RestoreSupervisorError("coordination lock must be a regular file")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                os.close(descriptor)
                raise RestoreSupervisorError(
                    "another backup or restore operation is already active"
                ) from exc
            return descriptor
        except RestoreSupervisorError:
            raise
        except OSError as exc:
            raise RestoreSupervisorError("could not safely acquire backup/restore coordination lock") from exc

    @staticmethod
    def _release_coordination_lock(descriptor: int | None) -> None:
        if descriptor is None:
            return
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    @staticmethod
    def _stop(process: subprocess.Popen, timeout: float) -> None:
        if process.poll() is not None:
            process.wait(timeout=timeout)
            return
        terminate_failed = False
        try:
            process.terminate()
        except Exception:
            terminate_failed = True
        if not terminate_failed:
            try:
                process.wait(timeout=timeout)
                return
            except Exception:
                pass
        try:
            process.kill()
        except Exception:
            pass
        try:
            process.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise RestoreSupervisorError("restored etcd process did not exit after kill") from exc

    @staticmethod
    def _safe_remove(path: Path, backup_generation: Path) -> None:
        if path.is_symlink():
            raise RestoreSupervisorError("refusing to clean a symlink restore directory")
        resolved = path.resolve(strict=False)
        generation = backup_generation.resolve(strict=True)
        if resolved == generation or generation in resolved.parents or resolved in generation.parents:
            raise RestoreSupervisorError("refusing to clean a path overlapping the backup generation")
        if path.exists():
            shutil.rmtree(path)

    def restore_and_verify(self, generation_dir: str | os.PathLike[str],
                           destination_dir: str | os.PathLike[str], *,
                           marker_key: bytes, marker_value: bytes
                           ) -> tuple[Path, BackupManifest, SnapshotVerification]:
        if not isinstance(marker_key, bytes) or not marker_key:
            raise ValueError("marker_key must be non-empty bytes")
        if not isinstance(marker_value, bytes):
            raise ValueError("marker_value must be bytes")
        coordination_descriptor = self._acquire_coordination_lock()
        if not self._lock.acquire(blocking=False):
            self._release_coordination_lock(coordination_descriptor)
            raise RestoreSupervisorError("another restore request is already active")
        generation = Path(generation_dir)
        destination = Path(destination_dir)
        operation_id = uuid.uuid4().hex
        started = time.monotonic()
        process = None
        restored_path = None
        success = False
        primary_error = None
        try:
            self.audit.record("restore_started", operation_id=operation_id, result="started",
                              generation_id=generation.name)
            restored_path, manifest, verification = self.restore.restore(generation, destination)
            username, password = self.credential_provider()
            if not username or not password:
                raise RestoreSupervisorError("restore credentials are unavailable")
            command = [
                self.config.etcd, "--name", self.config.member_name,
                f"--data-dir={restored_path}",
                f"--listen-client-urls={self.config.client_url}",
                f"--advertise-client-urls={self.config.client_url}",
                f"--listen-peer-urls={self.config.peer_url}",
                f"--initial-advertise-peer-urls={self.config.peer_url}",
                f"--initial-cluster={self.config.member_name}={self.config.peer_url}",
                "--initial-cluster-state=new",
                *self.config.extra_args,
            ]
            env = {"PATH": os.environ.get("PATH", os.defpath)}
            process = self.process_factory(command, stdin=subprocess.DEVNULL,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           env=env, close_fds=True)
            deadline = time.monotonic() + self.config.startup_timeout_seconds
            verified = False
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    raise RestoreSupervisorError("restored etcd process exited during initialization")
                if self.probe.verify(self.config.client_url, username=username, password=password,
                                     marker_key=marker_key, marker_value=marker_value,
                                     timeout=self.config.health_timeout_seconds):
                    if process.poll() is not None:
                        raise RestoreSupervisorError("restored etcd process exited after marker verification")
                    verified = True
                    break
                self.sleep(min(0.1, max(0.0, deadline - time.monotonic())))
            if not verified:
                raise RestoreSupervisorError("restored etcd health/authentication/marker check timed out or failed")
            self.audit.record("restore_completed", operation_id=operation_id, result="success",
                              generation_id=manifest.generation_id,
                              snapshot_revision=manifest.revision,
                              snapshot_sha256=verification.sha256,
                              elapsed_ms=max(0, int((time.monotonic() - started) * 1000)))
            success = True
            return restored_path, manifest, verification
        except Exception as exc:
            primary_error = exc
            try:
                self.audit.record("restore_failed", operation_id=operation_id, result="failed",
                                  generation_id=generation.name,
                                  error_code=type(exc).__name__,
                                  elapsed_ms=max(0, int((time.monotonic() - started) * 1000)))
            except Exception as audit_exc:
                primary_error = RestoreSupervisorError("restore failed and failure audit could not be persisted")
                primary_error.__cause__ = audit_exc
        finally:
            cleanup_error = None
            process_stopped = process is None
            if process is not None:
                try:
                    self._stop(process, self.config.shutdown_timeout_seconds)
                    process_stopped = True
                except Exception as exc:
                    cleanup_error = exc
            if restored_path is not None and process_stopped and (not success or not self.config.keep_successful_data):
                try:
                    self._safe_remove(restored_path, generation)
                except Exception as exc:
                    cleanup_error = cleanup_error or exc
            self._lock.release()
            self._release_coordination_lock(coordination_descriptor)
            if cleanup_error is not None:
                raise RestoreSupervisorError("restore cleanup failed") from cleanup_error
        if primary_error is not None:
            raise RestoreSupervisorError("supervised restore did not complete") from primary_error
        raise RestoreSupervisorError("supervised restore ended without a result")
