"""Immutable S3-compatible off-host backup publication and recovery.

The storage protocol is provider-neutral. S3 credentials are injected at client
construction and are never retained by this module or written to audit events.
This first adapter intentionally uses single-request PutObject (up to 5 GiB).
"""
from __future__ import annotations

import hashlib
import os
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable, Mapping, Protocol, runtime_checkable

from .backup_audit import BackupAuditLog
from .backup_manifest import BackupManifest, BackupManifestError, verify_generation, verify_snapshot_file
from .backup_store import BackupGenerationStore


class ObjectStorageError(RuntimeError):
    """Raised when remote backup storage cannot safely complete an operation."""


class ObjectAlreadyExists(ObjectStorageError):
    """Raised when immutable object publication would overwrite an object."""


@runtime_checkable
class ObjectStore(Protocol):
    """Minimal provider-neutral immutable object-store contract."""

    def put_file_if_absent(self, bucket: str, key: str, source: Path, *, metadata: Mapping[str, str]) -> None: ...
    def download_file(self, bucket: str, key: str, destination: Path) -> None: ...
    def head_object(self, bucket: str, key: str) -> Mapping[str, object]: ...
    def delete_object(self, bucket: str, key: str) -> None: ...


class S3ObjectStore:
    """S3-compatible adapter with conditional writes and optional server encryption."""

    _BUCKET = re.compile(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]")

    def __init__(self, client: object, *, server_side_encryption: str | None = None, kms_key_id: str | None = None) -> None:
        if server_side_encryption not in (None, "AES256", "aws:kms"):
            raise ValueError("unsupported server-side encryption mode")
        if kms_key_id is not None and server_side_encryption != "aws:kms":
            raise ValueError("kms_key_id requires aws:kms encryption")
        if kms_key_id is not None and (not isinstance(kms_key_id, str) or not kms_key_id.strip()):
            raise ValueError("kms_key_id must be a non-empty string")
        self._client = client
        self._sse = server_side_encryption
        self._kms_key_id = kms_key_id

    @classmethod
    def from_credentials(cls, *, endpoint_url: str | None, region_name: str,
                         credential_provider: Callable[[], Mapping[str, str]],
                         server_side_encryption: str | None = None, kms_key_id: str | None = None,
                         client_factory: Callable[..., object] | None = None) -> "S3ObjectStore":
        """Create an SDK client from injected credentials; never persist secrets."""
        credentials = credential_provider()
        if not isinstance(credentials, Mapping):
            raise ValueError("credential provider must return a mapping")
        allowed = {"aws_access_key_id", "aws_secret_access_key", "aws_session_token"}
        if set(credentials) - allowed:
            raise ValueError("credential provider returned unsupported fields")
        if not credentials.get("aws_access_key_id") or not credentials.get("aws_secret_access_key"):
            raise ValueError("credential provider did not supply access and secret keys")
        if client_factory is None:
            try:
                import boto3
            except ImportError as exc:
                raise ObjectStorageError("boto3 is required for the S3 adapter") from exc
            client_factory = boto3.client
        kwargs: dict[str, object] = {"service_name": "s3", "region_name": region_name, **dict(credentials)}
        if endpoint_url is not None:
            kwargs["endpoint_url"] = endpoint_url
        try:
            client = client_factory(**kwargs)
        except Exception as exc:
            raise ObjectStorageError("could not initialize S3 client") from exc
        return cls(client, server_side_encryption=server_side_encryption, kms_key_id=kms_key_id)

    @classmethod
    def _validate_location(cls, bucket: str, key: str) -> None:
        if not isinstance(bucket, str) or not cls._BUCKET.fullmatch(bucket):
            raise ValueError("bucket name is invalid")
        if not isinstance(key, str) or not key or key.startswith("/") or "\x00" in key or any(part in {"", ".", ".."} for part in key.split("/")):
            raise ValueError("object key is invalid")

    @staticmethod
    def _error_code(exc: Exception) -> str | None:
        response = getattr(exc, "response", None)
        if isinstance(response, dict):
            error = response.get("Error")
            if isinstance(error, dict) and isinstance(error.get("Code"), str):
                return error["Code"]
        return None

    def put_file_if_absent(self, bucket: str, key: str, source: Path, *, metadata: Mapping[str, str]) -> None:
        self._validate_location(bucket, key)
        if source.is_symlink() or not source.is_file():
            raise ObjectStorageError("upload source must be a regular non-symlink file")
        body = source.open("rb")
        kwargs: dict[str, object] = {"Bucket": bucket, "Key": key, "Body": body, "Metadata": dict(metadata), "IfNoneMatch": "*"}
        if self._sse is not None:
            kwargs["ServerSideEncryption"] = self._sse
        if self._kms_key_id is not None:
            kwargs["SSEKMSKeyId"] = self._kms_key_id
        try:
            self._client.put_object(**kwargs)
        except Exception as exc:
            if self._error_code(exc) in {"PreconditionFailed", "412", "ConditionalRequestConflict"}:
                raise ObjectAlreadyExists("refusing to overwrite an existing remote object") from exc
            raise ObjectStorageError("remote object upload failed") from exc
        finally:
            body.close()

    def download_file(self, bucket: str, key: str, destination: Path) -> None:
        self._validate_location(bucket, key)
        for parent in (destination.parent, *destination.parent.parents):
            if parent.is_symlink():
                raise ObjectStorageError("download parent path must not contain symlinks")
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        for parent in (destination.parent, *destination.parent.parents):
            if parent.is_symlink():
                raise ObjectStorageError("download parent path must not contain symlinks")
        if destination.exists() or destination.is_symlink():
            raise ObjectStorageError("download destination must be unused")
        body = None
        created = False
        try:
            response = self._client.get_object(Bucket=bucket, Key=key)
            body = response["Body"]
            descriptor = os.open(
                destination,
                os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            created = True
            with os.fdopen(descriptor, "wb") as stream:
                while chunk := body.read(1024 * 1024):
                    stream.write(chunk)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception as exc:
            if created:
                destination.unlink(missing_ok=True)
            raise ObjectStorageError("remote object download failed") from exc
        finally:
            if body is not None:
                body.close()

    def head_object(self, bucket: str, key: str) -> Mapping[str, object]:
        self._validate_location(bucket, key)
        try:
            result = self._client.head_object(Bucket=bucket, Key=key)
        except Exception as exc:
            raise ObjectStorageError("remote object metadata lookup failed") from exc
        if self._sse is not None and result.get("ServerSideEncryption") != self._sse:
            raise ObjectStorageError("remote object encryption mode does not match configuration")
        if self._kms_key_id is not None and result.get("SSEKMSKeyId") != self._kms_key_id:
            raise ObjectStorageError("remote object KMS key does not match configuration")
        return result

    def delete_object(self, bucket: str, key: str) -> None:
        self._validate_location(bucket, key)
        try:
            self._client.delete_object(Bucket=bucket, Key=key)
        except Exception as exc:
            raise ObjectStorageError("remote partial-object cleanup failed") from exc


class RemoteBackupRepository:
    """Publish and retrieve complete immutable backup generations."""

    def __init__(self, object_store: ObjectStore, *, bucket: str, prefix: str = "hexahive-backups",
                 max_snapshot_bytes: int = 5 * 1024 * 1024 * 1024, audit: BackupAuditLog | None = None) -> None:
        if not isinstance(prefix, str) or prefix.startswith("/") or any(part in {"", ".", ".."} for part in prefix.strip("/").split("/")):
            raise ValueError("object prefix is invalid")
        S3ObjectStore._validate_location(bucket, f"{prefix.strip(chr(47))}/probe")
        if isinstance(max_snapshot_bytes, bool) or not isinstance(max_snapshot_bytes, int) or not 1 <= max_snapshot_bytes <= 5 * 1024 * 1024 * 1024:
            raise ValueError("single-request S3 publication limit must be between 1 byte and 5 GiB")
        self.object_store = object_store
        self.bucket = bucket
        self.prefix = prefix.strip("/")
        self.max_snapshot_bytes = max_snapshot_bytes
        self.audit = audit

    def _key(self, generation_id: str, filename: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", generation_id):
            raise ObjectStorageError("generation ID is invalid")
        if filename not in {"snapshot.db", "manifest.json"}:
            raise ObjectStorageError("unsupported generation object name")
        return f"{self.prefix}/{generation_id}/{filename}"

    def _verify_remote_object(self, key: str, expected_size: int, expected_sha: str) -> None:
        metadata = self.object_store.head_object(self.bucket, key)
        if metadata.get("ContentLength") != expected_size:
            raise ObjectStorageError("remote object size does not match local source")
        remote_metadata = metadata.get("Metadata", {})
        if not isinstance(remote_metadata, Mapping) or remote_metadata.get("sha256") != expected_sha:
            raise ObjectStorageError("remote object SHA-256 metadata does not match local source")
        with tempfile.TemporaryDirectory(prefix="hexahive-remote-verify-") as directory:
            downloaded = Path(directory) / "readback"
            self.object_store.download_file(self.bucket, key, downloaded)
            digest = hashlib.sha256()
            size = 0
            with downloaded.open("rb") as stream:
                while chunk := stream.read(1024 * 1024):
                    digest.update(chunk)
                    size += len(chunk)
            if size != expected_size or digest.hexdigest() != expected_sha:
                raise ObjectStorageError("remote object read-back integrity check failed")

    def publish_generation(self, generation_dir: str | os.PathLike[str]) -> str:
        generation = Path(generation_dir)
        manifest, verification = verify_generation(generation, max_snapshot_bytes=self.max_snapshot_bytes)
        snapshot = generation / manifest.snapshot_file
        snapshot_key = self._key(manifest.generation_id, "snapshot.db")
        manifest_key = self._key(manifest.generation_id, "manifest.json")
        operation_id = uuid.uuid4().hex
        snapshot_created = False
        manifest_created = False
        started = time.monotonic()
        if self.audit is not None:
            self.audit.record("backup_started", operation_id=operation_id, result="started", generation_id=manifest.generation_id)
        try:
            self.object_store.put_file_if_absent(self.bucket, snapshot_key, snapshot, metadata={"sha256": verification.sha256})
            snapshot_created = True
            self._verify_remote_object(snapshot_key, verification.size_bytes, verification.sha256)
            manifest_bytes = manifest.to_json().encode("utf-8")
            manifest_sha = hashlib.sha256(manifest_bytes).hexdigest()
            with tempfile.TemporaryDirectory(prefix="hexahive-manifest-") as directory:
                staged_manifest = Path(directory) / "manifest.json"
                staged_manifest.write_bytes(manifest_bytes)
                self.object_store.put_file_if_absent(self.bucket, manifest_key, staged_manifest, metadata={"sha256": manifest_sha})
                manifest_created = True
                self._verify_remote_object(manifest_key, len(manifest_bytes), manifest_sha)
            if self.audit is not None:
                self.audit.record("backup_completed", operation_id=operation_id, result="success", generation_id=manifest.generation_id,
                                  snapshot_revision=manifest.revision, snapshot_sha256=manifest.snapshot_sha256,
                                  elapsed_ms=max(0, int((time.monotonic() - started) * 1000)), snapshot_size_bytes=verification.size_bytes)
            return manifest.generation_id
        except Exception as exc:
            cleanup_failed = False
            if manifest_created:
                try: self.object_store.delete_object(self.bucket, manifest_key)
                except Exception: cleanup_failed = True
            if snapshot_created:
                try: self.object_store.delete_object(self.bucket, snapshot_key)
                except Exception: cleanup_failed = True
            if self.audit is not None:
                self.audit.record("backup_failed", operation_id=operation_id, result="failed", generation_id=manifest.generation_id,
                                  error_code="RemoteCleanupFailed" if cleanup_failed else type(exc).__name__,
                                  elapsed_ms=max(0, int((time.monotonic() - started) * 1000)), snapshot_size_bytes=verification.size_bytes)
            if cleanup_failed:
                raise ObjectStorageError("remote publication failed and partial-object cleanup was incomplete") from exc
            raise

    def restore_generation(self, generation_id: str, destination_store: BackupGenerationStore) -> Path:
        snapshot_key = self._key(generation_id, "snapshot.db")
        manifest_key = self._key(generation_id, "manifest.json")
        operation_id = uuid.uuid4().hex
        started = time.monotonic()
        if self.audit is not None:
            self.audit.record("restore_started", operation_id=operation_id, result="started", generation_id=generation_id)
        try:
            with tempfile.TemporaryDirectory(prefix="hexahive-remote-restore-") as directory:
                staging = Path(directory)
                manifest_metadata = self.object_store.head_object(self.bucket, manifest_key)
                manifest_size = manifest_metadata.get("ContentLength")
                manifest_digest = manifest_metadata.get("Metadata", {}).get("sha256")
                if (
                    isinstance(manifest_size, bool)
                    or not isinstance(manifest_size, int)
                    or not 1 <= manifest_size <= 64 * 1024
                    or not isinstance(manifest_digest, str)
                    or not re.fullmatch(r"[0-9a-f]{64}", manifest_digest)
                ):
                    raise ObjectStorageError("remote manifest metadata is invalid")
                manifest_path = staging / "manifest.json"
                self.object_store.download_file(self.bucket, manifest_key, manifest_path)
                manifest_bytes = manifest_path.read_bytes()
                if len(manifest_bytes) != manifest_size or hashlib.sha256(manifest_bytes).hexdigest() != manifest_digest:
                    raise ObjectStorageError("remote manifest read-back integrity check failed")
                try:
                    manifest = BackupManifest.from_json(manifest_bytes.decode("utf-8"))
                except (UnicodeError, BackupManifestError) as exc:
                    raise ObjectStorageError("remote manifest is invalid") from exc
                if manifest.generation_id != generation_id:
                    raise ObjectStorageError("remote manifest generation ID does not match requested generation")
                snapshot_metadata = self.object_store.head_object(self.bucket, snapshot_key)
                remote_size = snapshot_metadata.get("ContentLength")
                remote_digest = snapshot_metadata.get("Metadata", {}).get("sha256")
                if remote_size != manifest.snapshot_size_bytes or remote_digest != manifest.snapshot_sha256:
                    raise ObjectStorageError("remote snapshot metadata does not match manifest")
                snapshot_path = staging / "snapshot.db"
                self.object_store.download_file(self.bucket, snapshot_key, snapshot_path)
                verification = verify_snapshot_file(snapshot_path, manifest, max_snapshot_bytes=self.max_snapshot_bytes)
                result = destination_store.publish(snapshot_path, manifest)
            if self.audit is not None:
                self.audit.record("restore_completed", operation_id=operation_id, result="success", generation_id=generation_id,
                                  snapshot_revision=manifest.revision, snapshot_sha256=verification.sha256,
                                  elapsed_ms=max(0, int((time.monotonic() - started) * 1000)), snapshot_size_bytes=verification.size_bytes)
            return result
        except Exception as exc:
            if self.audit is not None:
                self.audit.record("restore_failed", operation_id=operation_id, result="failed", generation_id=generation_id,
                                  error_code=type(exc).__name__, elapsed_ms=max(0, int((time.monotonic() - started) * 1000)))
            raise