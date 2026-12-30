"""Two-runner S3 recovery probe used by the manual off-host workflow.

This validates object-store transfer between isolated CI runners. The payload is
an integrity marker, not an etcd database; live etcd recovery remains a separate
acceptance test.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import re
import secrets
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .backup_audit import BackupAuditLog
from .backup_manifest import BackupManifest, BackupPolicy
from .backup_store import BackupGenerationStore
from .object_storage import RemoteBackupRepository, S3ObjectStore


class OffhostProbeError(RuntimeError):
    """Raised when the cross-runner object-store probe cannot be verified."""


def _required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value.strip():
        raise OffhostProbeError(f"required environment variable is missing: {name}")
    return value


def _repository(*, prefix: str, audit: BackupAuditLog) -> RemoteBackupRepository:
    endpoint = _required_env("HEXAHIVE_S3_ENDPOINT")
    parsed_endpoint = urlsplit(endpoint)
    if parsed_endpoint.scheme != "https" or not parsed_endpoint.hostname or parsed_endpoint.username or parsed_endpoint.password:
        raise OffhostProbeError("external S3 endpoint must use HTTPS and must not embed credentials")
    bucket = _required_env("HEXAHIVE_S3_BUCKET")
    region = os.environ.get("HEXAHIVE_S3_REGION") or "us-east-1"
    access = _required_env("HEXAHIVE_S3_ACCESS_KEY")
    secret = _required_env("HEXAHIVE_S3_SECRET_KEY")
    session_token = os.environ.get("HEXAHIVE_S3_SESSION_TOKEN", "")

    credentials = {"aws_access_key_id": access, "aws_secret_access_key": secret}
    if session_token:
        credentials["aws_session_token"] = session_token
    store = S3ObjectStore.from_credentials(
        endpoint_url=endpoint,
        region_name=region,
        credential_provider=lambda: dict(credentials),
        server_side_encryption=os.environ.get("HEXAHIVE_S3_SSE") or None,
        kms_key_id=os.environ.get("HEXAHIVE_S3_KMS_KEY_ID") or None,
    )
    return RemoteBackupRepository(
        store,
        bucket=bucket,
        prefix=prefix,
        max_snapshot_bytes=64 * 1024 * 1024,
        audit=audit,
    )


def _write_metadata(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")), encoding="utf-8")
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def _read_metadata(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise OffhostProbeError("recovery metadata is missing or malformed") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != 1:
        raise OffhostProbeError("recovery metadata schema is unsupported")
    generation = raw.get("generation_id")
    prefix = raw.get("prefix")
    bucket = raw.get("bucket")
    digest = raw.get("snapshot_sha256")
    marker_key = raw.get("marker_key_b64")
    marker_value = raw.get("marker_value_b64")
    size = raw.get("snapshot_size_bytes")
    if not isinstance(generation, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", generation):
        raise OffhostProbeError("recovery generation ID is invalid")
    if not isinstance(prefix, str) or not prefix or prefix.startswith("/") or any(p in {"", ".", ".."} for p in prefix.split("/")):
        raise OffhostProbeError("recovery object prefix is invalid")
    if not isinstance(bucket, str) or not bucket:
        raise OffhostProbeError("recovery bucket is invalid")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise OffhostProbeError("recovery snapshot digest is invalid")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise OffhostProbeError("recovery snapshot size is invalid")
    try:
        key_bytes = base64.b64decode(marker_key, validate=True)
        value_bytes = base64.b64decode(marker_value, validate=True)
    except (TypeError, ValueError) as exc:
        raise OffhostProbeError("recovery marker encoding is invalid") from exc
    if not key_bytes or not value_bytes or len(key_bytes) > 4096 or len(value_bytes) > 1024 * 1024:
        raise OffhostProbeError("recovery marker is outside allowed bounds")
    return raw


def publish_probe(metadata_path: Path, work_dir: Path) -> dict[str, Any]:
    run_id = _required_env("GITHUB_RUN_ID")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    if not re.fullmatch(r"[0-9]+", run_id) or not re.fullmatch(r"[0-9]+", attempt):
        raise OffhostProbeError("GitHub run identity is invalid")
    generation = f"offhost-{run_id}-{attempt}-{uuid.uuid4().hex[:8]}"
    prefix = _required_env("HEXAHIVE_S3_PREFIX").strip("/")
    if not prefix or any(part in {"", ".", ".."} for part in prefix.split("/")):
        raise OffhostProbeError("configured remote prefix is invalid")
    audit = BackupAuditLog(work_dir / "backup-audit.jsonl")
    repository = _repository(prefix=prefix, audit=audit)

    marker_key = f"/hexahive/offhost/{generation}".encode("utf-8")
    marker_value = b"HEXAHIVE-OFFHOST-MARKER:" + secrets.token_bytes(32)
    payload = json.dumps({
        "key_b64": base64.b64encode(marker_key).decode("ascii"),
        "value_b64": base64.b64encode(marker_value).decode("ascii"),
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    snapshot = work_dir / "snapshot.db"
    snapshot.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    snapshot.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    manifest = BackupManifest(
        schema_version=1,
        generation_id=generation,
        created_at=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        etcd_version="object-store-probe",
        environment="offhost-probe",
        snapshot_file="snapshot.db",
        snapshot_size_bytes=len(payload),
        snapshot_sha256=digest,
        revision=1,
        total_key=1,
        total_size_bytes=len(payload),
    )
    local_store = BackupGenerationStore(
        work_dir / "source-store",
        BackupPolicy(interval_seconds=60, retention_generations=2, max_snapshot_bytes=64 * 1024 * 1024),
    )
    generation_dir = local_store.publish(snapshot, manifest)
    repository.publish_generation(generation_dir)
    metadata = {
        "schema_version": 1,
        "generation_id": generation,
        "bucket": _required_env("HEXAHIVE_S3_BUCKET"),
        "prefix": prefix,
        "snapshot_sha256": digest,
        "snapshot_size_bytes": len(payload),
        "snapshot_revision": 1,
        "marker_key_b64": base64.b64encode(marker_key).decode("ascii"),
        "marker_value_b64": base64.b64encode(marker_value).decode("ascii"),
        "created_at": manifest.created_at,
        "backup_runner_fingerprint": hashlib.sha256(platform.node().encode("utf-8")).hexdigest(),
    }
    _write_metadata(metadata_path, metadata)
    return {"generation_id": generation, "snapshot_size_bytes": len(payload), "snapshot_sha256": digest}


def restore_probe(metadata_path: Path, work_dir: Path) -> dict[str, Any]:
    metadata = _read_metadata(metadata_path)
    if metadata["bucket"] != _required_env("HEXAHIVE_S3_BUCKET"):
        raise OffhostProbeError("metadata bucket does not match configured bucket")
    configured_prefix = _required_env("HEXAHIVE_S3_PREFIX").strip("/")
    if metadata["prefix"] != configured_prefix:
        raise OffhostProbeError("metadata prefix does not match configured prefix")
    marker_key = base64.b64decode(metadata["marker_key_b64"], validate=True)
    marker_value = base64.b64decode(metadata["marker_value_b64"], validate=True)
    backup_fingerprint = metadata.get("backup_runner_fingerprint")
    if not isinstance(backup_fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", backup_fingerprint):
        raise OffhostProbeError("backup runner fingerprint is invalid")
    restore_fingerprint = hashlib.sha256(platform.node().encode("utf-8")).hexdigest()
    if restore_fingerprint == backup_fingerprint:
        raise OffhostProbeError("backup and restore jobs appear to use the same runner host")

    audit = BackupAuditLog(work_dir / "restore-audit.jsonl")
    repository = _repository(prefix=metadata["prefix"], audit=audit)
    destination = BackupGenerationStore(
        work_dir / "fresh-local-store",
        BackupPolicy(interval_seconds=60, retention_generations=2, max_snapshot_bytes=64 * 1024 * 1024),
    )
    started = time.monotonic()
    restored = repository.restore_generation(metadata["generation_id"], destination)
    elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
    snapshot_path = restored / "snapshot.db"
    payload = snapshot_path.read_bytes()
    if len(payload) != metadata["snapshot_size_bytes"] or hashlib.sha256(payload).hexdigest() != metadata["snapshot_sha256"]:
        raise OffhostProbeError("restored snapshot bytes do not match backup-runner metadata")
    try:
        decoded = json.loads(payload)
        restored_key = base64.b64decode(decoded["key_b64"], validate=True)
        restored_value = base64.b64decode(decoded["value_b64"], validate=True)
    except (UnicodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        raise OffhostProbeError("restored marker payload is malformed") from exc
    if restored_key != marker_key or restored_value != marker_value:
        raise OffhostProbeError("restored marker bytes do not exactly match backup-runner metadata")
    return {
        "generation_id": metadata["generation_id"],
        "snapshot_size_bytes": len(payload),
        "snapshot_sha256": hashlib.sha256(payload).hexdigest(),
        "marker_bytes_verified": True,
        "remote_download_verify_publish_and_readback_ms": elapsed_ms,
        "backup_runner_fingerprint": backup_fingerprint,
        "recovery_runner_fingerprint": restore_fingerprint,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("publish", "restore"))
    parser.add_argument("--metadata", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = publish_probe(args.metadata, args.work_dir) if args.mode == "publish" else restore_probe(args.metadata, args.work_dir)
    except Exception as exc:
        print(f"off-host recovery probe failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
