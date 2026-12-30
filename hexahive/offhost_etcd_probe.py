"""Two-runner recovery using a real etcd 3.7.5 snapshot and external S3.

Unlike the legacy integrity-only probe, this module creates a live authenticated
etcd source, captures its native snapshot, publishes it to S3, then restores and
starts etcd on the independent runner before checking the exact marker bytes.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import math
import os
import platform
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
import ssl
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .backup_audit import BackupAuditLog
from .backup_manifest import BackupPolicy, verify_generation
from .backup_restore import EtcdSnapshotRestore, SnapshotRestoreConfig
from .backup_store import BackupGenerationStore
from .etcd_snapshot_backup import (
    EtcdSnapshotBackup,
    EtcdSnapshotConfig,
    SnapshotCredentials,
)
from .object_storage import RemoteBackupRepository, S3ObjectStore
from .restore_supervisor import (
    EtcdRestoreProcessSupervisor,
    EtcdV3RestoreProbe,
    RestoreProcessConfig,
)


ETCD_VERSION = "3.7.5"
SOURCE_ENDPOINT = "https://127.0.0.1:2379"  # mTLS JSON gateway
SOURCE_GRPC_ENDPOINT = "https://127.0.0.1:2378"  # mTLS native gRPC
ROOT_USER = "root"
APP_USER = "hexahive"


class OffhostEtcdProbeError(RuntimeError):
    """Raised when a real etcd cross-runner recovery cannot be verified."""


def _required_env(name: str) -> str:
    value = os.environ.get(name, "")
    if not value.strip():
        raise OffhostEtcdProbeError(f"required environment variable is missing: {name}")
    return value


def _binary(name: str, fallback: str) -> str:
    value = os.environ.get(name, fallback)
    if not value.strip():
        raise OffhostEtcdProbeError(f"{name} executable is not configured")
    return value


def _external_repository(*, prefix: str, audit: BackupAuditLog) -> RemoteBackupRepository:
    endpoint = _required_env("HEXAHIVE_S3_ENDPOINT")
    parsed = urlsplit(endpoint)
    insecure_local_test = (
        os.environ.get("HEXAHIVE_S3_ALLOW_INSECURE_TEST") == "true"
        and parsed.scheme == "http"
        and parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    )
    if (parsed.scheme != "https" and not insecure_local_test) or not parsed.hostname or parsed.username or parsed.password:
        raise OffhostEtcdProbeError("external S3 endpoint must use HTTPS without embedded credentials")
    credentials = {
        "aws_access_key_id": _required_env("HEXAHIVE_S3_ACCESS_KEY"),
        "aws_secret_access_key": _required_env("HEXAHIVE_S3_SECRET_KEY"),
    }
    session_token = os.environ.get("HEXAHIVE_S3_SESSION_TOKEN", "")
    if session_token:
        credentials["aws_session_token"] = session_token
    store = S3ObjectStore.from_credentials(
        endpoint_url=endpoint,
        region_name=os.environ.get("HEXAHIVE_S3_REGION") or "us-east-1",
        credential_provider=lambda: dict(credentials),
        server_side_encryption=os.environ.get("HEXAHIVE_S3_SSE") or None,
        kms_key_id=os.environ.get("HEXAHIVE_S3_KMS_KEY_ID") or None,
    )
    return RemoteBackupRepository(
        store,
        bucket=_required_env("HEXAHIVE_S3_BUCKET"),
        prefix=prefix,
        max_snapshot_bytes=5 * 1024 * 1024 * 1024,
        audit=audit,
    )


def _run(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 20) -> str:
    result = subprocess.run(
        command,
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env or {"PATH": os.environ.get("PATH", os.defpath)},
    )
    if result.returncode:
        # Keep errors useful without emitting command arguments or environment secrets.
        diagnostic = (result.stderr or "").strip()[-1200:]
        raise OffhostEtcdProbeError(
            f"command failed with exit={result.returncode}: {diagnostic}"
        )
    return result.stdout


def _make_certificate(directory: Path, name: str, common_name: str, usage: str) -> tuple[Path, Path]:
    key = directory / f"{name}.key"
    csr = directory / f"{name}.csr"
    cert = directory / f"{name}.crt"
    extension = directory / f"{name}.ext"
    _run([
        "openssl", "req", "-newkey", "rsa:3072", "-sha256", "-nodes",
        "-subj", f"/CN={common_name}", "-keyout", str(key), "-out", str(csr),
    ], timeout=30)
    extension.write_text(
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
        f"extendedKeyUsage={usage}\n"
        "keyUsage=digitalSignature,keyEncipherment\n",
        encoding="utf-8",
    )
    _run([
        "openssl", "x509", "-req", "-in", str(csr),
        "-CA", str(directory / "ca.crt"), "-CAkey", str(directory / "ca.key"),
        "-CAcreateserial", "-out", str(cert), "-days", "2", "-sha256",
        "-extfile", str(extension),
    ], timeout=30)
    os.chmod(key, 0o600)
    return cert, key


def _create_tls(directory: Path) -> tuple[Path, Path, Path, Path, Path]:
    ca_key, ca_cert = directory / "ca.key", directory / "ca.crt"
    _run([
        "openssl", "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-nodes",
        "-days", "2", "-subj", "/CN=HexaHive off-host CI CA",
        "-keyout", str(ca_key), "-out", str(ca_cert),
    ], timeout=30)
    os.chmod(ca_key, 0o600)
    server_cert, server_key = _make_certificate(directory, "server", "localhost", "serverAuth")
    client_cert, client_key = _make_certificate(directory, "client", "hexahive-ci-client", "clientAuth")
    return ca_cert, server_cert, server_key, client_cert, client_key


def _create_jwt_keypair(directory: Path) -> tuple[Path, Path]:
    """Create a disposable RSA key pair for etcd JWT auth on this runner."""
    private_key = directory / "auth-private.pem"
    public_key = directory / "auth-public.pem"
    _run(["openssl", "genrsa", "-out", str(private_key), "2048"], timeout=30)
    _run(["openssl", "rsa", "-in", str(private_key), "-pubout", "-out", str(public_key)], timeout=30)
    os.chmod(private_key, 0o600)
    os.chmod(public_key, 0o644)
    return private_key, public_key
def _etcdctl(
    *args: str,
    endpoint: str,
    ca: Path,
    cert: Path,
    key: Path,
    username: str | None = None,
    password: str | None = None,
    timeout: int = 20,
) -> str:
    env = {"PATH": os.environ.get("PATH", os.defpath), "ETCDCTL_API": "3"}
    if username is not None:
        if password is None:
            raise ValueError("password is required when username is supplied")
        env["ETCDCTL_USER"] = f"{username}:{password}"
    return _run([
        _binary("ETCDCTL", "etcdctl"),
        f"--endpoints={endpoint}",
        f"--cacert={ca}",
        f"--cert={cert}",
        f"--key={key}",
        *args,
    ], env=env, timeout=timeout)


def _put_binary_marker(
    endpoint: str, ca: Path, cert: Path, key: Path, *,
    username: str, password: str, marker_key: bytes, marker_value: bytes,
) -> int:
    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(str(cert), str(key))

    def post(path: str, payload: dict[str, str], token: str | None = None) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = token
        request = Request(
            endpoint + path,
            data=json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urlopen(request, context=context, timeout=10) as response:
            result = json.loads(response.read(4 * 1024 * 1024))
        if not isinstance(result, dict):
            raise OffhostEtcdProbeError("etcd gateway returned a non-object response")
        return result

    auth = post("/v3/auth/authenticate", {"name": username, "password": password})
    token = auth.get("token")
    if not isinstance(token, str) or not token:
        raise OffhostEtcdProbeError("etcd did not return an authentication token")
    encoded_key = base64.b64encode(marker_key).decode("ascii")
    encoded_value = base64.b64encode(marker_value).decode("ascii")
    written = post("/v3/kv/put", {"key": encoded_key, "value": encoded_value}, token)
    header = written.get("header")
    if not isinstance(header, dict) or not header.get("revision"):
        raise OffhostEtcdProbeError("etcd did not acknowledge the binary marker write")
    try:
        write_revision = int(header["revision"])
    except (TypeError, ValueError) as exc:
        raise OffhostEtcdProbeError("etcd marker write revision is invalid") from exc
    readback = post("/v3/kv/range", {"key": encoded_key}, token)
    kvs = readback.get("kvs", [])
    if not isinstance(kvs, list) or not kvs or base64.b64decode(kvs[0]["value"], validate=True) != marker_value:
        raise OffhostEtcdProbeError("source etcd binary marker read-back did not match")
    return write_revision

def _write_metadata(path: Path, value: dict[str, Any]) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, sort_keys=True, separators=(",", ":")),
        encoding="utf-8",
    )
    os.chmod(temporary, 0o600)
    os.replace(temporary, path)


def _read_metadata(path: Path) -> dict[str, Any]:
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise OffhostEtcdProbeError("recovery metadata is missing or malformed") from exc
    if not isinstance(raw, dict) or raw.get("schema_version") != 3:
        raise OffhostEtcdProbeError("recovery metadata schema is unsupported")
    generation = raw.get("generation_id")
    prefix = raw.get("prefix")
    bucket = raw.get("bucket")
    digest = raw.get("snapshot_sha256")
    size = raw.get("snapshot_size_bytes")
    revision = raw.get("snapshot_revision")
    if not isinstance(generation, str) or not generation.startswith("etcd-"):
        raise OffhostEtcdProbeError("real etcd generation ID is invalid")
    if not isinstance(prefix, str) or not prefix or prefix.startswith("/") or any(
        part in {"", ".", ".."} for part in prefix.split("/")
    ):
        raise OffhostEtcdProbeError("recovery object prefix is invalid")
    if not isinstance(bucket, str) or not bucket:
        raise OffhostEtcdProbeError("recovery bucket is invalid")
    if not isinstance(digest, str) or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        raise OffhostEtcdProbeError("snapshot SHA-256 metadata is invalid")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise OffhostEtcdProbeError("snapshot size metadata is invalid")
    if isinstance(revision, bool) or not isinstance(revision, int) or revision < 1:
        raise OffhostEtcdProbeError("snapshot revision metadata is invalid")
    manifest_sha = raw.get("manifest_sha256")
    if not isinstance(manifest_sha, str) or len(manifest_sha) != 64 or any(ch not in "0123456789abcdef" for ch in manifest_sha):
        raise OffhostEtcdProbeError("manifest SHA-256 metadata is invalid")
    source_latest_revision = raw.get("source_latest_revision")
    if isinstance(source_latest_revision, bool) or not isinstance(source_latest_revision, int) or source_latest_revision <= revision:
        raise OffhostEtcdProbeError("source latest revision must be newer than the snapshot")
    try:
        capture_started_at = datetime.fromisoformat(str(raw["snapshot_capture_started_at"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError) as exc:
        raise OffhostEtcdProbeError("snapshot capture start timestamp is invalid") from exc
    if capture_started_at.tzinfo is None or capture_started_at.utcoffset() != timezone.utc.utcoffset(capture_started_at):
        raise OffhostEtcdProbeError("snapshot capture start timestamp must be UTC")
    try:
        post_snapshot_at = datetime.fromisoformat(str(raw["post_snapshot_written_at"]).replace("Z", "+00:00"))
    except (KeyError, TypeError, ValueError) as exc:
        raise OffhostEtcdProbeError("post-snapshot marker timestamp is invalid") from exc
    if post_snapshot_at.tzinfo is None or post_snapshot_at.utcoffset() != timezone.utc.utcoffset(post_snapshot_at):
        raise OffhostEtcdProbeError("post-snapshot marker timestamp must be UTC")
    if post_snapshot_at <= capture_started_at:
        raise OffhostEtcdProbeError("post-snapshot marker timestamp must follow snapshot capture start")
    try:
        post_snapshot_key = base64.b64decode(raw["post_snapshot_key_b64"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise OffhostEtcdProbeError("post-snapshot marker key is invalid") from exc
    if not post_snapshot_key or len(post_snapshot_key) > 4096:
        raise OffhostEtcdProbeError("post-snapshot marker key is outside configured bounds")
    try:
        original_marker_key = base64.b64decode(raw["marker_key_b64"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise OffhostEtcdProbeError("binary marker key is invalid") from exc
    if post_snapshot_key == original_marker_key:
        raise OffhostEtcdProbeError("post-snapshot marker key must differ from the included marker")
    fingerprint = raw.get("backup_runner_fingerprint")
    if not isinstance(fingerprint, str) or len(fingerprint) != 64 or any(ch not in "0123456789abcdef" for ch in fingerprint):
        raise OffhostEtcdProbeError("backup runner fingerprint is invalid")
    try:
        marker_key = base64.b64decode(raw["marker_key_b64"], validate=True)
        marker_value = base64.b64decode(raw["marker_value_b64"], validate=True)
    except (KeyError, TypeError, ValueError) as exc:
        raise OffhostEtcdProbeError("binary marker metadata is invalid") from exc
    if not marker_key or not marker_value or len(marker_key) > 4096 or len(marker_value) > 1024 * 1024:
        raise OffhostEtcdProbeError("binary marker metadata is outside configured bounds")
    if raw.get("etcd_version") != ETCD_VERSION:
        raise OffhostEtcdProbeError("recovery metadata etcd version is not the pinned release")
    return raw


def _wait_for_etcd(process: subprocess.Popen, *, endpoint: str, ca: Path, cert: Path, key: Path) -> None:
    deadline = time.monotonic() + 40
    last_error = ""
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise OffhostEtcdProbeError("source etcd process exited during startup")
        try:
            _etcdctl(
                "endpoint", "health", endpoint=endpoint, ca=ca, cert=cert, key=key,
                timeout=5,
            )
            return
        except Exception as exc:
            last_error = type(exc).__name__
            time.sleep(0.5)
    raise OffhostEtcdProbeError(f"source etcd health check timed out ({last_error})")



def _conservative_rpo_ms(capture_started_at: datetime, post_snapshot_written_at: datetime) -> int:
    """Measure an upper bound from before snapshot capture to post-snapshot commit."""
    if capture_started_at.tzinfo is None or post_snapshot_written_at.tzinfo is None:
        raise OffhostEtcdProbeError("RPO timestamps must be timezone-aware")
    if capture_started_at.utcoffset() != timezone.utc.utcoffset(capture_started_at) or post_snapshot_written_at.utcoffset() != timezone.utc.utcoffset(post_snapshot_written_at):
        raise OffhostEtcdProbeError("RPO timestamps must use UTC")
    elapsed = (post_snapshot_written_at - capture_started_at).total_seconds()
    if elapsed <= 0:
        raise OffhostEtcdProbeError("post-snapshot marker must follow snapshot capture start")
    return max(1, math.ceil(elapsed * 1000))


def _start_source_gateway(directory: Path, server_cert: Path, server_key: Path, ca: Path) -> subprocess.Popen:
    """Start mTLS JSON and native-gRPC proxies to the loopback etcd listener."""
    nginx = _binary("NGINX_BINARY", "nginx")
    prefix = directory / "nginx-prefix"
    prefix.mkdir(mode=0o700, parents=True, exist_ok=True)
    config = directory / "nginx.conf"
    config.write_text("\n".join([
        "daemon off;",
        f"pid {prefix / 'nginx.pid'};",
        f"error_log {prefix / 'error.log'};",
        "events {}",
        "http {",
        "  access_log off;",
        "  server {",
        "    listen 127.0.0.1:2379 ssl;",
        "    server_name localhost;",
        f"    ssl_certificate {server_cert};",
        f"    ssl_certificate_key {server_key};",
        f"    ssl_client_certificate {ca};",
        "    ssl_verify_client on;",
        "    ssl_verify_depth 2;",
        "    ssl_protocols TLSv1.2 TLSv1.3;",
        "    client_max_body_size 1m;",
        "    location / {",
        "      proxy_pass http://127.0.0.1:12379;",
        "      proxy_http_version 1.1;",
        "      proxy_set_header Host $host;",
        "    }",
        "  }",
        "  server {",
        "    listen 127.0.0.1:2378 ssl http2;",
        "    server_name localhost;",
        f"    ssl_certificate {server_cert};",
        f"    ssl_certificate_key {server_key};",
        f"    ssl_client_certificate {ca};",
        "    ssl_verify_client on;",
        "    ssl_verify_depth 2;",
        "    ssl_protocols TLSv1.2 TLSv1.3;",
        "    location / {",
        "      grpc_pass grpc://127.0.0.1:12379;",
        "      grpc_set_header Host $host;",
        "    }",
        "  }",
        "}",
        "",
    ]), encoding="utf-8")
    process = subprocess.Popen(
        [nginx, "-c", str(config), "-p", str(prefix)],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        env={"PATH": os.environ.get("PATH", os.defpath)}, close_fds=True,
    )
    time.sleep(0.2)
    if process.poll() is not None:
        raise OffhostEtcdProbeError("mTLS etcd gateway failed to start")
    return process


def _stop_source_gateway(process: subprocess.Popen) -> None:
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)

def publish_probe(metadata_path: Path, work_dir: Path) -> dict[str, Any]:
    run_id = _required_env("GITHUB_RUN_ID")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "1")
    if not run_id.isdigit() or not attempt.isdigit():
        raise OffhostEtcdProbeError("GitHub run identity is invalid")
    prefix = _required_env("HEXAHIVE_S3_PREFIX").strip("/")
    if not prefix or any(part in {"", ".", ".."} for part in prefix.split("/")):
        raise OffhostEtcdProbeError("configured remote prefix is invalid")
    bucket = _required_env("HEXAHIVE_S3_BUCKET")
    root_password = _required_env("HEXAHIVE_ETCD_ROOT_PASSWORD")
    generation_id = f"etcd-{run_id}-{attempt}-{uuid.uuid4().hex[:8]}"
    marker_key = f"/hexahive/offhost/{generation_id}".encode("ascii")
    marker_value = b"HEXAHIVE-REAL-ETCD-SNAPSHOT\x00\xff" + secrets.token_bytes(32) + b"\x00tail"
    app_password = secrets.token_urlsafe(32)
    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    audit = BackupAuditLog(work_dir / "backup-audit.jsonl")
    repository = _external_repository(prefix=prefix, audit=audit)
    etcd_binary = _binary("ETCD_BINARY", "etcd")
    etcdctl_binary = _binary("ETCDCTL", "etcdctl")
    etcdutl_binary = _binary("ETCDUTL", "etcdutl")

    with tempfile.TemporaryDirectory(prefix="hexahive-offhost-source-") as temp:
        temp_dir = Path(temp)
        ca, server_cert, server_key, client_cert, client_key = _create_tls(temp_dir)
        jwt_private_key, jwt_public_key = _create_jwt_keypair(temp_dir)
        data_dir = temp_dir / "etcd-data"
        log_path = temp_dir / "etcd.log"
        with log_path.open("wb") as log:
            process = subprocess.Popen(
                [
                    etcd_binary,
                    "--name=hexahive-source",
                    f"--data-dir={data_dir}",
                    "--listen-client-urls=http://127.0.0.1:12379",
                    "--advertise-client-urls=http://127.0.0.1:12379",
                    "--listen-peer-urls=http://127.0.0.1:12380",
                    "--initial-advertise-peer-urls=http://127.0.0.1:12380",
                    "--initial-cluster=hexahive-source=http://127.0.0.1:12380",
                    "--initial-cluster-state=new",
                    f"--auth-token=jwt,priv-key={jwt_private_key},pub-key={jwt_public_key},sign-method=RS256,ttl=10m",
                ],
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                env={"PATH": os.environ.get("PATH", os.defpath)},
                close_fds=True,
            )
            gateway = None
            try:
                gateway = _start_source_gateway(temp_dir, server_cert, server_key, ca)
                _wait_for_etcd(
                    process, endpoint=SOURCE_GRPC_ENDPOINT, ca=ca,
                    cert=client_cert, key=client_key,
                )
                _etcdctl(
                    "user", "add", ROOT_USER, f"--new-user-password={root_password}",
                    endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key,
                )
                _etcdctl("role", "add", "root", endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key)
                _etcdctl("user", "grant-role", ROOT_USER, "root", endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key)
                _etcdctl(
                    "user", "add", APP_USER, f"--new-user-password={app_password}",
                    endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key,
                )
                _etcdctl("role", "add", APP_USER, endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key)
                _etcdctl(
                    "role", "grant-permission", APP_USER, "readwrite", "/hexahive/", "--prefix",
                    endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key,
                )
                _etcdctl("user", "grant-role", APP_USER, APP_USER, endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key)
                _etcdctl("auth", "enable", endpoint=SOURCE_GRPC_ENDPOINT, ca=ca, cert=client_cert, key=client_key)
                marker_revision = _put_binary_marker(
                    SOURCE_ENDPOINT, ca, client_cert, client_key,
                    username=APP_USER, password=app_password,
                    marker_key=marker_key, marker_value=marker_value,
                )

                local_store = BackupGenerationStore(
                    work_dir / "source-store",
                    BackupPolicy(
                        interval_seconds=60,
                        retention_generations=2,
                        max_snapshot_bytes=5 * 1024 * 1024 * 1024,
                    ),
                )
                backup = EtcdSnapshotBackup(
                    EtcdSnapshotConfig(
                        endpoint=SOURCE_GRPC_ENDPOINT,
                        ca_file=ca,
                        client_cert_file=client_cert,
                        client_key_file=client_key,
                        etcd_version=ETCD_VERSION,
                        environment="offhost-ci",
                        command_timeout_seconds=90,
                    ),
                    lambda: SnapshotCredentials(ROOT_USER, root_password),
                    local_store,
                    etcdctl=etcdctl_binary,
                    etcdutl=etcdutl_binary,
                )
                snapshot_capture_started_at = datetime.now(timezone.utc)
                generation = backup.create(generation_id=generation_id)
                manifest, verification = verify_generation(generation)
                if marker_revision > manifest.revision:
                    raise OffhostEtcdProbeError("pre-snapshot marker revision is newer than the snapshot")
                post_snapshot_key = f"/hexahive/offhost-post/{generation_id}".encode("ascii")
                post_snapshot_value = b"HEXAHIVE-POST-SNAPSHOT-MARKER:" + secrets.token_bytes(16)
                post_snapshot_revision = _put_binary_marker(
                    SOURCE_ENDPOINT, ca, client_cert, client_key,
                    username=APP_USER, password=app_password,
                    marker_key=post_snapshot_key, marker_value=post_snapshot_value,
                )
                post_snapshot_written_at = datetime.now(timezone.utc)
                if post_snapshot_revision <= manifest.revision:
                    raise OffhostEtcdProbeError("post-snapshot marker did not advance etcd revision")
            finally:
                if gateway is not None:
                    _stop_source_gateway(gateway)
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=10)

    repository.publish_generation(generation)
    manifest_path = generation / "manifest.json"
    manifest_sha = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    metadata = {
        "schema_version": 3,
        "generation_id": manifest.generation_id,
        "etcd_version": manifest.etcd_version,
        "bucket": bucket,
        "prefix": prefix,
        "snapshot_sha256": verification.sha256,
        "snapshot_size_bytes": verification.size_bytes,
        "snapshot_revision": manifest.revision,
        "source_latest_revision": post_snapshot_revision,
        "snapshot_capture_started_at": snapshot_capture_started_at.isoformat().replace("+00:00", "Z"),
        "post_snapshot_written_at": post_snapshot_written_at.isoformat().replace("+00:00", "Z"),
        "post_snapshot_key_b64": base64.b64encode(post_snapshot_key).decode("ascii"),
        "manifest_sha256": manifest_sha,
        "marker_key_b64": base64.b64encode(marker_key).decode("ascii"),
        "marker_value_b64": base64.b64encode(marker_value).decode("ascii"),
        "created_at": manifest.created_at,
        "backup_runner_fingerprint": hashlib.sha256(platform.node().encode("utf-8")).hexdigest(),
    }
    _write_metadata(metadata_path, metadata)
    return {
        "generation_id": manifest.generation_id,
        "etcd_version": manifest.etcd_version,
        "snapshot_size_bytes": verification.size_bytes,
        "snapshot_revision": manifest.revision,
        "source_latest_revision": metadata["source_latest_revision"],
        "rpo_revision_delta": metadata["source_latest_revision"] - manifest.revision,
        "snapshot_sha256": verification.sha256,
    }


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


class _OffhostRestoreProbe:
    """Verify the included marker and prove the post-snapshot marker is absent."""

    def __init__(self, absent_key: bytes) -> None:
        self.base = EtcdV3RestoreProbe()
        self.absent_key = absent_key

    def verify(
        self, endpoint: str, *, username: str, password: str,
        marker_key: bytes, marker_value: bytes, timeout: float,
    ) -> bool:
        if not self.base.verify(
            endpoint, username=username, password=password,
            marker_key=marker_key, marker_value=marker_value, timeout=timeout,
        ):
            return False
        try:
            context = ssl.create_default_context()
            auth_request = Request(
                endpoint + "/v3/auth/authenticate",
                data=json.dumps({"name": username, "password": password}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urlopen(auth_request, context=context, timeout=timeout) as response:
                token = json.loads(response.read(1024 * 1024)).get("token")
            if not isinstance(token, str) or not token:
                return False
            range_request = Request(
                endpoint + "/v3/kv/range",
                data=json.dumps({
                    "key": base64.b64encode(self.absent_key).decode("ascii")
                }).encode("utf-8"),
                headers={"Content-Type": "application/json", "Authorization": token},
                method="POST",
            )
            with urlopen(range_request, context=context, timeout=timeout) as response:
                result = json.loads(response.read(1024 * 1024))
            return result.get("kvs", []) == []
        except Exception:
            return False


def restore_probe(metadata_path: Path, work_dir: Path) -> dict[str, Any]:
    metadata = _read_metadata(metadata_path)
    bucket = _required_env("HEXAHIVE_S3_BUCKET")
    prefix = _required_env("HEXAHIVE_S3_PREFIX").strip("/")
    if metadata["bucket"] != bucket or metadata["prefix"] != prefix:
        raise OffhostEtcdProbeError("metadata bucket or prefix does not match configured target")
    backup_fingerprint = metadata.get("backup_runner_fingerprint")
    if not isinstance(backup_fingerprint, str) or len(backup_fingerprint) != 64:
        raise OffhostEtcdProbeError("backup runner fingerprint is invalid")
    restore_fingerprint = hashlib.sha256(platform.node().encode("utf-8")).hexdigest()
    if restore_fingerprint == backup_fingerprint:
        raise OffhostEtcdProbeError("backup and restore jobs appear to use the same runner host")

    root_password = _required_env("HEXAHIVE_ETCD_ROOT_PASSWORD")
    work_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    remote_audit = BackupAuditLog(work_dir / "remote-restore-audit.jsonl")
    repository = _external_repository(prefix=prefix, audit=remote_audit)
    local_store = BackupGenerationStore(
        work_dir / "fresh-local-store",
        BackupPolicy(
            interval_seconds=60,
            retention_generations=2,
            max_snapshot_bytes=5 * 1024 * 1024 * 1024,
        ),
    )
    overall_started = time.monotonic()
    remote_started = time.monotonic()
    generation = repository.restore_generation(metadata["generation_id"], local_store)
    remote_restore_ms = max(0, int((time.monotonic() - remote_started) * 1000))
    manifest, verification = verify_generation(generation, max_snapshot_bytes=5 * 1024 * 1024 * 1024)
    if manifest.created_at != metadata.get("created_at"):
        raise OffhostEtcdProbeError("restored manifest timestamp does not match publish-runner metadata")
    manifest_sha = hashlib.sha256((generation / "manifest.json").read_bytes()).hexdigest()
    if manifest_sha != metadata.get("manifest_sha256"):
        raise OffhostEtcdProbeError("restored remote manifest digest does not match publish-runner metadata")
    if (
        verification.sha256 != metadata["snapshot_sha256"]
        or verification.size_bytes != metadata["snapshot_size_bytes"]
        or manifest.revision != metadata["snapshot_revision"]
        or manifest.etcd_version != ETCD_VERSION
    ):
        raise OffhostEtcdProbeError("restored remote generation does not match publish-runner metadata")

    client_port, peer_port = _free_port(), _free_port()
    while peer_port == client_port:
        peer_port = _free_port()
    restore_audit = BackupAuditLog(work_dir / "restore-audit.jsonl")
    adapter = EtcdSnapshotRestore(
        SnapshotRestoreConfig(
            etcdutl=_binary("ETCDUTL", "etcdutl"),
            member_name="hexahive-offhost-restore",
            peer_url=f"http://127.0.0.1:{peer_port}",
            command_timeout_seconds=90,
        ),
        audit=None,
    )
    jwt_dir = work_dir / "restore-jwt"
    jwt_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    jwt_private_key, jwt_public_key = _create_jwt_keypair(jwt_dir)
    supervisor = EtcdRestoreProcessSupervisor(
        adapter,
        RestoreProcessConfig(
            etcd=_binary("ETCD_BINARY", "etcd"),
            member_name="hexahive-offhost-restore",
            client_url=f"http://127.0.0.1:{client_port}",
            peer_url=f"http://127.0.0.1:{peer_port}",
            startup_timeout_seconds=45,
            health_timeout_seconds=3,
            shutdown_timeout_seconds=10,
            keep_successful_data=False,
            extra_args=(
                f"--auth-token=jwt,priv-key={jwt_private_key},pub-key={jwt_public_key},sign-method=RS256,ttl=10m",
            ),
        ),
        _OffhostRestoreProbe(base64.b64decode(metadata["post_snapshot_key_b64"], validate=True)),
        audit=restore_audit,
        credential_provider=lambda: (ROOT_USER, root_password),
    )
    marker_key = base64.b64decode(metadata["marker_key_b64"], validate=True)
    marker_value = base64.b64decode(metadata["marker_value_b64"], validate=True)
    restore_started = time.monotonic()
    try:
        restored_path, restored_manifest, restored_verification = supervisor.restore_and_verify(
            generation,
            work_dir / "restored-etcd-data",
            marker_key=marker_key,
            marker_value=marker_value,
        )
    finally:
        shutil.rmtree(jwt_dir)
    etcd_restore_ms = max(0, int((time.monotonic() - restore_started) * 1000))
    overall_recovery_ms = max(0, int((time.monotonic() - overall_started) * 1000))
    snapshot_created_at = datetime.fromisoformat(manifest.created_at.replace("Z", "+00:00"))
    capture_started_at = datetime.fromisoformat(metadata["snapshot_capture_started_at"].replace("Z", "+00:00"))
    post_snapshot_at = datetime.fromisoformat(metadata["post_snapshot_written_at"].replace("Z", "+00:00"))
    if post_snapshot_at <= snapshot_created_at:
        raise OffhostEtcdProbeError("post-snapshot marker timestamp does not follow snapshot creation")
    rpo_ms = _conservative_rpo_ms(capture_started_at, post_snapshot_at)
    if restored_path.exists():
        raise OffhostEtcdProbeError("restored etcd data directory was not cleaned up")
    with socket.socket() as probe:
        if probe.connect_ex(("127.0.0.1", client_port)) == 0:
            raise OffhostEtcdProbeError("restored etcd process still accepts connections")
    restore_events = restore_audit.read_events()
    if [event["event_type"] for event in restore_events] != ["restore_started", "restore_completed"]:
        raise OffhostEtcdProbeError("local etcd restore audit lifecycle is incomplete")
    if restored_manifest.generation_id != manifest.generation_id:
        raise OffhostEtcdProbeError("restored etcd manifest generation changed")
    if restored_verification.sha256 != verification.sha256:
        raise OffhostEtcdProbeError("restored etcd snapshot digest changed")

    post_recovery_store = BackupGenerationStore(
        work_dir / "post-recovery-verification-store",
        BackupPolicy(
            interval_seconds=60,
            retention_generations=2,
            max_snapshot_bytes=5 * 1024 * 1024 * 1024,
        ),
    )
    post_recovery_generation = repository.restore_generation(
        metadata["generation_id"], post_recovery_store
    )
    post_recovery_manifest, post_recovery_verification = verify_generation(
        post_recovery_generation, max_snapshot_bytes=5 * 1024 * 1024 * 1024
    )
    post_recovery_manifest_sha = hashlib.sha256(
        (post_recovery_generation / "manifest.json").read_bytes()
    ).hexdigest()
    if (
        post_recovery_manifest_sha != metadata["manifest_sha256"]
        or post_recovery_manifest.to_json() != manifest.to_json()
        or post_recovery_verification.sha256 != verification.sha256
    ):
        raise OffhostEtcdProbeError("remote S3 generation changed during restore")

    remote_events = remote_audit.read_events()
    if [event["event_type"] for event in remote_events] != [
        "restore_started", "restore_completed", "restore_started", "restore_completed"
    ]:
        raise OffhostEtcdProbeError("remote S3 restore/read-back audit lifecycle is incomplete")

    return {
        "generation_id": manifest.generation_id,
        "etcd_version": manifest.etcd_version,
        "snapshot_size_bytes": verification.size_bytes,
        "snapshot_revision": manifest.revision,
        "source_latest_revision": metadata["source_latest_revision"],
        "rpo_revision_delta": metadata["source_latest_revision"] - manifest.revision,
        "rpo_ms": rpo_ms,
        "overall_recovery_rto_ms": overall_recovery_ms,
        "snapshot_sha256": verification.sha256,
        "remote_download_verify_publish_ms": remote_restore_ms,
        "etcd_process_restore_and_marker_verify_ms": etcd_restore_ms,
        "marker_bytes_verified": True,
        "restore_process_stopped": True,
        "restored_data_directory_cleaned": True,
        "remote_generation_unchanged": True,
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
        result = (
            publish_probe(args.metadata, args.work_dir)
            if args.mode == "publish"
            else restore_probe(args.metadata, args.work_dir)
        )
    except Exception as exc:
        print(f"off-host real etcd recovery failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
