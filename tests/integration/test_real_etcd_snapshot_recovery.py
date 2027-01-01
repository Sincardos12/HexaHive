"""Real etcd 3.7.5 snapshot/restore integration against the disposable mTLS pilot.

Requires the environment exported by run_etcd_compatibility_pilot.sh and host
etcd/etcdctl/etcdutl binaries. No S3 service or credentials are used here.
"""
from __future__ import annotations

import hashlib
import os
import socket
import subprocess
import uuid
from pathlib import Path

import pytest

from hexahive.backup_audit import BackupAuditLog
from hexahive.backup_manifest import BackupPolicy, verify_generation
from hexahive.backup_store import BackupGenerationStore
from hexahive.etcd_snapshot_backup import (
    EtcdSnapshotBackup,
    EtcdSnapshotConfig,
    SnapshotCredentials,
)
from hexahive.backup_restore import EtcdSnapshotRestore, SnapshotRestoreConfig
from hexahive.restore_supervisor import (
    EtcdRestoreProcessSupervisor,
    EtcdV3RestoreProbe,
    RestoreProcessConfig,
)


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.skip(f"{name} is only configured by the disposable etcd pilot")
    return value


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def _etcdctl(*args: str, user: str | None = None) -> bytes:
    env = {
        "PATH": os.environ.get("PATH", os.defpath),
        "ETCDCTL_API": "3",
    }
    if user:
        env["ETCDCTL_USER"] = user
    command = [
        os.environ.get("ETCDCTL", "etcdctl"),
        f"--endpoints={_required('ETCD_PILOT_ENDPOINT')}",
        f"--cacert={_required('ETCD_PILOT_CA')}",
        f"--cert={_required('ETCD_PILOT_CLIENT_CERT')}",
        f"--key={_required('ETCD_PILOT_CLIENT_KEY')}",
        *args,
    ]
    result = subprocess.run(command, env=env, capture_output=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr.decode("utf-8", "replace")[:1000]
    return result.stdout


def test_real_etcd_snapshot_restore_round_trip(tmp_path: Path) -> None:
    endpoint = _required("ETCD_PILOT_ENDPOINT")
    grpc_endpoint = _required("ETCD_PILOT_GRPC_ENDPOINT")
    ca = Path(_required("ETCD_PILOT_CA"))
    cert = Path(_required("ETCD_PILOT_CLIENT_CERT"))
    key = Path(_required("ETCD_PILOT_CLIENT_KEY"))
    username = _required("ETCD_PILOT_USER")
    password = _required("ETCD_PILOT_PASSWORD")
    snapshot_username = _required("ETCD_PILOT_SNAPSHOT_USER")
    snapshot_password = _required("ETCD_PILOT_SNAPSHOT_PASSWORD")
    etcd = os.environ.get("ETCD_BINARY", "etcd")
    etcdctl = os.environ.get("ETCDCTL", "etcdctl")
    etcdutl = os.environ.get("ETCDUTL", "etcdutl")

    marker_key = f"/hexahive/recovery/{uuid.uuid4().hex}".encode("ascii")
    marker_value = b"HH-ETCD-REAL-SNAPSHOT\x00\xff" + uuid.uuid4().bytes + b"\x00tail"
    # Use the v3 gateway's base64 wire format so the marker is genuinely binary.
    from hexahive.restore_supervisor import EtcdV3RestoreProbe
    import base64
    import json
    from urllib.request import Request, urlopen
    import ssl

    context = ssl.create_default_context(cafile=str(ca))
    context.load_cert_chain(str(cert), str(key))
    auth_req = Request(endpoint + "/v3/auth/authenticate",
                       data=json.dumps({"name": username, "password": password}).encode(),
                       headers={"Content-Type": "application/json"}, method="POST")
    with urlopen(auth_req, context=context, timeout=5) as response:
        token = json.loads(response.read())["token"]
    put_req = Request(endpoint + "/v3/kv/put",
                      data=json.dumps({"key": base64.b64encode(marker_key).decode(),
                                       "value": base64.b64encode(marker_value).decode()}).encode(),
                      headers={"Content-Type": "application/json", "Authorization": token},
                      method="POST")
    with urlopen(put_req, context=context, timeout=5) as response:
        assert json.loads(response.read()).get("header")
    range_req = Request(endpoint + "/v3/kv/range",
                        data=json.dumps({"key": base64.b64encode(marker_key).decode()}).encode(),
                        headers={"Content-Type": "application/json", "Authorization": token},
                        method="POST")
    with urlopen(range_req, context=context, timeout=5) as response:
        source_value = base64.b64decode(json.loads(response.read())["kvs"][0]["value"])
    assert source_value == marker_value

    policy = BackupPolicy(interval_seconds=60, retention_generations=2,
                          max_snapshot_bytes=256 * 1024 * 1024)
    source_store = BackupGenerationStore(tmp_path / "source-store", policy)
    backup = EtcdSnapshotBackup(
        EtcdSnapshotConfig(
            endpoint=grpc_endpoint, ca_file=ca, client_cert_file=cert, client_key_file=key,
            etcd_version="3.7.5", environment="local-integration",
        ),
        lambda: SnapshotCredentials(snapshot_username, snapshot_password),
        source_store,
        etcdctl=etcdctl,
        etcdutl=etcdutl,
    )
    generation = backup.create(generation_id=f"real-etcd-{uuid.uuid4().hex}")
    manifest, verification = verify_generation(generation)
    snapshot = generation / "snapshot.db"
    assert manifest.etcd_version == "3.7.5"
    assert manifest.snapshot_size_bytes == snapshot.stat().st_size
    assert verification.sha256 == hashlib.sha256(snapshot.read_bytes()).hexdigest()
    assert manifest.revision > 0

    audit = BackupAuditLog(tmp_path / "audit" / "restore.jsonl")
    restore_port, peer_port = _free_port(), _free_port()
    while peer_port == restore_port:
        peer_port = _free_port()
    restore_config = SnapshotRestoreConfig(
        etcdutl=etcdutl, member_name="hexahive-restore",
        peer_url=f"http://127.0.0.1:{peer_port}",
    )
    adapter = EtcdSnapshotRestore(restore_config, audit=None)
    supervisor = EtcdRestoreProcessSupervisor(
        adapter,
        RestoreProcessConfig(
            etcd=etcd, member_name="hexahive-restore",
            client_url=f"http://127.0.0.1:{restore_port}",
            peer_url=f"http://127.0.0.1:{peer_port}",
            startup_timeout_seconds=45, health_timeout_seconds=2,
            shutdown_timeout_seconds=8, keep_successful_data=False,
        ),
        EtcdV3RestoreProbe(),
        audit=audit,
        credential_provider=lambda: (username, password),
    )
    destination = tmp_path / "restored-etcd-data"
    restored_path, restored_manifest, restored_verification = supervisor.restore_and_verify(
        generation, destination, marker_key=marker_key, marker_value=marker_value,
    )

    assert restored_manifest.generation_id == manifest.generation_id
    assert restored_verification.sha256 == verification.sha256
    assert not restored_path.exists()
    with socket.socket() as probe:
        assert probe.connect_ex(("127.0.0.1", restore_port)) != 0
    events = audit.read_events()
    assert [event["event_type"] for event in events] == ["restore_started", "restore_completed"]
    assert events[-1]["snapshot_sha256"] == verification.sha256
