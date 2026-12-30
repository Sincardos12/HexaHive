"""Same-host end-to-end exercise of the real off-host etcd/S3 probe.

This test uses real etcd 3.7.5 and a disposable S3-compatible service. It
exercises the complete publish/restore path but deliberately does not claim
independent-runner recovery; the runner fingerprint is varied only to pass the
probe's cross-runner guard during this same-host integration test.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

boto3 = pytest.importorskip("boto3", reason="install requirements for the S3 integration pilot")

from hexahive import offhost_etcd_probe


def test_real_etcd_snapshot_publishes_and_restores_through_s3(tmp_path: Path, monkeypatch):
    required = (
        "HEXAHIVE_S3_ENDPOINT",
        "HEXAHIVE_S3_ACCESS_KEY",
        "HEXAHIVE_S3_SECRET_KEY",
        "HEXAHIVE_S3_BUCKET",
        "HEXAHIVE_S3_PREFIX",
        "HEXAHIVE_ETCD_ROOT_PASSWORD",
        "ETCD_BINARY",
        "ETCDCTL",
        "ETCDUTL",
        "GITHUB_RUN_ID",
    )
    missing = [name for name in required if not os.environ.get(name)]
    if missing:
        pytest.skip("off-host S3 integration environment is incomplete: " + ", ".join(missing))

    client = boto3.client(
        "s3",
        endpoint_url=os.environ["HEXAHIVE_S3_ENDPOINT"],
        region_name=os.environ.get("HEXAHIVE_S3_REGION") or "us-east-1",
        aws_access_key_id=os.environ["HEXAHIVE_S3_ACCESS_KEY"],
        aws_secret_access_key=os.environ["HEXAHIVE_S3_SECRET_KEY"],
    )
    bucket = os.environ["HEXAHIVE_S3_BUCKET"]
    try:
        client.create_bucket(Bucket=bucket)
    except client.exceptions.BucketAlreadyOwnedByYou:
        pass

    metadata = tmp_path / "recovery-metadata.json"
    monkeypatch.setattr(offhost_etcd_probe.platform, "node", lambda: "publish-runner-local-integration")
    published = offhost_etcd_probe.publish_probe(metadata, tmp_path / "publish")
    assert metadata.is_file()
    assert published["snapshot_size_bytes"] > 0
    assert published["rpo_revision_delta"] > 0

    monkeypatch.setattr(offhost_etcd_probe.platform, "node", lambda: "restore-runner-local-integration")
    restored = offhost_etcd_probe.restore_probe(metadata, tmp_path / "restore")
    assert restored["generation_id"] == published["generation_id"]
    assert restored["marker_bytes_verified"] is True
    assert restored["restore_process_stopped"] is True
    assert restored["restored_data_directory_cleaned"] is True
    assert restored["remote_generation_unchanged"] is True
    assert restored["rpo_ms"] > 0
    assert restored["overall_recovery_rto_ms"] > 0
    print("OFFHOST_SAME_HOST_RECOVERY_METRICS " + json.dumps({
        "rpo_ms": restored["rpo_ms"],
        "overall_recovery_rto_ms": restored["overall_recovery_rto_ms"],
        "remote_download_verify_publish_ms": restored["remote_download_verify_publish_ms"],
        "etcd_process_restore_and_marker_verify_ms": restored["etcd_process_restore_and_marker_verify_ms"],
        "rpo_revision_delta": restored["rpo_revision_delta"],
        "snapshot_size_bytes": restored["snapshot_size_bytes"],
    }, sort_keys=True))
