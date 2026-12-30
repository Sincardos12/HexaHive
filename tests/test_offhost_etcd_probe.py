from __future__ import annotations

import base64
import json

import pytest

from hexahive.offhost_etcd_probe import ETCD_VERSION, OffhostEtcdProbeError, _read_metadata


def valid_metadata() -> dict[str, object]:
    return {
        "schema_version": 2,
        "generation_id": "etcd-123-1-ab12cd34",
        "etcd_version": ETCD_VERSION,
        "bucket": "hexahive-test-bucket",
        "prefix": "hexahive-offhost/123/1",
        "snapshot_sha256": "a" * 64,
        "snapshot_size_bytes": 4096,
        "snapshot_revision": 42,
        "source_latest_revision": 43,
        "post_snapshot_written_at": "2026-12-30T00:00:01Z",
        "post_snapshot_key_b64": base64.b64encode(b"/hexahive/offhost-post/marker").decode("ascii"),
        "manifest_sha256": "b" * 64,
        "marker_key_b64": base64.b64encode(b"/hexahive/offhost/marker").decode("ascii"),
        "marker_value_b64": base64.b64encode(b"real-etcd-marker\x00\xff").decode("ascii"),
        "backup_runner_fingerprint": "c" * 64,
    }


def write_metadata(tmp_path, value: dict[str, object]):
    path = tmp_path / "recovery-metadata.json"
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def test_real_etcd_metadata_accepts_exact_binary_marker(tmp_path):
    value = valid_metadata()

    parsed = _read_metadata(write_metadata(tmp_path, value))

    assert parsed == value
    assert base64.b64decode(parsed["marker_value_b64"], validate=True) == b"real-etcd-marker\x00\xff"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 1),
        ("generation_id", "synthetic-123"),
        ("snapshot_sha256", "not-a-digest"),
        ("snapshot_size_bytes", 0),
        ("snapshot_revision", True),
        ("manifest_sha256", "z" * 64),
        ("backup_runner_fingerprint", "short"),
        ("etcd_version", "object-store-probe"),
    ],
)
def test_real_etcd_metadata_rejects_invalid_fields(tmp_path, field, value):
    metadata = valid_metadata()
    metadata[field] = value

    with pytest.raises(OffhostEtcdProbeError):
        _read_metadata(write_metadata(tmp_path, metadata))


@pytest.mark.parametrize("prefix", ["/absolute", "safe/../escape", "safe//empty", "safe/./dot"])
def test_real_etcd_metadata_rejects_unsafe_prefix(tmp_path, prefix):
    metadata = valid_metadata()
    metadata["prefix"] = prefix

    with pytest.raises(OffhostEtcdProbeError, match="prefix"):
        _read_metadata(write_metadata(tmp_path, metadata))


def test_real_etcd_metadata_rejects_malformed_binary_marker(tmp_path):
    metadata = valid_metadata()
    metadata["marker_value_b64"] = "not-base64"

    with pytest.raises(OffhostEtcdProbeError, match="marker"):
        _read_metadata(write_metadata(tmp_path, metadata))
