from __future__ import annotations

import base64
import json

import pytest

import hexahive.offhost_etcd_probe as offhost_probe

from datetime import datetime, timezone

from hexahive.offhost_etcd_probe import (
    ETCD_VERSION,
    OffhostEtcdProbeError,
    _conservative_rpo_ms,
    _read_metadata,
)


def valid_metadata() -> dict[str, object]:
    return {
        "schema_version": 3,
        "generation_id": "etcd-123-1-ab12cd34",
        "etcd_version": ETCD_VERSION,
        "bucket": "hexahive-test-bucket",
        "prefix": "hexahive-offhost/123/1",
        "snapshot_sha256": "a" * 64,
        "snapshot_size_bytes": 4096,
        "snapshot_revision": 42,
        "source_latest_revision": 43,
        "snapshot_capture_started_at": "2026-12-30T00:00:00Z",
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



def test_offhost_restore_probe_requires_post_snapshot_marker_to_be_absent(monkeypatch):
    probe = offhost_probe._OffhostRestoreProbe(b"/hexahive/offhost-post/later")
    monkeypatch.setattr(probe.base, "verify", lambda *args, **kwargs: True)
    responses = iter([
        {"token": "restore-jwt"},
        {"kvs": []},
    ])
    seen = []

    class Response:
        def __init__(self, value):
            self.value = json.dumps(value).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self, limit):
            return self.value

    def fake_urlopen(request, *, context, timeout):
        seen.append((request.full_url, request.get_method(), request.headers.get("Authorization")))
        return Response(next(responses))

    monkeypatch.setattr(offhost_probe, "urlopen", fake_urlopen)

    assert probe.verify(
        "http://127.0.0.1:22379",
        username="root",
        password="test-root-password",
        marker_key=b"/hexahive/offhost/included",
        marker_value=b"exact-binary-value",
        timeout=1,
    )
    assert seen[0][0].endswith("/v3/auth/authenticate")
    assert seen[1][0].endswith("/v3/kv/range")
    assert seen[1][2] == "restore-jwt"


def test_offhost_restore_probe_rejects_post_snapshot_marker_presence(monkeypatch):
    probe = offhost_probe._OffhostRestoreProbe(b"/hexahive/offhost-post/later")
    monkeypatch.setattr(probe.base, "verify", lambda *args, **kwargs: True)
    responses = iter([
        {"token": "restore-jwt"},
        {"kvs": [{"key": base64.b64encode(b"/hexahive/offhost-post/later").decode()}]},
    ])

    class Response:
        def __init__(self, value):
            self.value = json.dumps(value).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return None

        def read(self, limit):
            return self.value

    monkeypatch.setattr(
        offhost_probe,
        "urlopen",
        lambda request, *, context, timeout: Response(next(responses)),
    )

    assert not probe.verify(
        "http://127.0.0.1:22379",
        username="root",
        password="test-root-password",
        marker_key=b"/hexahive/offhost/included",
        marker_value=b"exact-binary-value",
        timeout=1,
    )


def test_offhost_restore_probe_fails_when_included_marker_is_not_verified(monkeypatch):
    probe = offhost_probe._OffhostRestoreProbe(b"/hexahive/offhost-post/later")
    monkeypatch.setattr(probe.base, "verify", lambda *args, **kwargs: False)

    def unexpected_request(*args, **kwargs):
        pytest.fail("absence check must not run when the included marker fails")

    monkeypatch.setattr(offhost_probe, "urlopen", unexpected_request)

    assert not probe.verify(
        "http://127.0.0.1:22379",
        username="root",
        password="test-root-password",
        marker_key=b"/hexahive/offhost/included",
        marker_value=b"exact-binary-value",
        timeout=1,
    )


def test_conservative_rpo_uses_capture_start_and_rounds_up_milliseconds():
    started = datetime(2026, 12, 30, 0, 0, 0, 100, tzinfo=timezone.utc)
    completed = datetime(2026, 12, 30, 0, 0, 1, 101, tzinfo=timezone.utc)

    assert _conservative_rpo_ms(started, completed) == 1001


@pytest.mark.parametrize(
    ("started", "completed"),
    [
        (datetime(2026, 12, 30), datetime(2026, 12, 30, 0, 0, 1, tzinfo=timezone.utc)),
        (datetime(2026, 12, 30, tzinfo=timezone.utc), datetime(2026, 12, 30, 0, 0, 1)),
        (datetime(2026, 12, 30, 0, 0, 1, tzinfo=timezone.utc), datetime(2026, 12, 30, tzinfo=timezone.utc)),
        (datetime(2026, 12, 30, tzinfo=timezone.utc), datetime(2026, 12, 30, tzinfo=timezone.utc)),
    ],
)
def test_conservative_rpo_rejects_naive_or_nonpositive_intervals(started, completed):
    with pytest.raises(OffhostEtcdProbeError):
        _conservative_rpo_ms(started, completed)


def test_real_etcd_metadata_requires_capture_start_timestamp(tmp_path):
    metadata = valid_metadata()
    metadata.pop("snapshot_capture_started_at")

    with pytest.raises(OffhostEtcdProbeError, match="capture start"):
        _read_metadata(write_metadata(tmp_path, metadata))


def test_real_etcd_metadata_rejects_capture_start_after_post_snapshot_marker(tmp_path):
    metadata = valid_metadata()
    metadata["snapshot_capture_started_at"] = "2026-12-30T00:00:02Z"

    with pytest.raises(OffhostEtcdProbeError, match="follow snapshot capture start"):
        _read_metadata(write_metadata(tmp_path, metadata))


def test_insecure_s3_test_mode_accepts_loopback_only(monkeypatch, tmp_path):
    monkeypatch.setenv("HEXAHIVE_S3_ENDPOINT", "http://127.0.0.1:9000")
    monkeypatch.setenv("HEXAHIVE_S3_ALLOW_INSECURE_TEST", "true")
    monkeypatch.setenv("HEXAHIVE_S3_ACCESS_KEY", "test-access")
    monkeypatch.setenv("HEXAHIVE_S3_SECRET_KEY", "test-secret")
    monkeypatch.setenv("HEXAHIVE_S3_BUCKET", "hexahive-test")

    repository = offhost_probe._external_repository(
        prefix="test-prefix",
        audit=offhost_probe.BackupAuditLog(tmp_path / "audit.jsonl"),
    )

    assert repository.bucket == "hexahive-test"


def test_insecure_s3_test_mode_rejects_non_loopback_http(monkeypatch, tmp_path):
    monkeypatch.setenv("HEXAHIVE_S3_ENDPOINT", "http://s3.example.invalid:9000")
    monkeypatch.setenv("HEXAHIVE_S3_ALLOW_INSECURE_TEST", "true")
    monkeypatch.setenv("HEXAHIVE_S3_ACCESS_KEY", "test-access")
    monkeypatch.setenv("HEXAHIVE_S3_SECRET_KEY", "test-secret")
    monkeypatch.setenv("HEXAHIVE_S3_BUCKET", "hexahive-test")

    with pytest.raises(OffhostEtcdProbeError, match="HTTPS"):
        offhost_probe._external_repository(
            prefix="test-prefix",
            audit=offhost_probe.BackupAuditLog(tmp_path / "audit.jsonl"),
        )
