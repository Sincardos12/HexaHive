from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from hexahive.backup_audit import BackupAuditError, BackupAuditLog
from hexahive.recovery_metrics import (
    RecoveryMarker,
    RecoveryMeasurementError,
    measure_recovery,
)


T0 = datetime(2026, 12, 30, 8, 0, tzinfo=timezone.utc)


def marker(sequence: int, revision: int, seconds: int) -> RecoveryMarker:
    return RecoveryMarker(
        marker_id=f"tx-{sequence}",
        sequence=sequence,
        key=f"/recovery/marker/{sequence}".encode(),
        value=f"payload-{sequence}".encode(),
        acknowledged_at=T0 + timedelta(seconds=seconds),
        revision=revision,
    )


def test_measure_rpo_from_latest_acknowledged_source_and_restored_markers():
    source = [marker(1, 10, 0), marker(2, 11, 60), marker(3, 12, 120)]
    restored = source[:2]

    report = measure_recovery(
        source,
        restored,
        snapshot_revision=11,
        snapshot_size_bytes=4096,
        restore_started_at=T0 + timedelta(seconds=130),
        restore_completed_at=T0 + timedelta(seconds=142),
    )

    assert report.rpo_ms == 60_000
    assert report.rpo_seconds == 60
    assert report.rto_ms == 12_000
    assert report.rto_seconds == 12
    assert report.source_latest_revision == 12
    assert report.restored_latest_revision == 11
    assert report.markers_written == 3
    assert report.markers_restored == 2


def test_rpo_is_zero_when_all_acknowledged_markers_are_in_snapshot():
    source = [marker(1, 10, 0), marker(2, 11, 60)]
    report = measure_recovery(
        source,
        source,
        snapshot_revision=15,
        snapshot_size_bytes=4096,
        restore_started_at=T0,
        restore_completed_at=T0 + timedelta(seconds=2),
    )
    assert report.rpo_ms == 0
    assert report.rto_ms == 2_000


def test_report_exposes_allowlisted_nonsecret_audit_fields():
    source = [marker(1, 10, 0), marker(2, 11, 60), marker(3, 12, 120)]
    report = measure_recovery(
        source, source[:2], snapshot_revision=11,
        snapshot_size_bytes=4096,
        restore_started_at=T0, restore_completed_at=T0 + timedelta(seconds=1),
    )
    fields = report.to_audit_fields()
    assert fields == {
        "snapshot_revision": 11,
        "snapshot_size_bytes": 4096,
        "source_latest_revision": 12,
        "restored_latest_revision": 11,
        "markers_written": 3,
        "markers_restored": 2,
        "rpo_ms": 60_000,
        "rto_ms": 1_000,
        "source_latest_marker_id": "tx-3",
        "restored_latest_marker_id": "tx-2",
    }


@pytest.mark.parametrize("tamper", [
    lambda m: replace(m, value=b"altered"),
    lambda m: replace(m, key=b"/other-key"),
    lambda m: replace(m, revision=m.revision + 1),
    lambda m: replace(m, acknowledged_at=m.acknowledged_at + timedelta(seconds=1)),
])
def test_restored_marker_must_match_source_evidence_exactly(tamper):
    source = [marker(1, 10, 0), marker(2, 11, 60)]
    restored = [source[0], tamper(source[1])]
    with pytest.raises(RecoveryMeasurementError, match="exactly match"):
        measure_recovery(
            source, restored, snapshot_revision=11,
        snapshot_size_bytes=4096,
            restore_started_at=T0, restore_completed_at=T0 + timedelta(seconds=1),
        )


def test_snapshot_revision_boundary_requires_every_older_marker_and_no_newer_marker():
    source = [marker(1, 10, 0), marker(2, 11, 60), marker(3, 12, 120)]
    with pytest.raises(RecoveryMeasurementError, match="set does not match"):
        measure_recovery(
            source, [source[0]], snapshot_revision=11,
        snapshot_size_bytes=4096,
            restore_started_at=T0, restore_completed_at=T0 + timedelta(seconds=1),
        )
    with pytest.raises(RecoveryMeasurementError, match="newer than the snapshot"):
        measure_recovery(
            source, source, snapshot_revision=11,
        snapshot_size_bytes=4096,
            restore_started_at=T0, restore_completed_at=T0 + timedelta(seconds=1),
        )


def test_rejects_nonmonotonic_source_history_and_duplicate_markers():
    first, second = marker(1, 10, 0), marker(2, 11, 60)
    with pytest.raises(RecoveryMeasurementError, match="increase"):
        measure_recovery(
            [first, replace(second, revision=9)], [first],
            snapshot_revision=10,
        snapshot_size_bytes=4096, restore_started_at=T0, restore_completed_at=T0,
        )
    with pytest.raises(RecoveryMeasurementError, match="unique"):
        measure_recovery(
            [first, first], [first], snapshot_revision=10,
        snapshot_size_bytes=4096,
            restore_started_at=T0, restore_completed_at=T0,
        )


def test_rejects_missing_marker_evidence_and_invalid_times():
    with pytest.raises(RecoveryMeasurementError, match="non-empty"):
        measure_recovery(
            [], [], snapshot_revision=1,
        snapshot_size_bytes=4096,
            restore_started_at=T0, restore_completed_at=T0,
        )
    with pytest.raises(RecoveryMeasurementError, match="timezone-aware"):
        measure_recovery(
            [marker(1, 10, 0)], [marker(1, 10, 0)], snapshot_revision=10,
        snapshot_size_bytes=4096,
            restore_started_at=datetime(2026, 12, 30, 8, 0),
            restore_completed_at=T0,
        )
    with pytest.raises(RecoveryMeasurementError, match="precedes"):
        measure_recovery(
            [marker(1, 10, 0)], [marker(1, 10, 0)], snapshot_revision=10,
        snapshot_size_bytes=4096,
            restore_started_at=T0 + timedelta(seconds=2),
            restore_completed_at=T0 + timedelta(seconds=1),
        )



def test_recovery_report_is_written_to_allowlisted_audit_event(tmp_path):
    source = [marker(1, 10, 0), marker(2, 11, 60), marker(3, 12, 120)]
    report = measure_recovery(
        source, source[:2], snapshot_revision=11,
        snapshot_size_bytes=4096,
        restore_started_at=T0 + timedelta(seconds=130),
        restore_completed_at=T0 + timedelta(seconds=142),
    )
    audit = BackupAuditLog(tmp_path / "recovery-audit.jsonl")
    event = audit.record(
        "recovery_measured", operation_id="recovery-01", result="measured",
        generation_id="snapshot-generation", **report.to_audit_fields(),
    )
    assert event["rpo_ms"] == 60_000
    assert event["rto_ms"] == 12_000
    assert audit.read_events() == (event,)


@pytest.mark.parametrize("field,value", [
    ("rpo_ms", -1),
    ("snapshot_size_bytes", 0),
    ("rto_ms", True),
    ("source_latest_revision", "12"),
    ("restored_latest_revision", -1),
    ("markers_written", -1),
    ("markers_restored", True),
    ("source_latest_marker_id", "unsafe marker id"),
    ("restored_latest_marker_id", "../path"),
])
def test_audit_rejects_invalid_recovery_measurement_fields(tmp_path, field, value):
    audit = BackupAuditLog(tmp_path / "recovery-audit.jsonl")
    with pytest.raises(BackupAuditError):
        audit.record(
            "recovery_measured", operation_id="recovery-02", result="measured",
            **{field: value},
        )
    assert audit.read_events() == ()
