"""Evidence-based RPO/RTO calculations from durable transaction markers.

This module computes measurements from caller-supplied source and restored
marker inventories. It does not infer a snapshot boundary from schedule
intervals or wall-clock estimates.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import re
from typing import Iterable


class RecoveryMeasurementError(ValueError):
    """Raised when marker evidence cannot support a trustworthy RPO/RTO."""


def _utc(value: datetime, field: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise RecoveryMeasurementError(f"{field} must be timezone-aware")
    return value.astimezone(timezone.utc)


@dataclass(frozen=True)
class RecoveryMarker:
    marker_id: str
    sequence: int
    key: bytes
    value: bytes
    acknowledged_at: datetime
    revision: int

    def __post_init__(self) -> None:
        if not isinstance(self.marker_id, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", self.marker_id):
            raise RecoveryMeasurementError("marker_id is invalid")
        if isinstance(self.sequence, bool) or not isinstance(self.sequence, int) or self.sequence < 1:
            raise RecoveryMeasurementError("marker sequence must be a positive integer")
        if not isinstance(self.key, bytes) or not self.key:
            raise RecoveryMeasurementError("marker key must be non-empty bytes")
        if not isinstance(self.value, bytes):
            raise RecoveryMeasurementError("marker value must be bytes")
        if isinstance(self.revision, bool) or not isinstance(self.revision, int) or self.revision < 1:
            raise RecoveryMeasurementError("marker revision must be a positive integer")
        _utc(self.acknowledged_at, "marker acknowledged_at")


@dataclass(frozen=True)
class RecoveryReport:
    snapshot_revision: int
    snapshot_size_bytes: int
    markers_written: int
    markers_restored: int
    source_latest_marker_id: str
    source_latest_revision: int
    restored_latest_marker_id: str
    restored_latest_revision: int
    rpo_ms: int
    rto_ms: int
    restore_started_at: datetime
    restore_completed_at: datetime

    @property
    def rpo_seconds(self) -> float:
        return self.rpo_ms / 1000

    @property
    def rto_seconds(self) -> float:
        return self.rto_ms / 1000

    def to_audit_fields(self) -> dict[str, int | str]:
        """Return non-secret scalar fields for a recovery audit event."""
        return {
            "snapshot_revision": self.snapshot_revision,
            "snapshot_size_bytes": self.snapshot_size_bytes,
            "source_latest_revision": self.source_latest_revision,
            "restored_latest_revision": self.restored_latest_revision,
            "markers_written": self.markers_written,
            "markers_restored": self.markers_restored,
            "rpo_ms": self.rpo_ms,
            "rto_ms": self.rto_ms,
            "source_latest_marker_id": self.source_latest_marker_id,
            "restored_latest_marker_id": self.restored_latest_marker_id,
        }


def measure_recovery(
    source_markers: Iterable[RecoveryMarker],
    restored_markers: Iterable[RecoveryMarker],
    *,
    snapshot_revision: int,
    snapshot_size_bytes: int,
    restore_started_at: datetime,
    restore_completed_at: datetime,
) -> RecoveryReport:
    """Calculate RPO/RTO only when source and restored marker evidence is consistent.

    source_markers must contain the complete marker sequence observed by the
    source writer through recovery completion. restored_markers must contain
    every such marker at or below the snapshot revision, and no marker above
    that revision. Marker timestamps must share a trustworthy UTC clock.
    """
    if isinstance(snapshot_revision, bool) or not isinstance(snapshot_revision, int) or snapshot_revision < 1:
        raise RecoveryMeasurementError("snapshot_revision must be a positive integer")
    if isinstance(snapshot_size_bytes, bool) or not isinstance(snapshot_size_bytes, int) or snapshot_size_bytes < 1:
        raise RecoveryMeasurementError("snapshot_size_bytes must be a positive integer")
    started = _utc(restore_started_at, "restore_started_at")
    completed = _utc(restore_completed_at, "restore_completed_at")
    rto_seconds = (completed - started).total_seconds()
    if rto_seconds < 0:
        raise RecoveryMeasurementError("restore completion precedes restore start")

    source = tuple(source_markers)
    restored = tuple(restored_markers)
    if not source or not restored:
        raise RecoveryMeasurementError("source and restored marker evidence must both be non-empty")
    if any(not isinstance(item, RecoveryMarker) for item in source + restored):
        raise RecoveryMeasurementError("all marker evidence must use RecoveryMarker")

    source_by_id: dict[str, RecoveryMarker] = {}
    source_sequences: set[int] = set()
    previous: RecoveryMarker | None = None
    for marker in sorted(source, key=lambda item: item.sequence):
        if marker.marker_id in source_by_id or marker.sequence in source_sequences:
            raise RecoveryMeasurementError("source marker IDs and sequences must be unique")
        if previous is not None and (
            marker.revision <= previous.revision
            or _utc(marker.acknowledged_at, "marker acknowledged_at")
            < _utc(previous.acknowledged_at, "marker acknowledged_at")
        ):
            raise RecoveryMeasurementError("source marker revisions and timestamps must increase with sequence")
        source_by_id[marker.marker_id] = marker
        source_sequences.add(marker.sequence)
        previous = marker

    restored_by_id: dict[str, RecoveryMarker] = {}
    restored_sequences: set[int] = set()
    previous = None
    for marker in sorted(restored, key=lambda item: item.sequence):
        if marker.marker_id in restored_by_id or marker.sequence in restored_sequences:
            raise RecoveryMeasurementError("restored marker IDs and sequences must be unique")
        if previous is not None and (
            marker.revision <= previous.revision
            or _utc(marker.acknowledged_at, "marker acknowledged_at")
            < _utc(previous.acknowledged_at, "marker acknowledged_at")
        ):
            raise RecoveryMeasurementError("restored marker revisions and timestamps must increase with sequence")
        source_match = source_by_id.get(marker.marker_id)
        if source_match is None or (
            marker.sequence != source_match.sequence
            or marker.key != source_match.key
            or marker.value != source_match.value
            or marker.revision != source_match.revision
            or _utc(marker.acknowledged_at, "marker acknowledged_at")
            != _utc(source_match.acknowledged_at, "marker acknowledged_at")
        ):
            raise RecoveryMeasurementError("restored marker does not exactly match source evidence")
        if marker.revision > snapshot_revision:
            raise RecoveryMeasurementError("restored marker revision is newer than the snapshot")
        restored_by_id[marker.marker_id] = marker
        restored_sequences.add(marker.sequence)
        previous = marker

    expected_restored = {
        marker.marker_id for marker in source if marker.revision <= snapshot_revision
    }
    if set(restored_by_id) != expected_restored:
        raise RecoveryMeasurementError("restored marker set does not match the snapshot revision boundary")
    if not expected_restored:
        raise RecoveryMeasurementError("snapshot contains no supplied transaction markers")

    source_latest = max(source, key=lambda item: item.revision)
    restored_latest = max(restored, key=lambda item: item.revision)
    rpo_seconds = (
        _utc(source_latest.acknowledged_at, "source marker acknowledged_at")
        - _utc(restored_latest.acknowledged_at, "restored marker acknowledged_at")
    ).total_seconds()
    if rpo_seconds < 0:
        raise RecoveryMeasurementError("restored recovery point is newer than source evidence")

    return RecoveryReport(
        snapshot_revision=snapshot_revision,
        snapshot_size_bytes=snapshot_size_bytes,
        markers_written=len(source),
        markers_restored=len(restored),
        source_latest_marker_id=source_latest.marker_id,
        source_latest_revision=source_latest.revision,
        restored_latest_marker_id=restored_latest.marker_id,
        restored_latest_revision=restored_latest.revision,
        rpo_ms=round(rpo_seconds * 1000),
        rto_ms=round(rto_seconds * 1000),
        restore_started_at=started,
        restore_completed_at=completed,
    )
