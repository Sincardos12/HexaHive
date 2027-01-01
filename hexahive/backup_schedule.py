"""Deterministic one-shot backup interval scheduling."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone


class BackupScheduleError(ValueError):
    """Raised for invalid schedule values or timestamps."""


@dataclass(frozen=True)
class BackupSchedule:
    """Pure interval policy; an external scheduler invokes one run at a time."""

    interval_seconds: int

    def __post_init__(self) -> None:
        if (
            isinstance(self.interval_seconds, bool)
            or not isinstance(self.interval_seconds, int)
            or self.interval_seconds < 1
        ):
            raise BackupScheduleError("interval_seconds must be a positive integer")

    @staticmethod
    def _utc(value: datetime, name: str) -> datetime:
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise BackupScheduleError(f"{name} must be timezone-aware")
        return value.astimezone(timezone.utc)

    def next_due(
        self,
        *,
        now: datetime,
        last_success_at: datetime | None,
    ) -> datetime:
        current = self._utc(now, "now")
        if last_success_at is None:
            return current
        previous = self._utc(last_success_at, "last_success_at")
        return previous + timedelta(seconds=self.interval_seconds)

    def is_due(
        self,
        *,
        now: datetime,
        last_success_at: datetime | None,
    ) -> bool:
        current = self._utc(now, "now")
        return current >= self.next_due(now=current, last_success_at=last_success_at)
