"""One-shot backup execution with overlap exclusion and audit events."""
from __future__ import annotations

import fcntl
import os
import re
import stat
import time
import uuid
from pathlib import Path
from typing import Callable

from .backup_audit import BackupAuditLog, BackupAuditError
from .backup_manifest import verify_generation
from .backup_store import BackupStoreError


class BackupRunError(RuntimeError):
    """Raised when a backup run cannot acquire or safely use its run lock."""


class BackupRunCoordinator:
    """Run one backup operation at a time; no daemon or background scheduler."""

    def __init__(self, root: str | os.PathLike[str], audit: BackupAuditLog) -> None:
        self.root = Path(root)
        self.audit = audit
        self.lock_path = self.root / ".backup-run.lock"

    def run_once(self, operation: Callable[[], str | os.PathLike[str]]) -> Path | None:
        if not callable(operation):
            raise TypeError("operation must be callable")
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.root.is_symlink() or not self.root.is_dir():
            raise BackupRunError("backup run root must be a real directory")
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.lock_path, flags, 0o600)
        except OSError as exc:
            raise BackupRunError("cannot safely open backup run lock") from exc
        try:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                raise BackupRunError("backup run lock must be a regular file")
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                self.audit.record(
                    "backup_skipped",
                    operation_id=uuid.uuid4().hex,
                    result="overlap",
                    error_code="AlreadyRunning",
                )
                return None

            operation_id = uuid.uuid4().hex
            started = time.monotonic()
            self.audit.record("backup_started", operation_id=operation_id, result="started")
            try:
                generation = Path(operation())
                manifest, verification = verify_generation(generation)
                elapsed = int((time.monotonic() - started) * 1000)
                self.audit.record(
                    "backup_completed",
                    operation_id=operation_id,
                    result="success",
                    generation_id=manifest.generation_id,
                    snapshot_revision=manifest.revision,
                    snapshot_sha256=verification.sha256,
                    elapsed_ms=elapsed,
                )
                return generation
            except Exception as exc:
                elapsed = int((time.monotonic() - started) * 1000)
                error_code = type(exc).__name__
                if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", error_code):
                    error_code = "BackupOperationFailed"
                self.audit.record(
                    "backup_failed",
                    operation_id=operation_id,
                    result="failure",
                    error_code=error_code,
                    elapsed_ms=elapsed,
                )
                raise
        except BackupAuditError:
            raise
        finally:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
            finally:
                os.close(descriptor)
