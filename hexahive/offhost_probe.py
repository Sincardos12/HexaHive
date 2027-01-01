"""Compatibility CLI alias for the real etcd off-host recovery probe.

The former JSON-payload integrity fixture is intentionally retired: it was not
an etcd database and must never be treated as evidence of etcd recovery.
"""
from __future__ import annotations

from .offhost_etcd_probe import main


if __name__ == "__main__":
    raise SystemExit(main())
