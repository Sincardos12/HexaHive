"""Compatibility tests for the retired synthetic off-host probe CLI."""

from hexahive import offhost_etcd_probe, offhost_probe


def test_legacy_offhost_probe_cli_delegates_to_real_etcd_probe():
    assert offhost_probe.main is offhost_etcd_probe.main
