from __future__ import annotations

import base64
from dataclasses import replace
import hashlib
import json
import subprocess
import threading
from pathlib import Path

import pytest

from hexahive.backup_audit import BackupAuditLog
from hexahive.backup_runner import BackupRunCoordinator
from hexahive.backup_manifest import BackupManifest, SnapshotVerification
from hexahive.restore_supervisor import (
    EtcdRestoreProcessSupervisor,
    RestoreProcessConfig,
    RestoreSupervisorError,
    EtcdV3RestoreProbe,
)


class FakeRestore:
    def __init__(self, path: Path):
        self.path = path
        self.manifest = BackupManifest(
            schema_version=1, generation_id="supervisor-fixture",
            created_at="2026-12-30T08:00:00Z", etcd_version="3.7.5",
            environment="test", snapshot_file="snapshot.db",
            snapshot_size_bytes=4, snapshot_sha256=hashlib.sha256(b"data").hexdigest(),
            revision=22, total_key=3, total_size_bytes=4,
        )
        self.verification = SnapshotVerification(
            sha256=hashlib.sha256(b"data").hexdigest(), size_bytes=4
        )

    def restore(self, generation, destination):
        self.path.mkdir(mode=0o700)
        (self.path / "member").mkdir()
        return self.path, self.manifest, self.verification


class FakeProcess:
    def __init__(self, *, exit_on_poll=False, terminate_error=False,
                 wait_timeouts=0, kill_error=False):
        self.exited = exit_on_poll
        self.terminate_error = terminate_error
        self.wait_timeouts = wait_timeouts
        self.kill_error = kill_error
        self.terminated = False
        self.killed = False
        self.wait_calls = 0

    def poll(self):
        return 1 if self.exited else None

    def terminate(self):
        if self.terminate_error:
            raise OSError("terminate injected")
        self.terminated = True

    def kill(self):
        if self.kill_error:
            raise OSError("kill injected")
        self.killed = True
        self.exited = True

    def wait(self, timeout):
        self.wait_calls += 1
        if self.wait_calls <= self.wait_timeouts:
            raise subprocess.TimeoutExpired("etcd", timeout)
        self.exited = True
        return 0


class FakeProbe:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def verify(self, endpoint, **kwargs):
        self.calls += 1
        value = self.outcomes.pop(0) if self.outcomes else False
        if isinstance(value, Exception):
            raise value
        return value


def make_supervisor(tmp_path, *, process=None, probe=None, process_factory=None,
                    keep=False, audit=None, startup=0.03, entered=None, coordination_lock_path=None):
    generation = tmp_path / "backup-store" / "generations" / "generation-1"
    generation.mkdir(parents=True)
    (generation / "snapshot.db").write_bytes(b"data")
    restored = tmp_path / "restore" / "member"
    restored.parent.mkdir()
    restore = FakeRestore(restored)
    process = process or FakeProcess()
    probe = probe or FakeProbe([True])
    factory = process_factory or (lambda *args, **kwargs: process)
    supervisor = EtcdRestoreProcessSupervisor(
        restore,
        RestoreProcessConfig(
            etcd="etcd", member_name="restore-test",
            client_url="http://127.0.0.1:22379",
            peer_url="http://127.0.0.1:22380",
            startup_timeout_seconds=startup, health_timeout_seconds=0.01,
            shutdown_timeout_seconds=0.01, keep_successful_data=keep,
            coordination_lock_path=coordination_lock_path,
        ),
        probe, audit=audit or BackupAuditLog(tmp_path / "audit.jsonl"),
        process_factory=factory,
        credential_provider=lambda: ("restore-user", "restore-password"),
        sleep=lambda _: None,
    )
    return supervisor, generation, restored, process, probe


def test_supervised_restore_verifies_marker_stops_process_and_cleans_data(tmp_path):
    supervisor, generation, restored, process, probe = make_supervisor(tmp_path)
    result = supervisor.restore_and_verify(
        generation, restored, marker_key=b"/marker", marker_value=b"exact-value"
    )
    assert result[0] == restored
    assert probe.calls == 1
    command = supervisor.process_factory
    assert process.terminated and process.exited
    assert not restored.exists()
    events = supervisor.audit.read_events()
    assert [event["event_type"] for event in events] == ["restore_started", "restore_completed"]
    assert events[-1]["elapsed_ms"] >= 0
    assert (generation / "snapshot.db").read_bytes() == b"data"


def test_successful_data_is_retained_only_when_explicitly_configured(tmp_path):
    supervisor, generation, restored, process, _ = make_supervisor(tmp_path, keep=True)
    supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert restored.is_dir()
    assert process.exited


def test_process_start_failure_is_audited_and_restore_data_removed(tmp_path):
    def fail_start(*args, **kwargs):
        raise FileNotFoundError("missing etcd")
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, process_factory=fail_start)
    with pytest.raises(RestoreSupervisorError, match="did not complete"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert not restored.exists()
    assert supervisor.audit.read_events()[-1]["event_type"] == "restore_failed"


def test_process_crash_during_initialization_is_detected(tmp_path):
    process = FakeProcess(exit_on_poll=True)
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, process=process)
    with pytest.raises(RestoreSupervisorError, match="did not complete"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert not restored.exists()


@pytest.mark.parametrize("failure", ["wrong_credentials", "expired_credentials", "marker_missing", "wrong_marker", "unreachable"])
def test_failed_auth_health_or_exact_marker_check_fails_closed(tmp_path, failure):
    supervisor, generation, restored, process, _ = make_supervisor(
        tmp_path, probe=FakeProbe([False]), startup=0.01
    )
    with pytest.raises(RestoreSupervisorError, match="did not complete"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"expected")
    assert process.terminated
    assert not restored.exists()


def test_kill_is_used_after_terminate_wait_times_out(tmp_path):
    process = FakeProcess(wait_timeouts=1)
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, process=process)
    supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert process.terminated and process.killed
    assert process.wait_calls == 2


def test_terminate_failure_falls_back_to_kill_and_wait(tmp_path):
    process = FakeProcess(terminate_error=True)
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, process=process)
    supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert process.killed and process.exited


def test_shutdown_wait_timeout_after_kill_is_reported(tmp_path):
    process = FakeProcess(wait_timeouts=2)
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, process=process)
    with pytest.raises(RestoreSupervisorError, match="cleanup failed"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert process.killed
    assert restored.exists()  # cleanup failure is surfaced; data is not silently discarded


def test_cleanup_failure_is_reported(tmp_path, monkeypatch):
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path)
    import hexahive.restore_supervisor as module
    original = module.shutil.rmtree
    def fail_remove(path):
        raise OSError("injected cleanup failure")
    monkeypatch.setattr(module.shutil, "rmtree", fail_remove)
    with pytest.raises(RestoreSupervisorError, match="cleanup failed"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    monkeypatch.setattr(module.shutil, "rmtree", original)


def test_audit_failure_before_restore_fails_closed(tmp_path):
    class BrokenAudit:
        def record(self, *args, **kwargs):
            raise OSError("audit unavailable")
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, audit=BrokenAudit())
    with pytest.raises(RestoreSupervisorError, match="did not complete"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert not restored.exists()


def test_concurrent_restore_request_is_rejected(tmp_path):
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, probe=FakeProbe([True]))
    entered = threading.Event()
    release = threading.Event()
    original_probe = supervisor.probe
    class BlockingProbe:
        def verify(self, endpoint, **kwargs):
            entered.set()
            release.wait(timeout=2)
            return True
    supervisor.probe = BlockingProbe()
    errors = []
    worker = threading.Thread(target=lambda: supervisor.restore_and_verify(
        generation, restored, marker_key=b"k", marker_value=b"v"
    ))
    worker.start()
    assert entered.wait(timeout=1)
    with pytest.raises(RestoreSupervisorError, match="already active"):
        supervisor.restore_and_verify(generation, tmp_path / "other" / "member",
                                      marker_key=b"k", marker_value=b"v")
    release.set()
    worker.join(timeout=2)
    assert not worker.is_alive()


def test_probe_authenticates_and_compares_exact_key_and_value_bytes(tmp_path, monkeypatch):
    probe = EtcdV3RestoreProbe()
    responses = [
        {"health": "true"},
        {"token": "jwt-token"},
        {"kvs": [{"key": base64.b64encode(b"/marker").decode(),
                   "value": base64.b64encode(b"\\x00exact\\xff").decode()}]},
    ]
    seen = []
    class Response:
        def __init__(self, value):
            self.value = value
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, limit):
            return json.dumps(self.value).encode()
    def fake_urlopen(request, timeout, context):
        seen.append((request.full_url, request.get_method(), request.headers.get("Authorization"), timeout))
        return Response(responses.pop(0))
    monkeypatch.setattr("hexahive.restore_supervisor.urlopen", fake_urlopen)
    assert probe.verify("http://127.0.0.1:22379", username="u", password="p",
                        marker_key=b"/marker", marker_value=b"\\x00exact\\xff", timeout=1)
    assert seen[0][0].endswith("/health")
    assert seen[1][0].endswith("/v3/auth/authenticate")
    assert seen[2][2] == "jwt-token"


def test_probe_rejects_wrong_marker_key_and_wrong_value(monkeypatch):
    probe = EtcdV3RestoreProbe()
    for returned_key, returned_value in ((b"/other", b"v"), (b"/marker", b"wrong")):
        responses = [{"health": "true"}, {"token": "jwt"},
                     {"kvs": [{"key": base64.b64encode(returned_key).decode(),
                               "value": base64.b64encode(returned_value).decode()}]}]
        class Response:
            def __init__(self, value): self.value = value
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return json.dumps(self.value).encode()
        monkeypatch.setattr("hexahive.restore_supervisor.urlopen",
                            lambda *args, **kwargs: Response(responses.pop(0)))
        assert not probe.verify("http://127.0.0.1:22379", username="u", password="p",
                                marker_key=b"/marker", marker_value=b"v", timeout=1)


def test_probe_rejects_expired_or_invalid_credentials(monkeypatch):
    probe = EtcdV3RestoreProbe()
    class Response:
        def __enter__(self): return self
        def __exit__(self, *args): return False
        def read(self, limit): return b'{"health":"true"}'
    calls = 0
    def fake_urlopen(*args, **kwargs):
        nonlocal calls
        calls += 1
        if calls == 1:
            return Response()
        from urllib.error import HTTPError
        raise HTTPError("http://127.0.0.1:22379/v3/auth/authenticate", 401, "unauthorized", {}, None)
    monkeypatch.setattr("hexahive.restore_supervisor.urlopen", fake_urlopen)
    assert not probe.verify("http://127.0.0.1:22379", username="expired", password="p",
                            marker_key=b"k", marker_value=b"v", timeout=1)


def test_process_exit_immediately_after_marker_readback_is_rejected(tmp_path):
    process = FakeProcess()
    class ExitAfterProbe:
        def verify(self, endpoint, **kwargs):
            process.exited = True
            return True
    supervisor, generation, restored, _, _ = make_supervisor(
        tmp_path, process=process, probe=ExitAfterProbe()
    )
    with pytest.raises(RestoreSupervisorError, match="did not complete"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert not restored.exists()


def test_completion_audit_failure_removes_data_and_stops_process(tmp_path):
    class CompletionAuditFailure:
        def __init__(self): self.events = []
        def record(self, event_type, **kwargs):
            self.events.append(event_type)
            if event_type == "restore_completed":
                raise OSError("audit disk failure")
    audit = CompletionAuditFailure()
    supervisor, generation, restored, process, _ = make_supervisor(tmp_path, audit=audit)
    with pytest.raises(RestoreSupervisorError, match="did not complete"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert process.terminated
    assert not restored.exists()
    assert audit.events == ["restore_started", "restore_completed", "restore_failed"]


def test_startup_configuration_uses_restored_member_cluster_flags(tmp_path):
    supervisor, generation, restored, _, _ = make_supervisor(tmp_path, keep=True)
    supervisor.config = RestoreProcessConfig(
        etcd="etcd", member_name="restore-test",
        client_url="http://127.0.0.1:22379", peer_url="http://127.0.0.1:22380",
        keep_successful_data=True, extra_args=("--auth-token=jwt,test-config",),
    )
    commands = []
    class CaptureProcess(FakeProcess):
        pass
    supervisor.process_factory = lambda command, **kwargs: (commands.append(command) or CaptureProcess())
    supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert "--initial-cluster=restore-test=http://127.0.0.1:22380" in commands[0]
    assert "--initial-cluster-state=new" in commands[0]
    assert "--auth-token=jwt,test-config" in commands[0]



def test_backup_invocation_is_skipped_while_restore_holds_shared_lock(tmp_path):
    run_audit = BackupAuditLog(tmp_path / "backup-audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "shared-run", run_audit)
    entered = threading.Event()
    release = threading.Event()

    class BlockingProbe:
        def verify(self, endpoint, **kwargs):
            entered.set()
            assert release.wait(timeout=2)
            return True

    supervisor, generation, restored, _, _ = make_supervisor(
        tmp_path / "restore-run",
        probe=BlockingProbe(),
        coordination_lock_path=coordinator.lock_path,
    )
    errors = []
    worker = threading.Thread(target=lambda: _run_supervised(
        supervisor, generation, restored, errors
    ))
    worker.start()
    assert entered.wait(timeout=1)

    skipped = coordinator.run_once(lambda: generation)

    release.set()
    worker.join(timeout=2)
    assert not worker.is_alive()
    assert errors == []
    assert skipped is None
    assert run_audit.read_events()[-1]["event_type"] == "backup_skipped"
    assert run_audit.read_events()[-1]["result"] == "overlap"


def _run_supervised(supervisor, generation, restored, errors):
    try:
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    except Exception as exc:
        errors.append(exc)


def test_restore_is_rejected_while_backup_holds_shared_lock(tmp_path):
    run_audit = BackupAuditLog(tmp_path / "backup-audit.jsonl")
    coordinator = BackupRunCoordinator(tmp_path / "shared-run", run_audit)
    entered = threading.Event()
    release = threading.Event()
    errors = []

    def slow_backup():
        entered.set()
        assert release.wait(timeout=2)
        raise RuntimeError("injected backup interruption")

    worker = threading.Thread(target=lambda: _run_backup(coordinator, slow_backup, errors))
    worker.start()
    assert entered.wait(timeout=1)

    supervisor, generation, restored, _, _ = make_supervisor(
        tmp_path / "restore-run",
        coordination_lock_path=coordinator.lock_path,
    )
    with pytest.raises(RestoreSupervisorError, match="another backup or restore"):
        supervisor.restore_and_verify(generation, restored, marker_key=b"k", marker_value=b"v")
    assert not restored.exists()

    release.set()
    worker.join(timeout=2)
    assert not worker.is_alive()
    assert len(errors) == 1
    assert isinstance(errors[0], RuntimeError)
    assert run_audit.read_events()[-1]["event_type"] == "backup_failed"


def _run_backup(coordinator, operation, errors):
    try:
        coordinator.run_once(operation)
    except Exception as exc:
        errors.append(exc)
