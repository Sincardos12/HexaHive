# Off-host recovery failure-injection matrix

This matrix records existing deterministic failure coverage for the etcd/S3
recovery path. It distinguishes mocked/unit-level injection from live
etcd/MinIO integration. A passing unit test is not evidence that an external
cloud provider or a second runner has been exercised.

## Thirteen required scenarios

| # | Failure scenario | Current test coverage | Injection level / evidence |
|---:|---|---|---|
| 1 | Expired credentials | `tests/test_object_storage.py::test_expired_s3_credentials_fail_closed_without_local_publication`; `tests/test_restore_supervisor.py::test_probe_rejects_expired_or_invalid_credentials` | Simulated S3 `ExpiredToken` response and simulated expired/invalid etcd auth response. |
| 2 | Wrong credentials | `tests/integration/test_s3_backup_store.py::test_minio_remote_backup_readback_and_restore` checks wrong S3 credentials against MinIO; `tests/integration/test_etcd3gw_cluster.py::test_live_snapshot_adapter_rejects_wrong_credentials_without_publication` checks wrong etcd credentials. | Live disposable MinIO S3 API rejection (using an adapter fixture generation) and live etcd 3.7.5 authentication rejection are separate checks. |
| 3 | Interrupted remote download | `tests/test_object_storage.py::test_interrupted_remote_download_removes_partial_file_and_local_generation` | Simulated response stream interruption; verifies stream closure and no local generation publication. |
| 4 | Corrupted snapshot | `tests/test_object_storage.py::test_corrupt_remote_snapshot_is_rejected_without_local_publication`; `tests/integration/test_etcd3gw_cluster.py::test_snapshot_can_be_created_verified_and_restored` | Fake remote-object mutation plus live etcd 3.7.5 truncated-snapshot rejection by `etcdutl`. |
| 5 | Corrupted manifest | `tests/test_object_storage.py::test_remote_manifest_corruption_is_detected_before_snapshot_download` | Simulated remote manifest mutation; snapshot download must not begin. |
| 6 | etcd process start failure | `tests/test_restore_supervisor.py::test_process_start_failure_is_audited_and_restore_data_removed`; live unknown-flag injection inside `test_snapshot_can_be_created_verified_and_restored` | Mocked process-factory failure and live restored-etcd startup failure. |
| 7 | Crash during initialization | `tests/test_restore_supervisor.py::test_process_crash_during_initialization_is_detected` | Deterministic process-exit injection. |
| 8 | Health/authentication timeout | `tests/test_restore_supervisor.py::test_failed_auth_health_or_exact_marker_check_fails_closed` | Simulated unreachable/unhealthy probe and timeout. |
| 9 | Missing marker | `tests/test_restore_supervisor.py::test_failed_auth_health_or_exact_marker_check_fails_closed` | Parameterized missing-marker response. |
| 10 | Wrong marker bytes | `tests/test_restore_supervisor.py::test_probe_rejects_wrong_marker_key_and_wrong_value`; live marker-mismatch injection inside `test_snapshot_can_be_created_verified_and_restored` | Exact-byte comparison, including a live restored-etcd mismatch case. |
| 11 | Process termination and cleanup failure | `tests/test_restore_supervisor.py::test_supervised_restore_verifies_marker_stops_process_and_cleans_data`; `test_kill_is_used_after_terminate_wait_times_out`; `test_terminate_failure_falls_back_to_kill_and_wait`; `test_shutdown_wait_timeout_after_kill_is_reported`; `test_cleanup_failure_is_reported` | Mocked terminate/kill/wait/cleanup fault injections; live recovery also checks that the supervised process exits and its data directory is removed. |
| 12 | Audit registration/write failure | `tests/test_restore_supervisor.py::test_audit_failure_before_restore_fails_closed`; `test_completion_audit_failure_removes_data_and_stops_process`; `tests/test_backup_restore.py::test_restore_fails_closed_when_start_audit_cannot_be_written`; `test_restore_removes_data_if_completion_audit_fails` | Simulated audit-start and audit-completion failures; restore must fail closed. |
| 13 | Remote object mutation | `tests/test_object_storage.py::test_corrupt_remote_snapshot_is_rejected_without_local_publication`; `test_remote_manifest_generation_mismatch_is_rejected`; `test_remote_manifest_corruption_is_detected_before_snapshot_download`; `test_corrupt_remote_readback_prevents_manifest_publication_and_cleans_snapshot` | Simulated immutable-object mutation, generation mismatch, manifest tampering and upload read-back corruption. |

## Verified execution evidence

- Standard CI run `52808520509`, commit `7618b2bbcad5a4aaf881d74fe3c63f575f025583`: **360 passed, 4 skipped, 1 warning**.
- Latest standard CI run `52810088226`, commit `57e062707e4179ec481c81832d64c206843675d1`: **363 passed, 4 skipped, 1 warning**; includes explicit tests that the post-snapshot marker must be absent on restore.
- Disposable MinIO API integration run `52808520568`, same commit: **1 passed**.
- Three-member etcd 3.7.5 + MinIO recovery run `52808520463`, same commit: **30 passed**. It captured real etcd snapshots, uploaded and read them back through MinIO, restored them, and emitted recovery metrics for three payload sizes.
- Local authenticated etcd snapshot/restore pilot run `52806201299`: **5 passed**.

## Explicit limitations

- The expired-token and interrupted-download cases are deterministic S3-client simulations, not expired credentials or a broken network path against a production cloud provider.
- Several process, probe and audit injections use controlled fakes to make rare failures reproducible. Live etcd coverage is separately identified above.
- MinIO is a disposable S3-compatible service on the same runner. It proves S3 API publication/read-back, not independent-runner recovery.
- The independent-runner workflow has been rewritten to use a real etcd 3.7.5 snapshot, but it has not yet been executed. It requires an explicitly configured external HTTPS S3 test bucket and a dedicated CI-only etcd root-password secret. No production credentials are assumed or created.

Do not mark independent recovery complete until both jobs run on separate hosted runners and the restore job verifies the exact marker bytes from the generation fetched only from external S3.
