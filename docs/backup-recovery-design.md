# HexaHive Backup and Recovery Design

Status: local backup/restore prototype with a same-host S3-compatible MinIO pilot; no automated production or independent-host recovery service is implemented.

Last reviewed: 2026-12-30

## 1. Scope and safety boundary

The current etcd pilot proves that an authenticated snapshot can be created, inspected, restored into a separate data directory, started as a separate etcd process, and read back. A truncated snapshot is rejected by both `etcdutl snapshot status` and `etcdutl snapshot restore`, while the source cluster remains readable.

The live etcd and MinIO pilots run disposable services on one GitHub Actions host. The S3-compatible path stores a real snapshot in a separate MinIO service/container and restores it through a fresh local backup store, but it does not cross a host or failure domain. This remains a testable prototype, not a production backup service. It must not automatically provision paid cloud resources or connect to a production bucket.

## 2. Design principles

1. **Fail closed.** A generation is not usable until snapshot inspection, digest verification, and manifest validation all pass.
2. **Never overwrite the source.** Every restore test targets a new, empty, isolated data directory and distinct client/peer ports.
3. **Preserve the last known-good generation.** Retention may prune only after a newer generation has completed and passed all integrity checks. Never prune the only verified generation.
4. **Publish atomically.** Write into a private staging directory on the same filesystem; publish the completed generation with an atomic rename only after the snapshot and manifest are durable.
5. **No secrets in artifacts or logs.** Credentials, bearer tokens, private keys, and passwords must not be written to manifests, audit events, command diagnostics, or backup filenames.
6. **Bound resource use.** Enforce timeouts, file-size checks, disk-space checks where possible, bounded retention, and a single-writer lock.
7. **Auditable operations.** Record backup/restore start, completion/failure, generation ID, snapshot revision, digest, and sanitized error classification.
8. **No unsupported guarantees.** A local filesystem prototype does not prove off-host durability, cross-region recovery, independent failure-domain resilience, or production RPO/RTO.

## 3. Generation format

Each completed generation is a directory with a unique, sortable identifier, for example:

```text
backup-root/
  generations/
    20261230T061600Z-<random-id>/
      snapshot.db
      manifest.json
  staging/
  audit/
```

The manifest is versioned and contains only non-secret metadata:

- schema version and generation ID;
- creation timestamp in UTC;
- etcd version and non-secret cluster/environment label;
- snapshot filename and byte size;
- SHA-256 digest of the exact snapshot bytes;
- `etcdutl snapshot status` fields: revision, totalKey, totalSize, and snapshot hash when supplied;
- verification outcome and tool version.

The manifest must not contain credentials, tokens, private keys, certificate private material, or raw environment dumps. A generation without a valid manifest is incomplete and must never be selected for restore.

## 4. Backup transaction

A backup run should execute these stages:

1. Acquire an exclusive process lock for the configured backup root.
2. Validate the configured root, permissions, free-space policy, and destination filesystem. Reject symlinked or unexpected paths.
3. Create a unique staging directory with owner-only permissions.
4. Invoke the authenticated snapshot adapter with bounded connect/command timeouts. Do not log secret arguments.
5. Verify the snapshot using `etcdutl snapshot status --write-out=json`; reject non-zero exit, malformed JSON, missing required metadata, implausible size, or empty output.
6. Stream the snapshot through SHA-256 and record its exact byte size.
7. Write and fsync the manifest; fsync the snapshot and staging directory.
8. Atomically rename the staging directory into the completed generations directory on the same filesystem.
9. Re-open the published generation and verify manifest schema, file size, digest, and snapshot metadata.
10. Append a success audit event.
11. Apply retention only after the new generation is verified. Retention failures must not invalidate the new generation or delete the previous last-known-good generation.

Any failure before publication leaves no completed generation. The staging directory should be quarantined or removed safely, with a failure audit event. Recovery from a process crash must detect stale staging directories and must not silently promote them.

## 5. Scheduling model

The first implementation should be a one-shot operation with a validated interval setting and a deterministic `next_due` calculation. An external scheduler can invoke it. Do not introduce a permanently running daemon until locking, crash recovery, credential refresh, shutdown, and observability are tested.

The schedule must define timezone behavior (UTC), missed-run behavior (one catch-up run rather than a burst), overlap behavior (skip or fail while another run owns the lock), and maximum runtime. Configuration must be explicit and testable.

## 6. Retention and rotation

Retention is count- and optionally age-based, but deletion is constrained by safety invariants:

- retain at least one verified generation;
- never delete the newest verified generation;
- never delete a generation referenced by an active restore;
- never follow symlinks outside the configured backup root;
- never prune when the newest backup is incomplete or fails verification;
- audit every prune decision and deletion;
- if a prune fails, report it without deleting additional generations blindly.

The local prototype uses a small configurable maximum-generation count. S3-compatible remote publication is implemented as a prototype; independent-host durability, remote object lifecycle policies and retention coordination remain future work.

## 7. Restore transaction

1. Select a completed generation explicitly or by a deterministic newest-verified policy.
2. Validate manifest schema, expected filename, file size, SHA-256 digest, and snapshot metadata before invoking restore.
3. Require a new, empty restore target; reject an existing non-empty path and symlink traversal.
4. Restore to an isolated data directory using explicit member name and peer URLs.
5. Start a separate etcd process on dedicated loopback ports with isolated credentials/configuration.
6. Wait with a bounded deadline for health and authenticated access.
7. Read known sentinel keys and compare exact bytes and expected snapshot revision semantics.
8. Record measured restore duration and the result in the audit log.
9. Stop the isolated process and clean its temporary resources in a `finally`/trap path.

A restore failure must not change the source cluster or a previously completed backup generation.

## 8. Authentication and key custody

The adapter must accept credentials from an injected credential provider rather than storing them in backup configuration. Secrets must not be embedded in manifests or diagnostic output. The implementation must evaluate how etcdctl receives credentials without exposing passwords in process arguments; if the available client interface cannot avoid that exposure, document and contain the limitation in the test harness rather than claiming secure production handling.

Use least-privilege identities where etcd supports them, short-lived credentials where available, restrictive certificate/key file permissions, and explicit restore authorization. Key rotation and recovery-key custody are release gates, not assumptions.

## 9. Audit record

Each event should include a monotonically increasing sequence, UTC timestamp, operation ID, event type, generation ID when known, result, sanitized error code, snapshot revision, digest, and elapsed duration. Never include secret values or full command lines.

The first version may use a local append-only JSONL file with restrictive permissions and fsync. This is operational logging, not tamper-proof evidence. A tamper-evident hash chain and independent remote audit sink require separate key-management and infrastructure design.

## 10. Measurable recovery objectives

- **RPO:** derive the age of the newest acknowledged application write represented by the snapshot compared with the latest acknowledged write at the backup boundary. Test writes must carry a timestamp and etcd revision so the comparison is evidence-based. Do not infer RPO from the scheduled interval alone.
- **RTO:** measure from the start of isolated restore until the restored instance passes health, authenticated access, and exact sentinel read-back. Record the measured duration and environment.

RPO/RTO targets must be chosen from measured runs, not invented in advance. Tests should include a write immediately before snapshot, writes during snapshot, and writes after snapshot, with a documented consistency boundary.

## 11. Failure-injection matrix

The test suite should cover at least:

- truncated, bit-flipped, empty, and missing snapshots;
- malformed or missing manifest fields and digest mismatch;
- interruption during snapshot creation, manifest write, fsync, and atomic publication;
- process crash leaving a stale staging directory;
- insufficient disk space and permission-denied destination;
- wrong credentials, expired credentials, and unavailable etcd endpoint;
- restore to an existing/non-empty target;
- failed restored-process startup and failed authenticated read-back;
- concurrent backup invocations and lock recovery;
- retention failure, including a failed deletion;
- symlink/path traversal attempts;
- audit write failure and sanitized diagnostics.

For every failure, verify the source cluster is still readable, the previous last-known-good generation remains intact, and no partial generation is selectable for restore.

## 12. Incremental implementation plan

| Step | Deliverable | Exit evidence |
|---|---|---|
| 1 | Pure manifest/config validation and streaming SHA-256 verification | Unit tests for valid/invalid schema, missing file, truncation, bit flips, path traversal |
| 2 | Local generation manager with staging, fsync, atomic publication, lock, and crash recovery | Failure-injection tests prove no partial generation is published |
| 3 | Retention/rotation | Tests prove the last known-good generation is never removed |
| 4 | Authenticated etcd snapshot adapter | Live disposable-cluster capture and invalid-credential tests pass; production secret isolation remains a release gate |
| 5 | Isolated restore runner | Live pilot proves source isolation, exact read-back, startup failure cleanup |
| 6 | Audit events and one-shot interval scheduler | Local JSONL audit log, deterministic interval policy, and overlap exclusion are implemented and unit-tested; audit tamper evidence and production scheduler remain open |
| 7 | RPO/RTO measurement | Repeatable write-marker and restore-timing results with environment recorded |
| 8 | Off-host copy, encryption, key custody, and independent failure domains | Separate security review and multi-host recovery evidence |

No production backup daemon, cloud storage, paid infrastructure, automatic off-site transfer, or destructive retention policy should be enabled before these gates pass and receive explicit deployment approval.


## Implementation checkpoint — 2026-12-30

The first two local prototype steps have been implemented and CI-verified:

- `hexahive/backup_manifest.py`: strict version-1 manifest schema, duplicate-key and non-finite JSON rejection, UTC timestamp and safe generation-label validation, validated interval/retention/size policy values, streaming SHA-256 verification, size checks, and rejection of symlinked/non-regular snapshot and manifest files.
- `hexahive/backup_store.py`: local Linux `flock` single-writer lock, private staging directories, owner-only snapshot/manifest file modes, copy-time size/digest checks, fsync, generation verification, atomic same-filesystem publication, and refusal to overwrite an existing generation ID. Stale staging directories are reported but never automatically promoted or deleted.
- `tests/test_backup_manifest.py` and `tests/test_backup_store.py`: schema, malformed JSON, digest, truncation, missing file, symlink, size limit, atomic publication, duplicate generation, cleanup after ordinary failures, concurrent publication, and stale staging detection tests.

The standard CI run for commit `77b2614af84cf59e364a31233cfba9bae39e748d` passed **228 tests, 2 skipped, 1 warning in 7.74 seconds** (run 52694328464).

Limitations: this is a local filesystem prototype for Linux. It does not invoke etcd, create snapshots, schedule runs, apply retention, write audit events, restore data, measure RPO/RTO, or provide off-host durability. Stale staging detection is diagnostic only; crash recovery policy and safe quarantine/cleanup remain unimplemented. The manifest's etcd metadata is supplied by a future adapter and is not yet independently checked against `etcdutl` in the store layer.

The implementation status table is updated as follows:

| Step | Current status |
|---|---|
| 1 — Manifest/config validation and SHA-256 verification | Implemented and unit-tested |
| 2 — Local generation staging, lock, fsync, atomic publication, stale-staging detection | Implemented locally; crash recovery/quarantine is not automatic |
| 3 — Retention/rotation | Audited local retention runs automatically after a verified backup; interrupted-prune recovery remains open |
| 4 — Authenticated etcd snapshot adapter | Implemented and exercised with etcd 3.7.5; production mutual-TLS and secret isolation remain open |
| 5 — Isolated restore runner | Supervised live same-host restore and real failure injections are tested; independent-host recovery remains open |
| 6 — Audit events and one-shot interval scheduler | Implemented locally; recurring daemon and tamper-proof/off-host audit remain open |
| 7 — RPO/RTO measurement | Marker-based measurements recorded across three payload sizes and three same-host CI trials; not production objectives |
| 8 — Off-host copy, encryption, key custody, independent failure domains | Not implemented; next development phase |


### Verified-generation retention prototype — 2026-12-30

`BackupGenerationStore.prune_verified_generations()` now applies the configured retention count to completed local generations. It verifies every generation's manifest and snapshot digest before deleting anything, orders generations by UTC creation timestamp and generation ID, and retains the newest configured count. It aborts without pruning if any generation is corrupt, malformed, symlinked, unexpectedly named, or otherwise unsafe. The configured count is always at least one, so the only verified generation is never removed. Pruning is an explicit operation and is not automatically invoked by `publish()`; orchestration will call it only after a new backup is verified.

Tests cover newest-generation retention, preserving the only verified generation, fail-closed behavior on a corrupt generation or symlink entry, and directory/manifest ID mismatch. Standard CI passed **233 tests, 2 skipped, 1 warning in 9.24 seconds** (run 52694720700).

This remains local Linux filesystem retention. Later implementation adds per-deletion audit events and an optional shared same-host backup/restore lock when the supervisor is configured with the BackupRunCoordinator lock path. Object-store lifecycle/remote replication policies and multi-host leases remain open.


### Authenticated snapshot adapter prototype — 2026-12-30

- Added `hexahive/etcd_snapshot_backup.py` with HTTPS endpoint enforcement, explicit CA/client certificate/key paths, injected credentials, bounded subprocess timeout, snapshot output validation, `etcdutl snapshot status --write-out=json` metadata validation, streaming SHA-256, manifest creation, and publication through `BackupGenerationStore`.
- Credentials are passed to `etcdctl` using its `ETCDCTL_USER` environment setting rather than a command-line argument. The child process receives only `PATH` and `ETCDCTL_USER`; username values containing a colon are rejected.
- Command stdout/stderr are not copied into raised errors because they may contain sensitive diagnostics. Failures before publication leave no completed generation; the existing store refuses generation-ID overwrite.
- Added `tests/test_etcd_snapshot_backup.py` for successful mocked capture/publication, rejected authentication, timeout, missing output, invalid status metadata, duplicate generation protection, minimal child environment, secret absence from command arguments, and strict timeout/credential validation.
- Latest standard CI for commit `07c784f2add4c4fb298121d29f31e631815954e9`: **241 passed, 2 skipped, 1 warning in 9.11 seconds** (run 52698903672).
- The initial three-member regression pilot on commit `7434237bb15984e11b8c4639a82aedc34ad97721` passed 26 integration tests in 48.06 seconds (run 52698683957).
- The live adapter pilot on commit `64485c836be00a0041284dc4cdb4dba503bade7c` passed **28 integration tests in 55.85 seconds** (run 52700148305). It copied the exact etcd 3.7.5 `etcdctl` and `etcdutl` binaries from the pilot container, created a snapshot over a direct TLS gRPC client listener, verified its metadata, published it through `BackupGenerationStore`, and confirmed invalid JWT credentials fail without publishing a generation.
- The pilot's direct snapshot listener uses TLS server authentication plus etcd JWT authentication. It does **not** enforce client-certificate authentication: enabling etcd's global `--client-cert-auth` broke the existing HTTP gateway path, so that flag was removed. The adapter still supports CA/client-certificate/key configuration, but mutual TLS on this pilot listener is not proven.
- **Important limitation:** the live proof is a same-host disposable GitHub Actions cluster. Environment variables are not a production-grade secret-isolation boundary and may be observable to privileged processes.
- The adapter does not schedule backups, emit audit events, restore snapshots, measure RPO/RTO, or provide off-host storage. No production service is implemented.

Current step 4 status: **prototype implemented and unit-tested; live adapter integration and secret-handling review outstanding.**


### Live authenticated snapshot adapter integration — 2026-12-30

- [x] Add a direct TLS gRPC client listener to the disposable etcd cluster while retaining the existing HTTP gateway listener for the etcd3gw integration suite.
- [x] Copy the etcd 3.7.5 `etcdctl` and `etcdutl` binaries from the pilot container to the runner for use by the actual Python adapter.
- [x] Create a live key/value marker and confirm it is readable before snapshot capture.
- [x] Capture a snapshot using JWT credentials supplied through `ETCDCTL_USER` and TLS server verification.
- [x] Inspect snapshot metadata with the real `etcdutl snapshot status --write-out=json` binary.
- [x] Publish through `BackupGenerationStore` and re-verify the generation manifest and SHA-256.
- [x] Reject invalid JWT credentials and assert that neither a completed generation nor staging files remain.
- [x] Live pilot run 52700148305: **28 passed in 55.85 seconds**.
- [x] Standard CI run 52700148298: **241 passed, 2 skipped, 1 warning in 8.60 seconds**.
- [~] TLS server authentication and JWT authentication are tested; client-certificate authentication is not enabled on the pilot listener.
- [~] The credential is passed in the child process environment. This reduces command-line exposure but does not prevent privileged-process inspection; use a production secret provider and stronger process isolation before deployment.
- [ ] Test expired credentials and credential rotation against the live snapshot adapter.
- [ ] Test unavailable endpoint, interrupted snapshot process, missing/partial output, and disk-full conditions against the live adapter.
- [ ] Implement audit records, one-shot configurable scheduling, isolated restore, cleanup, and measured RPO/RTO.


### One-shot interval policy and backup audit prototype — 2026-12-30

- Added `hexahive/backup_schedule.py`: validated positive integer interval, timezone-aware UTC timestamps, deterministic next-due calculation, immediate first run, and a single catch-up eligibility after missed intervals. It is a pure policy object; no daemon or background scheduler is started.
- Added `hexahive/backup_audit.py`: allow-listed JSONL events, restrictive owner-only file permissions, no-follow regular-file open, exclusive append lock, fsync, and validated optional generation/revision/digest/duration fields. Raw exception text and arbitrary user fields are not accepted by the audit API.
- Added `hexahive/backup_runner.py`: one-shot callback runner with a non-blocking process lock, explicit overlap skip, generation verification before success audit, and sanitized exception-class failure codes. It does not yet invoke the etcd adapter automatically; the caller supplies the operation.
- Added `tests/test_backup_schedule_audit.py` for schedule boundaries, missed-run behavior, invalid timestamps/intervals, concurrent audit append, symlink rejection, successful verified run, failure auditing without exception-text leakage, overlap exclusion, and rejection of unverified output.
- Standard CI for commit `815093b7866fd424b74eb1aa83b75c93e5f27d24`: **252 passed, 2 skipped, 1 warning in 6.59 seconds** (run 52700862574).
- Limitations: JSONL is local operational audit, not tamper-evident or remote. The scheduler is one-shot policy only and requires an external scheduler to invoke it. No daemon or recurring scheduler, automatic retention invocation, restore, RPO/RTO, or off-host durability is implemented. A single live one-shot service invocation is verified separately below.


### End-to-end one-shot live backup service — 2026-12-30

- Added `hexahive/backup_service.py` to combine the interval policy, audit-backed last-success state, one-shot run coordinator, and snapshot adapter interface.
- The service reads the latest successful `backup_completed` audit event to determine whether the interval is due. It invokes one backup at most when called; missed intervals do not trigger a burst. The external scheduler/daemon is intentionally not implemented.
- Extended the live etcd pilot to invoke `EtcdBackupService` with the real `EtcdSnapshotBackup`, real etcd 3.7.5 tools, TLS endpoint, JWT credentials, local generation store, and local audit log.
- The live test verifies the published generation's manifest/digest and confirms `backup_started` then `backup_completed` audit events include the generation ID, revision, and SHA-256 digest.
- Live etcd pilot run 52701415333: **28 passed in 51.14 seconds**.
- Standard CI run 52701415369: **254 passed, 2 skipped, 1 warning in 5.58 seconds**.
- Unit tests for interval due/not-due and single catch-up behavior are in `tests/test_backup_service.py`; standard CI on commit `1f459d3fca8fc2dc259804a868784dd1b7e1cbd6` passed **254 tests, 2 skipped, 1 warning in 7.63 seconds** (run 52701259948).
- Limitations: this is a one-shot, same-host test. It does not persist scheduler state outside the local audit log, start a daemon, run on a recurring timer, invoke retention automatically, restore snapshots, or establish production RPO/RTO.


### Isolated snapshot restore adapter — 2026-12-30

- Added `hexahive/backup_restore.py` with `EtcdSnapshotRestore` and validated `SnapshotRestoreConfig`.
- Restore verifies the full generation manifest and snapshot SHA-256 before creating the destination.
- It runs `etcdutl snapshot status --write-out=json` and compares the snapshot revision, key count, and total size with the manifest; when the manifest carries etcd's snapshot hash, that value is checked too.
- The adapter refuses existing non-empty destinations, symlink destinations and symlinked parent components, paths inside/overlapping the backup generation, non-loopback peer URLs, malformed cluster membership, and missing restore parents.
- Restore uses a bounded subprocess timeout and a restricted child environment containing only `PATH`. Failed status inspection, tool launch, timeout, or restore command removes the newly-created partial destination. The source generation is never modified.
- Unit tests cover successful command construction, SHA/manifest corruption, destination safety, metadata mismatch, tool failure, timeout, missing executable, and cleanup.
- Standard CI run 52705126911, commit `a3f76b21011d1f3438e7f627634a458f0aa8916e`: **268 passed, 2 skipped, 1 warning in 7.65 seconds**.
- The live three-member etcd pilot now exercises this adapter: it creates a real snapshot, publishes a local immutable generation, restores it with the copied etcd 3.7.5 `etcdutl` binary to a new host directory, copies that restored directory into the disposable member container, starts a separate etcd process on distinct loopback ports, authenticates with the pilot root account, and reads back the exact marker value.
- Live etcd pilot run 52705600688: **28 passed in 50.48 seconds**. The test subsequently verifies the original source cluster still returns the original marker after the corrupt-snapshot rejection checks.
- Limitations: this is a same-host disposable CI proof. The adapter restores data but does not itself supervise the restored etcd process, authenticate its endpoint, perform application-level marker checks, or manage process cleanup. The integration harness performs the process start/read-back, and the disposable container is removed by pilot cleanup. No independent-host recovery, production RPO/RTO, or production restore service is established.


### Restore audit and negative-path hardening — 2026-12-30

- `EtcdSnapshotRestore` accepts an optional `BackupAuditLog`. When configured, it writes `restore_started` before invoking etcdutl, followed by `restore_completed` with generation ID, snapshot revision, SHA-256, and elapsed milliseconds, or `restore_failed` with a sanitized exception class.
- If the start event cannot be persisted, restore does not start. If the completion event cannot be persisted, the restored directory is removed; a cleanup failure is surfaced explicitly. Partial-directory cleanup errors are no longer silently ignored.
- Added tests for missing snapshot files, malformed manifests, invalid etcdutl status JSON, failure audit events, audit-start fail-closed behavior, completion-audit failure cleanup, and explicit cleanup failure reporting.
- Standard CI run 52705600630: **271 passed, 2 skipped, 1 warning in 7.90 seconds**.
- The live etcd pilot now also checks the restore audit event order and verifies the completion event's generation ID, revision, and digest against the restored manifest.
- Live etcd pilot run 52705126925: **28 passed in 51.55 seconds**.
- Scope boundary: the adapter manages the etcdutl restore subprocess and partial data-directory cleanup. The disposable integration harness starts a second etcd process and its container-level cleanup removes that process at the end of the pilot. A reusable long-running restore-process supervisor and independent-host lifecycle are not implemented.


### Restore path-isolation hardening — 2026-12-30

- Restore now rejects a destination that overlaps the complete backup-store root, not merely the generation directory. It also rejects symlink components in the destination parent path and requires a previously unused destination path.
- Peer URL parsing is strict: valid HTTP loopback host/port only, no credentials, query, or fragment. Every initial-cluster member name and peer URL is validated; invalid ports are rejected.
- etcdutl status hash values are type-checked before optional comparison with the manifest.
- Added tests for backup-store-root overlap, empty pre-existing destinations, symlinked parent components, malformed peer ports, and invalid boolean snapshot hashes.
- Standard CI run 52705600630: **271 passed, 2 skipped, 1 warning in 7.90 seconds**.
- Live etcd pilot run 52705600688: **28 passed in 50.48 seconds**.


### Supervised restore process lifecycle — 2026-12-30

- Added `hexahive/restore_supervisor.py` with `EtcdRestoreProcessSupervisor`, `RestoreProcessConfig`, and the stdlib-based `EtcdV3RestoreProbe`.
- The supervisor owns the end-to-end restore audit lifecycle. Configure the wrapped `EtcdSnapshotRestore` with `audit=None`; the supervisor records `restore_started`, `restore_completed`, or `restore_failed` and includes elapsed milliseconds on terminal events.
- It verifies the backup generation through the existing restore adapter, launches a separate etcd process with dedicated loopback client and peer ports, polls for bounded startup, checks the HTTP health endpoint, authenticates through etcd JWT login, reads the exact requested KV key, and compares decoded value bytes.
- Process shutdown is bounded: terminate then wait; if terminate fails or wait times out, kill then wait. If the process still cannot be confirmed stopped, the supervisor preserves its data directory and reports cleanup failure rather than deleting files underneath a potentially running process.
- Failed restores remove their isolated data directory. Successful data is also removed by default; retention is possible only with the explicit `keep_successful_data=True` setting. The source backup generation is not modified.
- A per-instance non-blocking lock rejects overlapping calls made through the same supervisor object.
- Failure-injection unit tests cover process launch failure, crash during initialization, unreachable/failed probe cases (including mocked authentication/marker failures), bounded health timeout, terminate-to-kill escalation, kill/wait timeout, cleanup failure, audit-start failure, concurrent calls, default cleanup, explicit successful-data retention, and source-generation immutability.
- Standard CI run 52712829841 on commit `b900dd75f18b73a507af73214ac3c1cd7489480a`: **292 passed, 2 skipped, 1 warning in 8.07 seconds**.
- Live etcd 3.7.5 supervisor pilot run 52712829909: **28 passed in 52.91 seconds**. The test restores a real snapshot into a fresh host directory, starts a second etcd 3.7.5 instance in a dedicated Docker container with separately reserved loopback client/peer ports, uses the concrete HTTP health + JWT login + KV-range probe, compares the marker's exact bytes, terminates the managed container, waits for it to stop, removes it, and confirms the temporary restore directory is gone.
- The pilot also checks `restore_started` then `restore_completed`, including generation ID, revision, digest and elapsed milliseconds. It confirms the original snapshot file bytes remain unchanged and the source cluster still returns its original marker after the corrupt-snapshot rejection checks.
- The live pilot uses a Docker-container process wrapper implementing the supervisor's process interface. It proves actual etcd process/container start, authenticated read-back, stop/wait and cleanup on the same GitHub Actions host; it is not an independent-host recovery test.
- The live pilot additionally injects real etcd failures for invalid credentials, a mismatched marker value, and an invalid startup flag. It verifies `restore_failed`, process/container termination, temporary-directory cleanup, and unchanged backup bytes. Other failure paths (including real expired-token behavior and forced terminate/kill failure) remain covered by unit fakes rather than live etcd injection.
- `RestoreProcessConfig.coordination_lock_path` can share the OS lock used by `BackupRunCoordinator`; unit tests prove backup is skipped while restore holds it and restore is rejected while backup holds it. All callers must use the same local lock path.
- Local JSONL audit remains non-tamper-proof and non-remote. This is same-host CI evidence only: no independent-host recovery, production RPO/RTO target, distributed lock, production secret isolation, or production readiness is established.
- Next: test interrupted backup/restore and retention crash boundaries, then design off-host storage, independent recovery environments and stronger secret/key isolation.


### Marker-based RPO/RTO measurement — 2026-12-30

- Added `hexahive/recovery_metrics.py` with immutable `RecoveryMarker` and `RecoveryReport` models plus `measure_recovery`.
- The calculation requires complete source marker evidence, exact restored marker identity/key/value/timestamp/revision matches, strictly increasing source revisions, and a snapshot-revision boundary that includes every marker at or below the snapshot and excludes newer markers. Naive timestamps, inconsistent marker histories, and incomplete evidence fail closed.
- RPO is calculated as the acknowledgement-time difference between the latest source marker and the latest marker actually present in the restored snapshot. RTO is calculated from the supervisor's audited `restore_started` timestamp through its successful `restore_completed` timestamp.
- Added `recovery_measured` to `BackupAuditLog`, with allow-listed RPO/RTO milliseconds, marker counts, marker IDs, snapshot revision, and source/restored marker revisions. No marker payload bytes or credentials are written to the audit event.
- Extended the live etcd 3.7.5 pilot with a marker written before snapshot capture and another acknowledged after capture. The restored instance proves the pre-snapshot marker is present byte-for-byte and the post-snapshot marker is absent; the test then records the measured report in the audit log.
- Standard CI run 52715531380: **312 passed, 2 skipped, 1 warning in 8.76 seconds**; current expanded standard CI run 52719640933: **321 passed, 2 skipped, 1 warning in 8.20 seconds**.
- Four live etcd 3.7.5 pilot runs: 52715663898 (**30 passed, 56.03s**), 52717335749 (**30 passed, 54.11s**), 52718273591 (**30 passed, 70.11s**), and 52719521762 (**30 passed, 58.26s**). Each run restores three marker payload sizes:

| Marker payload | Snapshot bytes | RPO trials | RTO trials |
|---:|---:|---:|---:|
| 16 KiB | 90,144 | 302 / 304 / 302 / 280 ms | 899 / 507 / 1,299 / 459 ms |
| 128 KiB | 262,176 | 307 / 315 / 312 / 270 ms | 896 / 620 / 1,395 / 653 ms |
| 512 KiB | 1,073,184 | 315 / 327 / 326 / 274 ms | 1,416 / 821 / 827 / 1,362 ms |

- Each cycle verifies that the pre-snapshot marker is restored byte-for-byte, the post-snapshot marker is absent, the source snapshot is unchanged, and the original source cluster remains readable. A `recovery_measured` audit event records snapshot size, RPO/RTO, marker counts/IDs, and revisions.
- Four trials per size remain a small same-host CI sample, not statistical guarantees or production SLOs. Observed RPO ranges are 280–304 ms, 270–315 ms and 274–327 ms; observed RTO ranges are 459–1,299 ms, 620–1,395 ms and 821–1,416 ms. RTO variation is material, so no scaling curve or target is inferred. Clock skew, writes throughout capture, interrupted operations, off-host recovery and independent failure domains remain open.
- Next: increase trial count and snapshot sizes within gateway limits, inject writes throughout snapshot capture, retain raw audit evidence, and evaluate variance before proposing any RPO/RTO target.

### Automatic audited backup retention — 2026-12-30

- `BackupGenerationStore.prune_verified_generations` now accepts an audit log and operation ID. It verifies every generation before deleting anything, retains the newest configured count, and records `generation_prune_started` before each deletion, followed by `generation_pruned` after deletion and directory fsync. Deletion failures are recorded as `generation_prune_failed`.
- `EtcdBackupService` automatically discovers the `BackupGenerationStore` exposed by its adapter (or accepts an explicit retention store) and invokes retention only after `BackupRunCoordinator` has verified the newly published generation and recorded `backup_completed`.
- If any generation is corrupt, unsafe, or cannot be verified, pruning aborts without deleting any generation. The service records `generation_prune_aborted` and raises a retention-specific service error; the new backup remains published and its `backup_completed` event remains accurate.
- Unit tests cover audit-before-delete, successful deletion audit, audit-start failure, deletion failure, automatic retention after successive verified backups, and fail-closed behavior when an older generation is corrupt.
- Standard CI run 52716556165: **317 passed, 2 skipped, 1 warning in 8.54 seconds**; after the additional completion-audit and overlap tests, standard CI run 52719640933 reports **321 passed, 2 skipped, 1 warning in 8.20 seconds**.
- Live etcd pilot run 52716556216: **30 passed in 56.85 seconds**; the three-size snapshot/restore matrix remains green. A later live pilot run 52719521762 also passed 30 tests in 58.26 seconds.
- Scope: retention is local to the configured backup store and shares its filesystem lock with publication/pruning. Audit is still local JSONL and not tamper-proof or off-host. If deletion succeeds but completion-audit persistence fails, the pre-delete event remains as evidence of an attempted deletion and the service reports retention failure; deletion cannot be rolled back.


### Shared backup/restore exclusion lock — 2026-12-30

- `RestoreProcessConfig.coordination_lock_path` optionally points to the same lock file used by `BackupRunCoordinator` (normally `coordinator.lock_path`). The supervisor takes a non-blocking OS file lock for the full restore, process verification, shutdown and cleanup lifecycle.
- If restore owns the shared lock, a backup invocation through `BackupRunCoordinator` is skipped and audited as `backup_skipped` with result `overlap`. If backup owns the lock, restore fails closed before it creates a restore directory or starts etcd.
- Tests use independent coordinator/supervisor instances and verify both directions of overlap exclusion. Standard CI run 52717335742: **319 passed, 2 skipped, 1 warning in 8.62 seconds**; the later retention audit test raises the current standard suite to 320 passed.
- Scope: this is a same-host filesystem lock and works only when every backup and restore caller is wired to the same lock path. Direct adapter calls that bypass the coordinator are not covered. It is not a distributed lock for multiple hosts or regions.
- Next: test crash interruption between prune-start audit, deletion, directory fsync and completion audit; then implement off-host storage, independent recovery environments and stronger secret/key isolation.

## 13. S3-compatible remote object-storage prototype — 2026-12-30

- Added `hexahive/object_storage.py` with a provider-neutral `ObjectStore` protocol, an S3-compatible `S3ObjectStore`, and `RemoteBackupRepository`.
- Credentials are supplied by an injected callable and passed only to the SDK client constructor. They are not stored in repository configuration, manifests, object metadata, or audit events. The default SDK dependency is boto3.
- Remote object keys are generation-scoped. Publication uses conditional `PutObject If-None-Match: *` writes: snapshot first, then remote HEAD metadata and full read-back SHA-256 verification, then manifest publication and read-back verification. Existing keys are not overwritten.
- If publication fails after creating the snapshot or manifest, the repository attempts to delete only the objects it created. Cleanup failure is surfaced as a separate error classification. This is conditional create-only protection, not S3 Object Lock/WORM: a principal with delete permissions could remove and replace objects. Production policy must deny deletion/overwrite or enable a separately validated retention/Object Lock configuration.
- Remote restore first checks manifest HEAD size/SHA-256 metadata, downloads and hashes the exact manifest bytes, validates its strict schema and generation ID, checks snapshot HEAD size/SHA-256 metadata against the manifest, downloads and verifies snapshot bytes, then calls the local generation store for a second verified atomic publication. The remote source is not modified.
- The adapter supports optional S3 server-side encryption using `AES256` or `aws:kms`; configured encryption mode and KMS key ID are checked on HEAD. KMS policy, key rotation, key recovery, and MinIO KMS integration have not been independently proven.
- The initial implementation deliberately limits a single snapshot object to 5 GiB because it uses one conditional `PutObject`; multipart conditional publication is not implemented. Larger generations fail configuration validation rather than silently switching to a weaker publication path.
- Unit tests cover injected credentials, immutable conflict handling and concurrent create races, snapshot-before-manifest ordering, upload interruption, partial-object cleanup, remote read-back corruption, remote snapshot corruption, manifest byte/metadata corruption, manifest/generation mismatch, local restore publication, SSE metadata, unsafe key rejection, and symlink/racing-destination download cleanup.
- Standard CI run 52726069603: **343 passed, 3 skipped, 1 warning in 7.32 seconds**. The warning is from the existing GitHub Actions Node.js 20 deprecation notice, not a pytest failure.
- Added a disposable MinIO integration workflow. The MinIO community image is pulled from a GHCR mirror because the former Docker Hub and Quay references failed in CI. The mirror is a third-party distribution, not an upstream-controlled registry. The workflow runs MinIO and the tests on the same GitHub Actions host.
- Live MinIO run 52723679987 passed the integration test in 0.48 seconds. It proves S3 API compatibility, upload/read-back, immutable conflict behavior, restore into a new local directory, real invalid-credential rejection and fail-closed behavior for an unreachable endpoint. All actions run on one GitHub Actions host; this does **not** prove independent-host, cross-region, or off-site failure-domain recovery.
- A later live MinIO run 52725454032 passed in 0.56 seconds and raced two concurrent publishers against the same new generation ID; exactly one publication succeeded and the other received the immutable-object conflict. This verifies the conditional create-only behavior against the running S3-compatible service, not just the unit fake.
- Extended the live etcd 3.7.5 pilot to publish the actual authenticated etcd snapshot to MinIO, download it into a fresh local backup store, and then start the restored etcd process through the supervised restore path. The test compares the exact pre-snapshot transaction marker bytes, confirms the post-snapshot marker is absent, verifies the original local generation remains unchanged, and checks remote backup/restore audit event order.
- Two live end-to-end remote recovery pilot runs: 52724618040 (**30 passed in 61.65s**) and 52725350943 (**30 passed in 58.42s**). Each publishes a real authenticated etcd snapshot to MinIO, restores it into a fresh local backup store, starts a separate etcd process through the supervisor, checks exact marker bytes and verifies the original local generation remains unchanged. Both runs use MinIO and etcd on the same GitHub Actions host; neither is an independent-host recovery proof.
- Two observed remote-recovery measurements per marker payload (each cell lists run 52724618040 / run 52725350943):

| Marker payload | Snapshot bytes | RPO | Remote upload | Download + verify + local publish | End-to-end RTO |
|---:|---:|---:|---:|---:|---:|
| 16 KiB | 102,432 / 90,144 | 299 / 198 ms | 22 / 22 ms | 11 / 8 ms | 1,406 / 878 ms |
| 128 KiB | 274,464 / 262,176 | 306 / 218 ms | 21 / 14 ms | 12 / 7 ms | 704 / 877 ms |
| 512 KiB | 1,085,472 / 1,073,184 | 312 / 211 ms | 29 / 40 ms | 14 / 9 ms | 1,118 / 902 ms |

- End-to-end RTO starts at the remote restore audit event and ends after the separate etcd process passes authenticated exact-byte marker read-back. The measurements include remote download/verification/local publication and supervised etcd startup/read-back. Two same-host observations per payload are only an initial sample, not a statistically valid performance curve or production objective; the base snapshot bytes also differ between runs.
- No production credentials, paid cloud storage, cloud account, or production bucket were used.
- Remaining work: inject a real mid-stream partial upload interruption against MinIO; add multipart upload above 5 GiB; design S3 Object Lock/versioning and least-privilege IAM; test separate-host recovery and remote audit; add interrupted restore/backup and key-management tests.


## 14. Independent-runner external S3 recovery probe — 2026-12-30

- [x] Add `hexahive/offhost_probe.py` to publish an immutable, uniquely named probe generation to a configured external S3 endpoint and verify a fresh local restore on another runner.
- [x] Recovery metadata contains only generation ID, bucket/prefix, snapshot digest/size/revision, timestamp, and base64 marker key/value. Snapshot bytes and credentials are never uploaded as GitHub artifacts.
- [x] Require HTTPS for the external S3 endpoint; reject embedded endpoint credentials and malformed metadata. Credentials are injected through GitHub secrets into the SDK credential provider.
- [x] Record a SHA-256 fingerprint of each runner hostname in the non-secret metadata and fail the restore probe if both jobs report the same host; no raw hostname is persisted.
- [x] Add `.github/workflows/offhost-recovery-pilot.yml` with two sequential `ubuntu-24.04` jobs. The restore job uses its own runner and can retrieve snapshot/manifest only from external S3; only the non-secret metadata artifact crosses the job boundary.
- [x] Require explicit workflow_dispatch confirmation and a pre-provisioned disposable test bucket. No bucket creation, paid infrastructure provisioning, or remote object deletion is performed.
- [x] Unit tests cover publish/restore through an in-memory object-store contract, exact marker bytes, immutable remote objects, metadata tampering, malformed metadata, credential omission and plaintext HTTP rejection.
- [x] Standard CI run 52771960756: **351 passed, 3 skipped, 1 warning in 12.53 seconds**. Run 52772062635 after workflow addition: **351 passed, 3 skipped, 1 warning in 7.88 seconds**. Final runner-fingerprint hardening run 52772410355: **353 passed, 3 skipped, 1 warning in 8.59 seconds**.
- [~] The workflow has not been dispatched against an external S3 endpoint because no endpoint/bucket/credentials are configured in this repository session.
- [~] The first cross-runner probe payload is an integrity marker stored as a synthetic backup generation, not an actual etcd snapshot. This isolates and tests the cross-runner object transfer contract; it does not yet prove independent-runner etcd process recovery.
- [ ] Configure a disposable external HTTPS S3-compatible endpoint, bucket, and least-privilege credentials; run the workflow and retain the actual run IDs and job runner identities.
- [ ] Extend the two-runner workflow from the synthetic marker payload to an authenticated etcd 3.7.5 snapshot, restore supervisor, JWT-authenticated endpoint and byte-exact etcd KV read-back.
- [ ] Add independent-runner RPO/RTO measurements and confirm the remote generation remains unchanged after recovery.
