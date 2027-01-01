# Real etcd 3.7.5 off-host recovery implementation

## Verified starting point

- Baseline commit: `c09322f3f3fac52d110b4f618ecb800fa1659822`.
- Standard CI at baseline: 353 passed, 3 skipped, 1 warning.
- The current `hexahive.offhost_probe` writes JSON payload bytes to `snapshot.db`; it is an object-store transfer probe, not an etcd database backup.
- `.github/workflows/offhost-recovery-pilot.yml` already separates publication and restore into two `ubuntu-24.04` jobs and transfers only recovery metadata as an artifact.
- External S3 configuration is not yet available. The manual workflow must remain gated and must not be dispatched until a disposable external test bucket and credentials are configured.

## Existing reusable components and integration constraints

- `EtcdSnapshotBackup` captures a real snapshot with `etcdctl snapshot save`, validates it with `etcdutl snapshot status`, and publishes it through `BackupGenerationStore`.
- Its current configuration requires an HTTPS endpoint and CA/client certificate/client key files. The credential provider supplies an etcd username/password.
- `RemoteBackupRepository` publishes immutable generation objects and restores a generation into a fresh `BackupGenerationStore`. Its S3 adapter requires HTTPS and supports conditional object creation.
- `EtcdSnapshotRestore` verifies the manifest and snapshot before invoking `etcdutl snapshot restore`.
- `EtcdRestoreProcessSupervisor` starts the restored etcd process, waits for health, performs JWT authentication and exact v3 KV marker read-back through `EtcdV3RestoreProbe`, and stops/cleans up the process.
- The existing restore supervisor starts a loopback HTTP etcd listener. The backup capture adapter uses TLS/mTLS. The pilot must deliberately configure these as separate phases; do not assume the restore process inherits the source listener's TLS settings.
- The existing `scripts/run_etcd_compatibility_pilot.sh` demonstrates a disposable etcd v3.7.5 container, generated test certificates, and an mTLS nginx gateway. Reuse its proven setup where appropriate rather than inventing a second certificate model.
- `BackupAuditLog` supports backup/restore lifecycle and recovery-measurement events. Its current evidence is local append-only JSONL, not remotely tamper-proof evidence.

## Required implementation sequence

1. Add a dedicated real-etcd integration driver that starts a disposable etcd 3.7.5 source, configures authentication, writes a unique binary marker, and records the source revision/time.
2. Use `EtcdSnapshotBackup` with the source's HTTPS/mTLS endpoint and test credentials to create and locally verify the real snapshot and manifest.
3. Publish that generation through `RemoteBackupRepository`; verify remote object metadata and read-back SHA-256 without mutating existing generation objects.
4. Emit only non-secret generation metadata, expected digest/size/revision, marker bytes encoded for transport, and a hashed runner identity in the GitHub artifact.
5. On the independent restore runner, validate artifact metadata, download only from external S3, and restore into a new local generation store.
6. Use `EtcdSnapshotRestore` and `EtcdRestoreProcessSupervisor` with `EtcdV3RestoreProbe` to validate health, JWT authentication, and exact marker bytes. Ensure the restored etcd is stopped and temporary data is cleaned even on failure.
7. Re-read remote object metadata and compare immutable object identity/size/digest evidence before reporting success.
8. Record measured durations and defensible RPO/RTO. Do not infer RPO from a single marker or wall-clock estimates; define source marker inventory and snapshot revision boundary first.
9. Add isolated failure-injection tests for invalid/expired credentials, wrong credentials, interrupted download, corrupt snapshot/manifest, etcd start failure, initialization crash, health timeout, missing/wrong marker, cleanup/process termination, audit failure, and remote mutation.
10. Update the master checklist only after tests prove the corresponding behavior.

## Safety and evidence gates

- No production credentials, paid cloud services, or external bucket provisioning without explicit approval.
- Never put credentials, snapshot bytes, or private keys in the GitHub artifact.
- Never overwrite a remote generation; generation IDs and object publication must remain immutable.
- Do not claim independent etcd recovery until the complete workflow has passed with two separately provisioned runners and a real external S3-compatible service.
- Unit tests using an in-memory object store validate local logic only. They are not evidence of S3 durability or cross-runner recovery.
- Record CI run IDs, commit SHAs, full job outcomes, and measured values with every verified checkpoint.

## Current status

The existing off-host workflow remains a synthetic object-store probe. The real-etcd integration is not yet implemented or independently verified. The immediate next code change is the dedicated real-etcd integration driver and its deterministic local tests, followed by workflow wiring.
