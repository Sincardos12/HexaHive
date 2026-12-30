# etcd client compatibility review

Status: one-member compatibility and three-member same-host cluster pilots passed on 2026-12-29; an etcd adapter code prototype now passes live cluster tests. etcd3gw remains an optional pilot dependency, not an application runtime dependency. Independent-host, partition, and production security gates remain pending.
Review date: 2026-12-29.
Server pilot baseline: etcd v3.7.5, subject to patch/security recheck before execution.

The v3.7.5 patch release notes list fixes including an RBAC authorization range bypass and premature expiry of short-TTL leases, alongside other security and operational fixes. This reinforces the requirement to use a current supported patch, enable RBAC explicitly, and test lease behavior rather than relying on a version label alone.

## Candidate A — Python etcd3gw 2.8.0

Evidence:
- etcd's v3.7 integrations list includes `openstack/etcd3gw` as a Python client for the v3 gRPC-gateway API.
- PyPI lists version 2.8.0, released 2026-11-23, with Python >=3.11; this matches the repository's Python 3.11 baseline.
- OpenStack's current documentation describes transaction support and lease creation/refresh.
- The client API documentation exposes CA certificate and client certificate/key parameters.

Advantages:
- Keeps the HexaHive coordinator implementation in Python.
- Uses the etcd v3 gateway API and has documented transaction and lease helpers.
- Avoids introducing a separate Go service and an additional internal RPC boundary.

Unverified / blocking:
- Confirm that v2.8.0 supports the exact compare/then transaction body required for leader-fenced append, including comparisons on leader value/mod_revision and a command-id uniqueness key.
- The client accepts a preconfigured requests.Session, so an Authorization token can be attached by the caller. The library does not expose a documented built-in etcd username/password token lifecycle in the constructor; the pilot obtains an auth token through /v3/auth/authenticate and injects it into the session. Token refresh/expiry and safe client replacement remain an application responsibility.
- Confirm client mTLS behavior, CA verification, certificate rotation, timeouts, retries, and response parsing against etcd v3.7.5. The v3 gRPC-gateway rejects a client certificate with a non-empty Common Name because CN-based identity cannot be propagated through the gateway. Native etcd client-cert-auth also caused the gateway's internal gRPC connection to fail TLS in the pilot. The isolated test therefore terminates external mTLS at a loopback-only Nginx reverse proxy, while etcd's client listener remains bound to loopback HTTP; etcd peer-to-peer TLS is separately enabled. Production must choose and test a supported native gRPC/mTLS path or a hardened sidecar/proxy boundary; do not assume the CI topology is a production deployment.
- Confirm lease refresh behavior under long-running process, HTTP gateway disconnect, server failover, and quorum loss. A one-shot refresh loop is acceptable only if loss of confirmed renewal immediately stops protected work.
- PyPI currently reports no trusted-publishing provenance for the 2.8.0 wheel/sdist. The isolated pilot pins the exact version but does not yet vendor or hash-lock all transitive dependencies. Review package provenance, source hash, OpenStack maintenance, and the complete dependency graph before any runtime adoption.
- Do not use watch delivery as the source of truth; recover with linearizable range reads and durable revisions.

## Candidate B — official Go clientv3 v3.7.5

Evidence:
- etcd identifies `go.etcd.io/etcd/client/v3` as its officially maintained v3 client.
- The official client exposes transaction and lease keepalive APIs.

Advantages:
- Closest alignment with etcd's own supported client semantics.
- Native gRPC and lease keepalive stream.
- Lower uncertainty around API version matching.

Costs:
- Introduces a Go component into a Python repository.
- Requires a narrow, authenticated internal RPC boundary or a separately deployed adapter process.
- Adds another component to package, test, deploy, monitor, and secure.

## Decision and next gate

1. Run a small, isolated compatibility spike with etcd3gw 2.8.0 first. Do not add it to production dependencies yet.
2. The spike must demonstrate: v3.7.5 compatibility; atomic compare-and-append; lease grant/refresh/expiry; RBAC-denied requests; client and peer mTLS; timeout-after-commit idempotent retry; and fail-closed behavior on quorum loss.
3. If any security-critical capability is missing or ambiguous, use the official Go clientv3 in a thin adapter rather than writing custom authentication or lease-stream code.
4. No cloud resources, paid services, or production deployment are authorized by this review.

## References

- etcd v3.7 integrations: https://etcd.io/docs/v3.7/integrations/
- etcd3gw 2.8.0 package metadata: https://pypi.org/project/etcd3gw/2.8.0/
- etcd3gw usage guide: https://docs.openstack.org/etcd3gw/latest/usage.html
- etcd3gw API reference: https://docs.openstack.org/etcd3gw/latest/api/etcd3gw.client.html
- official etcd Go client: https://go.etcd.io/etcd/client/v3
- etcd v3.7 transactions: https://etcd.io/docs/v3.7/learning/api/
- etcd v3.7 API guarantees: https://etcd.io/docs/v3.7/learning/api_guarantees/
- etcd v3.7 transport security: https://etcd.io/docs/v3.7/op-guide/security/
- etcd v3.7 RBAC: https://etcd.io/docs/v3.7/op-guide/authentication/rbac/
- etcd v3.7.5 patch release notes: https://etcd.io/blog/2026/dec-15-patch-release/


## Isolated integration harness — added 2026-12-29

The repository now contains an opt-in GitHub Actions workflow at `.github/workflows/etcd-compatibility.yml`, a disposable one-member etcd v3.7.5 mTLS pilot script, and live tests for:

- client TLS certificate enforcement and CA verification;
- etcd username/password authentication and scoped RBAC authorization;
- atomic transaction compare-and-append, command-create idempotency guard, and stale coordinator compare rejection;
- lease refresh and revoke behavior.

The pilot is isolated from application runtime dependencies: `etcd3gw==2.8.0` is pinned only in `requirements-etcd-pilot.txt`. A preconfigured requests Session carries the mTLS certificate and raw etcd Authorization token. Token lifecycle refresh is not implemented. The isolated GitHub Actions run completed successfully: 4 live integration tests passed against a disposable etcd v3.7.5 one-member cluster. The tests cover mTLS at the edge proxy, RBAC scoping, atomic transaction behavior, stale leader comparison, and lease refresh/revoke. This is a one-member cluster: it does not prove Raft quorum behavior, multi-member failover, partitions, or distributed consensus under loss of a majority.


### Gateway client-certificate identity constraint

The first live mTLS/RBAC run reached the real etcd v3.7.5 gateway and returned this server-side error for a client certificate with CN set: `CommonName of client sending a request against gateway will be ignored and not used as expected`. A follow-up using a no-CN client certificate then failed at the gateway's internal gRPC TLS hop while native `--client-cert-auth` was enabled. The pilot therefore uses Nginx to enforce mTLS at the external edge and proxies to an etcd HTTP listener bound only to loopback. etcd peer TLS remains enabled. The client certificate has no CN; etcd application identity is carried by the raw Authorization token. This is a CI test topology only; production mTLS termination and the internal hop need a separate approved security design.


### etcd3gw transaction wrapper finding

The live pilot initially received a transaction response without a `succeeded` field when using `Etcd3Client.transaction()`. Source review shows that the wrapper passes `data=json.dumps(txn)` to its request helper without explicitly setting JSON content type. The pilot now uses the client's public `post(..., json=txn)` method for `/kv/txn`, which sends an explicit JSON request. This workaround is not yet a production adapter; keep a regression test against the exact pinned client release and reassess on upgrades.


## First live pilot result — 2026-12-29

- etcd compatibility workflow run completed successfully; 4 integration tests passed.
- Standard repository CI also passed: 179 tests passed, 1 optional live integration module skipped because the default test job does not install the optional etcd client.
- The pilot uses etcd3gw 2.8.0 only in an isolated dependency set; no production dependency or adapter was added.
- The pilot is one member only. Next release gate is a three-member cluster with leader stop/election, majority-preserving write, no-quorum fail-closed behavior, restart, and recovery.


### Multi-member authentication finding

The first three-member cluster test reached the cluster and completed the one-member compatibility checks, but direct per-member status requests using the default simple auth token returned `Unauthorized`. etcd's v3.7 authentication design explicitly describes simple tokens as development-only and stateful, while JWT tokens are cryptographically signed and stateless. The cluster pilot now configures the same RS256 JWT key pair on all members so an authenticated request can be routed to any member without relying on per-member simple-token state. This is a test configuration; production key custody, rotation, TTL, and external token lifecycle remain separate security requirements.

Official reference: https://etcd.io/docs/v3.7/learning/design-auth-v3/


## Three-member cluster pilot result — 2026-12-29

The isolated GitHub Actions workflow `etcd three-member cluster pilot` completed successfully with 7 live integration tests passed (the 4 client/RBAC/transaction/lease tests plus 3 cluster tests). The cluster tests verified:

- three distinct etcd members formed one cluster and reported a consistent leader;
- stopping the active leader caused the remaining two-member majority to elect a new leader and accept a committed write;
- restarting the former leader did not overwrite the newer committed state;
- stopping two of three members caused writes to fail closed without a quorum;
- after restoring the stopped members, the cluster converged again and accepted a new committed write.

All three etcd processes ran as separate containers on one GitHub-hosted runner using separate data directories and ports. This is a real multi-process Raft integration test, but not a multi-host deployment: it does not prove behavior under physical host loss, independent network paths, asymmetric partitions, cross-region latency, or independent administrative compromise. Peer TLS and external edge mTLS were enabled in the pilot. JWT authentication used a shared RS256 key pair across all members because etcd documents simple tokens as development-only/stateful and JWT tokens as stateless.

The repository's standard CI also passed: 179 tests passed, 2 optional live integration modules skipped in the default job. The dedicated cluster workflow ran those live tests separately and passed all 7.


## EtcdCoordinationAdapter live integration result — 2026-12-29

The repository now includes `hexahive/etcd_coordination.py`. It implements a persistent epoch key, lease-attached leader key, atomic compare-and-set acquisition, explicit lease renewal, atomic leader-fenced command append, and idempotent retry resolution. The adapter receives an externally configured client; it does not yet manage token refresh, key custody, TLS termination, or background renewal scheduling.

The three-member CI pilot was extended to exercise the adapter through FencedCommandDispatcher and to verify JWT token refresh. The latest live run completed successfully with 13 tests passed, including adapter claim/renew/append, duplicate idempotency, payload conflict, stale-epoch rejection, concurrent claim races, command-journal paging, durable consumer checkpoints, proactive JWT refresh, fail-closed behavior on invalid credentials, and end-to-end membership commit/projection replay. The token-refresh test forces an early refresh using a deliberately short local TTL; it does not wait for or prove server-side token expiration. The standard repository CI completed with 189 tests passed and 2 optional live integration modules skipped in the default job.


## JWT session helper

The optional module `hexahive/etcd_auth.py` now provides `EtcdJWTSession`. It authenticates through the etcd v3 gateway, attaches the raw Authorization token, refreshes before a configured local deadline using monotonic time, and blocks requests if refresh fails. It retries one 401 after re-authentication but does not retry permission-denied responses. The helper keeps credentials only in process memory; production must provide them from an approved secret manager and must test real token expiry/revocation, auth policy changes, and JWT key rotation. It is not added to core application dependencies.


## Command journal replay and checkpoints

The coordination protocol and etcd adapter now expose bounded `read_commands`, `read_checkpoint`, and monotonic `acknowledge_checkpoint` operations. The etcd journal uses each immutable command key's create revision as the event cursor; reads are sorted by create revision and resume using a minimum modification revision. Checkpoints are stored per consumer and group, advance through compare-and-set, and are accepted only for an event revision that exists in that group's command prefix.

`CoordinationCommandConsumer` provides at-least-once processing: it acknowledges each event only after the handler returns successfully. Handlers must be idempotent because a crash after a side effect but before checkpoint acknowledgement can redeliver the event. The live three-member cluster test verifies command replay, checkpoint persistence, and that a second run does not repeat acknowledged events.

The current journal retains command keys indefinitely. A production retention, archive, backup, and bounded-storage policy is still required; etcd is not intended to be treated as an unbounded event archive.


## Membership integration

The live three-member cluster pilot now exercises `MembershipLedger.commit_via_dispatcher` using the etcd-backed dispatcher, local multi-destination fencing barrier, and local SQLite destination stores. It then simulates a crash after the second authoritative command append and verifies that `CoordinationCommandConsumer` replays the journal, completes the membership projection, and advances the durable checkpoint. The latest live run passed 13 tests. This is still a same-host integration: the destination fence stores and membership ledger are local SQLite, not independent remote destinations.



## Network-partition recovery result — 2026-12-29

The three-member etcd v3.7.5 pilot now includes a real Docker-bridge network isolation test. One follower is disconnected from the peer network while its etcd process remains running. The isolated member cannot commit a write without quorum; the connected two-member majority continues to commit and read a write. The isolated member is then reattached using its original static IP address, preserving the peer-name mappings in the disposable test topology.

The corrected live run completed successfully: **14 integration tests passed**. This includes the new minority-isolation, majority-write, and full-cluster recovery case. The first run exposed a recovery failure because Docker could assign a different address on reattachment while the pilot uses fixed peer-name mappings; the harness now explicitly restores the original address. The standard CI run for the same commit also passed: **189 passed, 2 skipped**.

Scope remains limited: all three etcd members run as containers on one GitHub-hosted CI machine and share its physical host and network infrastructure. This is not independent-host fault tolerance, production deployment, or proof of HexaHive application-level distributed consensus. Destination fencing and membership projection still use local SQLite stores in the integration test.


### JWT 401 recovery regression — 2026-12-29

The live JWT session test now also deliberately replaces the cached bearer token with an invalid value. The next etcd request receives HTTP 401; EtcdJWTSession must invalidate the cached token, authenticate again, and retry the original request once. The request succeeded after re-authentication, and the refresh counter advanced exactly once. The three-member live pilot passed all 14 tests with this regression included; standard CI passed 189 tests with 2 optional integration modules skipped.

This validates the client's 401 recovery path, not actual server-side expiry timing, user revocation propagation, signing-key rotation, or auth-policy changes. Those remain explicit release gates.


### Asymmetric egress partition and recovery — 2026-12-29

The three-member etcd v3.7.5 live pilot now includes a one-way egress partition test. A persistent privileged sidecar shares the selected follower's network namespace and applies Linux traffic control with 100% egress packet loss; the sidecar remains alive so the impairment can be removed without requiring network access from the impaired member.

The corrected run completed successfully: **15 live integration tests passed**. During the impairment, the connected two-member majority retained a common leader and committed/read a test value. A write attempted directly against the impaired member did not commit, and the majority could not read that isolated value. After removing the impairment, all three members converged again and a recovery write succeeded.

The standard repository CI for the same commit also passed: **189 passed, 2 skipped** (one existing deprecation warning).

Scope: the three etcd processes are separate containers on one GitHub-hosted runner. This verifies a controlled asymmetric network fault in a same-host Docker environment, not independent-host fault tolerance, cross-region behavior, production mTLS topology, or HexaHive application-level consensus. The impairment helper is test infrastructure only; it is not part of the HexaHive runtime.



### Coordinator lease expiry and stale membership fencing — 2026-12-29

The live three-member etcd v3.7.5 pilot now tests abrupt coordinator loss without an explicit lease revoke. An old coordinator stops renewing its five-second lease; the test waits until the lease-attached leader key expires, acquires the next epoch from a separate adapter instance, and verifies that six concurrent append attempts using the old in-memory leader record are all rejected. Six replacement-coordinator commands are accepted and the authoritative journal contains only those new-epoch commands. The live pilot passed **18 integration tests**; standard CI passed **189 tests, 2 skipped**.

A further live integration test connects this fencing boundary to membership governance. It prepares a READY membership revision and fully installed local destination barrier under the old coordinator, transfers etcd leadership, and then attempts the old coordinator's membership commit while the old barrier still reports ready. The atomic etcd append rejects the stale commit; the local membership projection remains READY and no stale command appears in the journal. A new-epoch health-check command is accepted. After correcting a test invocation to acquire the new leader directly through the adapter, the live pilot passed **19 integration tests in 45.55 seconds** and standard CI passed **189 tests, 2 skipped**.

These are application-adapter integration tests against three etcd containers on one GitHub-hosted CI machine. Destination stores, membership ledger, and barrier remain local SQLite files. This does not establish independent-host fault tolerance, production deployment, or complete distributed HexaHive consensus. Actual JWT expiry/revocation, key rotation, independent destination hosts, and production operations remain open gates.



### Concurrent old-writer race at coordinator takeover — 2026-12-29

The live three-member pilot now releases twelve independent adapter clients simultaneously to append commands under the old coordinator record while the owner revokes the old lease and acquires the next epoch. Each old command must either linearize before revocation or be rejected as stale. The test verifies that every old attempt is accounted for, any accepted old-epoch event has a journal revision before the new-epoch command, and no old coordinator event appears after the new leader's command. The new leader's command is accepted and recorded under the new epoch. The live pilot passed **20 integration tests in 43.96 seconds**; standard CI passed **189 tests, 2 skipped**.

This is a concurrency/ordering test in the same-host three-member etcd CI pilot. It does not measure throughput or prove production-scale availability, independent-host fault tolerance, or end-to-end destination-side distributed transactions.



### etcd-backed destination commit-boundary prototype — 2026-12-29

Added `hexahive/etcd_destination_store.py` with an etcd-backed destination fence and append-only write journal. Each logical destination has its own fence key and write prefix. Epoch installation uses compare-and-set and requires the currently active etcd coordinator in the same transaction. Each destination write atomically compares both the installed destination epoch and the current lease-bound global leader record before appending the write. This closes the stale-writer window during takeover: old coordinator writes are rejected immediately after global leadership changes, even before a particular destination has received the new barrier epoch. New-coordinator writes remain blocked at each destination until that destination has installed the new epoch.

The live three-member cluster test verifies initial fencing, idempotent write retry, command-ID payload conflict, immediate rejection of old-coordinator writes after takeover, fail-closed writes before destination barrier installation, staged installation across two logical destinations, and successful writes only after each destination's barrier is installed. It also verifies stale epoch installation and late old writes are rejected. The live pilot passed **21 integration tests in 45.11 seconds**; standard CI passed **189 tests, 2 skipped**.

Important scope limitation: both logical destination prefixes and the coordinator authority are stored in the same three-member etcd cluster in this CI proof. This validates atomic transaction semantics and the application integration, not independent destination infrastructure, production Hexagon data storage, independent-host fault tolerance, or full HexaHive consensus. The SQLite destination store remains available for local tests; production storage adapters must enforce the same global-leader and destination-epoch checks atomically at their own authoritative commit boundaries.



### Membership barrier with etcd-backed destinations — 2026-12-29

The live pilot now exercises `MultiDestinationFenceBarrier` and `MembershipLedger.commit_via_dispatcher` end to end using two `EtcdDestinationFenceStore` instances. The first coordinator installs both destination epochs, obtains barrier readiness, and commits a membership revision through the etcd command journal. After leadership transfer, the old barrier is not ready for the new leader; old writes and new writes before barrier installation are rejected. The barrier then installs the new epoch at both destinations, becomes ready, and only then are new-epoch writes accepted. The previous epoch is no longer considered ready. The live three-member pilot passed **22 integration tests in 46.11 seconds**; standard CI passed **189 tests, 2 skipped**.

This confirms the orchestration contract against etcd-backed logical destinations, but the barrier's operational journal and membership projection remain local SQLite, while both logical destination keyspaces still reside in the same etcd cluster as the control plane. Independent destination hosts and production storage adapters remain required before production claims.



### Partial etcd destination barrier recovery — 2026-12-29

The live pilot now injects a transient failure at the second etcd-backed destination during epoch installation. The first destination is durably acknowledged; the barrier reports the second as pending and remains not ready. The test reconstructs `MultiDestinationFenceBarrier` from the same journal path to simulate process restart. Recovery skips the already installed destination, retries the pending destination, verifies both live fences, and only then permits a membership revision to become READY and commit through the etcd command journal. The live three-member pilot passed **23 integration tests in 47.86 seconds**; standard CI passed **189 tests, 2 skipped**.

This validates restart recovery of the local barrier journal against etcd-backed logical destinations. The barrier journal and membership ledger still use local SQLite, and the two logical destination keyspaces share the same etcd cluster; independent-host and production storage recovery remain open.



### Bounded etcd destination journal reads — 2026-12-29

The etcd-backed destination store now exposes bounded write-journal pagination using immutable etcd create revisions as cursors. The API validates non-negative cursors and page sizes from 1 to 1000, sorts by create revision, and resumes after the last acknowledged event without loading the entire journal. The live destination integration test reads a two-event history in separate one-record pages and verifies epoch ordering across takeover. The live pilot passed **23 integration tests in 44.64 seconds**; standard CI passed **189 tests, 2 skipped**.



### Concurrent destination write race at takeover — 2026-12-29

A live concurrency test now releases twelve independent etcd destination clients to write under the old epoch while the coordinator lease is revoked and a new epoch is acquired. Every old write must either commit before revocation or fail as stale. The test verifies accepted old write revisions precede the new-epoch write, verifies new writes remain blocked until the destination barrier is installed, and confirms the destination journal contains no old-epoch writes after takeover. The live pilot passed **24 integration tests in 44.53 seconds**; standard CI passed **189 tests, 2 skipped**.


### Stopped follower catch-up after restart — 2026-12-30

The live three-member etcd pilot now stops one follower while the remaining two members retain quorum and commit five distinct application writes. The stopped follower is restarted, the cluster is checked for a consistent three-member leader view, and each committed value is read directly from the restarted follower endpoint. The live pilot passed **25 integration tests in 49.39 seconds**; standard CI passed **189 tests, 2 skipped, 1 warning**.

This verifies etcd member catch-up for this bounded same-host container scenario. It does not validate disk corruption, backup restore, long-term retention, independent-host or cross-region recovery, or HexaHive's application-level transaction replication across separate production storage systems.



### Authenticated etcd snapshot restore and live read-back — 2026-12-30

The three-member etcd v3.7.5 pilot now verifies a complete snapshot round trip. The test writes a unique key/value through the application client, creates a snapshot through the authenticated etcd endpoint, checks snapshot metadata with `etcdutl snapshot status`, and restores the snapshot into an isolated data directory. It then starts a separate etcd process against that restored directory on dedicated loopback client/peer ports, authenticates with the disposable pilot's JWT credentials, and reads the original key directly from the restored instance. The returned value must exactly match the pre-snapshot value.

The initial implementation of the file check failed because the distroless etcd image contains neither a shell `test` utility nor general-purpose cleanup tools. The test was changed to validate the restored data through etcd itself rather than relying on utilities absent from the image. The corrected live pilot completed successfully: **26 integration tests passed in 48.22 seconds**. Standard CI completed successfully with **189 passed, 2 skipped, 1 warning in 7.06 seconds**.

The restored etcd process runs inside the disposable source-member container, uses separate loopback ports, and is removed when the pilot's container cleanup runs. This demonstrates snapshot creation, restore, process startup, authentication, and value read-back in this same-host CI environment. It does not establish a production backup schedule, off-host or off-region backup durability, retention/rotation policy, encryption/key custody for stored backups, restore-time objectives, independent-host disaster recovery, or HexaHive application-level distributed storage recovery. Those remain open release gates.


### Truncated snapshot rejection and source-cluster integrity — 2026-12-30

The live pilot now copies a valid snapshot, truncates a separate copy to half its original size, and verifies that both `etcdutl snapshot status` and `etcdutl snapshot restore` reject it. It then reads the original key/value from the still-running source cluster. The first run exposed a test-only type mismatch: the etcd client returns bytes, while the assertion compared against a string. The assertion now compares against the encoded bytes and reports stdout/stderr when either corruption check unexpectedly succeeds.

The corrected live etcd v3.7.5 pilot passed **26 integration tests in 50.34 seconds**. Standard CI passed **189 tests, 2 skipped, 1 warning in 8.19 seconds**. The host-side truncated copy is scoped to a Python temporary directory. The disposable pilot script's EXIT cleanup removes the etcd containers (including the restored etcd process and its container-local temporary data), Docker bridge network, nginx process, and temporary certificate directory. The negative test confirms the source key/value remains readable; it does not independently prove host-level cleanup after a runner crash or forced termination.

This is a same-host, disposable CI test. It does not validate production backup automation, off-host/off-region durability, retention/rotation, key custody, or independent failure-domain recovery.
