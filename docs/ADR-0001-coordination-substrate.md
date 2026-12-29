# ADR-0001: Consensus-backed coordinator substrate

- Status: **Provisional recommendation — pilot required before adoption**
- Date: 2026-12-29
- Scope: coordinator leadership metadata and control-plane state only; not transaction consensus for HexaHive.

## Context

HexaHive needs a coordinator authority that can survive process and host failures without allowing two coordinators to commit conflicting control-plane decisions. The current SQLite fence store is a single-host prototype. The adapter interface is in place, but no distributed adapter exists.

A leadership read followed by a write to another system is not atomic. A distributed coordinator therefore needs both (a) a consensus-backed authority for monotonically increasing epochs and (b) enforcement of the fencing token at every authoritative write destination.

## Candidates

### etcd (preferred candidate for a focused coordination control plane)

Advantages:
- Purpose-built distributed key-value control plane with KV, Watch, Lease, Auth, Cluster, and Maintenance APIs.
- Atomic compare/transaction primitives suitable for compare-and-swap updates to coordinator records.
- Lease keep-alives provide liveness detection; they must not be treated as a substitute for fencing tokens.
- Strict serializability and durability are documented for completed KV operations.
- The official release page lists v3.7.5 as the latest stable patch at the 2026-12-29 review; the stable documentation line is v3.7. The release must be rechecked and repinned immediately before the pilot.
- Odd-sized clusters are recommended. A three-member cluster tolerates one member failure; a five-member cluster tolerates two, provided a majority remains available.

Costs/risks:
- Adds a dedicated stateful control-plane cluster, operational ownership, backup/restore, upgrades, monitoring, certificate lifecycle, and security configuration.
- TLS/client certificate authentication and RBAC must be deliberately enabled and configured; do not rely on defaults. Official documentation states transport security and RBAC are not enabled by default.
- etcd documents strict serializability for KV operations and atomic compare/transaction primitives. Watch streams are not linearizable, so they cannot be the recovery authority.
- The etcd project maintains an official Go v3 client. The Python `etcd3gw` client is third-party from the etcd team's perspective but is actively released by OpenStack; version 2.8.0 was published on 2026-11-23. It is a credible Python-first spike candidate, but RBAC token handling and lease-renewal semantics must be verified before selection.
- Quorum loss means writes/coordination cannot safely proceed. HexaHive must fail closed rather than lower quorum or invent a local leader.
- Cross-region placement increases consensus latency; prefer a low-latency failure-domain layout for the control plane.

### Consul (credible alternative)

Advantages:
- Also uses Raft for consistent control-plane state and provides service discovery, health checking, and broader service networking features.
- Official guidance recommends three or five voting servers and spreading them across failure domains.

Costs/risks:
- Broader operational surface than HexaHive currently needs if the only requirement is a small coordination keyspace.
- The same quorum-loss and operational discipline requirements apply.
- If HexaHive later needs service discovery and service-mesh capabilities, Consul deserves a renewed comparison.

### Bespoke embedded Raft

Not recommended for this stage. It would create protocol, membership, snapshot, recovery, security, and operational responsibilities that are better delegated to a mature maintained system. HexaHive should not build its own consensus implementation merely to coordinate coordinators.

## Provisional decision

Use **etcd v3.7.5 as the provisional first pilot version**, not as an approved production dependency. Recheck the latest supported patch and security advisories immediately before the pilot; this is a version candidate, not a production pin. Keep the existing `CoordinationAdapter` boundary vendor-neutral. Do not add a runtime dependency or deploy a cluster until the pilot's security, operational, and failure tests pass and infrastructure costs are approved.

Consul remains the fallback candidate if the platform needs its broader service-discovery capabilities. A bespoke Raft implementation is rejected for now.

## Required fencing protocol (blocking design constraint)

A token issued by etcd does not automatically fence writes to a separate HexaHive database. There is no atomic transaction spanning etcd and an unrelated storage engine.

Before a new coordinator is allowed to dispatch work:
1. Acquire a monotonically increasing epoch in etcd using an atomic compare/transaction operation.
2. Install that epoch as the current accepted epoch at each authoritative write destination, using that destination's own atomic transaction / conditional write.
3. Only after the destination confirms the epoch barrier may the coordinator dispatch writes carrying that epoch.
4. Every destination must atomically reject commands with an epoch lower than its installed epoch and bind the command ID/idempotency key to the accepted write.
5. On uncertain barrier status, partition, lease loss, or unavailable quorum, stop dispatching. Do not assume the previous coordinator is dead merely because a local timeout elapsed.
6. External side effects must use a transactional outbox and idempotent consumers, or a destination-specific fencing mechanism. Exactly-once effects must not be claimed.

For multiple independently writable stores, each store needs this barrier and enforcement. If a store cannot enforce fencing, it must not be treated as a safe authoritative destination for coordinator-controlled mutations.

## Pilot acceptance tests

- Three-member etcd cluster across three independent failure domains; prove one member loss preserves coordination.
- Loss of quorum rejects leadership acquisition and all dispatch; no local fallback.
- Coordinator process pause/resume after lease loss; old epoch is rejected at every protected destination.
- Network partition on both majority and minority sides; only the majority can commit coordination state.
- Simultaneous acquisition attempts; exactly one epoch claim succeeds.
- Delayed, duplicated, reordered, and replayed command delivery.
- etcd leader replacement during acquire, renew, read, and transaction; clients handle ambiguous timeouts idempotently.
- Restore from snapshot and verify monotonic epoch continuity / documented recovery procedure.
- TLS/mTLS, RBAC least privilege, certificate rotation, network restrictions, and audit/backup controls.
- Measure control-plane latency and failure recovery under the intended topology; do not infer HexaHive transaction TPS from etcd benchmarks.

## Sources

- etcd releases (v3.7.5 listed as latest stable patch on 2026-12-29): https://github.com/etcd-io/etcd/releases
- etcd v3.7 API and atomic transactions: https://etcd.io/docs/v3.7/learning/api/
- etcd v3.7 API guarantees, including strict serializability and non-linearizable watches: https://etcd.io/docs/v3.7/learning/api_guarantees/
- etcd v3.7 failure modes: https://etcd.io/docs/v3.7/op-guide/failures/
- etcd v3.7 disaster recovery: https://etcd.io/docs/v3.7/op-guide/recovery/
- etcd v3.7 transport security: https://etcd.io/docs/v3.7/op-guide/security/
- etcd v3.7 RBAC: https://etcd.io/docs/v3.7/op-guide/authentication/rbac/
- etcd v3.7 client library list: https://etcd.io/docs/v3.7/integrations/
- etcd3gw 2.8.0 package: https://pypi.org/project/etcd3gw/2.8.0/
- etcd3gw usage and API: https://docs.openstack.org/etcd3gw/latest/usage.html and https://docs.openstack.org/etcd3gw/latest/api/etcd3gw.client.html
- Official etcd Go client v3.7.5: https://go.etcd.io/etcd/client/v3
- Consul consensus and quorum: https://developer.hashicorp.com/consul/docs/concept/consensus
- Consul operational scaling and quorum risks: https://developer.hashicorp.com/consul/docs/manage/scale


## Version and client review — 2026-12-29

- The official GitHub releases page lists etcd v3.7.5 as the latest stable release on the review date. Use v3.7.5 only as the provisional pilot baseline and recheck patch/security status before any pilot begins.
- The v3.7 API documentation describes atomic compare-and-then transactions. The KV API guarantees strict serializability; watch operations are explicitly not linearizable. Therefore a watch is only a notification mechanism and recovery must use a linearizable range read from a durable cursor.
- The transport-security guide warns that TLS client/peer authentication and RBAC are not enabled by default. The pilot must explicitly configure both client-to-server and peer mTLS, RBAC least privilege, separate operator credentials, and certificate rotation.
- The etcd integrations list identifies `etcd/client/v3` as the officially maintained Go client. Its listed Python clients are third-party and are not maintained by the etcd team. The adapter language/client remains an implementation decision: test `etcd3gw==2.8.0` first for v3.7.5 transactions, mTLS, RBAC authentication, and lease renewal; use the official Go client if any security-critical behavior is missing or ambiguous.
- No etcd binary, client dependency, cluster, cloud resource, or production service has been installed or deployed by this review.


## Client compatibility follow-up

A separate research note, `docs/etcd-client-compatibility.md`, compares the official Go client with OpenStack's Python `etcd3gw` 2.8.0. The Python client is the first compatibility-spike candidate to avoid an unnecessary language boundary, but it is not selected until mTLS, RBAC authentication, atomic transaction shape, and lease renewal are proven against the pinned server. The official Go client remains the fallback if any safety-critical behavior is unclear.
