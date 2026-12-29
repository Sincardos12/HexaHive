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
- Current stable documentation line is v3.7; v3.8 documentation is marked draft.
- Odd-sized clusters are recommended. A three-member cluster tolerates one member failure; a five-member cluster tolerates two, provided a majority remains available.

Costs/risks:
- Adds a dedicated stateful control-plane cluster, operational ownership, backup/restore, upgrades, monitoring, certificate lifecycle, and security configuration.
- TLS/client certificate authentication and RBAC must be deliberately enabled and configured; do not rely on defaults.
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

Use **etcd v3.7 as the first pilot candidate**, not as an approved production dependency. Keep the existing `CoordinationAdapter` boundary vendor-neutral. Do not add a runtime dependency or deploy a cluster until the pilot's security, operational, and failure tests pass and infrastructure costs are approved.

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

- etcd v3.7 API, transactions, leases, watches, auth and maintenance: https://etcd.io/docs/v3.7/learning/api/
- etcd v3.7 API guarantees: https://etcd.io/docs/v3.7/learning/api_guarantees/
- etcd v3.7 failure modes: https://etcd.io/docs/v3.7/op-guide/failures/
- etcd v3.7 disaster recovery: https://etcd.io/docs/v3.8/op-guide/recovery/ (v3.8 docs are draft; verify the stable v3.7 recovery guide before implementation)
- etcd transport security: https://etcd.io/docs/v3.6/op-guide/security/
- Consul consensus and quorum: https://developer.hashicorp.com/consul/docs/concept/consensus
- Consul operational scaling and quorum risks: https://developer.hashicorp.com/consul/docs/manage/scale
