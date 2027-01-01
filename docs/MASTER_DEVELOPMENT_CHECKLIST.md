# HexaHive — master development checklist

This checklist distinguishes implemented prototype work from verified distributed-system properties. A checked item means code or documentation exists; it does not automatically mean production readiness.

Legend:
- [x] Implemented in repository (scope stated in the item).
- [~] Partially implemented / local prototype / design only.
- [ ] Not yet implemented or independently verified.

## 1. Product and protocol foundations

- [x] Define Hexagons as storage partitions only; they are not blocks, validators, or network nodes.
- [x] Use HexaUnits as the consistent name for processing workers.
- [x] Document the intake → canonical payload/hash → routing → Hexagon storage flow.
- [~] Complete the formal transaction lifecycle, including acceptance, rejection, expiry, cancellation, and recovery semantics.
- [ ] Freeze versioned protocol specifications and compatibility rules.
- [ ] Define protocol upgrade, downgrade, and migration procedures.
- [ ] Formalize the data model, schemas, size/depth limits, and retention classes.

## 2. Transaction intake and integrity

- [x] Canonical JSON serialization and SHA-256 payload hashing.
- [x] Reject non-finite JSON values and oversized payloads.
- [x] Detect payload tampering on retrieval.
- [x] Idempotent client retries for the local API.
- [x] Ed25519 signed transaction envelope prototype.
- [x] RFC 8785 canonicalization for signature bytes.
- [x] Network/time bounds and sender-scoped persistent nonce checks.
- [x] Atomic nonce claim + transaction persistence in local SQLite.
- [~] Domain-specific authorization and business-rule validation.
- [ ] Production key custody, rotation, revocation, backup, and recovery.
- [ ] Distributed replay protection across independent hosts.

## 3. Hexagon storage

- [x] Local SQLite Hexagon storage prototype.
- [x] Deterministic partition routing prototype.
- [x] Local multi-file replica prototype with hash checks and fail-closed conflict handling.
- [~] Define production storage interface and backend selection criteria.
- [ ] Implement independent-host replication.
- [ ] Define durability, consistency, repair, retention, deletion, and disaster-recovery guarantees.
- [ ] Test disk loss, corruption, partial writes, replica lag, and recovery across failure domains.
- [ ] Evaluate storage privacy, encryption at rest, key management, and access controls.

## 4. Validation and governance

- [x] Ed25519 signed validation-vote evidence prototype.
- [x] Local role registry and role-gated vote submission.
- [x] Persistent local identity directory with admission/revocation events.
- [x] Fixed-membership round evaluator with quorum counting and equivocation detection.
- [x] Durable local vote journal with signature verification and replay.
- [~] Deterministic fault-injection simulation for vote delivery and coordinator outages.
- [ ] Specify the actual consensus/finality protocol and its safety/liveness assumptions.
- [ ] Formal threat analysis for Sybil resistance and validator admission.
- [ ] Design reputation/contribution governance with anti-capture limits and appeals.
- [ ] Define Guardian, Sanitation, and Trusted Validator authority boundaries.
- [ ] Implement auditable governance proposals, decisions, removals, and appeals.
- [ ] Independent protocol review and adversarial testing.

## 5. Coordinator resilience and command processing

- [x] Local SQLite fencing epochs and stale-writer rejection.
- [x] Idempotent command journal with command-ID conflict detection.
- [x] Bounded cursor pagination of command events.
- [x] Durable per-consumer monotonic checkpoints.
- [x] Local at-least-once command consumer with bounded batches.
- [x] Tests for handler failure, restart/replay, and consumer-group isolation.
- [~] Local TCP vote transport and multi-process same-host tests.
- [~] Coordinator failover requirements documented as a design proposal.
- [x] Trusted coordination adapter interface and deterministic fake adapter (local contract tests only).
- [ ] Integrate a consensus-backed coordination substrate (selection and threat model first).
- [ ] Prove fencing at the authoritative state-transition/storage boundary.
- [ ] Implement lease loss, takeover, recovery, and split-brain prevention on multiple hosts.
- [ ] Chaos-test coordinator crashes, partitions, delayed messages, and stale process resumption.

## 6. Network and deployment

- [ ] Define peer discovery, authenticated peer identity, membership changes, and trust bootstrap.
- [~] Implement TLS 1.3 mutual-authentication contexts and certificate-to-validator binding; live listener/client integration, PKI lifecycle, and transport authorization remain open.
- [ ] Add per-peer quotas, rate limits, backpressure, bounded queues, and abuse controls.
- [ ] Build multi-host integration environment in independent failure domains.
- [ ] Select cloud/platform after cost, security, portability, and operational comparison.
- [ ] Infrastructure-as-code, reproducible environments, secrets management, and least privilege.
- [ ] Guardian and Coordinator capacity protection against automatic scale-down.
- [ ] Verify rolling upgrades, rollback, backup, restore, and disaster recovery.
- [ ] No production deployment or paid infrastructure without explicit approval.

## 7. Security, observability, and operations

- [x] Initial threat model and local parser hardening documentation.
- [~] Threat coverage for Sybil, eclipse, partition, equivocation, replay, DoS, key compromise, insider threat, and storage tampering.
- [ ] Independent security audit and penetration test.
- [ ] Centralized structured logs with correlation IDs and tamper-evident audit export.
- [ ] Metrics for queue depth, latency distributions, errors, quorum state, storage health, and recovery.
- [ ] Alerting, incident response, key-compromise playbooks, and operator runbooks.
- [ ] Privacy review, data minimization, deletion policy, and compliance assessment.

## 8. Performance and scalability evidence

- [ ] Define reproducible benchmark workloads and success criteria before measuring.
- [ ] Benchmark intake, hashing, routing, storage, replication, validation, and end-to-end latency separately.
- [ ] Run load tests at increasing HexaUnit counts and transaction rates.
- [ ] Measure p50/p95/p99 latency, throughput, resource use, queue growth, and error rates.
- [ ] Repeat tests under packet loss, delay, partitions, node loss, and storage degradation.
- [ ] Identify bottlenecks before selecting autoscaling signals and policies.
- [ ] Publish only measured TPS/latency results with hardware, topology, workload, and test scripts.
- [ ] Verify that overload never weakens quorum, authorization, or safety rules.

## 9. Dashboard and autonomous tooling

- [ ] Define dashboard data contracts and role-based access.
- [ ] Implement backend status and audit APIs.
- [ ] Build dashboard for progress, decisions, logs, network health, and validated metrics.
- [ ] Add alerting and clear separation between live, simulated, and estimated data.
- [ ] Define specialized AI-agent roles, permissions, HexaDNA profiles, and audit trails.
- [ ] Implement controlled agent-to-agent collaboration with human approval gates.
- [ ] No claim of autonomous agents or background execution until deployed and observable.

## 10. Release gates

- [ ] Architecture and protocol specifications reviewed and versioned.
- [ ] Threat model and security review accepted.
- [ ] Consensus/finality safety and liveness assumptions reviewed.
- [ ] Multi-host integration and chaos tests pass.
- [ ] Independent security assessment completed with critical findings resolved.
- [ ] Reproducible performance report published; no unmeasured TPS claims.
- [ ] Backup/restore, monitoring, incident response, and operational ownership proven.
- [ ] Governance and upgrade process tested.
- [ ] Production readiness review and explicit release approval.

## Current verified checkpoint

- [x] GitHub Actions run 52558905391: fencing/checkpoint implementation tests passed.
- [x] GitHub Actions run 52558935627: checkpoint test suite passed.
- [x] GitHub Actions run 52558960630: documentation change checks passed.
- [ ] New command-consumer implementation: awaiting CI.
- [ ] Multi-host distributed behavior: not yet implemented or proven.

## Working rule

Do not advance a dependent implementation step while its required CI checks are failing. Fix the failure, rerun the complete relevant suite, and only then continue. A green CI run validates the tested code paths, not decentralization, consensus, production security, or scalability.


## Latest development checkpoint — coordination adapter

- [x] Define a typed coordination adapter contract for reading and acquiring leadership metadata.
- [x] Add a SQLite adapter over the existing local fencing store.
- [x] Add a deterministic, thread-safe fake adapter for contract and failure tests.
- [x] Fail closed in the fake adapter when the coordination authority is unavailable.
- [x] Test concurrent compare-and-set candidates and stale leadership records.
- [x] Add `append_if_leader` to the adapter contract so leadership validation and command append form one operation.
- [x] Implement the SQLite adapter append through the local fence store's atomic transaction.
- [x] Implement fake-adapter idempotency, payload-conflict handling, and coordinator-epoch binding.
- [x] Route the dispatcher through the atomic adapter operation rather than advisory check plus separate append.
- [x] Test stale-epoch rejection at append time, idempotent retry, payload conflicts, and command-ID reuse across coordinator epochs.
- [~] Local SQLite/fake contract only; this is not a distributed consensus implementation.
- [ ] Integrate a real consensus-backed coordination service.
- [ ] Enforce fencing atomically at every authoritative state mutation boundary in the production data stores.
- [ ] Validate behavior across independent hosts and network partitions.

The adapter's `assert_leader` method remains an advisory metadata check. The new
`append_if_leader` operation closes the local dispatcher check-then-append gap,
but production still requires a single linearizable operation in a consensus
authority and destination-side atomic fencing for every protected external write.


## Latest development checkpoint — fenced dispatch integration

- [x] Add a coordinator dispatcher that composes the coordination adapter with the authoritative local fence store.
- [x] Keep the final epoch + coordinator identity check atomic with command-journal insertion.
- [x] Test successful dispatch, stale coordinator rejection after takeover, unavailable coordination fail-closed behavior, and group mismatch rejection.
- [~] Local SQLite boundary only; other authoritative stores and external side effects still require their own fencing/idempotency guarantees.
- [ ] Integrate a real consensus-backed coordination substrate.
- [ ] Validate fencing across independent hosts, network partitions, and stale process resumption.


## Coordination substrate evaluation

- [x] Compare etcd and Consul as maintained Raft-backed coordination candidates.
- [x] Record a provisional etcd v3.7 pilot recommendation and explicit no-deployment/no-dependency gate.
- [x] Recheck official etcd release and v3.7 API/security guarantees; record v3.7.5 as the provisional pilot baseline as of 2026-12-29.
- [x] Record that KV transactions are strictly serializable while watches are not linearizable; recovery must use linearizable reads.
- [x] Record that TLS/mTLS and RBAC must be explicitly enabled and that the official maintained client is Go.
- [x] Evaluate OpenStack etcd3gw 2.8.0 as a Python-first compatibility-spike candidate; keep Go clientv3 as fallback.
- [ ] Verify etcd3gw v3.7.5 transaction, RBAC token, mTLS, timeout, and lease-renewal semantics before adding a runtime dependency.
- [x] Document the cross-system fencing gap: an etcd epoch alone cannot atomically fence writes to an unrelated database.
- [x] Build and run an isolated etcd pilot with TLS/mTLS, RBAC, quorum-loss, partition, restart, and recovery tests (14 live tests passed on 2026-12-29; same-host Docker bridge only).
- [ ] Implement destination-side epoch barriers and atomic stale-token rejection for each authoritative write store.
- [ ] Re-evaluate the decision after pilot evidence and approved infrastructure/cost review.


## Destination-side fencing prototype

- [x] Add a local SQLite destination that installs monotonic coordinator epochs as write barriers.
- [x] Enforce epoch and coordinator identity atomically with each destination write.
- [x] Reject stale writers after takeover, epoch regression, and epoch rebinding.
- [x] Test idempotent retries and conflicting command IDs.
- [~] Local single-database proof only; distributed coordination integration and multi-host behavior remain unimplemented.
- [ ] Define safe multi-destination barrier orchestration and partial-rollout recovery.


## Multi-destination barrier orchestration

- [x] Add a durable local rollout journal with per-destination installation acknowledgements.
- [x] Require all configured destinations to install the new epoch before readiness is reported.
- [x] Fail closed on partial installation and support idempotent retry after restart.
- [x] Test partial failure, resume, epoch ownership, group mismatch, and readiness gating.
- [~] The journal and destinations are local SQLite prototypes; no cross-host atomicity or production-grade durable coordination is claimed.
- [ ] Define and test controlled destination membership changes (add/remove) without bypassing the barrier.
- [ ] Move rollout state into the consensus-backed coordination substrate during the etcd pilot.

## Barrier membership integrity

- [x] Bind each barrier epoch to a stable hash of its sorted destination membership.
- [x] Reject destination-set drift under an existing epoch and make readiness validate the same membership manifest.
- [x] Add regression coverage proving a changed destination set cannot pass readiness.
- [ ] Design and test a controlled membership-change protocol with staged admission, removal/drain, and recovery.

## Controlled destination membership protocol

- [x] Specify staged add/remove flows with active vs fencing-participant sets.
- [x] Define fail-closed recovery for partial revisions and superseded epochs.
- [x] Define required audit evidence and release gates.
- [x] Implement local versioned membership revisions with PREPARING/READY/COMMITTED/ABORTED states.
- [x] Separate active destinations from fencing participants; require exact fencing-set evidence before READY.
- [x] Add hash-linked append-only audit events with SQLite UPDATE/DELETE guards and chain verification.
- [x] Test addition, staged retirement, removal after drain, partial evidence rejection, restart recovery, unique revision IDs, and audit immutability.
- [~] Local SQLite ledger only; READY evidence is caller-supplied and must be wired directly to the destination barrier before use.
- [ ] Integrate barrier acknowledgements directly; test unreachable destination, restart, and superseding an incomplete revision.
- [ ] Move membership authority and audit commitments into the consensus-backed coordination substrate.


## Versioned membership ledger

- [x] Add a monotonic membership revision sequence with a previous-committed-revision hash chain.
- [x] Keep retiring destinations in the fencing set while removing them from new routing.
- [x] Require exact all-destination epoch-install evidence before a revision can become READY.
- [x] Make audit events append-only at the SQLite schema level and verify the SHA-256 event chain.
- [x] Bind READY gating to MultiDestinationFenceBarrier status, coordinator identity, epoch, and exact fencing manifest.
- [~] Barrier journal acknowledgements are local SQLite evidence; they are not independent multi-host attestations.
- [ ] Add crash/partition recovery and multi-host membership-change tests.


## Barrier-backed membership readiness

- [x] Add a direct READY path that reads the existing multi-destination barrier journal.
- [x] Require matching coordinator group, epoch, coordinator identity, exact destination manifest, COMPLETE status, and barrier readiness.
- [x] Fail closed for unknown, incomplete, partial, or mismatched barriers.
- [x] Verify end-to-end readiness and commit against two independent local SQLite destination files.
- [x] Re-check every destination's live fencing epoch before reporting barrier readiness.
- [x] Re-check live barrier readiness at the guarded membership commit boundary; stale READY proposals cannot commit after takeover.
- [~] Same-host local proof only; barrier journal acknowledgements are not remote attestations or distributed consensus.
- [ ] Add recovery/chaos tests for process crash between destination installation and journal acknowledgement.
- [ ] Test stale leader, partition, and membership supersession across independent hosts.


## Stale coordinator and barrier TOCTOU hardening

- [x] Make barrier readiness compare live destination fence state, not only journal acknowledgements.
- [x] Prove an old epoch's journal may remain COMPLETE while live readiness correctly becomes false after a newer epoch.
- [x] Add a guarded membership commit path that revalidates the live barrier immediately before commit.
- [x] Test that a revision which was READY before takeover cannot commit using the stale leader after takeover.
- [~] Local SQLite same-host proof; distributed consensus-backed commit serialization and independent-host race testing remain release gates.


- [~] The live-barrier commit guard still has a cross-database race window; it is not linearizable.
- [ ] Move membership revision commit and leader-epoch validation into one consensus-backed serialization boundary before production use.


## End-to-end local coordinator takeover

- [x] Compose SQLite coordination adapter, coordinator command dispatcher, multi-destination barrier, and independent destination fence store in one integration test.
- [x] Verify writes succeed before takeover, then old coordinator commands and destination writes are rejected after the new epoch is installed.
- [x] Verify the new coordinator can write after the barrier completes.
- [~] Same-host multi-database integration only; real etcd quorum, lease expiry, network partitions, TLS/mTLS, and independent-host behavior remain untested.


## Membership commit ordering

- [x] Add a `MEMBERSHIP_COMMIT` command with a deterministic idempotency key derived from group and revision.
- [x] Append the commit through the coordinator's fenced command journal, where epoch validation and command insertion share one local SQLite transaction.
- [x] Record the authoritative command event ID in the membership audit projection.
- [x] Test that stale coordinators cannot commit membership after a leadership change, even before the new destination barrier has finished installing.
- [~] Local SQLite command journal is the ordering authority only in this prototype; production requires the equivalent atomic compare-and-append inside the selected consensus-backed control plane.
- [x] Simulate process termination after command append but before local projection; retry returns the same event ID and creates no duplicate command.
- [x] Add an idempotent membership commit-event projection and bounded at-least-once consumer over the fenced command journal.
- [x] Recover a READY membership revision when the command append succeeded but local projection did not; retries do not duplicate COMMITTED audit events.
- [x] Reject mismatched membership event bindings without advancing the consumer checkpoint.
- [~] Local SQLite journal and projection only; distributed log authority, multi-host replay, and cross-store transactional guarantees remain unproven.

- [x] Verify membership projection consumer resumes from durable checkpoint after a new consumer instance starts.
- [x] Verify projection reads are bounded by configured page size and repeated processing does not duplicate COMMITTED audit events.
- [~] At-least-once replay is proven only with local SQLite stores; cross-host durable checkpoints and consensus-backed log replay remain release gates.


## Coordinator and membership crash-recovery injection

- [x] Inject a destination installation failure and verify the barrier remains fail-closed until a successful retry.
- [x] Inject a crash after membership projection but before consumer checkpoint; verify redelivery is idempotent and audit remains singular.
- [x] Verify an authorized command appended before takeover remains replayable after the new coordinator epoch is acquired.
- [~] Fault injection currently uses deterministic exceptions and same-host SQLite stores; hard process termination, power-loss, independent-host partitions, and consensus-backed log recovery remain release gates.


## Consensus-backed coordination adapter specification

- [x] Specify required linearizable leader-fenced command append semantics and fail-closed behavior.
- [x] Define adapter contract requirements, epoch/lease model, command idempotency, and replay cursor expectations.
- [x] Document destination-side fencing boundary and why an etcd transaction cannot atomically fence unrelated stores.
- [x] Define partition, lease-loss, recovery, security, and operational requirements.
- [x] Define multi-member cluster conformance and fault-injection test gates.
- [~] Design plus an etcd adapter code prototype and same-host CI cluster proof; no persistent or production deployment.
- [x] Freeze the local adapter interface in code and add SQLite/fake conformance tests.
- [x] Route dispatch through one adapter authority and remove the second store handle.
- [x] Test append/takeover races: an old command is ordered before takeover or rejected, never accepted on a stale retry.
- [x] Add EtcdCoordinationAdapter with atomic epoch/leader compare-and-set, lease-bound leader record, explicit renewal, atomic command append, and idempotent retry.
- [x] Add unit tests for lease loss, process restart, epoch monotonicity, concurrent claims, duplicate retry, and conflicts.
- [x] Exercise the adapter through FencedCommandDispatcher in the live three-member cluster pilot.
- [x] Latest live three-member pilot run passed 10 tests.
- [~] Same-host three-container proof only; this does not establish independent-host or production consensus guarantees.
- [ ] Run an approved isolated etcd pilot with TLS/mTLS, RBAC, quorum-loss, partition, restart, and recovery tests.


## etcd3gw live compatibility pilot harness

- [x] Add an isolated, opt-in GitHub Actions workflow pinned to etcd v3.7.5 and etcd3gw 2.8.0.
- [x] Generate disposable CA, server, peer, and client certificates for the pilot; keep private keys outside the repository.
- [x] Enforce external mTLS at a loopback-only Nginx proxy; bind the etcd client listener to loopback HTTP and enable TLS for the etcd peer listener.
- [x] Configure etcd RBAC with a root bootstrap identity and a least-privilege HexaHive application role.
- [x] Record the gRPC-gateway Common Name limitation and the internal TLS failure with native client-cert-auth; do not treat the CI proxy topology as a production mTLS decision.
- [x] Identify the etcd3gw 2.8.0 transaction wrapper content-type issue and use explicit JSON via the public post method in the pilot harness.
- [x] Add live integration checks for mTLS, authenticated/unauthenticated requests, RBAC scope, atomic compare-and-append, stale leader rejection, and lease refresh/revoke.
- [x] Run the one-member etcd v3.7.5 live compatibility pilot; 4 integration tests passed in GitHub Actions.
- [x] Run the three-member etcd v3.7.5 quorum/failover pilot; 10 live tests passed after adding the real adapter tests.
- [x] Confirm standard CI remains green; latest verified count before the newest dispatcher test was 185 passed, 2 optional integration modules skipped.
- [~] All etcd containers share one CI host; no physical host-loss or independent network-path proof.
- [x] Prove same-host multi-member leader change, quorum loss, restart, and recovery.
- [ ] Repeat those tests across independent hosts or VMs with separate network paths.
- [ ] Implement token lifecycle refresh and explicit fail-closed behavior before a production adapter can use etcd auth.


## Multi-member etcd cluster pilot — next gate

- [x] Add an isolated CI script for three independent etcd v3.7.5 processes with separate client/peer ports, data directories, and mutual TLS peer certificates.
- [x] Add a loopback mTLS edge proxy and etcd RBAC setup for the three-member test cluster.
- [x] Configure stateless RS256 JWT auth consistently on all members; avoid etcd's development-only simple tokens for multi-member routing.
- [x] Add integration tests for three-member membership/leader agreement, leader stop and re-election, majority-preserving writes, former-leader restart, no-quorum write rejection, and recovery.
- [x] Configure shared RS256 JWT signing/verification keys on all members; avoid etcd's development-only simple tokens for multi-member routing.
- [x] Run the three-member etcd v3.7.5 cluster pilot; 7 live integration tests passed in GitHub Actions.
- [x] Verify three-member membership and consistent leader reporting.
- [x] Stop the active leader; verify the remaining majority elects a new leader and commits a write.
- [x] Restart the former leader and verify the newer committed state remains intact.
- [x] Stop two members; verify writes fail closed without quorum and the uncommitted key is absent after recovery.
- [x] Restore all members and verify the cluster elects a leader and accepts a new committed write.
- [x] Exercise EtcdCoordinationAdapter through FencedCommandDispatcher, including explicit lease renewal and fenced command append.
- [~] This is a same-host, three-container integration proof, not independent-host or physical-failure validation.
- [ ] Keep this CI pilot separate from production deployment and from any cloud-cost authorization.


## Independent-host etcd release gates

- [ ] Repeat three-member quorum/failover tests across at least three independent hosts or VMs with separate network paths.
- [ ] Inject asymmetric network partitions, packet loss, latency, DNS/service discovery failures, and host reboots.
- [ ] Verify leader lease/epoch fencing against delayed old coordinators and destination-side commit boundaries.
- [ ] Test real server-side JWT expiry/revocation, signing-key rotation, auth policy changes, certificate rotation, backup/restore, and cluster upgrades.
- [ ] Run security review of Nginx/edge mTLS termination, backend isolation, secret distribution, audit, and operator permissions.
- [ ] Implement a production adapter only after independent-host conformance passes; no cloud deployment or production spend is authorized by the CI pilot.


## etcd-backed membership integration

- [x] Exercise MembershipLedger.commit_via_dispatcher with EtcdCoordinationAdapter through the live three-member cluster.
- [x] Install coordinator epoch at multiple local destination stores using MultiDestinationFenceBarrier before membership READY.
- [x] Commit a membership revision through the etcd command journal.
- [x] Simulate crash after authoritative command append and before projection update; replay via CoordinationCommandConsumer.
- [x] Verify idempotent replay of an already committed event and checkpoint advancement for the pending revision.
- [x] Latest live etcd cluster pilot: 13 tests passed; standard CI: 189 tests passed, 2 optional integration modules skipped.
- [~] Destination stores, barrier journal, and membership projection are still local SQLite on one CI host; distributed destination fencing and independent-host rollout remain unproven.


## JWT token rejection recovery checkpoint — 2026-12-29

- [x] Force a cached-token HTTP 401 in the live etcd cluster test.
- [x] Verify the session invalidates the rejected token, obtains a new token, and retries the original request once.
- [x] Verify the protected read succeeds and the successful token-acquisition count advances exactly once.
- [x] Live three-member pilot remains green: 14 passed; standard CI: 189 passed, 2 skipped.
- [~] This is a client-side 401 recovery test, not proof of server-side expiry/revocation timing or signing-key rotation.
- [ ] Test actual server-side JWT expiry, user revocation, RBAC policy changes, and RS256 key rotation across all members.


## Asymmetric etcd egress partition checkpoint — 2026-12-29

- [x] Add a live test that blocks all outbound packets from one etcd follower while leaving inbound traffic available.
- [x] Verify the connected two-member majority retains leadership and can commit/read a value.
- [x] Verify the impaired minority member cannot commit a value without quorum.
- [x] Remove the impairment using the persistent network sidecar and verify all three members converge and accept a recovery write.
- [x] Live etcd v3.7.5 pilot: 15 integration tests passed.
- [x] Standard CI for the same commit: 189 passed, 2 skipped.
- [~] Same-host Docker bridge test only; independent hosts, physical network paths, and cross-region behavior remain unverified.
- [ ] Add controlled latency/jitter and partial packet-loss profiles with explicit quorum, recovery, and data-consistency assertions.



## Coordinator lease expiry and membership takeover checkpoint — 2026-12-29

- [x] Simulate abrupt coordinator loss by withholding lease renewal until the etcd lease-attached leader key expires.
- [x] Acquire the next coordinator epoch through a separate adapter instance after expiry.
- [x] Verify six concurrent appends using the old coordinator record are all rejected as stale.
- [x] Verify six replacement-coordinator commands commit and the command journal contains only the new coordinator/epoch.
- [x] Live etcd v3.7.5 pilot: 18 integration tests passed for lease expiry and stale-writer fencing.
- [x] Prepare a READY membership revision with a complete local destination barrier, then transfer etcd leadership.
- [x] Verify the stale coordinator cannot commit that revision even while its old local barrier still reports ready.
- [x] Verify the stale membership projection remains READY and no stale command is appended; a new-epoch command is accepted.
- [x] Final live etcd pilot after correcting the test's adapter invocation: 19 passed in 45.55 seconds.
- [x] Standard CI for the final test commit: 189 passed, 2 skipped.
- [~] The etcd control plane is three containers on one hosted CI machine; destination stores, barrier, and membership projection remain local SQLite. Independent-host durability and distributed destination fencing remain unproven.
- [ ] Repeat coordinator expiry/takeover and stale membership fencing across independent hosts and network paths.
- [ ] Add actual server-side JWT expiry/revocation, signing-key rotation, and certificate rotation tests.



### Concurrent coordinator takeover race checkpoint — 2026-12-29

- [x] Release twelve independent old-epoch appenders simultaneously while revoking the old coordinator lease and acquiring the next epoch.
- [x] Verify every old append either committed before revocation or was rejected as stale.
- [x] Verify all accepted old-epoch journal revisions precede the first new-epoch command; no stale writer appends after takeover.
- [x] Verify the replacement coordinator can append under the new epoch.
- [x] Live etcd v3.7.5 pilot: 20 integration tests passed in 43.96 seconds.
- [x] Standard CI: 189 passed, 2 skipped.
- [~] Same-host etcd cluster and local test clients; no throughput claim or independent-host/production availability proof.
- [ ] Repeat the takeover race across independent hosts with real network latency and asymmetric partitions.



## etcd-backed destination commit-boundary checkpoint — 2026-12-29

- [x] Add an etcd-backed destination fence store with separate logical destination keyspaces.
- [x] Require the active lease-bound coordinator record when installing a destination epoch; compare leader and previous destination fence atomically.
- [x] Require both the installed destination epoch and active global coordinator record in the same transaction as each destination write.
- [x] Verify old-coordinator writes fail immediately after takeover, including before the new epoch has reached each destination.
- [x] Verify new-coordinator writes fail closed until the destination's new epoch barrier is installed.
- [x] Verify staged barrier installation, idempotent retry, command-ID conflict, stale epoch rejection, and successful post-barrier writes.
- [x] Live etcd v3.7.5 pilot: 21 integration tests passed in 45.11 seconds.
- [x] Standard CI: 189 passed, 2 skipped.
- [~] Logical destination data and control authority share one etcd cluster in this CI proof; this is not independent destination infrastructure or production Hexagon storage.
- [ ] Implement and validate production destination adapters that enforce global leader and local epoch checks atomically in each destination's own storage engine.
- [ ] Repeat fencing and takeover tests across independent destination hosts, storage systems, and network paths.



### End-to-end etcd destination membership barrier checkpoint — 2026-12-29

- [x] Run MultiDestinationFenceBarrier against two etcd-backed logical destination stores.
- [x] Verify barrier readiness gates MembershipLedger.commit_via_dispatcher and the etcd command journal commit.
- [x] Transfer coordinator leadership and verify old barrier readiness is invalid for the new epoch.
- [x] Verify old writes and new writes before destination epoch installation are rejected.
- [x] Install the new epoch at all destinations; verify barrier readiness and post-barrier writes.
- [x] Live etcd v3.7.5 pilot: 22 integration tests passed in 46.11 seconds.
- [x] Standard CI: 189 passed, 2 skipped.
- [~] Barrier journal and membership projection remain local SQLite; both logical destinations share the same etcd cluster as the control plane.
- [ ] Move barrier journal/projection to a durable replicated control plane and validate recovery on independent hosts.
- [ ] Validate destination adapters backed by separate production storage systems and independent network paths.



### Partial etcd destination barrier restart recovery checkpoint — 2026-12-29

- [x] Inject a transient failure while installing the epoch at the second etcd-backed destination.
- [x] Verify the first destination remains acknowledged, the second is pending, and barrier readiness stays false.
- [x] Reconstruct the barrier orchestrator from its durable journal to simulate process restart.
- [x] Verify restart skips the completed destination, retries the pending destination, and checks both live fence records.
- [x] Verify membership READY/commit is blocked until the resumed barrier is complete.
- [x] Live etcd v3.7.5 pilot: 23 integration tests passed in 47.86 seconds.
- [x] Standard CI: 189 passed, 2 skipped.
- [~] Restart journal and membership projection remain local SQLite; logical destinations still share the same etcd cluster.
- [ ] Repeat partial-barrier recovery with independent destination hosts and an independently replicated control-plane journal.



### Bounded destination journal pagination checkpoint — 2026-12-29

- [x] Add cursor-based, bounded reads to the etcd-backed destination write journal.
- [x] Validate cursor and page-size inputs; cap page size at 1000.
- [x] Verify ordered one-record pages resume after the previous etcd create revision.
- [x] Live etcd v3.7.5 pilot: 23 integration tests passed in 44.64 seconds.
- [x] Standard CI: 189 passed, 2 skipped.
- [ ] Define retention, archival, backup, and compaction policy for destination and control-plane journals.



### Concurrent destination takeover race checkpoint — 2026-12-29

- [x] Release twelve independent destination writers simultaneously while revoking the old coordinator lease and acquiring a new epoch.
- [x] Verify each old write either commits before revocation or is rejected as stale.
- [x] Verify every accepted old destination write revision precedes the first new-epoch destination write.
- [x] Verify new-epoch writes fail closed until the destination barrier is installed.
- [x] Live etcd v3.7.5 pilot: 24 integration tests passed in 44.53 seconds.
- [x] Standard CI: 189 passed, 2 skipped.
- [~] This remains a same-cluster etcd integration proof; destination data is not on independent production storage hosts.
- [ ] Repeat concurrent destination takeover under independent-host network partitions and storage outages.


### Stopped follower catch-up after restart checkpoint — 2026-12-30

- [x] Stop one etcd follower while the other two members retain quorum.
- [x] Commit five distinct writes while the follower is stopped.
- [x] Restart the follower and verify all three members converge on one leader.
- [x] Read every committed value directly from the restarted follower endpoint.
- [x] Live etcd v3.7.5 pilot: 25 integration tests passed in 49.39 seconds.
- [x] Standard CI: 189 passed, 2 skipped, 1 warning.
- [~] This is a same-host three-container recovery test; it does not establish independent-host or cross-region recovery.
- [ ] Add disk corruption, backup/restore, retention and compaction recovery tests.
- [ ] Repeat catch-up with independent destination storage and network infrastructure.



### Authenticated etcd snapshot restore/read-back checkpoint — 2026-12-30

- [x] Write a unique application key/value before taking the snapshot.
- [x] Create the snapshot through the authenticated etcd endpoint.
- [x] Verify snapshot metadata with `etcdutl snapshot status`.
- [x] Restore into a separate data directory without joining or mutating the running cluster.
- [x] Start a separate etcd process from the restored data directory on dedicated loopback ports.
- [x] Authenticate to the restored process and read back the original key/value exactly.
- [x] Live etcd v3.7.5 pilot: 26 integration tests passed in 48.22 seconds.
- [x] Standard CI: 189 passed, 2 skipped, 1 warning in 7.06 seconds.
- [~] Verified only in a disposable, same-host GitHub Actions container environment; this is not off-host backup durability or production disaster recovery.
- [ ] Add corrupted/truncated snapshot rejection tests and verify the source cluster remains unaffected.
- [ ] Test failed restore startup, unavailable storage, wrong credentials, and interrupted restore behavior.
- [ ] Define automated backup cadence, retention/rotation, off-host/off-region copy, encryption, integrity monitoring, and alerting.
- [ ] Measure and define recovery point objective (RPO) and recovery time objective (RTO) using repeatable failure tests.
- [ ] Validate backup access controls, signing/encryption key custody, and restore authorization.
- [ ] Repeat backup/restore across independent hosts and failure domains.


### Truncated snapshot rejection and source integrity checkpoint — 2026-12-30

- [x] Copy a valid snapshot and truncate a separate copy to 50% of its original size.
- [x] Verify `etcdutl snapshot status` rejects the truncated copy.
- [x] Verify `etcdutl snapshot restore` rejects the truncated copy.
- [x] After both negative checks, read the original key/value from the still-running source cluster.
- [x] Correct the test's bytes-versus-string assertion and include stdout/stderr in unexpected-acceptance diagnostics.
- [x] Live etcd v3.7.5 pilot: 26 integration tests passed in 50.34 seconds (run 52693046023).
- [x] Standard CI: 189 passed, 2 skipped, 1 warning in 8.19 seconds (run 52693046068).
- [x] Host-side temporary snapshot copy is scoped to TemporaryDirectory; pilot EXIT cleanup removes disposable etcd containers, bridge network, nginx, and temporary certificates.
- [~] Cleanup is guaranteed by the normal script EXIT trap, not independently tested under runner crash or forced termination; all tests run on one GitHub-hosted machine.
- [ ] Design and implement automated backup cadence, verified generation storage, retention/rotation, and audit records.
- [ ] Test interrupted backup, missing files, wrong credentials, failed restore startup, and unavailable storage.
- [ ] Measure RPO/RTO with repeatable transaction markers and isolated restore timing.
- [ ] Validate off-host/off-region copies, encryption, key custody, authorization, and independent failure domains.


## Backup and recovery prototype checkpoint — 2026-12-30

- [x] Add `docs/backup-recovery-design.md` with staged implementation, security invariants, failure matrix, and RPO/RTO definitions.
- [x] Implement strict backup manifest and policy validation in `hexahive/backup_manifest.py`.
- [x] Reject duplicate JSON keys, non-finite values, unsafe generation labels, invalid timestamps, unexpected fields, and malformed metadata.
- [x] Implement streaming SHA-256, exact-size, regular-file, symlink, and configured size-limit checks.
- [x] Implement local generation publication with Linux flock, private staging, fsync, manifest verification, and atomic rename.
- [x] Refuse generation-ID overwrite; report stale staging directories without promoting or deleting them.
- [x] Unit tests for manifest and local store; standard CI run 52694328464: 228 passed, 2 skipped, 1 warning in 7.74 seconds.
- [~] Local single-host Linux filesystem prototype only; not connected to etcd snapshot creation and no production backup service.
- [ ] Implement retention/rotation with invariant that last-known-good generation is never removed.
- [ ] Implement authenticated etcd snapshot adapter with credential handling and live integration tests.
- [ ] Implement isolated restore runner and failure cleanup tests.
- [ ] Implement audit events and one-shot configurable backup interval runner.
- [ ] Test interrupted snapshots, manifest writes, disk-full, missing files, wrong credentials, failed startup, and unavailable storage.
- [ ] Measure RPO/RTO using revision-bound write markers and isolated restore timing.
- [ ] Validate off-host/off-region copies, encryption, key custody, restore authorization, and independent failure domains.


### Local backup retention/rotation checkpoint — 2026-12-30

- [x] Add explicit `prune_verified_generations()` using the configured retention count.
- [x] Verify every generation's manifest and SHA-256 before any deletion; fail closed if any entry is invalid or unsafe.
- [x] Retain the newest generations by UTC timestamp and generation ID; never remove the only verified generation.
- [x] Test corrupt-generation, symlink, mismatched directory ID, and normal rotation behavior.
- [x] Standard CI run 52694720700: 233 passed, 2 skipped, 1 warning in 9.24 seconds.
- [~] Pruning is explicit, not automatically triggered by publish; active-restore coordination and audit events are not implemented.
- [ ] Integrate retention with a successful authenticated etcd snapshot backup transaction.
- [ ] Add restore-use locking/leases and audit records for each prune decision/deletion.


### Authenticated etcd snapshot adapter prototype — 2026-12-30

- [x] Add `hexahive/etcd_snapshot_backup.py` with HTTPS/TLS configuration, injected credential provider, bounded subprocess timeout, snapshot file checks, etcdutl metadata validation, SHA-256 manifest generation, and publication through `BackupGenerationStore`.
- [x] Keep credentials out of command-line arguments and diagnostic output; pass only PATH and ETCDCTL_USER to the child process; reject colon-containing usernames.
- [x] Add unit tests for mocked successful capture/publication, authentication failure, timeout, missing snapshot, malformed status metadata, duplicate generation protection, and secret minimization.
- [x] Standard CI run 52698903672: 241 passed, 2 skipped, 1 warning in 9.11 seconds (commit 07c784f2add4c4fb298121d29f31e631815954e9).
- [x] Existing etcd three-member regression pilot on commit 7434237bb15984e11b8c4639a82aedc34ad97721: 26 integration tests passed in 48.06 seconds (run 52698683957); this did not execute the new adapter.
- [~] Latest pilot rerun for adapter-hardening commit was still in progress at documentation time; inspect its final logs before treating that checkpoint as complete.
- [~] Adapter uses an environment variable for credentials; this is not a production secret-isolation boundary.
- [ ] Add a live integration test that invokes the adapter's real etcdctl/etcdutl binaries against the disposable mTLS/JWT cluster.
- [ ] Test live invalid credentials, unavailable endpoint, expired/refresh behavior, interrupted snapshot process, and no partial generation publication.
- [ ] Review etcdctl/etcdutl version compatibility and least-privilege snapshot permissions.
- [ ] Implement audit events, configurable one-shot scheduling, isolated restore, and cleanup.
- [ ] Measure RPO/RTO and test backup/restore across independent hosts and failure domains.


### Live authenticated snapshot adapter checkpoint — 2026-12-30

- [x] Add a direct TLS gRPC listener to the disposable etcd pilot without removing the HTTP gateway used by existing integration tests.
- [x] Use the exact etcd 3.7.5 `etcdctl` and `etcdutl` binaries from the cluster image.
- [x] Exercise the real adapter with JWT authentication and TLS server verification.
- [x] Verify snapshot metadata using the real `etcdutl snapshot status` command.
- [x] Publish a completed generation and verify its manifest and SHA-256 digest.
- [x] Verify invalid JWT credentials do not publish a completed generation or leave staging files.
- [x] Live pilot run 52700148305: 28 passed in 55.85 seconds.
- [x] Standard CI run 52700148298: 241 passed, 2 skipped, 1 warning in 8.60 seconds.
- [~] This pilot listener uses TLS server authentication plus JWT; mutual TLS client-certificate enforcement is not enabled. Enabling etcd's global client-cert-auth setting broke the existing HTTP gateway tests and was removed.
- [~] Child process receives only PATH and ETCDCTL_USER. This is not a production secret-isolation guarantee.
- [ ] Live tests for expired credentials/rotation, unavailable endpoint, interrupted snapshot, missing/partial snapshot, and disk-full.
- [ ] Implement backup audit journal and configurable one-shot scheduling.
- [ ] Implement isolated restore and verify exact application key/value read-back.
- [ ] Measure RPO/RTO from repeatable write markers and restore timing.
- [ ] Review mTLS separation, secret provider/key custody, and production credential isolation.
- [ ] Validate off-host/off-region backup and independent failure-domain recovery.


### One-shot backup schedule and audit prototype — 2026-12-30

- [x] Add deterministic UTC interval policy with immediate first run and one catch-up eligibility after missed intervals.
- [x] Add append-only local JSONL audit events with allow-listed fields, private file mode, no-follow file access, append locking, and fsync.
- [x] Add one-shot backup run coordinator with non-blocking overlap lock, explicit skip event, post-operation generation verification, and failure event.
- [x] Test concurrent audit writes, symlink rejection, schedule boundaries, overlap exclusion, successful verified generation, and failure without exception-text leakage.
- [x] Standard CI run 52700862574: 252 passed, 2 skipped, 1 warning in 6.59 seconds.
- [~] The scheduler is a pure one-shot policy, not a daemon; an external scheduler must invoke it.
- [~] Audit JSONL is local and append-only by API, but not cryptographically tamper-evident or remotely replicated.
- [ ] Connect the one-shot coordinator directly to the live etcd snapshot adapter as an end-to-end backup transaction.
- [ ] Integrate retention only after successful backup verification and record every prune decision/deletion in the audit log.
- [ ] Add crash/interruption, disk-full, audit-write-failure, and credential-rotation tests.
- [ ] Implement isolated restore and automatic cleanup.
- [ ] Measure RPO/RTO with repeatable transaction markers and restore timing.
- [ ] Validate off-host storage, encryption, key custody, and independent failure-domain recovery.


### End-to-end one-shot live backup service checkpoint — 2026-12-30

- [x] Add `EtcdBackupService` to combine the interval policy, audit log, run coordinator, and snapshot adapter.
- [x] Determine the next due time from the latest successful audit event; do not burst through multiple missed intervals.
- [x] Invoke the real authenticated snapshot adapter through the service in the live etcd pilot.
- [x] Verify the completed generation manifest and SHA-256 after service publication.
- [x] Verify audit order and fields: `backup_started`, then `backup_completed` with generation ID, snapshot revision, and digest.
- [x] Live etcd pilot run 52701415333: 28 passed in 51.14 seconds.
- [x] Standard CI run 52701415369: 254 passed, 2 skipped, 1 warning in 5.58 seconds.
- [~] This is a one-shot service call in a disposable same-host CI cluster, not a recurring scheduler or production backup daemon.
- [ ] Persist schedule state and define missed-run behavior across process restart and audit rotation.
- [ ] Invoke verified retention after a successful new generation and audit every prune decision/deletion.
- [ ] Add crash interruption, disk-full, audit-write-failure, expired credential, and endpoint-unavailable live tests.
- [ ] Implement isolated restore and verify sentinel key/value read-back.
- [ ] Measure RPO/RTO using repeatable transaction markers and restore timing.
- [ ] Validate off-host storage, encryption, key custody, and independent failure-domain recovery.


### Isolated etcd snapshot restore adapter checkpoint — 2026-12-30

- [x] Add a reusable restore adapter that verifies the stored generation before restore.
- [x] Re-run etcdutl snapshot status and compare revision, key count, total size, and optional etcd snapshot hash against the manifest.
- [x] Reject corrupt/missing snapshot content, non-empty destinations, symlink destinations/parent components, backup-generation overlap, and non-loopback peer URLs.
- [x] Bound etcdutl status/restore commands with a configurable timeout.
- [x] Remove newly-created partial restore directories after command failure, timeout, or tool launch error.
- [x] Unit tests pass: standard CI run 52705126911, 268 passed, 2 skipped, 1 warning in 7.65 seconds.
- [x] Live etcd pilot uses the restore adapter, starts a separate restored etcd process on distinct ports, authenticates, and reads the exact marker value.
- [x] Verify the original source cluster still returns its marker after the corruption rejection test.
- [x] Live etcd pilot run 52705126925: 28 passed in 51.55 seconds.
- [~] The adapter does not yet supervise the restored etcd process or provide its own authenticated read-back/process cleanup API; the integration harness handles these steps inside a disposable container.
- [ ] Add failure-injection coverage for missing snapshot files, malformed manifest, invalid etcdutl status JSON, bad snapshot status hash, and restore destination cleanup failures.
- [ ] Add supervised restore process lifecycle with guaranteed stop/cleanup and authenticated health/read-back.
- [ ] Add explicit wrong credentials, unavailable endpoint, interrupted backup/restore, and backup-vs-restore overlap tests.
- [ ] Integrate restore audit events, RPO/RTO measurements, retention audit, and off-host backup validation.


### Restore audit and failure-path hardening — 2026-12-30

- [x] Record `restore_started` before restore; fail closed if the audit log cannot be opened/written.
- [x] Record `restore_completed` with generation ID, revision, SHA-256, and elapsed milliseconds.
- [x] Record `restore_failed` with sanitized exception type for failed restore attempts.
- [x] Remove restored data if the completion audit event cannot be persisted.
- [x] Surface partial-directory cleanup failures rather than silently ignoring them.
- [x] Test missing snapshot, malformed manifest, invalid etcdutl status JSON, start-audit failure, completion-audit failure, and cleanup failure.
- [x] Standard CI run 52705600630: 271 passed, 2 skipped, 1 warning in 7.90 seconds.
- [x] Live pilot verifies restore audit order and completion metadata; run 52705600688: 28 passed in 50.48 seconds.
- [~] Restored etcd process is started and read back by the disposable integration harness; its container is removed by pilot cleanup. No reusable process supervisor API exists yet.
- [ ] Add independent process supervisor with bounded health/authentication/read-back and guaranteed terminate/kill/wait cleanup.
- [ ] Validate path overlap against the entire backup-store root, not only the generation directory.
- [ ] Add invalid status hash, invalid numeric metadata, malformed peer URL, and audit tamper-detection tests.
- [ ] Add unavailable endpoint, expired credentials, restore/backup concurrency, and interrupted process-start tests.
- [ ] Add RPO/RTO measurements and off-host recovery validation.


### Restore path-isolation hardening — 2026-12-30

- [x] Reject destination paths that overlap the entire backup-store root.
- [x] Reject symlink components in destination parent paths.
- [x] Require a previously unused restore destination.
- [x] Strictly validate loopback peer URLs, member names, and peer ports.
- [x] Validate etcdutl status hash type before manifest comparison.
- [x] Add negative tests for each of the above.
- [x] Standard CI run 52705600630: 271 passed, 2 skipped, 1 warning in 7.90 seconds.
- [x] Live etcd pilot run 52705600688: 28 passed in 50.48 seconds.
- [~] The disposable pilot removes the restored etcd process by removing its containing member container. A reusable standalone restore-process supervisor is still open.


### Standalone supervised restore process — 2026-12-30

- [x] Add `EtcdRestoreProcessSupervisor` with bounded startup, health polling, process monitoring, and separate loopback client/peer ports.
- [x] Add stdlib HTTP health + JWT authentication + exact KV key/value byte verification probe.
- [x] Add bounded terminate/wait and kill/wait escalation; preserve data if process termination cannot be confirmed.
- [x] Remove failed restore data by default; retain successful data only with explicit `keep_successful_data=True`.
- [x] Give the supervisor ownership of restore start/success/failure audit events and elapsed milliseconds; fail closed when audit start cannot be recorded.
- [x] Add mocked failure-injection tests for process launch, initialization crash, endpoint/probe failure, marker failure, timeout, terminate/kill/wait, cleanup, audit-start failure, and same-instance concurrent calls.
- [x] Standard CI run 52712829841 on commit `b900dd75f18b73a507af73214ac3c1cd7489480a`: 292 passed, 2 skipped, 1 warning in 8.07 seconds.
- [x] Live etcd 3.7.5 pilot run 52712829909: 28 passed in 52.91 seconds; actual restored process/container started, authenticated marker bytes read back, stopped and waited, container removed, and temporary restore directory cleaned.
- [x] The live pilot verifies `restore_started`/`restore_completed` audit order, generation/revision/digest/elapsed metadata, unchanged source snapshot bytes, and continued source-cluster readability.
- [x] Live etcd pilot also injects real invalid credentials, wrong marker bytes and an invalid startup flag; each failure records `restore_failed`, stops/removes the process container, removes temporary data, and preserves source backup bytes.
- [x] Add optional `coordination_lock_path` shared with `BackupRunCoordinator`; same-host backup and restore invocations now exclude one another for the full operation.
- [~] Real expired-token behavior and forced terminate/kill/wait failures remain covered by unit fakes rather than live etcd failure injection.
- [x] Measure RPO/RTO from timestamped transaction markers and successful byte-exact read-back.
- [x] Add repeatable restore tests across 16 KiB, 128 KiB and 512 KiB marker payloads; three live trials per size are recorded below.
- [x] Integrate audited retention after successful verified backup publication; audit every prune decision/deletion.
- [ ] Validate off-host storage, independent recovery hosts/failure domains, secret isolation, and key custody.


### Marker-based RPO/RTO measurement — 2026-12-30

- [x] Add `RecoveryMarker`, `RecoveryReport`, and fail-closed `measure_recovery` in `hexahive/recovery_metrics.py`.
- [x] Validate source marker sequence/revision/timestamps and exact restored marker ID, key, value, timestamp and revision.
- [x] Enforce snapshot revision boundary: every source marker at/below the snapshot revision must be present in restored evidence; newer markers must be absent.
- [x] Add `recovery_measured` audit event with RPO/RTO milliseconds, marker counts/IDs, snapshot revision and source/restored revisions.
- [x] Extend live etcd 3.7.5 pilot with pre-snapshot and post-snapshot transaction markers; authenticate and compare restored marker bytes; prove post-snapshot marker is absent.
- [x] Standard CI run 52719640933: 321 passed, 2 skipped, 1 warning in 8.20 seconds.
- [x] Live etcd 3.7.5 pilot runs 52715663898 (30 passed, 56.03s), 52717335749 (30 passed, 54.11s), 52718273591 (30 passed, 70.11s), and 52719521762 (30 passed, 58.26s).
- [x] 16 KiB marker payload, 90,144 snapshot bytes: RPO 302/304/302/280 ms; RTO 899/507/1,299/459 ms across four trials.
- [x] 128 KiB marker payload, 262,176 snapshot bytes: RPO 307/315/312/270 ms; RTO 896/620/1,395/653 ms across four trials.
- [x] 512 KiB marker payload, 1,073,184 snapshot bytes: RPO 315/327/326/274 ms; RTO 1,416/821/827/1,362 ms across four trials.
- [x] Each cycle verifies byte-exact restored marker, absence of the post-snapshot marker, audit record, unchanged source snapshot and continued source-cluster readability.
- [~] Four observations per size on one CI host; not sufficient statistical evidence for production guarantees.
- [ ] Add more trials and larger snapshots within the tested gateway limits; record variance.
- [ ] Exercise writes during snapshot capture, clock skew and delayed marker acknowledgements.
- [ ] Add failure injection for interrupted snapshot/restore, endpoint outages, and post-restore marker mismatches.
- [ ] Add cross-instance backup/restore coordination and off-host independent recovery before considering production objectives.

### Automatic audited backup retention — 2026-12-30

- [x] `EtcdBackupService` invokes retention only after the new generation passes verification and `backup_completed` is persisted.
- [x] `BackupGenerationStore` verifies all generations before pruning and retains the configured newest count.
- [x] Audit each deletion with `generation_prune_started` before removal and `generation_pruned` after removal/fsync.
- [x] Audit deletion errors as `generation_prune_failed`; audit fail-closed retention aborts as `generation_prune_aborted`.
- [x] Unit tests prove successful pruning, audit-start failure prevents deletion, deletion failure does not claim success, automatic retention after successive backups, and corrupt generations block all pruning.
- [x] Standard CI run 52718273482: 320 passed, 2 skipped, 1 warning in 7.57 seconds.
- [x] Live etcd pilot run 52719521762: 30 passed in 58.26 seconds; three-size restore matrix and real failure injections remain successful.
- [~] Retention is local to one configured filesystem store. Audit remains local JSONL and is not tamper-proof/off-host.
- [x] Test same-host backup/restore overlap in both directions using the shared `BackupRunCoordinator.lock_path`.
- [~] Direct snapshot-adapter calls that bypass `BackupRunCoordinator` are not coordinated; multi-host coordination remains open.
- [~] Simulate interrupted backup capture: last verified generation is preserved, partial staging remains identifiable, and retention is not run after backup failure. Standard CI run 52719640933 includes this test.
- [ ] Test crash interruption between prune-start audit, deletion, directory fsync, and completion audit.
- [ ] Implement and validate off-host copies, independent recovery environments, secret isolation and key custody.

### Shared backup/restore exclusion lock — 2026-12-30

- [x] Add optional `RestoreProcessConfig.coordination_lock_path` and acquire the same OS file lock used by `BackupRunCoordinator` for the full restore lifecycle.
- [x] Prove backup calls are skipped/audited when restore owns the lock and restore fails closed before creating data when backup owns it.
- [x] Current standard CI run 52718273482: 320 passed, 2 skipped, 1 warning in 7.57 seconds.
- [~] Same-host filesystem lock only; every caller must use the same path. Not a distributed lock for independent hosts or regions.

## S3-compatible remote object-storage prototype — 2026-12-30

- [x] Add provider-neutral `ObjectStore` protocol and S3-compatible `S3ObjectStore` adapter in `hexahive/object_storage.py`.
- [x] Inject SDK credentials through a provider callable; reject unknown credential fields and keep credentials out of manifests, metadata and audit events.
- [x] Add optional S3 server-side encryption configuration for AES256 and aws:kms; validate configured encryption mode and KMS key ID on HEAD responses.
- [x] Publish immutable generation-scoped keys with conditional create-only writes; snapshot is uploaded and fully read-back verified before the manifest is published.
- [x] Refuse overwrite of existing objects; clean up only objects created by the current failed publication and report cleanup failure distinctly.
- [x] Verify remote manifest HEAD metadata and exact bytes, strict manifest schema/generation ID, snapshot HEAD metadata, and exact snapshot SHA-256 before restore.
- [x] Restore a verified remote generation into a new local BackupGenerationStore using its atomic publication and post-copy verification; remote source remains unchanged.
- [x] Unit tests cover credentials, conditional conflicts and concurrent publication races, publication order, failed snapshot/manifest upload, partial-object cleanup, corrupted read-back, corrupted remote snapshot, corrupted manifest, generation mismatch, local restore, SSE metadata, unsafe object keys, and symlink/racing-destination download safety.
- [x] Add MinIO S3-compatible integration workflow using a pinned GHCR mirror image; the original Docker Hub and Quay references failed to pull during CI.
- [x] Live MinIO run 52723679987: 1 integration test passed in 0.48 seconds; upload, remote read-back, immutable conflict, restore to new local store, real invalid-credential rejection and unreachable-endpoint failure all passed.
- [x] Live MinIO run 52725454032: 1 integration test passed in 0.56 seconds; two simultaneous writes to the same generation ID produced exactly one winner and one immutable conflict.
- [x] Extend the live etcd 3.7.5 pilot to publish a real etcd snapshot to MinIO, restore it into a fresh local backup store, and then run the supervised etcd restore with authenticated exact-byte marker verification; verify the original local generation remains unchanged.
- [x] Live remote recovery pilot runs 52724618040 (30 passed, 61.65s) and 52725350943 (30 passed, 58.42s). Real etcd snapshots are published to MinIO, restored into a fresh local backup store and then run as an isolated authenticated etcd process. Both runs are same-host CI only.
- [x] Two remote snapshot measurements per marker payload (run 52724618040 / run 52725350943):

| Marker payload | Snapshot bytes | RPO | Upload | Download + verify + publish | End-to-end RTO |
|---:|---:|---:|---:|---:|---:|
| 16 KiB | 102,432 / 90,144 | 299 / 198 ms | 22 / 22 ms | 11 / 8 ms | 1,406 / 878 ms |
| 128 KiB | 274,464 / 262,176 | 306 / 218 ms | 21 / 14 ms | 12 / 7 ms | 704 / 877 ms |
| 512 KiB | 1,085,472 / 1,073,184 | 312 / 211 ms | 29 / 40 ms | 14 / 9 ms | 1,118 / 902 ms |

- [~] Two same-host observations per size; the base snapshot bytes differ between runs. This is initial evidence only, not a statistically supported RPO/RTO objective or a separate failure-domain recovery guarantee.
- [x] Standard CI run 52726069603: 343 passed, 3 skipped, 1 warning in 7.32 seconds.
- [~] MinIO runs on the same GitHub Actions host as the test. This proves S3 API compatibility, not independent-host/off-site recovery or a separate failure domain.
- [~] Conditional create-only writes prevent accidental overwrite, but do not provide WORM protection against a principal allowed to delete and recreate objects. S3 Object Lock/versioning and least-privilege IAM remain unimplemented.
- [~] Single-request PutObject is deliberately capped at 5 GiB. Multipart conditional publication is not implemented.
- [x] Test remote endpoint unavailable at connection time against MinIO client: fail closed with no local generation published.
- [~] Snapshot/manifest upload interruption and partial-object cleanup are covered by injected unit failures; a real mid-stream network interruption during live MinIO upload remains open.
- [ ] Test KMS integration, key rotation/recovery, Object Lock, versioning and least-privilege remote credentials.
- [ ] Implement remote audit replication and restore from a genuinely independent host or cloud failure domain.


## Independent-runner external S3 recovery probe — 2026-12-30

- [x] Add `hexahive/offhost_probe.py` for immutable remote generation publication and fresh-store restoration with exact marker-byte verification.
- [x] Add strict non-secret metadata validation and HTTPS-only S3 endpoint validation.
- [x] Add manual two-job workflow `.github/workflows/offhost-recovery-pilot.yml`; backup and restore run on separate `ubuntu-24.04` hosted runners.
- [x] Transfer only recovery metadata as an artifact; snapshot and manifest must be fetched from the external S3 endpoint by the restore runner.
- [x] Store SHA-256 runner-host fingerprints in metadata and reject a restore attempt when both jobs appear to use the same host; raw hostnames are not persisted.
- [x] Require explicit workflow_dispatch confirmation; require preconfigured external HTTPS endpoint, bucket and injected credentials.
- [x] Add unit tests for end-to-end fake-store publication/restore, marker equality, tampering, malformed metadata, no secret values in metadata, and HTTP rejection.
- [x] Standard CI run 52771960756: 351 passed, 3 skipped, 1 warning in 12.53 seconds.
- [x] Standard CI run 52772062635: 351 passed, 3 skipped, 1 warning in 7.88 seconds.
- [x] Final runner-fingerprint hardening run 52772410355: 353 passed, 3 skipped, 1 warning in 8.59 seconds.
- [~] External workflow has not yet been dispatched: no external S3 endpoint, bucket or credentials are configured in this session.
- [~] Current cross-runner probe uses a synthetic integrity-marker payload, not a real etcd snapshot. Do not mark independent etcd recovery complete.
- [ ] Execute against external S3 from two distinct hosted runners and record runner identities/run IDs.
- [ ] Replace synthetic probe payload with real authenticated etcd 3.7.5 snapshot and run EtcdRestoreProcessSupervisor on the second runner.
- [ ] Measure cross-runner RPO/RTO and verify remote snapshot and manifest remain unchanged.

## Real etcd snapshot + S3 read-back + off-host workflow hardening — 2026-12-30

This checkpoint supersedes the earlier synthetic-payload status in the preceding
independent-runner section. It does **not** claim independent-host recovery.

- [x] Correct the native etcd snapshot path: `etcdctl snapshot save` uses the native gRPC Snapshot service through a dedicated loopback mTLS Nginx endpoint; the HTTP JSON gateway remains separate.
- [x] Diagnose the live `PermissionDenied` response: etcd's Maintenance.Snapshot operation requires the root role. Keep normal marker writes under the least-privilege `hexahive` role and use a separate disposable root identity only for snapshot capture.
- [x] Local authenticated etcd 3.7.5 capture/restore: run `52806201299`, 5 integration tests passed. The run verifies a real snapshot, manifest/SHA-256, restore into a fresh directory, JWT authentication, exact binary marker bytes, process cleanup, and audit lifecycle.
- [x] Standard CI at the same local-recovery checkpoint: run `52806201700`, 353 passed, 4 skipped, 1 existing Starlette/httpx deprecation warning.
- [x] Real etcd snapshot through S3-compatible MinIO: the three-member pilot publishes the actual etcd 3.7.5 snapshot, reads it back into a fresh local store, and restores a separate etcd process. Run `52805952258`: 30 passed.
- [x] Repeat the real etcd + MinIO recovery matrix after adding expired-token and interrupted-download adapter tests. Run `52808520463`: 30 passed.
- [x] Repeat the MinIO S3 API integration. Run `52808520568`: 1 passed. This separate adapter integration fixture is not itself an etcd snapshot.
- [x] Latest standard CI after the failure-injection additions: run `52808520509`, 360 passed, 4 skipped, 1 existing Starlette/httpx deprecation warning.
- [x] Re-run standard CI after adding the final post-recovery S3 read-back check: run `52809553299`, 360 passed, 4 skipped, 1 existing Starlette/httpx deprecation warning.
- [x] Add unit tests for the off-host restore probe's post-snapshot marker absence check (present marker rejected; included marker must verify first). Latest standard CI run `52810088226`: 363 passed, 4 skipped, 1 existing Starlette/httpx deprecation warning.
- [x] Record the 13 failure-injection categories and distinguish mocked/adapter-level injections from live etcd/MinIO checks in `docs/offhost-recovery-failure-injection-matrix.md`.
- [x] Add deterministic S3 `ExpiredToken` and interrupted-download tests. The interrupted stream is closed, partial downloads are removed, and no local generation is published.
- [x] Retire the synthetic JSON off-host probe. `hexahive/offhost_probe.py` is now a compatibility alias to the real etcd probe; it cannot produce a synthetic snapshot.
- [x] Add `hexahive/offhost_etcd_probe.py`: create a temporary authenticated etcd 3.7.5 source with mTLS, capture through `EtcdSnapshotBackup`, publish via `RemoteBackupRepository`, and write only non-secret metadata to the workflow artifact.
- [x] Add snapshot-boundary evidence: write a binary marker before snapshot, write a second marker after snapshot, and require the second marker to be absent after restore. Record snapshot/source revisions and measured RPO/RTO.
- [x] Rework `.github/workflows/offhost-recovery-pilot.yml` into separate `publish-backup` and `restore-on-independent-runner` jobs on separate `ubuntu-24.04` hosted runners. Both install checksum-verified etcd 3.7.5 binaries; the restore job fetches the snapshot and manifest only from external S3.
- [x] Add a post-recovery second S3 read-back; compare manifest bytes, manifest SHA-256, snapshot SHA-256, and audit sequence to prove the remote generation is unchanged by the restore operation (execution still pending).
- [x] Require explicit workflow dispatch confirmation, HTTPS external S3 configuration, and a dedicated CI-only `HEXAHIVE_ETCD_ROOT_PASSWORD` secret. Do not use production credentials.
- [~] Local real etcd recovery and same-host MinIO publication/read-back are proven. The MinIO service and etcd cluster share one GitHub Actions host; this is not an independent failure-domain recovery result.
- [~] The independent-runner workflow has **not** been dispatched. No external S3 endpoint, disposable bucket, S3 credentials, or CI-only etcd root-password secret are configured in this session.
- [ ] Execute the real etcd workflow against an explicitly approved external HTTPS S3 test bucket on two distinct hosted runners; inspect full publish and restore logs and record both runner fingerprints.
- [ ] Verify on the second runner that the downloaded manifest/snapshot match the published SHA-256, the pre-snapshot marker is present, the post-snapshot marker is absent, JWT authentication succeeds, and etcd process/data cleanup completes.
- [ ] Record measured cross-runner RPO/RTO and confirm the remote generation remains unchanged after recovery.
- [x] Correct the source probe transport topology: run etcd on loopback HTTP, terminate mTLS at Nginx, expose the JSON gateway on 2379 and native gRPC on 2378, and route etcdctl snapshot/control calls through native gRPC.
- [x] Add conservative RPO capture bounds to metadata schema v3: timestamp immediately before snapshot capture, timestamp after the post-snapshot marker commit, and round elapsed milliseconds upward.
- [x] Add a real same-host end-to-end integration workflow using etcd 3.7.5, Nginx mTLS and disposable MinIO. Run `52815278455`: 1 passed; the complete publish and restore probes ran, including remote S3 publication/read-back, fresh-store restore, JWT authentication, exact marker validation, post-snapshot marker absence, process/data cleanup and unchanged remote generation.
- [x] Record JWT-enabled same-host MinIO probe measurements from run `52815278455`: RPO upper bound 209 ms, end-to-end RTO 537 ms, remote download/verify/publish 10 ms, etcd restore/process/marker verification 366 ms, snapshot 20,512 bytes. These are one disposable same-host trial, not independent-runner SLOs.
- [x] Verify the loopback-only insecure S3 test exception cannot be used for non-loopback HTTP endpoints; standard CI run `52815278440`: 372 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning.
- [x] Re-run standard CI after the integration test was given a unique module name. Run `52814165785`: 370 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning.
- [~] The same-host integration test varies the runner fingerprint only to exercise the restore guard; it does not demonstrate separate physical runners or an independent failure domain.
- [ ] Execute the real etcd workflow against an explicitly approved external HTTPS S3 test bucket on two distinct hosted runners; inspect full publish and restore logs and record both runner fingerprints.



## Validation service journal/replay consistency — 2026-12-30

- [x] Re-verify ValidationService, VoteRound, VoteJournal, and existing restart/concurrency tests at HEAD `33effa7ea2bbfc2c138c848db9c5347c8f4b87fa`.
- [x] Confirmed journal-first ordering: SQLite commit precedes in-memory round application; a process crash in this interval is recoverable by startup replay.
- [x] Harden in-process apply failure: after a durable journal commit, a failed VoteRound.submit now rebuilds volatile state from the authoritative journal before returning an error.
- [x] Add fault-injection regression: persisted vote remains visible after a simulated apply failure, state is replayed, and retry is idempotent.
- [x] Add restart regression for a quorum plus equivocation evidence; equivocated validator votes remain excluded after replay.
- [x] Clarify replay assertion: equivocation excludes only the affected validator; an independent validator ACCEPT vote remains counted while the overall round status is CONFLICT.
- [x] CI run 52825432381 exposed an incorrect expected count in the new replay test (377 passed, 1 failed, 5 skipped); implementation behavior matches the existing VoteRound exclusion rule. Corrected the regression assertion; a new full CI run is required before marking this checkpoint green.
- [~] Journal and in-memory update are not one atomic storage transaction; consistency is recovered by replay. A persistent replay failure is surfaced as a hard error and requires operator intervention.
- [~] Validator registry remains an in-memory admission/revocation source. Durable, versioned membership snapshots and historical key-revocation semantics are not yet implemented.
- [ ] Define immutable round-epoch membership snapshots and quorum policy hashes before introducing distributed HexaUnits.
- [ ] Add persistent registry storage and explicit key-rotation/revocation effective-time semantics.
- [ ] Design multi-process/distributed vote-journal replication and crash/replay semantics; SQLite journal remains local to one process/host.


### Immutable round membership and quorum snapshots — 2026-12-30

- [x] Add deterministic RFC 8785 round-policy snapshots containing schema version, network, round ID, epoch, sorted eligible validator key IDs and quorum threshold.
- [x] Derive a domain-separated SHA-256 policy hash from the canonical snapshot.
- [x] Persist the first policy snapshot in the local SQLite vote journal and refuse changed membership, epoch or quorum for an existing network/round pair.
- [x] Bind the policy snapshot before ValidationService replays or accepts votes.
- [x] Add tests for persistence across journal reopen, deterministic hash reuse, changed membership/quorum/epoch rejection, and service restart protection.
- [x] Standard CI run 52827588276 on commit `faa7b09f446a3345c1e880f57c10569552bf1354`: 382 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 9.69 seconds; workflow completed successfully.
- [~] This is a local immutable journal binding, not distributed consensus or a network-wide membership authority. The first process that binds a new round still relies on trusted local policy input.
- [ ] Define authenticated governance/authorization for creating new epochs and policy snapshots.
- [ ] Add persistent validator identity/key lifecycle and historical revocation effective-time semantics.
- [ ] Extend vote evidence schema to carry and cryptographically bind the policy hash/epoch, then define migration compatibility.

### Cryptographically policy-bound validation votes — 2026-12-30

- [x] Introduce explicit signed vote schema version 2 while preserving schema version 1 serialization and its original Ed25519 domain separator for historical evidence verification.
- [x] Bind schema-v2 vote fields into RFC 8785 canonical signed bytes with a separate domain separator, including network ID, transaction ID, payload hash, round ID, validator key ID, decision, reason codes, state version, issued-at timestamp, epoch and policy hash.
- [x] Require schema-v2 epoch and policy hash to match the immutable RoundPolicy in ValidationService before journal insertion or replay.
- [x] Enforce the same epoch and policy-hash binding directly in VoteRound.submit, preventing callers from bypassing the service-level policy check.
- [x] Keep schema-v1 signatures verifiable as historical evidence, but reject schema-v1 votes for policy-bound round admission and replay. No silent schema reinterpretation or automatic signature migration is performed.
- [x] Add regression coverage for schema-v2 signature verification, altered signed fields, wrong epoch, wrong policy hash, wrong round, legacy-v1 refusal, invalid signatures, policy-bound journal replay after restart, local TCP delivery, duplicate delivery, message reordering and process-level submissions.
- [x] Standard CI run 52832706551 on commit 8bbf179a1412c069f67c712dd2f4e15e02392760: 391 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 8.39 seconds; full workflow succeeded.
- [~] Historical schema-v1 events remain readable and independently verifiable through the legacy verifier path, but an active policy-bound service fails closed when it encounters schema-v1 events for that round. A formal archival/quarantine and operator-approved migration procedure is not implemented.
- [~] Policy snapshots and the vote journal remain local SQLite evidence; schema-v2 signatures do not establish distributed policy authorization or global consensus.
- [ ] Define a documented archival/quarantine and migration process for pre-v2 journal events without altering their original signed bytes.
- [ ] Implement authenticated governance authorization for new policy epochs and snapshots.
- [ ] Implement a durable validator identity/key lifecycle with historical revocation semantics.

### Durable validator registry and historical key validity — 2026-12-30

- [x] Extend ValidatorRegistry with optional file-backed SQLite persistence while retaining the in-memory mode for tests.
- [x] Persist validator registration and revocation as ordered lifecycle events with validator ID, key ID, public key, roles, registration version, effective timestamp and creation timestamp.
- [x] Add application-level SQLite triggers that reject UPDATE and DELETE against validator lifecycle events.
- [x] Reconstruct registry state and audit history after process restart; verify loaded public keys against their derived key identifiers.
- [x] Add atomic key rotation that appends the old-key revocation and replacement-key registration in one SQLite transaction and increments the validator registration version.
- [x] Define effective lifecycle timestamps as UTC Unix milliseconds and support historical resolve(key_id, at_time=...) checks.
- [x] Persist trusted vote acceptance time in the vote journal; verify current submissions at that time and replay historical votes against their original acceptance time rather than validator-controlled issued_at.
- [x] Migrate existing vote-journal databases by adding accepted_at and deriving a conservative millisecond timestamp from the existing created_at field for prior rows.
- [x] Preserve a vote accepted before a later key revocation during journal replay; reject subsequent submissions after the revocation effective time.
- [x] Add tests for registry restart, audit history, update/delete rejection, key rotation, historical validity after revocation, and vote-journal acceptance-time migration.
- [x] Standard CI run 52834226796 on commit a153154619af4ca16cf6a6568efee002a14e9772: 396 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 11.88 seconds; full workflow completed successfully.
- [~] The registry and journal remain local SQLite stores; there is no replicated membership authority or cross-host atomicity.
- [~] Append-only triggers protect against ordinary SQL UPDATE/DELETE operations, but a privileged owner of the database file can still alter the file or schema. This is not tamper-proof external audit storage.
- [~] Existing journal rows receive a migrated accepted_at derived from created_at at second precision; exact millisecond acceptance times exist only for events written after this migration.
- [~] Validator role changes are currently carried through key rotation; authenticated governance authorization for role or membership changes is not implemented.
- [ ] Define authenticated governance approval for registrations, role changes, revocations and epoch membership changes.
- [ ] Add independent replication, backup and recovery for validator lifecycle events and vote acceptance journals.
- [ ] Define an operator-approved archival/quarantine workflow for legacy schema-v1 vote evidence.

### Signed governance proposal and approval certificate prototype — 2026-12-30

- [x] Add RFC 8785 canonicalized, versioned governance policy snapshots and separate Ed25519 domain separators for genesis policy, proposal, approval, and certificate evidence.
- [x] Pin the local governance database to an explicit genesis-key-signed policy and reject reopening it under a different policy hash.
- [x] Add signed proposals binding proposal ID, network, governance epoch, policy hash, action, complete payload, proposer key, creation time, and expiry.
- [x] Add signed approvals binding proposal ID, network, governance epoch, policy hash, exact action/payload hash, approver key, assigned role, decision, and signing time.
- [x] Enforce threshold, required role coverage, rejection veto, proposal expiry, and distinct validator identities (different public keys belonging to one validator identity cannot increase quorum).
- [x] Produce portable governance certificates containing signed approval evidence and bind verification to the exact action and payload.
- [x] Add immutable proposal/approval record triggers and an append-only local audit hash chain.
- [x] Add 12 governance tests covering genesis trust, threshold, role coverage, duplicate identities, policy/epoch mismatch, exact payload binding, rejection veto, expiry, signed evidence tampering, policy immutability, and audit immutability.
- [x] Standard CI run 52836649569 on commit b77a6a6e50bd1db185cbb4f3fa618d96aa808511: 408 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 7.64 seconds; complete workflow succeeded.
- [~] Governance policy is currently pinned per local SQLite database. A signed governance-policy transition protocol for subsequent epochs is not implemented; opening under a different policy intentionally fails closed.
- [~] Governance audit and proposal stores are local SQLite only; no replicated authority, independent-host recovery, or tamper resistance against a privileged database owner is proven.
- [~] Governance proposal/approval/certificate primitives exist, but ValidatorRegistry and MembershipLedger mutation APIs are not yet in mandatory certificate-enforcement mode. Do not treat administrative mutation paths as fully protected.
- [x] Integrate certificate verification into ValidatorRegistry register, revoke, and rotate operations, with an explicit fail-closed `require_governance(authority)` mode after trusted genesis/bootstrap registration.
- [x] Integrate certificate verification into MembershipLedger proposal, commit, abort, and command projection paths so direct or alternate APIs cannot bypass governance when governance-required mode is enabled.
- [ ] Define and implement signed governance-policy epoch transitions, recovery, and conflicting proposal handling.
- [ ] Integrate certificate verification into MembershipLedger proposal, commit, abort, and command projection paths so direct or alternate APIs cannot bypass governance.
- [ ] Add end-to-end tests for unauthorized Coordinator/Guardian attempts, insufficient quorum, bypass APIs, restart during incomplete proposals, and replayed governance commands.

### Fail-closed governance enforcement for validator lifecycle — 2026-12-30

- [x] Add `ValidatorRegistry.require_governance(authority)` as an explicit post-genesis bootstrap gate bound to the exact registry instance.
- [x] Require a valid certificate for new `register`, `revoke`, and `rotate` mutations once the gate is enabled; missing or invalid certificates fail closed.
- [x] Bind registration certificates to validator ID, key ID, sorted roles, effective timestamp, and registration version.
- [x] Bind revocation certificates to validator ID, key ID, effective timestamp, and registration version.
- [x] Bind rotation certificates to old/new key IDs, validator ID, sorted roles, effective timestamp, and old/new registration versions.
- [x] Add tests for direct unauthorized register/revoke/rotate, authorized mutations, and certificate replay against a different mutation.
- [x] Standard CI run 52837161790 on commit 8b2dfade0dffd41077c82239756042817c4b79f5: 412 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 7.33 seconds; full workflow succeeded.
- [~] The registry remains in local memory/SQLite; governance approval evidence and validator lifecycle events are not replicated across hosts.
- [~] The governance-required gate is enabled explicitly after genesis/bootstrap. The default development constructor remains permissive unless the operator calls `require_governance`; production wiring must ensure this is enabled before serving mutations.
- [x] Add mandatory governance authorization to MembershipLedger propose/commit/abort and fenced command projection in governance-required mode.
- [ ] Implement signed governance-policy epoch transitions with an existing-policy approval quorum and recovery semantics.

### Fail-closed governance enforcement for membership lifecycle — 2026-12-30

- [x] Add an explicit governance-required mode to MembershipLedger, configurable at construction or enabled through `require_governance(authority)`.
- [x] Require exact `MEMBERSHIP_PROPOSE` certificates for group, revision ID, coordinator epoch, active/fencing manifests, actor, and reason.
- [x] Require exact `MEMBERSHIP_COMMIT` certificates for group, revision ID/hash, coordinator epoch, and actor in direct commit and fenced dispatcher paths.
- [x] Require exact `MEMBERSHIP_ABORT` certificates for group, revision ID/hash, actor, and reason.
- [x] Add lossless GovernanceCertificate dictionary serialization for fenced command-journal transport.
- [x] Include governance certificate evidence in MEMBERSHIP_COMMIT command payloads and reverify the signed approvals during projection.
- [x] Check certificate expiry against the authoritative command event creation timestamp during delayed projection replay, rather than invalidating a command merely because projection occurred later.
- [x] Add tests for direct proposal/commit/abort bypass attempts, valid certificates, projection re-verification, and certificate transport through the fenced dispatcher.
- [x] Standard CI run 52837679662 on commit 561cdbb7abc3ce3d85ca9da7774d7d55340bff34: 418 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 10.25 seconds; full workflow succeeded.
- [~] Governance enforcement remains opt-in at construction/bootstrap; production wiring must enable it before exposing registry or membership mutation endpoints.
- [~] Membership state and command journal remain local SQLite prototypes. No multi-host replicated governance authority or consensus-backed atomic commit is proven.
- [x] Implement signed governance-policy epoch transitions, including approval by the currently trusted policy, sequential epoch enforcement, explicit new genesis-key signature, active distinct approver identities, role coverage, and append-only policy history.
- [ ] Integrate governance authorization into any remaining administrative command/API surfaces and add a repository-wide bypass audit.

### Signed governance-policy epoch transitions — 2026-12-30

- [x] Add an explicit `GOVERNANCE_POLICY_TRANSITION` action requiring a certificate issued under the currently trusted governance policy.
- [x] Require the new policy to preserve network_id and advance exactly one epoch; reject epoch skips and cross-network transitions.
- [x] Require a genesis-key signature over the new canonical policy snapshot, bound into the old-policy-approved transition payload.
- [x] Validate the new genesis key and every new approver key at the transition effective time.
- [x] Require enough distinct active validator identities for the new threshold and prove required-role coverage using distinct identities; multiple keys for one validator do not increase the count.
- [x] Persist policy history with old/new policy hashes, canonical snapshots, new genesis signature, transition certificate evidence, effective timestamp, and append-only update/delete guards.
- [x] Update the active policy binding transactionally and reject concurrent or replayed transitions against a stale policy.
- [x] Verify that the new policy can reopen the database after transition and that the previous policy cannot reopen as current.
- [x] Add tests for successful transition/restart, epoch skip, network change, inactive approver, duplicate validator identities, and policy-history immutability.
- [x] Standard CI run 52838039578 on commit 1628f9af62ccaa13244bb305e2baea18ccd7a35f: 423 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 9.26 seconds; full workflow succeeded.
- [~] Policy history and governance audit are local SQLite only. No independent multi-host authority, replicated audit, or consensus-backed policy transition is proven.
- [~] A transition is authorized by the old policy and the new policy's genesis signature; operational key custody and recovery procedures remain deployment requirements.
- [x] Perform a repository-wide audit of administrative mutation and command entry points: HTTP API has no admin routes; IdentityDirectory, ValidatorRegistry, MembershipLedger and VoteJournal are governance-gated; coordinator lease/fencing and LocalKeyRegistry are explicitly separate from validator membership. Future command consumers must enforce action-specific certificates.
- [ ] Add independent multi-process and multi-host governance failover, equivocation, partition, and replay tests.

### Governance approval acceptance-time integrity — 2026-12-30

- [x] Record trusted approval acceptance time separately from the validator-declared signing timestamp.
- [x] Resolve approver key validity at the trusted acceptance time, preventing a revoked key from backdating an approval delivered after revocation.
- [x] Preserve approvals accepted before a later key revocation by verifying certificate evidence against the persisted acceptance receipt.
- [x] Add append-only approval receipt storage and include accepted_at in the hashed approval audit event and portable governance certificate.
- [x] Recover legacy acceptance receipts from matching audit records where available; approvals without trustworthy receipt evidence fail closed.
- [x] Add tests for late delivery after revocation, historical accepted approvals after revocation, receipt immutability, and legacy receipt recovery.
- [x] Standard CI run 52839344119 on commit 4da67d7c07c463e9a309c071ba01a2cc0cdda98e: 438 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 10.71 seconds; full workflow succeeded.
- [~] Acceptance timestamps are local SQLite receipt/audit evidence, not an external trusted timestamping service.

### Governance enforcement for identity directory and round policy

- [x] Close the IdentityDirectory admission/revocation bypass by binding it to the same ValidatorRegistry and GovernanceAuthority; governance-required mode delegates mutations to certificate-verified registry methods.
- [x] Make IdentityDirectory.build_registry return the shared authoritative registry in governance-required mode instead of creating a permissive copy.
- [x] Add append-only guards and lifecycle metadata to the local identity event projection.
- [x] Add `ROUND_POLICY_BIND` certificates binding network, round, epoch, eligible membership, quorum, and canonical policy hash.
- [x] Persist the round-policy governance certificate and reverify it before vote replay after restart.
- [x] Refuse to promote legacy round-policy rows without governance evidence into governance-required operation.
- [x] Add fail-closed and replay tests for direct policy binding, changed quorum, changed round, restart, legacy migration, and immutable policy rows.
- [x] Standard CI run 52839344119 includes these tests: 438 passed, 5 skipped, 1 existing warning; full workflow succeeded.
- [~] Governance-required mode remains explicit configuration; the default development constructors remain permissive. Production bootstrap must enable the shared authority on ValidatorRegistry, IdentityDirectory, MembershipLedger, and VoteJournal before exposing mutation APIs.

### Membership fencing and command-journal bypass closure — 2026-12-30

- [x] Disable direct `mark_ready` transitions in governance-required mode; READY now requires the pinned configured destination barrier.
- [x] Disable direct `commit` in governance-required mode; final activation must use the fenced dispatcher or trusted command-journal projection.
- [x] Pin the trusted fencing barrier and dispatcher instances; reject alternate barrier/dispatcher objects in the governance-required path.
- [x] Require the fenced dispatcher to read back the exact command, event ID, epoch, coordinator identity, and payload before applying a commit.
- [x] Bind MembershipProjectionConsumer to its command journal and require projected events to exactly match the trusted journal record.
- [x] Reject fabricated projection events, missing trusted command sources, and altered journal payloads.
- [x] Reorder commit flow so the actual fencing barrier establishes READY before the commit eligibility check.
- [x] Add tests for direct READY/commit bypass, alternate barrier, dispatcher read-back, trusted projection source, and forged event rejection.
- [x] Standard CI run 52840135319 on commit ba6522487fa9dc5600a64d2633161530ad31f8bb: 439 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 8.75 seconds; full workflow succeeded.
- [~] The trusted barrier, dispatcher and command-store instances must be wired by the deployment bootstrap. Governance-required construction without those dependencies fails closed at the affected operation.
- [~] The command journal is still a local SQLite-backed coordination prototype; read-back is not proof of replicated multi-host consensus.

### Unified governance runtime and authority pinning — 2026-12-30

- [x] Add `GovernanceRuntime` as a single fail-closed activation path for ValidatorRegistry, IdentityDirectory, MembershipLedger and VoteJournal.
- [x] Preflight the shared GovernanceAuthority/ValidatorRegistry binding, membership group, trusted destination barrier, fenced dispatcher and command-journal source before enabling mutation gates.
- [x] Pin the exact GovernanceAuthority instance in all four mutation stores; reject replacement by another authority while the runtime is active.
- [x] Pin the trusted barrier, dispatcher and command source in MembershipLedger; reject replacement with different instances.
- [x] Add tests proving runtime activation enables all mutation gates, missing certificates are rejected across all components, invalid dependencies fail before partial activation, and trusted authority replacement is rejected.
- [x] Standard CI run 52840590330 on commit abf9d15ea57806efc9fd6b0e4995226c458482b9: 442 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 10.77 seconds; full workflow succeeded.
- [~] GovernanceRuntime is a composition/bootstrap helper; the deployment entry point must instantiate and activate it before exposing any mutation API.
- [~] All authority stores and journals remain local SQLite implementations. This does not provide replicated governance, multi-host finality, or Byzantine fault tolerance.

### Repository-wide administrative mutation surface audit — 2026-12-30

- [x] Inspect HTTP API routes; only transaction submit/read and audit routes exist, with no validator/membership/quorum admin endpoints.
- [x] Inspect IdentityDirectory, ValidatorRegistry, MembershipLedger, VoteJournal and GovernanceAuthority mutation paths.
- [x] Inspect CoordinatorFenceStore, SQLite/etcd coordination adapters, DestinationFenceStore, etcd destination store, MultiDestinationFenceBarrier and FencedCommandDispatcher.
- [x] Classify LocalKeyRegistry as transaction-envelope trust only, not validator membership authority.
- [x] Classify coordinator lease claims and destination epoch installation as fencing/coordination state, not validator membership changes.
- [x] Confirm membership projection checks governance certificates and trusted command-journal provenance.
- [~] Future administrative command consumers must add action-specific certificate enforcement before applying state; generic command append alone is not authorization.
- [~] No production server currently wires GovernanceRuntime because the API has no administrative endpoints. Any future network/admin service must activate it before serving mutations.
- [~] Audit is a source-level review; it does not prove distributed or multi-host authorization.

### Local multi-process governance contention — 2026-12-30

- [x] Add separate-process concurrent approval submission against a shared SQLite governance database.
- [x] Verify only one process can record an approval for a validator identity; the competing process is rejected and the resulting certificate remains verifiable.
- [x] Add separate-process concurrent binding of two different RoundPolicy snapshots for the same network/round.
- [x] Verify exactly one policy wins the immutable journal binding and the competing policy is rejected.
- [x] Standard CI run 52840984107 on commit bfb5ca673fa4bb46496b5f9bc81154db6da508a0: 444 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 13.44 seconds; full workflow succeeded.
- [~] These are same-host, shared-SQLite multi-process tests. They do not prove independent-host, network-partition, replication, or distributed consensus behavior.
- [ ] Build independent HexaUnit multi-host governance/command-journal test environment.
- [ ] Test cross-host partitions, delayed/lost messages, process crashes, stale leadership, certificate replay, concurrent epoch transitions, and recovery.

### Strict-majority quorum and conflicting epoch transition prevention — 2026-12-30

- [x] Require a strict majority of configured approver keys in GovernancePolicy.
- [x] Validate genesis and transitioned policy thresholds against distinct validator identities, not public-key count.
- [x] Validate required-role coverage using distinct validator identities at the policy effective time.
- [x] Record the genesis policy effective timestamp; add a conservative legacy fallback for historical zero timestamps.
- [x] Add append-only per-identity policy-transition vote locks scoped to the previous policy hash.
- [x] Prevent one identity from approving competing epoch-transition proposals while a prior proposal remains OPEN or CERTIFIED and unexpired.
- [x] Mark a proposal REJECTED on a valid rejection vote; allow replacement transition proposals after rejection or expiry without deleting historical locks.
- [x] Migrate legacy transition locks from signed proposal records and trusted approval receipts; fail closed on conflicting legacy votes.
- [x] Add tests for strict majority, duplicate identities in genesis policy, competing transitions, rejection release, legacy history and process-level transition races.
- [x] Standard CI run 52842623406 on commit 195aa336d6774a6c546a032de4e71ac44f4bbae1: 448 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 8.63 seconds; full workflow succeeded.
- [~] Vote locks and policy state are local SQLite; independent hosts can still diverge until a replicated event log and peer protocol exist.
- [ ] Design and implement a replicated governance event envelope/log with sequence, previous-hash, policy binding, certificate evidence, idempotent apply and peer synchronization.

### Certified hash-linked governance event log — 2026-12-30

- [x] Add versioned GovernanceEvent envelope binding network, sequence, previous hash, action, exact payload, policy hash, governance certificate and creation time.
- [x] Hash canonical event bodies with domain separation `HexaHive:GovernanceEvent:v1\\x00`.
- [x] Add append-only GovernanceEventLog storage with contiguous sequence and previous-hash checks.
- [x] Verify event certificate/action/payload/network/policy bindings before append.
- [x] Make exact retries idempotent and reject conflicting same-sequence events, gaps, wrong previous hashes, tampering and wrong policy.
- [x] Add independent local-log replication tests proving identical certified events produce matching chain heads.
- [x] Add append-only database guards and paged full-chain verification.
- [x] Standard CI run 52843048926 on commit a3b33d591b9a19b4e623d92af73030b3d6b73867: 453 passed, 5 skipped, 1 existing Starlette/httpx deprecation warning in 10.73 seconds; full workflow succeeded.
- [~] The event log is a local evidence/replica primitive; only VALIDATOR_REGISTER currently has a state-machine handler. Peer transport, global ordering and distributed consensus are not implemented yet.
- [~] Implement idempotent GovernanceEventProcessor domain handlers: VALIDATOR_REGISTER, VALIDATOR_REVOKE, VALIDATOR_ROTATE and VALIDATOR_ROLE_CHANGE are implemented and CI-verified; the governance event processor's requested domain handlers are implemented; authenticated peer synchronization and independent multi-host consensus/finality tests remain open.
- [ ] Add authenticated peer synchronization and independent multi-host tests, including partitions, replay, divergent heads, delayed delivery and recovery.


### Durable governance event inbox and processor foundation

- [x] Add a persistent SQLite inbox keyed by deterministic event ID, with unique network/sequence and network/event-hash constraints.
- [x] Verify and append incoming events through the existing GovernanceEventLog before inbox insertion.
- [x] Add recovery reconciliation from the append-only event log if the process stops between log append and inbox insertion.
- [x] Add durable RECEIVED/APPLYING/APPLIED/FAILED_RETRYABLE/FAILED_PERMANENT states and retry counters.
- [x] Recover interrupted APPLYING rows after restart and dispatch registered handlers at least once.
- [x] Add tests for duplicate ingestion, restart recovery, log-to-inbox reconciliation, conflicting inbox records, missing handlers and retryable handler failures.
- [~] Handler dispatch is at-least-once, not exactly-once. Each state-mutating handler must be idempotent by event_hash; a crash after a side effect and before APPLIED can cause replay.
- [~] The inbox and governance event log are separate SQLite databases. Reconciliation repairs the append-to-inbox gap; no cross-database atomicity is claimed.
- [ ] Implement and test domain handlers for validator lifecycle, role changes, policy transitions, round-policy binding and membership changes.
- [x] Add historical policy/certificate verification against the exact policy snapshot and authenticated transition chain.
- [ ] Add authenticated peer synchronization.


### Durable VALIDATOR_REGISTER governance handler — 2026-12-31

- [x] Bind the exact canonical 32-byte Ed25519 public key (standard Base64) into the VALIDATOR_REGISTER certificate payload alongside the derived key ID, validator identity, roles, effective timestamp and registration version.
- [x] Use one canonical registration-payload builder in both ValidatorRegistry and IdentityDirectory admission.
- [x] Verify event integrity, action, current network/policy binding, exact certificate payload, event-time certificate validity, canonical public-key encoding, key ID, roles and registration version before applying registration.
- [x] Persist the registry lifecycle row and immutable event-hash application receipt in one local SQLite transaction.
- [x] Reject event-hash reuse with a different action or registration payload.
- [x] Add tests for successful dispatch, tampered key bytes, handler retry after registry commit, and replay after reopening the registry.
- [x] PR #2 CI run 52925414281: 462 passed, 5 skipped, 0 failed.
- [x] Main CI run 52925517061: 462 passed, 5 skipped, 0 failed.
- [x] PR #3 CI run 52926279003: 466 passed, 5 skipped, 0 failed.
- [x] Main CI run 52926380012: 466 passed, 5 skipped, 0 failed.
- [~] Registry event receipt and lifecycle row are atomic only within the same local SQLite database. Governance inbox and event log remain separate databases; delivery remains at-least-once.
- [x] Historical event certificates are verified against their exact policy snapshot; all policy-history rows are checked for canonical snapshots, hashes, genesis signatures at historical effective times, sequential epochs, previous-policy links, and transition certificates under the previous policy.
- [~] Implement VALIDATOR_REVOKE, VALIDATOR_ROTATE, VALIDATOR_ROLE_CHANGE, GOVERNANCE_POLICY_TRANSITION, ROUND_POLICY_BIND and MEMBERSHIP_CHANGE handlers: VALIDATOR_REVOKE and VALIDATOR_ROTATE are now implemented and CI-verified; role change and the remaining actions are open.
- [ ] Add independent-host peer synchronization, partition/replay recovery and distributed finality tests.


### Authenticated historical governance policy verification — 2026-12-31

- [x] Refactor certificate verification to run against an explicit policy snapshot without weakening threshold, role, identity, signature or payload checks.
- [x] Validate the full policy history from genesis through the active epoch, including canonical policy JSON, policy hashes, genesis signatures at effective time, approver membership at historical time, strict epoch increments and previous-policy hash continuity.
- [x] Verify every policy-transition certificate using the previous policy and the transition's effective timestamp.
- [x] Verify governance event certificates at event creation time and permit authenticated events from prior policy epochs to be appended and applied after a policy transition.
- [x] Validate policy history during GovernanceAuthority startup and after policy transitions; reject transitions predating the current policy effective time.
- [x] Add tests for historical VALIDATOR_REGISTER application after a policy transition and rejection of a broken policy-history link.
- [x] PR #4 CI run 52927542463: 468 passed, 5 skipped, 0 failed.
- [x] Main CI run 52927647048: 468 passed, 5 skipped, 0 failed.
- [~] Policy history and historical identity resolution remain local SQLite evidence. This does not provide replicated trust state, peer synchronization or distributed consensus.
- [ ] Add authenticated peer synchronization and independent multi-host policy-history verification tests.


### Durable VALIDATOR_REVOKE governance handler — 2026-12-31

- [x] Add strict event/action/network/policy-certificate and event-time target-identity verification for VALIDATOR_REVOKE.
- [x] Bind revocation to the exact key ID, validator identity, effective timestamp and registration version.
- [x] Persist the REVOKE lifecycle row and immutable event-hash receipt in one local SQLite transaction.
- [x] Make duplicate event delivery idempotent and reject event-hash/payload conflicts.
- [x] Add transaction-level guards so stale registry instances cannot persist a second revocation for an already-revoked key.
- [x] Add tests for successful dispatch, tampered certificate payloads, retry after commit and stale registry conflict rejection.
- [x] PR #5 CI run 52928414449: 472 passed, 5 skipped, 0 failed.
- [x] Main CI run 52928546453: 472 passed, 5 skipped, 0 failed.
- [~] Revocation receipts and lifecycle state are atomic only in the same local SQLite registry; inbox/event log remain separate and delivery remains at-least-once.
- [ ] Implement durable VALIDATOR_ROTATE handler with explicit public-key binding for the replacement key and atomic old-key revocation/new-key registration.


### Durable VALIDATOR_ROTATE governance handler — 2026-12-31

- [x] Add a canonical rotation certificate payload that binds replacement Ed25519 public-key bytes, not only the replacement key ID.
- [x] Bind old/new key IDs, validator identity, roles, effective timestamp, old registration version and new registration version into the exact approved payload.
- [x] Persist old-key REVOKE, new-key REGISTER and the immutable event-hash receipt in one local SQLite transaction.
- [x] Add strict historical-certificate validation and event payload/schema checks for the rotation handler.
- [x] Add transaction-level guards against stale registry projections and conflicting rotation events.
- [x] Add tests for atomic rotation, replacement-key tampering, retry after commit, stale registry conflict and certificate payload binding.
- [x] PR #6 CI run 52929251218: 477 passed, 5 skipped, 0 failed.
- [x] Main CI run 52929358427: 477 passed, 5 skipped, 0 failed.
- [~] Rotation receipts and lifecycle writes are atomic only in the local SQLite registry; the inbox/event log remain separate and delivery remains at-least-once.
- [ ] Implement VALIDATOR_ROLE_CHANGE with an atomic lifecycle receipt and historical certificate verification.


### Durable VALIDATOR_ROTATE governance handler — 2026-12-31

- [x] Add a canonical rotation certificate payload that binds replacement Ed25519 public-key bytes as well as old/new key IDs, identity, roles, effective time and registration versions.
- [x] Persist old-key REVOKE, new-key REGISTER and immutable event-hash receipt in one local SQLite transaction.
- [x] Add transaction-level guards against stale registry projections and conflicting rotation events.
- [x] Add strict historical-certificate validation and tests for atomic rotation, replacement-key tampering, retry after commit, stale registry conflicts and payload binding.
- [x] PR #6 CI run 52929251218: 477 passed, 5 skipped, 0 failed.
- [x] Main CI run 52929358427: 477 passed, 5 skipped, 0 failed.
- [~] Rotation receipt and lifecycle writes are atomic only in the local SQLite registry; inbox/event log remain separate and delivery remains at-least-once.
- [x] Implement VALIDATOR_ROLE_CHANGE with time-aware historical role projection and an atomic event receipt.


### Durable time-aware VALIDATOR_ROLE_CHANGE handler — 2026-12-31

- [x] Add an append-only SQLite role-event ledger separate from key lifecycle events, avoiding destructive migration of the existing lifecycle table.
- [x] Make ValidatorRegistry.resolve return roles as of the requested UTC Unix millisecond timestamp.
- [x] Preserve role history across registry restarts and use it for historical governance approval and validation-vote identity resolution.
- [x] Bind role-change approvals to validator identity, key ID, sorted role set, effective timestamp and registration version.
- [x] Persist role event and immutable event-hash receipt atomically in the validator registry database.
- [x] Add strict historical-certificate role-change handler and processor tests for before/after role state, restart recovery, replay after commit, tampering and removal of future role authorization.
- [x] PR #7 CI run 52930727956: 481 passed, 5 skipped, 0 failed.
- [x] Main CI run 52930865660: 481 passed, 5 skipped, 0 failed.
- [~] Role history is durable in local SQLite only; no replicated membership state or distributed consensus claim.
- [x] Implement GOVERNANCE_POLICY_TRANSITION event handler with atomic policy-history receipt.


### Durable GOVERNANCE_POLICY_TRANSITION event handler — 2026-12-31

- [x] Add an append-only event receipt table in the governance database.
- [x] Verify event integrity, previous-policy binding, historical certificate at event time, canonical new policy snapshot/hash, new genesis signature and transition effective time.
- [x] Persist policy history row, active policy binding, audit evidence and event-hash receipt in one governance SQLite transaction.
- [x] Make duplicate event delivery idempotent after crash, restart or policy advancement; reject event-hash/payload conflicts.
- [x] Refresh stale GovernanceAuthority policy projections from the durable binding/history before applying or replaying a transition event.
- [x] Add processor tests for successful transition, retry after commit, restart replay and tampered policy snapshot.
- [x] PR #8 CI run 52931833342: 484 passed, 5 skipped, 0 failed.
- [x] Main CI run 52931952736: 484 passed, 5 skipped, 0 failed.
- [~] Policy binding/history/receipt are atomic within the governance SQLite database only. Validator registry is a separate database; cross-database atomicity is not claimed.
- [x] Implement ROUND_POLICY_BIND handler with atomic VoteJournal binding and event receipt.
- [ ] Implement MEMBERSHIP_CHANGE handler, then authenticated peer synchronization and multi-host consensus/finality tests.


### Durable ROUND_POLICY_BIND governance handler — 2026-12-31

- [x] Extend VoteJournal with an append-only round-policy event receipt table.
- [x] Verify the historical governance certificate at event creation time and bind the exact canonical RoundPolicy snapshot/hash.
- [x] Persist immutable round-policy binding and event-hash receipt in one VoteJournal SQLite transaction.
- [x] Add optional VoteJournal injection to build_governance_handlers and strict ROUND_POLICY_BIND event validation.
- [x] Add tests for successful binding, crash/retry, restart replay, tampered snapshots and event-hash conflicts.
- [x] PR #9 CI run 52932557932: 487 passed, 5 skipped, 0 failed.
- [x] Main CI run 52932692349: 487 passed, 5 skipped, 0 failed.
- [~] The round-policy binding and receipt are atomic only in the VoteJournal database; governance DB, inbox/event log and registry remain separate stores.
- [x] Implement MEMBERSHIP_CHANGE event handler to create a governed PREPARING membership revision; keep fenced MEMBERSHIP_COMMIT as a separate later step.


### Durable MEMBERSHIP_CHANGE governance handler — 2026-12-31

- [x] Add an append-only membership event receipt table in the MembershipLedger database.
- [x] Verify MEMBERSHIP_CHANGE certificates against the historical governance policy at event creation time.
- [x] Atomically persist the PREPARING membership revision, PROPOSED audit event and governance event receipt in one SQLite transaction.
- [x] Make event replay idempotent and reject event-hash/payload conflicts.
- [x] Add optional MembershipLedger integration to build_governance_handlers and strict event schema, group, destination-set and metadata validation.
- [x] Keep the existing fenced READY/commit path separate; MEMBERSHIP_CHANGE does not commit membership or bypass coordinator fencing.
- [x] Add tests for governed revision creation, crash/retry, restart replay and tampered payload rejection.
- [x] PR #10 CI run 52933347962: 490 passed, 5 skipped, 0 failed.
- [x] Main CI run 52933451828: 490 passed, 5 skipped, 0 failed.
- [~] Membership proposal receipt is atomic only in the membership SQLite database; governance DB, inbox/event log and fenced command journal remain separate stores.
- [ ] Authenticated peer synchronization, multi-host state replication, network-partition tests and distributed consensus/finality remain unimplemented.


### Durable MEMBERSHIP_CHANGE governance handler — 2026-12-31

- [x] Add an append-only membership event receipt table in the MembershipLedger database.
- [x] Verify MEMBERSHIP_CHANGE certificates against the historical governance policy at event creation time.
- [x] Atomically persist the PREPARING membership revision, PROPOSED audit event and governance event receipt in one SQLite transaction.
- [x] Make event replay idempotent and reject event-hash/payload conflicts.
- [x] Add optional MembershipLedger integration to build_governance_handlers and strict event schema, group, destination-set and metadata validation.
- [x] Keep the existing fenced READY/commit path separate; MEMBERSHIP_CHANGE does not commit membership or bypass coordinator fencing.
- [x] Add tests for governed revision creation, crash/retry, restart replay and tampered payload rejection.
- [x] PR #10 CI run 52933347962: 490 passed, 5 skipped, 0 failed.
- [x] Main CI run 52933451828: 490 passed, 5 skipped, 0 failed.
- [~] Membership proposal receipt is atomic only in the membership SQLite database; governance DB, inbox/event log and fenced command journal remain separate stores.
- [ ] Authenticated peer synchronization, multi-host state replication, network-partition tests and distributed consensus/finality remain unimplemented.


### Authenticated governance peer synchronization — 2026-12-31

- [x] Add Ed25519-signed canonical request and response envelopes with domain separation and network binding.
- [x] Authenticate peers against active ValidatorRegistry identities and required validator role at message time.
- [x] Add durable append-only request/response nonce ledgers to reject replayed messages.
- [x] Bind responses to the exact outstanding request and detect chain divergence or requester-head changes while a request is in flight.
- [x] Validate event sequence/hash continuity and governance certificates before accepting events into the local append-only log.
- [x] Reconcile the receiver's durable processor inbox from the verified local event log after import.
- [x] Add two-peer integration tests for successful import, request replay, response replay, signature tampering, request binding and divergent histories.
- [x] PR #11 CI run 53012777074: 496 passed, 5 skipped, 0 failed.
- [x] Main CI run 53012875411: 496 passed, 5 skipped, 0 failed.
- [x] Signed peer synchronization is now carried over the TLS 1.3 mutual-authenticated HTTP transport added in PR #13; production PKI lifecycle and independent-host deployment remain open.
- [~] Peer tests use separate SQLite files in one CI host; independent-host/network-partition and distributed consensus/finality tests remain open.
- [~] Event-log append and inbox reconciliation are separate SQLite transactions; recovery is retryable, but no cross-database atomicity is claimed.


### Mutual-TLS governance peer transport primitives — 2026-12-31

- [x] Add TLS 1.3 server context requiring client certificates and trusted CA validation.
- [x] Add TLS 1.3 client context with CA-chain and hostname verification, client certificate and key.
- [x] Bind the peer certificate Ed25519 public key to the SAN URI validator key ID.
- [x] Enforce certificate validity time, active ValidatorRegistry membership and required role.
- [x] Add tests for TLS context requirements, valid registry binding, SAN/key mismatch, revoked identity and missing credentials.
- [x] PR #12 CI run 53013327794: 501 passed, 5 skipped, 0 failed.
- [x] Main CI run 53013446378: 501 passed, 5 skipped, 0 failed.
- [x] Live peer listener/client transport, TLS handshake, certificate-to-validator binding and governance sync integration are now implemented and tested in PR #13; production CA lifecycle and independent-host deployment remain open.


### Live mutual-TLS governance peer HTTP transport — 2026-12-31

- [x] Add an HTTP/1.1 peer server wrapped in TLS 1.3 with mandatory client certificates.
- [x] Add an HTTPS peer client with CA-chain and hostname validation.
- [x] Bind both TLS peer certificates to active ValidatorRegistry identities and required validator roles.
- [x] Require the TLS client identity to match the sender identity in the signed governance sync request.
- [x] Bind the server TLS identity to the remote identity before creating the signed request and validate the signed response through GovernancePeerSync.
- [x] Enforce request/response size caps, Content-Length framing, reject Transfer-Encoding and apply connection timeouts.
- [x] Add end-to-end local TLS handshake and governance event synchronization test between two peers.
- [x] Add transport policy and oversized-message tests.
- [x] PR #13 CI run 53038872039: 504 passed, 5 skipped, 0 failed.
- [x] Main CI run 53039020300: 504 passed, 5 skipped, 0 failed.
- [~] Integration test uses two peer instances in separate SQLite files on one CI host; independent-host, network partition, latency/loss and reconnect/restart tests remain open.
- [~] Production PKI issuance, rotation, revocation distribution, observability and peer discovery remain open.
