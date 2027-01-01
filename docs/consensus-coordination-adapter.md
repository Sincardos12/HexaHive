# Consensus-backed coordination adapter — implementation specification

Status: design specification plus an etcd adapter code prototype and passing same-host three-member CI pilot. No persistent etcd cluster, independent-host deployment, cloud resources, or production service is deployed.

## 1. Purpose and non-goals

HexaHive needs one authoritative ordering point for coordinator leadership, fencing epochs, membership-commit commands, and replayable control-plane events. A production adapter must preserve the safety property that a coordinator holding an old epoch cannot append an authoritative command after a newer epoch has taken effect.

This layer coordinates control-plane authority. It is not the transaction-validation consensus protocol, does not choose validator quorum, and does not make Hexagon data storage a blockchain. Hexagons remain storage partitions; HexaUnits perform processing.

## 2. Required invariants

1. **Single current epoch per group.** For a coordinator group, the authority exposes one monotonically increasing epoch and at most one coordinator identity for that epoch.
2. **Atomic leader-fenced append.** Checking group, coordinator identity, and epoch and appending a command MUST be one linearizable transaction in the same consensus-backed authority. A read followed by a separate write is insufficient.
3. **No quorum, no authority.** If the coordination service cannot establish a quorum or cannot provide a linearizable result, leadership acquisition and protected command appends fail closed.
4. **No local fallback.** Production must never silently fall back to SQLite, a process-local cache, wall-clock assumptions, or an eventually consistent replica for authoritative writes.
5. **Idempotent command identity.** Group plus command ID is unique. Repeating the same command returns the original event; reusing the ID with different canonical payload or leader identity is a conflict.
6. **Monotonic destination fencing.** Every authoritative destination rejects writes carrying an epoch lower than its installed epoch, and binds an epoch to one coordinator identity.
7. **Fixed validation policy.** Coordinator failover cannot change validator membership, transaction binding, or quorum threshold for an active validation round.
8. **Auditable ordered history.** Control-plane events have stable ordered revisions/cursors and can be replayed after restart without silently skipping events.

## 3. Logical data model

Keys/records are scoped by group ID:

- leader: coordinator ID, epoch, lease ID, coordination revision
- commands/command ID: event ID, group ID, coordinator ID, epoch, payload, payload hash, created revision
- membership/revision ID: immutable revision proposal and manifest hash
- consumer checkpoints/consumer ID: last acknowledged event cursor
- barrier/epoch/destination ID: destination install acknowledgement and manifest hash

The authority's native revision/term is recorded for diagnostics, but HexaHive's explicit epoch remains the fencing token propagated to destinations. Event cursors must be monotonic within a group; do not assume unrelated key revisions form a contiguous event sequence.

## 4. Adapter contract

The existing CoordinationAdapter.assert_leader() is advisory and cannot authorize a separate database write. The local Python contract now includes an atomic command-journal operation, conceptually:

    append_if_leader(leader_record, command_id, canonical_payload) -> CommandReceipt

The implementation must atomically:
- verify current coordinator identity and epoch;
- verify leadership lease is still valid under the authority's semantics;
- check idempotency/conflict for command ID;
- append the command and return its stable receipt.

The local CoordinationAdapter exposes append_if_leader and renew_leadership; SQLite and fake implementations satisfy the same typed interface. The EtcdCoordinationAdapter prototype uses etcd compare transactions and lease operations. The dispatcher accepts only one adapter authority. These code paths are tested in a same-host three-member etcd cluster, but are not yet production-ready or independently hosted.

The Python contract now also includes explicit lease renewal. The code prototype in hexahive/etcd_coordination.py implements the current interface with etcd v3 transactions:
- read_leader(group_id): one read-only transaction reads the persistent epoch register and leased leader record at one revision;
- acquire_leadership(...): a lease is granted, then one compare transaction checks the epoch register and absent leader key before writing the next epoch and leased leader record;
- renew_leadership(leader_record): the process-owned lease handle is refreshed and the current leader record is rechecked;
- append_if_leader(...): one transaction compares the full leader record and command-key absence before writing a canonical command record;
- duplicate command retry: a second linearizable transaction compares the current leader and reads the existing command, returning its create revision only if the stored canonical command is identical.

The adapter accepts an already-configured etcd3gw-compatible client. The optional helper in hexahive/etcd_auth.py supplies an EtcdJWTSession that authenticates over the configured TLS/mTLS endpoint and proactively refreshes tokens using a monotonic local deadline; it fails closed if authentication fails and retries one 401 with a fresh token. Credentials remain in memory and must be supplied by a secret manager. The helper is an optional dependency, not part of core runtime requirements. The adapter still does not store JWT signing keys or provide a background lease-renewal scheduler. Callers must renew coordinator leases before TTL expiry and stop protected work whenever renewal cannot be confirmed. Lease handles are process-local; a restarted coordinator must reacquire a new epoch.

The broader control-plane contract still needs:
- install_or_confirm_membership_manifest(...);
- a command-journal retention/archive policy and bounded storage lifecycle; current prototype retains command keys indefinitely.
- explicit graceful release in the shared adapter protocol (the etcd prototype currently exposes revoke_leadership as an adapter-specific operation).

All unavailable, ambiguous, stale, unauthorized, or non-linearizable outcomes must be explicit errors. Callers must not treat timeouts as success. A timeout after an append is an unknown outcome; retry with the same command ID and payload to resolve idempotently.

## 5. etcd pilot requirements

The provisional candidate is etcd v3.7.5 (latest stable patch listed on 2026-12-29) with its Raft-backed keyspace and transactional compare/put operations. Recheck and repin the latest supported patch immediately before the pilot. This is a pilot recommendation, not a deployment decision.

A pilot adapter should use a single etcd transaction to compare the leader key's existence, value (coordinator ID, epoch, lease ID), and modification revision, then put the command record and per-group event sequence together. Leadership acquisition must compare the previously observed epoch/revision and atomically increment the epoch while creating/attaching the lease. A lease-expiry deletion and a protected append must be ordered by the authority: if the leader key no longer matches, the append fails. Lease keepalive is performed only while the client can communicate with the authority; the coordinator must stop protected work when renewal cannot be confirmed.

The etcd v3.7 KV API documents strict serializability and atomic transactions. Watch operations are not linearizable, so watches may wake consumers but cannot be the source of truth; recovery uses a linearizable range read from a durable revision/cursor. Timeouts and connection loss after a transaction create an unknown outcome; retry the same group/command ID and canonical payload to resolve idempotently.

The official integrations list identifies Go `etcd/client/v3` as the maintained etcd client. OpenStack's Python `etcd3gw` 2.8.0 is a recently released third-party client for the v3 gateway and is the first Python compatibility-spike candidate. Its RBAC token handling, mTLS behavior, transaction request support, and lease refresh semantics must be verified before adoption; use the official Go client if any critical behavior is unclear. See `docs/etcd-client-compatibility.md`.

Before implementation, provisionally target etcd v3.7.5 (release listed on 2026-12-29) and verify exact transaction, lease, watch, compaction, authentication, and client-library semantics against that release's official documentation. Recheck the latest supported patch and security advisories immediately before pilot setup. Do not rely on this design text as a substitute for version-specific verification.

## 6. Destination fencing boundary

An etcd transaction cannot atomically fence a write to an unrelated SQL database, object store, or Hexagon storage engine. Therefore every destination that accepts coordinator-authorized mutations must enforce the epoch at its own commit boundary:

- install a newer group, epoch, coordinator ID, and manifest hash barrier;
- persist the barrier durably;
- compare the supplied epoch and coordinator identity in the same transaction as each protected mutation;
- reject stale, missing, mismatched, or uninstalled tokens;
- make retries idempotent by command ID;
- expose a live current-fence read for barrier reconciliation.

A multi-destination rollout is complete only when every destination in the immutable fencing manifest confirms the exact epoch and coordinator. Partial installation means the new leader remains unable to issue protected mutations. A destination that is unreachable must not be assumed fenced.

## 7. Lease, partition, and recovery semantics

- A coordinator that loses confirmed access to the coordination quorum stops state-changing work. It may serve explicitly stale/read-only diagnostics only if those responses are marked as such.
- Lease expiry is decided by the coordination authority, not by a coordinator's local clock.
- During a partition, only the side with a valid quorum can advance leadership or append commands. Minority partitions cannot claim authority.
- A replacement leader acquires a strictly newer epoch, completes the destination fencing barrier, then resumes command dispatch.
- A resumed old process is rejected by the atomic command append and by every destination fence.
- If the service is unavailable during startup, the coordinator remains RECOVERING and cannot accept protected work.
- Consumers replay from durable checkpoints. Delivery is at-least-once; handlers and external effects must be idempotent. Do not claim exactly-once side effects unless the effect and checkpoint share one atomic transaction.
- Watch streams are hints for low-latency updates, not the sole recovery source. After disconnect/compaction, consumers perform a consistent range read from their durable cursor or restore a verified snapshot and resume.

## 8. Security and operations

Pilot and production gates:
- TLS for all client/server and peer traffic; mTLS for service identity on both client and peer connections.
- Explicitly enable RBAC; etcd does not enable RBAC or transport authentication by default.
- Least-privilege RBAC: coordinators cannot administer cluster membership or read unrelated secrets.
- Separate operator/admin identities from runtime identities.
- Rotate certificates and credentials; document revocation and emergency rotation.
- Bound request sizes, command payloads, concurrency, retries, and watch queues.
- Apply per-client quotas/rate limits and backpressure; avoid unbounded in-memory buffering.
- Encrypt backups and restrict restore access; test snapshot restore and disaster recovery.
- Monitor quorum health, leader changes, lease renewals, transaction failures, watch lag/compaction, barrier completion, stale-writer rejections, and consumer lag.
- Audit administrative changes and export tamper-evident logs to an independent destination.
- Do not expose the coordination endpoint publicly without a reviewed network and identity boundary.

## 9. Required conformance and fault tests

The adapter is not eligible for integration until tests cover:
1. two candidates racing from the same expected epoch: exactly one succeeds;
2. stale coordinator append after takeover: rejected atomically;
3. timeout after successful append: same-ID retry returns the original receipt;
4. same command ID with changed payload: conflict;
5. lease expiry while coordinator is paused: resumed old process cannot append;
6. loss of quorum: no leadership acquisition or protected append;
7. network partition: minority side cannot make progress as leader;
8. process crash between append and projection: replay repairs projection without duplicate event;
9. destination unavailable during barrier: readiness false and no protected dispatch;
10. destination epoch regression/rebinding: rejected;
11. watch disconnect and compaction: cursor-based recovery has no silent gap;
12. snapshot restore: leader epoch, command journal, membership manifest, and checkpoints remain mutually consistent;
13. unauthorized client and malformed/oversized payload: rejected and audited;
14. rolling restart and version skew: no downgrade of safety semantics.

Tests must run against a real isolated multi-member cluster across independent processes and failure domains. Deterministic fakes remain useful for unit tests but are not evidence of distributed safety.

## 10. Rollout sequence and release gates

1. Freeze the adapter contract and error semantics.
2. Pin etcd release/client and threat-model topology, quorum placement, backup, and failure domains.
3. Build an isolated, non-production pilot with TLS/mTLS and RBAC.
4. Implement atomic append_if_leader in the coordination keyspace.
5. Implement durable command replay/checkpoints and compaction recovery.
6. Integrate destination fencing and manifest-bound multi-destination barriers.
7. Run conformance and fault-injection tests, then independent multi-host chaos tests.
8. Review security, operations, backup/restore, and cost.
9. Only after explicit approval, consider production deployment.

No cloud resources, paid services, or production deployment are authorized by this specification.

## 11. Current implementation boundary

The repository currently has a local SQLite fencing store, local coordination adapter/fake, destination fencing prototypes, multi-destination barrier orchestration, membership ledger, dispatcher, and replay tests. These validate local code paths and ordering invariants under the tested setup. They do not prove Raft, distributed leases, multi-host fencing, partition safety, decentralization, transaction finality, or production availability.


## Implementation checkpoint — atomic append contract

The Python adapter contract now includes `append_if_leader(leader_record, command_id, payload)`. The local SQLite adapter delegates this operation to the existing SQLite fence store, where leader identity and epoch are checked in the same transaction as command insertion. The deterministic fake implements a lock-protected equivalent for unit tests, including command-ID conflict handling and epoch binding. The dispatcher now calls this single adapter operation rather than performing an advisory assertion followed by a separate append.

This closes the interface gap in the local prototype; it does not make the fake or SQLite adapter distributed. A future etcd adapter must implement the operation with a single linearizable transaction in the etcd authority. Destination-side fencing remains required for mutations in external stores.


## Implementation checkpoint — adapter contract and race tests

- [x] Add `append_if_leader` to the typed coordination adapter protocol.
- [x] Implement the local SQLite adapter operation through the atomic fenced command journal.
- [x] Implement deterministic fake behavior for idempotency, payload conflicts, and epoch binding.
- [x] Make the dispatcher use one adapter as its sole coordination and command authority.
- [x] Add tests for stale-epoch rejection, command retries/conflicts, and command-ID reuse across epochs.
- [x] Race an old coordinator append against a new leadership acquisition; the old append is either ordered before takeover or rejected, and is always rejected on a later stale retry.
- [ ] Implement and test the equivalent operation against a real multi-member consensus service.

The local CI suite validates the above code paths. It does not validate Raft,
lease expiry, quorum-loss behavior, independent-host partitions, or production
availability. The etcd pilot remains a separate, unstarted infrastructure gate.


## Version-specific evidence — reviewed 2026-12-29

- Release baseline: etcd v3.7.5 is the latest stable patch listed on the official releases page at the review date. Recheck before pilot; do not treat this as a permanent pin.
- Atomicity: v3.7 transactions atomically evaluate comparisons and apply the success branch. The KV API documents strict serializability.
- Watches: etcd explicitly does not guarantee linearizability for watch operations. Use watches only as hints; use linearizable reads and durable revisions for recovery.
- Security: TLS/client-certificate authentication and RBAC are not enabled by default. Both client-to-server and peer-to-peer security must be explicitly configured and tested.
- Client: the official maintained v3 client is Go `etcd/client/v3`; Python alternatives listed by etcd are third-party. No client dependency has been selected or installed.

Official references:
- https://github.com/etcd-io/etcd/releases
- https://etcd.io/docs/v3.7/learning/api/
- https://etcd.io/docs/v3.7/learning/api_guarantees/
- https://etcd.io/docs/v3.7/op-guide/security/
- https://etcd.io/docs/v3.7/op-guide/authentication/rbac/
- https://etcd.io/docs/v3.7/integrations/
- https://go.etcd.io/etcd/client/v3


## Client compatibility decision gate

The Python-first candidate is OpenStack `etcd3gw==2.8.0` (released 2026-11-23, Python >=3.11). It must pass an isolated v3.7.5 compatibility spike for atomic compare-and-append, lease renewal/expiry, mTLS, RBAC authentication, timeout ambiguity, and quorum-loss fail-closed behavior before a runtime dependency is added. The official Go `etcd/client/v3` remains the fallback. See `docs/etcd-client-compatibility.md` for the evaluation matrix. No client has been installed or selected.


## Etcd adapter implementation checkpoint — 2026-12-29

- [x] Add an etcd-backed adapter with a persistent per-group epoch register and a lease-attached leader key.
- [x] Add bounded command-journal reads ordered by create revision, using immutable command mod revisions as the resume cursor.
- [x] Add durable per-consumer checkpoints with event existence checks and compare-and-set monotonic advancement.
- [x] Add an adapter-backed at-least-once CoordinationCommandConsumer that checkpoints only after successful handler completion.
- [x] Atomically acquire leadership by comparing both the expected epoch and absent leader key, then writing the next epoch and leader record in one transaction.
- [x] Bind the lease ID into the leader record and compare the full record on every protected append.
- [x] Add explicit lease renewal and fail-closed behavior when the process has no lease handle, renewal fails, or the leader record is stale.
- [x] Append command records with canonical JSON, SHA-256-derived command key paths, and idempotent retry resolution using the key's create revision.
- [x] Add unit tests for lease loss, process restart, epoch monotonicity, concurrent claims, duplicate retry, and payload conflicts.
- [x] Add live tests in the three-member etcd pilot for claim, renew, append, idempotency, stale epoch rejection, and concurrent leadership claim.
- [x] Latest live three-member CI pilot: 12 tests passed; standard CI: 189 tests passed, 2 optional integration modules skipped.
- [~] Same-host containers only; independent hosts, network partitions, key/token lifecycle, production destination fencing, and operational security remain release gates.


### JWT session lifecycle checkpoint — 2026-12-29

- [x] Add an optional requests-based EtcdJWTSession with proactive token refresh using a monotonic local deadline.
- [x] Block the request when token acquisition/refresh fails; do not silently reuse a cached token after refresh failure.
- [x] Retry one HTTP 401 after obtaining a fresh token; do not retry RBAC permission-denied responses.
- [x] Live-test proactive refresh with a deliberately short local refresh window and verify invalid credentials fail closed.
- [~] The live test forces a refresh before the server-side token expiry; actual expiry, token revocation, auth-policy revision changes, and signing-key rotation remain separate tests.


## Membership command integration checkpoint — 2026-12-29

The three-member etcd live test now exercises the membership workflow end to end:

1. Acquire an etcd-backed coordinator lease through FencedCommandDispatcher.
2. Install the leader epoch at two local DestinationFenceStore instances through MultiDestinationFenceBarrier.
3. Propose a versioned MembershipLedger revision and mark it READY only from the completed barrier.
4. Commit the first revision through MembershipLedger.commit_via_dispatcher, placing the authoritative membership command in the etcd journal.
5. Simulate a crash after appending a second membership command but before updating its local projection.
6. Replay both events through CoordinationCommandConsumer; the already-committed first event is idempotent, and the second revision is projected and checkpointed.

The live cluster workflow passed 13 tests including this integration. The destination stores, barrier journal, and membership projection remain local SQLite files on the same CI host; this test does not yet prove distributed destination fencing or cross-host membership rollout.
