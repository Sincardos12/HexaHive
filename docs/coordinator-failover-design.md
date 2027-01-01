# Coordinator redundancy and failover design (proposal v0.1)

## Status

Design proposal only. No leader-election service, lease store, multi-host coordinator cluster, or failover behavior is implemented by this document. The existing `LocalTcpVoteCoordinator` remains a single-process localhost test harness.

## Goals

- Remove a single coordinator process as an availability bottleneck without giving coordinators unilateral authority over transaction validity.
- Prevent a paused or partitioned former coordinator from continuing to act after a replacement has taken leadership (split-brain fencing).
- Preserve fixed validator membership and the configured quorum for every validation round.
- Keep Guardian and Coordinator capacity protected from automatic scale-down, consistent with the project requirement.
- Make recovery auditable and deterministic.

## Responsibility separation

A coordinator is an orchestration and message-routing service. It may collect signed evidence, schedule work, relay messages, and report round progress. It must not:
- manufacture validator votes;
- change a round's eligible validator set or quorum after the round begins;
- turn a timeout into an acceptance;
- override equivocation evidence;
- unilaterally declare finality when the protocol has not reached its specified commit condition.

Validator signatures and the round protocol remain the source of validation evidence. Coordinator availability must not become a substitute for validator agreement.

## Recommended production direction

Use a mature, independently operated, consensus-backed coordination substrate (for example, an etcd cluster using its Raft implementation) for coordinator leadership metadata. Do not invent a custom lease/leader-election algorithm for production.

The coordination substrate should have an odd-sized quorum deployment across independent failure domains. Its own quorum and recovery assumptions must be documented separately from HexaHive's transaction-validation quorum. Loss of the coordination quorum means leadership changes stop; it must not cause HexaHive to lower its transaction quorum.

### Leadership record

The coordination service maintains one leader record per coordinator group:
- `group_id`
- `coordinator_id`
- lease identity and lease expiry as maintained by the coordination service
- monotonically increasing fencing epoch derived from the coordination service's ordered revision
- protocol/configuration version
- acquisition timestamp and audit correlation ID

A candidate may serve as active coordinator only after a linearizable compare-and-set successfully creates or updates the leader record under the service's lease semantics. The epoch must never be selected by a coordinator's local clock or local counter.

### Fencing requirements

Every coordinator-originated state-changing command carries the current fencing epoch and coordinator identity. The authoritative state transition layer must reject stale epochs.

A read-then-write check against a lease service is not sufficient if a stale coordinator can race between the check and the write. Production writes therefore need one of these explicitly proven designs:
1. the transaction/validation state machine is itself committed through a consensus log that orders coordinator commands and checks the epoch as part of the committed state transition; or
2. the storage system atomically compares and advances a persisted fencing epoch in the same transaction as the protected write, with a documented proof that all writers share that serialization boundary.

Do not deploy a design where separate storage hosts merely poll a lease and trust a cached leader flag. That permits stale-writer races.

## Failover state machine

1. **FOLLOWER** — coordinator has no leadership authority; it may relay read-only status.
2. **CANDIDATE** — requests leadership using the coordination service's atomic lease/CAS mechanism.
3. **ACTIVE(epoch)** — may issue bounded orchestration commands carrying its epoch.
4. **SUSPECT** — lease renewal or quorum connectivity is uncertain; stop accepting new state-changing work immediately.
5. **FENCED** — lease lost, a newer epoch observed, or authoritative store rejects the epoch. No writes or vote decisions are permitted.
6. **RECOVERING** — rebuild local caches from authoritative journal/log, verify configuration and round membership, then rejoin as follower or candidate.

A coordinator that cannot prove it still holds the lease must fail closed. It must not extend leadership based on local time alone.

## Round continuity and recovery

- Validator membership, transaction binding, round ID, and quorum threshold are immutable for an active round.
- Votes remain individually signed and durably recorded by the authoritative evidence store.
- A replacement coordinator reconstructs provisional round state by replaying and re-verifying durable vote evidence.
- Duplicate deliveries remain idempotent; conflicting signed votes remain visible as equivocation.
- If evidence is unavailable or inconsistent, the round remains pending/indeterminate. Recovery must not infer acceptance.
- A coordinator restart does not reset a round, clear equivocation, or mint a new validator identity.

## Failure behavior

| Failure | Required behavior |
|---|---|
| Active coordinator process crashes | Lease eventually expires; candidate may acquire a strictly newer epoch |
| Old coordinator resumes after pause | All protected writes with stale epoch are rejected |
| Network partition isolates active coordinator from coordination quorum | It stops state-changing work; no self-renewal |
| Coordination quorum unavailable | No new leader; existing components fail closed according to lease guarantees |
| Validator quorum unavailable | Round remains pending; coordinator failover cannot lower quorum |
| Journal/storage unavailable | No acceptance/finality claim; recover from durable authoritative evidence |
| Two candidates race | Coordination service serializes acquisition; at most one current leader record |
| Configuration mismatch on replacement | Replacement stays RECOVERING and cannot serve writes |

## Scaling and role protections

Coordinator replicas may scale out for stateless ingress, read-only status, and message relay. Leadership remains singular per coordinator group unless a future protocol explicitly supports sharded leadership with disjoint ownership.

Guardian and Coordinator capacity must not be automatically scaled down. Capacity removal requires an explicit maintenance procedure, health checks, and a safety margin. Scaling out coordinators does not increase validator quorum or transaction throughput by itself.

## Required implementation gates

1. Select and threat-model the coordination substrate and its failure-domain topology.
2. Specify leader-record schema, lease TTL/renewal behavior, revision/epoch semantics, and audit events.
3. Build a deterministic adapter interface so local tests can use a fake coordination service without pretending it is distributed.
4. Test simultaneous candidates, stale coordinator resumption, lease loss, partition, process crash/restart, and storage write races.
5. Prove fencing at the authoritative state transition boundary; a mocked lease test is not sufficient.
6. Run multi-host chaos tests across independent failure domains.
7. Document recovery point objectives, recovery time objectives, and operational procedures.
8. Conduct independent protocol and implementation review before production.

## Explicit non-claims

This proposal does not implement leader election, distributed locking, Raft, BFT, transaction finality, split-brain prevention in a running cluster, or high availability. The current SQLite journal and local TCP harness are not a production authority or distributed coordination system.


## Local fencing prototype (implemented, not production failover)

A first local implementation now exists in `hexahive/fencing.py`. It uses a single SQLite database and `BEGIN IMMEDIATE` transactions to:
- compare-and-increment a coordinator epoch from an explicitly supplied expected epoch;
- ensure simultaneous candidates using the same expected epoch cannot both claim it;
- atomically check the current coordinator identity and epoch in the same database transaction that appends a protected command;
- reject stale coordinator writes after a newer epoch is claimed;
- make command retries idempotent and reject reuse of a command ID with a different payload.

This is deliberately **not** a time-based lease and does not automatically detect a dead coordinator. A takeover requires an operator or a future trusted coordination adapter to authorize the next expected epoch. It is also not multi-host: every writer must use the same authoritative SQLite database, which is not an acceptable production distributed-storage design. The prototype demonstrates the fencing invariant at one local serialization boundary only.

The automated tests cover restart persistence, compare-and-set contention, stale-writer rejection, idempotent retries, conflicting command IDs, and non-finite JSON rejection. Passing these tests would validate only this local implementation.


### Durable command-journal replay (local prototype)

The local command journal exposes bounded, ordered cursor pagination through
`CoordinatorFenceStore.commands(group_id, after_event_id, limit)`. A consumer
can resume after the last event it successfully handled without loading the
entire journal into memory. The page size is bounded (1–1000), and cursors
must be non-negative integer event IDs.

This is not an exactly-once execution engine. The local prototype now
includes durable per-consumer checkpoints and a bounded command consumer.
If a consumer performs an external side effect and crashes before persisting
its checkpoint, it may receive the same event again. Handlers must therefore
make effects idempotent. The checkpoint and external side effect are not one
atomic transaction; delivery is at-least-once.


### Consumer checkpoints (local prototype)

The command journal now supports durable per-consumer checkpoints scoped by
coordinator group and consumer ID. A consumer reads events after its stored
cursor and calls `acknowledge` only after it has successfully handled an event.
Checkpoint updates are monotonic and are accepted only for an event that exists
in that group. A checkpoint is persisted independently of any external side
effect; therefore a crash between performing the side effect and acknowledging
the event can cause redelivery. Consumers must make side effects idempotent.
This is at-least-once replay support, not exactly-once execution.

The store explicitly rejects SQLite's plain `:memory:` mode because its
independent per-operation connections would otherwise see different databases.
Use a file-backed local database. This remains a single-host prototype.


## Coordination adapter boundary (local implementation)

The repository now defines a typed `CoordinationAdapter` contract in
`hexahive/coordination.py` with methods to read the current leader record,
atomically acquire a new epoch using compare-and-set semantics, and reject
stale leadership metadata.

Two adapters are provided:
- `SQLiteCoordinationAdapter`: wraps the existing single-host SQLite fencing
  prototype.
- `DeterministicFakeCoordinationAdapter`: a thread-safe in-process fake for
  deterministic tests, including unavailable-authority behavior.

The fake and SQLite adapters are test scaffolding and do not provide distributed
leases, leader election, Raft, or high availability. In particular,
`assert_leader` is an advisory read/check. It must not be used as the sole
guard before an unrelated write. A production state mutation must enforce the
fencing epoch atomically at its authoritative commit boundary.
