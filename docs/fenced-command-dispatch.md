# Fenced coordinator command dispatch

## Decision

Coordinator leadership metadata is not sufficient authorization for a state
mutation. A read/assert followed by an unrelated write has a time-of-check to
time-of-use race. Therefore every protected command must carry the coordinator
identity and monotonically increasing fencing epoch to the authoritative
commit boundary.

The local prototype implements this with `FencedCommandDispatcher`:
1. Read the current epoch through the coordination adapter.
2. Acquire the next epoch with compare-and-set semantics.
3. Before dispatch, perform an advisory adapter assertion for fast rejection.
4. Append through `CoordinatorFenceStore.append_command`, which checks both
   coordinator identity and epoch inside the same `BEGIN IMMEDIATE` transaction
   that inserts the command journal record.

The atomic store check, not step 3, is the safety boundary. A stale coordinator
cannot append after a newer epoch has been committed to the same authoritative
SQLite store.

## Scope and limitations

- This proves the local SQLite command-journal boundary only.
- It does not fence writes to other databases, object stores, APIs, or external
  side effects. Those systems need their own atomic fencing enforcement or an
  idempotent transactional outbox/consumer design.
- The SQLite adapter and fence store must refer to the same database authority.
- The deterministic fake adapter is useful for failure-contract tests, but it
  cannot establish a relationship with a separate authoritative store.
- This is not multi-host consensus, distributed leader election, a lease
  service, or production failover.
- Command consumers remain at-least-once; handlers must be idempotent.

## Required next proof

Before a distributed coordinator is considered safe, implement a consensus
backed coordination substrate and ensure its monotonically increasing fencing
token is checked atomically by every authoritative state store. Then test
stale process resumption, partitions, delayed messages, leader replacement,
and independent-host failures.
