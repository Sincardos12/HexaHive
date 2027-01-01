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
3. Dispatch through the adapter's single `append_if_leader` operation.
4. In the SQLite adapter, `CoordinatorFenceStore.append_command` checks both
   coordinator identity and epoch inside the same `BEGIN IMMEDIATE` transaction
   that inserts the command journal record.

The dispatcher accepts only one adapter and no separate store handle. This
prevents an accidental configuration in which leadership is read from one
authority while commands are appended to another. The atomic append, not an
advisory metadata read, is the safety boundary.

## Scope and limitations

- This proves the local SQLite command-journal boundary only.
- It does not fence writes to other databases, object stores, APIs, or external
  side effects. Those systems need their own atomic fencing enforcement or an
  idempotent transactional outbox/consumer design.
- The dispatcher accepts a single adapter authority. The SQLite adapter wraps
  the fence store that owns both leadership state and the command journal.
- The deterministic fake adapter is useful for contract tests; its command
  journal is process-local test state, not a durable authority.
- This is not multi-host consensus, distributed leader election, a lease
  service, or production failover.
- Command consumers remain at-least-once; handlers must be idempotent.

## Required next proof

Before a distributed coordinator is considered safe, implement a consensus
backed coordination substrate and ensure its monotonically increasing fencing
token is checked atomically by every authoritative state store. Then test
stale process resumption, partitions, delayed messages, leader replacement,
and independent-host failures.
