# Versioned destination membership and audit ledger

## Purpose

This module adds a local, durable revision ledger for the controlled membership
protocol. It distinguishes:

- **Active destinations**: eligible to receive newly routed writes.
- **Fencing participants**: every destination that must install the coordinator
  epoch before the membership revision can be committed.

An endpoint being removed from new routing remains a fencing participant during
drain and isolation. It is removed from the fencing set only in a later revision,
after external drain/isolation evidence has been established by the operator.

## State machine

`PREPARING -> READY -> COMMITTED` is the only commit path.
`PREPARING -> ABORTED` and `READY -> ABORTED` are allowed. Terminal states
cannot be reopened. Only one PREPARING/READY revision is permitted per group.

A revision records a monotonically increasing committed revision number,
coordinator epoch, sorted active/fencing manifests, actor, reason, previous
committed revision hash, and its own content hash. Aborted proposals do not
consume a committed revision number.

The caller must supply the complete installed fencing-participant set to
`mark_ready`. Missing or additional IDs fail closed. `commit` is rejected
unless the revision is READY. The caller must obtain this evidence from the
existing destination-side fencing barrier and authoritative destination stores;
the ledger itself cannot verify remote installation.

## Audit integrity

Every proposal and state transition appends an audit event. Events are linked
by SHA-256 hashes and protected against UPDATE/DELETE by SQLite triggers.
`verify_audit_chain` checks the event chain. This is tamper-evident within the
local database process model, not protection against a privileged attacker who
can replace the entire database or its schema. Export/signing and external
immutability are future work.

## Limits and next gates

This is a single-host SQLite prototype. It is not a distributed membership
consensus protocol, does not authenticate the actor field, does not prove a
destination has drained, and does not provide a cross-store atomic commit.
The next integration step is to connect READY evidence directly to
`MultiDestinationFenceBarrier` status and add recovery/chaos tests, followed by
a consensus-backed membership authority and multi-host testing.
