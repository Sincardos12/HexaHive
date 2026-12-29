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

The preferred `mark_ready_from_barrier` path reads the existing
`MultiDestinationFenceBarrier` journal, checks the leader group and epoch,
checks coordinator identity, requires an exact match between the barrier's
destination IDs and the revision's fencing manifest, and requires the barrier
to report COMPLETE and ready. Missing, partial, stale, or mismatched evidence
fails closed. The lower-level `mark_ready` method remains available for unit
tests and controlled adapters; its supplied ID list is not independent proof
of remote installation. `commit` is rejected unless the revision is READY.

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
The local READY path is now connected to `MultiDestinationFenceBarrier`
status. Remaining gates are crash/partition recovery, stronger authenticated
operator evidence, a consensus-backed membership authority, and multi-host
testing.


## Live-barrier commit guard

A READY record is not a permanent leadership lease. A newer coordinator epoch
can fence the old coordinator after a revision becomes READY but before it is
committed. For that reason, the guarded `commit_from_barrier` path re-reads
the live barrier and authoritative destination fences immediately before the
membership commit. A stale or unreachable barrier fails closed. The lower-level
`commit` method is retained for isolated ledger tests and must not be used as
the production authorization boundary.

The barrier's readiness check now compares every destination's current
`(epoch, coordinator_id)` with the requested leader, in addition to checking
the durable acknowledgement journal. This prevents a delayed old acknowledgement
from making an obsolete epoch appear ready after a newer epoch has taken over.


**Atomicity limitation:** `commit_from_barrier` revalidates the live destination
fences immediately before the local SQLite membership commit, but the
revalidation and membership write are still two separate database operations.
A takeover can theoretically occur in the narrow interval between them.
Therefore this is a useful fail-closed prototype guard, not a proof of
linearizable membership commit. Production must serialize leadership,
membership revision, and the authoritative commit in one consensus-backed
state machine/transaction boundary, or use an equivalent protocol with a
formally reviewed fencing guarantee.


## Authoritative membership commit through the fenced command journal

The preferred local commit path is now `commit_via_dispatcher`:

1. It rechecks the live destination barrier and exact fencing manifest.
2. It creates a deterministic command ID from the group and revision ID.
3. It submits a `MEMBERSHIP_COMMIT` command through
   `FencedCommandDispatcher`.
4. The coordinator command journal atomically checks the current coordinator
   identity/epoch and appends the membership command in the same SQLite
   transaction.
5. The local membership ledger records the command event ID in its COMMITTED
   audit event as a projection of that authoritative command.

If the process stops after the command append but before the local projection
update, retrying uses the same command ID and payload; the command journal's
idempotency behavior returns the existing event rather than creating a second
commit. The local projection can then be completed. A regression test simulates
this exact crash window and verifies that only one authoritative command exists
and the audit projection records its event ID.

This gives the local prototype a clear ordering authority: a coordinator
takeover that wins before the command append rejects the old coordinator; a
membership command appended before takeover is ordered before the takeover.
The command journal and SQLite adapter are still single-host prototypes. A
production implementation must place the same compare-and-append rule inside
the selected consensus-backed control-plane state machine, and consumers must
project committed membership events idempotently.


## At-least-once membership projection consumer

`MembershipProjectionConsumer` reads the ordered fenced command journal in
bounded pages. It applies only `MEMBERSHIP_COMMIT` payloads to the local
membership ledger; unrelated command types are acknowledged so the consumer
can share the journal without blocking on other subsystems. Membership events
are checked against the stored revision ID, revision number/hash, coordinator
epoch, group, active/fencing manifests, deterministic command ID, and actor
field before the projection changes.

The consumer persists a checkpoint only after the handler succeeds. A malformed
or mismatched membership event therefore blocks this consumer at that event;
it does not skip ahead. Processing is at-least-once, so the projection handler
is idempotent and a repeated event does not append a second COMMITTED audit
entry. A restarted consumer using the same consumer ID resumes from its durable
checkpoint, and reads no more than its configured page size per call.

These guarantees are demonstrated against the local SQLite journal and local
membership ledger only. The checkpoint and projection are separate SQLite
transactions: a crash between projection and acknowledgement can redeliver the
event, which is why idempotency is mandatory. This is not a distributed
exactly-once guarantee or a multi-host recovery proof.
