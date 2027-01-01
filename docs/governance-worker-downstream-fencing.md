# Governance worker downstream fencing design

## Scope and verified baseline

This document records the source-level database-boundary audit at main
`e4db9c14bd7440b139094bad0c400a3880f7c493`. It is a design decision record, not an implementation or a
claim of distributed consensus.

The processor inbox is opened by `GovernanceEventProcessor(db_path, ...)`.
Its `governance_event_inbox` rows contain `worker_id`,
`claim_generation`, and `lease_expires_at`. Claim, heartbeat, and
completion are conditional inbox transactions. The configured inbox database
is independent of the handler destination databases unless an operator
explicitly configures the same SQLite file; current constructors do not
establish or enforce a shared-file topology.

## Seven handler destinations

| Governance action | Handler destination | Durable event receipt |
| --- | --- | --- |
| VALIDATOR_REGISTER | `ValidatorRegistry.db_path` | `validator_registry_event_applications` |
| VALIDATOR_REVOKE | `ValidatorRegistry.db_path` | `validator_registry_event_applications` |
| VALIDATOR_ROTATE | `ValidatorRegistry.db_path` | `validator_registry_event_applications` |
| VALIDATOR_ROLE_CHANGE | `ValidatorRegistry.db_path` | `validator_registry_event_applications` |
| GOVERNANCE_POLICY_TRANSITION | `GovernanceAuthority.database_path` | `governance_policy_event_applications` |
| ROUND_POLICY_BIND | `VoteJournal.db_path` | `round_policy_event_applications` |
| MEMBERSHIP_CHANGE | `MembershipLedger.database_path` | `membership_event_applications` |

The registry's four lifecycle handlers share one destination. The other three
handlers each target their own store. The event log is another independently
configured persistence boundary and is not the domain mutation destination.

The existing domain receipts are written atomically with their corresponding
domain mutations inside each destination database. That is valuable replay
protection, but the receipt records do not currently bind a worker identity or
claim generation.

## Why a pre-check is unsafe

A handler-side call that reads the inbox and then performs a domain mutation
has a time-of-check/time-of-use gap. Worker A can pass the check, lose its
lease, and then write after worker B has acquired a newer generation. Checking
again immediately before a separate write does not close the gap.

Likewise, copying `claim_generation` into handler arguments is necessary
context but is not itself fencing. The destination must enforce it at the
same transaction boundary as the mutation and receipt.

## Selected local SQLite fencing contract

For each event hash, the destination should persist a monotonic accepted
generation and its worker identity. The destination mutation API should receive
an immutable execution context containing at least:

- network ID and event hash;
- worker ID and claim generation;
- action and canonical payload hash.

Use two destination operations, with a strict ordering:

**Fence installation (before handler dispatch):**

1. Acquire the destination SQLite write reservation (`BEGIN IMMEDIATE`).
2. Read the accepted generation for this event hash.
3. Reject a lower generation; reject rebinding the same generation to a
   different worker identity or immutable event binding.
4. Persist the newer generation and worker identity, then commit.
5. Only after this commit may the processor dispatch the handler for that
   generation. If installation fails or is uncertain, dispatch is forbidden.

**Fenced domain mutation (inside the handler's destination transaction):**

1. Acquire a write reservation (`BEGIN IMMEDIATE`).
2. Require an exact match with the already-installed event hash, generation,
   worker identity, network, action, and payload binding.
3. Reject a stale or mismatched context before looking up the receipt.
4. Check the immutable receipt for exact action/payload match.
5. Apply the domain mutation and insert the immutable receipt, if not already
   applied, in the same transaction.
6. Commit the mutation and receipt together. The fence was installed in its
   own earlier committed transaction and is not rolled back with the effect.

The fence record must be event-scoped, not merely a global maximum: independent
events can legitimately be processed by different workers and generations.
The event receipt remains the idempotency authority for the business effect;
the fence is the authority for rejecting superseded workers.

A stale generation must be rejected before the receipt fast-path returns an
existing result. This ensures a resumed stale handler cannot treat an old
receipt lookup as permission to continue executing destination logic.

## Worker A / Worker B race and linearization

The destination's successful fence-installation transaction is the fencing
linearization point, not the instant the inbox lease expires and not the
instant worker B claims generation 2.

- If A already holds the destination's SQLite write reservation when B tries
  to install generation 2, B's installation waits. A may commit generation 1
  before the generation-2 barrier; that write is ordered before the barrier
  and is accepted.
- If B installs generation 2 first, a later generation-1 transaction from A
  reads the newer fence and is rejected before mutation.
- If A has only read state without holding a write reservation, the
  implementation must not rely on that stale read. It must start the
  destination transaction with `BEGIN IMMEDIATE` and re-read the fence
  inside that transaction.
- Worker B must not run the handler until its generation-2 destination fence
  installation has committed. If installation fails or is uncertain, B must
  not dispatch.
- A lease can expire before B installs its destination fence. During that
  interval generation 1 remains the last destination-installed generation.
  This is an explicit handover window, not a guarantee that expiry alone
  instantly cancels a handler. The safety boundary is the destination fence.

This ordering prevents a generation-1 write from committing after the
generation-2 destination barrier. It does not retroactively undo a valid
generation-1 transaction that committed before that barrier.

## Database topology decision

Do not depend on attaching the inbox database to every domain database or on
making all seven stores share one SQLite file. The current store APIs open
their own connections and own their transactions; merely pointing constructors
at one filename would not make inbox claim and domain mutation one transaction.

A same-file transaction could theoretically provide stronger atomic coupling,
but would require a coordinated connection/transaction API across processor,
registry, authority, vote journal, and membership ledger. It would also couple
their lifecycle and migration boundaries. That is a larger architectural
change and is not selected for this phase.

The selected incremental design is destination-local fencing, with the
destination barrier committed before dispatch. The four registry actions share
one implementation in ValidatorRegistry; policy, round binding, and membership
each need equivalent enforcement in their own store.

## Crash and race test requirements

The implementation must add deterministic tests for:

A. Crash before inbox claim commit: no partial APPLYING ownership or
   generation increment is visible.
B. Crash after claim commit but before handler entry: the lease can expire and
   a replacement worker can claim the next generation.
C. Crash during a destination transaction: partial mutation, fence advance,
   and receipt all roll back together.
D. Crash after destination commit: replay produces no second durable effect.
E. Crash after destination commit but before inbox APPLIED: replay is
   idempotent and inbox eventually reaches APPLIED.
F. Stale handler: pause A at generation 1, let B install generation 2 at the
   destination and apply, then resume A; the destination must reject A's
   generation-1 attempt and preserve B's effect and immutable receipt.

Tests must distinguish a transaction that has acquired SQLite's write
reservation from one that has merely read state. Use process termination or
deterministic barriers at explicit transaction boundaries; avoid timing-only
sleep tests where a synchronization primitive can prove the ordering.

## Limits

This design addresses local SQLite destination ordering. It is not proof of
multi-host storage behavior, external side-effect fencing, exactly-once
external effects, or distributed consensus. Any future non-SQLite or remote
destination must implement and test its own atomic fencing contract.
