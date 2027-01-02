# Validator registry destination fencing

## Scope

This document records the persistence and ownership contract implemented for the four validator lifecycle governance actions:

- `VALIDATOR_REGISTER`
- `VALIDATOR_REVOKE`
- `VALIDATOR_ROTATE`
- `VALIDATOR_ROLE_CHANGE`

The fence is a destination-local guard against a stale governance worker mutating the validator registry after a newer worker has taken ownership. It is not a distributed consensus protocol and does not provide exactly-once guarantees for external side effects.

## Authoritative inbox requirement

All workers that may process the same governance event for a network must claim it through the same authoritative governance inbox database.

The inbox owns the event's monotonically increasing `claim_generation` and worker identity. That generation is the ordering source used by the destination registry fence. Separate inbox databases have independent counters; their generation values cannot be compared and therefore cannot establish a single ownership order. Running independent inboxes against the same destination registry for the same event is unsupported.

A deployment must therefore provide one shared, durable inbox database for each processing domain in which workers compete for the same events. Workers may be separate processes, but they must use that common inbox. The destination registry database must likewise be shared by the handlers that mutate that registry.

## Fence lifecycle and transaction boundaries

1. A worker commits its inbox claim and receives a worker identity plus claim generation.
2. Before handler dispatch, the processor builds an immutable `GovernanceExecutionContext` and commits the matching fence in the destination registry.
3. Fence installation is serialized with `BEGIN IMMEDIATE`. A higher generation advances ownership; a lower generation is rejected; the same generation is idempotent only for the same worker and immutable event binding.
4. The handler validates the fence while checking for an existing receipt.
5. The final destination mutation transaction starts with `BEGIN IMMEDIATE`, validates the exact active fence again, then applies lifecycle rows and writes the immutable event receipt in that same transaction.

The ownership fence is intentionally committed before handler dispatch and is not part of the lifecycle/receipt transaction. A later crash or rollback of the lifecycle transaction must not roll the fence back: doing so could let an older worker resume with ownership that has already been superseded.

The lifecycle mutation and its immutable receipt are atomic with each other. A successful transaction commits both; a failed transaction commits neither.

## Crash and replay behavior

| Failure boundary | Durable destination state | Expected recovery |
| --- | --- | --- |
| Before the inbox claim commits | No new claim generation | Another worker may claim normally. |
| After inbox claim, before fence installation | Inbox claim is durable; destination fence may be absent or older | After lease expiry, replacement claims a higher generation and installs the fence. |
| After fence commit, before lifecycle transaction | New fence remains durable; no lifecycle mutation or receipt | Replacement claims a higher generation and advances the fence; stale worker is rejected. |
| During lifecycle transaction, before receipt/commit | Transaction rollback leaves no partial lifecycle rows or receipt; committed fence remains | Replacement advances the fence and safely retries. |
| After lifecycle and receipt commit, before inbox completion | Lifecycle mutation and receipt both remain durable; fence remains durable | Replacement advances the fence; receipt lookup returns the prior result without duplicating the mutation. |
| After ownership transfer, stale worker resumes | Destination fence names the newer worker/generation | Stale worker fails fence validation, including at the final mutation transaction. |

For rotation, the old-key revocation row and new-key registration row are one lifecycle transaction with the receipt. A crash must not leave only one side committed.

For role changes, the role-history row and receipt are one transaction.

## What this contract does not claim

- It does not coordinate ownership across independent inbox databases.
- It does not establish consensus among independent HexaHive nodes or registries.
- It does not make arbitrary external effects exactly-once.
- It does not replace event signature, certificate, payload, or governance authorization checks.
- It does not make a committed destination fence roll back with a later lifecycle transaction.

Operational monitoring should treat a durable fence with an unfinished inbox event as recoverable state, not as evidence that the lifecycle mutation committed. The receipt and lifecycle rows are the authoritative evidence of destination application.

## Runtime enforcement and deployment responsibility

The shared-inbox requirement is currently an operational deployment invariant, not a property the processor can prove at startup. A processor instance can validate that its configured inbox and registry paths are persistent SQLite databases, but a local path comparison cannot prove that other processes or hosts use the same underlying database. Different paths may refer to the same file through aliases, and identical-looking paths on separate hosts may refer to different files.

For that reason, the implementation does not claim to enforce shared inbox identity through a path-string check or a local startup probe. Deployments must provision and monitor one shared durable inbox and one shared destination registry for each competing worker group. If a future deployment layer can provide a stable database identity or shared-storage coordination primitive, that identity can be validated explicitly there.
## Lease expiry versus destination ownership

An inbox lease expiring makes an `APPLYING` event eligible for a replacement claim; it does not, by itself, revoke the currently committed destination fence. The old worker's context remains valid at the destination until a higher claim generation successfully commits a replacement fence. Therefore lease expiry and destination ownership transfer are distinct events.

This creates an intentional transition window: after the inbox lease expires, an old worker may still complete a destination mutation if it reaches and commits the destination transaction before the replacement worker commits the higher-generation fence. SQLite serializes the competing destination transactions; whichever fence/mutation transaction obtains and commits the destination write reservation first determines the destination order. Once the higher-generation fence commits, the older worker is rejected by the final in-transaction fence check.

Deployments must not interpret lease expiry alone as proof that destination ownership has already transferred. Monitoring and recovery logic must use the destination fence as the mutation-ownership authority. If a deployment requires lease expiry itself to revoke mutation permission, the inbox lease and destination mutation need an additional shared transactional coordination mechanism; the current two-database boundary does not provide an atomic cross-database lease check. This implementation makes no such stronger claim.
