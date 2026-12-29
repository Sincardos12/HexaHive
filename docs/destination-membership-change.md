# Controlled destination membership change protocol

## Status

Design specification only. No membership mutation API is implemented yet.

## Why this is separate from ordinary failover

A coordinator failover changes the epoch while keeping the destination set fixed.
Adding or removing a destination changes the set of places that must enforce
fencing. Treating membership drift as a harmless configuration edit can leave
an old writer active on a destination that was silently omitted from the new
barrier. The current prototype therefore binds each epoch to an immutable
destination manifest and rejects drift.

## Membership model

Maintain two explicit sets:
- **Active destinations**: eligible to receive new writes after the barrier.
- **Fencing participants**: every destination that must install the new epoch,
  including active destinations and destinations being retired.

The barrier manifest must bind the epoch to the canonical sorted IDs and their
roles (ACTIVE or RETIRING), not merely to a count. A change to either set or a
role is a new membership revision and must be recorded in an append-only audit
log. Never silently omit a failed destination.

## Adding a destination

1. Register a stable destination ID and immutable storage identity.
2. Provision and verify its integrity, access controls, backup, and health.
3. Include it as ACTIVE in a proposed membership revision.
4. Acquire a new coordinator epoch.
5. Install that epoch at every fencing participant, including the new store.
6. Verify all acknowledgements and read-back epochs.
7. Only then publish the membership revision and allow routing to the new store.
8. If any step is uncertain, keep dispatch globally disabled for the new epoch
   and resume/reconcile; do not lower the barrier requirement.

## Removing a destination

1. Mark the destination RETIRING in a proposed membership revision. It remains
   a fencing participant; it is not eligible for new writes.
2. Stop routing new work to it and drain or explicitly reconcile all pending
   commands, outbox records, and replication lag.
3. Acquire a new coordinator epoch.
4. Install that epoch at every fencing participant, including the retiring
   destination. Verify the destination has advanced and rejects the old epoch.
5. Verify the destination is no longer reachable through any write path; revoke
   credentials/routes and preserve required audit and retention data.
6. Publish the new membership revision without the retired destination only
   after the isolation/decommission evidence is recorded.
7. If the retiring destination cannot be reached or fenced, do not complete
   removal. Keep it in the fencing-participant set and keep global dispatch
   disabled if the consistency model requires all participants.

## Failure and recovery rules

- A partially installed membership revision is INCOMPLETE, never READY.
- Restart resumes the same immutable revision and retries idempotent barriers.
- A different manifest cannot reuse the same epoch.
- If a newer epoch supersedes an incomplete revision, it must explicitly include
  all still-relevant fencing participants from the prior revision plus the
  proposed new set. Otherwise an old coordinator may remain able to write to
  an omitted destination.
- A destination with ambiguous state is treated as not fenced.
- Membership changes require a quorum-backed, durable revision record in the
  eventual coordination substrate; a local SQLite journal is only prototype
  scaffolding.
- External side effects require their own fencing or transactional outbox and
  idempotent consumers.

## Required tests before implementation is accepted

- Add one destination while the old leader is paused; verify no new writes route
  until every barrier is installed.
- Remove one destination with outstanding commands; verify drain/reconcile and
  old-epoch rejection before retirement.
- Fail during every stage and restart; verify the revision resumes safely.
- Lose a fencing participant during removal; verify membership cannot complete.
- Attempt manifest substitution, ID reuse, and role changes under the same epoch.
- Supersede an incomplete revision and prove every previously relevant
  destination remains fenced before dispatch.
- Verify audit records include proposer, approver, revision, reason, timestamps,
  and evidence references.

## Release gate

Do not implement production membership changes until the coordination substrate
can durably serialize membership revisions and every authoritative destination
can enforce epochs atomically. Do not equate this protocol with global atomic
commit across independent stores.
