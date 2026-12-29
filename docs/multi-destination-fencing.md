# Multi-destination fencing barrier

## Purpose

A coordinator takeover can affect several independently writable stores. There
is no atomic transaction spanning those stores. The new coordinator must not
dispatch until every destination has acknowledged the new epoch barrier.

## Prototype behavior

`MultiDestinationFenceBarrier`:
- Uses stable destination IDs and a durable SQLite rollout journal.
- Installs the leader epoch at each destination using that destination's own
  atomic `install_epoch` operation.
- Records each acknowledgement independently.
- Reports `COMPLETE` only when every configured destination is installed.
- Raises `BarrierIncomplete` and remains not-ready if any destination fails.
- Can resume after process restart using the same journal and stable destination
  IDs; already-installed barriers are retried idempotently.
- Rejects reassigning the same epoch to a different coordinator.

## Safety rule

The caller must treat successful return from `install` as a prerequisite for
dispatch. An incomplete rollout is not permission to send work to only the
available destinations. Do not reduce the destination set to make readiness
pass. Destination additions/removals require a separate controlled membership
change and their own barrier/recovery procedure.

A destination that has not yet installed the new epoch may still accept the old
coordinator's epoch. This is why the new coordinator remains globally not-ready
until all destinations confirm. During partial rollout, old writes may complete
at destinations not yet fenced; the per-destination barrier defines the local
cutover point. If business invariants require a single global cutover across
stores, a separate transactional architecture (e.g. single authoritative log
plus derived projections) is required.

## Limits

This is a local SQLite orchestration prototype. It is not a distributed atomic
commit protocol, not a consensus implementation, and not proof of multi-host
crash safety. The journal itself must be highly available and consistent in a
real deployment, or the coordination service must own durable rollout state.

## Membership integrity

Each epoch is bound to a SHA-256 digest of the sorted destination ID manifest. Reusing an epoch with a changed destination set is rejected, and readiness checks the same manifest. This prevents accidental destination additions/removals from making an old barrier appear complete. Membership changes therefore require a separately controlled new epoch and rollout; this prototype does not yet implement that membership-change protocol.
