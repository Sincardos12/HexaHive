# Destination-side fencing barrier

A distributed coordination service can issue a monotonically increasing epoch,
but that token does not by itself protect a separate database. Each authoritative
write destination must enforce the token at its own commit boundary.

The local `DestinationFenceStore` prototype demonstrates this contract:
- `install_epoch(coordinator_id, epoch)` atomically advances the destination's
  accepted epoch and binds it to one coordinator identity.
- Epoch regression is rejected. Re-installing the same epoch for the same
  coordinator is idempotent; rebinding an epoch is rejected.
- `write(..., epoch, ...)` checks the installed epoch and coordinator identity
  inside the same SQLite transaction as the write.
- Once epoch N+1 is installed, a delayed writer holding epoch N is rejected.
- Command IDs are idempotent for identical writes and conflicts are rejected.

## Required takeover ordering

A new coordinator must not dispatch to a destination until that destination has
confirmed installation of the new epoch barrier. The barrier is the linearization
point: old writes that commit before it may be accepted; old writes after it must
be rejected. If barrier installation is uncertain or unavailable, dispatch to
that destination must stop.

For multiple independently writable destinations, install and verify the barrier
at every destination before enabling work that can reach them. This is not a
cross-database atomic transaction; a partial barrier rollout requires fail-closed
recovery. External side effects need destination-specific fencing or an
idempotent transactional outbox/consumer.

This implementation uses one local SQLite file. It is not proof of multi-host
fencing, distributed consensus, or production storage guarantees.
