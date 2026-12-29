# Local coordinator takeover integration test

The integration test `tests/test_fencing_integration.py` composes four existing
local components:

1. `SQLiteCoordinationAdapter` and `CoordinatorFenceStore` acquire a newer
   coordinator epoch.
2. `MultiDestinationFenceBarrier` installs the epoch at a separate
   authoritative destination store.
3. `FencedCommandDispatcher` rejects commands from the previous coordinator.
4. `DestinationFenceStore` independently rejects writes carrying the old
   epoch at its own atomic commit boundary.

The test first writes successfully under the old epoch, performs takeover,
then proves both the coordinator command journal and destination store reject
the stale coordinator while the new coordinator can write.

This is an end-to-end **same-host, multi-SQLite-file integration test**. It
does not simulate a real network, independent machines, Raft/etcd, leases,
TLS, or a distributed membership commit. The membership ledger's separate
cross-database commit race remains unresolved until membership and leader
authority share one consensus-backed serialization boundary.


## Crash-injection recovery coverage

`tests/test_membership_crash_recovery.py` adds deterministic fault injection
for three recovery windows:

- A destination fails once during epoch installation. The barrier remains
  incomplete and not ready; retry installs the missing fence and becomes ready.
- The membership projection succeeds but the consumer crashes before its
  checkpoint acknowledgement. A restarted consumer redelivers the event;
  idempotent projection preserves one COMMITTED audit entry and then advances
  the checkpoint.
- A valid membership command is appended under the old epoch, then leadership
  changes before projection. The immutable, already-authorized journal event
  remains replayable and is projected once under the local ledger.

These tests exercise local exception/crash boundaries and separate SQLite
files. They do not prove power-loss durability, real process-kill behavior on
multiple hosts, distributed log ordering, or consensus-backed atomicity.
