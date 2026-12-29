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
