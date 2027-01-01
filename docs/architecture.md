# Prototype architecture (v0.4)

## Data path

1. A client submits a JSON payload to the intake API.
2. An **IntakeUnit** serializes the payload using strict deterministic JSON and calculates SHA-256.
3. The API rejects non-standard JSON values and payloads larger than 256 KiB.
4. An optional client idempotency key makes safe retries possible: the same key and same payload return the original transaction; reusing the key with a different payload is rejected.
5. A **RoutingUnit** maps the digest to a storage partition.
6. The **HexagonStore** persists the payload, digest, partition ID, optional idempotency key, and timestamp in SQLite.
7. On retrieval, the API recalculates the payload hash and rejects a mismatch.

## Naming and responsibility boundaries

- **Hexagons:** storage partitions only. They are not blocks, validators, or network nodes.
- **HexaUnits:** software workers with narrow responsibilities (intake, routing, storage in this prototype).
- The bee/nectar/honey metaphor is explanatory; implementation uses explicit data structures and operations.

## What this prototype proves

It demonstrates a minimal, testable transaction intake → canonical hash → partition routing → storage flow, with basic integrity verification, bounded payload size, and idempotent client retries.

The idempotency key is a retry-safety mechanism, **not replay protection or sender authentication**. It is not scoped to a verified sender because authenticated sender identities do not exist yet.

It does not prove decentralization, scalability, fault tolerance, transaction finality, consensus safety, or throughput under distributed load. No TPS figure should be inferred from local unit tests. SHA-256 is not encryption and a privileged database operator can alter both payload and hash.

## Local replica storage prototype

`hexahive/replication.py` provides a fixed local replica set over separate SQLite database files. Writes require an explicit acknowledgement threshold. Reads verify stored payload hashes, repair missing or hash-corrupt copies from a consistent valid copy, and return no value when replicas disagree with different hash-valid payloads. This is a local storage experiment only: it does not provide network replication, independent-host durability, consensus, or cross-region fault tolerance.

## Compatibility

The SQLite store adds the optional idempotency-key column using a backward-compatible startup migration. Existing prototype databases are retained; no data reset is required.

## Next engineering gates

1. [Implemented prototype] Define and verify a versioned Ed25519 transaction envelope using RFC 8785 canonicalization and a local trusted-key registry.
2. [Implemented prototype] Enforce network/time bounds, reject duplicate JSON keys, and persist sender-scoped nonce claims in SQLite before acceptance.
3. [Implemented prototype] Claim the replay nonce and persist the signed transaction atomically in one SQLite transaction.
4. [Local prototype] Verify signed validation votes against an explicit in-memory validator registry and enforce role authorization/revocation.
5. [Local prototype] Evaluate fixed-membership rounds, idempotent vote retries, quorum thresholds, and equivocation (`hexahive/rounds.py`). This is not consensus or finality.
6. Persist validator admission and vote/audit evidence outside the Hexagon transaction store.
7. Specify distributed HexaUnit identity and admission, including Sybil resistance.
8. Formally compare quorum/finality protocols under explicit fault and network assumptions.
9. Add multi-process and multi-host integration tests.
10. [Local simulation] Exercise delayed, duplicated, dropped, and reordered vote messages; participant crash/recovery; network partitions; and coordinator outages (`hexahive/simulation.py`). Messages blocked by a partition or unavailable coordinator remain queued for retry after recovery. This is a deterministic single-process event simulator, not a multi-process or multi-host network.
11. Build actual multi-process and multi-host integration tests.
12. Benchmark with documented hardware, workload, concurrency, and failure conditions.


## Local TCP vote transport hardening

`hexahive/process_transport.py` exposes the local vote service over a bounded threaded TCP listener. The default bind address is loopback only; message size, worker count, and socket timeouts are bounded. The wire parser requires strict UTF-8, a single JSON object, unique object keys, and finite JSON numbers. Malformed requests are rejected before reaching the validation journal. This is defense-in-depth for the local integration harness, not a production network edge.

The current TCP tests use independent spawned Python processes on one host. They verify signed-vote exchange and rejection of malformed input, but they do not establish host-to-host communication, peer discovery, TLS, mutual authentication, rate limiting, distributed membership, or coordinator failover.


Coordinator redundancy, lease semantics, fencing, failover states, and recovery requirements are specified as a design proposal in [coordinator-failover-design.md](coordinator-failover-design.md). This is not yet implemented; production failover requires an authoritative fencing boundary and a consensus-backed coordination substrate.
