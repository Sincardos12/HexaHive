# Prototype architecture (v0.1)

## Data path

1. A client submits a JSON payload to the intake API.
2. An **IntakeUnit** serializes the payload using deterministic JSON and calculates SHA-256.
3. A **RoutingUnit** maps the digest to a storage partition.
4. The **HexagonStore** persists the payload, digest, partition ID, and timestamp in SQLite.
5. The API exposes retrieval and a basic append-only-style audit view.

## Naming and responsibility boundaries

- **Hexagons:** storage partitions only. They are not blocks, validators, or network nodes.
- **HexaUnits:** software workers with narrow responsibilities (intake, routing, storage in this prototype).
- The bee/nectar/honey metaphor is explanatory only; the implementation uses explicit data structures and operations.

## What this prototype proves

It demonstrates a minimal, testable transaction intake → deterministic hash → partition routing → storage flow.

It does not prove decentralization, scalability, fault tolerance, transaction finality, consensus safety, or throughput under distributed load. No TPS figure should be inferred from local unit tests.

## Next engineering gates

1. Define transaction envelope, schema versioning, replay protection, sender authentication, and idempotency.
2. Specify distributed HexaUnit identity and admission, including Sybil resistance.
3. Define a formal validation protocol independently of storage layout.
4. Model safety/liveness/finality and partition behavior before implementation.
5. Add multi-process and multi-host integration tests.
6. Benchmark with documented hardware, workload, concurrency, and failure conditions.
