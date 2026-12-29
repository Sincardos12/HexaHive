# HexaHive — prototype

HexaHive is an experimental transaction-intake and hexagonal-storage prototype. It is **not** a production network or a blockchain implementation.

## Current prototype boundary

- **Hexagons are storage partitions only.** They store canonical transaction payloads and SHA-256 hashes.
- **HexaUnits** perform intake, deterministic routing, signature verification, replay checks, and storage operations.
- The router is a deterministic demo function, not consensus.
- SQLite is a local development store, not distributed storage.
- The API enforces a 256 KiB payload limit and rejects non-standard JSON values.
- The original `POST /transactions` endpoint retains optional idempotency keys for safe client retries.
- The `POST /signed-transactions` endpoint verifies Ed25519 signatures against an explicitly injected local trust registry, checks network/time bounds, and durably rejects repeated sender-scoped nonces.
- Retrieved payloads are checked against their stored SHA-256 digest.
- No peer networking, Byzantine fault-tolerant consensus, decentralized identity issuance, production key management, or autonomous multi-agent orchestration is implemented.

## Run locally

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn hexahive.api:app --reload
```

Open http://127.0.0.1:8000/docs. The default application has an empty local trust registry, so signed submissions are rejected until a trusted key is explicitly registered by the embedding application. The repository does not expose a public key-registration endpoint.

## Run tests

```bash
pip install -r requirements-dev.txt
pytest
```

The API uses `HEXA_DB_PATH` (default: `./hexahive.db`), `HEXA_COUNT` (default: `16`), and `HEXA_NETWORK_ID` (default: `hexahive-dev`).

## Validation prototype

The repository includes signed validation-vote evidence (`hexahive/validation.py`), a persistent administrator-controlled local identity directory (`hexahive/identity.py`), and a deterministic in-process round evaluator (`hexahive/rounds.py`). The evaluator checks a fixed, explicitly configured validator set, counts one vote per key, treats identical retries as idempotent, flags conflicting votes as equivocation, and reports provisional quorum outcomes. The identity directory is not decentralized membership or Sybil resistance. A quorum result is not consensus or global finality. See [docs/validation-protocol.md](docs/validation-protocol.md).

## Local Hexagon replication prototype

`hexahive/replication.py` writes canonical payloads to a fixed set of separate local SQLite replica files and requires a configured write acknowledgement threshold. Reads verify SHA-256 integrity, repair missing or hash-corrupt local copies when a consistent valid copy exists, and fail closed when replicas contain conflicting but individually hash-valid values. These are local files in one runtime, not independent hosts or a distributed storage protocol; the configured write threshold is not a consensus quorum or proof of durability.

## Multi-HexaUnit simulation

`hexahive/simulation.py` provides a deterministic, single-process event simulator for signed vote messages. It supports configurable delivery delays, message duplication and loss, participant crashes/recovery, network partitions, and coordinator outages. Messages blocked by a partition or coordinator outage remain queued and can be delivered after recovery. The tests exercise reordering, retry idempotency, equivocation, and quorum behavior under these faults. This is a fault-injection test harness, not a multi-process or multi-host network and not evidence of distributed consensus.

## Security status and limitations

Ed25519 verifies that the signer controls the private key corresponding to a trusted public key. The local registry is a test/development trust boundary, not a decentralized identity or Sybil-resistance system. Replay nonces are persisted in SQLite and scoped by network and sender key. Nonce claiming and transaction persistence now occur in one SQLite transaction, so a failed transaction insert rolls back the nonce claim as well.

The signed API uses RFC 8785 JSON Canonicalization Scheme for signature bytes and payload hashing. The raw HTTP parser rejects duplicate object keys, non-finite JSON constants, and non-UTF-8 wire encodings. This hardening does not make the endpoint production-safe; rate limits, domain validation, distributed trust, operational controls, and independent security review remain outstanding. SHA-256 is not encryption; SQLite is not distributed storage; signatures do not provide authorization for economic state transitions, consensus, finality, or Sybil resistance.

Do not submit secrets or personal data. See [docs/architecture.md](docs/architecture.md), [docs/threat-model.md](docs/threat-model.md), and [docs/transaction-envelope.md](docs/transaction-envelope.md).
