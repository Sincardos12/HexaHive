# HexaHive — prototype

HexaHive is an experimental transaction-intake and hexagonal-storage prototype. It is **not** a production network or a blockchain implementation.

## Current prototype boundary

- **Hexagons are storage partitions only.** They store canonical transaction payloads and SHA-256 hashes.
- **HexaUnits** perform intake, deterministic routing, and storage operations.
- The router is a deterministic demo function, not consensus.
- SQLite is a local development store, not distributed storage.
- The API enforces a 256 KiB payload limit and rejects non-standard JSON values.
- Optional idempotency keys make client retries safe: same key + same payload returns the original transaction; same key + different payload returns HTTP 409.
- Retrieved transactions are checked against their stored SHA-256 digest.
- No peer networking, Byzantine fault-tolerant consensus, identity issuance, cryptographic signatures, production key management, or autonomous multi-agent orchestration is implemented.

## Run locally

Requires Python 3.11+.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn hexahive.api:app --reload
```

Open http://127.0.0.1:8000/docs.

## Run tests

```bash
pip install -r requirements-dev.txt
pytest
```

The API uses `HEXA_DB_PATH` (default: `./hexahive.db`) and `HEXA_COUNT` (default: `16`).

## Example

```bash
curl -X POST http://127.0.0.1:8000/transactions \
  -H 'content-type: application/json' \
  -d '{"payload":{"from":"alice","to":"bob","amount":3},"idempotency_key":"demo-001"}'
```

## Security status

This is a learning and engineering baseline. Hashing provides content-integrity checking against accidental or content-only changes; it does not authenticate senders, encrypt data, prevent a privileged host from rewriting both data and hash, or establish network consensus. Idempotency is not replay protection. Do not submit secrets or personal data.

See [docs/architecture.md](docs/architecture.md) and [docs/threat-model.md](docs/threat-model.md).
