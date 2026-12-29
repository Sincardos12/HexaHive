# Initial threat model (prototype v0.2)

This is a first-pass checklist, not a completed security assessment.

| Threat | Current status | Required work |
|---|---|---|
| Payload tampering | Retrieval recalculates SHA-256 and detects content-only changes | Authenticate records; protect keys and storage; independent verification |
| Hash and payload rewritten together | Not mitigated; a privileged database writer can replace both | Signed transaction envelopes and independently anchored audit evidence |
| Accidental duplicate client retries | Optional unique idempotency key returns the original record for the same payload | Bind keys to authenticated sender identity in the signed envelope |
| Replay by a malicious party | Signed endpoint verifies Ed25519, network/time bounds, and durable `(network_id, sender_key_id, nonce)` uniqueness; legacy unsigned endpoint remains separate | Atomic nonce + transaction commit; bounded retention/cleanup and distributed replay protection |
| Spoofed sender | Signed endpoint verifies against an explicitly injected local trusted-key registry | Decentralized key admission, rotation/revocation governance, production key custody |
| Sybil identities | Not addressed | Admission and resource/reputation model with adversarial analysis |
| Malicious or oversized payload | Strict JSON serialization and 256 KiB payload cap; no domain schema yet | Domain schema, depth/field limits, abuse controls |
| DoS/resource exhaustion | No rate limiting or quotas | Limits, backpressure, isolation, monitoring |
| Storage host compromise | SQLite host can rewrite records | Replication, independent verification, protected audit |
| Network partition/equivocation | No peer network or consensus exists | Protocol design and fault-injection tests |
| Key compromise | Ed25519 verification exists; no production private-key custody or registry administration exists | Key rotation/revocation workflow, KMS/HSM integration, recovery and audit |

## Current implementation caveats

The signed endpoint uses RFC 8785 canonicalization and rejects duplicate JSON keys at its raw request boundary. Its local key registry is injected by the embedding application and is not decentralized identity. Replay claims are durable in SQLite, but nonce claiming and transaction persistence are separate commits: an ambiguous save failure consumes the nonce. Replay rows are not yet garbage-collected. The unsigned legacy endpoint remains available for compatibility and does not provide sender authentication or replay protection.

## Next security design gate

The proposed signed-envelope contract, replay tuple, time-window rules, trust bootstrap, and required test cases are documented in [transaction-envelope.md](transaction-envelope.md). These are design requirements only; signatures, sender authentication, and replay protection are not implemented yet.

## Non-claims

- Hashing is not encryption or sender authentication.
- Idempotency keys protect well-behaved clients from accidental duplicate submissions; they do not stop an attacker replaying a transaction.
- Deterministic routing is not validation.
- A local audit endpoint is not a tamper-proof distributed ledger.
- A passing unit test is not a security certification.
