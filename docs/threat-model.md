# Initial threat model (prototype v0.2)

This is a first-pass checklist, not a completed security assessment.

| Threat | Current status | Required work |
|---|---|---|
| Payload tampering | Retrieval recalculates SHA-256 and detects content-only changes | Authenticate records; protect keys and storage; independent verification |
| Hash and payload rewritten together | Not mitigated; a privileged database writer can replace both | Signed transaction envelopes and independently anchored audit evidence |
| Accidental duplicate client retries | Optional unique idempotency key returns the original record for the same payload | Bind keys to authenticated sender identity in the signed envelope |
| Replay by a malicious party | Not mitigated; idempotency is not replay protection | Sender identity, signed nonce, expiry/window, durable replay tracking |
| Spoofed sender | No sender identity in prototype | Signed envelopes and key lifecycle |
| Sybil identities | Not addressed | Admission and resource/reputation model with adversarial analysis |
| Malicious or oversized payload | Strict JSON serialization and 256 KiB payload cap; no domain schema yet | Domain schema, depth/field limits, abuse controls |
| DoS/resource exhaustion | No rate limiting or quotas | Limits, backpressure, isolation, monitoring |
| Storage host compromise | SQLite host can rewrite records | Replication, independent verification, protected audit |
| Network partition/equivocation | No peer network or consensus exists | Protocol design and fault-injection tests |
| Key compromise | No signing keys are implemented | Envelope v1 design specifies Ed25519 and key lifecycle; implement registry, rotation, revocation, and reviewed key custody |

## Next security design gate

The proposed signed-envelope contract, replay tuple, time-window rules, trust bootstrap, and required test cases are documented in [transaction-envelope.md](transaction-envelope.md). These are design requirements only; signatures, sender authentication, and replay protection are not implemented yet.

## Non-claims

- Hashing is not encryption or sender authentication.
- Idempotency keys protect well-behaved clients from accidental duplicate submissions; they do not stop an attacker replaying a transaction.
- Deterministic routing is not validation.
- A local audit endpoint is not a tamper-proof distributed ledger.
- A passing unit test is not a security certification.
