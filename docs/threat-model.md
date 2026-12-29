# Initial threat model

This is a first-pass checklist, not a completed security assessment.

| Threat | Current status | Required work |
|---|---|---|
| Payload tampering | SHA-256 detects changed content only if digest is trusted | Authenticate records; protect keys and storage; verify on read |
| Replay | Not mitigated | Nonces, expiry, sender-scoped idempotency |
| Spoofed sender | No sender identity in prototype | Signed envelopes and key lifecycle |
| Sybil identities | Not addressed | Admission and resource/reputation model with adversarial analysis |
| Malicious payload | JSON object accepted with no domain validation | Schema, size limits, validation and abuse controls |
| DoS/resource exhaustion | No rate limiting or quotas | Limits, backpressure, isolation, monitoring |
| Storage host compromise | SQLite host can rewrite records | Replication, independent verification, protected audit |
| Network partition/equivocation | No peer network or consensus exists | Protocol design and fault-injection tests |
| Key compromise | No signing keys are implemented | HSM/KMS design, rotation, revocation, recovery |

## Non-claims

- Hashing is not encryption.
- Deterministic routing is not validation.
- A local audit endpoint is not a tamper-proof distributed ledger.
- A passing unit test is not a security certification.
