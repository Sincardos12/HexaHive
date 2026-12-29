# Versioned transaction envelope — implementation contract (v0.2)

**Prototype status:** Ed25519 verification, RFC 8785 canonicalization, local trusted-key lookup, network/time checks, duplicate-key rejection, and durable sender-scoped replay protection are implemented. The replay claim and transaction insert are atomic in SQLite. This remains a single-process/local-storage prototype, not a distributed trust or consensus system.

## Purpose

This document defines the security contract for the next HexaHive prototype step. It does not change the core model:

- **Hexagons** remain storage partitions only.
- **HexaUnits** perform intake, identity checks, signature verification, replay checks, routing, and storage according to their assigned responsibilities.
- A valid signature proves control of a private key for the signed bytes. It does **not** prove that the sender is trustworthy, unique, authorized to spend a resource, or resistant to Sybil creation.

Implementation must follow this contract; fields must not be silently reinterpreted between versions.

## Envelope v1

The proposed logical envelope is:

| Field | Type | Requirement |
|---|---|---|
| `schema_version` | integer | Exactly `1` for this version |
| `network_id` | string | Required deployment/network domain; prevents cross-network replay |
| `sender_key_id` | string | Fingerprint of the registered Ed25519 public key |
| `nonce` | string | 32 bytes of cryptographically secure randomness, base64url without padding |
| `issued_at` | integer | Unix time in seconds |
| `expires_at` | integer | Unix time in seconds; greater than `issued_at` |
| `payload` | JSON object | Application transaction data |
| `signature` | string | Ed25519 signature, base64url without padding |

The signature is calculated over a deterministic serialization of every field except `signature`, preceded by a fixed domain-separation prefix such as `HexaHive:TransactionEnvelope:v1\0`. The prefix and `network_id` prevent a signature intended for another protocol or network from being accepted as a HexaHive transaction.

## Serialization and signing rules

1. Use RFC 8785 JSON Canonicalization Scheme (JCS) for the signed envelope body. The current prototype's Python `json.dumps(sort_keys=True)` output is deterministic within its current implementation, but is not by itself a cross-language canonicalization standard.
2. Reject duplicate JSON object keys, non-finite numbers, invalid UTF-8, and values outside the chosen JCS/I-JSON profile.
3. Do not normalize or rewrite signed payload data after signature verification. The exact canonical bytes are the signature input.
4. Use Ed25519 (RFC 8032) for the first prototype signature algorithm. Algorithm agility must be explicit in a future schema version; do not accept an algorithm chosen by an untrusted request field.
5. The key fingerprint is derived from the canonical public-key encoding and a versioned fingerprint domain. The registry maps that fingerprint to key status and sender identity.

## Time and replay rules

- A receiver checks that `issued_at` is not unreasonably in the future, `expires_at > issued_at`, and the envelope lifetime is below a configured maximum.
- A receiver rejects expired envelopes. Clock skew tolerance is explicit configuration, not an unbounded fallback.
- Replay identity is the tuple `(network_id, sender_key_id, nonce)`. The tuple must be claimed atomically in durable storage before the transaction is accepted for further processing.
- A duplicate tuple is rejected even if the request uses a different HTTP idempotency key.
- HTTP idempotency remains a separate retry feature. It must be scoped to authenticated sender identity and must not replace nonce replay protection.
- Replay records must be retained at least until the envelope can no longer be valid, including the configured clock-skew margin. Cleanup must not delete still-live replay records.
- A replay-cache outage or storage ambiguity fails closed: do not accept the transaction as fresh.

## Key lifecycle and trust bootstrap

- Public keys are not trusted merely because a submitter supplies them.
- A separate registration/admission process must bind a public key to a sender identity and permissions. This prototype may use an explicitly configured local trust registry for tests only.
- Key rotation requires an authenticated transition or trusted registry update. Revocation status must be checked at acceptance time, with a defined policy for already accepted transactions.
- Private keys must never be logged, committed, embedded in test fixtures, or sent to the API. Production key custody requires a reviewed OS keystore, KMS, or HSM integration.
- A valid Ed25519 signature does not solve Sybil resistance. Admission, resource limits, reputation, and governance need a separate adversarial design.

## Acceptance sequence

1. Parse with strict duplicate-key and size limits.
2. Validate envelope version, network, field formats, and time window.
3. Resolve `sender_key_id` through the trusted key registry; reject unknown, revoked, or unauthorized keys.
4. Recreate canonical signing bytes and verify Ed25519 signature.
5. Atomically claim `(network_id, sender_key_id, nonce)` in durable replay storage.
6. Apply application-level validation and deterministic routing.
7. Persist the accepted envelope and an auditable verification result.

No transaction should be routed or stored as accepted before steps 1–5 succeed.

## Required tests before enabling the API path

- Valid signature accepted; modified payload, metadata, or signature rejected.
- Unknown, revoked, and unauthorized keys rejected.
- Wrong network and unsupported schema version rejected.
- Same nonce from the same sender rejected, including concurrent submissions.
- Same nonce from different senders is independent.
- Expired, future-dated, and overlong envelopes rejected.
- Restart preserves replay protection.
- Replay-store failure fails closed.
- Canonical signing bytes are stable across supported implementations and published test vectors.
- Key rotation and revocation behavior is tested.

## Explicit non-goals and limits

This envelope is sender authentication and replay resistance, not consensus, finality, authorization of economic state transitions, encryption, or Sybil resistance. It does not establish decentralization or throughput. Those require separate protocol designs and multi-host adversarial testing.
