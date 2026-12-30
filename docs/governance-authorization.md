# HexaHive governance authorization — prototype boundary

## Implemented primitives

The governance module introduces version-1 RFC 8785 canonicalized policy,
proposal, approval and certificate evidence with separate Ed25519 domain
separation. The policy snapshot is pinned to an explicit genesis public-key
identifier and a genesis signature. A database cannot silently reopen under a
different policy hash: policy replacement requires a separately designed and
authorized transition.

A proposal binds its identifier, network, governance epoch, policy hash,
action, complete JSON payload, proposer key, creation time and expiry.
Approvals bind the proposal identifier, network, epoch, policy hash, exact
proposal-body hash, approver key and role, decision and signing time.

The local authority enforces:
- configured approval threshold;
- distinct validator identities (not merely distinct public keys);
- coverage of each required governance role by distinct approvers;
- approval signatures and historical key validity;
- rejection veto;
- proposal expiry;
- exact action and payload binding in certificates;
- portable certificate evidence containing the signed approvals;
- immutable proposal and approval records and an append-only audit hash chain.

## Deliberate limitations

This is a local SQLite prototype. It is not a distributed governance
consensus service, does not replicate the audit journal, and cannot protect
against an administrator who can replace the database file or schema.

The ValidatorRegistry exposes an explicit `require_governance(authority)`
bootstrap gate. Once enabled, direct `register`, `revoke`, and `rotate` calls
fail closed without a certificate, and certificates are checked against the exact
mutation payload including key IDs, roles, registration versions and effective
timestamps.

The MembershipLedger also supports a governance-required mode. In that mode,
`propose`, `commit`, and `abort` require certificates bound to the exact
revision intent or revision hash. The fenced command path carries the portable
certificate evidence in its command payload, and the projection consumer
re-verifies it against the command journal's creation timestamp so certificate
expiry is enforced at append time rather than invalidating a delayed replay.

The membership ledger remains a local SQLite projection, and this work does not
establish distributed consensus or prove that the command journal is replicated.
All administrative paths must still be configured with governance-required mode
before being exposed to operators.

Governance policy transitions between epochs are deliberately fail-closed:
a database already bound to one policy rejects opening under a different
policy. A signed policy-transition protocol must be implemented before
governance policy rotation is supported.

Genesis trust is explicit: the constructor requires a policy signed by the
private key corresponding to the configured genesis key ID. The trust anchor
itself must be provisioned securely out of band.
