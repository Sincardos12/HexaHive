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

The module currently creates and verifies governance certificates, but the
existing ValidatorRegistry and MembershipLedger mutation APIs have not yet
been switched to mandatory certificate enforcement. Do not treat this commit
as proof that all administrative mutation paths are protected. That integration
is the next implementation gate.

Governance policy transitions between epochs are deliberately fail-closed:
a database already bound to one policy rejects opening under a different
policy. A signed policy-transition protocol must be implemented before
governance policy rotation is supported.

Genesis trust is explicit: the constructor requires a policy signed by the
private key corresponding to the configured genesis key ID. The trust anchor
itself must be provisioned securely out of band.
