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

Governance policy transitions between epochs are now supported through an
explicit `GOVERNANCE_POLICY_TRANSITION` proposal approved under the currently
trusted policy. The transition must advance exactly one epoch, preserve the
network ID, carry a genesis-key signature for the new snapshot, and prove that
the new approver set is active, meets its threshold with distinct validator
identities, and covers the required roles. The transition and its certificate
are retained in append-only local policy history. This remains a local SQLite
prototype rather than a replicated policy authority.

Genesis trust is explicit: the constructor requires a policy signed by the
private key corresponding to the configured genesis key ID. The trust anchor
itself must be provisioned securely out of band.


## IdentityDirectory mutation boundary

The legacy `IdentityDirectory` was identified as a second admission/revocation
path that could otherwise bypass ValidatorRegistry governance. It now supports
a governance-required configuration bound to the exact ValidatorRegistry and
GovernanceAuthority instances. In this mode, admission and revocation delegate
to the registry's certificate-verified mutation methods, and `build_registry()`
returns the same authoritative registry rather than constructing a permissive
copy. The local identity event projection also rejects ordinary UPDATE/DELETE.

The default standalone IdentityDirectory remains a development/bootstrap
convenience and is not production-authorized. Production must pass the shared
registry and authority and enable governance-required mode before exposing
identity mutations.


## Round-policy binding

The VoteJournal now supports governance-required policy binding. A
`ROUND_POLICY_BIND` certificate binds the network ID, round ID, epoch, exact
eligible-validator set, quorum and canonical policy hash. The certificate is
stored with the immutable round-policy record and reverified during restart
before vote replay. Legacy round-policy rows without governance evidence cannot
be promoted into governance-required operation; they fail closed. This
continues to be a local journal boundary, not a distributed policy authority.


## Trusted approval acceptance time

Governance approvals now have a separate append-only local receipt record
containing the trusted acceptance timestamp. The approval signature still
covers the validator-declared signing time and proposal bindings; the authority
records when it actually received and accepted that signed approval. A key
revoked after acceptance does not retroactively invalidate the approval, but
a signature delivered only after the key's effective revocation is rejected,
even if its self-declared signing time was backdated.

On upgrade, missing receipts are recovered from matching append-only approval
audit events where possible. If no trustworthy acceptance evidence exists, the
legacy approval cannot be used to form a certificate. This is local SQLite
evidence and not an independent trusted timestamping service.


## Membership command and fencing bypass controls

In governance-required mode, direct `mark_ready` and direct `commit` calls
are rejected. READY can only be reached through the configured trusted
destination barrier. A final membership commit must pass through the pinned
fenced dispatcher, which must read back the exact appended command, or through
projection of an event read back from the trusted command journal. The
projection consumer pins its journal source and rejects caller-supplied event
objects that do not exactly match the journal record. These controls keep
certificate approval, fencing readiness, and journal ordering as separate
checks; they do not imply that the SQLite command journal is distributed.


## Unified governance runtime bootstrap

`GovernanceRuntime` now provides one fail-closed activation path for the
ValidatorRegistry, IdentityDirectory, MembershipLedger and VoteJournal. It
preflights the shared authority, group identity, fencing barrier, fenced
dispatcher and command-journal source before enabling the mutation gates.
Once activated, the stores pin the exact GovernanceAuthority instance and
reject runtime replacement with a different authority. This is a local
composition/bootstrap guard; deployment code must still instantiate it before
serving mutation requests and provide the real trusted infrastructure objects.


## Administrative mutation surface audit — 2026-12-30

The repository audit covered the HTTP API, identity directory, validator
registry, vote journal, membership ledger, governance authority, coordinator
fencing store/adapters, destination fencing stores, multi-destination barrier,
and dispatcher.

- The HTTP API exposes transaction submission/read/audit routes; no validator,
  membership, quorum, or governance administration route was found.
- `IdentityDirectory`, `ValidatorRegistry`, `MembershipLedger`, and
  `VoteJournal` are the validator/membership/policy mutation surfaces and are
  now covered by GovernanceRuntime activation.
- `LocalKeyRegistry` is a separate in-memory transaction-envelope trust store;
  it is not the validator registry and must not be used as membership authority.
- `CoordinatorFenceStore.claim` and coordination-adapter leadership methods
  control coordinator leases/fencing epochs, not validator membership.
- `DestinationFenceStore.install_epoch` and the multi-destination barrier
  manage destination fencing state, not validator membership.
- The command dispatcher can append protocol commands, but membership
  projection checks governance certificates and the trusted command journal.
  Any future administrative command consumer must independently enforce its
  action-specific GovernanceCertificate before applying state.
- The existing API does not yet instantiate GovernanceRuntime because it has
  no administrative membership/governance endpoints. A future network service
  must activate GovernanceRuntime before exposing any such endpoints.

This audit is a code-surface review, not proof of multi-host authorization or
distributed consensus. Coordinator leases, command journals and fencing stores
remain local/adapter prototypes pending independent multi-host testing.


## Local multi-process governance contention tests

Two separate OS processes now race against the same local SQLite governance
store. The tests prove that one validator identity cannot have the same
approval counted twice under concurrent approval submission, and that two
different immutable policies cannot both bind to the same round. The tests use
separate process-local registry/authority/journal instances and shared database
files on one host. They are local multi-process evidence only; they do not
establish independent-host behavior, network partition safety, replication, or
distributed consensus.


## Strict-majority governance and epoch transition vote locks

Governance policies now require a strict majority of configured approver keys.
At genesis and every policy transition, the authority additionally validates
the threshold against the number of distinct validator identities represented
by those keys and verifies that required roles can be covered by distinct
identities. Multiple keys owned by one validator identity never increase the
effective quorum.

For `GOVERNANCE_POLICY_TRANSITION`, an identity may approve only one active
competing transition proposal for a given previous policy hash. The append-only
lock records the validator identity and proposal expiry. A rejected or expired
proposal releases the identity to support a replacement proposal; a certified
or still-open proposal blocks conflicting transition approvals. The lock is
retained as audit history.

The genesis policy's effective timestamp is recorded at bootstrap. Legacy
genesis rows with a zero timestamp use the validator registration history as a
conservative effective-time fallback. These are local SQLite controls; they do
not prevent independent hosts from accepting conflicting events until a
replicated governance event log and peer protocol are implemented.


## Certified hash-linked governance event log

The first governance event envelope is implemented with schema version 1:
network ID, sequence, previous event hash, action, exact payload, policy hash,
portable governance certificate, creation timestamp and event hash. Event
hashing uses the domain separator
`HexaHive:GovernanceEvent:v1\\x00` and canonical JSON.

Each local GovernanceEventLog enforces contiguous sequence numbers, exact
previous-hash linkage, immutable append-only storage, certificate/action/
payload/policy binding, and idempotent retries. Independent local log
databases can accept the same certified event and produce the same chain head.
Conflicting events at one sequence, gaps, altered payloads, wrong policy hashes
and tampering are rejected.

This is an event-evidence and local replication foundation only. It does not
yet transport events between network hosts, apply them to validator/membership
state, elect a global ordering, or provide distributed consensus. A peer can
only safely advance its state after the event processor and peer-sync protocol
are implemented.
