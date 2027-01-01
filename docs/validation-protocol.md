# HexaHive validation protocol — design baseline v0.1

**Status:** design specification plus initial signed-vote evidence primitives in `hexahive/validation.py`. Vote signing and verification, local role admission, and local key revocation are implemented for an explicit in-process validator registry. The in-memory registry remains an administrative trust root, not decentralized membership. `hexahive/identity.py` adds a persistent local admission directory and an audit-event table; this is still an administrator-controlled trust root, not decentralized membership or Sybil resistance. A deterministic in-process round evaluator now collects verified votes against an explicit fixed membership and configured threshold, detects equivocation, and reports provisional quorum outcomes. This is a local simulation primitive only: distributed validation, consensus, finality, and peer-to-peer networking are not implemented.

## 1. Non-negotiable architecture boundaries

- **Hexagons are storage structures only.** A Hexagon stores transaction records, hashes, and audit evidence. It does not vote, validate, elect validators, or create consensus.
- **HexaUnits are processing participants.** A HexaUnit performs explicitly assigned duties and presents authenticated evidence for each action.
- A HexaUnit's identity and role are separate. A self-declared role grants no authority.
- Adding HexaUnits must not silently change quorum thresholds, safety assumptions, or authorization rules.
- The bee/nectar/honey metaphor is explanatory; protocol messages and state transitions must be unambiguous.

## 2. Logical transaction lifecycle

1. **Intake:** receive a bounded, versioned transaction envelope.
2. **Authentication:** verify sender key, signature, network domain, validity window, and replay identity.
3. **Semantic checks:** validate against a versioned application schema and authorization rules. A valid signature alone does not authorize an action.
4. **Assessment:** independent HexaUnits evaluate deterministic validity predicates and produce attributable assessment records.
5. **Validation decision:** an authorized validation set evaluates evidence under a separately specified quorum protocol.
6. **Routing:** route the accepted transaction to its designated Hexagon storage partition. Routing is not validation.
7. **Persistence and evidence:** store the transaction and decision evidence; expose an auditable receipt.
8. **Finality status:** report only the status justified by the chosen protocol. Until a finality protocol exists, stored does not mean globally final.

Every transition needs a stable transaction identifier, protocol version, and auditable reason code. Retries must not create additional votes or decisions.

## 3. Proposed HexaUnit duty families

These are logical responsibilities, not a requirement that every duty run in a separate process.

| Duty family | Responsibility | Explicit boundary |
|---|---|---|
| Intake HexaUnit | Parse and bound incoming envelopes | Cannot declare a transaction valid |
| Identity HexaUnit | Resolve admitted identities and key status | Cannot admit its own identity |
| Assessment HexaUnit | Run deterministic semantic checks | Cannot unilaterally finalize |
| Routing HexaUnit | Select a storage destination | Cannot alter transaction meaning |
| Validation HexaUnit | Produce a signed validation vote | Cannot rewrite source payload |
| Guardian HexaUnit | Monitor safety, equivocation, and policy violations | Must not become an unchecked central authority |
| Sanitation HexaUnit | Detect corrupt, obsolete, or policy-violating records | Cannot irreversibly delete records alone |
| Trusted Review HexaUnit | Review quarantine or deletion proposals | Must preserve evidence and appeal paths |
| Coordination HexaUnit | Coordinate bounded rounds and message dissemination | Cannot bypass quorum or change membership unilaterally |

Guardian and coordination capacity must be protected from unsafe automatic scale-down when deployed as persistent services. Role changes must be explicit, authorized, and logged; a HexaUnit must not silently morph into a more privileged role under load.

## 4. Validation evidence and decision rules

A validation vote must bind at least:
- protocol and schema version;
- network identifier and transaction identifier;
- transaction payload hash;
- validation-round identifier;
- validator identity and key identifier;
- decision (ACCEPT, REJECT, or a defined non-voting status);
- deterministic reason codes;
- relevant state/version references;
- vote creation time and signature.

A vote for one payload hash or round must never be reusable for another. Conflicting votes by one identity for the same round constitute equivocation evidence and must be retained.

The implementation must distinguish invalid transaction, insufficient votes, conflicting evidence, unavailable participants, storage failure after a decision, accepted-but-not-final status, and finalized status.

No default majority percentage is selected here. A quorum such as 3-of-5 cannot be declared Byzantine-safe without explicit assumptions about membership, independence, maximum adversarial control, network timing, and quorum intersection.

## 5. Membership, admission, and Sybil resistance

A public key proves control of a key, not uniqueness of a person, organization, machine, or operator. Therefore:
- membership is granted through an explicit admission policy;
- key registration, rotation, suspension, revocation, and recovery are auditable;
- one operator controlling many keys must be considered in the adversary model;
- reputation is evidence of past behavior, not a cryptographic identity primitive;
- contribution-based governance needs caps and anti-capture protections;
- money or token stake must not silently buy extra validation authority.

The first distributed prototype should use a small, explicitly configured test membership. It must be labelled as a test trust root, not decentralized identity.

## 6. Failure and adversary model to simulate

Tests must cover crash-stop and slow HexaUnits; network delay, duplication, reordering, and message loss; partitions and recovery; malicious participants; equivocation; replayed messages and stale rounds; Sybil identities and operator concentration; key compromise, rotation, and revocation; corrupted or unavailable Hexagon storage; denial-of-service; Guardian or Coordinator outage; and contested Sanitation proposals.

Safety must not be weakened to improve liveness during overload or partition. If a safe decision cannot be established, the protocol must defer or fail closed.

## 7. Required invariants

1. A Hexagon never casts a validation vote.
2. No transaction is accepted on the basis of a signature alone.
3. No single HexaUnit can finalize a transaction.
4. A vote is bound to one network, transaction hash, protocol version, and round.
5. Conflicting values cannot both become final under the same safety assumptions.
6. Membership or quorum changes cannot take effect retroactively within an active round.
7. A replay identity cannot be accepted twice within its validity and retention window.
8. A failed storage operation cannot leave a partial accepted state.
9. Deletion or quarantine preserves audit evidence and a review path.
10. Load shedding cannot silently lower validation requirements.

## 8. Open design gates

Not yet solved: admission model; committee selection and rotation; quorum and Byzantine fault assumptions; network timing model; round timeout and recovery; conflict resolution and finality; data availability and replication; privacy; incentives; and cross-Hexagon atomicity.

These choices must be compared using threat analysis, formal properties, simulation, and measured behavior. Storage topology must not dictate consensus.

## 9. Local fault-simulation status

`hexahive/simulation.py` models vote-message delivery with deterministic virtual time and supports delay/reordering, duplication, explicit message loss, participant crash/recovery, partitions, and coordinator unavailability. Blocked messages remain queued and are retried after recovery. Tests assert that quorum thresholds are not weakened during a partition and that equivocation remains detectable under message reordering. This harness runs in one process and shares a local validation service; it does not demonstrate peer discovery, independent process state, distributed storage, Byzantine consensus, or finality.

## 10. Related local storage replication status

A separate prototype (`hexahive/replication.py`) writes transaction records to a fixed set of local SQLite replica files with a configured acknowledgement threshold. Reads verify hashes, attempt repair for missing or hash-corrupt copies, and fail closed on conflicting hash-valid copies. This is not a consensus quorum, distributed data availability protocol, or independent-host replication.

## 10. Implementation gates

1. Turn lifecycle and invariants into state-machine tests.
2. [Local prototype] Persist validator admission, roles, revocation state, and identity events in a separate SQLite identity directory (`hexahive/identity.py`). This is not a distributed trust system.
3. Add protocol-round validation and duplicate-vote/equivocation tracking. A local in-process evaluator exists in `hexahive/rounds.py`; it is not consensus or durable vote storage.
4. Build deterministic semantic validation predicates.
5. Build a local multi-HexaUnit simulator with explicit membership.
6. Add adversarial schedules for partitions, delays, equivocation, and crashes.
7. Compare candidate quorum protocols against the stated adversary model.
8. Only then implement a network protocol and multi-host test harness.
9. Publish reproducible safety, liveness, latency, throughput, and resource measurements.

Passing unit tests or a local simulator is not proof of production safety. Production claims require independent review and multi-host fault-injection evidence.
