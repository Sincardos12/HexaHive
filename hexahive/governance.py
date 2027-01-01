"""Cryptographically approved governance proposals and certificates.

The genesis governance policy is pinned by an explicit trusted public key.
This module provides local SQLite audit persistence; it is not distributed
consensus and does not make the local database tamper-proof against its owner.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import time
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

POLICY_DOMAIN = b"HexaHive:GovernancePolicy:v1\x00"
GENESIS_DOMAIN = b"HexaHive:GovernanceGenesis:v1\x00"
PROPOSAL_DOMAIN = b"HexaHive:GovernanceProposal:v1\x00"
APPROVAL_DOMAIN = b"HexaHive:GovernanceApproval:v1\x00"
CERTIFICATE_DOMAIN = b"HexaHive:GovernanceCertificate:v1\x00"
_HEX = set("0123456789abcdef")


class GovernanceError(ValueError):
    """A governance proposal or approval is invalid or unauthorized."""


def _canonical(value: Any) -> bytes:
    try:
        return rfc8785.dumps(value)
    except Exception as exc:
        raise GovernanceError("Governance data is not RFC 8785 canonicalizable") from exc


def _payload_hash(action: str, payload: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical({"action": action, "payload": payload})).hexdigest()


def _key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return hashlib.sha256(b"HexaHive:ValidatorKey:v1\x00" + raw).hexdigest()


def _signature(private_key: Ed25519PrivateKey, domain: bytes, body: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(
        private_key.sign(domain + _canonical(body))
    ).decode("ascii").rstrip("=")


def _verify(public_key: Ed25519PublicKey, signature: str, domain: bytes, body: dict[str, Any]) -> None:
    if not isinstance(signature, str) or len(signature) != 86:
        raise GovernanceError("Invalid governance signature encoding")
    try:
        raw = base64.urlsafe_b64decode(signature + "=" * (-len(signature) % 4))
        if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != signature:
            raise ValueError("non-canonical")
        public_key.verify(raw, domain + _canonical(body))
    except (ValueError, InvalidSignature) as exc:
        raise GovernanceError("Invalid governance signature") from exc


@dataclass(frozen=True)
class GovernancePolicy:
    network_id: str
    epoch: int
    genesis_key_id: str
    approver_key_ids: tuple[str, ...]
    threshold: int
    required_roles: tuple[str, ...]
    policy_hash: str

    @staticmethod
    def body(
        network_id: str, epoch: int, genesis_key_id: str,
        approver_key_ids: Iterable[str], threshold: int,
        required_roles: Iterable[str],
    ) -> dict[str, Any]:
        keys = tuple(sorted(set(approver_key_ids)))
        roles = tuple(sorted(set(required_roles)))
        if not isinstance(network_id, str) or not network_id or len(network_id) > 128:
            raise GovernanceError("network_id must contain 1..128 characters")
        if type(epoch) is not int or epoch < 0:
            raise GovernanceError("governance epoch must be a non-negative integer")
        if not isinstance(genesis_key_id, str) or len(genesis_key_id) != 64 or any(c not in _HEX for c in genesis_key_id):
            raise GovernanceError("invalid genesis key identifier")
        if not keys or any(not isinstance(k, str) or len(k) != 64 or any(c not in _HEX for c in k) for k in keys):
            raise GovernanceError("approver keys must be non-empty SHA-256 key identifiers")
        if type(threshold) is not int or threshold < 1 or threshold > len(keys):
            raise GovernanceError("threshold must be between one and the approver count")
        if not roles or any(not isinstance(role, str) or not role or len(role) > 64 for role in roles):
            raise GovernanceError("required_roles must be non-empty role names")
        if threshold < len(roles):
            raise GovernanceError("threshold cannot be lower than required role coverage")
        if threshold * 2 <= len(keys):
            raise GovernanceError("threshold must be a strict majority of configured approver keys")
        return {
            "schema_version": 1, "network_id": network_id, "epoch": epoch,
            "genesis_key_id": genesis_key_id, "approver_key_ids": list(keys),
            "threshold": threshold, "required_roles": list(roles),
        }

    @classmethod
    def create(
        cls, *, network_id: str, epoch: int, genesis_key_id: str,
        approver_key_ids: Iterable[str], threshold: int,
        required_roles: Iterable[str],
    ) -> "GovernancePolicy":
        body = cls.body(network_id, epoch, genesis_key_id, approver_key_ids, threshold, required_roles)
        policy_hash = hashlib.sha256(POLICY_DOMAIN + _canonical(body)).hexdigest()
        return cls(
            body["network_id"], body["epoch"], body["genesis_key_id"],
            tuple(body["approver_key_ids"]), body["threshold"],
            tuple(body["required_roles"]), policy_hash,
        )

    def snapshot(self) -> dict[str, Any]:
        return self.body(
            self.network_id, self.epoch, self.genesis_key_id,
            self.approver_key_ids, self.threshold, self.required_roles,
        )


@dataclass(frozen=True)
class GovernanceProposal:
    proposal_id: str
    network_id: str
    governance_epoch: int
    policy_hash: str
    action: str
    payload: dict[str, Any]
    proposer_key_id: str
    created_at: int
    expires_at: int
    signature: str

    def signed_body(self) -> dict[str, Any]:
        return {
            "schema_version": 1, "proposal_id": self.proposal_id,
            "network_id": self.network_id, "governance_epoch": self.governance_epoch,
            "policy_hash": self.policy_hash, "action": self.action,
            "payload": self.payload, "proposer_key_id": self.proposer_key_id,
            "created_at": self.created_at, "expires_at": self.expires_at,
        }

    @classmethod
    def create(
        cls, *, policy: GovernancePolicy, action: str, payload: dict[str, Any],
        proposer_key_id: str, private_key: Ed25519PrivateKey,
        proposal_id: str, created_at: int, expires_at: int,
    ) -> "GovernanceProposal":
        if not isinstance(action, str) or not action or len(action) > 128:
            raise GovernanceError("action must contain 1..128 characters")
        if not isinstance(payload, dict):
            raise GovernanceError("proposal payload must be an object")
        if not isinstance(proposal_id, str) or not proposal_id or len(proposal_id) > 128:
            raise GovernanceError("proposal_id must contain 1..128 characters")
        if type(created_at) is not int or type(expires_at) is not int or created_at < 0 or expires_at <= created_at:
            raise GovernanceError("proposal expiry must be after its non-negative creation time")
        if _key_id(private_key.public_key()) != proposer_key_id:
            raise GovernanceError("proposer private key does not match proposer_key_id")
        unsigned = cls(
            proposal_id, policy.network_id, policy.epoch, policy.policy_hash,
            action, payload, proposer_key_id, created_at, expires_at, "",
        )
        return cls(**{**unsigned.__dict__, "signature": _signature(
            private_key, PROPOSAL_DOMAIN, unsigned.signed_body()
        )})


@dataclass(frozen=True)
class GovernanceApproval:
    proposal_id: str
    network_id: str
    governance_epoch: int
    policy_hash: str
    payload_hash: str
    approver_key_id: str
    approver_role: str
    decision: str
    signed_at: int
    signature: str

    def signed_body(self) -> dict[str, Any]:
        return {
            "schema_version": 1, "proposal_id": self.proposal_id,
            "network_id": self.network_id, "governance_epoch": self.governance_epoch,
            "policy_hash": self.policy_hash, "payload_hash": self.payload_hash,
            "approver_key_id": self.approver_key_id, "approver_role": self.approver_role,
            "decision": self.decision, "signed_at": self.signed_at,
        }

    @classmethod
    def create(
        cls, *, proposal: GovernanceProposal, approver_role: str,
        private_key: Ed25519PrivateKey, decision: str = "APPROVE",
        signed_at: int | None = None,
    ) -> "GovernanceApproval":
        if decision not in {"APPROVE", "REJECT"}:
            raise GovernanceError("decision must be APPROVE or REJECT")
        if not isinstance(approver_role, str) or not approver_role:
            raise GovernanceError("approver_role is required")
        timestamp = int(time.time() * 1000) if signed_at is None else signed_at
        if type(timestamp) is not int or timestamp < 0:
            raise GovernanceError("signed_at must be a non-negative UTC Unix millisecond timestamp")
        approver_key_id = _key_id(private_key.public_key())
        body = {
            "schema_version": 1, "proposal_id": proposal.proposal_id,
            "network_id": proposal.network_id, "governance_epoch": proposal.governance_epoch,
            "policy_hash": proposal.policy_hash,
            "payload_hash": _payload_hash(proposal.action, proposal.payload),
            "approver_key_id": approver_key_id, "approver_role": approver_role,
            "decision": decision, "signed_at": timestamp,
        }
        return cls(
            body["proposal_id"], body["network_id"], body["governance_epoch"],
            body["policy_hash"], body["payload_hash"], approver_key_id,
            approver_role, decision, timestamp,
            _signature(private_key, APPROVAL_DOMAIN, body),
        )


@dataclass(frozen=True)
class GovernanceCertificate:
    proposal_id: str
    network_id: str
    governance_epoch: int
    policy_hash: str
    action: str
    payload_hash: str
    approval_key_ids: tuple[str, ...]
    approvals: tuple[dict[str, Any], ...]
    issued_at: int
    expires_at: int
    certificate_hash: str

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-safe, lossless certificate representation."""
        return {
            "proposal_id": self.proposal_id, "network_id": self.network_id,
            "governance_epoch": self.governance_epoch, "policy_hash": self.policy_hash,
            "action": self.action, "payload_hash": self.payload_hash,
            "approval_key_ids": list(self.approval_key_ids),
            "approvals": [dict(item) for item in self.approvals],
            "issued_at": self.issued_at, "expires_at": self.expires_at,
            "certificate_hash": self.certificate_hash,
        }

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "GovernanceCertificate":
        fields = {
            "proposal_id", "network_id", "governance_epoch", "policy_hash",
            "action", "payload_hash", "approval_key_ids", "approvals",
            "issued_at", "expires_at", "certificate_hash",
        }
        if not isinstance(value, dict) or set(value) != fields:
            raise GovernanceError("Invalid serialized governance certificate fields")
        if (
            not isinstance(value["approval_key_ids"], list)
            or not isinstance(value["approvals"], list)
            or any(not isinstance(item, dict) for item in value["approvals"])
        ):
            raise GovernanceError("Invalid serialized governance certificate evidence")
        return cls(
            value["proposal_id"], value["network_id"], value["governance_epoch"],
            value["policy_hash"], value["action"], value["payload_hash"],
            tuple(value["approval_key_ids"]), tuple(dict(item) for item in value["approvals"]),
            value["issued_at"], value["expires_at"], value["certificate_hash"],
        )


class GovernanceAuthority:
    """Local audited governance authority pinned to an explicit genesis key."""

    def __init__(
        self, database_path: str, policy: GovernancePolicy,
        registry: Any, *, genesis_signature: str,
    ) -> None:
        if database_path == ":memory:":
            raise ValueError("GovernanceAuthority requires a file-backed SQLite database")
        self.database_path = database_path
        self.policy = policy
        self.registry = registry
        self._genesis_signature = genesis_signature
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        expected_policy_hash = hashlib.sha256(
            POLICY_DOMAIN + _canonical(policy.snapshot())
        ).hexdigest()
        if expected_policy_hash != policy.policy_hash:
            raise GovernanceError("governance policy hash does not match its canonical snapshot")
        with sqlite3.connect(database_path) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_policy_binding (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    policy_hash TEXT NOT NULL,
                    policy_json TEXT NOT NULL
                )
            """)
            policy_json = _canonical(policy.snapshot()).decode("utf-8")
            stored_policy = conn.execute(
                "SELECT policy_hash,policy_json FROM governance_policy_binding WHERE singleton=1"
            ).fetchone()
            if stored_policy is None:
                conn.execute(
                    "INSERT INTO governance_policy_binding(singleton,policy_hash,policy_json) VALUES(1,?,?)",
                    (policy.policy_hash, policy_json),
                )
            elif stored_policy[0] != policy.policy_hash or stored_policy[1] != policy_json:
                raise GovernanceError("governance policy is immutable in this database; authorized transition required")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_policy_history (
                    policy_hash TEXT PRIMARY KEY,
                    policy_json TEXT NOT NULL,
                    genesis_key_id TEXT NOT NULL,
                    genesis_signature TEXT NOT NULL,
                    previous_policy_hash TEXT,
                    transition_certificate_json TEXT,
                    effective_at INTEGER NOT NULL,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_policy_history_no_update
                BEFORE UPDATE ON governance_policy_history
                BEGIN SELECT RAISE(ABORT, 'governance policy history is append-only'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_policy_history_no_delete
                BEFORE DELETE ON governance_policy_history
                BEGIN SELECT RAISE(ABORT, 'governance policy history is append-only'); END
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_policy_event_applications (
                    event_hash TEXT PRIMARY KEY,
                    action TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    applied_at INTEGER NOT NULL
                )
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_policy_event_applications_no_update
                BEFORE UPDATE ON governance_policy_event_applications
                BEGIN SELECT RAISE(ABORT, 'governance policy event applications are append-only'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_policy_event_applications_no_delete
                BEFORE DELETE ON governance_policy_event_applications
                BEGIN SELECT RAISE(ABORT, 'governance policy event applications are append-only'); END
            """)
            history = conn.execute(
                "SELECT policy_hash,policy_json,effective_at FROM governance_policy_history ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            if history is None:
                policy_effective_at = int(time.time() * 1000)
                conn.execute("""
                    INSERT INTO governance_policy_history
                    (policy_hash,policy_json,genesis_key_id,genesis_signature,
                     previous_policy_hash,transition_certificate_json,effective_at)
                    VALUES(?,?,?,?,NULL,NULL,?)
                """, (
                    policy.policy_hash, policy_json, policy.genesis_key_id,
                    genesis_signature, policy_effective_at,
                ))
            elif history[0] != policy.policy_hash or history[1] != policy_json:
                raise GovernanceError("supplied governance policy is not the latest authorized policy history")
            else:
                policy_effective_at = history[2]
                if policy_effective_at == 0:
                    registration_times = []
                    for key_id in policy.approver_key_ids:
                        identity = registry.resolve(key_id)
                        if identity is None:
                            raise GovernanceError("legacy governance policy references an unknown approver")
                        registration_times.append(identity.registered_at)
                    policy_effective_at = max(registration_times, default=0)
            genesis_identity = registry.resolve(
                policy.genesis_key_id, at_time=policy_effective_at,
            )
            if genesis_identity is None or not genesis_identity.active:
                raise GovernanceError("genesis trust anchor was not active at policy effective time")
            _verify(
                genesis_identity.public_key, genesis_signature,
                GENESIS_DOMAIN, policy.snapshot(),
            )
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_proposals (
                    proposal_id TEXT PRIMARY KEY, proposal_json TEXT NOT NULL,
                    payload_hash TEXT NOT NULL, created_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL, status TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_approvals (
                    proposal_id TEXT NOT NULL, approver_key_id TEXT NOT NULL,
                    approval_json TEXT NOT NULL, PRIMARY KEY(proposal_id, approver_key_id),
                    FOREIGN KEY(proposal_id) REFERENCES governance_proposals(proposal_id)
                )
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_proposals_no_delete
                BEFORE DELETE ON governance_proposals
                BEGIN SELECT RAISE(ABORT, 'governance proposals are retained'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_proposals_immutable
                BEFORE UPDATE ON governance_proposals
                WHEN OLD.proposal_json != NEW.proposal_json
                  OR OLD.payload_hash != NEW.payload_hash
                  OR OLD.created_at != NEW.created_at
                  OR OLD.expires_at != NEW.expires_at
                BEGIN SELECT RAISE(ABORT, 'governance proposal content is immutable'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_approvals_no_update
                BEFORE UPDATE ON governance_approvals
                BEGIN SELECT RAISE(ABORT, 'governance approvals are immutable'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_approvals_no_delete
                BEFORE DELETE ON governance_approvals
                BEGIN SELECT RAISE(ABORT, 'governance approvals are immutable'); END
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_audit (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT NOT NULL, event_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_approval_receipts (
                    proposal_id TEXT NOT NULL,
                    approver_key_id TEXT NOT NULL,
                    accepted_at INTEGER NOT NULL,
                    PRIMARY KEY(proposal_id, approver_key_id),
                    FOREIGN KEY(proposal_id, approver_key_id)
                        REFERENCES governance_approvals(proposal_id, approver_key_id)
                )
            """)
            existing_approvals = conn.execute(
                "SELECT proposal_id,approver_key_id,approval_json FROM governance_approvals"
            ).fetchall()
            audit_rows = conn.execute(
                "SELECT event_json,created_at FROM governance_audit WHERE event_type='APPROVAL' ORDER BY event_id"
            ).fetchall()
            for existing in existing_approvals:
                receipt = conn.execute(
                    "SELECT accepted_at FROM governance_approval_receipts WHERE proposal_id=? AND approver_key_id=?",
                    (existing["proposal_id"], existing["approver_key_id"]),
                ).fetchone()
                if receipt is not None:
                    continue
                approval_data = json.loads(existing["approval_json"])
                accepted_at = None
                for audit_row in audit_rows:
                    audit_data = json.loads(audit_row["event_json"])
                    details = audit_data.get("event", {})
                    if (
                        details.get("proposal_id") == existing["proposal_id"]
                        and details.get("approver_key_id") == existing["approver_key_id"]
                    ):
                        accepted_at = details.get("accepted_at")
                        if accepted_at is None:
                            parsed = datetime.fromisoformat(
                                audit_row["created_at"].replace("Z", "+00:00")
                            )
                            if parsed.tzinfo is not None:
                                accepted_at = int(parsed.astimezone(timezone.utc).timestamp() * 1000)
                        break
                if type(accepted_at) is int and accepted_at >= approval_data.get("signed_at", 0):
                    conn.execute(
                        "INSERT INTO governance_approval_receipts VALUES(?,?,?)",
                        (existing["proposal_id"], existing["approver_key_id"], accepted_at),
                    )
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_approval_receipts_no_update
                BEFORE UPDATE ON governance_approval_receipts
                BEGIN SELECT RAISE(ABORT, 'governance approval receipts are immutable'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_approval_receipts_no_delete
                BEFORE DELETE ON governance_approval_receipts
                BEGIN SELECT RAISE(ABORT, 'governance approval receipts are immutable'); END
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_approval_locks (
                    policy_hash TEXT NOT NULL,
                    validator_id TEXT NOT NULL,
                    proposal_id TEXT NOT NULL,
                    accepted_at INTEGER NOT NULL,
                    expires_at INTEGER NOT NULL,
                    PRIMARY KEY(policy_hash, validator_id, proposal_id)
                )
            """)
            legacy_transition_votes = conn.execute("""
                SELECT p.proposal_id,p.proposal_json,p.expires_at,a.approver_key_id,r.accepted_at
                FROM governance_proposals p
                JOIN governance_approvals a ON a.proposal_id=p.proposal_id
                JOIN governance_approval_receipts r
                  ON r.proposal_id=a.proposal_id AND r.approver_key_id=a.approver_key_id
            """).fetchall()
            for legacy_vote in legacy_transition_votes:
                proposal_data = json.loads(legacy_vote["proposal_json"])
                if proposal_data.get("action") != "GOVERNANCE_POLICY_TRANSITION":
                    continue
                payload = proposal_data.get("payload", {})
                scope = payload.get("previous_policy_hash")
                identity = registry.resolve(
                    legacy_vote["approver_key_id"], at_time=legacy_vote["accepted_at"]
                )
                if (
                    isinstance(scope, str) and len(scope) == 64
                    and identity is not None and identity.active
                ):
                    existing_lock = conn.execute(
                        """
                        SELECT proposal_id FROM governance_approval_locks
                        WHERE policy_hash=? AND validator_id=? AND proposal_id=?
                        """,
                        (scope, identity.validator_id, legacy_vote["proposal_id"]),
                    ).fetchone()
                    if existing_lock is not None:
                        continue
                    conflicting_lock = conn.execute("""
                        SELECT l.proposal_id
                        FROM governance_approval_locks l
                        JOIN governance_proposals p ON p.proposal_id=l.proposal_id
                        WHERE l.policy_hash=? AND l.validator_id=?
                          AND p.status IN ('OPEN','CERTIFIED') AND p.expires_at>?
                        LIMIT 1
                    """, (scope, identity.validator_id, legacy_vote["accepted_at"])).fetchone()
                    if conflicting_lock is not None:
                        raise GovernanceError(
                            "legacy governance approvals contain conflicting policy-transition votes"
                        )
                    conn.execute(
                        "INSERT INTO governance_approval_locks VALUES(?,?,?,?,?)",
                        (
                            scope, identity.validator_id, legacy_vote["proposal_id"],
                            legacy_vote["accepted_at"], legacy_vote["expires_at"],
                        ),
                    )
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_approval_locks_no_update
                BEFORE UPDATE ON governance_approval_locks
                BEGIN SELECT RAISE(ABORT, 'governance approval locks are immutable'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_approval_locks_no_delete
                BEFORE DELETE ON governance_approval_locks
                BEGIN SELECT RAISE(ABORT, 'governance approval locks are immutable'); END
            """)

            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_audit_no_update
                BEFORE UPDATE ON governance_audit
                BEGIN SELECT RAISE(ABORT, 'governance audit is append-only'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_audit_no_delete
                BEFORE DELETE ON governance_audit
                BEGIN SELECT RAISE(ABORT, 'governance audit is append-only'); END
            """)
            conn.execute("PRAGMA foreign_keys=ON")
        self._validate_policy_membership(policy, policy_effective_at)
        self._verified_policy_history()

    @staticmethod
    def sign_genesis_policy(policy: GovernancePolicy, private_key: Ed25519PrivateKey) -> str:
        if _key_id(private_key.public_key()) != policy.genesis_key_id:
            raise GovernanceError("genesis key does not match policy trust anchor")
        return _signature(private_key, GENESIS_DOMAIN, policy.snapshot())

    def _validate_policy_membership(
        self, policy: GovernancePolicy, effective_at: int,
    ) -> None:
        identities: dict[str, set[str]] = {}
        for key_id in policy.approver_key_ids:
            identity = self.registry.resolve(key_id, at_time=effective_at)
            if identity is None or not identity.active:
                raise GovernanceError("new policy approver was not active at transition time")
            identities.setdefault(identity.validator_id, set()).update(identity.roles)
        identity_count = len(identities)
        if identity_count < policy.threshold:
            raise GovernanceError("policy has fewer distinct active validator identities than its threshold")
        if policy.threshold * 2 <= identity_count:
            raise GovernanceError("governance threshold must be a strict majority of distinct validator identities")
        role_sets = list(identities.values())
        required_roles = list(policy.required_roles)

        def cover_roles(index: int, used: set[int]) -> bool:
            if index == len(required_roles):
                return True
            role = required_roles[index]
            for identity_index, roles in enumerate(role_sets):
                if identity_index not in used and role in roles:
                    if cover_roles(index + 1, used | {identity_index}):
                        return True
            return False

        if not cover_roles(0, set()):
            raise GovernanceError("policy approver set cannot cover required roles with distinct identities")

    def _audit(self, conn: sqlite3.Connection, event_type: str, event: dict[str, Any]) -> None:
        row = conn.execute("SELECT event_hash FROM governance_audit ORDER BY event_id DESC LIMIT 1").fetchone()
        previous = row[0] if row else "0" * 64
        serialized = _canonical({"type": event_type, "event": event}).decode("utf-8")
        digest = hashlib.sha256(bytes.fromhex(previous) + serialized.encode("utf-8")).hexdigest()
        conn.execute(
            "INSERT INTO governance_audit(event_type,event_json,previous_hash,event_hash) VALUES(?,?,?,?)",
            (event_type, serialized, previous, digest),
        )

    def _policy_event_application(self, event_hash: str) -> sqlite3.Row | None:
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            return conn.execute("""
                SELECT action,payload_hash,result_json
                FROM governance_policy_event_applications WHERE event_hash=?
            """, (event_hash,)).fetchone()

    def _reload_policy_from_db(self) -> None:
        """Refresh the active policy from one consistent SQLite read snapshot."""
        self._verified_policy_history()

    def apply_policy_transition_event(self, event: GovernanceEvent) -> dict[str, Any]:
        """Apply an event-certified policy transition with a durable idempotency receipt."""
        self._reload_policy_from_db()
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("governance policy transition event integrity is invalid")
        if event.action != "GOVERNANCE_POLICY_TRANSITION":
            raise GovernanceError("policy transition handler received another action")
        required = {
            "previous_policy_hash", "new_policy_snapshot", "new_policy_hash",
            "new_genesis_signature", "effective_at",
        }
        if set(event.payload) != required:
            raise GovernanceError("policy transition event payload fields do not match the schema")
        if (
            event.network_id != self.policy.network_id
            or event.policy_hash != event.payload["previous_policy_hash"]
        ):
            raise GovernanceError("policy transition event is not bound to the previous policy and network")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("policy transition event is outside its certificate binding or validity window")
        self.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )
        new_policy = self._policy_from_snapshot(event.payload["new_policy_snapshot"])
        if (
            new_policy.policy_hash != event.payload["new_policy_hash"]
            or new_policy.network_id != event.network_id
            or type(event.payload["effective_at"]) is not int
            or event.payload["effective_at"] < event.created_at
            or not isinstance(event.payload["new_genesis_signature"], str)
        ):
            raise GovernanceError("policy transition event contains an invalid new policy binding")
        return self.transition_policy(
            new_policy, certificate,
            new_genesis_signature=event.payload["new_genesis_signature"],
            effective_at=event.payload["effective_at"],
            governance_event_hash=event.event_hash,
            governance_event_payload=event.payload,
            governance_event_time=event.created_at,
        )

    def transition_policy(
        self, new_policy: GovernancePolicy, certificate: GovernanceCertificate,
        *, new_genesis_signature: str, effective_at: int,
        governance_event_hash: str | None = None,
        governance_event_payload: dict[str, Any] | None = None,
        governance_event_time: int | None = None,
    ) -> dict[str, Any]:
        """Apply a next-epoch policy against a stable previous-policy snapshot."""
        if governance_event_hash is not None and (
            not isinstance(governance_event_hash, str)
            or len(governance_event_hash) != 64
            or any(character not in "0123456789abcdef" for character in governance_event_hash)
        ):
            raise GovernanceError("governance_event_hash must be a lowercase SHA-256 hash")
        if governance_event_hash is not None and (
            governance_event_payload is None or governance_event_time is None
        ):
            raise GovernanceError("policy event payload and event time are required with an event hash")
        if governance_event_hash is None and (
            governance_event_payload is not None or governance_event_time is not None
        ):
            raise GovernanceError("policy event payload/time require a governance event hash")
        if governance_event_time is not None and (
            type(governance_event_time) is not int or governance_event_time < 0
        ):
            raise GovernanceError("governance_event_time must be a non-negative UTC Unix millisecond timestamp")

        payload_hash = None
        if governance_event_hash is not None:
            payload_hash = _payload_hash("GOVERNANCE_POLICY_TRANSITION", governance_event_payload)
            existing = self._policy_event_application(governance_event_hash)
            if existing is not None:
                if existing["action"] != "GOVERNANCE_POLICY_TRANSITION" or existing["payload_hash"] != payload_hash:
                    raise GovernanceError("governance event hash conflicts with a different policy transition")
                self._reload_policy_from_db()
                return json.loads(existing["result_json"])

        if not isinstance(new_policy, GovernancePolicy):
            raise GovernanceError("new_policy must be a GovernancePolicy")
        if type(effective_at) is not int or effective_at < 0:
            raise GovernanceError("effective_at must be a non-negative UTC Unix millisecond timestamp")
        expected_hash = hashlib.sha256(
            POLICY_DOMAIN + _canonical(new_policy.snapshot())
        ).hexdigest()
        if expected_hash != new_policy.policy_hash:
            raise GovernanceError("new governance policy hash does not match its canonical snapshot")

        # Capture the previous policy from a verified durable snapshot. Never
        # use the mutable process-local self.policy after a history refresh:
        # another processor may commit this transition between verification
        # steps, updating self.policy while this event still needs its old
        # policy certificate checked against the previous epoch.
        verified_history = self._verified_policy_history()
        if governance_event_hash is not None:
            existing = self._policy_event_application(governance_event_hash)
            if existing is not None:
                if (
                    existing["action"] != "GOVERNANCE_POLICY_TRANSITION"
                    or existing["payload_hash"] != payload_hash
                ):
                    raise GovernanceError("governance event hash conflicts with a different policy transition")
                self._reload_policy_from_db()
                return json.loads(existing["result_json"])

        previous_policy = verified_history[-1]["policy"]
        if new_policy.network_id != previous_policy.network_id:
            raise GovernanceError("governance policy transition cannot change network_id")
        if new_policy.epoch != previous_policy.epoch + 1:
            raise GovernanceError("governance policy transition must advance exactly one epoch")
        if effective_at < verified_history[-1]["effective_at"]:
            raise GovernanceError("governance policy transition cannot precede the current policy effective time")

        genesis_identity = self.registry.resolve(
            new_policy.genesis_key_id, at_time=effective_at
        )
        if genesis_identity is None or not genesis_identity.active:
            raise GovernanceError("new genesis trust anchor is not valid at transition time")
        _verify(
            genesis_identity.public_key, new_genesis_signature,
            GENESIS_DOMAIN, new_policy.snapshot(),
        )
        self._validate_policy_membership(new_policy, effective_at)

        transition_payload = {
            "previous_policy_hash": previous_policy.policy_hash,
            "new_policy_snapshot": new_policy.snapshot(),
            "new_policy_hash": new_policy.policy_hash,
            "new_genesis_signature": new_genesis_signature,
            "effective_at": effective_at,
        }
        if governance_event_payload is not None and transition_payload != governance_event_payload:
            raise GovernanceError("policy transition event payload does not match the active previous policy")
        if governance_event_time is not None:
            self.verify_historical_certificate(
                certificate, action="GOVERNANCE_POLICY_TRANSITION",
                payload=transition_payload, now=governance_event_time,
            )
        # Historical verification can refresh self.policy to a concurrently
        # committed successor. The certificate for this transition must still
        # be checked against the captured previous-policy snapshot.
        self._verify_certificate_for_policy(
            certificate, previous_policy,
            action="GOVERNANCE_POLICY_TRANSITION",
            payload=transition_payload, now=effective_at,
        )

        serialized_policy = _canonical(new_policy.snapshot()).decode("utf-8")
        serialized_certificate = _canonical(certificate.to_dict()).decode("utf-8")
        result = {
            "previous_policy_hash": previous_policy.policy_hash,
            "policy_hash": new_policy.policy_hash,
            "epoch": new_policy.epoch,
            "effective_at": effective_at,
        }
        result_json = json.dumps(result, sort_keys=True, separators=(",", ":"))
        replay_result = None
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("BEGIN IMMEDIATE")
            if governance_event_hash is not None:
                existing = conn.execute("""
                    SELECT action,payload_hash,result_json
                    FROM governance_policy_event_applications WHERE event_hash=?
                """, (governance_event_hash,)).fetchone()
                if existing is not None:
                    if existing[0] != "GOVERNANCE_POLICY_TRANSITION" or existing[1] != payload_hash:
                        conn.rollback()
                        raise GovernanceError("governance event hash conflicts with a different policy transition")
                    replay_result = existing[2]
            if replay_result is None:
                current = conn.execute(
                    "SELECT policy_hash,policy_json FROM governance_policy_binding WHERE singleton=1"
                ).fetchone()
                if current is None or current[0] != previous_policy.policy_hash:
                    conn.rollback()
                    raise GovernanceError("governance policy binding changed concurrently")
                conn.execute(
                    "INSERT INTO governance_policy_history "
                    "(policy_hash,policy_json,genesis_key_id,genesis_signature,"
                    "previous_policy_hash,transition_certificate_json,effective_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    (
                        new_policy.policy_hash, serialized_policy, new_policy.genesis_key_id,
                        new_genesis_signature, previous_policy.policy_hash,
                        serialized_certificate, effective_at,
                    ),
                )
                conn.execute(
                    "UPDATE governance_policy_binding SET policy_hash=?,policy_json=? WHERE singleton=1",
                    (new_policy.policy_hash, serialized_policy),
                )
                self._audit(conn, "POLICY_TRANSITION", {
                    "previous_policy_hash": previous_policy.policy_hash,
                    "new_policy_hash": new_policy.policy_hash,
                    "effective_at": effective_at,
                    "certificate_hash": certificate.certificate_hash,
                })
                if governance_event_hash is not None:
                    conn.execute("""
                        INSERT INTO governance_policy_event_applications
                        (event_hash,action,payload_hash,result_json,applied_at)
                        VALUES(?,?,?,?,?)
                    """, (
                        governance_event_hash, "GOVERNANCE_POLICY_TRANSITION",
                        payload_hash, result_json, int(time.time() * 1000),
                    ))
            conn.commit()
        if replay_result is not None:
            self._reload_policy_from_db()
            return json.loads(replay_result)
        self.policy = new_policy
        self._genesis_signature = new_genesis_signature
        self._verified_policy_history()
        return result

    def policy_history(self) -> list[dict[str, Any]]:
        with sqlite3.connect(self.database_path) as conn:
            rows = conn.execute("""
                SELECT policy_hash,policy_json,genesis_key_id,genesis_signature,
                       previous_policy_hash,transition_certificate_json,effective_at,created_at
                FROM governance_policy_history ORDER BY rowid
            """).fetchall()
        return [{
            "policy_hash": row[0], "policy": json.loads(row[1]),
            "genesis_key_id": row[2], "genesis_signature": row[3],
            "previous_policy_hash": row[4],
            "transition_certificate": json.loads(row[5]) if row[5] else None,
            "effective_at": row[6], "created_at": row[7],
        } for row in rows]

    def submit_proposal(self, proposal: GovernanceProposal) -> None:
        if not isinstance(proposal, GovernanceProposal):
            raise GovernanceError("proposal must be a GovernanceProposal")
        if (
            proposal.network_id != self.policy.network_id
            or proposal.governance_epoch != self.policy.epoch
            or proposal.policy_hash != self.policy.policy_hash
        ):
            raise GovernanceError("proposal is bound to another governance policy")
        proposer = self.registry.resolve(proposal.proposer_key_id, at_time=proposal.created_at)
        if proposer is None or not proposer.active:
            raise GovernanceError("proposal signer is not valid at creation time")
        _verify(proposer.public_key, proposal.signature, PROPOSAL_DOMAIN, proposal.signed_body())
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            body = proposal.signed_body()
            serialized = _canonical({**body, "signature": proposal.signature}).decode("utf-8")
            digest = _payload_hash(proposal.action, proposal.payload)
            try:
                conn.execute(
                    "INSERT INTO governance_proposals VALUES(?,?,?,?,?,'OPEN')",
                    (proposal.proposal_id, serialized, digest, proposal.created_at, proposal.expires_at),
                )
            except sqlite3.IntegrityError as exc:
                raise GovernanceError("proposal ID already exists") from exc
            self._audit(conn, "PROPOSED", {"proposal_id": proposal.proposal_id, "payload_hash": digest})

    def _load_proposal(self, conn: sqlite3.Connection, proposal_id: str) -> tuple[GovernanceProposal, str, str]:
        row = conn.execute(
            "SELECT proposal_json,payload_hash,status FROM governance_proposals WHERE proposal_id=?",
            (proposal_id,),
        ).fetchone()
        if row is None:
            raise GovernanceError("unknown proposal")
        data = json.loads(row[0])
        proposal = GovernanceProposal(
            data["proposal_id"], data["network_id"], data["governance_epoch"],
            data["policy_hash"], data["action"], data["payload"], data["proposer_key_id"],
            data["created_at"], data["expires_at"], data["signature"],
        )
        if (
            proposal.network_id != self.policy.network_id
            or proposal.governance_epoch != self.policy.epoch
            or proposal.policy_hash != self.policy.policy_hash
            or _payload_hash(proposal.action, proposal.payload) != row[1]
        ):
            raise GovernanceError("stored governance proposal binding is invalid")
        proposer = self.registry.resolve(proposal.proposer_key_id, at_time=proposal.created_at)
        if proposer is None or not proposer.active:
            raise GovernanceError("stored proposal signer was not valid at proposal creation time")
        _verify(proposer.public_key, proposal.signature, PROPOSAL_DOMAIN, proposal.signed_body())
        return proposal, row[1], row[2]

    def approve(self, approval: GovernanceApproval, *, now: int | None = None) -> None:
        if not isinstance(approval, GovernanceApproval):
            raise GovernanceError("approval must be a GovernanceApproval")
        timestamp = int(time.time() * 1000) if now is None else now
        if type(timestamp) is not int or timestamp < 0:
            raise GovernanceError("now must be a non-negative UTC Unix millisecond timestamp")
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("PRAGMA foreign_keys=ON")
            proposal, payload_hash, status = self._load_proposal(conn, approval.proposal_id)
            if status != "OPEN":
                raise GovernanceError("proposal is not open")
            if timestamp >= proposal.expires_at:
                raise GovernanceError("proposal has expired")
            if (
                approval.network_id != self.policy.network_id
                or approval.governance_epoch != self.policy.epoch
                or approval.policy_hash != self.policy.policy_hash
                or approval.payload_hash != payload_hash
            ):
                raise GovernanceError("approval is bound to another proposal, epoch, or policy")
            if approval.signed_at > timestamp or approval.signed_at < proposal.created_at:
                raise GovernanceError("approval timestamp is outside the proposal validity window")
            if approval.approver_key_id not in self.policy.approver_key_ids:
                raise GovernanceError("approver is not authorized by the governance policy")
            if approval.approver_role not in self.policy.required_roles:
                raise GovernanceError("approver role is not required by the governance policy")
            identity = self.registry.resolve(approval.approver_key_id, at_time=timestamp)
            if identity is None or not identity.active or approval.approver_role not in identity.roles:
                raise GovernanceError("approver key or role was not valid at acceptance time")
            _verify(identity.public_key, approval.signature, APPROVAL_DOMAIN, approval.signed_body())
            existing_approvals = conn.execute(
                """
                SELECT a.approval_json,r.accepted_at
                FROM governance_approvals a
                LEFT JOIN governance_approval_receipts r
                  ON r.proposal_id=a.proposal_id AND r.approver_key_id=a.approver_key_id
                WHERE a.proposal_id=?
                """,
                (approval.proposal_id,),
            ).fetchall()
            for existing_row in existing_approvals:
                existing_approval = json.loads(existing_row[0])
                if existing_row[1] is None:
                    raise GovernanceError("legacy approval has no trusted acceptance receipt")
                existing_identity = self.registry.resolve(
                    existing_approval["approver_key_id"], at_time=existing_row[1]
                )
                if existing_identity is not None and existing_identity.validator_id == identity.validator_id:
                    raise GovernanceError("validator identity has already approved this proposal")
            transition_scope = None
            if proposal.action == "GOVERNANCE_POLICY_TRANSITION":
                transition_scope = proposal.payload.get("previous_policy_hash")
                if transition_scope != self.policy.policy_hash:
                    raise GovernanceError("policy transition approval is not scoped to the current policy")
                conflicting = conn.execute("""
                    SELECT l.proposal_id
                    FROM governance_approval_locks l
                    JOIN governance_proposals p ON p.proposal_id=l.proposal_id
                    WHERE l.policy_hash=? AND l.validator_id=? AND l.proposal_id<>?
                      AND p.status IN ('OPEN','CERTIFIED') AND p.expires_at>?
                    LIMIT 1
                """, (
                    transition_scope, identity.validator_id,
                    approval.proposal_id, timestamp,
                )).fetchone()
                if conflicting is not None:
                    raise GovernanceError(
                        "validator identity has already voted on a competing policy transition for this epoch"
                    )
            try:
                if transition_scope is not None:
                    conn.execute(
                        "INSERT INTO governance_approval_locks VALUES(?,?,?,?,?)",
                        (
                            transition_scope, identity.validator_id,
                            approval.proposal_id, timestamp, proposal.expires_at,
                        ),
                    )
                conn.execute(
                    "INSERT INTO governance_approvals VALUES(?,?,?)",
                    (approval.proposal_id, approval.approver_key_id,
                     _canonical({**approval.signed_body(), "signature": approval.signature}).decode("utf-8")),
                )
                conn.execute(
                    "INSERT INTO governance_approval_receipts VALUES(?,?,?)",
                    (approval.proposal_id, approval.approver_key_id, timestamp),
                )
            except sqlite3.IntegrityError as exc:
                if transition_scope is not None:
                    raise GovernanceError(
                        "validator identity has already approved another policy transition for this epoch"
                    ) from exc
                raise GovernanceError("approver identity has already voted on this proposal") from exc
            if approval.decision == "REJECT":
                conn.execute(
                    "UPDATE governance_proposals SET status='REJECTED' WHERE proposal_id=?",
                    (approval.proposal_id,),
                )
            self._audit(conn, "APPROVAL", {
                "proposal_id": approval.proposal_id, "approver_key_id": approval.approver_key_id,
                "approver_role": approval.approver_role, "decision": approval.decision,
                "accepted_at": timestamp, "policy_transition_scope": transition_scope,
            })

    def certificate(self, proposal_id: str, *, now: int | None = None) -> GovernanceCertificate:
        timestamp = int(time.time() * 1000) if now is None else now
        if type(timestamp) is not int or timestamp < 0:
            raise GovernanceError("now must be a non-negative UTC Unix millisecond timestamp")
        with sqlite3.connect(self.database_path) as conn:
            proposal, payload_hash, status = self._load_proposal(conn, proposal_id)
            if status == "REJECTED":
                raise GovernanceError("a recorded rejection vetoes certification")
            if status != "OPEN" or timestamp >= proposal.expires_at:
                raise GovernanceError("proposal is not open or has expired")
            rows = conn.execute(
                """
                SELECT a.approval_json,r.accepted_at
                FROM governance_approvals a
                LEFT JOIN governance_approval_receipts r
                  ON r.proposal_id=a.proposal_id AND r.approver_key_id=a.approver_key_id
                WHERE a.proposal_id=? ORDER BY a.approver_key_id
                """,
                (proposal_id,),
            ).fetchall()
        approvals = []
        for row in rows:
            if row[1] is None:
                raise GovernanceError("legacy approval has no trusted acceptance receipt")
            approval_data = json.loads(row[0])
            approval_data["accepted_at"] = row[1]
            approvals.append(approval_data)
        if any(a["decision"] == "REJECT" for a in approvals):
            raise GovernanceError("a recorded rejection vetoes certification")
        approvals = [a for a in approvals if a["decision"] == "APPROVE"]
        if len(approvals) < self.policy.threshold:
            raise GovernanceError("governance approval threshold has not been reached")
        key_ids = [a["approver_key_id"] for a in approvals]
        if len(set(key_ids)) != len(key_ids):
            raise GovernanceError("duplicate approver keys")
        identity_ids = []
        for approval in approvals:
            identity = self.registry.resolve(
                approval["approver_key_id"], at_time=approval["accepted_at"]
            )
            if identity is None or not identity.active:
                raise GovernanceError("approver key is not valid at approval time")
            identity_ids.append(identity.validator_id)
        if len(set(identity_ids)) != len(identity_ids):
            raise GovernanceError("duplicate validator identities")
        if not set(self.policy.required_roles).issubset({a["approver_role"] for a in approvals}):
            raise GovernanceError("required governance role coverage has not been reached")
        certificate_body = {
            "schema_version": 1, "proposal_id": proposal.proposal_id,
            "network_id": proposal.network_id, "governance_epoch": proposal.governance_epoch,
            "policy_hash": proposal.policy_hash, "action": proposal.action,
            "payload_hash": payload_hash, "approval_key_ids": sorted(key_ids),
            "approvals": sorted(approvals, key=lambda a: a["approver_key_id"]),
            "issued_at": timestamp, "expires_at": proposal.expires_at,
        }
        cert_hash = hashlib.sha256(CERTIFICATE_DOMAIN + _canonical(certificate_body)).hexdigest()
        with sqlite3.connect(self.database_path) as conn:
            conn.execute("UPDATE governance_proposals SET status='CERTIFIED' WHERE proposal_id=?", (proposal_id,))
            self._audit(conn, "CERTIFIED", certificate_body | {"certificate_hash": cert_hash})
        return GovernanceCertificate(
            proposal.proposal_id, proposal.network_id, proposal.governance_epoch,
            proposal.policy_hash, proposal.action, payload_hash,
            tuple(sorted(key_ids)), tuple(sorted(approvals, key=lambda a: a["approver_key_id"])),
            timestamp, proposal.expires_at, cert_hash,
        )

    def _verify_certificate_for_policy(
        self, certificate: GovernanceCertificate, policy: GovernancePolicy, *,
        action: str, payload: dict[str, Any], now: int,
    ) -> None:
        if not isinstance(certificate, GovernanceCertificate):
            raise GovernanceError("a GovernanceCertificate is required")
        if type(now) is not int or now < 0:
            raise GovernanceError("now must be a non-negative UTC Unix millisecond timestamp")
        if (
            certificate.network_id != policy.network_id
            or certificate.governance_epoch != policy.epoch
            or certificate.policy_hash != policy.policy_hash
            or certificate.action != action
            or certificate.payload_hash != _payload_hash(action, payload)
            or certificate.issued_at > now
            or now >= certificate.expires_at
            or certificate.expires_at <= certificate.issued_at
        ):
            raise GovernanceError("governance certificate does not authorize this exact action and payload")
        body = {
            "schema_version": 1, "proposal_id": certificate.proposal_id,
            "network_id": certificate.network_id, "governance_epoch": certificate.governance_epoch,
            "policy_hash": certificate.policy_hash, "action": certificate.action,
            "payload_hash": certificate.payload_hash,
            "approval_key_ids": list(certificate.approval_key_ids),
            "approvals": list(certificate.approvals),
            "issued_at": certificate.issued_at, "expires_at": certificate.expires_at,
        }
        if len(certificate.approvals) != len(certificate.approval_key_ids):
            raise GovernanceError("governance certificate approval evidence is incomplete")
        if tuple(sorted(a.get("approver_key_id") for a in certificate.approvals)) != certificate.approval_key_ids:
            raise GovernanceError("governance certificate approval identities do not match")
        if len(set(certificate.approval_key_ids)) != len(certificate.approval_key_ids):
            raise GovernanceError("governance certificate contains duplicate approvers")
        roles: set[str] = set()
        certificate_identity_ids: list[str] = []
        for approval in certificate.approvals:
            if (
                approval.get("proposal_id") != certificate.proposal_id
                or approval.get("network_id") != certificate.network_id
                or approval.get("governance_epoch") != certificate.governance_epoch
                or approval.get("policy_hash") != certificate.policy_hash
                or approval.get("payload_hash") != certificate.payload_hash
                or approval.get("decision") != "APPROVE"
                or approval.get("approver_role") not in policy.required_roles
                or approval.get("approver_key_id") not in policy.approver_key_ids
                or type(approval.get("accepted_at")) is not int
                or approval.get("signed_at") > approval.get("accepted_at")
                or approval.get("accepted_at") > certificate.issued_at
            ):
                raise GovernanceError("certificate contains approval evidence for another decision")
            identity = self.registry.resolve(
                approval["approver_key_id"], at_time=approval["accepted_at"]
            )
            if identity is None or not identity.active or approval["approver_role"] not in identity.roles:
                raise GovernanceError("certificate approver was not valid at acceptance time")
            signature = approval.get("signature")
            approval_body = {
                key: value for key, value in approval.items()
                if key not in {"signature", "accepted_at"}
            }
            _verify(identity.public_key, signature, APPROVAL_DOMAIN, approval_body)
            certificate_identity_ids.append(identity.validator_id)
            roles.add(approval["approver_role"])
        if len(set(certificate_identity_ids)) != len(certificate_identity_ids):
            raise GovernanceError("certificate repeats a validator identity")
        if len(certificate.approvals) < policy.threshold or not set(policy.required_roles).issubset(roles):
            raise GovernanceError("certificate does not meet threshold and role coverage")
        expected = hashlib.sha256(CERTIFICATE_DOMAIN + _canonical(body)).hexdigest()
        if expected != certificate.certificate_hash:
            raise GovernanceError("governance certificate hash is invalid")

    def verify_certificate(
        self, certificate: GovernanceCertificate, *, action: str,
        payload: dict[str, Any], now: int | None = None,
    ) -> None:
        timestamp = int(time.time() * 1000) if now is None else now
        self._verify_certificate_for_policy(
            certificate, self.policy, action=action, payload=payload, now=timestamp,
        )

    @staticmethod
    def _policy_from_snapshot(snapshot: dict[str, Any]) -> GovernancePolicy:
        required = {
            "schema_version", "network_id", "epoch", "genesis_key_id",
            "approver_key_ids", "threshold", "required_roles",
        }
        if not isinstance(snapshot, dict) or set(snapshot) != required or snapshot.get("schema_version") != 1:
            raise GovernanceError("governance policy history contains an invalid policy snapshot")
        if not isinstance(snapshot["approver_key_ids"], list) or not isinstance(snapshot["required_roles"], list):
            raise GovernanceError("governance policy history contains invalid policy collections")
        policy = GovernancePolicy.create(
            network_id=snapshot["network_id"], epoch=snapshot["epoch"],
            genesis_key_id=snapshot["genesis_key_id"],
            approver_key_ids=snapshot["approver_key_ids"],
            threshold=snapshot["threshold"], required_roles=snapshot["required_roles"],
        )
        if policy.snapshot() != snapshot:
            raise GovernanceError("governance policy history snapshot is not canonical")
        return policy

    def _verified_policy_history(self) -> list[dict[str, Any]]:
        # Read the active binding and complete append-only history from one
        # SQLite snapshot. Separate autocommit SELECTs can straddle another
        # process's atomic transition and compare an old policy projection
        # with a newly committed history (or vice versa).
        with sqlite3.connect(self.database_path) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("BEGIN")
            binding = conn.execute(
                "SELECT policy_hash,policy_json FROM governance_policy_binding WHERE singleton=1"
            ).fetchone()
            rows = conn.execute("""
                SELECT policy_hash,policy_json,genesis_key_id,genesis_signature,
                       previous_policy_hash,transition_certificate_json,effective_at
                FROM governance_policy_history ORDER BY rowid
            """).fetchall()
        if not rows:
            raise GovernanceError("governance policy history is empty")
        if binding is None:
            raise GovernanceError("governance policy binding is missing")
        verified: list[dict[str, Any]] = []
        for index, row in enumerate(rows):
            try:
                snapshot = json.loads(row["policy_json"])
            except (TypeError, ValueError) as exc:
                raise GovernanceError("governance policy history JSON is invalid") from exc
            if _canonical(snapshot).decode("utf-8") != row["policy_json"]:
                raise GovernanceError("governance policy history JSON is not canonical")
            policy = self._policy_from_snapshot(snapshot)
            if row["policy_hash"] != policy.policy_hash or row["genesis_key_id"] != policy.genesis_key_id:
                raise GovernanceError("governance policy history hash or genesis binding is invalid")
            raw_effective_at = row["effective_at"]
            if type(raw_effective_at) is not int or raw_effective_at < 0:
                raise GovernanceError("governance policy history effective timestamp is invalid")
            effective_at = raw_effective_at
            if effective_at == 0:
                registration_times = []
                for key_id in policy.approver_key_ids:
                    identity = self.registry.resolve(key_id)
                    if identity is None:
                        raise GovernanceError("legacy governance policy references an unknown approver")
                    registration_times.append(identity.registered_at)
                effective_at = max(registration_times, default=0)
            genesis_identity = self.registry.resolve(
                policy.genesis_key_id, at_time=effective_at,
            )
            if genesis_identity is None or not genesis_identity.active:
                raise GovernanceError("historical policy genesis key was not active at its effective time")
            _verify(
                genesis_identity.public_key, row["genesis_signature"],
                GENESIS_DOMAIN, policy.snapshot(),
            )
            self._validate_policy_membership(policy, effective_at)

            if index == 0:
                if row["previous_policy_hash"] is not None or row["transition_certificate_json"] is not None:
                    raise GovernanceError("genesis policy history row must not contain a transition")
            else:
                previous = verified[-1]
                if (
                    row["previous_policy_hash"] != previous["policy"].policy_hash
                    or policy.network_id != previous["policy"].network_id
                    or policy.epoch != previous["policy"].epoch + 1
                    or effective_at < previous["effective_at"]
                    or not isinstance(row["transition_certificate_json"], str)
                ):
                    raise GovernanceError("governance policy history chain is broken")
                try:
                    certificate_data = json.loads(row["transition_certificate_json"])
                    certificate = GovernanceCertificate.from_dict(certificate_data)
                except (TypeError, ValueError, KeyError) as exc:
                    raise GovernanceError("historical policy transition certificate is invalid") from exc
                if _canonical(certificate.to_dict()).decode("utf-8") != row["transition_certificate_json"]:
                    raise GovernanceError("historical policy transition certificate is not canonical")
                transition_payload = {
                    "previous_policy_hash": previous["policy"].policy_hash,
                    "new_policy_snapshot": policy.snapshot(),
                    "new_policy_hash": policy.policy_hash,
                    "new_genesis_signature": row["genesis_signature"],
                    "effective_at": effective_at,
                }
                self._verify_certificate_for_policy(
                    certificate, previous["policy"],
                    action="GOVERNANCE_POLICY_TRANSITION",
                    payload=transition_payload, now=effective_at,
                )
            verified.append({
                "policy": policy, "effective_at": effective_at,
                "previous_policy_hash": row["previous_policy_hash"],
            })
        latest = verified[-1]["policy"]
        if (
            rows[-1]["policy_hash"] != binding["policy_hash"]
            or rows[-1]["policy_json"] != binding["policy_json"]
            or latest.policy_hash != binding["policy_hash"]
        ):
            raise GovernanceError("governance policy binding and history are inconsistent")
        # The durable binding/history snapshot is authoritative. Refresh this
        # process-local projection so historical certificate checks cannot
        # race against a concurrent policy transition.
        self.policy = latest
        self._genesis_signature = rows[-1]["genesis_signature"]
        return verified

    def verify_historical_certificate(
        self, certificate: GovernanceCertificate, *, action: str,
        payload: dict[str, Any], now: int,
    ) -> None:
        """Verify a certificate against its historically authorized policy snapshot."""
        history = self._verified_policy_history()
        if not isinstance(certificate, GovernanceCertificate):
            raise GovernanceError("a GovernanceCertificate is required")
        for entry in history:
            policy = entry["policy"]
            if policy.policy_hash == certificate.policy_hash:
                if policy.network_id != self.policy.network_id:
                    raise GovernanceError("historical certificate belongs to another network")
                self._verify_certificate_for_policy(
                    certificate, policy, action=action, payload=payload, now=now,
                )
                return
        raise GovernanceError("certificate policy hash is absent from verified governance history")

    def verify_audit_chain(self) -> bool:
        with sqlite3.connect(self.database_path) as conn:
            rows = conn.execute(
                "SELECT event_json,previous_hash,event_hash FROM governance_audit ORDER BY event_id"
            ).fetchall()
        previous = "0" * 64
        for serialized, previous_hash, event_hash in rows:
            expected = hashlib.sha256(bytes.fromhex(previous) + serialized.encode("utf-8")).hexdigest()
            if previous_hash != previous or event_hash != expected:
                return False
            previous = event_hash
        return True

class GovernanceRuntime:
    """Fail-closed wiring for the local governance-protected mutation surfaces.

    This composes existing stores; it does not turn local SQLite state into a
    replicated authority or prove distributed consensus.
    """

    def __init__(
        self, *, registry: Any, authority: GovernanceAuthority,
        identity_directory: Any, membership_ledger: Any, vote_journal: Any,
        fencing_barrier: Any, dispatcher: Any, command_source: Any,
    ) -> None:
        self.registry = registry
        self.authority = authority
        self.identity_directory = identity_directory
        self.membership_ledger = membership_ledger
        self.vote_journal = vote_journal
        self.fencing_barrier = fencing_barrier
        self.dispatcher = dispatcher
        self.command_source = command_source
        self._active = False

    @property
    def active(self) -> bool:
        return self._active

    def activate(self) -> "GovernanceRuntime":
        if getattr(self.authority, "registry", None) is not self.registry:
            raise GovernanceError("governance authority is not bound to the supplied validator registry")
        for component, required_attr, authority_attr, label in (
            (self.registry, "_governance_required", "_governance_authority", "validator registry"),
            (self.identity_directory, "governance_required", "governance_authority", "identity directory"),
            (self.membership_ledger, "_governance_required", "_governance_authority", "membership ledger"),
            (self.vote_journal, "_governance_required", "_governance_authority", "vote journal"),
        ):
            if getattr(component, required_attr, False) and getattr(
                component, authority_attr, None
            ) is not self.authority:
                raise GovernanceError(f"{label} is already pinned to another governance authority")
        existing_barrier = getattr(self.membership_ledger, "_trusted_barrier", None)
        if existing_barrier is not None and existing_barrier is not self.fencing_barrier:
            raise GovernanceError("membership ledger already pins a different fencing barrier")
        existing_dispatcher = getattr(self.membership_ledger, "_trusted_dispatcher", None)
        if existing_dispatcher is not None and existing_dispatcher is not self.dispatcher:
            raise GovernanceError("membership ledger already pins a different fenced dispatcher")
        existing_command_source = getattr(self.membership_ledger, "_command_source", None)
        if existing_command_source is not None and existing_command_source is not self.command_source:
            raise GovernanceError("membership ledger already pins a different command source")
        if getattr(self.identity_directory, "validator_registry", None) not in (
            None, self.registry
        ):
            raise GovernanceError("identity directory is bound to a different validator registry")
        if not callable(getattr(self.identity_directory, "require_governance", None)):
            raise GovernanceError("identity directory does not support governance enforcement")
        if not callable(getattr(self.membership_ledger, "require_governance", None)):
            raise GovernanceError("membership ledger does not support governance enforcement")
        if not callable(getattr(self.membership_ledger, "set_fencing_barrier", None)):
            raise GovernanceError("membership ledger cannot pin a destination fencing barrier")
        if not callable(getattr(self.membership_ledger, "set_dispatcher", None)):
            raise GovernanceError("membership ledger cannot pin a fenced dispatcher")
        if not callable(getattr(self.membership_ledger, "set_command_source", None)):
            raise GovernanceError("membership ledger cannot pin a command journal source")
        if not callable(getattr(self.vote_journal, "require_governance", None)):
            raise GovernanceError("vote journal does not support governance enforcement")
        if not callable(getattr(self.fencing_barrier, "status", None)) or not callable(
            getattr(self.fencing_barrier, "is_ready", None)
        ):
            raise GovernanceError("a valid trusted fencing barrier is required")
        if not callable(getattr(self.dispatcher, "dispatch", None)) or not callable(
            getattr(self.dispatcher, "read_commands", None)
        ):
            raise GovernanceError("a read-back capable fenced dispatcher is required")
        if getattr(self.dispatcher, "group_id", None) != getattr(
            self.membership_ledger, "group_id", None
        ):
            raise GovernanceError("fenced dispatcher group does not match membership ledger group")
        source_group = getattr(self.command_source, "group_id", None)
        if source_group is not None and source_group != self.membership_ledger.group_id:
            raise GovernanceError("command journal source group does not match membership ledger group")
        if not callable(getattr(self.command_source, "commands", None)) and not callable(
            getattr(self.command_source, "read_commands", None)
        ):
            raise GovernanceError("a trusted command journal source is required")

        # Configure infrastructure dependencies before enabling the mutation gates.
        self.membership_ledger.set_fencing_barrier(self.fencing_barrier)
        self.membership_ledger.set_dispatcher(self.dispatcher)
        self.membership_ledger.set_command_source(self.command_source)
        self.vote_journal.require_governance(self.authority)
        self.membership_ledger.require_governance(self.authority)
        self.identity_directory.require_governance(self.authority, self.registry)
        self._active = True
        return self

    def assert_active(self) -> None:
        if not self._active:
            raise GovernanceError("governance runtime has not been activated")

GOVERNANCE_EVENT_DOMAIN = b"HexaHive:GovernanceEvent:v1\x00"
GOVERNANCE_EVENT_GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class GovernanceEvent:
    schema_version: int
    network_id: str
    sequence: int
    previous_hash: str
    action: str
    payload: dict[str, Any]
    policy_hash: str
    certificate: dict[str, Any]
    created_at: int
    event_hash: str

    def body(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "network_id": self.network_id,
            "sequence": self.sequence,
            "previous_hash": self.previous_hash,
            "action": self.action,
            "payload": self.payload,
            "policy_hash": self.policy_hash,
            "certificate": self.certificate,
            "created_at": self.created_at,
        }

    @classmethod
    def create(
        cls, *, network_id: str, sequence: int, previous_hash: str,
        action: str, payload: dict[str, Any], policy_hash: str,
        certificate: GovernanceCertificate, created_at: int,
    ) -> "GovernanceEvent":
        if not isinstance(network_id, str) or not network_id or len(network_id) > 128:
            raise GovernanceError("event network_id must contain 1..128 characters")
        if type(sequence) is not int or sequence < 1:
            raise GovernanceError("event sequence must be a positive integer")
        if not isinstance(previous_hash, str) or len(previous_hash) != 64:
            raise GovernanceError("event previous_hash must be a 64-character hash")
        if not isinstance(action, str) or not action or len(action) > 128:
            raise GovernanceError("event action must contain 1..128 characters")
        if not isinstance(payload, dict):
            raise GovernanceError("event payload must be an object")
        if not isinstance(policy_hash, str) or len(policy_hash) != 64:
            raise GovernanceError("event policy_hash must be a 64-character hash")
        if not isinstance(certificate, GovernanceCertificate):
            raise GovernanceError("event certificate must be a GovernanceCertificate")
        if type(created_at) is not int or created_at < 0:
            raise GovernanceError("event created_at must be a non-negative UTC Unix millisecond timestamp")
        try:
            bytes.fromhex(previous_hash)
            bytes.fromhex(policy_hash)
        except ValueError as exc:
            raise GovernanceError("event hashes must be hexadecimal") from exc
        unsigned = cls(
            1, network_id, sequence, previous_hash, action, payload,
            policy_hash, certificate.to_dict(), created_at, "",
        )
        event_hash = hashlib.sha256(
            GOVERNANCE_EVENT_DOMAIN + _canonical(unsigned.body())
        ).hexdigest()
        return cls(**{**unsigned.__dict__, "event_hash": event_hash})

    def verify_integrity(self) -> bool:
        if (
            type(self.schema_version) is not int or self.schema_version != 1
            or not isinstance(self.network_id, str) or not 1 <= len(self.network_id) <= 128
            or type(self.sequence) is not int or self.sequence < 1
            or not isinstance(self.action, str) or not 1 <= len(self.action) <= 128
            or type(self.created_at) is not int or self.created_at < 0
            or not isinstance(self.payload, dict)
            or not isinstance(self.certificate, dict)
            or not isinstance(self.previous_hash, str) or len(self.previous_hash) != 64
            or not isinstance(self.policy_hash, str) or len(self.policy_hash) != 64
            or not isinstance(self.event_hash, str) or len(self.event_hash) != 64
        ):
            return False
        try:
            bytes.fromhex(self.previous_hash)
            bytes.fromhex(self.policy_hash)
            bytes.fromhex(self.event_hash)
        except ValueError:
            return False
        expected = hashlib.sha256(
            GOVERNANCE_EVENT_DOMAIN + _canonical(self.body())
        ).hexdigest()
        return expected == self.event_hash

    def to_dict(self) -> dict[str, Any]:
        return {**self.body(), "event_hash": self.event_hash}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "GovernanceEvent":
        required = {
            "schema_version", "network_id", "sequence", "previous_hash",
            "action", "payload", "policy_hash", "certificate", "created_at",
            "event_hash",
        }
        if not isinstance(data, dict) or set(data) != required:
            raise GovernanceError("governance event fields do not match schema version 1")
        event = cls(
            data["schema_version"], data["network_id"], data["sequence"],
            data["previous_hash"], data["action"], data["payload"],
            data["policy_hash"], data["certificate"], data["created_at"],
            data["event_hash"],
        )
        if not event.verify_integrity():
            raise GovernanceError("governance event hash or schema is invalid")
        return event


class GovernanceEventLog:
    """Append-only, hash-linked local replica of governance-certified events.

    Each instance is an independent local log. Replication requires peers to
    exchange events and verify them against the authenticated policy history.
    This class does not provide global ordering or distributed consensus.
    """

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        if db_path != ":memory:":
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(db_path, timeout=10) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS governance_events (
                    event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    network_id TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    event_hash TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    created_at INTEGER NOT NULL,
                    UNIQUE(network_id, sequence),
                    UNIQUE(network_id, event_hash)
                )
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_events_no_update
                BEFORE UPDATE ON governance_events
                BEGIN SELECT RAISE(ABORT, 'governance events are append-only'); END
            """)
            conn.execute("""
                CREATE TRIGGER IF NOT EXISTS governance_events_no_delete
                BEFORE DELETE ON governance_events
                BEGIN SELECT RAISE(ABORT, 'governance events are append-only'); END
            """)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    def append(self, event: GovernanceEvent, authority: GovernanceAuthority) -> int:
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("governance event integrity check failed")
        if event.network_id != authority.policy.network_id:
            raise GovernanceError("governance event belongs to another network")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("governance event and certificate bindings or validity window do not match")
        authority.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )
        serialized = _canonical(event.to_dict()).decode("utf-8")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute("""
                SELECT event_id,event_hash,event_json FROM governance_events
                WHERE network_id=? AND sequence=?
            """, (event.network_id, event.sequence)).fetchone()
            if existing is not None:
                if existing["event_hash"] == event.event_hash and existing["event_json"] == serialized:
                    return existing["event_id"]
                raise GovernanceError("conflicting governance event already occupies this sequence")
            latest = conn.execute("""
                SELECT sequence,event_hash FROM governance_events
                WHERE network_id=? ORDER BY sequence DESC LIMIT 1
            """, (event.network_id,)).fetchone()
            expected_sequence = 1 if latest is None else latest["sequence"] + 1
            expected_previous = (
                GOVERNANCE_EVENT_GENESIS_HASH if latest is None else latest["event_hash"]
            )
            if event.sequence != expected_sequence:
                raise GovernanceError("governance event sequence is missing or out of order")
            if event.previous_hash != expected_previous:
                raise GovernanceError("governance event previous_hash does not match local chain head")
            cursor = conn.execute("""
                INSERT INTO governance_events
                    (network_id,sequence,event_hash,previous_hash,event_json,created_at)
                VALUES(?,?,?,?,?,?)
            """, (
                event.network_id, event.sequence, event.event_hash,
                event.previous_hash, serialized, event.created_at,
            ))
            return int(cursor.lastrowid)

    def events(
        self, network_id: str, *, after_sequence: int = 0, limit: int = 1000,
    ) -> list[GovernanceEvent]:
        if not isinstance(network_id, str) or not network_id:
            raise GovernanceError("network_id is required")
        if type(after_sequence) is not int or after_sequence < 0:
            raise GovernanceError("after_sequence must be a non-negative integer")
        if type(limit) is not int or not 1 <= limit <= 10000:
            raise GovernanceError("limit must be between 1 and 10000")
        with self._connect() as conn:
            rows = conn.execute("""
                SELECT event_json FROM governance_events
                WHERE network_id=? AND sequence>?
                ORDER BY sequence LIMIT ?
            """, (network_id, after_sequence, limit)).fetchall()
        return [GovernanceEvent.from_dict(json.loads(row["event_json"])) for row in rows]

    def head(self, network_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("""
                SELECT sequence,event_hash FROM governance_events
                WHERE network_id=? ORDER BY sequence DESC LIMIT 1
            """, (network_id,)).fetchone()
        if row is None:
            return {"sequence": 0, "event_hash": GOVERNANCE_EVENT_GENESIS_HASH}
        return {"sequence": row["sequence"], "event_hash": row["event_hash"]}

    def head_at(self, network_id: str, sequence: int) -> dict[str, Any]:
        """Return the exact hash-chain head at a sequence, including genesis."""
        if not isinstance(network_id, str) or not network_id:
            raise GovernanceError("network_id is required")
        if type(sequence) is not int or sequence < 0:
            raise GovernanceError("sequence must be a non-negative integer")
        if sequence == 0:
            return {"sequence": 0, "event_hash": GOVERNANCE_EVENT_GENESIS_HASH}
        with self._connect() as conn:
            row = conn.execute("""
                SELECT event_hash FROM governance_events
                WHERE network_id=? AND sequence=?
            """, (network_id, sequence)).fetchone()
        if row is None:
            raise GovernanceError("requested sequence is not present in the local governance log")
        return {"sequence": sequence, "event_hash": row["event_hash"]}

    def verify_chain(self, network_id: str) -> bool:
        expected_previous = GOVERNANCE_EVENT_GENESIS_HASH
        expected_sequence = 1
        after_sequence = 0
        while True:
            batch = self.events(network_id, after_sequence=after_sequence, limit=10000)
            if not batch:
                return True
            for event in batch:
                if (
                    event.sequence != expected_sequence
                    or event.previous_hash != expected_previous
                    or not event.verify_integrity()
                ):
                    return False
                expected_previous = event.event_hash
                expected_sequence += 1
                after_sequence = event.sequence
            if len(batch) < 10000:
                return True


