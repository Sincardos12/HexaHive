"""Signed validation-vote evidence primitives; this module does not implement consensus."""
from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

VOTE_DOMAIN_V1 = b"HexaHive:ValidationVote:v1\x00"
VOTE_DOMAIN_V2 = b"HexaHive:ValidationVote:v2\x00"
VOTE_DOMAIN = VOTE_DOMAIN_V1
_B64URL_64 = re.compile(r"^[A-Za-z0-9_-]{86}$")
_HEX_64 = re.compile(r"^[0-9a-f]{64}$")


class VoteError(ValueError):
    """A validation vote is malformed or its signature is invalid."""


@dataclass(frozen=True)
class ValidatorIdentity:
    validator_id: str
    public_key: Ed25519PublicKey
    roles: frozenset[str]
    active: bool = True


class ValidatorRegistry:
    """Explicit local admission list; registration is a trusted administrative action."""

    ALLOWED_ROLES = frozenset({"validator", "guardian", "coordinator", "assessor"})

    def __init__(self) -> None:
        self._validators: dict[str, ValidatorIdentity] = {}

    @staticmethod
    def key_id(public_key: Ed25519PublicKey) -> str:
        raw = public_key.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        return hashlib.sha256(b"HexaHive:ValidatorKey:v1\x00" + raw).hexdigest()

    def register(
        self,
        validator_id: str,
        public_key: Ed25519PublicKey,
        *,
        roles: set[str] | frozenset[str] = frozenset({"validator"}),
    ) -> str:
        if not isinstance(validator_id, str) or not validator_id or len(validator_id) > 128:
            raise ValueError("validator_id must contain 1..128 characters")
        if not isinstance(public_key, Ed25519PublicKey):
            raise TypeError("public_key must be an Ed25519 public key")
        if not isinstance(roles, (set, frozenset)) or not roles:
            raise ValueError("roles must be a non-empty set of allowed roles")
        if any(not isinstance(role, str) for role in roles) or not roles.issubset(self.ALLOWED_ROLES):
            raise ValueError("roles must be a non-empty subset of allowed roles")
        key_id = self.key_id(public_key)
        existing = self._validators.get(key_id)
        if existing and existing.validator_id != validator_id:
            raise ValueError("Key is already registered to another validator identity")
        self._validators[key_id] = ValidatorIdentity(
            validator_id, public_key, frozenset(roles), True
        )
        return key_id

    def revoke(self, key_id: str) -> bool:
        identity = self._validators.get(key_id)
        if identity is None:
            return False
        self._validators[key_id] = ValidatorIdentity(
            identity.validator_id, identity.public_key, identity.roles, False
        )
        return True

    def resolve(self, key_id: str) -> ValidatorIdentity | None:
        return self._validators.get(key_id)


def _vote_body(vote: dict[str, Any]) -> bytes:
    try:
        version = vote.get("schema_version")
        if version == 1:
            domain = VOTE_DOMAIN_V1
        elif version == 2:
            domain = VOTE_DOMAIN_V2
        else:
            raise VoteError("Unsupported vote schema version")
        return domain + rfc8785.dumps(
            {key: value for key, value in vote.items() if key != "signature"}
        )
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise VoteError("Vote cannot be canonically serialized") from exc


def sign_vote(
    private_key: Ed25519PrivateKey,
    *,
    network_id: str,
    transaction_id: str,
    payload_hash: str,
    round_id: str,
    validator_key_id: str,
    decision: str,
    reason_codes: list[str],
    state_version: str,
    issued_at: int,
    epoch: int | None = None,
    policy_hash: str | None = None,
) -> dict[str, Any]:
    """Create a legacy v1 vote or a policy-bound v2 vote."""
    if (epoch is None) != (policy_hash is None):
        raise ValueError("epoch and policy_hash must be supplied together")
    schema_version = 2 if epoch is not None else 1
    vote: dict[str, Any] = {
        "schema_version": schema_version,
        "network_id": network_id,
        "transaction_id": transaction_id,
        "payload_hash": payload_hash,
        "round_id": round_id,
        "validator_key_id": validator_key_id,
        "decision": decision,
        "reason_codes": reason_codes,
        "state_version": state_version,
        "issued_at": issued_at,
        "signature": "",
    }
    if schema_version == 2:
        vote["epoch"] = epoch
        vote["policy_hash"] = policy_hash
    vote["signature"] = base64.urlsafe_b64encode(
        private_key.sign(_vote_body(vote))
    ).decode("ascii").rstrip("=")
    return vote


def verify_vote(
    vote: dict[str, Any],
    registry: ValidatorRegistry,
    *,
    expected_network_id: str,
    expected_epoch: int | None = None,
    expected_policy_hash: str | None = None,
) -> ValidatorIdentity:
    if (expected_epoch is None) != (expected_policy_hash is None):
        raise ValueError("expected_epoch and expected_policy_hash must be supplied together")
    base_fields = {
        "schema_version", "network_id", "transaction_id", "payload_hash",
        "round_id", "validator_key_id", "decision", "reason_codes",
        "state_version", "issued_at", "signature",
    }
    version = vote.get("schema_version") if isinstance(vote, dict) else None
    if type(version) is not int or version not in {1, 2}:
        raise VoteError("Unsupported vote schema version")
    required = base_fields if version == 1 else base_fields | {"epoch", "policy_hash"}
    if set(vote) != required:
        raise VoteError(f"Vote fields do not match schema version {version}")
    if version == 1 and expected_epoch is not None:
        raise VoteError("Legacy vote schema 1 is not accepted for policy-bound validation")
    if version == 2:
        if type(vote["epoch"]) is not int or vote["epoch"] < 0:
            raise VoteError("Invalid vote epoch")
        if not isinstance(vote["policy_hash"], str) or not _HEX_64.fullmatch(vote["policy_hash"]):
            raise VoteError("Invalid policy hash")
        if expected_epoch is not None and vote["epoch"] != expected_epoch:
            raise VoteError("Vote belongs to a different policy epoch")
        if expected_policy_hash is not None and vote["policy_hash"] != expected_policy_hash:
            raise VoteError("Vote is bound to a different round policy")
    if vote["network_id"] != expected_network_id:
        raise VoteError("Vote targets a different network")
    for field in ("transaction_id", "round_id", "state_version"):
        if not isinstance(vote[field], str) or not vote[field] or len(vote[field]) > 128:
            raise VoteError(f"Invalid {field}")
    if not isinstance(vote["payload_hash"], str) or not _HEX_64.fullmatch(vote["payload_hash"]):
        raise VoteError("Invalid payload hash")
    if not isinstance(vote["validator_key_id"], str) or not _HEX_64.fullmatch(vote["validator_key_id"]):
        raise VoteError("Invalid validator key identifier")
    if not isinstance(vote["decision"], str) or vote["decision"] not in {"ACCEPT", "REJECT", "ABSTAIN"}:
        raise VoteError("Invalid vote decision")
    if not isinstance(vote["reason_codes"], list) or any(
        not isinstance(item, str) or not item or len(item) > 64
        for item in vote["reason_codes"]
    ):
        raise VoteError("Invalid reason codes")
    if type(vote["issued_at"]) is not int or vote["issued_at"] < 0:
        raise VoteError("Invalid vote timestamp")
    signature_text = vote["signature"]
    if not isinstance(signature_text, str) or not _B64URL_64.fullmatch(signature_text):
        raise VoteError("Invalid signature encoding")
    try:
        signature = base64.urlsafe_b64decode(
            signature_text + "=" * (-len(signature_text) % 4)
        )
    except (ValueError, base64.binascii.Error) as exc:
        raise VoteError("Invalid signature encoding") from exc
    if base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=") != signature_text:
        raise VoteError("Non-canonical signature encoding")

    identity = registry.resolve(vote["validator_key_id"])
    if identity is None:
        raise VoteError("Unknown validator key")
    if not identity.active:
        raise VoteError("Validator key has been revoked")
    if "validator" not in identity.roles:
        raise VoteError("Validator identity lacks validator role")
    try:
        identity.public_key.verify(signature, _vote_body(vote))
    except InvalidSignature as exc:
        raise VoteError("Invalid vote signature") from exc
    return identity
