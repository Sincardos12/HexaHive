"""Governance-certified handlers for local registry projections.

These handlers provide durable, idempotent local application against the
authenticated governance policy history. They do not provide distributed consensus.
"""
from __future__ import annotations

import base64
import binascii
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from hexahive.governance import (
    GovernanceAuthority,
    GovernanceCertificate,
    GovernanceError,
    GovernanceEvent,
)
from hexahive.validation import ValidatorRegistry
from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.rounds import RoundPolicy
from hexahive.vote_journal import VoteJournal
from hexahive.membership import MembershipLedger


def validator_register_handler(
    registry: ValidatorRegistry, authority: GovernanceAuthority,
) -> Callable[[GovernanceEvent, GovernanceExecutionContext], None]:
    """Create a fail-closed VALIDATOR_REGISTER inbox handler."""
    if not isinstance(registry, ValidatorRegistry):
        raise TypeError("registry must be a ValidatorRegistry")
    if not isinstance(authority, GovernanceAuthority):
        raise TypeError("authority must be a GovernanceAuthority")
    if authority.registry is not registry:
        raise ValueError("governance authority must use the supplied validator registry")

    def apply(event: GovernanceEvent, context: GovernanceExecutionContext) -> None:
        if not isinstance(context, GovernanceExecutionContext):
            raise GovernanceError("validator handler requires a governance execution context")
        if (
            context.network_id != event.network_id
            or context.event_hash != event.event_hash
            or context.action != event.action
        ):
            raise GovernanceError("validator handler execution context does not match the event")
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("validator registration event integrity is invalid")
        if event.action != "VALIDATOR_REGISTER":
            raise GovernanceError("validator register handler received another action")
        if event.network_id != authority.policy.network_id:
            raise GovernanceError("validator registration event belongs to another network")
        required = {
            "validator_id", "key_id", "public_key_b64", "roles",
            "effective_at", "registration_version",
        }
        if set(event.payload) != required:
            raise GovernanceError("validator registration payload fields do not match the schema")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("validator registration event is outside its certificate binding or validity window")
        authority.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )

        encoded_key = event.payload["public_key_b64"]
        if not isinstance(encoded_key, str):
            raise GovernanceError("validator public key must use canonical Base64")
        try:
            raw_key = base64.b64decode(encoded_key, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise GovernanceError("validator public key Base64 is invalid") from exc
        if len(raw_key) != 32 or base64.b64encode(raw_key).decode("ascii") != encoded_key:
            raise GovernanceError("validator public key must be canonical 32-byte Ed25519 Base64")
        public_key = Ed25519PublicKey.from_public_bytes(raw_key)

        roles = event.payload["roles"]
        if (
            not isinstance(roles, list)
            or not roles
            or any(not isinstance(role, str) for role in roles)
            or roles != sorted(set(roles))
        ):
            raise GovernanceError("validator roles must be a sorted unique list")
        effective_at = event.payload["effective_at"]
        registration_version = event.payload["registration_version"]
        if type(effective_at) is not int or effective_at < 0:
            raise GovernanceError("validator effective_at must be a non-negative UTC Unix millisecond timestamp")
        if type(registration_version) is not int or registration_version < 1:
            raise GovernanceError("validator registration_version must be a positive integer")

        expected_payload = registry.registration_governance_payload(
            event.payload["validator_id"], public_key, set(roles),
            effective_at, registration_version,
        )
        if expected_payload != event.payload:
            raise GovernanceError("validator registration payload does not match the canonical public key and identity")

        registry.register(
            event.payload["validator_id"], public_key, roles=set(roles),
            effective_at=effective_at, governance_certificate=certificate,
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_execution_context=context,
            governance_registration_version=registration_version,
        )

    return apply



def validator_revoke_handler(
    registry: ValidatorRegistry, authority: GovernanceAuthority,
) -> Callable[[GovernanceEvent, GovernanceExecutionContext], None]:
    """Create a fail-closed VALIDATOR_REVOKE inbox handler."""
    if not isinstance(registry, ValidatorRegistry):
        raise TypeError("registry must be a ValidatorRegistry")
    if not isinstance(authority, GovernanceAuthority):
        raise TypeError("authority must be a GovernanceAuthority")
    if authority.registry is not registry:
        raise ValueError("governance authority must use the supplied validator registry")

    def apply(event: GovernanceEvent, context: GovernanceExecutionContext) -> None:
        if not isinstance(context, GovernanceExecutionContext):
            raise GovernanceError("validator handler requires a governance execution context")
        if (
            context.network_id != event.network_id
            or context.event_hash != event.event_hash
            or context.action != event.action
        ):
            raise GovernanceError("validator handler execution context does not match the event")
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("validator revocation event integrity is invalid")
        if event.action != "VALIDATOR_REVOKE":
            raise GovernanceError("validator revoke handler received another action")
        if event.network_id != authority.policy.network_id:
            raise GovernanceError("validator revocation event belongs to another network")
        required = {"key_id", "validator_id", "effective_at", "registration_version"}
        if set(event.payload) != required:
            raise GovernanceError("validator revocation payload fields do not match the schema")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("validator revocation event is outside its certificate binding or validity window")
        authority.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )

        key_id = event.payload["key_id"]
        if (
            not isinstance(key_id, str) or len(key_id) != 64
            or any(character not in "0123456789abcdef" for character in key_id)
        ):
            raise GovernanceError("validator revocation key_id must be a lowercase SHA-256 hash")
        identity = registry.resolve(key_id)
        if identity is None:
            raise GovernanceError("validator revocation target identity is not registered")
        effective_at = event.payload["effective_at"]
        registration_version = event.payload["registration_version"]
        if type(effective_at) is not int or effective_at < identity.registered_at:
            raise GovernanceError("validator revocation effective_at precedes registration")
        if type(registration_version) is not int or registration_version != identity.registration_version:
            raise GovernanceError("validator revocation registration version does not match the target")
        expected_payload = {
            "key_id": key_id, "validator_id": identity.validator_id,
            "effective_at": effective_at,
            "registration_version": identity.registration_version,
        }
        if event.payload != expected_payload:
            raise GovernanceError("validator revocation payload does not match the registered identity")

        registry.revoke(
            key_id, effective_at=effective_at, governance_certificate=certificate,
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_execution_context=context,
        )

    return apply


def validator_rotate_handler(
    registry: ValidatorRegistry, authority: GovernanceAuthority,
) -> Callable[[GovernanceEvent, GovernanceExecutionContext], None]:
    """Create a fail-closed VALIDATOR_ROTATE inbox handler."""
    if not isinstance(registry, ValidatorRegistry):
        raise TypeError("registry must be a ValidatorRegistry")
    if not isinstance(authority, GovernanceAuthority):
        raise TypeError("authority must be a GovernanceAuthority")
    if authority.registry is not registry:
        raise ValueError("governance authority must use the supplied validator registry")

    def apply(event: GovernanceEvent, context: GovernanceExecutionContext) -> None:
        if not isinstance(context, GovernanceExecutionContext):
            raise GovernanceError("validator handler requires a governance execution context")
        if (
            context.network_id != event.network_id
            or context.event_hash != event.event_hash
            or context.action != event.action
        ):
            raise GovernanceError("validator handler execution context does not match the event")
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("validator rotation event integrity is invalid")
        if event.action != "VALIDATOR_ROTATE":
            raise GovernanceError("validator rotate handler received another action")
        if event.network_id != authority.policy.network_id:
            raise GovernanceError("validator rotation event belongs to another network")
        required = {
            "validator_id", "old_key_id", "new_key_id", "new_public_key_b64",
            "roles", "effective_at", "old_registration_version",
            "new_registration_version",
        }
        if set(event.payload) != required:
            raise GovernanceError("validator rotation payload fields do not match the schema")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("validator rotation event is outside its certificate binding or validity window")
        authority.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )

        old_key_id = event.payload["old_key_id"]
        if (
            not isinstance(old_key_id, str) or len(old_key_id) != 64
            or any(character not in "0123456789abcdef" for character in old_key_id)
        ):
            raise GovernanceError("old validator key ID must be a lowercase SHA-256 hash")
        old_identity = registry.resolve(old_key_id)
        if old_identity is None:
            raise GovernanceError("old validator key is not registered")
        encoded_key = event.payload["new_public_key_b64"]
        if not isinstance(encoded_key, str):
            raise GovernanceError("replacement public key must use canonical Base64")
        try:
            raw_key = base64.b64decode(encoded_key, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise GovernanceError("replacement public key Base64 is invalid") from exc
        if len(raw_key) != 32 or base64.b64encode(raw_key).decode("ascii") != encoded_key:
            raise GovernanceError("replacement public key must be canonical 32-byte Ed25519 Base64")
        new_public_key = Ed25519PublicKey.from_public_bytes(raw_key)

        roles = event.payload["roles"]
        if (
            not isinstance(roles, list)
            or not roles
            or any(not isinstance(role, str) for role in roles)
            or roles != sorted(set(roles))
        ):
            raise GovernanceError("validator rotation roles must be a sorted unique list")
        effective_at = event.payload["effective_at"]
        old_version = event.payload["old_registration_version"]
        new_version = event.payload["new_registration_version"]
        if type(effective_at) is not int or effective_at < old_identity.registered_at:
            raise GovernanceError("validator rotation effective_at precedes old-key registration")
        if type(old_version) is not int or old_version != old_identity.registration_version:
            raise GovernanceError("old validator registration version does not match the target key")
        if type(new_version) is not int or new_version < 1:
            raise GovernanceError("new validator registration version must be positive")

        expected_payload = registry.rotation_governance_payload(
            old_identity.validator_id, old_key_id, old_version,
            new_public_key, set(roles), effective_at, new_version,
        )
        if expected_payload != event.payload:
            raise GovernanceError("validator rotation payload does not match the canonical replacement key and identity")

        registry.rotate(
            old_key_id, new_public_key, roles=set(roles), effective_at=effective_at,
            governance_certificate=certificate,
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_execution_context=context,
            governance_new_registration_version=new_version,
        )

    return apply


def validator_role_change_handler(
    registry: ValidatorRegistry, authority: GovernanceAuthority,
) -> Callable[[GovernanceEvent, GovernanceExecutionContext], None]:
    """Create a fail-closed VALIDATOR_ROLE_CHANGE inbox handler."""
    if not isinstance(registry, ValidatorRegistry):
        raise TypeError("registry must be a ValidatorRegistry")
    if not isinstance(authority, GovernanceAuthority):
        raise TypeError("authority must be a GovernanceAuthority")
    if authority.registry is not registry:
        raise ValueError("governance authority must use the supplied validator registry")

    def apply(event: GovernanceEvent, context: GovernanceExecutionContext) -> None:
        if not isinstance(context, GovernanceExecutionContext):
            raise GovernanceError("validator handler requires a governance execution context")
        if (
            context.network_id != event.network_id
            or context.event_hash != event.event_hash
            or context.action != event.action
        ):
            raise GovernanceError("validator handler execution context does not match the event")
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("validator role-change event integrity is invalid")
        if event.action != "VALIDATOR_ROLE_CHANGE":
            raise GovernanceError("validator role-change handler received another action")
        if event.network_id != authority.policy.network_id:
            raise GovernanceError("validator role-change event belongs to another network")
        required = {"validator_id", "key_id", "roles", "effective_at", "registration_version"}
        if set(event.payload) != required:
            raise GovernanceError("validator role-change payload fields do not match the schema")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("validator role-change event is outside its certificate binding or validity window")
        authority.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )

        key_id = event.payload["key_id"]
        if (
            not isinstance(key_id, str) or len(key_id) != 64
            or any(character not in "0123456789abcdef" for character in key_id)
        ):
            raise GovernanceError("validator role-change key ID must be a lowercase SHA-256 hash")
        identity = registry.resolve(key_id)
        if identity is None:
            raise GovernanceError("validator role-change target is not registered")
        roles = event.payload["roles"]
        if (
            not isinstance(roles, list)
            or not roles
            or any(not isinstance(role, str) for role in roles)
            or roles != sorted(set(roles))
        ):
            raise GovernanceError("validator role-change roles must be a sorted unique list")
        effective_at = event.payload["effective_at"]
        registration_version = event.payload["registration_version"]
        if type(effective_at) is not int or effective_at < identity.registered_at:
            raise GovernanceError("validator role-change effective_at precedes key registration")
        if type(registration_version) is not int or registration_version != identity.registration_version:
            raise GovernanceError("validator role-change registration version does not match the target")
        expected_payload = registry.role_change_governance_payload(
            identity.validator_id, key_id, set(roles), effective_at,
            registration_version,
        )
        if expected_payload != event.payload:
            raise GovernanceError("validator role-change payload does not match the registered identity")

        registry.change_roles(
            key_id, set(roles), effective_at=effective_at,
            governance_certificate=certificate,
            governance_event_hash=event.event_hash,
            governance_verification_time=event.created_at,
            governance_execution_context=context,
        )

    return apply


def governance_policy_transition_handler(
    authority: GovernanceAuthority,
) -> Callable[[GovernanceEvent], None]:
    """Create the authenticated, durable policy transition inbox handler."""
    if not isinstance(authority, GovernanceAuthority):
        raise TypeError("authority must be a GovernanceAuthority")

    def apply(event: GovernanceEvent) -> None:
        authority.apply_policy_transition_event(event)

    return apply


def round_policy_bind_handler(
    journal: VoteJournal, authority: GovernanceAuthority,
) -> Callable[[GovernanceEvent], None]:
    """Create a fail-closed ROUND_POLICY_BIND handler for an immutable vote journal."""
    if not isinstance(journal, VoteJournal):
        raise TypeError("journal must be a VoteJournal")
    if not isinstance(authority, GovernanceAuthority):
        raise TypeError("authority must be a GovernanceAuthority")
    journal.require_governance(authority)

    def apply(event: GovernanceEvent) -> None:
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("round policy bind event integrity is invalid")
        if event.action != "ROUND_POLICY_BIND":
            raise GovernanceError("round policy bind handler received another action")
        if event.network_id != authority.policy.network_id:
            raise GovernanceError("round policy bind event belongs to another network")
        required = {"network_id", "round_id", "epoch", "policy_hash", "policy_snapshot"}
        if set(event.payload) != required:
            raise GovernanceError("round policy bind payload fields do not match the schema")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("round policy bind event is outside its certificate binding or validity window")
        authority.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )

        snapshot = event.payload["policy_snapshot"]
        expected_snapshot_fields = {
            "schema_version", "network_id", "round_id", "epoch",
            "eligible_validator_keys", "quorum",
        }
        if not isinstance(snapshot, dict) or set(snapshot) != expected_snapshot_fields:
            raise GovernanceError("round policy snapshot fields do not match the schema")
        if (
            snapshot["schema_version"] != 1
            or not isinstance(snapshot["eligible_validator_keys"], list)
            or snapshot["eligible_validator_keys"] != sorted(set(snapshot["eligible_validator_keys"]))
        ):
            raise GovernanceError("round policy snapshot is not canonical")
        try:
            policy = RoundPolicy(
                network_id=snapshot["network_id"],
                round_id=snapshot["round_id"],
                eligible_validator_keys=frozenset(snapshot["eligible_validator_keys"]),
                quorum=snapshot["quorum"], epoch=snapshot["epoch"],
            )
        except (TypeError, ValueError) as exc:
            raise GovernanceError("round policy snapshot is invalid") from exc
        expected_payload = {
            "network_id": policy.network_id, "round_id": policy.round_id,
            "epoch": policy.epoch, "policy_hash": policy.policy_hash,
            "policy_snapshot": policy.snapshot(),
        }
        if policy.snapshot() != snapshot or expected_payload != event.payload:
            raise GovernanceError("round policy event does not match the canonical round policy")
        journal.bind_round_policy(
            policy, governance_certificate=certificate,
            governance_event_hash=event.event_hash,
            governance_event_time=event.created_at,
        )

    return apply


def membership_change_handler(
    ledger: MembershipLedger, authority: GovernanceAuthority,
) -> Callable[[GovernanceEvent], None]:
    """Create a fail-closed MEMBERSHIP_CHANGE proposal handler."""
    if not isinstance(ledger, MembershipLedger):
        raise TypeError("ledger must be a MembershipLedger")
    if not isinstance(authority, GovernanceAuthority):
        raise TypeError("authority must be a GovernanceAuthority")
    ledger.require_governance(authority)

    def apply(event: GovernanceEvent) -> None:
        if not isinstance(event, GovernanceEvent) or not event.verify_integrity():
            raise GovernanceError("membership change event integrity is invalid")
        if event.action != "MEMBERSHIP_CHANGE":
            raise GovernanceError("membership change handler received another action")
        if event.network_id != authority.policy.network_id:
            raise GovernanceError("membership change event belongs to another network")
        required = {
            "group_id", "revision_id", "coordinator_epoch",
            "active_destinations", "fencing_destinations", "actor", "reason",
        }
        if set(event.payload) != required:
            raise GovernanceError("membership change payload fields do not match the schema")
        if event.payload["group_id"] != ledger.group_id:
            raise GovernanceError("membership change group does not match the ledger")
        certificate = GovernanceCertificate.from_dict(event.certificate)
        if (
            certificate.network_id != event.network_id
            or certificate.policy_hash != event.policy_hash
            or certificate.action != event.action
            or event.created_at < certificate.issued_at
            or event.created_at >= certificate.expires_at
        ):
            raise GovernanceError("membership change event is outside its certificate binding or validity window")
        authority.verify_historical_certificate(
            certificate, action=event.action, payload=event.payload,
            now=event.created_at,
        )

        active = event.payload["active_destinations"]
        fencing = event.payload["fencing_destinations"]
        if (
            not isinstance(active, list) or not isinstance(fencing, list)
            or any(not isinstance(item, str) or not item for item in active + fencing)
            or active != sorted(set(active)) or fencing != sorted(set(fencing))
        ):
            raise GovernanceError("membership destination sets must be sorted unique string lists")
        if (
            type(event.payload["coordinator_epoch"]) is not int
            or event.payload["coordinator_epoch"] < 1
            or not isinstance(event.payload["revision_id"], str)
            or not event.payload["revision_id"].strip()
            or not isinstance(event.payload["actor"], str)
            or not event.payload["actor"].strip()
            or not isinstance(event.payload["reason"], str)
            or not event.payload["reason"].strip()
        ):
            raise GovernanceError("membership change metadata is invalid")
        if not active or not set(active).issubset(fencing):
            raise GovernanceError("membership change must keep every active destination in the fencing set")
        ledger.propose(
            event.payload["revision_id"],
            coordinator_epoch=event.payload["coordinator_epoch"],
            active_destinations=active,
            fencing_destinations=fencing,
            actor=event.payload["actor"], reason=event.payload["reason"],
            governance_certificate=certificate,
            governance_action=event.action,
            governance_event_hash=event.event_hash,
            governance_event_time=event.created_at,
        )

    return apply

def build_governance_handlers(
    registry: ValidatorRegistry, authority: GovernanceAuthority,
    *, vote_journal: VoteJournal | None = None,
    membership_ledger: MembershipLedger | None = None,
) -> dict[str, Callable[[GovernanceEvent], None]]:
    """Return the implemented local governance action handlers."""
    handlers = {
        "VALIDATOR_REGISTER": validator_register_handler(registry, authority),
        "VALIDATOR_REVOKE": validator_revoke_handler(registry, authority),
        "VALIDATOR_ROTATE": validator_rotate_handler(registry, authority),
        "VALIDATOR_ROLE_CHANGE": validator_role_change_handler(registry, authority),
        "GOVERNANCE_POLICY_TRANSITION": governance_policy_transition_handler(authority),
    }
    if vote_journal is not None:
        handlers["ROUND_POLICY_BIND"] = round_policy_bind_handler(vote_journal, authority)
    if membership_ledger is not None:
        handlers["MEMBERSHIP_CHANGE"] = membership_change_handler(membership_ledger, authority)
    return handlers
