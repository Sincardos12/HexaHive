"""Ed25519 transaction-envelope verification for the HexaHive prototype."""
from __future__ import annotations

import base64
import hashlib
import re
import time
from dataclasses import dataclass
from typing import Any

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

DOMAIN = b"HexaHive:TransactionEnvelope:v1\x00"
KEY_DOMAIN = b"HexaHive:Ed25519Key:v1\x00"
_B64URL_32 = re.compile(r"^[A-Za-z0-9_-]{43}$")
_B64URL_64 = re.compile(r"^[A-Za-z0-9_-]{86}$")


class EnvelopeError(ValueError):
    """The submitted envelope is malformed or fails its security checks."""


@dataclass(frozen=True)
class TrustedKey:
    sender_id: str
    public_key: Ed25519PublicKey
    revoked: bool = False
    authorized: bool = True


class LocalKeyRegistry:
    """Explicit local trust registry for development and tests; not an identity service."""

    def __init__(self) -> None:
        self._keys: dict[str, TrustedKey] = {}

    @staticmethod
    def key_id(public_key: Ed25519PublicKey) -> str:
        raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return hashlib.sha256(KEY_DOMAIN + raw).hexdigest()

    def register(
        self,
        sender_id: str,
        public_key: Ed25519PublicKey,
        *,
        revoked: bool = False,
        authorized: bool = True,
    ) -> str:
        if not sender_id or len(sender_id) > 128:
            raise ValueError("sender_id must contain 1..128 characters")
        key_id = self.key_id(public_key)
        self._keys[key_id] = TrustedKey(sender_id, public_key, revoked, authorized)
        return key_id

    def resolve(self, key_id: str) -> TrustedKey | None:
        return self._keys.get(key_id)


def _decode_b64url(value: str, pattern: re.Pattern[str], expected_bytes: int) -> bytes:
    if not pattern.fullmatch(value):
        raise EnvelopeError("Invalid base64url field length or alphabet")
    try:
        decoded = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, base64.binascii.Error) as exc:
        raise EnvelopeError("Invalid base64url encoding") from exc
    if len(decoded) != expected_bytes:
        raise EnvelopeError("Invalid decoded field length")
    canonical = base64.urlsafe_b64encode(decoded).decode("ascii").rstrip("=")
    if canonical != value:
        raise EnvelopeError("Non-canonical base64url encoding")
    return decoded


def signing_bytes(envelope: dict[str, Any]) -> bytes:
    unsigned = {key: value for key, value in envelope.items() if key != "signature"}
    try:
        return DOMAIN + rfc8785.dumps(unsigned)
    except (rfc8785.CanonicalizationError, TypeError, ValueError) as exc:
        raise EnvelopeError("Envelope cannot be canonically serialized") from exc


def verify_envelope(
    envelope: dict[str, Any],
    registry: LocalKeyRegistry,
    *,
    network_id: str,
    now: int | None = None,
    max_lifetime_seconds: int = 300,
    future_skew_seconds: int = 30,
) -> TrustedKey:
    required = {
        "schema_version", "network_id", "sender_key_id", "nonce",
        "issued_at", "expires_at", "payload", "signature",
    }
    if set(envelope) != required:
        raise EnvelopeError("Envelope fields do not match schema version 1")
    if type(envelope["schema_version"]) is not int or envelope["schema_version"] != 1:
        raise EnvelopeError("Unsupported envelope schema version")
    if envelope["network_id"] != network_id:
        raise EnvelopeError("Envelope targets a different network")
    if not isinstance(envelope["payload"], dict):
        raise EnvelopeError("Payload must be a JSON object")
    if type(envelope["issued_at"]) is not int or type(envelope["expires_at"]) is not int:
        raise EnvelopeError("Envelope timestamps must be integer Unix seconds")
    issued_at, expires_at = envelope["issued_at"], envelope["expires_at"]
    current = int(time.time()) if now is None else now
    if expires_at <= issued_at or expires_at - issued_at > max_lifetime_seconds:
        raise EnvelopeError("Invalid or excessive envelope lifetime")
    if issued_at > current + future_skew_seconds:
        raise EnvelopeError("Envelope was issued too far in the future")
    if expires_at <= current:
        raise EnvelopeError("Envelope has expired")
    _decode_b64url(envelope["nonce"], _B64URL_32, 32)
    signature = _decode_b64url(envelope["signature"], _B64URL_64, 64)

    key_id = envelope["sender_key_id"]
    if not isinstance(key_id, str) or len(key_id) != 64:
        raise EnvelopeError("Invalid sender key identifier")
    trusted = registry.resolve(key_id)
    if trusted is None:
        raise EnvelopeError("Unknown sender key")
    if trusted.revoked:
        raise EnvelopeError("Sender key has been revoked")
    if not trusted.authorized:
        raise EnvelopeError("Sender key is not authorized")
    try:
        trusted.public_key.verify(signature, signing_bytes(envelope))
    except InvalidSignature as exc:
        raise EnvelopeError("Invalid envelope signature") from exc
    return trusted
