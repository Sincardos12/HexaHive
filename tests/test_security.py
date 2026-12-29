import base64

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.security import (
    EnvelopeError,
    LocalKeyRegistry,
    signing_bytes,
    verify_envelope,
)


def b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def signed_envelope(private_key, key_id, **overrides):
    envelope = {
        "schema_version": 1,
        "network_id": "testnet",
        "sender_key_id": key_id,
        "nonce": b64(b"n" * 32),
        "issued_at": 990,
        "expires_at": 1090,
        "payload": {"to": "bob", "amount": 5},
        "signature": "",
    }
    envelope.update(overrides)
    envelope["signature"] = b64(private_key.sign(signing_bytes(envelope)))
    return envelope


def setup_registry(*, revoked=False, authorized=True):
    private_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register(
        "sender-a", private_key.public_key(), revoked=revoked, authorized=authorized
    )
    return private_key, registry, key_id


def test_valid_ed25519_envelope_verifies():
    private_key, registry, key_id = setup_registry()
    envelope = signed_envelope(private_key, key_id)
    trusted = verify_envelope(envelope, registry, network_id="testnet", now=1000)
    assert trusted.sender_id == "sender-a"


@pytest.mark.parametrize("field,value", [
    ("network_id", "other-network"),
    ("schema_version", 2),
    ("payload", {"to": "mallory", "amount": 5}),
])
def test_modified_signed_content_is_rejected(field, value):
    private_key, registry, key_id = setup_registry()
    envelope = signed_envelope(private_key, key_id)
    envelope[field] = value
    with pytest.raises(EnvelopeError):
        verify_envelope(envelope, registry, network_id="testnet", now=1000)


def test_unknown_key_is_rejected():
    private_key = Ed25519PrivateKey.generate()
    other_key = Ed25519PrivateKey.generate()
    registry = LocalKeyRegistry()
    key_id = registry.register("known", other_key.public_key())
    envelope = signed_envelope(private_key, key_id)
    with pytest.raises(EnvelopeError, match="Invalid envelope signature"):
        verify_envelope(envelope, registry, network_id="testnet", now=1000)


@pytest.mark.parametrize("revoked,authorized,message", [
    (True, True, "revoked"),
    (False, False, "not authorized"),
])
def test_revoked_or_unauthorized_key_is_rejected(revoked, authorized, message):
    private_key, registry, key_id = setup_registry(revoked=revoked, authorized=authorized)
    envelope = signed_envelope(private_key, key_id)
    with pytest.raises(EnvelopeError, match=message):
        verify_envelope(envelope, registry, network_id="testnet", now=1000)


@pytest.mark.parametrize("issued,expires,message", [
    (900, 999, "expired"),
    (1040, 1100, "future"),
    (900, 1301, "lifetime"),
])
def test_invalid_time_windows_are_rejected(issued, expires, message):
    private_key, registry, key_id = setup_registry()
    envelope = signed_envelope(
        private_key, key_id, issued_at=issued, expires_at=expires
    )
    with pytest.raises(EnvelopeError, match=message):
        verify_envelope(envelope, registry, network_id="testnet", now=1000)


def test_signature_must_be_exactly_64_bytes():
    private_key, registry, key_id = setup_registry()
    envelope = signed_envelope(private_key, key_id)
    envelope["signature"] = b64(b"short")
    with pytest.raises(EnvelopeError, match="length"):
        verify_envelope(envelope, registry, network_id="testnet", now=1000)


def test_noncanonical_base64url_nonce_is_rejected():
    private_key, registry, key_id = setup_registry()
    envelope = signed_envelope(private_key, key_id)
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last = alphabet.index(envelope["nonce"][-1])
    envelope["nonce"] = envelope["nonce"][:-1] + alphabet[(last & 0b110000) | ((last & 0b001111) ^ 1)]
    with pytest.raises(EnvelopeError, match="Non-canonical"):
        verify_envelope(envelope, registry, network_id="testnet", now=1000)
