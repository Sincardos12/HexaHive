"""Mutual-TLS primitives for authenticated HexaHive governance peers.

The signed governance sync envelopes remain the application-level identity
proof. This module adds TLS 1.3 transport confidentiality and binds the
certificate's Ed25519 key to an active ValidatorRegistry identity.
"""
from __future__ import annotations

import ssl
import time
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtensionOID

from hexahive.validation import ValidatorRegistry


class PeerTLSError(ValueError):
    """TLS configuration or certificate-to-validator binding is invalid."""


def create_server_context(
    *, ca_bundle_path: str, certificate_path: str, private_key_path: str,
) -> ssl.SSLContext:
    """Create a TLS 1.3 server context that requires a client certificate."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.options |= ssl.OP_NO_COMPRESSION
    try:
        context.load_verify_locations(cafile=ca_bundle_path)
        context.load_cert_chain(
            certfile=certificate_path, keyfile=private_key_path,
        )
    except (OSError, ssl.SSLError) as exc:
        raise PeerTLSError("unable to load mutual-TLS server credentials") from exc
    return context


def create_client_context(
    *, ca_bundle_path: str, certificate_path: str, private_key_path: str,
) -> ssl.SSLContext:
    """Create a TLS 1.3 client context with CA and hostname verification."""
    try:
        context = ssl.create_default_context(
            purpose=ssl.Purpose.SERVER_AUTH, cafile=ca_bundle_path,
        )
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.options |= ssl.OP_NO_COMPRESSION
        context.load_cert_chain(
            certfile=certificate_path, keyfile=private_key_path,
        )
    except (OSError, ssl.SSLError) as exc:
        raise PeerTLSError("unable to load mutual-TLS client credentials") from exc
    return context


def verify_peer_certificate(
    certificate_der: bytes,
    registry: ValidatorRegistry,
    *,
    required_role: str = "validator",
    at_time: int | None = None,
) -> str:
    """Bind a TLS peer certificate to an active registry key and return key ID.

    The TLS handshake must already have validated the certificate chain against
    the configured CA bundle. This function additionally validates certificate
    time bounds, Ed25519 public-key identity, SAN URI binding, registry status,
    and the required validator role.
    """
    if not isinstance(certificate_der, bytes) or not certificate_der:
        raise PeerTLSError("peer certificate must be non-empty DER bytes")
    if not isinstance(registry, ValidatorRegistry):
        raise TypeError("registry must be a ValidatorRegistry")
    if not isinstance(required_role, str) or not required_role:
        raise ValueError("required_role must be a non-empty string")
    timestamp = int(time.time() * 1000) if at_time is None else at_time
    if type(timestamp) is not int or timestamp < 0:
        raise ValueError("at_time must be a non-negative UTC Unix millisecond timestamp")
    try:
        certificate = x509.load_der_x509_certificate(certificate_der)
        public_key = certificate.public_key()
        if not isinstance(public_key, Ed25519PublicKey):
            raise PeerTLSError("peer TLS certificate must contain an Ed25519 public key")
        san = certificate.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        uris = san.get_values_for_type(x509.UniformResourceIdentifier)
    except PeerTLSError:
        raise
    except (ValueError, x509.ExtensionNotFound) as exc:
        raise PeerTLSError("peer TLS certificate is malformed or has no URI subject alternative name") from exc

    key_id = registry.key_id(public_key)
    expected_uri = f"urn:hexahive:validator:{key_id}"
    if uris.count(expected_uri) != 1:
        raise PeerTLSError("peer TLS certificate SAN does not uniquely bind its validator key ID")
    not_before = int(certificate.not_valid_before_utc.timestamp() * 1000)
    not_after = int(certificate.not_valid_after_utc.timestamp() * 1000)
    if not_before > timestamp or timestamp >= not_after:
        raise PeerTLSError("peer TLS certificate is outside its validity window")
    identity = registry.resolve(key_id, at_time=timestamp)
    if identity is None or not identity.active or required_role not in identity.roles:
        raise PeerTLSError("peer TLS identity is not an active authorized validator")
    return key_id
