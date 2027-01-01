import datetime as dt
import ssl

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from hexahive.governance_peer_tls import (
    PeerTLSError,
    create_client_context,
    create_server_context,
    verify_peer_certificate,
)
from hexahive.validation import ValidatorRegistry


def make_certificates(tmp_path, peer_key):
    ca_key = Ed25519PrivateKey.generate()
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "HexaHive Test CA")])
    now = dt.datetime.now(dt.timezone.utc)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=2))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, algorithm=None)
    )
    registry = ValidatorRegistry(str(tmp_path / "validators.db"))
    key_id = registry.register(
        "peer-tls", peer_key.public_key(), roles={"validator"}, effective_at=0,
    )
    peer_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "peer.hexahive.test")])
    peer_cert = (
        x509.CertificateBuilder()
        .subject_name(peer_name).issuer_name(ca_name)
        .public_key(peer_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=1))
        .not_valid_after(now + dt.timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("peer.hexahive.test"),
                x509.UniformResourceIdentifier(f"urn:hexahive:validator:{key_id}"),
            ]),
            critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "peer.pem"
    key_path = tmp_path / "peer-key.pem"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(peer_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(peer_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ))
    return registry, key_id, peer_cert, ca_path, cert_path, key_path


def test_tls_contexts_require_tls13_and_client_certificates(tmp_path):
    peer_key = Ed25519PrivateKey.generate()
    _, _, _, ca, cert, key = make_certificates(tmp_path, peer_key)
    server = create_server_context(
        ca_bundle_path=str(ca), certificate_path=str(cert), private_key_path=str(key),
    )
    client = create_client_context(
        ca_bundle_path=str(ca), certificate_path=str(cert), private_key_path=str(key),
    )
    assert server.minimum_version == ssl.TLSVersion.TLSv1_3
    assert server.verify_mode == ssl.CERT_REQUIRED
    assert client.minimum_version == ssl.TLSVersion.TLSv1_3
    assert client.verify_mode == ssl.CERT_REQUIRED
    assert client.check_hostname is True


def test_tls_peer_certificate_binds_to_active_registry_identity(tmp_path):
    peer_key = Ed25519PrivateKey.generate()
    registry, key_id, certificate, _, _, _ = make_certificates(tmp_path, peer_key)
    assert verify_peer_certificate(
        certificate.public_bytes(serialization.Encoding.DER), registry,
    ) == key_id


def test_tls_peer_certificate_rejects_mismatched_san_key_id(tmp_path):
    peer_key = Ed25519PrivateKey.generate()
    registry, _, certificate, _, _, _ = make_certificates(tmp_path, peer_key)
    other_key_id = registry.key_id(Ed25519PrivateKey.generate().public_key())
    ca_key = Ed25519PrivateKey.generate()
    # A SAN mismatch is rejected independently of CA validation.
    mismatched = (
        x509.CertificateBuilder()
        .subject_name(certificate.subject).issuer_name(certificate.issuer)
        .public_key(peer_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(certificate.not_valid_before_utc)
        .not_valid_after(certificate.not_valid_after_utc)
        .add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("peer.hexahive.test"),
                x509.UniformResourceIdentifier(f"urn:hexahive:validator:{other_key_id}"),
            ]),
            critical=False,
        )
        .sign(ca_key, algorithm=None)
    )
    with pytest.raises(PeerTLSError, match="SAN"):
        verify_peer_certificate(
            mismatched.public_bytes(serialization.Encoding.DER), registry,
        )


def test_tls_peer_certificate_rejects_revoked_validator(tmp_path):
    peer_key = Ed25519PrivateKey.generate()
    registry, key_id, certificate, _, _, _ = make_certificates(tmp_path, peer_key)
    import time
    revoked_at = int(time.time() * 1000)
    registry.revoke(key_id, effective_at=revoked_at)
    with pytest.raises(PeerTLSError, match="active authorized validator"):
        verify_peer_certificate(
            certificate.public_bytes(serialization.Encoding.DER),
            registry, at_time=revoked_at + 1,
        )


def test_tls_context_rejects_missing_credentials(tmp_path):
    with pytest.raises(PeerTLSError):
        create_server_context(
            ca_bundle_path=str(tmp_path / "missing-ca.pem"),
            certificate_path=str(tmp_path / "missing-cert.pem"),
            private_key_path=str(tmp_path / "missing-key.pem"),
        )
