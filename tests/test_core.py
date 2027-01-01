import hashlib

import pytest

from hexahive.core import IntakeUnit, RoutingUnit, canonical_json, verify_payload_hash


def test_canonical_json_is_order_independent():
    assert canonical_json({"b": 2, "a": 1}) == canonical_json({"a": 1, "b": 2})


def test_canonical_json_rejects_non_standard_nan():
    with pytest.raises(ValueError):
        canonical_json({"amount": float("nan")})


def test_intake_hash_matches_canonical_payload():
    result = IntakeUnit().process({"to": "bob", "amount": 4})
    expected = hashlib.sha256(b'{"amount":4,"to":"bob"}').hexdigest()
    assert result.payload_hash == expected


def test_payload_hash_verification_detects_tampering():
    original = '{"amount":4,"to":"bob"}'
    digest = hashlib.sha256(original.encode("utf-8")).hexdigest()
    assert verify_payload_hash(original, digest)
    assert not verify_payload_hash('{"amount":5,"to":"bob"}', digest)


def test_router_is_deterministic_and_in_range():
    router = RoutingUnit(8)
    digest = "f" * 64
    assert router.route(digest) == router.route(digest)
    assert 0 <= int(router.route(digest).split("-")[1]) < 8


def test_router_rejects_zero_hexagons():
    with pytest.raises(ValueError):
        RoutingUnit(0)
