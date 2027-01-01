import socket

import pytest

from hexahive.process_transport import LocalTcpVoteCoordinator, send_vote
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry, sign_vote
from hexahive.validation_service import ValidationService
from hexahive.vote_journal import VoteJournal
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _setup(tmp_path):
    registry = ValidatorRegistry()
    members = []
    for index in range(3):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(f"bounded-unit-{index}", private.public_key())
        members.append((private, key_id))
    policy = RoundPolicy("bounded-net", "bounded-round",
                         frozenset(key for _, key in members), 2)
    service = ValidationService(
        policy, registry, VoteJournal(str(tmp_path / "bounded-votes.db"))
    )
    private, key_id = members[0]
    vote = sign_vote(
        private, network_id="bounded-net", transaction_id="bounded-tx",
        payload_hash="d" * 64, round_id="bounded-round",
        validator_key_id=key_id, decision="ACCEPT", reason_codes=[],
        state_version="v1", issued_at=100,
    )
    return service, vote


def test_tcp_transport_bounds_concurrent_handlers(tmp_path):
    service, vote = _setup(tmp_path)
    with LocalTcpVoteCoordinator(service, max_workers=1) as coordinator:
        stalled = socket.create_connection(coordinator.address, timeout=2)
        try:
            stalled.sendall(b'{"partial":')
            try:
                response = send_vote(coordinator.address, vote, timeout=2)
            except (OSError, ConnectionError):
                response = None
            assert response is None or response.get("status") != "ACCEPTED"
        finally:
            stalled.close()


def test_tcp_transport_rejects_invalid_worker_limit(tmp_path):
    service, _ = _setup(tmp_path)
    with pytest.raises(ValueError, match="max_workers"):
        LocalTcpVoteCoordinator(service, max_workers=0)
