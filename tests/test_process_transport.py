import multiprocessing
import socket

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.process_transport import LocalTcpVoteCoordinator, send_vote
from hexahive.rounds import RoundPolicy
from hexahive.validation import ValidatorRegistry, sign_vote
from hexahive.validation_service import ValidationService
from hexahive.vote_journal import VoteJournal


def _process_send(address, vote, output):
    try:
        output.put(send_vote(address, vote))
    except Exception as exc:  # surfaced in parent process as test failure
        output.put({"worker_error": repr(exc)})


def _setup(tmp_path):
    registry = ValidatorRegistry()
    members = []
    for index in range(3):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(f"process-unit-{index}", private.public_key())
        members.append((private, key_id))
    policy = RoundPolicy("tcp-testnet", "tcp-round", frozenset(key for _, key in members), 2)
    service = ValidationService(policy, registry, VoteJournal(str(tmp_path / "tcp-votes.db")))
    return members, service


def _vote(member, decision="ACCEPT"):
    private, key_id = member
    return sign_vote(private, network_id="tcp-testnet", transaction_id="tcp-tx",
        payload_hash="c" * 64, round_id="tcp-round", validator_key_id=key_id,
        decision=decision, reason_codes=[], state_version="v1", issued_at=99)


def test_independent_processes_submit_signed_votes_over_local_tcp(tmp_path):
    members, service = _setup(tmp_path)
    context = multiprocessing.get_context("spawn")
    output = context.Queue()
    with LocalTcpVoteCoordinator(service) as coordinator:
        workers = [
            context.Process(target=_process_send, args=(coordinator.address, _vote(members[i]), output))
            for i in range(2)
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join(timeout=10)
            assert worker.exitcode == 0
        responses = [output.get(timeout=3) for _ in workers]

    assert all(response.get("status") == "ACCEPTED" for response in responses)
    assert service.result().status == "QUORUM_ACCEPT"
    assert len(service.journal.events("tcp-testnet", "tcp-round")) == 2


def test_tcp_transport_rejects_invalid_signature_without_journaling(tmp_path):
    members, service = _setup(tmp_path)
    vote = _vote(members[0])
    vote["decision"] = "REJECT"
    with LocalTcpVoteCoordinator(service) as coordinator:
        response = send_vote(coordinator.address, vote)
    assert response["status"] == "REJECTED"
    assert service.journal.events("tcp-testnet", "tcp-round") == []


def test_tcp_transport_uses_loopback_only_by_default(tmp_path):
    members, service = _setup(tmp_path)
    with LocalTcpVoteCoordinator(service) as coordinator:
        assert coordinator.address[0] == "127.0.0.1"


def test_tcp_transport_rejects_oversized_client_message(tmp_path):
    members, service = _setup(tmp_path)
    with LocalTcpVoteCoordinator(service, max_message_bytes=256) as coordinator:
        try:
            send_vote(coordinator.address, _vote(members[0]), max_message_bytes=256)
        except ValueError as exc:
            assert "size limit" in str(exc)
        else:
            raise AssertionError("Oversized vote was sent")
