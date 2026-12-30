from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.rounds import RoundPolicy
from hexahive.simulation import SimulatedVoteNetwork
from hexahive.validation import ValidatorRegistry, sign_vote
from hexahive.validation_service import ValidationService
from hexahive.vote_journal import VoteJournal


def setup(tmp_path, count=3, quorum=2):
    registry = ValidatorRegistry()
    members = {}
    for i in range(count):
        private = Ed25519PrivateKey.generate()
        key_id = registry.register(f"unit-{i}", private.public_key())
        members[f"unit-{i}"] = (private, key_id)
    policy = RoundPolicy("simnet", "round-1", frozenset(k for _, k in members.values()), quorum)
    service = ValidationService(policy, registry, VoteJournal(str(tmp_path / "votes.db")))
    network = SimulatedVoteNetwork(service, set(members))
    return network, members, service


def make_vote(member, decision="ACCEPT", *, policy_hash):
    private, key_id = member
    return sign_vote(private, network_id="simnet", transaction_id="tx-1",
        payload_hash="b" * 64, round_id="round-1", validator_key_id=key_id,
        decision=decision, reason_codes=[], state_version="state-1", issued_at=5,
        epoch=0, policy_hash=policy_hash)


def test_delayed_messages_are_delivered_in_time_order(tmp_path):
    network, members, service = setup(tmp_path)
    network.send("unit-0", make_vote(members["unit-0"], policy_hash=service.policy_hash), delay=9)
    network.send("unit-1", make_vote(members["unit-1"], policy_hash=service.policy_hash), delay=2)
    delivered = network.run()
    assert [item.at for item in delivered] == [2, 9]
    assert service.result().status == "QUORUM_ACCEPT"


def test_partition_prevents_quorum_without_lowering_threshold(tmp_path):
    network, members, service = setup(tmp_path)
    network.partition_from_coordinator("unit-0")
    network.partition_from_coordinator("unit-1")
    network.send("unit-0", make_vote(members["unit-0"], policy_hash=service.policy_hash))
    network.send("unit-1", make_vote(members["unit-1"], policy_hash=service.policy_hash))
    network.send("unit-2", make_vote(members["unit-2"], policy_hash=service.policy_hash))
    outcomes = network.run()
    assert len(outcomes) == 1
    assert network.pending_messages == 2
    assert service.result().status == "PENDING"
    assert service.result().accepted == 1
    network.partition_from_coordinator("unit-0", blocked=False)
    network.partition_from_coordinator("unit-1", blocked=False)
    assert len(network.run()) == 2
    assert service.result().status == "QUORUM_ACCEPT"


def test_crashed_unit_cannot_send_but_can_recover(tmp_path):
    network, members, service = setup(tmp_path)
    network.crash("unit-0")
    try:
        network.send("unit-0", make_vote(members["unit-0"], policy_hash=service.policy_hash))
    except RuntimeError:
        pass
    else:
        raise AssertionError("Crashed unit unexpectedly sent")
    network.recover("unit-0")
    network.send("unit-0", make_vote(members["unit-0"], policy_hash=service.policy_hash))
    assert network.run()[0].outcome == "RECORDED"


def test_duplicate_network_delivery_is_idempotent(tmp_path):
    network, members, service = setup(tmp_path)
    network.send("unit-0", make_vote(members["unit-0"], policy_hash=service.policy_hash), duplicate_after=3)
    outcomes = network.run()
    assert [x.outcome for x in outcomes] == ["RECORDED", "DUPLICATE"]
    assert service.result().accepted == 1


def test_coordinator_outage_defers_delivery_without_losing_message(tmp_path):
    network, members, service = setup(tmp_path)
    network.coordinator_available = False
    network.send("unit-0", make_vote(members["unit-0"], policy_hash=service.policy_hash))
    assert network.run() == []
    assert network.pending_messages == 1
    assert service.result().status == "PENDING"
    network.coordinator_available = True
    assert network.run()[0].outcome == "RECORDED"
    network.send("unit-1", make_vote(members["unit-1"], policy_hash=service.policy_hash))
    assert network.run()[0].outcome == "RECORDED"
    assert service.result().status == "QUORUM_ACCEPT"


def test_equivocation_survives_message_reordering(tmp_path):
    network, members, service = setup(tmp_path)
    network.send("unit-0", make_vote(members["unit-0"], "ACCEPT", policy_hash=service.policy_hash), delay=5)
    network.send("unit-0", make_vote(members["unit-0"], "REJECT", policy_hash=service.policy_hash), delay=1)
    outcomes = network.run()
    assert [x.outcome for x in outcomes] == ["RECORDED", "EQUIVOCATION"]
    assert service.result().status == "CONFLICT"


def test_dropped_message_is_not_delivered(tmp_path):
    network, members, service = setup(tmp_path)
    assert network.send("unit-0", make_vote(members["unit-0"], policy_hash=service.policy_hash), drop=True) == 0
    assert network.pending_messages == 0
    assert service.result().status == "PENDING"
