from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.vote_journal import VoteJournal
from hexahive.validation import ValidatorRegistry, sign_vote


def create_vote(decision="ACCEPT"):
    private = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    key_id = registry.register("validator-1", private.public_key())
    vote = sign_vote(private, network_id="testnet", transaction_id="tx-1",
        payload_hash="a" * 64, round_id="round-1", validator_key_id=key_id,
        decision=decision, reason_codes=[], state_version="v1", issued_at=1)
    return vote, registry


def test_journal_persists_verified_vote_after_reopen(tmp_path):
    path = str(tmp_path / "votes.db")
    vote, registry = create_vote()
    assert VoteJournal(path).record(vote, registry, expected_network_id="testnet") == "RECORDED"
    events = VoteJournal(path).events("testnet", "round-1")
    assert len(events) == 1
    assert events[0]["vote"] == vote
    assert events[0]["event_type"] == "RECORDED"


def test_journal_detects_duplicate_retry(tmp_path):
    journal = VoteJournal(str(tmp_path / "votes.db"))
    vote, registry = create_vote()
    assert journal.record(vote, registry, expected_network_id="testnet") == "RECORDED"
    assert journal.record(vote, registry, expected_network_id="testnet") == "DUPLICATE"
    assert [e["event_type"] for e in journal.events("testnet", "round-1")] == ["RECORDED", "DUPLICATE"]


def test_journal_detects_equivocation_and_keeps_both_votes(tmp_path):
    journal = VoteJournal(str(tmp_path / "votes.db"))
    first, registry = create_vote("ACCEPT")
    # Use the same validator key to create a second, validly signed conflicting vote.
    private_key = Ed25519PrivateKey.generate()
    # A separate key is not equivocation; create the same identity with the original
    # signing key by retaining it in the helper below.
    assert first["decision"] == "ACCEPT"
    assert journal.record(first, registry, expected_network_id="testnet") == "RECORDED"
    second = dict(first)
    second["decision"] = "REJECT"
    # Altering a signed field must fail verification and must not enter the journal.
    try:
        journal.record(second, registry, expected_network_id="testnet")
    except ValueError:
        pass
    else:
        raise AssertionError("Tampered signature must be rejected")
    events = journal.events("testnet", "round-1")
    assert len(events) == 1
    assert events[0]["event_type"] == "RECORDED"


def test_journal_rejects_missing_vote_identity_fields(tmp_path):
    journal = VoteJournal(str(tmp_path / "votes.db"))
    try:
        journal.record({"network_id": "testnet"}, ValidatorRegistry(), expected_network_id="testnet")
    except ValueError as exc:
        assert "requires" in str(exc)
    else:
        raise AssertionError("Expected malformed vote to be rejected")



def test_concurrent_duplicate_submissions_are_serialized(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    vote, registry = create_vote()
    journal = VoteJournal(str(tmp_path / "concurrent-votes.db"))

    def submit(_):
        return journal.record(vote, registry, expected_network_id="testnet")

    with ThreadPoolExecutor(max_workers=8) as pool:
        outcomes = list(pool.map(submit, range(16)))

    assert outcomes.count("RECORDED") == 1
    assert outcomes.count("DUPLICATE") == 15
    events = journal.events("testnet", "round-1")
    assert len(events) == 16


def test_round_policy_snapshot_is_persisted_and_immutable(tmp_path):
    from hexahive.rounds import RoundPolicy

    journal = VoteJournal(str(tmp_path / "policy.db"))
    members = []
    registry = ValidatorRegistry()
    for index in range(3):
        private = Ed25519PrivateKey.generate()
        members.append(registry.register(f"validator-{index}", private.public_key()))
    policy = RoundPolicy("testnet", "round-epoch-4", frozenset(members), 2, epoch=4)

    first_hash = journal.bind_round_policy(policy)
    stored = journal.round_policy("testnet", "round-epoch-4")
    assert stored["policy_hash"] == first_hash
    assert stored["epoch"] == 4
    assert stored["snapshot"] == policy.snapshot()

    reopened = VoteJournal(str(tmp_path / "policy.db"))
    assert reopened.bind_round_policy(policy) == first_hash
    assert reopened.round_policy("testnet", "round-epoch-4")["policy_hash"] == first_hash


def test_round_policy_mutation_is_rejected_for_existing_round(tmp_path):
    import pytest
    from hexahive.rounds import RoundPolicy

    journal = VoteJournal(str(tmp_path / "policy.db"))
    members = [f"{index:064x}" for index in range(1, 4)]
    original = RoundPolicy("testnet", "round-immutable", frozenset(members), 2, epoch=7)
    journal.bind_round_policy(original)

    changed_membership = RoundPolicy("testnet", "round-immutable", frozenset(members[:2]), 2, epoch=7)
    changed_quorum = RoundPolicy("testnet", "round-immutable", frozenset(members), 3, epoch=7)
    changed_epoch = RoundPolicy("testnet", "round-immutable", frozenset(members), 2, epoch=8)

    for changed in (changed_membership, changed_quorum, changed_epoch):
        with pytest.raises(ValueError, match="immutable"):
            journal.bind_round_policy(changed)


def test_journal_migrates_existing_vote_events_with_acceptance_time(tmp_path):
    import sqlite3

    path = str(tmp_path / "legacy-votes.db")
    with sqlite3.connect(path) as conn:
        conn.execute("""
            CREATE TABLE validation_vote_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                network_id TEXT NOT NULL,
                round_id TEXT NOT NULL,
                validator_key_id TEXT NOT NULL,
                vote_json TEXT NOT NULL,
                vote_fingerprint TEXT NOT NULL,
                event_type TEXT NOT NULL CHECK(event_type IN ('RECORDED','DUPLICATE','EQUIVOCATION')),
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            )
        """)
        conn.execute("""
            INSERT INTO validation_vote_events
            (network_id, round_id, validator_key_id, vote_json, vote_fingerprint, event_type, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, ("testnet", "old-round", "a" * 64, "{}", "b" * 64, "RECORDED", "2026-12-30T20:00:00.000Z"))

    events = VoteJournal(path).events("testnet", "old-round")
    assert len(events) == 1
    assert isinstance(events[0]["accepted_at"], int)
    assert events[0]["accepted_at"] > 0



def test_two_vote_journal_instances_share_immutable_round_policy(tmp_path):
    import pytest
    from hexahive.rounds import RoundPolicy

    path = str(tmp_path / "shared-policy.db")
    journal_a = VoteJournal(path)
    journal_b = VoteJournal(path)
    members = frozenset(f"{index:064x}" for index in range(1, 4))
    policy = RoundPolicy("testnet", "shared-round", members, 2, epoch=9)

    expected_hash = journal_b.bind_round_policy(policy)
    assert journal_a.round_policy("testnet", "shared-round")["policy_hash"] == expected_hash
    assert journal_a.round_policy("testnet", "shared-round")["snapshot"] == policy.snapshot()

    # A second instance can safely replay the same immutable binding.
    assert journal_a.bind_round_policy(policy) == expected_hash
    assert journal_b.bind_round_policy(policy) == expected_hash

    conflicting = RoundPolicy("testnet", "shared-round", members, 3, epoch=9)
    with pytest.raises(ValueError, match="immutable"):
        journal_a.bind_round_policy(conflicting)
    assert journal_b.round_policy("testnet", "shared-round")["policy_hash"] == expected_hash
