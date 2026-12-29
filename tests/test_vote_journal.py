from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hexahive.vote_journal import VoteJournal
from hexahive.validation import ValidatorRegistry, sign_vote, verify_vote


def create_vote():
    private = Ed25519PrivateKey.generate()
    registry = ValidatorRegistry()
    key_id = registry.register("validator-1", private.public_key())
    vote = sign_vote(private, network_id="testnet", transaction_id="tx-1",
        payload_hash="a" * 64, round_id="round-1", validator_key_id=key_id,
        decision="ACCEPT", reason_codes=[], state_version="v1", issued_at=1)
    verify_vote(vote, registry, expected_network_id="testnet")
    return vote


def test_journal_persists_verified_vote_after_reopen(tmp_path):
    path = str(tmp_path / "votes.db")
    vote = create_vote()
    assert VoteJournal(path).record(vote) == "RECORDED"
    events = VoteJournal(path).events("testnet", "round-1")
    assert len(events) == 1
    assert events[0]["vote"] == vote
    assert events[0]["event_type"] == "RECORDED"


def test_journal_detects_duplicate_retry(tmp_path):
    journal = VoteJournal(str(tmp_path / "votes.db"))
    vote = create_vote()
    assert journal.record(vote) == "RECORDED"
    assert journal.record(vote) == "DUPLICATE"
    assert [e["event_type"] for e in journal.events("testnet", "round-1")] == ["RECORDED", "DUPLICATE"]


def test_journal_detects_equivocation_and_keeps_both_votes(tmp_path):
    journal = VoteJournal(str(tmp_path / "votes.db"))
    first = create_vote()
    second = dict(first)
    second["decision"] = "REJECT"
    # This unit tests the journal's evidence classification; cryptographic
    # verification is deliberately the caller's responsibility.
    assert journal.record(first) == "RECORDED"
    assert journal.record(second) == "EQUIVOCATION"
    events = journal.events("testnet", "round-1")
    assert len(events) == 2
    assert events[1]["event_type"] == "EQUIVOCATION"


def test_journal_rejects_missing_vote_identity_fields(tmp_path):
    journal = VoteJournal(str(tmp_path / "votes.db"))
    try:
        journal.record({"network_id": "testnet"})
    except ValueError as exc:
        assert "requires" in str(exc)
    else:
        raise AssertionError("Expected malformed vote to be rejected")
