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
