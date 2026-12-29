from concurrent.futures import ThreadPoolExecutor

from hexahive.store import HexagonStore


def test_concurrent_nonce_claim_accepts_exactly_one(tmp_path):
    store = HexagonStore(str(tmp_path / "concurrent.db"))

    def claim(_):
        return store.save_signed(
            "transaction-" + str(_),
            '{"value":1}',
            "a" * 64,
            "hexagon-0",
            network_id="testnet",
            sender_key_id="b" * 64,
            nonce="c" * 43,
            expires_at=2000,
            envelope_json="{}",
        )

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(claim, range(12)))

    accepted = [result for result in results if result is not None]
    rejected = [result for result in results if result is None]

    assert len(accepted) == 1
    assert len(rejected) == 11
    assert len(store.audit(limit=100)) == 1


def test_failed_signed_insert_rolls_back_nonce_claim(tmp_path):
    store = HexagonStore(str(tmp_path / "rollback.db"))

    # Force the transaction insert to fail after the nonce insert succeeds.
    try:
        store.save_signed(
            "same-transaction-id",
            '{"value":1}',
            "a" * 64,
            "hexagon-0",
            network_id="testnet",
            sender_key_id="b" * 64,
            nonce="c" * 43,
            expires_at=2000,
            envelope_json="{}",
        )
        store.save_signed(
            "same-transaction-id",
            '{"value":2}',
            "d" * 64,
            "hexagon-1",
            network_id="testnet",
            sender_key_id="b" * 64,
            nonce="e" * 43,
            expires_at=2000,
            envelope_json="{}",
        )
        assert False, "Expected duplicate transaction ID to fail"
    except Exception as exc:
        import sqlite3
        assert isinstance(exc, sqlite3.IntegrityError)

    # The second nonce must have rolled back with the failed transaction insert.
    recovered = store.save_signed(
        "different-transaction-id",
        '{"value":3}',
        "f" * 64,
        "hexagon-2",
        network_id="testnet",
        sender_key_id="b" * 64,
        nonce="e" * 43,
        expires_at=2000,
        envelope_json="{}",
    )
    assert recovered is not None
