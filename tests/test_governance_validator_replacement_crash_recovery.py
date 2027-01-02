"""End-to-end destination crash recovery for fenced validator lifecycle actions."""

import multiprocessing
import os
import sqlite3

import pytest

from hexahive.governance_execution import GovernanceExecutionContext
from hexahive.governance_handlers import build_governance_handlers
from hexahive.governance_processor import GovernanceEventProcessor
from hexahive.validation import ValidatorRegistry
from tests.test_governance_revoke_handler import setup_revocation
from tests.test_governance_rotate_handler import setup_rotation
from tests.test_governance_role_change_handler import setup_role_change


def _crash_in_destination_transaction(processor, event, action):
    registry = processor.authority.registry
    original = processor.handlers[action]

    def crash_handler(item, execution_context):
        registry._now_ms = lambda: os._exit(47)
        original(item, execution_context)

    processor.handlers = {action: crash_handler}
    processor.process_next(event.network_id)
    os._exit(99)


def _action_setup(action, tmp_path):
    if action == "VALIDATOR_REVOKE":
        registry, authority, key_id, event, event_log = setup_revocation(tmp_path)
        return registry, authority, event, event_log, {"old_key_id": key_id}
    if action == "VALIDATOR_ROTATE":
        registry, authority, _, new_private, old_key_id, event, event_log = setup_rotation(tmp_path)
        return registry, authority, event, event_log, {
            "old_key_id": old_key_id,
            "new_key_id": registry.key_id(new_private.public_key()),
        }
    registry, authority, key_id, event, _, _, event_log, effective_at, *_ = setup_role_change(tmp_path)
    return registry, authority, event, event_log, {
        "old_key_id": key_id,
        "effective_at": effective_at,
    }


@pytest.mark.parametrize(
    "action",
    ["VALIDATOR_REVOKE", "VALIDATOR_ROTATE", "VALIDATOR_ROLE_CHANGE"],
)
def test_replacement_worker_recovers_each_validator_action_after_process_crash(
    tmp_path, action,
):
    registry, authority, event, event_log, details = _action_setup(action, tmp_path)
    inbox_path = str(tmp_path / "inbox.db")
    processor = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority),
        claim_lease_ms=300,
    )
    event_id = processor.ingest(event)

    crashed = multiprocessing.get_context("fork").Process(
        target=_crash_in_destination_transaction,
        args=(processor, event, action),
    )
    crashed.start()
    crashed.join(timeout=20)
    if crashed.is_alive():
        crashed.terminate()
        crashed.join(timeout=5)
    assert crashed.exitcode == 47

    interrupted = processor.get(event_id)
    assert interrupted["status"] == "APPLYING"
    assert interrupted["claim_generation"] == 1

    with sqlite3.connect(registry.db_path) as conn:
        old_rows = conn.execute(
            "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
            (details["old_key_id"],),
        ).fetchall()
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        fence = conn.execute(
            "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()

        if action == "VALIDATOR_ROTATE":
            new_rows = conn.execute(
                "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
                (details["new_key_id"],),
            ).fetchall()
        elif action == "VALIDATOR_ROLE_CHANGE":
            role_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
                (details["old_key_id"],),
            ).fetchone()[0]

    assert fence == (processor.worker_id, 1)
    assert receipt_count == 0
    assert old_rows == [("REGISTER",)]
    if action == "VALIDATOR_ROTATE":
        assert new_rows == []
    elif action == "VALIDATOR_ROLE_CHANGE":
        assert role_count == 0

    # A new processor takes generation 2 from the same authoritative inbox.
    with sqlite3.connect(inbox_path) as conn:
        conn.execute(
            "UPDATE governance_event_inbox SET lease_expires_at=0 WHERE event_id=?",
            (event_id,),
        )
    replacement = GovernanceEventProcessor(
        inbox_path, event_log, authority,
        build_governance_handlers(registry, authority),
        claim_lease_ms=300,
    )
    assert replacement.worker_id != processor.worker_id
    result = replacement.process_next(event.network_id)
    assert result["status"] == "APPLIED"
    assert result["claim_generation"] == 2

    with sqlite3.connect(registry.db_path) as conn:
        old_rows = conn.execute(
            "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
            (details["old_key_id"],),
        ).fetchall()
        receipt_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        fence = conn.execute(
            "SELECT worker_id,claim_generation FROM validator_registry_execution_fences WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()

        if action == "VALIDATOR_ROTATE":
            new_rows = conn.execute(
                "SELECT event_type FROM validator_registry_events WHERE key_id=? ORDER BY event_id",
                (details["new_key_id"],),
            ).fetchall()
        elif action == "VALIDATOR_ROLE_CHANGE":
            role_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
                (details["old_key_id"],),
            ).fetchone()[0]

    assert fence == (replacement.worker_id, 2)
    assert receipt_count == 1
    if action in {"VALIDATOR_REVOKE", "VALIDATOR_ROTATE"}:
        assert old_rows == [("REGISTER",), ("REVOKE",)]
    if action == "VALIDATOR_ROTATE":
        assert new_rows == [("REGISTER",)]
    elif action == "VALIDATOR_ROLE_CHANGE":
        assert old_rows == [("REGISTER",)]
        assert role_count == 1
        effective_at = details["effective_at"]
        assert registry.resolve(details["old_key_id"], at_time=effective_at - 1).roles == frozenset({"validator", "guardian"})
        assert registry.resolve(details["old_key_id"], at_time=effective_at + 1).roles == frozenset({"validator"})

    # The generation-1 worker is fenced out after generation 2 commits.
    stale_context = GovernanceExecutionContext.from_event(
        event, worker_id=processor.worker_id, claim_generation=1,
    )
    handler = build_governance_handlers(registry, authority)[action]
    with pytest.raises(ValueError, match="not the active destination fence"):
        handler(event, stale_context)

    # A later owner can replay the committed event; its receipt prevents duplicates.
    replay_context = GovernanceExecutionContext.from_event(
        event, worker_id="post-recovery-replay", claim_generation=3,
    )
    registry.install_execution_fence(replay_context)
    handler(event, replay_context)

    with sqlite3.connect(registry.db_path) as conn:
        replay_receipts = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_event_applications WHERE event_hash=?",
            (event.event_hash,),
        ).fetchone()[0]
        old_count = conn.execute(
            "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
            (details["old_key_id"],),
        ).fetchone()[0]
        if action == "VALIDATOR_ROTATE":
            new_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_events WHERE key_id=?",
                (details["new_key_id"],),
            ).fetchone()[0]
        if action == "VALIDATOR_ROLE_CHANGE":
            final_role_count = conn.execute(
                "SELECT COUNT(*) FROM validator_registry_role_events WHERE key_id=?",
                (details["old_key_id"],),
            ).fetchone()[0]

    assert replay_receipts == 1
    assert old_count == (2 if action in {"VALIDATOR_REVOKE", "VALIDATOR_ROTATE"} else 1)
    if action == "VALIDATOR_ROTATE":
        assert new_count == 1
    if action == "VALIDATOR_ROLE_CHANGE":
        assert final_role_count == 1
