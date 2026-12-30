"""At-least-once projection of fenced membership commit events."""
from __future__ import annotations

from typing import Any

from .consumer import CommandConsumer
from .fencing import CoordinatorFenceStore
from .membership import MembershipLedger


class MembershipProjectionConsumer:
    """Project MEMBERSHIP_COMMIT events and checkpoint only after success.

    Other command types are deliberately ignored but acknowledged, allowing
    this consumer to share the ordered command journal with other subsystems.
    Membership events are validated and applied idempotently by the ledger.
    """

    def __init__(
        self,
        command_store: CoordinatorFenceStore,
        ledger: MembershipLedger,
        consumer_id: str,
        *,
        group_id: str = "default",
        batch_size: int = 100,
    ) -> None:
        if ledger.group_id != group_id:
            raise ValueError("consumer group must match membership ledger")
        self.ledger = ledger
        self.ledger.set_command_source(command_store)
        self.consumer = CommandConsumer(
            command_store, consumer_id, self._handle,
            group_id=group_id, batch_size=batch_size,
        )

    def _handle(self, event: dict[str, Any]) -> None:
        payload = event.get("payload")
        if isinstance(payload, dict) and payload.get("type") == "MEMBERSHIP_COMMIT":
            self.ledger.apply_commit_event(event)

    def run_once(self) -> int:
        """Process at most one page; failures propagate without checkpointing."""
        return self.consumer.run_once()
