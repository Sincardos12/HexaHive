"""At-least-once command journal consumer for the local fencing prototype."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from .fencing import CoordinatorFenceStore


class CommandConsumer:
    """Process one bounded journal page and checkpoint after each success.

    The handler must be idempotent: a crash after its side effect but before
    acknowledge() can cause the same command to be delivered again.
    """

    def __init__(
        self,
        store: CoordinatorFenceStore,
        consumer_id: str,
        handler: Callable[[dict[str, Any]], None],
        *,
        group_id: str = "default",
        batch_size: int = 100,
    ) -> None:
        store._validate_id(consumer_id, "consumer_id")
        store._validate_id(group_id, "group_id", 128)
        if not callable(handler):
            raise ValueError("handler must be callable")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= 1000:
            raise ValueError("batch_size must be an integer between 1 and 1000")
        self.store = store
        self.consumer_id = consumer_id
        self.handler = handler
        self.group_id = group_id
        self.batch_size = batch_size

    def run_once(self) -> int:
        """Handle at most one page; propagate handler failures without acking."""
        cursor = self.store.checkpoint(self.consumer_id, self.group_id)
        events = self.store.commands(
            self.group_id, after_event_id=cursor, limit=self.batch_size
        )
        processed = 0
        for event in events:
            self.handler(event)
            self.store.acknowledge(
                self.consumer_id, event["event_id"], group_id=self.group_id
            )
            processed += 1
        return processed
