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


class CoordinationCommandConsumer:
    """At-least-once consumer backed by any CoordinationAdapter journal.

    The handler must be idempotent because a crash after a side effect but
    before checkpoint acknowledgement can redeliver the same command.
    """

    def __init__(
        self,
        adapter,
        consumer_id: str,
        handler: Callable[[dict[str, Any]], None],
        *,
        group_id: str = "default",
        batch_size: int = 100,
    ) -> None:
        from .coordination import CoordinationAdapter

        if not isinstance(adapter, CoordinationAdapter):
            raise ValueError("adapter must implement CoordinationAdapter")
        if not isinstance(consumer_id, str) or not consumer_id.strip() or len(consumer_id) > 256:
            raise ValueError("consumer_id must be a non-empty string of at most 256 characters")
        if not isinstance(group_id, str) or not group_id.strip() or len(group_id) > 128:
            raise ValueError("group_id must be a non-empty string of at most 128 characters")
        if not callable(handler):
            raise ValueError("handler must be callable")
        if isinstance(batch_size, bool) or not isinstance(batch_size, int) or not 1 <= batch_size <= 1000:
            raise ValueError("batch_size must be an integer between 1 and 1000")
        self.adapter = adapter
        self.consumer_id = consumer_id
        self.handler = handler
        self.group_id = group_id
        self.batch_size = batch_size

    def run_once(self) -> int:
        cursor = self.adapter.read_checkpoint(self.consumer_id, self.group_id)
        events = self.adapter.read_commands(
            self.group_id, after_event_id=cursor, limit=self.batch_size
        )
        processed = 0
        for event in events:
            self.handler(event)
            self.adapter.acknowledge_checkpoint(
                self.consumer_id, event["event_id"], group_id=self.group_id
            )
            processed += 1
        return processed
