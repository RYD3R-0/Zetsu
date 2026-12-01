"""Local structured-event dispatcher.

Consumers are ordinary local callables keyed by event type. Each consumer has a
durable per-Engagement offset so restarting an orchestration pass does not
replay already-handled events. Failed handlers stop the batch and leave the
offset before the failed event.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass
from typing import Callable

from research_core.store import Store


@dataclass(frozen=True)
class DispatchReport:
    consumer: str
    consumed: int
    handled: int
    failures: int
    last_rowid: int
    stop_reason: str | None


class EventDispatcher:
    def __init__(self, store: Store):
        self.store = store
        self._handlers: dict[str, list[Callable[[dict[str, object]], None]]] = {}
        self._locks: dict[str, threading.RLock] = {}
        self._locks_guard = threading.Lock()

    def _consumer_lock(self, consumer_name: str) -> threading.RLock:
        with self._locks_guard:
            return self._locks.setdefault(consumer_name, threading.RLock())

    def subscribe(
        self, event_type: str, handler: Callable[[dict[str, object]], None]
    ) -> None:
        if not event_type.strip():
            raise ValueError("Event type is required")
        self._handlers.setdefault(event_type, []).append(handler)

    def dispatch(
        self,
        engagement_id: str,
        *,
        consumer_name: str,
        limit: int = 100,
    ) -> DispatchReport:
        if not consumer_name.strip():
            raise ValueError("Consumer name is required")
        with self._consumer_lock(consumer_name):
            return self._dispatch_locked(
                engagement_id, consumer_name=consumer_name, limit=limit
            )

    def _dispatch_locked(
        self,
        engagement_id: str,
        *,
        consumer_name: str,
        limit: int,
    ) -> DispatchReport:
        offset = self.store.get_consumer_offset(consumer_name, engagement_id)
        events = self.store.events_after(engagement_id, offset, limit=limit)
        consumed = 0
        handled = 0
        failures = 0
        stop_reason: str | None = None
        for event in events:
            event_type = str(event["event_type"])
            payload = json.loads(str(event["payload_json"]))
            handlers = self._handlers.get(event_type, [])
            try:
                for handler in handlers:
                    handler(payload)
            except Exception as exc:
                failures += 1
                stop_reason = (
                    f"Handler for {event_type} failed: {type(exc).__name__}"
                )
                break
            consumed += 1
            handled += 1 if handlers else 0
            offset = int(event["event_rowid"])
            self.store.set_consumer_offset(consumer_name, engagement_id, offset)
        return DispatchReport(
            consumer=consumer_name,
            consumed=consumed,
            handled=handled,
            failures=failures,
            last_rowid=offset,
            stop_reason=stop_reason,
        )
