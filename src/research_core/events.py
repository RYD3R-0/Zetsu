"""Local structured-event dispatcher.

Consumers are ordinary local callables keyed by event type. Each consumer has a
durable per-Engagement offset so restarting an orchestration pass does not
replay already-handled events. Failed handlers stop the batch and leave the
offset before the failed event.
"""
from __future__ import annotations

import json
import threading
import uuid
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
    lease_acquired: bool = True


class EventDispatcher:
    # A single dispatch must be able to drain a normal engagement's event
    # backlog. A smaller fixed batch (previously 100) could starve a lifecycle
    # event that is published last (e.g. ENGAGEMENT_AWAITING_RESEARCHER) when a
    # pass emits more than the batch, so a consumer would not observe it until a
    # later call. The cap still bounds one pass; consumers may call repeatedly.
    DEFAULT_DISPATCH_LIMIT = 1000

    def __init__(
        self,
        store: Store,
        *,
        owner_id: str | None = None,
        lease_ttl_seconds: float = 60.0,
    ):
        if lease_ttl_seconds <= 0:
            raise ValueError("Event lease TTL must be positive")
        self.store = store
        self.owner_id = owner_id or uuid.uuid4().hex
        self.lease_ttl_seconds = lease_ttl_seconds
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
        limit: int = DEFAULT_DISPATCH_LIMIT,
    ) -> DispatchReport:
        if not consumer_name.strip():
            raise ValueError("Consumer name is required")
        with self._consumer_lock(consumer_name):
            acquired = self.store.acquire_event_consumer_lease(
                consumer_name,
                engagement_id,
                owner_id=self.owner_id,
                ttl_seconds=self.lease_ttl_seconds,
            )
            if not acquired:
                return DispatchReport(
                    consumer=consumer_name,
                    consumed=0,
                    handled=0,
                    failures=0,
                    last_rowid=self.store.get_consumer_offset(
                        consumer_name, engagement_id
                    ),
                    stop_reason="CONSUMER_LEASE_HELD",
                    lease_acquired=False,
                )
            try:
                return self._dispatch_locked(
                    engagement_id, consumer_name=consumer_name, limit=limit
                )
            finally:
                self.store.release_event_consumer_lease(
                    consumer_name,
                    engagement_id,
                    owner_id=self.owner_id,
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
            event_rowid = int(event["event_rowid"])
            event_type = str(event["event_type"])
            payload = json.loads(str(event["payload_json"]))
            if self.store.has_event_receipt(
                consumer_name, engagement_id, event_rowid
            ):
                self.store.commit_event_progress(
                    consumer_name,
                    engagement_id,
                    event_rowid=event_rowid,
                    event_type=event_type,
                    status="DUPLICATE_SKIPPED",
                )
                offset = event_rowid
                consumed += 1
                continue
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
            offset = event_rowid
            self.store.commit_event_progress(
                consumer_name,
                engagement_id,
                event_rowid=event_rowid,
                event_type=event_type,
                status="HANDLED" if handlers else "SKIPPED",
            )
        return DispatchReport(
            consumer=consumer_name,
            consumed=consumed,
            handled=handled,
            failures=failures,
            last_rowid=offset,
            stop_reason=stop_reason,
        )
