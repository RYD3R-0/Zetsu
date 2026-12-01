"""Local mock execution scheduler with centrally enforced limits."""
from __future__ import annotations

import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from research_core.domain import EngagementState, ExecutionResult, OperationIntent, parse_target_url
from research_core.execution import ExecutionEngine


@dataclass(frozen=True)
class ScheduledOperation:
    intent: OperationIntent
    approval_id: str | None = None


@dataclass(frozen=True)
class ScheduleReport:
    executed: tuple[ExecutionResult, ...]
    skipped: int
    stop_reason: str | None


class ExecutionScheduler:
    """Serial, deterministic scheduler for mock-only operations.

    The scheduler is deliberately synchronous. A future live scheduler needs a
    separate concurrency/effect review; this implementation enforces operation
    limits and stop conditions before each dispatch.
    """

    def __init__(
        self,
        engine: ExecutionEngine,
        *,
        max_operations: int = 32,
        max_per_origin: int = 8,
        max_per_window: int | None = None,
        window_seconds: float = 60.0,
        persistent_rate_limit: bool = False,
        scheduler_key: str = "default",
    ):
        if max_operations <= 0 or max_per_origin <= 0:
            raise ValueError("Scheduler limits must be positive")
        if max_per_window is not None and max_per_window <= 0:
            raise ValueError("Window operation limit must be positive")
        if window_seconds <= 0:
            raise ValueError("Window duration must be positive")
        if not scheduler_key.strip():
            raise ValueError("Scheduler key is required")
        self.engine = engine
        self.persistent_rate_limit = persistent_rate_limit
        self.scheduler_key = scheduler_key.strip()
        self.max_operations = max_operations
        self.max_per_origin = max_per_origin
        self.max_per_window = max_per_window
        self.window_seconds = window_seconds
        self._window: deque[float] = deque()
        self._lock = threading.Lock()

    def _window_full(
        self, now: float, *, engagement_id: str, origin: str
    ) -> bool:
        if self.max_per_window is None:
            return False
        if self.persistent_rate_limit:
            since = (
                datetime.now(timezone.utc)
                - timedelta(seconds=self.window_seconds)
            ).isoformat()
            count = self.engine.store.count_scheduler_rate_events(
                scheduler_key=self.scheduler_key,
                engagement_id=engagement_id,
                origin=origin,
                since=since,
            )
            return count >= self.max_per_window
        while self._window and now - self._window[0] >= self.window_seconds:
            self._window.popleft()
        return len(self._window) >= self.max_per_window

    def run_queue(
        self,
        engagement_id: str,
        operations: list[ScheduledOperation],
    ) -> ScheduleReport:
        if len(operations) > self.max_operations:
            raise ValueError("Operation queue exceeds the configured limit")
        with self._lock:
            return self._run_queue_locked(engagement_id, operations)

    def _run_queue_locked(
        self,
        engagement_id: str,
        operations: list[ScheduledOperation],
    ) -> ScheduleReport:
        results: list[ExecutionResult] = []
        skipped = 0
        stop_reason: str | None = None
        origin_counts: dict[str, int] = {}
        for index, operation in enumerate(operations):
            engagement = self.engine.store.get_engagement(engagement_id)
            if (
                engagement is None
                or engagement.state is not EngagementState.ACTIVE
                or self.engine.store.is_global_kill_switch_active()
            ):
                skipped = len(operations) - index
                stop_reason = "Engagement is not active or the global kill switch is enabled"
                break
            now = time.monotonic()
            target = parse_target_url(operation.intent.url)
            origin = f"{target.scheme}://{target.host}:{target.port}"
            if self._window_full(
                now, engagement_id=engagement_id, origin=origin
            ):
                skipped = len(operations) - index
                stop_reason = (
                    f"Time-window operation limit of {self.max_per_window} "
                    f"per {self.window_seconds:g}s reached"
                )
                break
            if origin_counts.get(origin, 0) >= self.max_per_origin:
                skipped = len(operations) - index
                stop_reason = f"Per-origin operation limit reached for {origin}"
                break
            origin_counts[origin] = origin_counts.get(origin, 0) + 1
            if self.persistent_rate_limit:
                self.engine.store.record_scheduler_rate_event(
                    scheduler_key=self.scheduler_key,
                    engagement_id=engagement_id,
                    origin=origin,
                )
            self._window.append(now)
            results.append(
                self.engine.execute(
                    operation.intent,
                    approval_id=operation.approval_id,
                )
            )
        return ScheduleReport(
            executed=tuple(results),
            skipped=skipped,
            stop_reason=stop_reason,
        )
