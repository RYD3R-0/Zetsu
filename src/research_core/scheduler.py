"""Local mock execution scheduler with centrally enforced limits."""
from __future__ import annotations

from dataclasses import dataclass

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
    ):
        if max_operations <= 0 or max_per_origin <= 0:
            raise ValueError("Scheduler limits must be positive")
        self.engine = engine
        self.max_operations = max_operations
        self.max_per_origin = max_per_origin

    def run_queue(
        self,
        engagement_id: str,
        operations: list[ScheduledOperation],
    ) -> ScheduleReport:
        if len(operations) > self.max_operations:
            raise ValueError("Operation queue exceeds the configured limit")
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
            target = parse_target_url(operation.intent.url)
            origin = f"{target.scheme}://{target.host}:{target.port}"
            if origin_counts.get(origin, 0) >= self.max_per_origin:
                skipped = len(operations) - index
                stop_reason = f"Per-origin operation limit reached for {origin}"
                break
            origin_counts[origin] = origin_counts.get(origin, 0) + 1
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
