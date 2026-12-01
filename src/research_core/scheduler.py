"""Local mock execution scheduler with centrally enforced limits."""
from __future__ import annotations

from dataclasses import dataclass

from research_core.domain import EngagementState, ExecutionResult, OperationIntent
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

    def __init__(self, engine: ExecutionEngine, *, max_operations: int = 32):
        if max_operations <= 0:
            raise ValueError("max_operations must be positive")
        self.engine = engine
        self.max_operations = max_operations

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
