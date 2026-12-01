"""Local recovery helpers for mock-only operations.

Recovery does not replay operations. It identifies operations whose latest
durable state is STARTED and marks them as requiring researcher-visible
recovery, preserving history.
"""
from __future__ import annotations

from dataclasses import dataclass

from research_core.domain import ExecutionStatus
from research_core.store import Store


@dataclass(frozen=True)
class RecoveryReport:
    scanned: int
    marked: tuple[str, ...]


class RecoveryService:
    def __init__(self, store: Store, *, stale_after_seconds: int = 0):
        self.store = store
        self.stale_after_seconds = stale_after_seconds

    def recover_started_operations(self, engagement_id: str | None = None) -> RecoveryReport:
        operations = self.store.list_execution_operations(engagement_id)
        marked: list[str] = []
        for operation in operations:
            if operation["execution_status"] != ExecutionStatus.STARTED.value:
                continue
            operation_id = str(operation["operation_id"])
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.STARTED,
                new_status=ExecutionStatus.RECOVERY_REQUIRED,
                details={
                    "recovery": "server-restart-or-interruption",
                    "replay_permitted": False,
                },
            )
            marked.append(operation_id)
        return RecoveryReport(scanned=len(operations), marked=tuple(marked))
