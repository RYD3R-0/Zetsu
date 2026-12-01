"""Dependency-aware and bounded-parallel Agent task execution.

The orchestrator queues ordinary local Agent tasks, executes ready work through
the AgentRuntime, and can run a bounded independent batch in parallel. It does
not create unrestricted threads and it makes no model or network call beyond the
configured local handler.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from research_core.agent_runtime import AgentExecution, AgentRuntime
from research_core.agents import AgentTaskManager
from research_core.entities import AgentRole
from research_core.store import Store


@dataclass(frozen=True)
class TaskSpec:
    role: AgentRole
    task_type: str
    task_input: dict[str, object]
    depends_on_indexes: tuple[int, ...] = field(default_factory=tuple)


class TaskOrchestrator:
    def __init__(
        self,
        store: Store,
        runtime: AgentRuntime,
        manager: AgentTaskManager,
    ):
        self.store = store
        self.runtime = runtime
        self.manager = manager

    def run_specs(
        self,
        engagement_id: str,
        specs: list[TaskSpec],
        *,
        max_steps: int = 50,
    ) -> dict[str, object]:
        if max_steps <= 0:
            raise ValueError("Task workflow step limit must be positive")
        queued: list[dict[str, object]] = []
        for spec in specs:
            dependencies = [
                str(queued[index]["task_id"])
                for index in spec.depends_on_indexes
                if 0 <= index < len(queued)
            ]
            task = self.manager.queue(
                engagement_id,
                role=spec.role,
                task_type=spec.task_type,
                task_input=spec.task_input,
                depends_on=dependencies,
            )
            queued.append(task)
        self.store.publish_event(
            engagement_id,
            event_type="TASK_WORKFLOW_STARTED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={"tasks": len(queued)},
        )
        executions: list[AgentExecution] = []
        steps = 0
        while steps < max_steps:
            ready = self.store.ready_tasks(engagement_id)
            if not ready:
                break
            executions.append(self.runtime.run_task(str(ready[0]["task_id"])))
            steps += 1
        completed = sum(1 for item in executions if item.state == "COMPLETED")
        failed = sum(1 for item in executions if item.state != "COMPLETED")
        self.store.publish_event(
            engagement_id,
            event_type="TASK_WORKFLOW_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "tasks": len(queued),
                "executed": len(executions),
                "completed": completed,
                "failed": failed,
            },
        )
        return {
            "engagement_id": engagement_id,
            "tasks": len(queued),
            "executed": len(executions),
            "completed": completed,
            "failed": failed,
            "executions": executions,
        }

    def run_parallel(
        self,
        engagement_id: str,
        task_ids: list[str],
        *,
        max_workers: int = 4,
    ) -> dict[str, object]:
        if max_workers <= 0:
            raise ValueError("Parallel worker count must be positive")
        if not task_ids:
            return {"executed": 0, "completed": 0, "failed": 0, "executions": []}
        with ThreadPoolExecutor(max_workers=min(max_workers, len(task_ids))) as pool:
            futures = [
                pool.submit(self.runtime.run_task, task_id) for task_id in task_ids
            ]
            executions = [future.result() for future in futures]
        self.store.publish_event(
            engagement_id,
            event_type="TASK_BATCH_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "executed": len(executions),
                "workers": min(max_workers, len(task_ids)),
            },
        )
        return {
            "executed": len(executions),
            "completed": sum(1 for item in executions if item.state == "COMPLETED"),
            "failed": sum(1 for item in executions if item.state != "COMPLETED"),
            "executions": executions,
        }
