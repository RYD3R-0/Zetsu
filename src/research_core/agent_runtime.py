"""Deterministic local Agent task runtime.

Handlers are ordinary local Python callables. No model or network call is made.
The runtime enforces task state, role registration, dependency readiness, and
per-task input isolation.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Callable

from research_core.capabilities import capability_profile
from research_core.store import Store


@dataclass(frozen=True)
class AgentExecution:
    task_id: str
    state: str
    output: dict[str, object]


class AgentRuntime:
    def __init__(self, store: Store):
        self.store = store
        self._handlers: dict[str, Callable[[dict[str, object]], dict[str, object]]] = {}

    def register(
        self,
        task_type: str,
        handler: Callable[[dict[str, object]], dict[str, object]],
    ) -> None:
        self._handlers[task_type] = handler

    def run_task(self, task_id: str) -> AgentExecution:
        task = self.store.get_agent_task(task_id)
        if task is None:
            raise KeyError("Agent task does not exist")
        if task["state"] not in {"QUEUED", "READY"}:
            raise ValueError("Only a queued/ready task can execute")
        capability_profile(str(task["role"]))
        ready_ids = {
            item["task_id"] for item in self.store.ready_tasks(str(task["engagement_id"]))
        }
        if task_id not in ready_ids:
            raise ValueError("Task dependencies are not complete")
        handler = self._handlers.get(str(task["task_type"]))
        if handler is None:
            self.store.update_agent_task(
                task_id,
                state="FAILED",
                output={"error": "No handler registered for task type"},
            )
            return AgentExecution(task_id=task_id, state="FAILED", output={})
        self.store.update_agent_task(task_id, state="RUNNING")
        task_input = json.loads(str(task["input_json"]))
        isolated_input = dict(task_input)
        try:
            output = handler(isolated_input)
        except Exception as exc:
            payload = {"error": type(exc).__name__, "message": str(exc)}
            self.store.update_agent_task(task_id, state="FAILED", output=payload)
            return AgentExecution(task_id=task_id, state="FAILED", output=payload)
        self.store.update_agent_task(task_id, state="COMPLETED", output=output)
        return AgentExecution(task_id=task_id, state="COMPLETED", output=output)

    def run_ready(self, engagement_id: str, *, limit: int = 10) -> list[AgentExecution]:
        if limit <= 0:
            raise ValueError("Execution limit must be positive")
        executions: list[AgentExecution] = []
        for _ in range(limit):
            ready = self.store.ready_tasks(engagement_id)
            if not ready:
                break
            executions.append(self.run_task(str(ready[0]["task_id"])))
        return executions
