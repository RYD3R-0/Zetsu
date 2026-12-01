"""Deterministic local Agent task runtime.

Handlers are ordinary local Python callables. No model or network call is made.
The runtime enforces task state, role registration, dependency readiness, and
per-task input isolation.
"""
from __future__ import annotations

import json
import uuid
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
    def __init__(
        self,
        store: Store,
        *,
        owner_id: str | None = None,
        lease_ttl_seconds: float = 120.0,
    ):
        if lease_ttl_seconds <= 0:
            raise ValueError("Task lease TTL must be positive")
        self.store = store
        self.owner_id = owner_id or uuid.uuid4().hex
        self.lease_ttl_seconds = lease_ttl_seconds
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
        engagement_id = str(task["engagement_id"])
        start_epoch = self.store.get_recovery_epoch(engagement_id)
        if not self.store.acquire_task_lease(
            task_id,
            owner_id=self.owner_id,
            ttl_seconds=self.lease_ttl_seconds,
        ):
            raise ValueError("Task is leased by another worker")
        try:
            if task["state"] not in {"QUEUED", "READY"}:
                raise ValueError("Only a queued/ready task can execute")
            capability_profile(str(task["role"]))
            ready_ids = {
                item["task_id"]
                for item in self.store.ready_tasks(str(task["engagement_id"]))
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
                if self.store.get_recovery_epoch(engagement_id) != start_epoch:
                    payload = {"error": "RECOVERY_EPOCH_CHANGED"}
                    self.store.update_agent_task(
                        task_id, state="BLOCKED", output=payload
                    )
                    return AgentExecution(task_id=task_id, state="BLOCKED", output=payload)
                self.store.update_agent_task(task_id, state="FAILED", output=payload)
                return AgentExecution(task_id=task_id, state="FAILED", output=payload)
            if self.store.get_recovery_epoch(engagement_id) != start_epoch:
                payload = {"error": "RECOVERY_EPOCH_CHANGED"}
                self.store.update_agent_task(task_id, state="BLOCKED", output=payload)
                return AgentExecution(task_id=task_id, state="BLOCKED", output=payload)
            self.store.update_agent_task(task_id, state="COMPLETED", output=output)
            return AgentExecution(task_id=task_id, state="COMPLETED", output=output)
        finally:
            self.store.release_task_lease(task_id, owner_id=self.owner_id)

    def run_ready(self, engagement_id: str, *, limit: int = 10) -> list[AgentExecution]:
        if limit <= 0:
            raise ValueError("Execution limit must be positive")
        executions: list[AgentExecution] = []
        for _ in range(limit):
            ready = self.store.ready_tasks(engagement_id)
            if not ready:
                break
            try:
                executions.append(self.run_task(str(ready[0]["task_id"])))
            except ValueError as exc:
                message = str(exc)
                if (
                    "leased by another worker" in message
                    or "queued/ready task" in message
                    or "dependencies are not complete" in message
                ):
                    # Another worker won the claim between readiness lookup and
                    # lease acquisition; continue with the next ready task.
                    continue
                raise
        return executions
