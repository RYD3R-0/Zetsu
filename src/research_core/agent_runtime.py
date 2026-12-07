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
        attempt_no = self.store.count_task_attempts(task_id) + 1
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
                payload = {"error": "No handler registered for task type"}
                self.store.update_agent_task(
                    task_id, state="FAILED", output=payload
                )
                self.store.record_task_attempt(
                    task_id,
                    engagement_id=engagement_id,
                    attempt_no=attempt_no,
                    state="FAILED",
                    reason="NoHandler",
                    output=payload,
                )
                return AgentExecution(task_id=task_id, state="FAILED", output=payload)
            self.store.update_agent_task(task_id, state="RUNNING")
            self.store.record_task_attempt(
                task_id,
                engagement_id=engagement_id,
                attempt_no=attempt_no,
                state="RUNNING",
                reason="execution started",
            )
            task_input = json.loads(str(task["input_json"]))
            isolated_input = dict(task_input)
            try:
                output = handler(isolated_input)
                if not isinstance(output, dict):
                    raise TypeError("Agent task output must be a JSON object")
                # Validate before marking the task completed: serialization errors
                # otherwise leave it RUNNING after the lease has been released.
                json.dumps(output, allow_nan=False)
            except Exception as exc:
                payload = {"error": type(exc).__name__, "message": str(exc)}
                if self.store.get_recovery_epoch(engagement_id) != start_epoch:
                    payload = {"error": "RECOVERY_EPOCH_CHANGED"}
                    self.store.update_agent_task(
                        task_id, state="BLOCKED", output=payload
                    )
                    self.store.record_task_attempt(
                        task_id,
                        engagement_id=engagement_id,
                        attempt_no=attempt_no,
                        state="BLOCKED",
                        reason="recovery epoch changed",
                        output=payload,
                    )
                    return AgentExecution(task_id=task_id, state="BLOCKED", output=payload)
                self.store.update_agent_task(task_id, state="FAILED", output=payload)
                self.store.record_task_attempt(
                    task_id,
                    engagement_id=engagement_id,
                    attempt_no=attempt_no,
                    state="FAILED",
                    reason=type(exc).__name__,
                    output=payload,
                )
                return AgentExecution(task_id=task_id, state="FAILED", output=payload)
            if self.store.get_recovery_epoch(engagement_id) != start_epoch:
                payload = {"error": "RECOVERY_EPOCH_CHANGED"}
                self.store.update_agent_task(task_id, state="BLOCKED", output=payload)
                self.store.record_task_attempt(
                    task_id,
                    engagement_id=engagement_id,
                    attempt_no=attempt_no,
                    state="BLOCKED",
                    reason="recovery epoch changed",
                    output=payload,
                )
                return AgentExecution(task_id=task_id, state="BLOCKED", output=payload)
            self.store.update_agent_task(task_id, state="COMPLETED", output=output)
            self.store.record_task_attempt(
                task_id,
                engagement_id=engagement_id,
                attempt_no=attempt_no,
                state="COMPLETED",
                reason="execution completed",
                output=output,
            )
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


class TaskRepairService:
    """Classifies failed tasks and safely retries only transient failures."""

    TRANSIENT_ERRORS = {"OSError", "TimeoutError", "ConnectionError", "BlockingIOError"}
    PERMANENT_ERRORS = {"ValueError", "KeyError", "TypeError"}

    def __init__(self, store: Store):
        self.store = store

    def classify(self, task_id: str) -> str:
        task = self.store.get_agent_task(task_id)
        if task is None:
            raise KeyError("Agent task does not exist")
        if task["state"] == "RUNNING":
            return "UNKNOWN_EFFECT"
        if task["state"] == "COMPLETED":
            return "COMPLETED"
        attempts = self.store.list_task_attempts(task_id)
        last = attempts[-1] if attempts else None
        if last is not None:
            if last["state"] == "BLOCKED":
                if "RECOVERY_EPOCH_CHANGED" in str(last["output_json"]):
                    return "RECOVERY_REQUIRED"
                return "NEEDS_RESEARCHER"
            output = json.loads(str(last["output_json"]))
            error = str(output.get("error", ""))
            if error == "PermissionError":
                return "BLOCKED_BY_POLICY"
            if error in self.TRANSIENT_ERRORS:
                return "TRANSIENT_FAILURE"
            if error in self.PERMANENT_ERRORS:
                return "PERMANENT_FAILURE"
            return "NEEDS_RESEARCHER"
        if task["state"] == "FAILED":
            return "PERMANENT_FAILURE"
        return "UNKNOWN_EFFECT"

    def retry(
        self,
        task_id: str,
        *,
        max_attempts: int = 3,
        backoff_seconds: float = 0.0,
    ) -> dict[str, object]:
        if max_attempts <= 0:
            raise ValueError("Retry budget must be positive")
        classification = self.classify(task_id)
        if classification != "TRANSIENT_FAILURE":
            raise ValueError(
                f"Task is not safely retryable: {classification}"
            )
        attempts = self.store.count_task_attempts(task_id)
        if attempts >= max_attempts:
            raise ValueError("Retry budget exhausted")
        if backoff_seconds > 0:
            import time

            time.sleep(backoff_seconds)
        task = self.store.update_agent_task(
            task_id,
            state="READY",
            output={
                "retry": True,
                "previous_attempts": attempts,
                "classification": classification,
            },
        )
        return {
            "task_id": task_id,
            "state": task["state"],
            "attempts": attempts,
            "classification": classification,
        }

    def history(self, task_id: str) -> list[dict[str, object]]:
        return self.store.list_task_attempts(task_id)
