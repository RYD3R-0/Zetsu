"""Provider-agnostic model registry and agent task management.

No model-provider call is made. Selection is deterministic metadata only.
"""
from __future__ import annotations

from dataclasses import dataclass

from research_core.entities import AgentRole
from research_core.store import Store


@dataclass(frozen=True)
class ModelProfile:
    model_id: str
    provider: str
    strengths: tuple[str, ...]
    available: bool = True


class ModelRegistry:
    def __init__(self, models: list[ModelProfile] | None = None):
        self.models = models or [
            ModelProfile("local-reasoning", "local-mock", ("hunting", "hypothesis", "critic")),
            ModelProfile("local-structured", "local-mock", ("recon", "execution", "report")),
            ModelProfile("local-verification", "local-mock", ("verification", "evidence")),
        ]

    def select(self, task_type: str) -> ModelProfile:
        for model in self.models:
            if model.available and task_type in model.strengths:
                return model
        available = [model for model in self.models if model.available]
        if not available:
            raise RuntimeError("No model is available")
        return available[0]


class AgentTaskManager:
    """Creates isolated task records; it never runs an Agent."""

    def __init__(self, store: Store, registry: ModelRegistry | None = None):
        self.store = store
        self.registry = registry or ModelRegistry()

    def queue(
        self,
        engagement_id: str,
        *,
        role: AgentRole,
        task_type: str,
        task_input: dict[str, object],
        depends_on: list[str] | None = None,
    ) -> dict[str, object]:
        model = self.registry.select(task_type)
        payload = dict(task_input)
        payload["selected_model"] = model.model_id
        payload["provider"] = model.provider
        task = self.store.create_agent_task(
            engagement_id,
            role=role.value,
            task_type=task_type,
            task_input=payload,
        )
        for dependency in depends_on or []:
            self.store.add_task_dependency(str(task["task_id"]), dependency)
        state = "QUEUED" if depends_on else "READY"
        self.store.update_agent_task(
            str(task["task_id"]),
            state=state,
            output={"selected_model": model.model_id},
        )
        return self.store.get_agent_task(str(task["task_id"]))  # type: ignore[return-value]
