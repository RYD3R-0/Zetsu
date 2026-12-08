"""The agent ecosystem as it actually is, for the control centre.

Everything here reads persisted state. Nothing is invented: an agent appears
because the roster declares it, its state comes from the tasks the orchestrator
actually queued, and its activity comes from real events. A page that showed
plausible-looking agents doing plausible-looking work would be worse than an empty
page, because an operator would trust it.

The roster is the fixed part
----------------------------

`SPECIALIST_ROSTER` declares twelve specialists with an explicit contract each --
whether it is advisory, whether it holds execution authority, and whether it uses a
model provider at all. That last flag matters for the dashboard: a specialist that
never calls a model should not offer a model selector, and showing one would imply
a capability that does not exist.

State is derived, not stored
----------------------------

An agent has no lifecycle row of its own. Its state is a function of the tasks
queued for its role:

    RUNNING    a task is in RUNNING
    QUEUED     a task is in QUEUED or READY
    FAILED     the most recent task failed and none is active
    BLOCKED    the most recent task is blocked
    IDLE       tasks exist and all are terminal
    DORMANT    no task has ever been queued

Deriving rather than storing is deliberate. A stored agent state would be a second
source of truth that can disagree with the task table, and the disagreement would be
invisible until someone acted on it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from research_core.agent_models import AgentModelAssigner
from research_core.provider_readiness import SPECIALIST_ROSTER
from research_core.store import Store


class AgentState(StrEnum):
    """What an agent is doing, derived from its tasks."""

    DORMANT = "DORMANT"
    IDLE = "IDLE"
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    BLOCKED = "BLOCKED"
    FAILED = "FAILED"


# Which specialist identifiers have a task role of the same name. The roster and
# the AgentRole enum are separate vocabularies; this maps the ones that coincide
# and marks the rest as advisory-only, which is what they are.
_TASK_ROLE_ALIASES = {
    "METHODOLOGY_RESEARCH": "LEARNING",
    "BLIND_SPOT_RESEARCH": "LEARNING",
    "CROSS_AGENT_SYNTHESIS": "ORCHESTRATOR",
}

# Derived from the store's own closed vocabulary rather than restated here. The
# two drifted independently otherwise: the store is the writer that enforces the
# vocabulary, so it is the authority, and a state added there must not silently
# become "terminal" in this projection.
from research_core.research_store import _AGENT_TASK_STATES as _TASK_STATES

_ACTIVE_STATES = frozenset({"RUNNING"})
_PENDING_STATES = frozenset({"QUEUED", "READY"})
# Every state the store can write is accounted for in exactly one bucket, so a new
# state cannot fall through the `IDLE` branch by accident.
_TERMINAL_STATES = frozenset({"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"})


def _assert_vocabulary_is_covered() -> None:
    """Fail at import if the store gains a state this module does not classify.

    A silent fall-through would report an unknown in-flight state as IDLE, which is
    the most reassuring possible answer and therefore the most dangerous one.
    """
    classified = _ACTIVE_STATES | _PENDING_STATES | _TERMINAL_STATES
    unclassified = set(_TASK_STATES) - classified
    if unclassified:
        raise RuntimeError(
            "agent_ecosystem does not classify task state(s): "
            + ", ".join(sorted(unclassified))
        )


_assert_vocabulary_is_covered()


@dataclass(frozen=True)
class AgentSnapshot:
    """One agent, as the control centre needs it."""

    specialist_id: str
    task_role: str
    state: AgentState
    advisory_only: bool
    execution_authority: bool
    uses_model_provider: bool
    model_id: str
    model_source: str
    model_available: bool
    active_task: dict[str, Any] | None
    queued: int
    completed: int
    failed: int
    last_activity: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "specialist_id": self.specialist_id,
            "task_role": self.task_role,
            "state": self.state.value,
            "advisory_only": self.advisory_only,
            "execution_authority": self.execution_authority,
            "uses_model_provider": self.uses_model_provider,
            "model_id": self.model_id,
            "model_source": self.model_source,
            "model_available": self.model_available,
            "active_task": self.active_task,
            "queued": self.queued,
            "completed": self.completed,
            "failed": self.failed,
            "last_activity": self.last_activity,
        }


class AgentEcosystem:
    """Reads the roster, the task table and the model assignments together."""

    def __init__(self, store: Store, *, assigner: AgentModelAssigner | None = None):
        self.store = store
        self.assigner = assigner or AgentModelAssigner(store)

    def snapshots(self, engagement_id: str) -> list[AgentSnapshot]:
        tasks = self.store.list_agent_tasks(engagement_id)
        by_role: dict[str, list[dict[str, Any]]] = {}
        for task in tasks:
            by_role.setdefault(str(task["role"]), []).append(task)
        results: list[AgentSnapshot] = []
        for contract in SPECIALIST_ROSTER:
            role = _TASK_ROLE_ALIASES.get(contract.specialist_id, contract.specialist_id)
            role_tasks = sorted(
                by_role.get(role, []), key=lambda item: str(item["created_at"])
            )
            state, active = self._state(role_tasks)
            effective = self.assigner.effective(
                contract.specialist_id, task_type=contract.task_type
            )
            results.append(
                AgentSnapshot(
                    specialist_id=contract.specialist_id,
                    task_role=role,
                    state=state,
                    advisory_only=contract.advisory_only,
                    execution_authority=contract.execution_authority,
                    uses_model_provider=contract.uses_model_provider,
                    model_id=effective.model_id,
                    model_source=effective.source,
                    model_available=effective.available,
                    active_task=active,
                    queued=sum(
                        1 for t in role_tasks if str(t["state"]) in _PENDING_STATES
                    ),
                    completed=sum(
                        1 for t in role_tasks if str(t["state"]) == "COMPLETED"
                    ),
                    failed=sum(1 for t in role_tasks if str(t["state"]) == "FAILED"),
                    last_activity=str(role_tasks[-1]["updated_at"]) if role_tasks else "",
                )
            )
        return results

    @staticmethod
    def _state(
        tasks: list[dict[str, Any]],
    ) -> tuple[AgentState, dict[str, Any] | None]:
        if not tasks:
            return AgentState.DORMANT, None
        for task in reversed(tasks):
            if str(task["state"]) in _ACTIVE_STATES:
                return AgentState.RUNNING, task
        for task in tasks:
            if str(task["state"]) in _PENDING_STATES:
                return AgentState.QUEUED, task
        latest = tasks[-1]
        state = str(latest["state"])
        if state == "FAILED":
            return AgentState.FAILED, latest
        if state == "BLOCKED":
            return AgentState.BLOCKED, latest
        return AgentState.IDLE, None

    # -- delegation graph --------------------------------------------------
    def delegation_edges(self, engagement_id: str) -> list[dict[str, str]]:
        """Who handed work to whom, from the task dependency table.

        An edge only exists where a real dependency was recorded, so the graph is
        a record of delegation rather than an inferred org chart.
        """
        tasks = {str(t["task_id"]): t for t in self.store.list_agent_tasks(engagement_id)}
        edges: list[dict[str, str]] = []
        for dependency in self.store.list_task_dependencies(engagement_id):
            parent = tasks.get(str(dependency.get("depends_on_task_id") or ""))
            child = tasks.get(str(dependency.get("task_id") or ""))
            if parent is None or child is None:
                continue
            edges.append(
                {
                    "from": str(parent["role"]),
                    "to": str(child["role"]),
                    "task_id": str(child["task_id"]),
                    "task_type": str(child["task_type"]),
                    "state": str(child["state"]),
                }
            )
        return edges

    # -- activity timeline -------------------------------------------------
    def activity(self, engagement_id: str, specialist_id: str) -> list[dict[str, Any]]:
        """Everything this agent did, from events and task records.

        Two sources are merged because neither alone tells the story: task rows
        carry the current state and the assigned model, while events carry the
        transitions and the reasons. Sorted oldest first so a reader can follow
        the sequence.
        """
        contract = next(
            (c for c in SPECIALIST_ROSTER if c.specialist_id == specialist_id), None
        )
        if contract is None:
            raise KeyError(f"Unknown specialist {specialist_id!r}")
        role = _TASK_ROLE_ALIASES.get(specialist_id, specialist_id)
        timeline: list[dict[str, Any]] = []
        for task in self.store.list_agent_tasks(engagement_id):
            if str(task["role"]) != role:
                continue
            timeline.append(
                {
                    "at": str(task["created_at"]),
                    "kind": "TASK",
                    "task_id": str(task["task_id"]),
                    "task_type": str(task["task_type"]),
                    "state": str(task["state"]),
                    "detail": self._task_detail(task),
                }
            )
        for event in self.store.list_system_events(engagement_id):
            payload = event.get("payload")
            if not isinstance(payload, dict):
                try:
                    payload = json.loads(str(event.get("payload_json") or "{}"))
                except (TypeError, ValueError):
                    payload = {}
            if str(payload.get("role") or "") != role:
                continue
            timeline.append(
                {
                    "at": str(event.get("occurred_at") or ""),
                    "kind": "EVENT",
                    "task_id": str(payload.get("task_id") or ""),
                    "task_type": str(event.get("event_type") or ""),
                    "state": str(payload.get("state") or ""),
                    "detail": str(payload.get("reason") or "")[:400],
                }
            )
        timeline.sort(key=lambda item: item["at"])
        return timeline

    @staticmethod
    def _task_detail(task: dict[str, Any]) -> str:
        try:
            payload = json.loads(str(task.get("input_json") or "{}"))
        except (TypeError, ValueError):
            return ""
        if not isinstance(payload, dict):
            return ""
        parts = [
            f"model={payload.get('selected_model', '?')}",
            f"provider={payload.get('provider', '?')}",
        ]
        if payload.get("feature_id"):
            parts.append(f"feature={payload['feature_id']}")
        return "; ".join(parts)
