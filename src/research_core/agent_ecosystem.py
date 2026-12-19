"""The agent ecosystem as it actually is, for the control centre.

Everything here reads persisted state. Nothing is invented: an agent appears
because the roster declares it, its state comes from the tasks the orchestrator
actually queued, and its activity comes from real events. A page that showed
plausible-looking agents doing plausible-looking work would be worse than an empty
page, because an operator would trust it.

The roster is the fixed part
----------------------------

`SPECIALIST_ROSTER` declares twelve pipeline/advisory specialist contracts with an
explicit contract each -- whether it is advisory, whether it holds execution
authority/control-plane status, and whether it uses a model provider at all. That
last flag matters for the dashboard: a specialist that never calls a model should
not offer a model selector, and showing one would imply a capability that does not
exist. The three advisory research/synthesis services are event-driven: their
state and activity are projected from service completion events, not aliased to
unrelated task roles.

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


# Advisory research/synthesis specialists are event-driven services, not
# task-role queues. Mapping them onto LEARNING or ORCHESTRATOR made the agent
# control centre report those roles' per-feature tasks as if the advisory agents
# had executed them. Their state and activity come from the completion events
# the services actually publish instead.
_EVENT_DRIVEN_EVENTS = {
    "METHODOLOGY_RESEARCH": "METHODOLOGY_RESEARCH_COMPLETED",
    "BLIND_SPOT_RESEARCH": "BLIND_SPOT_REVIEW_COMPLETED",
    "CROSS_AGENT_SYNTHESIS": "CROSS_AGENT_SYNTHESIS_COMPLETED",
}
_EVENT_DRIVEN_ROLE = "EVENT_DRIVEN"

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
    control_plane: bool = False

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
            "control_plane": self.control_plane,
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
        system_events = self.store.list_system_events(engagement_id)
        results: list[AgentSnapshot] = []
        for contract in SPECIALIST_ROSTER:
            if contract.uses_model_provider:
                effective = self.assigner.effective(
                    contract.specialist_id, task_type=contract.task_type
                )
                model_id = effective.model_id
                model_source = effective.source
                model_available = effective.available
            else:
                # Deterministic contracts must not display a model identity as
                # though the model participated in their runtime path.
                model_id = ""
                model_source = "NO_MODEL_PROVIDER"
                model_available = False
            event_type = _EVENT_DRIVEN_EVENTS.get(contract.specialist_id)
            if event_type is not None:
                events = sorted(
                    (event for event in system_events if str(event["event_type"]) == event_type),
                    key=lambda item: (str(item["occurred_at"]), str(item["event_id"])),
                )
                results.append(
                    AgentSnapshot(
                        specialist_id=contract.specialist_id,
                        task_role=_EVENT_DRIVEN_ROLE,
                        state=AgentState.IDLE if events else AgentState.DORMANT,
                        advisory_only=contract.advisory_only,
                        execution_authority=contract.execution_authority,
                        uses_model_provider=contract.uses_model_provider,
                        model_id=model_id,
                        model_source=model_source,
                        model_available=model_available,
                        active_task=None,
                        queued=0,
                        completed=len(events),
                        failed=0,
                        last_activity=(
                            str(events[-1]["occurred_at"]) if events else ""
                        ),
                        control_plane=contract.control_plane,
                    )
                )
                continue
            role = contract.specialist_id
            role_tasks = sorted(
                by_role.get(role, []), key=lambda item: str(item["created_at"])
            )
            state, active = self._state(role_tasks)
            results.append(
                AgentSnapshot(
                    specialist_id=contract.specialist_id,
                    task_role=role,
                    state=state,
                    advisory_only=contract.advisory_only,
                    execution_authority=contract.execution_authority,
                    uses_model_provider=contract.uses_model_provider,
                    model_id=model_id,
                    model_source=model_source,
                    model_available=model_available,
                    active_task=active,
                    queued=sum(
                        1 for t in role_tasks if str(t["state"]) in _PENDING_STATES
                    ),
                    completed=sum(
                        1 for t in role_tasks if str(t["state"]) == "COMPLETED"
                    ),
                    failed=sum(1 for t in role_tasks if str(t["state"]) == "FAILED"),
                    last_activity=str(role_tasks[-1]["updated_at"]) if role_tasks else "",
                    control_plane=contract.control_plane,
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
        timeline: list[dict[str, Any]] = []
        event_type = _EVENT_DRIVEN_EVENTS.get(specialist_id)
        if event_type is not None:
            for event in self.store.list_system_events(
                engagement_id, event_type=event_type
            ):
                payload = self._payload(event)
                summary = ", ".join(
                    f"{key}={value}"
                    for key, value in sorted(payload.items())
                    if key
                    in {
                        "findings",
                        "opportunities",
                        "contradictions",
                        "duplicates",
                        "missing_tests",
                        "advisory_only",
                    }
                )
                timeline.append(
                    {
                        "at": str(event.get("occurred_at") or ""),
                        "kind": "EVENT",
                        "task_id": "",
                        "task_type": event_type,
                        "state": "COMPLETED",
                        "detail": summary[:400],
                    }
                )
            timeline.sort(key=lambda item: (item["at"], item["task_type"]))
            return timeline
        role = specialist_id
        role_tasks = [
            task
            for task in self.store.list_agent_tasks(engagement_id)
            if str(task["role"]) == role
        ]
        role_task_ids = {str(task["task_id"]) for task in role_tasks}
        for task in role_tasks:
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
        # Task state transitions live in audit_events; system_events can also
        # carry a role when a future publisher includes one. Read both so the
        # timeline is the merged history it claims to be.
        for event in self.store.list_events(engagement_id):
            if str(event.get("event_type") or "") != "AGENT_TASK_STATE_CHANGED":
                continue
            payload = self._payload(event)
            if str(payload.get("task_id") or "") not in role_task_ids:
                continue
            timeline.append(
                {
                    "at": str(event.get("occurred_at") or ""),
                    "kind": "EVENT",
                    "task_id": str(payload.get("task_id") or ""),
                    "task_type": "AGENT_TASK_STATE_CHANGED",
                    "state": str(payload.get("state") or ""),
                    "detail": f"state transition to {payload.get('state') or '?'}",
                }
            )
        for event in self.store.list_system_events(engagement_id):
            payload = self._payload(event)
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
        timeline.sort(key=lambda item: (item["at"], item["kind"], item["task_type"]))
        return timeline

    @staticmethod
    def _payload(event: dict[str, Any]) -> dict[str, Any]:
        payload = event.get("payload")
        if isinstance(payload, dict):
            return payload
        raw = event.get("details_json") or event.get("payload_json") or "{}"
        try:
            loaded = json.loads(str(raw))
        except (TypeError, ValueError):
            return {}
        return loaded if isinstance(loaded, dict) else {}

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
