"""Agent control operations: the real backend behind the dashboard buttons.

Four verbs, each with a precondition
------------------------------------

    pause   RUNNING -> BLOCKED          only a running task can be paused
    resume  BLOCKED -> READY            only a task a researcher paused
    retry   FAILED  -> READY            only a failed task can be retried
    cancel  anything non-final -> CANCELLED

`resume` is deliberately narrower than "any blocked task": see
`_paused_by_human`.

`update_agent_task` accepts any state in the closed vocabulary, so it happily
writes `COMPLETED -> RUNNING`. That is fine for the orchestrator, which knows what
it is doing, and wrong for a dashboard, where a mis-click must not resurrect a
finished task or un-cancel cancelled work. This module adds the guard and the
audit trail; it does not replace the store method.

Why a separate module rather than a guard inside the store
----------------------------------------------------------

The orchestrator legitimately drives tasks through states a human must not: a
retry moves `FAILED -> READY`, a reconciliation moves anything to `BLOCKED`. Putting
the human rules in the store would either break those paths or force the
orchestrator to declare itself an operator. So the guard lives at the boundary that
serves a human, and the store stays a mechanism.

Every operation records who did it and why. A pause with no reason is refused,
because the next person to read the timeline needs to know whether the researcher
stopped it deliberately or the system blocked it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from research_core.provider_readiness import redact_secrets
from research_core.store import Store

# States that accept no control at all. FAILED is deliberately *not* here: a failed
# task can be retried or cancelled, so calling it terminal produced a misleading
# refusal message for a PAUSE attempt.
_NO_CONTROLS = frozenset({"COMPLETED", "CANCELLED"})

# The control record is namespaced rather than written under `control`, because task
# output is produced by task handlers and an unrelated payload could already contain
# `control` -- or acquire it later -- and thereby forge a human pause. The key is
# deliberately outside the vocabulary any handler uses.
_CONTROL_KEY = "__human_control__"


class ControlRefused(ValueError):
    """Raised when a control operation is not permitted from the current state."""


class ControlAction(StrEnum):
    PAUSE = "PAUSE"
    RESUME = "RESUME"
    CANCEL = "CANCEL"
    RETRY = "RETRY"


# The states a human control may act from, and the state it produces. A verb
# absent from a state's entry is not permitted from that state.
_ALLOWED: dict[str, dict[ControlAction, str]] = {
    "RUNNING": {
        ControlAction.PAUSE: "BLOCKED",
        ControlAction.CANCEL: "CANCELLED",
    },
    "QUEUED": {
        ControlAction.CANCEL: "CANCELLED",
    },
    "READY": {
        ControlAction.CANCEL: "CANCELLED",
        # Ready work has not started, so "pause" would be indistinguishable from
        # leaving it queued. Refusing it is clearer than a no-op.
    },
    "BLOCKED": {
        ControlAction.RESUME: "READY",
        ControlAction.CANCEL: "CANCELLED",
    },
    "FAILED": {
        ControlAction.RETRY: "READY",
        ControlAction.CANCEL: "CANCELLED",
    },
    "COMPLETED": {},
    "CANCELLED": {},
}


@dataclass(frozen=True)
class ControlResult:
    task_id: str
    action: ControlAction
    from_state: str
    to_state: str
    actor: str
    rationale: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "action": self.action.value,
            "from_state": self.from_state,
            "to_state": self.to_state,
            "actor": self.actor,
            "rationale": self.rationale,
        }


class AgentControl:
    """Pause, resume, cancel and retry, with preconditions and attribution."""

    def __init__(self, store: Store):
        self.store = store

    @staticmethod
    def _paused_by_human(task: dict[str, Any]) -> bool:
        """Whether this BLOCKED task was blocked by a researcher, not the system.

        `BLOCKED` is shared: the orchestrator uses it for a real reason (missing
        evidence, an unmet precondition) and a researcher uses it to pause. Only the
        researcher's own pause may be lifted by a click. Resuming a system block
        would silently discard the reason the orchestrator recorded.
        """
        try:
            output = json.loads(str(task.get("output_json") or "{}"))
        except (TypeError, ValueError):
            return False
        record = output.get(_CONTROL_KEY) if isinstance(output, dict) else None
        return isinstance(record, dict) and record.get("action") == "PAUSE"

    def allowed_actions(self, task: dict[str, Any]) -> tuple[str, ...]:
        """Which controls to offer, asking the same questions `apply` enforces.

        `RESUME` is withheld for a BLOCKED task the system blocked, so the page
        cannot offer a button the backend would refuse.
        """
        state = str(task.get("state") or "")
        actions = _ALLOWED.get(state, {})
        if state == "BLOCKED" and not self._paused_by_human(task):
            return tuple(
                action.value
                for action in actions
                if action is not ControlAction.RESUME
            )
        return tuple(action.value for action in actions)

    def apply(
        self,
        task_id: str,
        *,
        action: str,
        actor: str,
        rationale: str,
        engagement_id: str | None = None,
    ) -> ControlResult:
        if action not in {item.value for item in ControlAction}:
            raise ControlRefused(f"Unknown control action {action!r}")
        # Normalise once so `None`, whitespace and a real string are treated alike;
        # `actor.strip()` on a non-string raised AttributeError instead of refusing.
        actor = str(actor or "").strip()
        rationale = redact_secrets(str(rationale or "").strip())
        if not actor:
            raise ControlRefused("A control operation requires an actor")
        if not rationale:
            raise ControlRefused(
                "A control operation requires a rationale; the next person to read "
                "the timeline needs to know why the task stopped"
            )
        verb = ControlAction(action)
        task = self.store.get_agent_task(task_id)
        if task is None:
            raise KeyError("Agent task does not exist")
        if not engagement_id:
            # Fail closed: an unscoped control would make any task mutable from any
            # session, so a missing engagement is a caller error, not a bypass.
            raise ControlRefused("A control operation requires an Engagement")
        if str(task.get("engagement_id")) != str(engagement_id):
            # A task id from another engagement must not be mutable from this
            # session's action endpoint, even though the id is opaque.
            raise ControlRefused("Task is not part of this Engagement")
        current = str(task["state"])
        target = _ALLOWED.get(current, {}).get(verb)
        if target is None:
            if current in _NO_CONTROLS:
                raise ControlRefused(
                    f"Task is {current}; no control is available for it. "
                    "A completed or cancelled task is final."
                )
            raise ControlRefused(f"{verb.value} is not permitted from {current}")
        if verb is ControlAction.RESUME and current == "BLOCKED":
            if not self._paused_by_human(task):
                raise ControlRefused(
                    "Task is blocked by the system, not paused by a researcher; "
                    "resolve the blocking condition instead of resuming it"
                )
        # Merge into the existing output: `update_agent_task` replaces the column
        # wholesale, and a control action must not erase the task's own result.
        existing: dict[str, Any] = {}
        try:
            loaded = json.loads(str(task.get("output_json") or "{}"))
            if isinstance(loaded, dict):
                existing = loaded
        except (TypeError, ValueError):
            existing = {}
        existing[_CONTROL_KEY] = {
            "action": verb.value,
            "actor": actor,
            "rationale": rationale,
        }
        self.store.update_agent_task(task_id, state=target, output=existing)
        return ControlResult(
            task_id=task_id,
            action=verb,
            from_state=current,
            to_state=target,
            actor=actor,
            rationale=rationale,
        )

    # -- engagement-level --------------------------------------------------
    @staticmethod
    def _require_attribution(actor: str, rationale: str) -> None:
        """Validate attribution once, for the bulk verbs.

        Without this a bulk control with an empty actor or rationale silently did
        nothing, which reads as "paused everything" when it paused nothing.
        """
        if not str(actor or "").strip():
            raise ControlRefused("A control operation requires an actor")
        if not str(rationale or "").strip():
            raise ControlRefused("A control operation requires a rationale")

    def pause_engagement_agents(
        self, engagement_id: str, *, actor: str, rationale: str
    ) -> list[ControlResult]:
        """Pause every running task in the engagement.

        Used by the "pause all" control. Individual refusals are collected rather
        than aborting the batch: one task that moved on mid-click should not
        prevent the other nine from pausing. Missing attribution is refused before
        any task is touched, because that is a caller error rather than a race.
        """
        self._require_attribution(actor, rationale)
        results: list[ControlResult] = []
        for task in self.store.list_agent_tasks(engagement_id):
            if str(task["state"]) != "RUNNING":
                continue
            try:
                results.append(
                    self.apply(
                        str(task["task_id"]),
                        action=ControlAction.PAUSE.value,
                        actor=actor,
                        rationale=rationale,
                        engagement_id=engagement_id,
                    )
                )
            except ControlRefused:
                continue
        return results

    def resume_all_blocked(
        self, engagement_id: str, *, actor: str, rationale: str
    ) -> list[ControlResult]:
        self._require_attribution(actor, rationale)
        results: list[ControlResult] = []
        for task in self.store.list_agent_tasks(engagement_id):
            if str(task["state"]) != "BLOCKED":
                continue
            # Only tasks paused through this module are resumed in bulk; a task
            # blocked by the orchestrator for a real reason must not be released
            # by a researcher clicking "resume all". `apply` enforces the same
            # rule, so this filter only avoids pointless refusals.
            if not self._paused_by_human(task):
                continue
            try:
                results.append(
                    self.apply(
                        str(task["task_id"]),
                        action=ControlAction.RESUME.value,
                        actor=actor,
                        rationale=rationale,
                        engagement_id=engagement_id,
                    )
                )
            except ControlRefused:
                continue
        return results
