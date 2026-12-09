"""The runtime side of the Dashboard's command channel.

The Dashboard and Zetsu are separate processes. A button in the browser cannot reach
into a running investigation directly, so the two are joined by a durable queue:
the Dashboard *issues* a command, and the running Zetsu *claims* and performs it.

Why a queue rather than a direct call
-------------------------------------

A direct call would require the Dashboard to hold a handle to the runtime, which is
only possible when they share a process. The architecture requires the Dashboard to
work when Zetsu runs under OpenCode, under the CLI, or beside either of them -- and in
those cases they are not the same process. A durable queue works in every one of
those shapes, and it survives a restart on either side.

The three states that matter
----------------------------

    PENDING    issued; nobody has taken responsibility
    CLAIMED    a runtime is performing it right now
    COMPLETED  it happened, and the runtime recorded what happened

A command is never reported as done before the runtime says so. That is the whole
point: a dashboard that shows "paused" because a button was clicked, rather than
because the runtime paused something, is lying about the state of the system.

What this runner will not do
----------------------------

It does not invent work. A command it does not understand is failed with a reason
rather than ignored, because a silently dropped command looks identical to a
successful one from the browser's point of view.

It does not perform an action it cannot authorise. Every command here goes through the
same services the rest of the system uses -- `AgentControl`, the orchestrator, the
engagement lifecycle -- so a Dashboard command cannot do something the CLI could not.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from research_core.store import Store


class RuntimeCommandRefused(ValueError):
    """A command could not be performed, and the reason is reportable."""


@dataclass(frozen=True)
class CommandOutcome:
    command_id: str
    kind: str
    status: str  # COMPLETED / FAILED
    result: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "command_id": self.command_id,
            "kind": self.kind,
            "status": self.status,
            **self.result,
        }


class RuntimeCommandRunner:
    """Claims pending Dashboard commands and performs them against the real system.

    One instance represents one running Zetsu process. `claimed_by` identifies it, so
    two processes running against the same store cannot both perform one command.
    """

    def __init__(self, store: Store, system: dict[str, object], *, claimed_by: str):
        if not str(claimed_by).strip():
            raise ValueError("A runner requires an identity")
        self.store = store
        self.system = system
        self.claimed_by = str(claimed_by).strip()

    # -- public ------------------------------------------------------------
    def drain(self, engagement_id: str, *, limit: int = 20) -> list[CommandOutcome]:
        """Claim and perform up to *limit* pending commands for one engagement.

        Bounded on purpose: a runner that drained an unbounded queue would hold the
        process in one call for as long as commands kept arriving, and a caller that
        wanted to do something else between batches could not.
        """
        outcomes: list[CommandOutcome] = []
        for command in self.store.list_runtime_commands(
            engagement_id, status="PENDING"
        )[:limit]:
            command_id = str(command["command_id"])
            claimed = self.store.claim_runtime_command(
                command_id, claimed_by=self.claimed_by
            )
            if claimed is None:
                # Another runtime took it between the list and the claim.
                continue
            kind = str(claimed["kind"])
            try:
                result = self._perform(engagement_id, kind, claimed)
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                self.store.complete_runtime_command(
                    command_id,
                    status="FAILED",
                    result={
                        "error": type(exc).__name__,
                        "reason": str(exc)[:400],
                    },
                )
                outcomes.append(
                    CommandOutcome(
                        command_id=command_id,
                        kind=kind,
                        status="FAILED",
                        result={"reason": str(exc)[:400]},
                    )
                )
                continue
            finished = self.store.complete_runtime_command(
                command_id, status="COMPLETED", result=result
            )
            outcomes.append(
                CommandOutcome(
                    command_id=command_id,
                    kind=kind,
                    status=str(finished["status"]),
                    result=result,
                )
            )
            # A completed command is itself an event, so the Dashboard sees the
            # outcome through the same stream it used to issue it.
            self.store.publish_event(
                engagement_id,
                event_type="RUNTIME_COMMAND_COMPLETED",
                aggregate_type="runtime_command",
                aggregate_id=command_id,
                payload={
                    "kind": kind,
                    "status": str(finished["status"]),
                    "result": result,
                    "performed_by": self.claimed_by,
                },
            )
        return outcomes

    # -- the verbs ---------------------------------------------------------
    def _payload(self, command: dict[str, Any]) -> dict[str, Any]:
        raw = command.get("payload_json")
        try:
            value = json.loads(str(raw or "{}"))
        except (TypeError, ValueError):
            return {}
        return value if isinstance(value, dict) else {}

    def _perform(
        self, engagement_id: str, kind: str, command: dict[str, Any]
    ) -> dict[str, Any]:
        payload = self._payload(command)
        if kind in {"PAUSE_TASKS", "RESUME_TASKS"}:
            return self._pause_resume(engagement_id, kind, command)
        if kind in {"CANCEL_TASK", "RETRY_TASK"}:
            return self._single_task(engagement_id, kind, payload, command)
        if kind == "REQUEST_RECON":
            return self._recon(engagement_id, command)
        if kind in {"REQUEST_PAUSE_ENGAGEMENT", "REQUEST_RESUME_ENGAGEMENT"}:
            return self._engagement(engagement_id, kind, command)
        raise RuntimeCommandRefused(f"No runtime implements the command {kind!r}")

    def _attribution(self, command: dict[str, Any]) -> tuple[str, str]:
        actor = str(command.get("issued_by") or "researcher").strip() or "researcher"
        rationale = str(command.get("rationale") or "").strip()
        if not rationale:
            # The control layer requires a rationale; a Dashboard form that omitted
            # one must not produce an unattributable state change.
            raise RuntimeCommandRefused(
                "A runtime command requires a rationale; the timeline needs to record "
                "why the state changed"
            )
        return actor, rationale

    def _pause_resume(
        self, engagement_id: str, kind: str, command: dict[str, Any]
    ) -> dict[str, Any]:
        from research_core.agent_control import AgentControl

        actor, rationale = self._attribution(command)
        control = AgentControl(self.store)
        if kind == "PAUSE_TASKS":
            results = control.pause_engagement_agents(
                engagement_id, actor=actor, rationale=rationale
            )
        else:
            results = control.resume_all_blocked(
                engagement_id, actor=actor, rationale=rationale
            )
        return {
            "affected": len(results),
            "task_ids": [item.task_id for item in results],
        }

    def _single_task(
        self,
        engagement_id: str,
        kind: str,
        payload: dict[str, Any],
        command: dict[str, Any],
    ) -> dict[str, Any]:
        from research_core.agent_control import AgentControl

        task_id = str(payload.get("task_id") or "").strip()
        if not task_id:
            raise RuntimeCommandRefused(f"{kind} requires a task_id")
        actor, rationale = self._attribution(command)
        action = "CANCEL" if kind == "CANCEL_TASK" else "RETRY"
        result = AgentControl(self.store).apply(
            task_id,
            action=action,
            actor=actor,
            rationale=rationale,
            engagement_id=engagement_id,
        )
        return {
            "task_id": result.task_id,
            "from_state": result.from_state,
            "to_state": result.to_state,
        }

    def _recon(self, engagement_id: str, command: dict[str, Any]) -> dict[str, Any]:
        """Ask the orchestrator for another reconnaissance pass.

        Recon re-entry is an approved lifecycle capability: an investigation that
        uncovers a new host should be able to look again without a researcher
        restarting anything.
        """
        from research_core.agent_control import ControlRefused

        actor, rationale = self._attribution(command)
        orchestrator = self.system.get("orchestrator")
        if orchestrator is None or not hasattr(orchestrator, "run_mock_engagement"):
            raise RuntimeCommandRefused("This runtime has no orchestrator to run recon")
        _ = (actor, rationale)
        summary = orchestrator.run_mock_engagement(engagement_id)
        self.store.publish_event(
            engagement_id,
            event_type="RECON_REENTRY_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "investigations": getattr(summary, "investigations", 0),
                "hypotheses": getattr(summary, "hypotheses", 0),
                "reason": rationale,
            },
        )
        return {
            "investigations": int(getattr(summary, "investigations", 0) or 0),
            "hypotheses": int(getattr(summary, "hypotheses", 0) or 0),
        }

    def _engagement(
        self, engagement_id: str, kind: str, command: dict[str, Any]
    ) -> dict[str, Any]:
        """Pause or resume the engagement itself.

        Deliberately routed through the store's own lifecycle transition rather than
        writing a state: the store enforces which transitions are legal, and a
        Dashboard command must not be able to skip one.
        """
        _actor, rationale = self._attribution(command)
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise RuntimeCommandRefused("Engagement does not exist")
        # The store records why a lifecycle transition happened, and a Dashboard
        # command has no more right to skip that than the CLI does.
        if kind == "REQUEST_PAUSE_ENGAGEMENT":
            self.store.pause_engagement(engagement_id, reason=rationale)
            return {"state": "PAUSED"}
        self.store.resume_engagement(engagement_id, reason=rationale)
        return {"state": "ACTIVE"}
