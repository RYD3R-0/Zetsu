"""Durable, bounded autonomous investigation loop.

The loop runs a finite number of campaign rounds per invocation, persists its
state, reconciles in-flight operations without replaying them, and stops on
explicit policy, budget, approval, handoff, progress, or researcher conditions.
It never bypasses the Orchestrator, Policy Engine, or Execution Engine.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone

from research_core.store import Store


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load(value: object) -> object:
    if isinstance(value, dict):
        return value
    try:
        return json.loads(str(value or "{}"))
    except json.JSONDecodeError:
        return {}


class CampaignLoopService:
    def __init__(
        self,
        store: Store,
        campaign: object,
        notifications: object | None = None,
        reentry: object | None = None,
    ):
        self.store = store
        self.campaign = campaign
        self.notifications = notifications
        self.reentry = reentry

    # Researcher controls ------------------------------------------------------
    def pause(self, engagement_id: str, *, reason: str) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        if engagement.state.value == "ACTIVE":
            self.store.pause_engagement(engagement_id, reason=reason)
        loop = self.store.latest_campaign_loop(engagement_id)
        if loop is not None:
            self.store.update_campaign_loop(
                str(loop["loop_id"]),
                state="PAUSED_BY_RESEARCHER",
                round_count=int(loop["round_count"]),
                summary=dict(_load(loop.get("summary_json"))),
                stop_reason="RESEARCHER_PAUSE",
            )
        if self.notifications is not None:
            self.notifications.notify(
                engagement_id,
                event_type="CAMPAIGN_PAUSED",
                title="Campaign paused",
                body=reason,
                severity="INFO",
                dedup_key=f"campaign-paused:{engagement_id}:{reason}",
            )
        self.store.publish_event(
            engagement_id,
            event_type="CAMPAIGN_LOOP_PAUSED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={"reason": reason},
        )
        return {"state": "PAUSED_BY_RESEARCHER", "reason": reason}

    def resume(self, engagement_id: str, *, reason: str) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        self.store.resume_engagement(engagement_id, reason=reason)
        loop = self.store.latest_campaign_loop(engagement_id)
        if loop is not None:
            self.store.update_campaign_loop(
                str(loop["loop_id"]),
                state="ACTIVE",
                round_count=int(loop["round_count"]),
                summary=dict(_load(loop.get("summary_json"))),
                stop_reason=None,
            )
        self.store.publish_event(
            engagement_id,
            event_type="CAMPAIGN_LOOP_RESUMED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={"reason": reason},
        )
        return {"state": "ACTIVE", "reason": reason}

    def stop(self, engagement_id: str, *, reason: str) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        if engagement.state.value == "ACTIVE":
            self.store.pause_engagement(engagement_id, reason=reason)
        loop = self.store.latest_campaign_loop(engagement_id)
        if loop is not None:
            self.store.update_campaign_loop(
                str(loop["loop_id"]),
                state="STOPPED_BY_RESEARCHER",
                round_count=int(loop["round_count"]),
                summary=dict(_load(loop.get("summary_json"))),
                stop_reason="RESEARCHER_STOP",
            )
        if self.notifications is not None:
            self.notifications.notify(
                engagement_id,
                event_type="CAMPAIGN_STOPPED",
                title="Campaign stopped",
                body=reason,
                severity="WARNING",
                dedup_key=f"campaign-stopped:{engagement_id}:{reason}",
            )
        self.store.publish_event(
            engagement_id,
            event_type="CAMPAIGN_LOOP_STOPPED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={"reason": reason},
        )
        return {"state": "STOPPED_BY_RESEARCHER", "reason": reason}

    # Recovery -----------------------------------------------------------------
    def reconcile_in_flight(self, engagement_id: str) -> list[dict[str, object]]:
        reconciled: list[dict[str, object]] = []
        for operation in self.store.list_in_flight_operations(engagement_id):
            operation_id = str(operation["operation_id"])
            cancellation = self.store.get_operation_cancellation(operation_id)
            if cancellation is not None and cancellation["state"] == "REQUESTED":
                self.store.acknowledge_operation_cancellation(
                    operation_id, state="UNABLE_TO_INTERRUPT"
                )
            if self.store.mark_operation_recovery_required(
                operation_id,
                reason=(
                    "Operation was in flight at loop start; it is retained for "
                    "review and is not replayed."
                ),
            ):
                reconciled.append(
                    {
                        "operation_id": operation_id,
                        "previous_status": operation.get("execution_status"),
                        "new_status": "RECOVERY_REQUIRED",
                    }
                )
        if reconciled:
            self.store.publish_event(
                engagement_id,
                event_type="CAMPAIGN_IN_FLIGHT_RECONCILED",
                aggregate_type="engagement",
                aggregate_id=engagement_id,
                payload={"operations": reconciled, "replayed": False},
            )
        return reconciled

    # Loop ---------------------------------------------------------------------
    def _stop_reason(
        self,
        engagement_id: str,
        *,
        rounds_run: int,
        max_rounds: int,
        actions_used: int,
        total_action_budget: int,
        handoff_status: str,
    ) -> str | None:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            return "ENGAGEMENT_MISSING"
        if self.store.is_global_kill_switch_active():
            return "KILL_SWITCH"
        if engagement.state.value == "PAUSED":
            return "ENGAGEMENT_PAUSED"
        if engagement.state.value == "AWAITING_RESEARCHER":
            return "AWAITING_RESEARCHER"
        if engagement.state.value == "COMPLETED":
            return "ENGAGEMENT_COMPLETED"
        if engagement.state.value != "ACTIVE":
            return "INVALID_ENGAGEMENT_STATE"
        if handoff_status != "ACTIVE":
            return "HANDOFF_NOT_READY"
        pending_approvals = [
            item
            for item in self.store.list_approvals(engagement_id)
            if item.get("state") == "PENDING"
        ]
        if pending_approvals:
            return "PENDING_APPROVAL"
        if rounds_run >= max_rounds:
            return "MAX_ROUNDS"
        if actions_used >= total_action_budget:
            return "BUDGET_EXHAUSTED"
        return None

    def run(
        self,
        engagement_id: str,
        *,
        execute_read_only_plan=None,
        max_rounds: int = 3,
        max_actions: int = 5,
        total_action_budget: int = 20,
    ) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        if max_rounds <= 0 or max_rounds > 10:
            raise ValueError("Campaign loop rounds must be between 1 and 10")
        if max_actions <= 0 or max_actions > 50:
            raise ValueError("Campaign action budget must be between 1 and 50")
        if total_action_budget <= 0:
            raise ValueError("Total campaign action budget must be positive")
        handoff_context = getattr(self.campaign, "planner", None)
        handoff_status = "UNAVAILABLE"
        if handoff_context is not None and hasattr(handoff_context, "_handoff_context"):
            handoff_status = str(
                handoff_context._handoff_context(engagement_id)["status"]
            )
        reconciled = self.reconcile_in_flight(engagement_id)
        loop = self.store.latest_campaign_loop(engagement_id)
        if (
            loop is not None
            and loop["state"] in {"ACTIVE", "PAUSED_BY_RESEARCHER"}
            and loop.get("stop_reason") in {"RESEARCHER_PAUSE", "BUDGET_EXHAUSTED"}
        ):
            loop_id = str(loop["loop_id"])
            rounds_run = int(loop["round_count"])
            previous = dict(_load(loop.get("summary_json")))
            action_count = int(previous.get("actions_used", 0))
        else:
            loop_record = self.store.create_campaign_loop(
                engagement_id,
                state="ACTIVE",
                budget={
                    "max_rounds": max_rounds,
                    "max_actions": max_actions,
                    "total_action_budget": total_action_budget,
                },
            )
            loop_id = str(loop_record["loop_id"])
            rounds_run = 0
            previous = {}
            action_count = 0
        round_summaries = list(previous.get("rounds", []))
        stop_reason = self._stop_reason(
            engagement_id,
            rounds_run=rounds_run,
            max_rounds=max_rounds,
            actions_used=action_count,
            total_action_budget=total_action_budget,
            handoff_status=handoff_status,
        )
        if stop_reason is None:
            while rounds_run < max_rounds and action_count < total_action_budget:
                stop_reason = self._stop_reason(
                    engagement_id,
                    rounds_run=rounds_run,
                    max_rounds=max_rounds,
                    actions_used=action_count,
                    total_action_budget=total_action_budget,
                    handoff_status=handoff_status,
                )
                if stop_reason is not None:
                    break
                remaining = min(max_actions, total_action_budget - action_count)
                pending = [
                    item
                    for item in self.campaign.list_campaigns(engagement_id)
                    if item["status"] in {"RUNNING", "INTERRUPTED"}
                ]
                if pending:
                    next_round = int(pending[-1]["round_number"])
                else:
                    next_round = (
                        max(
                            [
                                int(item["round_number"])
                                for item in self.campaign.list_campaigns(
                                    engagement_id
                                )
                            ],
                            default=0,
                        )
                        + 1
                    )
                reentry_snapshot = (
                    self.reentry.snapshot(engagement_id)
                    if self.reentry is not None
                    else None
                )
                result = self.campaign.run_round(
                    engagement_id,
                    execute_read_only_plan=execute_read_only_plan,
                    max_actions=remaining,
                    round_number=next_round,
                )
                round_entry = {
                    "campaign_id": result.get("campaign_id"),
                    "status": result.get("status"),
                    "resumed": result.get("resumed", False),
                    "summary": result.get("summary", {}),
                }
                reentry_applied = False
                if self.reentry is not None and reentry_snapshot is not None:
                    detected = self.reentry.detect(engagement_id, reentry_snapshot)
                    if detected.get("requires_reentry"):
                        reentry_result = self.reentry.apply(
                            engagement_id,
                            reentry_snapshot,
                            reason=f"CAMPAIGN_ROUND:{str(result.get('summary', {}).get('stop_reason', ''))}",
                        )
                        round_entry["reentry"] = reentry_result
                        reentry_applied = bool(
                            int(reentry_result.get("investigations_created") or 0)
                            or int(reentry_result.get("hypotheses_created") or 0)
                        )
                round_summaries.append(round_entry)
                rounds_run += 1
                summary = result.get("summary", {})
                action_count += int(summary.get("planned", 0))
                round_stop = str(summary.get("stop_reason", ""))
                if round_stop == "APPROVAL_REQUIRED":
                    stop_reason = "APPROVAL_REQUIRED"
                    break
                if round_stop == "BLOCKED":
                    stop_reason = "BLOCKED"
                    break
                if round_stop == "NO_EXECUTABLE_WORK":
                    if reentry_applied:
                        continue
                    stop_reason = "NO_PROGRESS"
                    break
                if (
                    int(summary.get("executed", 0)) == 0
                    and int(summary.get("applied", 0)) == 0
                ):
                    if reentry_applied:
                        continue
                    stop_reason = "NO_PROGRESS"
                    break
        if stop_reason is None:
            if action_count >= total_action_budget:
                stop_reason = "BUDGET_EXHAUSTED"
            else:
                stop_reason = "MAX_ROUNDS"
        terminal_state = (
            "AWAITING_RESEARCHER"
            if stop_reason
            in {
                "APPROVAL_REQUIRED",
                "PENDING_APPROVAL",
                "HANDOFF_NOT_READY",
                "ENGAGEMENT_PAUSED",
                "AWAITING_RESEARCHER",
            }
            else "STOPPED"
        )
        summary = {
            "rounds_run": rounds_run,
            "actions_used": action_count,
            "stop_reason": stop_reason,
            "rounds": round_summaries,
            "reconciled_operations": reconciled,
            "handoff_status": handoff_status,
            "replayed_operations": False,
        }
        self.store.update_campaign_loop(
            loop_id,
            state=terminal_state,
            round_count=rounds_run,
            summary=summary,
            stop_reason=stop_reason,
        )
        if terminal_state == "AWAITING_RESEARCHER":
            if self.notifications is not None:
                self.notifications.notify(
                    engagement_id,
                    event_type="CAMPAIGN_RESEARCHER_INPUT_REQUIRED",
                    title="Campaign requires researcher input",
                    body=f"Campaign loop stopped for: {stop_reason}.",
                    severity="WARNING",
                    dedup_key=f"campaign-loop-input:{loop_id}:{stop_reason}",
                )
            self.store.publish_event(
                engagement_id,
                event_type="CAMPAIGN_LOOP_RESEARCHER_INPUT_REQUIRED",
                aggregate_type="engagement",
                aggregate_id=engagement_id,
                payload={
                    "loop_id": loop_id,
                    "stop_reason": stop_reason,
                    "message": "Campaign loop requires researcher input before continuing.",
                },
            )
        self.store.publish_event(
            engagement_id,
            event_type="CAMPAIGN_LOOP_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "loop_id": loop_id,
                "state": terminal_state,
                "stop_reason": stop_reason,
                "rounds_run": rounds_run,
                "actions_used": action_count,
            },
        )
        return {
            "loop_id": loop_id,
            "state": terminal_state,
            "stop_reason": stop_reason,
            "rounds_run": rounds_run,
            "actions_used": action_count,
            "rounds": round_summaries,
            "reconciled_operations": reconciled,
            "summary": summary,
        }
