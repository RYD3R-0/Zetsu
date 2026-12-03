"""Persistent researcher notifications and a durable campaign scheduler.

The scheduler is subordinate to the Orchestrator. It leases persisted jobs,
heartbeats ownership, reclaims expired leases, revalidates Engagement state and
policy before work, and never bypasses the campaign/execution authority path.
Notifications are persistent local records and are recoverable after restart.
"""
from __future__ import annotations

import threading
import time
from datetime import datetime, timezone

from research_core.store import Store


class NotificationService:
    def __init__(self, store: Store):
        self.store = store

    def notify(
        self,
        engagement_id: str,
        *,
        event_type: str,
        title: str,
        body: str,
        severity: str = "INFO",
        dedup_key: str | None = None,
    ) -> dict[str, object]:
        return self.store.create_notification(
            engagement_id,
            event_type=event_type,
            title=title,
            body=body,
            severity=severity,
            dedup_key=dedup_key,
        )

    def list(
        self, engagement_id: str, *, unacknowledged_only: bool = False
    ) -> list[dict[str, object]]:
        return self.store.list_notifications(
            engagement_id, unacknowledged_only=unacknowledged_only
        )

    def acknowledge(
        self, notification_id: str, *, acknowledged_by: str
    ) -> dict[str, object]:
        return self.store.acknowledge_notification(
            notification_id, acknowledged_by=acknowledged_by
        )

    def summary(self, engagement_id: str) -> dict[str, object]:
        notifications = self.list(engagement_id)
        return {
            "total": len(notifications),
            "unacknowledged": sum(
                1 for item in notifications if item["state"] == "UNACKNOWLEDGED"
            ),
            "critical": sum(
                1 for item in notifications if item["severity"] == "CRITICAL"
            ),
            "recent": notifications[-10:],
        }


class DurableSchedulerService:
    def __init__(
        self,
        store: Store,
        campaign_loop: object,
        *,
        notifications: NotificationService | None = None,
        execute_read_only_plan=None,
        owner_id: str | None = None,
    ):
        self.store = store
        self.campaign_loop = campaign_loop
        self.notifications = notifications or NotificationService(store)
        self.execute_read_only_plan = execute_read_only_plan
        self.owner_id = owner_id or f"scheduler-{id(self):x}"

    def enqueue_campaign(
        self,
        engagement_id: str,
        *,
        max_rounds: int = 3,
        max_actions: int = 5,
        total_action_budget: int = 15,
        priority: int = 0,
        dedup_key: str | None = None,
    ) -> dict[str, object]:
        return self.store.enqueue_scheduler_job(
            engagement_id,
            job_type="CAMPAIGN_LOOP",
            payload={
                "max_rounds": max_rounds,
                "max_actions": max_actions,
                "total_action_budget": total_action_budget,
            },
            priority=priority,
            dedup_key=dedup_key,
            max_attempts=3,
        )

    def status(self, engagement_id: str) -> dict[str, object]:
        jobs = self.store.list_scheduler_jobs(engagement_id)
        return {
            "owner_id": self.owner_id,
            "jobs": jobs,
            "ready": sum(1 for item in jobs if item["state"] == "READY"),
            "leased": sum(1 for item in jobs if item["state"] == "LEASED"),
            "failed": sum(1 for item in jobs if item["state"] == "FAILED"),
        }

    def _eligible(self, engagement_id: str) -> tuple[bool, str]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            return False, "ENGAGEMENT_MISSING"
        if self.store.is_global_kill_switch_active():
            return False, "KILL_SWITCH"
        if engagement.state.value != "ACTIVE":
            return False, f"ENGAGEMENT_{engagement.state.value}"
        return True, ""

    def _run_job(self, job: dict[str, object]) -> dict[str, object]:
        engagement_id = str(job["engagement_id"])
        eligible, reason = self._eligible(engagement_id)
        if not eligible:
            self.notifications.notify(
                engagement_id,
                event_type="SCHEDULER_JOB_BLOCKED",
                title="Scheduled campaign was not started",
                body=f"Job was blocked by state: {reason}.",
                severity="WARNING",
                dedup_key=f"scheduler-blocked:{job['job_id']}",
            )
            return {"state": "BLOCKED", "reason": reason}
        payload = job.get("payload_json")
        import json

        try:
            config = json.loads(str(payload or "{}"))
        except json.JSONDecodeError:
            config = {}
        result = self.campaign_loop.run(
            engagement_id,
            execute_read_only_plan=self.execute_read_only_plan,
            max_rounds=int(config.get("max_rounds", 3)),
            max_actions=int(config.get("max_actions", 5)),
            total_action_budget=int(config.get("total_action_budget", 15)),
        )
        stop_reason = str(result.get("stop_reason", ""))
        if stop_reason in {
            "APPROVAL_REQUIRED",
            "PENDING_APPROVAL",
            "HANDOFF_NOT_READY",
        }:
            self.notifications.notify(
                engagement_id,
                event_type="CAMPAIGN_RESEARCHER_INPUT_REQUIRED",
                title="Campaign requires researcher input",
                body=f"Scheduled campaign stopped for: {stop_reason}.",
                severity="WARNING",
                dedup_key=f"campaign-input:{job['job_id']}:{stop_reason}",
            )
        if result.get("reconciled_operations"):
            self.notifications.notify(
                engagement_id,
                event_type="CAMPAIGN_RECOVERY_REQUIRED",
                title="Recovery-required operations detected",
                body=(
                    "The scheduler reconciled in-flight operations without "
                    "replaying them."
                ),
                severity="CRITICAL",
                dedup_key=f"campaign-recovery:{job['job_id']}",
            )
        return result

    def run_once(
        self,
        *,
        owner_id: str | None = None,
        lease_seconds: int = 60,
        job_type: str | None = "CAMPAIGN_LOOP",
    ) -> dict[str, object]:
        owner = owner_id or self.owner_id
        job = self.store.claim_scheduler_job(
            owner,
            lease_seconds=lease_seconds,
            job_type=job_type,
        )
        if job is None:
            return {"claimed": False, "result": None}
        if bool(job.get("cancel_requested")):
            finished = self.store.finish_scheduler_job(
                str(job["job_id"]),
                state="CANCELLED",
                result={"reason": "cancelled_before_execution"},
            )
            self.notifications.notify(
                str(job["engagement_id"]),
                event_type="SCHEDULER_JOB_CANCELLED",
                title="Scheduled campaign cancelled",
                body="Cancellation was requested before execution.",
                severity="WARNING",
                dedup_key=f"scheduler-cancelled:{job['job_id']}",
            )
            return {"claimed": True, "job": finished, "result": {"state": "CANCELLED"}}
        stop_heartbeat = threading.Event()

        def heartbeat() -> None:
            interval = max(1.0, lease_seconds / 3.0)
            while not stop_heartbeat.wait(interval):
                try:
                    self.store.heartbeat_scheduler_job(
                        str(job["job_id"]),
                        owner_id=owner,
                        lease_seconds=lease_seconds,
                    )
                except Exception:
                    return

        thread = threading.Thread(target=heartbeat, daemon=True)
        thread.start()
        try:
            result = self._run_job(job)
            state = "COMPLETED"
            retryable = False
            if result.get("state") == "BLOCKED":
                state = "BLOCKED"
            finished = self.store.finish_scheduler_job(
                str(job["job_id"]),
                state=state,
                result=result,
                error=str(result.get("reason", "")) or None,
                retryable=retryable,
            )
            return {"claimed": True, "job": finished, "result": result}
        except Exception as exc:
            finished = self.store.finish_scheduler_job(
                str(job["job_id"]),
                state="FAILED",
                error=f"{type(exc).__name__}: {exc}",
                result={"error": type(exc).__name__},
                retryable=True,
            )
            self.notifications.notify(
                str(job["engagement_id"]),
                event_type="SCHEDULER_JOB_FAILED",
                title="Scheduled campaign failed",
                body=f"{type(exc).__name__}: {exc}",
                severity="CRITICAL",
                dedup_key=f"scheduler-failed:{job['job_id']}:{finished['attempts']}",
            )
            return {"claimed": True, "job": finished, "error": str(exc)}
        finally:
            stop_heartbeat.set()
            thread.join(timeout=2.0)

    def run_forever(
        self,
        stop_event: threading.Event | None = None,
        *,
        poll_seconds: float = 1.0,
        lease_seconds: int = 60,
    ) -> dict[str, object]:
        """Run a researcher-controlled worker until the stop event is set."""
        if poll_seconds <= 0:
            raise ValueError("Scheduler poll interval must be positive")
        event = stop_event or threading.Event()
        runs = 0
        while not event.is_set():
            outcome = self.run_once(
                lease_seconds=lease_seconds,
            )
            if outcome.get("claimed"):
                runs += 1
            else:
                event.wait(poll_seconds)
        return {"state": "STOPPED", "runs": runs}
