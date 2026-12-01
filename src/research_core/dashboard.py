"""Local researcher dashboard/command service. It is not an HTTP server."""
from __future__ import annotations

from research_core.domain import EngagementState
from research_core.store import Store


class DashboardService:
    def __init__(self, store: Store):
        self.store = store

    def summary(self, engagement_id: str) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        program = self.store.get_program_for_engagement(engagement_id)
        assets = self.store.list_assets(engagement_id)
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        hypotheses = self.store.list_hypotheses(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        findings = self.store.list_findings(engagement_id)
        reports = self.store.list_reports(engagement_id)
        approvals = self.pending_approvals(engagement_id)
        return {
            "engagement": {
                "engagement_id": engagement.engagement_id,
                "name": engagement.name,
                "state": engagement.state.value,
                "policy_version": engagement.policy_version,
                "policy_approved": engagement.policy_approved,
            },
            "program": program,
            "counts": {
                "assets": len(assets),
                "applications": len(applications),
                "features": len(features),
                "investigations": len(investigations),
                "hypotheses": len(hypotheses),
                "test_attempts": len(attempts),
                "findings": len(findings),
                "reports": len(reports),
                "pending_approvals": len(approvals),
            },
            "kill_switch": self.store.control_state(),
            "pending_approvals": approvals,
        }

    def pending_approvals(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM approvals
                WHERE engagement_id = ? AND state = 'PENDING'
                ORDER BY requested_at
                """,
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def command(self, engagement_id: str, command: str) -> dict[str, object]:
        normalized = command.strip().lower()
        self.store.record_event(
            engagement_id,
            "RESEARCHER_COMMAND_RECORDED",
            {"command": command, "normalized": normalized},
        )
        if normalized == "status":
            return {"accepted": True, "result": self.summary(engagement_id)}
        if normalized == "pause":
            engagement = self.store.pause_engagement(
                engagement_id, reason="Researcher dashboard pause command."
            )
            return {"accepted": True, "state": engagement.state.value}
        if normalized == "resume":
            engagement = self.store.resume_engagement(
                engagement_id, reason="Researcher dashboard resume command."
            )
            return {"accepted": True, "state": engagement.state.value}
        if normalized == "await-researcher":
            engagement = self.store.await_researcher(
                engagement_id, reason="Researcher requested awaiting state."
            )
            return {"accepted": True, "state": engagement.state.value}
        return {
            "accepted": False,
            "reason": "Command requires structured researcher review; no operation was executed.",
        }
