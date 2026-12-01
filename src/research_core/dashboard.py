"""Local researcher dashboard/command service. It is not an HTTP server."""
from __future__ import annotations

import html
import os
from datetime import datetime, timezone
from pathlib import Path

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
        evidence = self.store.list_evidence(engagement_id)
        knowledge = self.store.list_knowledge_items(engagement_id)
        sessions = self.store.list_browser_sessions(engagement_id)
        events = self.store.list_system_events(engagement_id)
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
                "evidence": len(evidence),
                "knowledge": len(knowledge),
                "browser_sessions": len(sessions),
                "system_events": len(events),
                "pending_approvals": len(approvals),
            },
            "readiness": self._readiness(engagement_id),
            "recent_system_events": [
                {
                    "event_type": item["event_type"],
                    "aggregate": f"{item['aggregate_type']}:{item['aggregate_id']}",
                    "occurred_at": item["occurred_at"],
                }
                for item in events[-10:]
            ],
            "kill_switch": self.store.control_state(),
            "pending_approvals": approvals,
            "research_in_progress": [
                {
                    "investigation_id": item["investigation_id"],
                    "feature_id": item["feature_id"],
                    "state": item["state"],
                }
                for item in investigations
                if item["state"] not in {"CLOSED", "COMPLETED"}
            ],
        }

    def _readiness(self, engagement_id: str) -> dict[str, object]:
        from research_core.readiness import ReconReadiness

        return ReconReadiness(self.store).evaluate(engagement_id)

    def export_html(self, engagement_id: str, output_path: Path) -> Path:
        summary = self.summary(engagement_id)
        counts = summary["counts"]
        engagement = summary["engagement"]
        program = summary["program"]
        program_name = program["name"] if program else "Not onboarded"
        rows = "\n".join(
            f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value))}</td></tr>"
            for key, value in counts.items()
        )
        readiness = summary["readiness"]
        readiness_reasons = readiness["reasons"] or ["Coverage checks passed."]
        readiness_rows = "\n".join(
            f"<li>{html.escape(str(reason))}</li>" for reason in readiness_reasons
        )
        event_rows = "\n".join(
            "<tr><td>{type}</td><td>{aggregate}</td><td>{when}</td></tr>".format(
                type=html.escape(str(item["event_type"])),
                aggregate=html.escape(str(item["aggregate"])),
                when=html.escape(str(item["occurred_at"])),
            )
            for item in reversed(summary["recent_system_events"])
        ) or '<tr><td colspan="3">No system events recorded.</td></tr>'
        investigation_rows = "\n".join(
            "<tr><td>{feature}</td><td>{state}</td></tr>".format(
                feature=html.escape(str(item["feature_id"])),
                state=html.escape(str(item["state"])),
            )
            for item in summary["research_in_progress"]
        ) or '<tr><td colspan="2">No open investigations.</td></tr>'
        document = f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Zetsu mock dashboard</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem; color: #111; }}
table {{ border-collapse: collapse; min-width: 24rem; }}
th, td {{ border: 1px solid #bbb; padding: .35rem .6rem; text-align: left; }}
.banner {{ background: #fff3cd; padding: .75rem; border: 1px solid #d4a72c; }}
</style></head>
<body>
<h1>Zetsu — local mock dashboard</h1>
<p class="banner">Mock-only view. No live target is contacted. Raw Evidence and
credentials are not included in this export.</p>
<h2>{html.escape(str(engagement['name']))}</h2>
<table>
<tr><th>Engagement state</th><td>{html.escape(str(engagement['state']))}</td></tr>
<tr><th>Program</th><td>{html.escape(str(program_name))}</td></tr>
<tr><th>Policy version</th><td>{html.escape(str(engagement['policy_version']))}</td></tr>
<tr><th>Kill switch</th><td>{html.escape(str(summary['kill_switch']['kill_switch_active']))}</td></tr>
{rows}
</table>
<h2>Recon readiness</h2>
<p><strong>{html.escape(str(readiness['state']))}</strong> — ready: {html.escape(str(readiness['ready']))}</p>
<ul>{readiness_rows}</ul>
<h2>Open investigations</h2>
<table><tr><th>Feature</th><th>State</th></tr>{investigation_rows}</table>
<h2>Recent system events</h2>
<table><tr><th>Event</th><th>Aggregate</th><th>Occurred at</th></tr>{event_rows}</table>
<p>Generated at {html.escape(datetime.now(timezone.utc).isoformat())}.</p>
</body></html>
"""
        output = Path(output_path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(document, encoding="utf-8")
        os.chmod(output, 0o600)
        return output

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
