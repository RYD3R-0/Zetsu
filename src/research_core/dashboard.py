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
