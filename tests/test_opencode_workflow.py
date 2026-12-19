"""Backend workflow bridge tests for native OpenCode research operations."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.domain import ScopeRule
from research_core.opencode_workflow import WorkflowError, dispatch_operation
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

POLICY = """# Controlled Lab
## In scope
- 127.0.0.1
## Rules
- GET and POST requests are permitted
- 6000 requests per minute
"""


class WorkflowBackendTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "workflow lab",
            [ScopeRule.from_origin("http://127.0.0.1:59999", source_reference="lab")],
        )
        self.eid = self.engagement.engagement_id
        self.sid = "ses_workflow"

    def test_policy_ingest_analyze_review_and_scope_activation(self) -> None:
        created = dispatch_operation(
            self.store,
            self.root,
            "policy_ingest",
            {
                "engagement_id": self.eid,
                "program_name": "Controlled Lab",
                "source_reference": "loopback lab",
                "text": POLICY,
            },
        )
        self.assertEqual(created["state"], "DRAFT")
        analysis = dispatch_operation(
            self.store, self.root, "policy_analyze", {"policy_id": created["policy_id"]}
        )
        summary = analysis["summary"]
        self.assertEqual(summary["state"], "DRAFT")
        self.assertTrue(summary["in_scope_assets"])
        self.assertTrue(summary["method_limits"])
        reviewed = ProgramPolicyIngestor(self.store).review(
            created["policy_id"],
            reviewer="researcher",
            role="RESEARCHER",
            rationale="controlled lab review",
        )
        self.assertEqual(reviewed["state"], "REVIEWED")
        self.store.activate_engagement(self.eid, f"ACTIVATE {self.eid}")
        scope = dispatch_operation(
            self.store, self.root, "engagement_validate_scope", {"engagement_id": self.eid}
        )
        self.assertTrue(scope["valid"])
        self.assertTrue(scope["policy_approved"])
        config = dispatch_operation(
            self.store, self.root, "engagement_config", {"engagement_id": self.eid}
        )
        self.assertEqual(config["state"], "ACTIVE")
        self.assertTrue(config["valid_for_live_execution"])
        self.assertNotIn('"source_text": "# Controlled Lab', json.dumps(analysis))

    def test_session_file_inspection_never_returns_header_values(self) -> None:
        headers = self.root / "session.headers"
        headers.write_text("Cookie: session=top-secret-cookie-value\n", encoding="utf-8")
        headers.chmod(0o600)
        result = dispatch_operation(
            self.store, self.root, "session_header_inspect", {"header_file": str(headers)}
        )
        self.assertEqual(result["header_names"], ["Cookie"])
        self.assertNotIn("top-secret-cookie-value", json.dumps(result))
        self.assertFalse(result["raw_values_returned"])
        headers.chmod(0o644)
        with self.assertRaises(WorkflowError):
            dispatch_operation(
                self.store, self.root, "session_header_inspect", {"header_file": str(headers)}
            )
        profile = self.root / "profile.json"
        profile.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "sessions": [
                        {
                            "label": "account-a",
                            "role": "USER",
                            "tenant": "tenant-a",
                            "headers_file": "session.headers",
                            "hosts": ["127.0.0.1"],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )
        headers.chmod(0o600)
        inspected = dispatch_operation(
            self.store, self.root, "session_profile_inspect", {"profile_file": str(profile)}
        )
        self.assertEqual(inspected["session_count"], 1)
        self.assertNotIn("top-secret-cookie-value", json.dumps(inspected))

    def test_session_register_duplicate_and_list(self) -> None:
        first = dispatch_operation(
            self.store,
            self.root,
            "session_register",
            {"engagement_id": self.eid, "label": "researcher-a", "role": "USER", "tenant": "tenant-a"},
        )
        self.assertTrue(first["created"])
        second = dispatch_operation(
            self.store,
            self.root,
            "session_register",
            {"engagement_id": self.eid, "label": "researcher-a", "role": "USER", "tenant": "tenant-a"},
        )
        self.assertFalse(second["created"])
        listed = dispatch_operation(
            self.store, self.root, "session_list", {"engagement_id": self.eid}
        )
        self.assertEqual(len(listed["account_sessions"]), 1)

    def test_research_state_overview_and_unknown_action_rejected(self) -> None:
        overview = dispatch_operation(
            self.store, self.root, "research_state", {"engagement_id": self.eid, "kind": "overview"}
        )
        self.assertEqual(overview["counts"]["features"], 0)
        with self.assertRaises(WorkflowError):
            dispatch_operation(self.store, self.root, "workflow_unknown", {})
        with self.assertRaises(WorkflowError):
            dispatch_operation(
                self.store, self.root, "research_state", {"engagement_id": self.eid, "kind": "bogus"}
            )

    def test_research_state_agents_exposes_roster_delegation_and_advisory_outputs(self) -> None:
        document = dispatch_operation(
            self.store, self.root, "research_state",
            {"engagement_id": self.eid, "kind": "agents"},
        )
        self.assertEqual(document["kind"], "agents")
        contracts = {item["specialist_id"]: item for item in document["specialist_contracts"]}
        self.assertEqual(len(contracts), 12)
        self.assertTrue(contracts["ORCHESTRATOR"]["control_plane"])
        self.assertFalse(contracts["ORCHESTRATOR"]["execution_authority"])
        for advisory in (
            "METHODOLOGY_RESEARCH",
            "BLIND_SPOT_RESEARCH",
            "CROSS_AGENT_SYNTHESIS",
        ):
            self.assertTrue(contracts[advisory]["advisory_only"])
            self.assertFalse(contracts[advisory]["uses_model_provider"])
            self.assertEqual(contracts[advisory]["task_role"], "EVENT_DRIVEN")
        ra17 = {item["specialist_id"]: item for item in document["ra17_roster"]}
        self.assertEqual(len(ra17), 10)
        self.assertIn("RECON_SURFACE", ra17)
        self.assertIn("AUTHZ_IDOR", ra17)
        self.assertIn("delegation_edges", document)
        self.assertIn("ra17_work_products", document)
        self.assertIn("methodology_findings", document)
        self.assertIn("blind_spot_findings", document)
        self.assertIn("synthesis_reports", document)
        self.assertNotIn("credential", json.dumps(document).lower())

    def test_approval_history_and_detail_preserve_exact_context(self) -> None:
        approval = self.store.create_approval(
            self.eid,
            operation_id="op-1",
            operation_fingerprint="f" * 64,
            policy_version=2,
            request={"method": "POST", "url": "http://127.0.0.1:59999/items", "purpose": "lab"},
        )
        history = dispatch_operation(
            self.store, self.root, "approval_history", {"engagement_id": self.eid}
        )
        self.assertEqual(history["count"], 1)
        detail = dispatch_operation(
            self.store, self.root, "approval_detail", {"approval_id": approval["approval_id"]}
        )
        self.assertEqual(detail["approval"]["operation_fingerprint"], "f" * 64)
        self.assertEqual(detail["approval"]["state"], "PENDING")
        self.assertFalse(detail["consumed"])

    def test_dashboard_lifecycle_start_health_url_stop_no_duplicate(self) -> None:
        started = dispatch_operation(
            self.store,
            self.root,
            "dashboard",
            {"action": "start", "engagement_id": self.eid},
        )
        try:
            self.assertTrue(started["started"])
            self.assertTrue(started["healthy"])
            self.assertTrue(started["loopback_only"])
            self.assertTrue(started["clickable_url_available"])
            self.assertIn("/overview?t=", started["url"])
            self.assertTrue(started["url"].startswith("http://127.0.0.1:"))
            again = dispatch_operation(
                self.store, self.root, "dashboard", {"action": "start", "engagement_id": self.eid}
            )
            self.assertFalse(again["started"])
            self.assertTrue(again["already_running"])
            self.assertEqual(again["pid"], started["pid"])
            health = dispatch_operation(self.store, self.root, "dashboard", {"action": "health"})
            self.assertTrue(health["healthy"])
            self.assertEqual(health["health"]["health"]["status"], "PASS")
        finally:
            stopped = dispatch_operation(self.store, self.root, "dashboard", {"action": "stop"})
        self.assertTrue(stopped["stopped"])
        self.assertTrue(stopped["health_endpoint_unreachable"])
        status = dispatch_operation(self.store, self.root, "dashboard", {"action": "status"})
        self.assertFalse(status["running"])

    def test_cli_opencode_invoke_contract(self) -> None:
        from research_core.cli import main

        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(
                [
                    "opencode",
                    "invoke",
                    "--action",
                    "research_state",
                    "--payload",
                    json.dumps({"engagement_id": self.eid, "kind": "overview"}),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(stdout.getvalue())
        self.assertEqual(payload["counts"]["findings"], 0)


if __name__ == "__main__":
    unittest.main()


class PluginWorkflowSurfaceTests(unittest.TestCase):
    def test_plugin_registers_all_workflow_commands_and_tools(self) -> None:
        index = (Path(__file__).resolve().parent.parent / "opencode-plugin" / "src" / "index.js").read_text(encoding="utf-8")
        commands = (
            "zetsu-status", "zetsu-bind", "zetsu-summary", "zetsu-approvals",
            "zetsu-decide-approval", "zetsu-live-request", "zetsu-models",
            "zetsu-assign-model", "zetsu-report-show", "zetsu-report-export",
            "zetsu-evidence-view", "zetsu-engagement", "zetsu-policy",
            "zetsu-session", "zetsu-campaign", "zetsu-recon", "zetsu-research",
            "zetsu-execution", "zetsu-approval", "zetsu-findings", "zetsu-report",
            "zetsu-dashboard", "zetsu-diagnostics", "zetsu-program",
            "zetsu-intelligence", "zetsu-runtime", "zetsu-researcher",
        )
        for name in commands:
            self.assertIn(f'name: "{name}"', index)
        tools = (
            "status", "list_engagements", "bind_session", "current_binding",
            "engagement_summary", "list_approvals", "decide_approval",
            "live_request", "models", "assign_model", "clear_model",
            "report_show", "report_export", "evidence_view", "engagement_manage",
            "policy_manage", "session_identity_manage", "campaign_manage",
            "recon_manage", "research_state", "execution_manage",
            "approval_manage", "finding_manage", "report_manage",
            "dashboard_manage", "diagnostics_manage", "program_manage",
            "intelligence_manage", "runtime_manage", "researcher_manage",
        )
        for name in tools:
            self.assertIn(f'"{name}"', index)
        self.assertNotIn("curl ", index)
        self.assertNotIn("child_process", index)
        self.assertIn("invokeWorkflow", index)
        self.assertIn('"agents"', index)
        # RWA03 public report-reference research is exposed as an explicit
        # advisory option on report drafting, never as finding Evidence.
        self.assertIn("reference_research", index)
