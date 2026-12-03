"""Phase 5 WP-10 researcher interface and operational control tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.web_ui import WebControlCenter


class ResearcherInterfaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-ui",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 ui"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 5 UI Program",
            platform="local-fixture",
            source_reference="phase5 ui",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.system["handoff"].build(self.engagement.engagement_id)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_dashboard_exposes_operational_state_without_secrets(self) -> None:
        self.system["campaign_loop"].run(
            self.engagement.engagement_id,
            execute_read_only_plan=lambda engagement_id, target_id: {
                "status": "INCONCLUSIVE"
            },
            max_rounds=1,
        )
        summary = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )
        for key in (
            "campaign_loop",
            "in_flight_operations",
            "adapter_health",
            "mock_exit_boundary",
            "class_readiness",
            "provider_readiness",
            "mailbox_aliases",
            "mailbox_messages",
            "test_accounts",
        ):
            self.assertIn(key, summary)
        self.assertTrue(summary["adapter_health"])
        self.assertTrue(summary["mock_exit_boundary"]["mock_only"])
        serialized = json.dumps(summary, default=str)
        self.assertNotIn("credential_hash", serialized)
        self.assertNotIn("secret_value", serialized)
        self.assertNotIn("token=", serialized)

    def test_web_control_center_renders_operational_sections(self) -> None:
        summary = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )
        page = WebControlCenter(self.system, self.store)._render(
            summary, "phase5-session", "phase5-csrf"
        )
        for text in (
            "Bounded campaign loop",
            "In-flight operations",
            "Adapters and Mock-Exit boundary",
            "Researcher identity and controlled mailbox",
            "Controlled test accounts",
            "Class runtime readiness",
            "Provider readiness",
            "campaign pause",
            "campaign stop",
        ):
            self.assertIn(text, page)

    def test_campaign_commands_pause_resume_and_stop(self) -> None:
        dashboard = self.system["dashboard"]
        engagement_id = self.engagement.engagement_id
        self.assertTrue(dashboard.command(engagement_id, "campaign pause")["accepted"])
        self.assertEqual(
            self.store.get_engagement(engagement_id).state.value, "PAUSED"
        )
        self.assertTrue(
            dashboard.command(engagement_id, "campaign resume")["accepted"]
        )
        self.assertEqual(
            self.store.get_engagement(engagement_id).state.value, "ACTIVE"
        )
        self.assertTrue(dashboard.command(engagement_id, "campaign stop")["accepted"])
        self.assertIn(
            self.store.get_engagement(engagement_id).state.value,
            {"PAUSED", "AWAITING_RESEARCHER"},
        )
        status = dashboard.command(engagement_id, "campaign status")
        self.assertTrue(status["accepted"])
        self.assertIn("campaigns", status["result"])

    def test_cli_operational_views(self) -> None:
        for arguments in (
            ["campaign", "loop-status", self.engagement.engagement_id],
            ["adapters", "health"],
            ["adapters", "boundary"],
            ["mailbox", "aliases", self.engagement.engagement_id],
            ["mailbox", "accounts", self.engagement.engagement_id],
        ):
            output = StringIO()
            with redirect_stdout(output):
                code = main(arguments + ["--data-dir", str(self.root)])
            self.assertEqual(code, 0, arguments)
            self.assertTrue(output.getvalue().strip(), arguments)


if __name__ == "__main__":
    unittest.main()
