"""Platform capability doctor: local checks, guidance and honest external gaps."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.platform_health import platform_health_report
from research_core.store import Store


class PlatformHealthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "doctor",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )

    def test_report_checks_core_and_optional_capabilities_without_network(self) -> None:
        report = platform_health_report(self.store, self.root)
        self.assertFalse(report["network_request_sent"])
        checks = {item["name"]: item for item in report["checks"]}
        for name in (
            "python_runtime",
            "cryptography",
            "sqlite_state",
            "evidence_store",
            "strict_dns_resolver",
            "oast_local_receiver",
            "browser_mcp",
            "report_formats",
            "local_deterministic_provider",
            "external_model_providers",
            "external_mcp_tools",
            "graphql_introspection",
            "protobuf_descriptor_set",
        ):
            self.assertIn(name, checks)
            self.assertIn(
                checks[name]["status"],
                {
                    "READY",
                    "MISSING",
                    "ERROR",
                    "EXTERNAL_CONFIGURATION_REQUIRED",
                    "DISABLED_BY_POLICY",
                },
            )
        self.assertEqual(checks["python_runtime"]["status"], "READY")
        self.assertEqual(checks["cryptography"]["status"], "READY")
        self.assertEqual(checks["sqlite_state"]["status"], "READY")
        self.assertEqual(checks["report_formats"]["status"], "READY")
        self.assertIn("pdf", checks["report_formats"]["details"]["formats"])
        self.assertEqual(checks["external_model_providers"]["status"], "DISABLED_BY_POLICY")
        self.assertFalse(checks["external_model_providers"]["available"])
        self.assertEqual(checks["external_mcp_tools"]["status"], "DISABLED_BY_POLICY")
        self.assertFalse(report["core_failures"])
        self.assertIn(
            report["overall"],
            {"READY_WITH_OPTIONAL_GAPS", "READY_WITH_DISABLED_EXTERNAL_FEATURES"},
        )
        # No raw secret fields are present in the health report shape.
        blob = json.dumps(report).lower()
        for forbidden in ("secret", "password", "api_key", "cookie"):
            self.assertNotIn(f"{forbidden}:", blob)

    def test_browser_mcp_ready_when_host_declares_launchable_command(self) -> None:
        missing = platform_health_report(
            self.store, self.root, discover_host_browser=False
        )
        missing_checks = {item["name"]: item for item in missing["checks"]}
        self.assertEqual(missing_checks["browser_mcp"]["status"], "MISSING")
        self.assertIn("Playwright", missing_checks["browser_mcp"]["guidance"])
        ready = platform_health_report(
            self.store,
            self.root,
            host_browser_servers=[
                {
                    "name": "playwright",
                    "command": ["node", "/opt/playwright-mcp/server.js"],
                }
            ],
        )
        ready_checks = {item["name"]: item for item in ready["checks"]}
        self.assertEqual(ready_checks["browser_mcp"]["status"], "READY")
        self.assertTrue(ready_checks["browser_mcp"]["available"])
        self.assertEqual(
            ready_checks["browser_mcp"]["details"]["command_present"], True
        )

    def test_cli_environment_doctor_prints_report_and_honors_command(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "environment",
                    "doctor",
                    "--browser-server",
                    "playwright",
                    "--browser-command",
                    "node",
                    "--browser-command",
                    "server.js",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertFalse(report["network_request_sent"])
        checks = {item["name"]: item for item in report["checks"]}
        self.assertEqual(checks["browser_mcp"]["status"], "READY")
        self.assertIn(checks["browser_mcp"]["details"]["discovered"], {"playwright", None})
        self.assertEqual(checks["external_mcp_tools"]["guidance"].split()[0], "Use")


if __name__ == "__main__":
    unittest.main()
