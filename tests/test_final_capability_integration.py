"""Final integration checks: CLI surface, default router wiring, live limits."""
from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from research_core.capability_router import CapabilityRouter
from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.live_engine import MethodologyLiveEngine
from research_core.store import Store


class CliSurfaceTests(unittest.TestCase):
    def _help(self, argv: list[str]) -> str:
        output = io.StringIO()
        with redirect_stdout(output):
            with self.assertRaises(SystemExit) as raised:
                main(argv)
        self.assertEqual(raised.exception.code, 0)
        return output.getvalue()

    def test_live_help_exposes_all_governed_commands(self) -> None:
        help_text = self._help(["live", "--help"])
        for command in (
            "recon",
            "hunt",
            "request",
            "dom-probe",
            "flow-probe",
            "parser-pair-probe",
            "scenario",
        ):
            self.assertIn(command, help_text)

    def test_live_hunt_help_exposes_mfa_context_and_full_default_budget(self) -> None:
        help_text = self._help(["live", "hunt", "--help"])
        self.assertIn("--mfa-skip-query", help_text)
        self.assertIn("--mfa-skip-header", help_text)
        self.assertIn("42, the full enabled", help_text)

    def test_new_probe_commands_expose_required_loopback_controls(self) -> None:
        flow_help = self._help(["live", "flow-probe", "--help"])
        self.assertIn("--local-lab", flow_help)
        self.assertIn("--wait-ms", flow_help)
        parser_help = self._help(["live", "parser-pair-probe", "--help"])
        self.assertIn("prepare", parser_help)
        self.assertIn("execute", parser_help)


class DefaultRuntimeWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "wiring",
            [ScopeRule.from_origin("https://app.example.test", source_reference="fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)

    def test_factory_installs_an_advisory_capability_router(self) -> None:
        router = self.system["orchestrator"].capability_router
        self.assertIsInstance(router, CapabilityRouter)
        live = router.select_for_scope(
            self.engagement_id,
            {"dimensions": {"subclass_ids": ["AZ-01"], "operation": "READ_ONLY"}},
        )
        self.assertEqual(live["selected"]["capability_id"], "live-class-sweep")
        self.assertIn("ADVISORY_ONLY", live["authorization"])
        # Browser flow is not configured in the default local build: the router
        # reports a missing capability proposal instead of pretending it can run.
        browser = router.select_for_scope(
            self.engagement_id,
            {"dimensions": {"subclass_ids": ["INJ-10"], "operation": "READ_ONLY"}},
        )
        self.assertIsNone(browser["selected"])
        self.assertTrue(browser["improvement_proposal"])
        parser_pair = router.select_for_scope(
            self.engagement_id,
            {"dimensions": {"subclass_ids": ["BRW-05"], "operation": "STATE_CHANGING"}},
        )
        self.assertEqual(parser_pair["selected"]["capability_id"], "parser-pair")
        # The parser-pair profile is state-changing risk and must surface the
        # approval requirement rather than claim read-only autonomy.
        state_changing = router.profiles
        profile = next(
            item for item in state_changing if item.capability_id == "parser-pair"
        )
        self.assertEqual(profile.risk, "STATE_CHANGING")
        self.assertIn("exact approval required", " ".join(profile.restrictions))

    def test_live_engine_default_budget_covers_full_enabled_set(self) -> None:
        import inspect

        from research_core.live_class_attempt import LiveClassAttemptService

        default = inspect.signature(MethodologyLiveEngine.run).parameters[
            "max_per_feature"
        ].default
        expected = len(LiveClassAttemptService.DEFAULT_ENABLED_SUBCLASSES) + len(
            LiveClassAttemptService.DEFAULT_STATE_CHANGING_SUBCLASSES
        )
        self.assertEqual(default, expected)


if __name__ == "__main__":
    unittest.main()
