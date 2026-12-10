"""UI tests for the AWAITING_RESEARCHER handoff surfaces (UI01, UI05, RA40)."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class AwaitingResearcherUiTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "awaiting-ui",
            [ScopeRule.from_origin("https://app.example.test", source_reference="ui")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_dashboard_exposes_the_handoff(self) -> None:
        summary = self.system["dashboard"].summary(self.engagement_id)
        handoff = summary["researcher_handoff"]
        self.assertIsNotNone(handoff)
        self.assertEqual(handoff["engagement"]["engagement_id"], self.engagement_id)
        self.assertIn("suggested_next_steps", handoff)
        self.assertIn("requires_researcher", handoff)

    def test_overview_renders_handoff_when_awaiting(self) -> None:
        from research_core.app_pages import AppPages

        self.store.await_researcher(
            self.engagement_id, reason="test transition for the handoff view"
        )
        pages = AppPages(self.system, self.store)
        summary = self.system["dashboard"].summary(self.engagement_id)
        html = pages.overview(summary, csrf="csrf-token", session_id="session-1")
        self.assertIn("Awaiting researcher", html)
        self.assertIn("Suggested next steps", html)
        self.assertIn("Preserved state", html)

    def test_overview_omits_handoff_when_active(self) -> None:
        from research_core.app_pages import AppPages

        pages = AppPages(self.system, self.store)
        summary = self.system["dashboard"].summary(self.engagement_id)
        html = pages.overview(summary, csrf="csrf-token", session_id="session-1")
        self.assertNotIn("Suggested next steps", html)


if __name__ == "__main__":
    unittest.main()


class OverviewWithActionsTests(AwaitingResearcherUiTests):
    """The overview page must render when adaptive actions exist.

    Measured on a live engagement after the phase pipeline ran: every `/overview` request
    returned 500. The renderer reused the name `summary` for a short string of action
    counts, shadowing its `summary` argument, so the next `summary.get(...)` raised
    AttributeError. A page only crashes once there is something to render, which is why
    the empty-fixture tests did not catch it.
    """

    def test_overview_renders_with_adaptive_actions(self) -> None:
        from research_core.app_pages import AppPages

        summary = self.system["dashboard"].summary(self.engagement_id)
        summary["adaptive_actions"] = [
            {"action_type": "PROPOSE_HYPOTHESIS"},
            {"action_type": "PROPOSE_HYPOTHESIS"},
            {"action_type": "INVESTIGATE_FEATURE"},
        ]
        pages = AppPages(self.system, self.store)
        html = pages.overview(summary, csrf="t", session_id="s")
        self.assertIn("<html", html.lower())
        self.assertIn("Hypothesis proposals", html)
        self.assertIn("3 proposed", html)
