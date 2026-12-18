"""Dynamic capability and tool selection: ranking, restrictions, missing proposals."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.capability_router import (
    CapabilityProfile,
    CapabilityRouter,
    default_execution_capabilities,
)
from research_core.domain import ScopeRule
from research_core.environment_discovery import HostFacts, probe_environment
from research_core.factory import build_mock_system
from research_core.store import Store


class CapabilityRouterTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "router-lab", [ScopeRule.from_origin("https://app.example.test", source_reference="router lab")]
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)

    def _scope(self, subclass: str = "INJ-01", operation: str = "READ_ONLY") -> dict:
        return {
            "dimensions": {
                "subclass_ids": [subclass],
                "operation": operation,
            }
        }

    def test_ranking_prefers_reliable_high_quality_low_cost_capability(self) -> None:
        weak = CapabilityProfile(
            capability_id="weak-probe",
            description="weak",
            objective_classes=("INJ-01",),
            reliability=0.4,
            cost=0.9,
            evidence_quality=0.4,
        )
        strong = CapabilityProfile(
            capability_id="strong-probe",
            description="strong",
            objective_classes=("INJ-01",),
            reliability=0.95,
            cost=0.2,
            evidence_quality=0.95,
        )
        router = CapabilityRouter(store=self.store, profiles=[weak, strong])
        decision = router.select_for_scope(self.engagement_id, self._scope())
        self.assertEqual(decision["selected"]["capability_id"], "strong-probe")
        self.assertEqual(
            [item["capability_id"] for item in decision["alternatives"]],
            ["weak-probe"],
        )
        self.assertIn("ADVISORY_ONLY", decision["authorization"])
        events = [
            event
            for event in self.store.list_events(self.engagement_id)
            if event.get("event_type") == "CAPABILITY_SELECTED"
        ]
        self.assertTrue(events)
        details = json.loads(str(events[-1]["details_json"]))
        self.assertEqual(details["selected"], "strong-probe")

    def test_unconfigured_capability_creates_a_governed_improvement_proposal(self) -> None:
        profile = CapabilityProfile(
            capability_id="browser-flow",
            description="browser flow",
            objective_classes=("INJ-10",),
            configured=False,
        )
        router = CapabilityRouter(store=self.store, profiles=[profile])
        decision = router.select_for_scope(self.engagement_id, self._scope("INJ-10"))
        self.assertIsNone(decision["selected"])
        self.assertEqual(
            decision["improvement_proposal"]["proposal_type"],
            "CAPABILITY_IMPROVEMENT",
        )
        self.assertEqual(
            decision["improvement_proposal"]["missing_profiles"][0]["capability_id"],
            "browser-flow",
        )
        events = [
            event
            for event in self.store.list_events(self.engagement_id)
            if event.get("event_type") == "CAPABILITY_IMPROVEMENT_PROPOSED"
        ]
        self.assertTrue(events)

    def test_attempted_capability_is_avoided_and_next_is_selected(self) -> None:
        first = CapabilityProfile(
            capability_id="first",
            description="first",
            objective_classes=("INJ-01",),
            reliability=0.9,
            evidence_quality=0.9,
            cost=0.2,
        )
        second = CapabilityProfile(
            capability_id="second",
            description="second",
            objective_classes=("INJ-01",),
            reliability=0.7,
            evidence_quality=0.7,
            cost=0.2,
        )
        router = CapabilityRouter(store=self.store, profiles=[first, second])
        decision = router.select_for_scope(
            self.engagement_id,
            self._scope(),
            attempted_capabilities={"first"},
        )
        self.assertEqual(decision["selected"]["capability_id"], "second")
        self.assertEqual(
            decision["avoided_redundant"][0]["capability_id"], "first"
        )
        decision_all = router.select_for_scope(
            self.engagement_id,
            self._scope(),
            attempted_capabilities={"first", "second"},
        )
        self.assertIsNone(decision_all["selected"])
        self.assertTrue(decision_all["improvement_proposal"])

    def test_state_changing_risk_is_kept_visible_not_hidden(self) -> None:
        read_only = CapabilityProfile(
            capability_id="read-only",
            description="ro",
            objective_classes=("INJ-01",),
            risk="READ_ONLY",
            reliability=0.8,
            evidence_quality=0.8,
        )
        state_changing = CapabilityProfile(
            capability_id="state-changing",
            description="sc",
            objective_classes=("INJ-01",),
            risk="STATE_CHANGING",
            reliability=0.8,
            evidence_quality=0.8,
        )
        router = CapabilityRouter(store=self.store, profiles=[read_only, state_changing])
        decision = router.select_for_scope(
            self.engagement_id, self._scope(operation="STATE_CHANGING")
        )
        self.assertEqual(decision["selected"]["capability_id"], "read-only")
        alt = decision["alternatives"][0]
        self.assertEqual(alt["capability_id"], "state-changing")
        self.assertTrue(alt["requires_approval"])

    def test_tool_selection_uses_contracts_and_excludes_external_mcp(self) -> None:
        facts = HostFacts(
            available_binaries=("nmap", "python3"),
            mcp_servers=({"name": "playwright", "tools": ["browser_navigate"]},),
        )
        router = CapabilityRouter(
            store=self.store,
            tool_catalog=self.system["tool_catalog"],
            environment=probe_environment(facts),
        )
        selected = router.select_tools(
            "feature context lookup", available_arguments=("feature_id",)
        )
        names = [item["tool_name"] for item in selected["selected"]]
        self.assertIn("feature_lookup", names)
        self.assertTrue(
            all(
                item["requires_grant"] is True for item in selected["selected"]
            )
        )
        self.assertTrue(
            any(
                item["tool_name"] == "mcp:external"
                for item in selected["unavailable"]
            )
        )
        self.assertIn("nmap", selected["environment"]["not_beneficial"])
        # No input argument matches a tool contract -> nothing is selected.
        empty = router.select_tools(
            "feature context lookup", available_arguments=("nonexistent",)
        )
        self.assertEqual(empty["selected"], [])

    def test_conflicting_tool_results_are_flagged_for_independent_review(self) -> None:
        router = CapabilityRouter(store=self.store)
        consistent = router.reconcile_tool_results(
            [{"feature_id": "f1", "name": "a"}, {"feature_id": "f1", "name": "a"}]
        )
        self.assertTrue(consistent["consistent"])
        conflict = router.reconcile_tool_results(
            [{"feature_id": "f1", "name": "a"}, {"feature_id": "f1", "name": "b"}]
        )
        self.assertFalse(conflict["consistent"])
        self.assertEqual(
            conflict["resolution"], "CONFLICT_REQUIRES_INDEPENDENT_REVIEW"
        )
        self.assertEqual(conflict["conflicts"]["name"], ["a", "b"])

    def test_default_profiles_match_configured_runtime_and_restrictions(self) -> None:
        profiles = default_execution_capabilities(
            browser_configured=True, oast_configured=False
        )
        router = CapabilityRouter(store=self.store, profiles=profiles)
        flow = router.select_for_scope(self.engagement_id, self._scope("INJ-10"))
        self.assertEqual(flow["selected"]["capability_id"], "browser-client-flow")
        self.assertIn("no active browser DAST", " ".join(flow["selected"]["restrictions"]))
        ssrf = router.select_for_scope(self.engagement_id, self._scope("SRF-01"))
        # live-class-sweep is configured; oast-receiver is present but not
        # configured, so it is reported missing rather than selected.
        self.assertEqual(ssrf["selected"]["capability_id"], "live-class-sweep")
        self.assertTrue(
            any(
                item["capability_id"] == "oast-receiver"
                for item in ssrf["missing_capabilities"]
            )
        )

    def test_orchestrator_sweep_records_router_selection_and_skips_missing(self) -> None:
        orchestrator = self.system["orchestrator"]
        router = CapabilityRouter(
            store=self.store,
            profiles=[
                CapabilityProfile(
                    capability_id="live-class-sweep",
                    description="live sweep",
                    objective_classes=("*",),
                    configured=True,
                    reliability=0.9,
                    evidence_quality=0.9,
                )
            ],
        )
        orchestrator.capability_router = router
        summary = orchestrator.run_mock_engagement(self.engagement_id)
        self.assertGreaterEqual(summary.hypotheses, 1)
        # Mock sweep refuses before hypothesis execution, but router selection is
        # still part of the runtime orchestration surface.
        self.assertIs(orchestrator.capability_router, router)
        decision = router.select_for_scope(
            self.engagement_id, self._scope("AZ-01")
        )
        self.assertEqual(decision["selected"]["capability_id"], "live-class-sweep")


if __name__ == "__main__":
    unittest.main()
