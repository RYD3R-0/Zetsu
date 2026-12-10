"""Phase 5 WP-03 Recon Handoff consumption tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class HandoffConsumptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-handoff",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 handoff"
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
            name="Phase 5 Handoff Program",
            platform="local-fixture",
            source_reference="phase5 handoff",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.handoff = self.system["handoff"].build(
            self.engagement.engagement_id
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _update_handoff(self, handoff_id: str, payload: dict) -> None:
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE recon_handoffs SET handoff_json = ? WHERE handoff_id = ?",
                (json.dumps(payload, sort_keys=True), handoff_id),
            )

    def _plan(self, max_actions: int = 30) -> dict:
        return self.system["campaign"].planner.plan(
            self.engagement.engagement_id, max_actions=max_actions
        )

    def test_building_a_handoff_twice_for_one_run_is_idempotent(self) -> None:
        """The recon engine and the orchestrator both build one; it must be one record.

        Measured: four live pipeline passes left two handoffs per STANDARD recon run, so
        the engagement accumulated ten handoffs for six runs.
        """
        first = self.system["handoff"].build(self.engagement.engagement_id)
        second = self.system["handoff"].build(self.engagement.engagement_id)
        self.assertEqual(first["handoff_id"], second["handoff_id"])
        self.assertEqual(
            len(self.system["handoff"].list_handoffs(self.engagement.engagement_id)), 1
        )

    def test_planner_consumes_persisted_handoff_and_records_provenance(self) -> None:
        plan = self._plan()
        self.assertEqual(plan["handoff"]["status"], "ACTIVE")
        self.assertEqual(plan["handoff"]["handoff_id"], self.handoff["handoff_id"])
        self.assertTrue(plan["decisions"])
        for decision in plan["decisions"]:
            self.assertEqual(
                decision["detail"]["handoff_id"], self.handoff["handoff_id"]
            )
            self.assertEqual(decision["detail"]["handoff_status"], "ACTIVE")

        result = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=lambda engagement_id, target_id: {
                "status": "INCONCLUSIVE"
            },
            max_actions=5,
        )
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(
            result["summary"]["handoff"]["handoff_id"], self.handoff["handoff_id"]
        )
        self.assertTrue(result["decisions"])
        self.assertEqual(
            result["decisions"][0]["detail"]["handoff_id"],
            self.handoff["handoff_id"],
        )

    def test_changing_handoff_changes_planner_decisions(self) -> None:
        baseline = self._plan()
        baseline_features = {
            item["target_id"]
            for item in baseline["decisions"]
            if item["action_type"] == "OPEN_FEATURE_INVESTIGATION"
        }
        self.assertTrue(baseline_features)
        target = sorted(baseline_features)[0]
        payload = dict(self.handoff)
        payload.pop("handoff_id", None)
        payload["features"] = [
            item
            for item in payload["features"]
            if str(item["feature_id"]) != target
        ]
        payload["recommendations"] = [
            item
            for item in payload.get("recommendations", [])
            if str(item.get("feature_id")) != target
        ]
        self._update_handoff(self.handoff["handoff_id"], payload)
        changed = self._plan()
        changed_features = {
            item["target_id"]
            for item in changed["decisions"]
            if item["action_type"] == "OPEN_FEATURE_INVESTIGATION"
        }
        self.assertNotIn(target, changed_features)
        self.assertNotEqual(baseline_features, changed_features)

    def test_stale_handoff_is_detected_and_not_trusted(self) -> None:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        plan = self._plan()
        self.assertEqual(plan["handoff"]["status"], "STALE")
        self.assertTrue(
            any(
                item["action_type"] == "REFRESH_HANDOFF"
                for item in plan["decisions"]
            )
        )
        details = [
            item
            for item in plan["decisions"]
            if item["action_type"] == "REFRESH_HANDOFF"
        ][0]["detail"]
        self.assertIn("changed", str(details["reason"]).lower())

    def test_missing_handoff_information_remains_explicit(self) -> None:
        payload = dict(self.handoff)
        payload.pop("handoff_id", None)
        payload["features"] = list(payload["features"]) + [
            {
                "feature_id": "missing-feature-id",
                "name": "Missing feature",
                "state": "MAPPED",
                "function_classes": [],
                "endpoints": [],
                "investigated": False,
                "evidence_id": None,
            }
        ]
        self._update_handoff(self.handoff["handoff_id"], payload)
        plan = self._plan()
        kinds = {
            item.get("kind") for item in plan["handoff"]["unknowns"]
        }
        self.assertIn("HANDOFF_FEATURE_NOT_FOUND", kinds)

    def test_missing_handoff_is_explicit_and_engagement_isolated(self) -> None:
        other = self.store.create_engagement(
            "phase5-handoff-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other"
                )
            ],
        )
        plan = self.system["campaign"].planner.plan(
            other.engagement_id, max_actions=5
        )
        self.assertEqual(plan["handoff"]["status"], "MISSING")
        self.assertIsNone(plan["handoff"]["handoff_id"])
        self.assertTrue(
            any(
                item["action_type"] == "REFRESH_HANDOFF"
                for item in plan["decisions"]
            )
        )
        self.assertEqual(
            self.system["handoff"].list_handoffs(other.engagement_id), []
        )

    def test_duplicate_handoff_consumption_is_idempotent(self) -> None:
        first = self._plan()
        second = self._plan()
        self.assertEqual(first["decisions"], second["decisions"])
        self.assertEqual(first["handoff"], second["handoff"])
        self.assertEqual(
            len(self.system["handoff"].list_handoffs(self.engagement.engagement_id)),
            1,
        )

    def test_invalid_lead_evidence_cannot_become_trusted(self) -> None:
        payload = dict(self.handoff)
        payload.pop("handoff_id", None)
        payload["leads"] = [
            {
                "lead_id": "lead-with-forged-evidence",
                "title": "Forged lead",
                "category": "EXPOSURE",
                "confidence": "HIGH",
                "evidence_ids": ["does-not-exist"],
            }
        ] + list(payload.get("leads", []))
        self._update_handoff(self.handoff["handoff_id"], payload)
        plan = self._plan()
        lead_decisions = [
            item
            for item in plan["decisions"]
            if item["action_type"] == "REVIEW_LEAD"
            and item["target_id"] == "lead-with-forged-evidence"
        ]
        self.assertEqual(lead_decisions, [])
        kinds = {
            item.get("kind") for item in plan["handoff"]["unknowns"]
        }
        self.assertIn("HANDOFF_LEAD_EVIDENCE_INVALID", kinds)


if __name__ == "__main__":
    unittest.main()
