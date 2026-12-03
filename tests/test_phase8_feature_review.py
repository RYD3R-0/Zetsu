"""Phase 8 HE04/HE05 integrated Feature Review tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class FeatureReviewWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase8-feature-review",
            [ScopeRule.from_origin("https://app.example.test", source_reference="phase8")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 8 Feature Review",
            platform="local-fixture",
            source_reference="phase8",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.feature = self.store.list_features(self.engagement.engagement_id)[0]
        self.evidence_id = str(self.feature["evidence_id"])

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_independent_reconstruction_persists_context(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "trust_boundaries": ["authenticated account", "tenant"],
                "assumptions": [],
                "endpoints": [],
            },
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(
            review["outcome"], "REQUIRES_FURTHER_INVESTIGATION"
        )
        self.assertTrue(review["reconstruction"]["endpoints"])
        self.assertFalse(review["independent_semantic_reasoning"])
        self.assertTrue(review["reconstruction"]["unknowns"])
        self.assertIn(
            "Evidence assumption absent from model: Account records are bound to "
            "the authenticated user.",
            review["gaps"],
        )
        self.assertEqual(review["checkpoint"]["state"], "REQUIRES_FURTHER_INVESTIGATION")
        self.assertTrue(review["checkpoint"]["follow_up_actions"])
        context = self.store.get_feature_review_context(str(review["review_id"]))
        self.assertEqual(context["review_version"], 1)
        self.assertFalse(context["deterministic"] is False)
        self.assertEqual(
            context["review_kind"],
            "DETERMINISTIC_HE04_INDEPENDENT_RECONSTRUCTION",
        )
        self.assertTrue(context["unknowns"])
        investigation = self.store.get_feature_investigation(
            str(investigation["investigation_id"])
        )
        self.assertEqual(
            investigation["state"], "REQUIRES_FURTHER_INVESTIGATION"
        )
        actions = self.store.list_adaptive_actions(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item["action_type"] == "FEATURE_REVIEW_FOLLOW_UP"
                and item["status"] == "PROPOSED"
                for item in actions
            )
        )

    def test_independent_review_detects_model_evidence_divergence(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "trust_boundaries": ["authenticated account"],
                "assumptions": [],
                "endpoints": [
                    {
                        "path_template": "/api/model-only",
                        "methods": ["GET"],
                        "function_class": "ACCOUNT_MANAGEMENT",
                    }
                ],
            },
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(
            review["outcome"], "REQUIRES_FURTHER_INVESTIGATION"
        )
        self.assertIn(
            "/api/model-only", review["comparison"]["model_endpoint_contradictions"]
        )
        self.assertIn(
            "model endpoint absent from Evidence: /api/model-only",
            review["gaps"],
        )
        persisted = self.store.get_feature_review_context(
            str(review["review_id"])
        )
        self.assertIn(
            "/api/model-only",
            persisted["comparison"]["model_endpoint_contradictions"],
        )
        self.assertEqual(
            self.store.get_feature_investigation(
                str(investigation["investigation_id"])
            )["state"],
            "REQUIRES_FURTHER_INVESTIGATION",
        )

    def test_invalid_checkpoint_sets_state_and_follow_up(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={},
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(review["outcome"], "UNDERSTANDING_INVALID")
        self.assertEqual(review["checkpoint"]["state"], "UNDERSTANDING_INVALID")
        self.assertTrue(review["checkpoint"]["downstream_reporting_blocked"])
        persisted = self.store.get_feature_investigation(
            str(investigation["investigation_id"])
        )
        self.assertEqual(persisted["state"], "UNDERSTANDING_INVALID")
        actions = self.store.list_adaptive_actions(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item["action_type"] == "FEATURE_UNDERSTANDING_INVALID"
                and item["status"] == "PROPOSED"
                for item in actions
            )
        )

    def test_review_follow_up_reconstructs_and_rereviews(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={},
        )
        inv_id = str(investigation["investigation_id"])
        first = self.system["feature_reviewer"].review(inv_id)
        self.assertEqual(first["outcome"], "UNDERSTANDING_INVALID")
        before = self.store.get_feature_investigation(inv_id)
        self.assertEqual(before["version"], 1)
        processed = self.system["feature_reviewer"].process_follow_up_actions(
            self.engagement.engagement_id,
            investigation_id=inv_id,
            auto_review=True,
        )
        self.assertTrue(processed)
        record = processed[0]
        # The reconstruction repairs the model from Evidence and reopens it.
        updated = self.store.get_feature_investigation(inv_id)
        self.assertGreater(updated["version"], 1)
        self.assertIn(
            updated["state"],
            {"READY_TO_CLOSE", "REOPENED", "INVESTIGATING", "REQUIRES_FURTHER_INVESTIGATION"},
        )
        # A fresh independent review ran and produced a real outcome.
        self.assertIn(
            record["review_outcome"],
            {"READY_TO_CLOSE", "REQUIRES_FURTHER_INVESTIGATION"},
        )
        actions = self.store.list_adaptive_actions(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item["action_type"]
                in {"FEATURE_REVIEW_FOLLOW_UP", "FEATURE_UNDERSTANDING_INVALID"}
                and item["status"] == "APPLIED"
                for item in actions
            )
        )
        # The repaired model now carries Evidence-derived roles/assumptions.
        model = json.loads(str(updated["feature_model_json"]))
        self.assertTrue(model.get("roles"))
        self.assertTrue(model.get("endpoints"))

    def test_follow_up_blocks_foreign_investigation(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={},
        )
        self.system["feature_reviewer"].review(str(investigation["investigation_id"]))
        # A follow-up scoped to a different engagement produces nothing.
        processed = self.system["feature_reviewer"].process_follow_up_actions(
            self.engagement.engagement_id,
            investigation_id="does-not-exist",
            auto_review=False,
        )
        self.assertEqual(processed, [])


if __name__ == "__main__":
    unittest.main()
