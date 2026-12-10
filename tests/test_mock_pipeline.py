from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import validate_claim_scope
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.execution import ExecutionEngine, MockAccessControlRuntime
from research_core.feature_review import FeatureReviewer
from research_core.hunting import HuntingEngine, HypothesisEngine
from research_core.learning import LearningSystem
from research_core.mock_targets import MockTargetRegistry
from research_core.orchestrator import MockOrchestrator
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.recon import ReconEngine
from research_core.reporting import ReportWriter
from research_core.store import EvidenceStore, Store
from research_core.verification import CriticEngine, VerificationEngine


class MockPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "mock full pipeline",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    path_prefix="/",
                    source_reference="deterministic local fixture",
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.evidence = EvidenceStore(self.root / "evidence", self.store)
        self.policy = PolicyEngine(self.store)
        self.gateway = RequestPolicyGateway(self.store, self.policy)
        self.runtime = MockAccessControlRuntime()
        self.execution = ExecutionEngine(
            self.store, self.evidence, self.gateway, self.runtime
        )
        self.recon = ReconEngine(self.store, self.evidence, MockTargetRegistry())
        self.hunting = HuntingEngine(self.store, self.evidence)
        self.hypotheses = HypothesisEngine(self.store, self.evidence)
        self.verification = VerificationEngine(self.store, self.evidence)
        self.critic = CriticEngine(self.store)
        self.learning = LearningSystem(self.store)
        self.reports = ReportWriter(self.store)
        self.orchestrator = MockOrchestrator(
            self.store,
            self.evidence,
            self.recon,
            self.hunting,
            self.hypotheses,
            self.execution,
            self.verification,
            self.critic,
            self.learning,
            self.reports,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_program_onboarding_and_recon_build_asset_and_application_map(self) -> None:
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Local Mock Program",
            platform="local",
            source_reference="deterministic fixture",
            roe={"allowed_origins": ["https://app.example.test"]},
        )
        self.assertEqual(program["state"], "REVIEW")
        approved = self.store.approve_program(program["program_id"])
        self.assertEqual(approved["state"], "APPROVED")

        result = self.recon.run(self.engagement.engagement_id)
        self.assertGreaterEqual(result.in_scope_assets, 1)
        self.assertGreaterEqual(result.applications, 1)
        self.assertGreaterEqual(result.features, 3)
        self.assertIn("https://api.example.test", result.out_of_scope_origins)
        self.assertEqual(len(self.store.list_assets(self.engagement.engagement_id)), 2)
        self.assertEqual(len(self.store.list_applications(self.engagement.engagement_id)), 1)
        self.assertGreaterEqual(len(self.store.list_leads(self.engagement.engagement_id)), 3)

    def test_relationship_graph_search_and_evidence_access_audit(self) -> None:
        self.recon.run(self.engagement.engagement_id)
        relationships = self.store.list_relationships(self.engagement.engagement_id)
        self.assertGreaterEqual(len(relationships), 4)
        results = self.store.search_research(
            self.engagement.engagement_id, "account"
        )
        self.assertTrue(any(item["kind"] == "feature" for item in results))
        lead = self.store.list_leads(self.engagement.engagement_id)[0]
        evidence_ids = json.loads(lead["evidence_ids_json"])
        self.evidence.read_verified(
            evidence_ids[0],
            accessor="test-reviewer",
            purpose="review",
        )
        accesses = self.store.list_evidence_access(evidence_ids[0])
        self.assertTrue(
            any(event["accessor"] == "test-reviewer" for event in accesses)
        )

    def test_feature_review_and_composite_hypotheses(self) -> None:
        self.recon.run(self.engagement.engagement_id)
        features = self.store.list_features(self.engagement.engagement_id)
        investigations = []
        for feature in features[:2]:
            investigations.append(
                self.hunting.start_feature_investigation(
                    self.engagement.engagement_id,
                    feature_id=feature["feature_id"],
                    feature_model={
                        "assumptions": ["mock assumption"],
                        "roles": ["account-a", "account-b"],
                    },
                )
            )
        reviewer = FeatureReviewer(self.store, self.evidence)
        review = reviewer.review(investigations[0]["investigation_id"])
        self.assertEqual(review["outcome"], "REQUIRES_FURTHER_INVESTIGATION")
        self.assertTrue(review["gaps"])
        composite = self.hypotheses.generate_composite_hypotheses(
            self.engagement.engagement_id
        )
        self.assertGreaterEqual(len(composite), 1)
        self.assertTrue(
            all(item["mode"] == "RELATIONSHIP" for item in composite)
        )
        # Composite candidates deliberately carry an imprecise cross-feature
        # scope and are preserved as NEEDS_CONTEXT, so planning must be refused
        # rather than producing a plan that can never be concluded.
        with self.assertRaisesRegex(ValueError, "needs context"):
            self.hypotheses.create_test_plan(
                self.engagement.engagement_id, composite[0]["hypothesis_id"]
            )
        persisted = self.store.get_hypothesis(
            str(composite[0]["hypothesis_id"])
        )
        self.assertEqual(persisted["lifecycle"], "NEEDS_CONTEXT")
        scope = json.loads(str(persisted["claim_scope_json"]))
        self.assertTrue(scope["unresolved_cases"])
        self.assertFalse(validate_claim_scope(scope)["precise"])

    def test_composite_candidates_are_bounded(self) -> None:
        """Pairs are O(n^2); a real crawl makes that thousands of untestable claims.

        Measured on a live engagement: one application with 76 features alone produced
        2,850 NEEDS_CONTEXT relationship hypotheses, and the researcher queue reached
        3,387. The bound is on the review set, not on coverage.
        """
        from unittest import mock

        self.recon.run(self.engagement.engagement_id)
        features = self.store.list_features(self.engagement.engagement_id)
        for feature in features[:2]:
            self.hunting.start_feature_investigation(
                self.engagement.engagement_id,
                feature_id=feature["feature_id"],
                feature_model={"roles": ["account-a", "account-b"]},
            )
        with mock.patch("research_core.hunting._MAX_COMPOSITE_CANDIDATES", 1):
            composite = self.hypotheses.generate_composite_hypotheses(
                self.engagement.engagement_id
            )
        self.assertEqual(len(composite), 1)

    def test_quick_recon_limits_feature_coverage(self) -> None:
        from research_core.entities import ReconDepth

        result = self.recon.run(
            self.engagement.engagement_id, depth=ReconDepth.QUICK
        )
        self.assertEqual(result.features, 1)
        self.assertEqual(result.depth, ReconDepth.QUICK)

    def test_asset_prioritization_is_explainable_and_scope_aware(self) -> None:
        from research_core.prioritization import AssetPrioritizer

        self.recon.run(self.engagement.engagement_id)
        ranked = AssetPrioritizer(self.store).rank(self.engagement.engagement_id)
        self.assertEqual(ranked[0]["origin"], "https://app.example.test")
        self.assertGreater(ranked[0]["score"], ranked[1]["score"])
        self.assertTrue(any("in scope" in reason for reason in ranked[0]["reasons"]))
        self.assertTrue(
            any("eligible" in reason for reason in ranked[0]["reasons"])
        )

    def test_deep_recon_captures_mock_browser_traffic(self) -> None:
        from research_core.entities import ReconDepth

        result = self.recon.run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.assertGreaterEqual(result.features, 3)
        sessions = self.store.list_browser_sessions(self.engagement.engagement_id)
        self.assertEqual(len(sessions), 1)
        traffic = self.store.list_browser_traffic(sessions[0]["session_id"])
        self.assertGreaterEqual(len(traffic), 1)
        self.assertTrue(all(event["status"] == 200 for event in traffic))

    def test_hypothesis_and_test_plan_are_persisted_and_versioned(self) -> None:
        recon = self.recon.run(self.engagement.engagement_id)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.hunting.start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.hypotheses.generate_for_investigation(
            self.engagement.engagement_id, investigation["investigation_id"]
        )
        self.assertGreaterEqual(len(generated), 4)
        self.assertTrue(
            {"LOGIC", "EVIDENCE", "PATTERN", "RELATIONSHIP"}.issubset(
                {str(item["mode"]) for item in generated}
            )
        )
        # A Test Plan requires a precise claim scope; the generic baseline
        # candidates are compound feature-wide claims, so select an
        # endpoint-specific candidate here.
        hypothesis = next(
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        plan = self.hypotheses.create_test_plan(
            self.engagement.engagement_id, hypothesis["hypothesis_id"]
        )
        self.assertTrue(plan["objective"])
        versions = self.store.list_hypothesis_versions(hypothesis["hypothesis_id"])
        self.assertGreaterEqual(len(versions), 2)
        self.assertEqual(recon.assets, 2)

    def test_full_mock_pipeline_reaches_report_and_awaits_researcher(self) -> None:
        summary = self.orchestrator.run_mock_engagement(self.engagement.engagement_id)
        self.assertTrue(summary.awaiting_researcher)
        self.assertGreaterEqual(summary.investigations, 3)
        self.assertGreaterEqual(summary.hypotheses, 12)
        self.assertGreaterEqual(summary.findings, 1)
        self.assertGreaterEqual(summary.reports, 1)
        reports = self.store.list_reports(self.engagement.engagement_id)
        self.assertTrue(all("mock" in report["body_markdown"].lower() for report in reports))
        self.assertTrue(all(report["lifecycle"] == "READY" for report in reports))
        self.assertEqual(
            self.store.get_engagement(self.engagement.engagement_id).state.value,
            "AWAITING_RESEARCHER",
        )

    def test_state_changing_operation_requires_approved_consumed_approval(self) -> None:
        intent = OperationIntent(
            self.engagement.engagement_id,
            "POST",
            "https://app.example.test/api/accounts/1",
            OperationClass.STATE_CHANGING,
            "Approval flow test",
        )
        blocked = self.execution.execute(intent)
        self.assertEqual(blocked.status, ExecutionStatus.AWAITING_APPROVAL)
        with self.store._connect() as connection:
            approval = connection.execute(
                "SELECT * FROM approvals WHERE engagement_id = ?",
                (self.engagement.engagement_id,),
            ).fetchone()
        self.assertIsNotNone(approval)
        self.store.decide_approval(approval["approval_id"], approved=True)
        executed = self.execution.execute(intent, approval_id=approval["approval_id"])
        self.assertEqual(executed.status, ExecutionStatus.COMPLETED)
        replay = self.execution.execute(intent, approval_id=approval["approval_id"])
        self.assertEqual(replay.status, ExecutionStatus.BLOCKED_BY_POLICY)

    def test_stale_capability_stop_generation_blocks_dispatch(self) -> None:
        # Consume the authority's issued capability after the kill switch changes
        # by using a controlled authority that mutates state during issue.
        from research_core.authority import ExecutionAuthority

        class MutatingAuthority(ExecutionAuthority):
            def issue(self, operation_id, intent, decision, *, stop_generation):
                capability = super().issue(
                    operation_id, intent, decision, stop_generation=stop_generation
                )
                self.store.set_global_kill_switch(True, reason="local stale capability test")
                return capability

        engine = ExecutionEngine(
            self.store,
            self.evidence,
            self.gateway,
            MockAccessControlRuntime(),
            authority=MutatingAuthority(self.store),
        )
        result = engine.execute(
            OperationIntent(
                self.engagement.engagement_id,
                "GET",
                "https://app.example.test/api/accounts/1",
                OperationClass.READ_ONLY,
                "stale capability test",
            )
        )
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.store.set_global_kill_switch(
            False,
            reason="local test reset",
            confirmation="DISABLE GLOBAL KILL SWITCH",
        )


if __name__ == "__main__":
    unittest.main()
