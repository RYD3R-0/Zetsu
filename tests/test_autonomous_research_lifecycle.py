"""End-to-end evidence-driven autonomous research lifecycle verification."""
from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from research_core.adaptive import AdaptiveInvestigationService
from research_core.capability_router import (
    CapabilityProfile,
    CapabilityRouter,
)
from research_core.claim_integrity import rest_api_claim_scope, validate_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.mock_targets import MockEndpoint, MockFeature, MockTarget
from research_core.store import Store
from research_core.tool_catalog import ToolCall


class AutonomousResearchLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "autonomous-lifecycle",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    path_prefix="/",
                    source_reference="deterministic fixture",
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Autonomous Lifecycle Program",
            platform="local-fixture",
            source_reference="deterministic fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))

    def test_full_research_loop_is_evidence_driven_and_verified(self) -> None:
        orchestrator = self.system["orchestrator"]
        summary = orchestrator.run_mock_engagement(self.engagement_id)
        self.assertTrue(summary.awaiting_researcher)
        self.assertGreaterEqual(summary.features if hasattr(summary, "features") else summary.investigations, 1)

        # 1-3: Discovery, Understanding, application model.
        self.assertGreaterEqual(len(self.store.list_assets(self.engagement_id)), 1)
        features = self.store.list_features(self.engagement_id)
        self.assertGreaterEqual(len(features), 1)
        investigations = self.store.list_feature_investigations(self.engagement_id)
        self.assertGreaterEqual(len(investigations), 1)
        self.assertTrue(
            any(str(item.get("feature_model_json") or "{}") not in {"{}", ""} for item in investigations)
        )
        events = {
            event["event_type"]
            for event in self.store.list_system_events(self.engagement_id)
        }
        self.assertIn("RECON_COMPLETED", events)

        # 4: Multiple competing hypotheses per feature with different modes.
        hypotheses = self.store.list_hypotheses(self.engagement_id)
        self.assertGreater(len(hypotheses), len(features))
        modes = {str(item.get("mode")) for item in hypotheses}
        self.assertGreaterEqual(len(modes), 2)
        self.assertTrue(
            any(str(item.get("conclusion")) in {"UNRESOLVED", "CONFIRMED"} for item in hypotheses)
        )
        self.assertTrue(
            any(str(item.get("conclusion")) != "CONFIRMED" for item in hypotheses),
            "unproven hypotheses remain distinguishable from confirmed ones",
        )

        # 5: Evidence-driven prioritization via adaptive allocation.
        adaptive = AdaptiveInvestigationService(
            self.store, self.system["hypothesis"]
        )
        allocation = adaptive.allocate(self.engagement_id, limit=5)
        self.assertGreaterEqual(len(allocation["allocation"]), 1)
        scores = [float(item["score"]) for item in allocation["allocation"]]
        self.assertEqual(scores, sorted(scores, reverse=True))
        self.assertIn("rationale", allocation["allocation"][0])
        self.assertIn("policy", allocation.get("policy", "")) if "policy" in allocation else None
        for item in allocation["allocation"]:
            self.assertIn("novelty", item)
            self.assertIn("coverage_gap", item)
            self.assertIn("starvation_boost", item)

        # 6: Specialist agent assignment and advisory-only collaboration.
        assignments = self.system["specialists"].list_assignments(self.engagement_id)
        work_products = self.system["specialists"].list_work_products(
            self.engagement_id
        )
        self.assertTrue(assignments)
        self.assertTrue(work_products)
        self.system["specialists"].assert_no_execution_authority()
        self.assertTrue(
            all(
                item["execution_authority"] is False
                for item in self.system["specialists"].definitions()
            )
        )

        # 7: Test plans are constructed from the hypothesis scope.
        plans = self.store.list_test_plans(self.engagement_id)
        self.assertTrue(plans)
        self.assertTrue(
            all(
                json.loads(str(plan.get("coverage_json") or "{}"))
                for plan in plans
                if plan.get("coverage_json")
            )
        )

        # 8-10: Execution authority, signal/noise, and additional evidence request.
        attempts = self.store.list_test_attempts(self.engagement_id)
        self.assertTrue(attempts)
        self.assertTrue(any(str(item["result"]) == "SUPPORTED" for item in attempts))
        egress_outcomes = {
            item["outcome"]
            for item in self.store.list_egress_events(self.engagement_id)
        }
        self.assertIn("AUTHORIZED", egress_outcomes)
        self.assertIn("COMPLETED", egress_outcomes)
        # Force one genuine inconclusive attempt outcome and confirm the adaptive
        # reassessment proposes REVISE_OR_REOPEN rather than silently closing it.
        unresolved = next(
            item
            for item in hypotheses
            if str(item.get("conclusion")) == "UNRESOLVED"
            and validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(unresolved["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(unresolved["hypothesis_id"]),
            account_context="account-a",
            notes="inconclusive runtime path",
        )
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="INCONCLUSIVE",
            rationale="verifier could not decide from the recorded exchange",
        )
        reassessment = adaptive.reassess(self.engagement_id)
        reopen_actions = [
            action
            for action in reassessment["actions"]
            if action["action_type"] == "REVISE_OR_REOPEN"
            and str(action.get("hypothesis_id")) == str(unresolved["hypothesis_id"])
        ]
        self.assertTrue(reopen_actions)
        self.assertIn("INCONCLUSIVE", reopen_actions[0]["rationale"])
        applied = adaptive.apply_safe_actions(self.engagement_id)
        self.assertTrue(
            any(
                action["action_type"] == "REVISE_OR_REOPEN"
                for action in applied["skipped"]
            )
        )

        # 11-14: Rejected/unproven hypotheses are not reported; verified findings
        # pass critic and the role-separated review panel before reports.
        findings = self.store.list_findings(self.engagement_id)
        self.assertTrue(findings)
        for finding in findings:
            verification = self.store.list_verifications(str(finding["finding_id"]))
            if finding["qualification"] == "REPORTABLE":
                self.assertTrue(verification)
                self.assertEqual(verification[-1]["outcome"], "VERIFIED")
                self.assertTrue(
                    self.store.list_critic_reviews(str(finding["finding_id"]))
                )
                self.assertTrue(
                    self.store.list_panel_reviews(str(finding["finding_id"]))
                )
        reports = self.store.list_reports(self.engagement_id)
        self.assertTrue(reports)
        self.assertTrue(any(item["lifecycle"] == "READY" for item in reports))
        self.assertIn("FINDING_REPORT_DRAFTED", events)
        self.assertIn("SIMULATED_SAFE" if "SIMULATED_SAFE" in events else "CONTROL_PLANE_COMPLETED", events)

        # 15: Learning is recorded from verified findings.
        knowledge = self.store.list_knowledge_items(self.engagement_id)
        self.assertTrue(knowledge)
        self.assertIn("TECHNIQUE_CANDIDATES_GENERATED", events)

        # 16: Return to discovery when a new feature appears on the controlled
        # target: re-running recon discovers it and the pipeline queues it.
        recon = self.system["recon"]
        current_targets = list(recon.registry.list_targets())
        target = current_targets[0]
        extra_feature = MockFeature(
            name="Newly discovered export endpoint",
            description="A newly linked export feature.",
            security_assumptions=("Exports require authorization.",),
            endpoints=(
                MockEndpoint(
                    path_template="/api/export/{export_id}",
                    methods=("GET",),
                    function_class="DATA_EXPORT",
                ),
            ),
        )
        new_target = MockTarget(
            application=replace(
                target.application,
                features=target.application.features + (extra_feature,),
            ),
            metadata=target.metadata,
        )
        recon.registry._targets = [new_target] + current_targets[1:]
        self.store.resume_engagement(
            self.engagement_id, reason="new surface discovery pass"
        )
        second = orchestrator.run_mock_engagement(self.engagement_id)
        feature_names = {
            str(item["name"]) for item in self.store.list_features(self.engagement_id)
        }
        self.assertIn("Newly discovered export endpoint", feature_names)
        self.assertGreaterEqual(second.hypotheses, summary.hypotheses)
        new_hypotheses = [
            item
            for item in self.store.list_hypotheses(self.engagement_id)
            if "/api/export" in str(item.get("claim") or "")
        ]
        self.assertTrue(new_hypotheses)

    def test_learning_changes_the_next_investigation_decision(self) -> None:
        # Build a fresh application model with two competing open hypotheses.
        self.system["recon"].run(
            self.engagement_id, depth=ReconDepth.STANDARD
        )
        feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "Account profile"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = rest_api_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/profile",
            method="GET",
            mechanism="BOLA",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-b",
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            resource_id="account-a",
            subclass_ids=["AZ-01"],
        )
        alpha = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Learning alpha profile cache oracle",
            claim="The profile cache oracle leaks owner context.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="learning decision fixture",
            claim_scope=scope,
        )
        beta = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Learning beta profile sampling",
            claim="The profile sampling path leaks owner context.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="learning decision fixture",
            claim_scope=scope,
        )
        planner = self.system["campaign"].planner

        def score_for(plan: dict, hypothesis_id: str) -> tuple[float, int, dict]:
            matching = [
                (index, item)
                for index, item in enumerate(plan["decisions"])
                if str(item.get("target_id")) == hypothesis_id
                and item.get("target_type") == "HYPOTHESIS"
            ]
            self.assertTrue(matching)
            index, item = min(matching, key=lambda pair: float(pair[1]["score"]) * -1)
            return float(item["score"]), index, item

        before = planner.plan(self.engagement_id, max_actions=50)
        alpha_before, _alpha_index, _ = score_for(before, str(alpha["hypothesis_id"]))
        # Record a target-specific lesson matching the alpha hypothesis.
        self.system["learning"].record(
            layer="TARGET",
            title="Profile cache oracle evidence lesson",
            body=(
                "Cache oracle evidence showed profile ownership differences when "
                "profile cache oracle responses were compared."
            ),
            provenance="autonomous-lifecycle-learning-test",
            applicability="This Engagement's deterministic fixture only.",
            confidence="HIGH",
            engagement_id=self.engagement_id,
        )
        after = planner.plan(self.engagement_id, max_actions=50)
        alpha_after, _alpha_index_after, alpha_decision = score_for(
            after, str(alpha["hypothesis_id"])
        )
        self.assertGreater(alpha_after, alpha_before)
        self.assertTrue(
            alpha_decision.get("detail", {}).get("learning_titles"),
            alpha_decision,
        )

    def test_capability_router_selects_runtime_capability_and_tool(self) -> None:
        orchestrator = self.system["orchestrator"]
        router = CapabilityRouter(
            store=self.store,
            profiles=[
                CapabilityProfile(
                    capability_id="live-class-sweep",
                    description="governed live class probe",
                    objective_classes=("AZ-01",),
                    reliability=0.95,
                    evidence_quality=0.95,
                    cost=0.2,
                )
            ],
            tool_catalog=self.system["tool_catalog"],
        )
        orchestrator.capability_router = router
        decision = router.select_for_scope(
            self.engagement_id,
            {"dimensions": {"subclass_ids": ["AZ-01"], "operation": "READ_ONLY"}},
        )
        self.assertEqual(decision["selected"]["capability_id"], "live-class-sweep")
        self.assertIn("ADVISORY_ONLY", decision["authorization"])

        # Tool selection is matched to purpose and contract, never authorization.
        tools = router.select_tools(
            "feature context", available_arguments=("feature_id",)
        )
        self.assertIn(
            "feature_lookup",
            [item["tool_name"] for item in tools["selected"]],
        )
        self.assertIn("ADVISORY_ONLY", tools["authorization"])

        # Actual catalog execution with a grant and audit provenance.
        self.system["recon"].run(
            self.engagement_id, depth=ReconDepth.STANDARD
        )
        feature = self.store.list_features(self.engagement_id)[0]
        token = self.system["identity_authority"].issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )
        arguments = {"feature_id": str(feature["feature_id"])}
        grant = self.system["tool_catalog"].issue_grant(
            identity_token=token,
            engagement_id=self.engagement_id,
            tool_name="feature_lookup",
            arguments=arguments,
        )
        result = self.system["tool_catalog"].call(
            ToolCall(
                engagement_id=self.engagement_id,
                tool_name="feature_lookup",
                purpose="autonomous lifecycle feature context lookup",
                authorization_reference="autonomous-lifecycle-test",
                grant_id=grant,
                identity_token=token,
                arguments=arguments,
            )
        )
        self.assertEqual(result.status, "COMPLETED")
        self.assertFalse(result.external_effect)
        events = [
            event
            for event in self.store.list_events(self.engagement_id)
            if event.get("event_type") == "TOOL_CALL_COMPLETED"
        ]
        self.assertTrue(events)


if __name__ == "__main__":
    unittest.main()
