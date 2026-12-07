"""Phase 3 adaptive portfolio planning and bounded campaign tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.claim_integrity import (
    authentication_claim_scope,
    rest_api_claim_scope,
)
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class Phase3CampaignTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase3-campaign",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase3 fixture"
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
            name="Phase 3 Program",
            platform="local-fixture",
            source_reference="phase3 fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.system["auth"].seed_engagement(self.engagement.engagement_id)
        self.system["stateful"].seed_engagement(self.engagement.engagement_id)
        self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-a",
            role="USER",
            tenant="tenant-a",
        )
        self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-b",
            role="USER",
            tenant="tenant-b",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _feature(self, name: str):
        return next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == name
        )

    def _investigate(self, feature):
        return self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def _hypothesis(self, feature, investigation, scope, title):
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title=title,
            claim=f"Structured campaign claim: {title}.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Campaign planner fixture.",
            claim_scope=scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        return hypothesis, plan

    def test_campaign_plans_and_executes_only_read_only_plans(self) -> None:
        rest_feature = self._feature("REST tenant administration")
        rest_investigation = self._investigate(rest_feature)
        rest_scope = rest_api_claim_scope(
            feature_name=str(rest_feature["name"]),
            path_template="/api/rest/accounts/{account_id}",
            method="GET",
            mechanism="BOLA",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-b",
            resource_id="account-a",
            subclass_ids=["AZ-01"],
        )
        rest_hypothesis, _ = self._hypothesis(
            rest_feature, rest_investigation, rest_scope, "Campaign REST BOLA"
        )
        auth_feature = self._feature("Authentication and sessions")
        auth_investigation = self._investigate(auth_feature)
        auth_scope = authentication_claim_scope(
            feature_name=str(auth_feature["name"]),
            path_template="/auth/login",
            method="POST",
            mechanism="mfa_bypass",
            account_identity="account-mfa",
            principal_context="account-mfa",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            operation_class="STATE_CHANGING",
            subclass_ids=["AUTH-04"],
        )
        auth_hypothesis, _ = self._hypothesis(
            auth_feature,
            auth_investigation,
            auth_scope,
            "Campaign MFA approval required",
        )
        executed: list[str] = []

        def execute(engagement_id, hypothesis_id):
            executed.append(hypothesis_id)
            return {"status": "SUPPORTED", "hypothesis_id": hypothesis_id}

        result = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=execute,
            max_actions=12,
        )
        self.assertEqual(result["status"], "COMPLETED")
        self.assertFalse(result["duplicate"])
        self.assertIn(
            str(rest_hypothesis["hypothesis_id"]), executed
        )
        self.assertNotIn(
            str(auth_hypothesis["hypothesis_id"]), executed
        )
        decisions = result["decisions"]
        self.assertTrue(
            any(
                item["action_type"] == "PLAN_REQUIRES_APPROVAL"
                and item["target_id"] == auth_hypothesis["hypothesis_id"]
                for item in decisions
            )
        )
        self.assertTrue(
            any(
                item["action_type"] == "EXECUTE_READ_ONLY_PLAN"
                and item["target_id"] == rest_hypothesis["hypothesis_id"]
                and item["status"] == "APPLIED"
                for item in decisions
            )
        )
        self.assertGreaterEqual(result["summary"]["executed"], 1)
        campaigns = self.system["campaign"].list_campaigns(
            self.engagement.engagement_id
        )
        self.assertEqual(len(campaigns), 1)
        second = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=execute,
            max_actions=12,
        )
        self.assertTrue(second["duplicate"])
        self.assertEqual(
            len(
                self.system["campaign"].list_campaigns(
                    self.engagement.engagement_id
                )
            ),
            1,
        )

    def test_campaign_does_not_plan_or_execute_context_blocked_hypothesis(self) -> None:
        feature = self._feature("REST tenant administration")
        investigation = self._investigate(feature)
        blocked = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Context blocked campaign fixture",
            claim="A specialist proposal awaiting identities and method.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Campaign must not invent missing context.",
            claim_scope={
                "schema_version": 1,
                "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                "dimensions": {"feature": str(feature["name"])},
                "required_dimensions": ["feature", "operation", "owner_context"],
                "coverage": {"endpoints": []},
                "conclusion_conditions": {},
                "unresolved_cases": ["operation class", "authorized owner context"],
            },
            initial_lifecycle="NEEDS_CONTEXT",
        )
        executed: list[str] = []

        result = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=lambda engagement_id, hypothesis_id: (
                executed.append(hypothesis_id) or {"status": "SUPPORTED"}
            ),
            max_actions=20,
        )
        self.assertNotIn(str(blocked["hypothesis_id"]), executed)
        review = [
            item for item in result["decisions"]
            if item["target_id"] == blocked["hypothesis_id"]
            and item["action_type"] == "RESOLVE_CONTEXT"
        ]
        self.assertTrue(review)
        self.assertEqual(review[0]["status"], "ADVISORY")
        self.assertEqual(
            self.store.get_hypothesis(str(blocked["hypothesis_id"]))["lifecycle"],
            "NEEDS_CONTEXT",
        )
        self.assertEqual(
            self.store.list_test_plans(self.engagement.engagement_id),
            [],
        )
        self.assertFalse(
            any(
                item["action_type"] == "REVISE_OR_REOPEN"
                and item["hypothesis_id"] == blocked["hypothesis_id"]
                for item in self.store.list_adaptive_actions(
                    self.engagement.engagement_id
                )
            )
        )
        self.assertTrue(
            any(
                item["action_type"] == "RESOLVE_CONTEXT"
                and item["hypothesis_id"] == blocked["hypothesis_id"]
                and item["status"] == "PROPOSED"
                for item in self.store.list_adaptive_actions(
                    self.engagement.engagement_id
                )
            )
        )

    def test_portfolio_scores_coverage_and_reports_explainable_decisions(self) -> None:
        feature = self._feature("Authentication and sessions")
        investigation = self._investigate(feature)
        scope = authentication_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/auth/login",
            method="POST",
            mechanism="login_enumeration",
            account_identity="account-a",
            principal_context="missing-account",
            owner_tenant="tenant-a",
            principal_tenant="tenant-a",
            operation_class="STATE_CHANGING",
            subclass_ids=["AUTH-01"],
        )
        hypothesis, _ = self._hypothesis(
            feature, investigation, scope, "Portfolio auth hypothesis"
        )
        self.system["learning"].record(
            layer="LESSONS",
            title="Authentication enumeration baseline",
            body="Compare account existence and error behavior with deterministic fixtures.",
            provenance="phase3 test lesson",
            applicability="authentication login enumeration",
            confidence="MEDIUM",
            engagement_id=self.engagement.engagement_id,
        )
        plan = self.system["campaign"].planner.plan(
            self.engagement.engagement_id, max_actions=10
        )
        boost, learning_titles = self.system["campaign"].planner._learning_boost(
            self.engagement.engagement_id,
            "authentication login enumeration account existence",
        )
        self.assertGreater(boost, 0)
        self.assertTrue(learning_titles)
        self.assertTrue(plan["decisions"])
        self.assertTrue(plan["feature_scores"])
        auth_feature = next(
            item
            for item in plan["feature_scores"]
            if item["feature_id"] == feature["feature_id"]
        )
        self.assertTrue(auth_feature["coverage_gaps"])
        self.assertGreater(auth_feature["score"], 0)
        create_decisions = [
            item
            for item in plan["decisions"]
            if item["action_type"] == "CREATE_TEST_PLAN"
            and item["target_id"] == hypothesis["hypothesis_id"]
        ]
        # The plan may already exist, so the planner should at least see the
        # hypothesis in its decision set or scores rather than silently dropping it.
        if not create_decisions:
            self.assertTrue(
                any(
                    item["target_id"] == hypothesis["hypothesis_id"]
                    for item in plan["decisions"]
                )
            )
        self.assertTrue(all(item["rationale"] for item in plan["decisions"]))
        self.assertTrue(plan["advisory"])
        self.assertEqual(plan["budget"]["max_actions"], 10)

    def test_recon_handoff_contract_and_views(self) -> None:
        handoff = self.system["handoff"].build(self.engagement.engagement_id)
        self.assertTrue(handoff["assets"])
        self.assertTrue(handoff["applications"])
        self.assertTrue(handoff["features"])
        self.assertIn("coverage_gaps", handoff)
        self.assertTrue(handoff["auth_contexts"])
        self.assertTrue(handoff["recommendations"])
        self.assertFalse(handoff["provenance"]["external_access"])
        latest = self.system["handoff"].latest(self.engagement.engagement_id)
        self.assertEqual(latest["handoff_id"], handoff["handoff_id"])
        event_types = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("RECON_HUNTING_HANDOFF_READY", event_types)
        dashboard = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )
        self.assertIsNotNone(dashboard["recon_handoff"])
        from research_core.web_ui import WebControlCenter

        page = WebControlCenter(self.system, self.store)._render(
            dashboard, "phase3-session", "csrf"
        )
        self.assertIn("Recon-to-Hunting handoff", page)
        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "handoff",
                    "list",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn(handoff["handoff_id"], output.getvalue())
        other = self.store.create_engagement(
            "phase3-other-handoff",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other fixture"
                )
            ],
        )
        self.assertEqual(self.system["handoff"].list_handoffs(other.engagement_id), [])

    def test_campaign_planner_retains_chain_and_contradiction_reviews(self) -> None:
        self.store.create_synthesis_report(
            self.engagement.engagement_id,
            report={
                "potential_chains": [
                    {
                        "source": "hypothesis-a",
                        "target": "hypothesis-b",
                        "relationship": "MERGED_INTO",
                        "rationale": "Advisory chain fixture.",
                    }
                ],
                "contradictions": [
                    {
                        "feature_id": "feature-a",
                        "hypothesis_ids": ["hypothesis-a", "hypothesis-b"],
                        "conclusions": ["CONFIRMED", "DISPROVEN"],
                    }
                ],
            },
        )
        plan = self.system["campaign"].planner.plan(
            self.engagement.engagement_id, max_actions=20
        )
        actions = {item["action_type"] for item in plan["decisions"]}
        self.assertIn("REVIEW_CHAIN", actions)
        self.assertIn("REVIEW_CONTRADICTION", actions)
        chain = next(
            item
            for item in plan["decisions"]
            if item["action_type"] == "REVIEW_CHAIN"
        )
        self.assertIn("independent Evidence", chain["rationale"])

    def test_campaign_orchestrator_integration_dashboard_and_cli(self) -> None:
        summary = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(summary.awaiting_researcher)
        campaigns = self.system["campaign"].list_campaigns(
            self.engagement.engagement_id
        )
        self.assertTrue(campaigns)
        decisions = self.system["campaign"].decisions(
            str(campaigns[0]["campaign_id"])
        )
        self.assertTrue(decisions)
        event_types = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("RESEARCH_CAMPAIGN_PLANNED", event_types)
        self.assertIn("RESEARCH_CAMPAIGN_COMPLETED", event_types)
        dashboard = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )
        self.assertTrue(dashboard["campaigns"])
        self.assertTrue(dashboard["campaign_decisions"])
        from research_core.web_ui import WebControlCenter

        page = WebControlCenter(self.system, self.store)._render(
            dashboard, "phase3-session", "csrf"
        )
        self.assertIn("Research campaigns", page)
        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "campaign",
                    "list",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertIn("COMPLETED", output.getvalue())

    def test_campaign_engagement_isolation(self) -> None:
        other = self.store.create_engagement(
            "phase3-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="other fixture"
                )
            ],
        )
        result = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=lambda engagement_id, hypothesis_id: {
                "status": "INCONCLUSIVE"
            },
            max_actions=3,
        )
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(
            self.system["campaign"].list_campaigns(other.engagement_id), []
        )
        self.assertEqual(
            self.system["campaign"].decisions(str(result["campaign_id"]))[0][
                "engagement_id"
            ],
            self.engagement.engagement_id,
        )


if __name__ == "__main__":
    unittest.main()
