"""Phase 8 Lead Intelligence lifecycle tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class LeadIntelligenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase8-leads",
            [ScopeRule.from_origin("https://app.example.test", source_reference="phase8")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 8 Leads",
            platform="local-fixture",
            source_reference="phase8",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.service = self.system["lead_intelligence"]
        self.feature = self.store.list_features(self.engagement.engagement_id)[0]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_lead_lifecycle_and_integrity(self) -> None:
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Object boundary lead",
            fact="Observed object identifier across two mock contexts.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Authorization comparison",
        )
        self.assertEqual(lead["lead_lifecycle"], "OBSERVATION")
        verified = self.service.verify(
            str(lead["lead_id"]), rationale="Evidence-backed observation."
        )
        self.assertEqual(verified["lead_lifecycle"], "VERIFIED_LEAD")
        with self.assertRaises(ValueError):
            self.service.record_outcome(
                str(lead["lead_id"]),
                to_state="CONFIRMED_VULNERABILITY",
                rationale="Lifecycle cannot skip independent testing.",
            )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Lead hypothesis",
            claim="A lead-derived authorization claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Lead-derived hypothesis.",
        )
        hypothesis_link = self.service.link_hypothesis(
            str(lead["lead_id"]), str(hypothesis["hypothesis_id"]),
            rationale="Lead informed a hypothesis.",
        )
        self.assertEqual(hypothesis_link["lead_lifecycle"], "HYPOTHESIS")
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id,
            str(hypothesis["hypothesis_id"]),
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Direct lifecycle test fixture.",
        )
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
            title="Lead finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Synthetic finding fixture.",
        )
        self.service.record_finding_for_leads(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            finding_id=str(finding["finding_id"]),
        )
        lead = self.store.get_lead(str(lead["lead_id"]))
        self.assertEqual(lead["lead_lifecycle"], "CONFIRMED_VULNERABILITY")
        report = self.store.create_report(
            self.engagement.engagement_id,
            finding_id=str(finding["finding_id"]),
            title="Lead lifecycle report fixture",
            body_markdown="# Report\n\n## Summary\n\nLifecycle fixture.",
        )
        self.service.record_report_for_leads(
            self.engagement.engagement_id,
            finding_id=str(finding["finding_id"]),
            report_id=str(report["report_id"]),
        )
        lead = self.store.get_lead(str(lead["lead_id"]))
        self.assertEqual(lead["lead_lifecycle"], "REPORTABLE_FINDING")
        self.assertEqual(len(self.service.history(str(lead["lead_id"]))), 4)

    def test_lead_rejects_foreign_and_invalid_evidence(self) -> None:
        other = self.store.create_engagement(
            "phase8-leads-other",
            [ScopeRule.from_origin("https://other.example.test", source_reference="other")],
        )
        with self.assertRaises(Exception):
            self.service.observation(
                self.engagement.engagement_id,
                title="Foreign lead",
                fact="Foreign evidence attempt.",
                category="AUTHORIZATION",
                confidence="LOW",
                evidence_ids=["missing-evidence"],
                future_use="Should fail.",
            )
        self.assertEqual(self.store.list_leads(other.engagement_id), [])

    def test_dashboard_exposes_lead_lifecycle(self) -> None:
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Dashboard lead",
            fact="Observation fixture.",
            category="AUTHORIZATION",
            confidence="LOW",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Dashboard visibility.",
        )
        summary = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )
        self.assertTrue(summary["lead_lifecycle"])
        self.assertEqual(summary["lead_lifecycle"][0]["lifecycle"], "OBSERVATION")


    def test_orchestrator_updates_linked_lead_on_finding(self) -> None:
        from research_core.claim_integrity import rest_api_claim_scope

        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = rest_api_claim_scope(
            feature_name=str(self.feature["name"]),
            path_template="/api/rest/accounts/{account_id}",
            method="GET",
            mechanism="BOLA",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-b",
            resource_id="account-a",
            subclass_ids=["AZ-01"],
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Lead-linked REST claim",
            claim="REST alternate-account comparison claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Lead lifecycle orchestrator fixture.",
            claim_scope=scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id,
            str(hypothesis["hypothesis_id"]),
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Orchestrator lead integration fixture.",
        )
        session_a = self.store.create_account_session(
            self.engagement.engagement_id,
            label="lead-a", role="USER", tenant="tenant-a",
        )
        session_b = self.store.create_account_session(
            self.engagement.engagement_id,
            label="lead-b", role="USER", tenant="tenant-b",
        )
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Lead-linked observation",
            fact="Observed REST object boundary.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Authorization comparison.",
        )
        self.service.verify(
            str(lead["lead_id"]), rationale="Verified lead observation."
        )
        self.service.link_hypothesis(
            str(lead["lead_id"]), str(hypothesis["hypothesis_id"]),
            rationale="Lead consumed by hypothesis.",
        )
        result = self.system["orchestrator"]._execute_claim_probe(
            self.engagement.engagement_id,
            self.feature,
            self.store.get_application(str(self.feature["application_id"])),
            attempt,
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
            baseline_session_id=str(session_a["session_id"]),
            alternate_session_id=str(session_b["session_id"]),
        )
        self.assertIsNotNone(result)
        updated = self.store.get_lead(str(lead["lead_id"]))
        self.assertEqual(updated["lead_lifecycle"], "CONFIRMED_VULNERABILITY")
        self.assertEqual(updated["finding_id"], result["finding_id"])


if __name__ == "__main__":
    unittest.main()
