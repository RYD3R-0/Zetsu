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

    def _make_hypothesis(self, title: str, claim: str) -> dict[str, object]:
        investigations = self.system["hunting"].list_feature_investigations(
            self.engagement.engagement_id
        )
        if investigations:
            investigation = investigations[0]
        else:
            investigation = self.system["hunting"].start_feature_investigation(
                self.engagement.engagement_id,
                feature_id=str(self.feature["feature_id"]),
                feature_model={"roles": ["account-a", "account-b"]},
            )
        return self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title=title,
            claim=claim,
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Lead reuse fixture.",
        )

    def test_multiple_hypotheses_and_reopening(self) -> None:
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Reused lead",
            fact="Observation reusable by more than one hypothesis.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Reuse across hypotheses.",
        )
        self.service.verify(str(lead["lead_id"]), rationale="Verified.")
        first = self._make_hypothesis("First reuse", "First reuse claim.")
        second = self._make_hypothesis("Second reuse", "Second reuse claim.")
        self.service.link_hypothesis(
            str(lead["lead_id"]), str(first["hypothesis_id"]),
            rationale="First hypothesis reuses the lead.",
        )
        self.service.link_hypothesis(
            str(lead["lead_id"]), str(second["hypothesis_id"]),
            rationale="Second hypothesis reuses the same lead.",
        )
        linked = self.service.hypotheses(str(lead["lead_id"]))
        self.assertEqual(
            {str(item["hypothesis_id"]) for item in linked},
            {str(first["hypothesis_id"]), str(second["hypothesis_id"])},
        )
        # Non-linear: a hypothesis lead can be closed as not-exploitable, then reopened.
        self.service.record_outcome(
            str(lead["lead_id"]),
            to_state="NOT_EXPLOITABLE",
            rationale="First hypothesis could not demonstrate exploitability.",
        )
        reopened = self.service.reopen(
            str(lead["lead_id"]), rationale="New evidence justifies reopening."
        )
        self.assertEqual(reopened["lead_lifecycle"], "VERIFIED_LEAD")
        # Historical reuse survives reopening.
        self.assertEqual(len(self.service.hypotheses(str(lead["lead_id"]))), 2)
        self.assertEqual(len(self.service.hypothesis_history(str(lead["lead_id"]))), 2)

    def test_transition_idempotency_and_evidence_snapshot(self) -> None:
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Idempotent lead",
            fact="Observation with idempotent verification.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Deterministic replay.",
        )
        self.service.verify(
            str(lead["lead_id"]), rationale="Verify once.",
            idempotency_key="verify:1",
        )
        self.service.verify(
            str(lead["lead_id"]), rationale="Verify replay.",
            idempotency_key="verify:1",
        )
        events = self.service.history(str(lead["lead_id"]))
        verify_events = [e for e in events if e["to_state"] == "VERIFIED_LEAD"]
        self.assertEqual(len(verify_events), 1)
        self.assertTrue(verify_events[0]["evidence_snapshot"])
        self.assertEqual(
            verify_events[0]["evidence_snapshot"][0]["evidence_id"],
            str(self.feature["evidence_id"]),
        )
        # Replaying the transition with the same key must not reopen a closed lead.
        self.service.record_outcome(
            str(lead["lead_id"]), to_state="NOT_VULNERABLE",
            rationale="No vulnerability.", idempotency_key="close:1",
        )
        replayed = self.service.record_outcome(
            str(lead["lead_id"]), to_state="NOT_VULNERABLE",
            rationale="Replay close.", idempotency_key="close:1",
        )
        self.assertEqual(replayed["lead_lifecycle"], "NOT_VULNERABLE")

    def test_decision_time_evidence_integrity_is_enforced(self) -> None:
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Tamper lead",
            fact="Observation to verify after tampering.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Decision-time check.",
        )
        record = self.store.get_evidence(str(self.feature["evidence_id"]))
        artifact = self.root / "evidence" / str(record["artifact_path"])
        original = artifact.read_bytes()
        tampered = bytearray(original)
        tampered[-1] ^= 0xFF
        artifact.write_bytes(bytes(tampered))
        try:
            with self.assertRaises(Exception):
                self.service.verify(
                    str(lead["lead_id"]), rationale="Should fail on tampered evidence."
                )
            persisted = self.store.get_lead(str(lead["lead_id"]))
            self.assertEqual(persisted["lead_lifecycle"], "OBSERVATION")
        finally:
            artifact.write_bytes(original)

    def test_confirm_requires_hypothesis_link(self) -> None:
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Unlinked confirm lead",
            fact="Observation cannot be confirmed without a hypothesis link.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Confirm guard.",
        )
        self.service.verify(str(lead["lead_id"]), rationale="Verified.")
        hypothesis = self._make_hypothesis("Confirm target", "Confirm target claim.")
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Confirm guard fixture.",
        )
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
            title="Confirm guard finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Synthetic fixture.",
        )
        with self.assertRaises(ValueError):
            self.service.link_finding(
                str(lead["lead_id"]), str(finding["finding_id"]),
                rationale="Must link the hypothesis first.",
            )
        self.service.link_hypothesis(
            str(lead["lead_id"]), str(hypothesis["hypothesis_id"]),
            rationale="Link first.",
        )
        confirmed = self.service.link_finding(
            str(lead["lead_id"]), str(finding["finding_id"]),
            rationale="Now the finding can be attached.",
        )
        self.assertEqual(confirmed["lead_lifecycle"], "CONFIRMED_VULNERABILITY")


if __name__ == "__main__":
    unittest.main()
