"""Phase 8 Lead Intelligence lifecycle tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import access_control_claim_scope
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
            claim_scope=self._precise_scope(),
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
        # Linking a freshly created finding must NOT claim a confirmed
        # vulnerability: the finding is still CANDIDATE at this point.
        lead = self.store.get_lead(str(lead["lead_id"]))
        self.assertEqual(lead["lead_lifecycle"], "HYPOTHESIS")
        self.assertEqual(lead["finding_id"], str(finding["finding_id"]))
        self._confirm_finding(str(finding["finding_id"]))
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

    def _confirm_finding(self, finding_id: str) -> None:
        """Verify a finding to CONFIRMED through the real verification path.

        A Lead may only reach CONFIRMED_VULNERABILITY once its finding is
        actually confirmed (the store promotes it inside the qualification
        transaction), so fixtures that assert a confirmed Lead have to establish
        a real VERIFIED verification first.
        """
        from research_core.verification_writer import TEST_FIXTURE, verification_writer

        evidence_id = str(self.feature["evidence_id"])
        with verification_writer(TEST_FIXTURE):
            self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Fixture verification for Lead confirmation.",
                evidence_ids=[evidence_id],
            )
        self.store.set_finding_qualification(finding_id, "CONFIRMED")

    def test_lead_is_demoted_when_its_finding_loses_confidence(self) -> None:
        """Promotion is deferred to qualification time, so demotion must follow.

        A Lead left at CONFIRMED_VULNERABILITY after its finding is demoted would
        assert a conclusion the system no longer stands behind.
        """
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Demotion hypothesis",
            claim="A lead-derived demotion claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Demotion fixture.",
            claim_scope=self._precise_scope(),
        )
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Demotion lead",
            fact="Observation that will be withdrawn.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Demotion coverage.",
        )
        self.service.verify(str(lead["lead_id"]), rationale="Verified observation.")
        self.service.link_hypothesis(
            str(lead["lead_id"]),
            str(hypothesis["hypothesis_id"]),
            rationale="Lead informed the hypothesis.",
        )
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=None,
            title="Demotion finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Synthetic demotion fixture.",
        )
        self.service.record_finding_for_leads(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            finding_id=str(finding["finding_id"]),
        )
        self._confirm_finding(str(finding["finding_id"]))
        self.assertEqual(
            self.store.get_lead(str(lead["lead_id"]))["lead_lifecycle"],
            "CONFIRMED_VULNERABILITY",
        )
        self.store.set_finding_qualification(
            str(finding["finding_id"]), "UNRESOLVED", reason="lost confidence"
        )
        self.assertEqual(
            self.store.get_lead(str(lead["lead_id"]))["lead_lifecycle"],
            "NOT_VULNERABLE",
        )
        states = [
            item["to_state"]
            for item in self.service.history(str(lead["lead_id"]))
        ]
        self.assertIn("CONFIRMED_VULNERABILITY", states)
        self.assertEqual(states[-1], "NOT_VULNERABLE")

    def test_confirmed_lead_cannot_be_repointed_at_an_unconfirmed_finding(
        self,
    ) -> None:
        """Lineage is mutable; a conclusion is not.

        `attach_lead_finding` writes the finding link directly, so without this
        guard it would recreate the DEF-064 state by writing the column instead
        of the lifecycle: a Lead at CONFIRMED_VULNERABILITY pointing at a
        CANDIDATE finding.
        """
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Repoint hypothesis",
            claim="A repoint claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Repoint fixture.",
            claim_scope=self._precise_scope(),
        )
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Repoint lead",
            fact="Observation that must not be re-pointed.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Repoint guard.",
        )
        self.service.verify(str(lead["lead_id"]), rationale="Verified.")
        self.service.link_hypothesis(
            str(lead["lead_id"]),
            str(hypothesis["hypothesis_id"]),
            rationale="Lead informed the hypothesis.",
        )
        confirmed_finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=None,
            title="Confirmed finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Synthetic fixture.",
        )
        self.service.record_finding_for_leads(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            finding_id=str(confirmed_finding["finding_id"]),
        )
        self._confirm_finding(str(confirmed_finding["finding_id"]))
        candidate_finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=None,
            title="Candidate finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Synthetic fixture.",
        )
        with self.assertRaises(ValueError) as caught:
            self.store.attach_lead_finding(
                str(lead["lead_id"]), str(candidate_finding["finding_id"])
            )
        self.assertIn("cannot be attached", str(caught.exception))
        self.assertEqual(
            self.store.get_lead(str(lead["lead_id"]))["finding_id"],
            str(confirmed_finding["finding_id"]),
        )

    def test_late_attached_lead_promotes_when_the_finding_is_already_confirmed(
        self,
    ) -> None:
        """A Lead recorded after confirmation must reach the same state.

        Promotion normally rides the qualification change. A late attach sees no
        such change, so it promotes on attach instead of leaving the Lead behind.
        """
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Late attach hypothesis",
            claim="A late attach claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Late attach fixture.",
            claim_scope=self._precise_scope(),
        )
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=None,
            title="Already confirmed finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Synthetic fixture.",
        )
        self._confirm_finding(str(finding["finding_id"]))
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Late lead",
            fact="Observation recorded after confirmation.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Late attach coverage.",
        )
        self.service.verify(str(lead["lead_id"]), rationale="Verified.")
        self.service.link_hypothesis(
            str(lead["lead_id"]),
            str(hypothesis["hypothesis_id"]),
            rationale="Lead informed the hypothesis.",
        )
        self.store.attach_lead_finding(
            str(lead["lead_id"]), str(finding["finding_id"])
        )
        self.assertEqual(
            self.store.get_lead(str(lead["lead_id"]))["lead_lifecycle"],
            "CONFIRMED_VULNERABILITY",
        )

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
        # The orchestrator links the Lead but does not conclude it; the finding
        # it just created is CANDIDATE.
        self.assertEqual(updated["lead_lifecycle"], "HYPOTHESIS")
        self.assertEqual(updated["finding_id"], result["finding_id"])
        self._confirm_finding(str(result["finding_id"]))
        updated = self.store.get_lead(str(lead["lead_id"]))
        self.assertEqual(updated["lead_lifecycle"], "CONFIRMED_VULNERABILITY")

    def _precise_scope(self) -> dict[str, object]:
        return access_control_claim_scope(
            feature_name=str(self.feature["name"]),
            path_template="/api/accounts/{account_id}",
            method="GET",
            resource_id="account-a",
        )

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
            claim_scope=self._precise_scope(),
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
        # Linking the hypothesis is necessary but not sufficient: the finding is
        # still CANDIDATE, so a confirmation attempt must still be refused even
        # though lineage now resolves.
        with self.assertRaises(ValueError) as unverified:
            self.service.link_finding(
                str(lead["lead_id"]), str(finding["finding_id"]),
                rationale="Unverified findings cannot be confirmed.",
            )
        self.assertIn("CONFIRMED qualification", str(unverified.exception))
        self._confirm_finding(str(finding["finding_id"]))
        confirmed = self.service.link_finding(
            str(lead["lead_id"]), str(finding["finding_id"]),
            rationale="Now the verified finding can be confirmed.",
        )
        self.assertEqual(confirmed["lead_lifecycle"], "CONFIRMED_VULNERABILITY")


    def test_lead_cannot_reach_a_record_state_without_the_record(self) -> None:
        """A record-bearing state must not be reachable with an empty related_id.

        `transition_lead_lifecycle` guarded its related-record preconditions with
        `if related_id:`, so an empty string skipped the lookup, the engagement
        check, and the lead/hypothesis linkage check entirely. A Lead could then
        claim `CONFIRMED_VULNERABILITY` and `REPORTABLE_FINDING` with no finding
        and no report.
        """
        lead = self.service.observation(
            self.engagement.engagement_id,
            title="Record-bearing lead",
            fact="Observed object identifier across two mock contexts.",
            category="AUTHORIZATION",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            future_use="Authorization comparison",
        )
        lead_id = str(lead["lead_id"])
        self.service.verify(lead_id, rationale="Evidence-backed observation.")
        # Both states are permitted *edges* from VERIFIED_LEAD, so the guard --
        # not the transition table -- is what must reject them.
        for to_state in ("HYPOTHESIS", "CONFIRMED_VULNERABILITY"):
            with self.subTest(to_state=to_state):
                with self.assertRaises(ValueError) as caught:
                    self.store.transition_lead_lifecycle(
                        lead_id,
                        to_state=to_state,
                        related_id="",
                        rationale="Attempt with no related record.",
                    )
                self.assertIn("requires a related record id", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
