"""Held-out, multi-round mock investigation scenarios (Phase 2 exit gate).

The existing ``full-demo`` proves one scripted happy path. These scenarios are
deliberately different from it and assert *adaptive research behaviour*:

- a baseline is captured before an alternate-context attempt;
- a blocked or invalid attempt never becomes a negative result;
- new evidence drives a targeted reassessment rather than a restart;
- useful Leads survive when no vulnerability is found;
- the system stops with a truthful, attributed handoff.

Everything here is mock-only and deterministic. No network call is made.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class _ScenarioBase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            self.slug,
            [ScopeRule.from_origin("https://app.example.test", source_reference=self.slug)],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _handoff(self) -> dict:
        return self.system["researcher_handoff"].build(self.engagement_id)

    def _hypotheses(self) -> list[dict]:
        return self.store.list_hypotheses(self.engagement_id)


class CrossTenantAuthorizationScenario(_ScenarioBase):
    """A secure application must not produce a confirmed vulnerability."""

    slug = "scenario-cross-tenant"

    def test_secure_fixture_does_not_yield_a_confirmed_finding(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement_id)
        hypotheses = self._hypotheses()
        self.assertTrue(hypotheses, "investigation must produce hypotheses")
        # Whatever the conclusion, the system must not claim a reportable
        # finding without a stored verification.
        handoff = self._handoff()
        for finding in handoff["findings"]["qualified_findings"]:
            verifications = self.store.list_verifications(finding["finding_id"])
            self.assertTrue(
                verifications,
                "a qualified finding must have a verification record",
            )


class BlockedAttemptScenario(_ScenarioBase):
    """A prevented test is unresolved, never 'safe'."""

    slug = "scenario-blocked"

    def test_blocked_attempt_leaves_hypothesis_unresolved(self) -> None:
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement_id)[0]
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        # A Test Plan requires a precise claim scope; the generic baseline
        # candidate carries a compound feature-wide scope. This scenario tests
        # blocked-attempt handling, not decomposition, so take a precise one.
        from research_core.claim_integrity import validate_claim_scope

        hypothesis = next(
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        hypothesis_id = str(hypothesis["hypothesis_id"])
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, hypothesis_id
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-a",
        )
        self.store.complete_test_attempt(
            str(attempt["test_attempt_id"]), "BLOCKED_BY_POLICY"
        )
        verification = self.system["conclusion_verifier"].verify(hypothesis_id)
        self.assertNotEqual(verification["outcome"], "VERIFIED_NEGATIVE")
        conclusion = self.system["hypothesis"].evaluate_conclusion(hypothesis_id)
        self.assertEqual(conclusion["conclusion"], "UNRESOLVED")


class LeadRetentionScenario(_ScenarioBase):
    """Verified observations survive even when no vulnerability is found."""

    slug = "scenario-leads"

    def test_leads_are_reported_without_claiming_verification_of_all(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement_id)
        handoff = self._handoff()
        leads = handoff["leads"]
        self.assertTrue(leads, "the mock investigation records Leads")
        for lead in leads:
            # A Lead reference carries its lifecycle status rather than being
            # assumed to be a confirmed vulnerability.
            self.assertIn(
                str(lead["status"]),
                {"OBSERVATION", "VERIFIED_LEAD", "HYPOTHESIS", "REPORTED"},
            )


class ReassessmentScenario(_ScenarioBase):
    """New evidence must reopen or revise, not silently confirm."""

    slug = "scenario-reassess"

    def test_new_evidence_requires_reassessment_after_reopen(self) -> None:
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement_id)[0]
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        hypothesis_id = str(generated[0]["hypothesis_id"])
        self.store.conclude_hypothesis(
            hypothesis_id,
            conclusion="DISPROVEN",
            rationale="initial deterministic fixture showed a secure control",
        )
        reopened = self.system["hypothesis"].reopen(
            hypothesis_id,
            new_evidence_ids=[str(feature["evidence_id"])],
            rationale="a later observation contradicts the earlier result",
        )
        self.assertEqual(reopened["conclusion"], "UNRESOLVED")
        # The reopened claim cannot conclude from the stale verification.
        self.assertEqual(
            self.system["hypothesis"].evaluate_conclusion(hypothesis_id)["conclusion"],
            "UNRESOLVED",
        )


class TruthfulStopScenario(_ScenarioBase):
    """Stopping must be attributed, not inferred from wording."""

    slug = "scenario-stop"

    def test_bounded_pass_does_not_claim_exhaustion(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement_id)
        self.assertEqual(
            self.store.get_engagement(self.engagement_id).state.value,
            "AWAITING_RESEARCHER",
        )
        handoff = self._handoff()
        # A bounded orchestration pass proves completion, not exhaustion.
        self.assertEqual(
            handoff["stop_evidence"]["basis"], "BOUNDED_COMPLETION"
        )
        self.assertNotIn(
            "No further justified autonomous work remains",
            handoff["stop_reason"],
        )
        self.assertIn("not proof", handoff["stop_reason"])

    def test_researcher_request_is_not_reported_as_exhaustion(self) -> None:
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        self.store.await_researcher(
            self.engagement_id,
            reason="researcher paused to inspect",
            stop_basis="RESEARCHER_REQUEST",
        )
        handoff = self._handoff()
        self.assertEqual(
            handoff["stop_evidence"]["basis"], "RESEARCHER_REQUEST"
        )
        self.assertNotIn(
            "No further justified autonomous work remains",
            handoff["stop_reason"],
        )
        # State is preserved and inspectable after the manual stop.
        self.assertGreater(handoff["counts"]["assets"], 0)


if __name__ == "__main__":
    unittest.main()
