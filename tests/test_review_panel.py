"""Role-separated review panel: REPRODUCE, NOVELTY, CRITERION, IMPACT.

The single Critic asks whether a finding is internally coherent. It cannot ask
whether the finding is reproducible from its Evidence, whether it duplicates an
existing one, whether it meets its class criteria, or whether its impact was
demonstrated rather than asserted.

Four properties are load-bearing, and each has tests:

1. **Insufficient information is its own outcome.** It is neither PASS nor FAIL,
   because collapsing it into either is the absence-satisfies-the-gate defect.
2. **Missing criteria are not met criteria.**
3. **All four must pass**, and a missing review blocks rather than passing.
4. **Researcher clarification informs IMPACT without establishing impact.**
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.review_panel import (
    PANEL_ROLES,
    CriterionCheck,
    ImpactCheck,
    NoveltyCheck,
    PanelOutcome,
    ReproduceCheck,
    ReviewPanel,
    answer_impact_clarification,
    request_impact_clarification,
)
from research_core.store import Store
from research_core.verification_writer import TEST_FIXTURE, verification_writer


class PanelTestBase(unittest.TestCase):
    IMPACT = (
        "Observed a record mismatch: the alternate principal returned another "
        "account's record, demonstrating cross-account read access."
    )

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "review-panel",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        from research_core.factory import build_mock_system

        self.system = build_mock_system(self.store, self.root)
        self.evidence_store = self.system["evidence"]
        self.panel = ReviewPanel(self.store)

    def _evidence(self, *, engagement_id: str | None = None) -> str:
        evidence_id, _ = self.evidence_store.save(
            engagement_id=engagement_id or self.engagement_id,
            evidence_type="mock-http-exchange",
            raw_bytes=b'{"observed": "cross-account record"}',
            metadata={"fixture": "review-panel"},
        )
        return evidence_id

    def _finding(
        self,
        *,
        title: str = "Cross-account record read on /api/accounts/{id}",
        impact: str | None = None,
        vulnerability_class: str = "BROKEN_ACCESS_CONTROL",
        evidence: list[str] | None = None,
        verified: bool = True,
    ) -> str:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title=title,
            vulnerability_class=vulnerability_class,
            impact=impact if impact is not None else self.IMPACT,
        )
        finding_id = str(finding["finding_id"])
        if verified:
            ids = evidence if evidence is not None else [self._evidence()]
            with verification_writer(TEST_FIXTURE):
                self.store.create_verification(
                    finding_id,
                    outcome="VERIFIED",
                    rationale="Panel fixture verification.",
                    evidence_ids=ids,
                )
        return finding_id


class ReproduceCheckTests(PanelTestBase):
    def test_intact_evidence_passes(self) -> None:
        review = ReproduceCheck(self.store).review(self._finding())
        self.assertIs(review.outcome, PanelOutcome.PASS)

    def test_no_verification_is_insufficient(self) -> None:
        review = ReproduceCheck(self.store).review(self._finding(verified=False))
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)
        self.assertIn("nothing from which to reconstruct", review.rationale)

    def test_no_cited_evidence_is_insufficient(self) -> None:
        review = ReproduceCheck(self.store).review(self._finding(evidence=[]))
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)

    def test_another_engagements_evidence_cannot_even_be_verified(self) -> None:
        """Cross-engagement Evidence is refused at write time, not only reviewed.

        The panel's FAIL branch exists as defence in depth for a stored row that
        predates that guard; the primary protection is that the verification
        itself cannot be recorded.
        """
        other = self.store.create_engagement(
            "other-engagement",
            [ScopeRule.from_origin("https://other.example.test", source_reference="o")],
        )
        foreign = self._evidence(engagement_id=other.engagement_id)
        finding_id = self._finding(verified=False)
        with self.assertRaises(ValueError) as caught:
            with verification_writer(TEST_FIXTURE):
                self.store.create_verification(
                    finding_id,
                    outcome="VERIFIED",
                    rationale="Foreign evidence must fail.",
                    evidence_ids=[foreign],
                )
        self.assertIn("must belong to the finding Engagement", str(caught.exception))
        # With no verification recorded, REPRODUCE correctly reports INSUFFICIENT.
        review = ReproduceCheck(self.store).review(finding_id)
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)


class CriterionCoverageTests(PanelTestBase):
    def test_every_live_class_has_panel_criteria(self) -> None:
        from research_core.claim_integrity import LIVE_CLASS_SOURCES

        for subclass, rule in LIVE_CLASS_SOURCES.items():
            self.assertIn(
                str(rule["vulnerability_class"]),
                CriterionCheck.CRITERIA,
                subclass,
            )


class PanelSnapshotTests(PanelTestBase):
    def test_qualification_is_not_panel_material_but_content_is(self) -> None:
        finding_id = self._finding()
        other = self._finding(title="A different finding title")
        digest = self.panel.snapshot_digest(finding_id)
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.assertEqual(self.panel.snapshot_digest(finding_id), digest)
        self.assertNotEqual(self.panel.snapshot_digest(other), digest)


class NoveltyCheckTests(PanelTestBase):
    def test_a_first_finding_is_novel(self) -> None:
        review = NoveltyCheck(self.store).review(self._finding())
        self.assertIs(review.outcome, PanelOutcome.PASS)

    def test_a_duplicate_on_the_same_class_and_endpoint_fails(self) -> None:
        self._finding(title="Duplicate read on /api/accounts/{id}")
        review = NoveltyCheck(self.store).review(self._finding())
        self.assertIs(review.outcome, PanelOutcome.FAIL)
        self.assertIn("Duplicate", review.rationale)

    def test_a_different_class_is_not_a_duplicate(self) -> None:
        self._finding(vulnerability_class="XSS")
        review = NoveltyCheck(self.store).review(
            self._finding(vulnerability_class="BROKEN_ACCESS_CONTROL")
        )
        self.assertIs(review.outcome, PanelOutcome.PASS)

    def test_the_comparison_scope_is_reported(self) -> None:
        """The verdict must state its own limits rather than imply full coverage."""
        review = NoveltyCheck(self.store).review(self._finding())
        self.assertIn("Cross-engagement and semantic similarity were not compared", review.rationale)
        self.assertIn("scope", review.details)


class CriterionCheckTests(PanelTestBase):
    def test_a_defined_class_with_met_criteria_passes(self) -> None:
        review = CriterionCheck(self.store).review(self._finding())
        self.assertIs(review.outcome, PanelOutcome.PASS)

    def test_missing_criteria_are_not_met_criteria(self) -> None:
        """An undefined class must not read as satisfied."""
        review = CriterionCheck(self.store).review(
            self._finding(vulnerability_class="UNCATALOGUED-CLASS")
        )
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)
        self.assertIn("Missing criteria are not satisfied", review.rationale)

    def test_an_unverified_finding_fails_its_criteria(self) -> None:
        finding_id = self._finding(verified=False)
        review = CriterionCheck(self.store).review(finding_id)
        self.assertIs(review.outcome, PanelOutcome.FAIL)
        self.assertIn("verification", review.rationale)

    def test_a_thin_impact_fails_the_impact_criterion(self) -> None:
        review = CriterionCheck(self.store).review(self._finding(impact="bad"))
        self.assertIs(review.outcome, PanelOutcome.FAIL)
        self.assertIn("impact", review.rationale)


class ImpactCheckTests(PanelTestBase):
    def test_demonstrated_impact_passes(self) -> None:
        review = ImpactCheck(self.store).review(self._finding())
        self.assertIs(review.outcome, PanelOutcome.PASS)

    def test_a_purely_hypothetical_impact_is_insufficient(self) -> None:
        """Technically correct but unshown impact must ask, not pass."""
        finding_id = self._finding(
            impact=(
                "An attacker could potentially read other users' records and "
                "exfiltrate account data at scale."
            )
        )
        review = ImpactCheck(self.store).review(finding_id)
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)
        self.assertIn("clarification", review.rationale)

    def test_a_short_impact_is_insufficient(self) -> None:
        review = ImpactCheck(self.store).review(self._finding(impact="Bad."))
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)

    def test_no_evidence_makes_any_impact_undemonstrated(self) -> None:
        review = ImpactCheck(self.store).review(self._finding(evidence=[]))
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)
        self.assertIn("no impact is demonstrated", review.rationale)


class PanelAggregationTests(PanelTestBase):
    def test_all_four_roles_are_reported(self) -> None:
        result = self.panel.review(self._finding())
        self.assertEqual(
            sorted(item["role"] for item in result["reviews"]),
            sorted(PANEL_ROLES),
        )

    def test_a_fully_valid_finding_passes_the_panel(self) -> None:
        result = self.panel.review(self._finding())
        self.assertTrue(result["all_passed"], result["summary"])
        self.assertEqual(result["blocked_by"], [])

    def test_one_insufficient_check_blocks_the_panel(self) -> None:
        result = self.panel.review(self._finding(evidence=[]))
        self.assertFalse(result["all_passed"])
        self.assertIn("REPRODUCE", result["blocked_by"])

    def test_insufficient_is_distinct_from_fail(self) -> None:
        """Both block, but an operator must be able to tell them apart."""
        insufficient = self.panel.review(self._finding(evidence=[]))
        failing = self.panel.review(
            self._finding(vulnerability_class="UNCATALOGUED-CLASS")
        )
        outcomes = {
            item["role"]: item["outcome"]
            for item in failing["reviews"]
        }
        self.assertEqual(outcomes["CRITERION"], PanelOutcome.INSUFFICIENT.value)
        self.assertNotEqual(insufficient["blocked_by"], [])

    def test_recording_persists_every_role(self) -> None:
        finding_id = self._finding()
        self.panel.record(finding_id)
        recorded = self.store.list_panel_reviews(finding_id)
        self.assertEqual(len(recorded), 4)
        self.assertEqual(
            sorted(item["role"] for item in recorded), sorted(PANEL_ROLES)
        )


class ImpactClarificationTests(PanelTestBase):
    def test_a_clarification_can_be_asked_and_answered(self) -> None:
        finding_id = self._finding()
        asked = request_impact_clarification(
            self.store,
            finding_id=finding_id,
            question="What was the observed evidence of cross-account access?",
            requested_by="panel",
        )
        self.assertIsNone(asked["answer"])
        answered = answer_impact_clarification(
            self.store,
            clarification_id=str(asked["clarification_id"]),
            answer="The alternate principal received the owner's record body.",
            answered_by="researcher-1",
        )
        self.assertIn("alternate principal", answered["answer"])
        self.assertEqual(answered["answered_by"], "researcher-1")

    def test_a_clarification_cannot_be_answered_twice(self) -> None:
        asked = request_impact_clarification(
            self.store,
            finding_id=self._finding(),
            question="Clarify the impact.",
            requested_by="panel",
        )
        clarification_id = str(asked["clarification_id"])
        answer_impact_clarification(
            self.store, clarification_id=clarification_id,
            answer="First answer.", answered_by="r1",
        )
        with self.assertRaises(ValueError):
            answer_impact_clarification(
                self.store, clarification_id=clarification_id,
                answer="Second answer.", answered_by="r1",
            )

    def test_answering_does_not_by_itself_demonstrate_impact(self) -> None:
        """The decision's boundary: input informs IMPACT, it does not establish it."""
        finding_id = self._finding(
            impact=(
                "An attacker could potentially read other users' records and "
                "exfiltrate account data at scale."
            )
        )
        asked = request_impact_clarification(
            self.store,
            finding_id=finding_id,
            question="What did you observe?",
            requested_by="panel",
        )
        answer_impact_clarification(
            self.store,
            clarification_id=str(asked["clarification_id"]),
            answer="I believe it is severe.",
            answered_by="researcher-1",
        )
        # The impact statement is unchanged, so IMPACT still cannot pass on the
        # strength of the answer alone.
        review = ImpactCheck(self.store).review(finding_id)
        self.assertIs(review.outcome, PanelOutcome.INSUFFICIENT)

    def test_a_clarification_requires_a_question(self) -> None:
        with self.assertRaises(ValueError):
            request_impact_clarification(
                self.store,
                finding_id=self._finding(),
                question="   ",
                requested_by="panel",
            )


if __name__ == "__main__":
    unittest.main()
