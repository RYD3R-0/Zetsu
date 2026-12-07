"""Regression tests for CoverageService gap detection."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.coverage import CoverageService
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class CoverageGapTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "coverage-gaps",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="coverage-gaps fixture",
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.coverage = CoverageService(self.store)
        self.feature = self.store.list_features(self.engagement.engagement_id)[0]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _investigation(self) -> dict:
        return self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def _gaps(self) -> list[dict[str, str]]:
        return self.coverage.report(self.engagement.engagement_id)["gaps"]

    def _gaps_of_type(self, gap_type: str) -> list[dict[str, str]]:
        return [gap for gap in self._gaps() if gap["type"] == gap_type]

    def test_finding_without_report_is_reported(self) -> None:
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Report-less finding fixture",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Fixture impact.",
        )
        gaps = self._gaps_of_type("FINDING_WITHOUT_REPORT")
        self.assertEqual([gap["id"] for gap in gaps], [str(finding["finding_id"])])
        self.assertEqual(gaps[0]["reason"], "Finding has no drafted Report.")

    def test_finding_with_report_is_not_reported(self) -> None:
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Reported finding fixture",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Fixture impact.",
        )
        self.store.create_report(
            self.engagement.engagement_id,
            finding_id=str(finding["finding_id"]),
            title="Fixture report",
            body_markdown="# Fixture report\n",
            profile="default",
        )
        gaps = self._gaps_of_type("FINDING_WITHOUT_REPORT")
        self.assertNotIn(
            str(finding["finding_id"]), [gap["id"] for gap in gaps]
        )

    def test_unresolved_review_is_reported(self) -> None:
        investigation = self._investigation()
        investigation_id = str(investigation["investigation_id"])
        self.system["hunting"].record_feature_review(
            investigation_id,
            outcome="UNDERSTANDING_INVALID",
            rationale="Fixture review is explicitly unresolved.",
        )
        gaps = self._gaps_of_type("REVIEW_UNRESOLVED")
        self.assertEqual([gap["id"] for gap in gaps], [investigation_id])
        self.assertEqual(
            gaps[0]["reason"],
            "Feature Review outcome UNDERSTANDING_INVALID still requires work.",
        )
        self.assertNotIn(
            investigation_id,
            [
                gap["id"]
                for gap in self._gaps_of_type("FEATURE_REVIEW_PENDING")
            ],
        )

    def test_missing_review_still_reports_pending(self) -> None:
        investigation = self._investigation()
        investigation_id = str(investigation["investigation_id"])
        pending = self._gaps_of_type("FEATURE_REVIEW_PENDING")
        self.assertEqual([gap["id"] for gap in pending], [investigation_id])
        self.assertNotIn(
            investigation_id,
            [gap["id"] for gap in self._gaps_of_type("REVIEW_UNRESOLVED")],
        )

    def test_completed_review_produces_neither(self) -> None:
        investigation = self._investigation()
        investigation_id = str(investigation["investigation_id"])
        self.system["hunting"].record_feature_review(
            investigation_id,
            outcome="READY_TO_CLOSE",
            rationale="Fixture review resolved.",
        )
        self.assertNotIn(
            investigation_id,
            [gap["id"] for gap in self._gaps_of_type("REVIEW_UNRESOLVED")],
        )
        self.assertNotIn(
            investigation_id,
            [
                gap["id"]
                for gap in self._gaps_of_type("FEATURE_REVIEW_PENDING")
            ],
        )

    def test_need_context_not_reported_as_missing_plan(self) -> None:
        investigation = self._investigation()
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Context-blocked fixture",
            claim="A fixture claim awaiting missing context.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Fixture hypothesis cannot receive a Test Plan.",
            initial_lifecycle="NEEDS_CONTEXT",
        )
        hypothesis_id = str(hypothesis["hypothesis_id"])
        needs_context = self._gaps_of_type("HYPOTHESIS_NEEDS_CONTEXT")
        self.assertIn(hypothesis_id, [gap["id"] for gap in needs_context])
        self.assertNotIn(
            hypothesis_id,
            [gap["id"] for gap in self._gaps_of_type("HYPOTHESIS_WITHOUT_TEST_PLAN")],
        )

    def test_not_executed_attempt_is_reported(self) -> None:
        investigation = self._investigation()
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Invalid attempt fixture",
            claim="A fixture claim that will not execute.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Fixture attempt is invalid before execution.",
        )
        plan = self.store.create_test_plan(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            objective="Fixture objective.",
            baseline="Fixture baseline.",
            variations=["Fixture variation."],
            success_criteria="Fixture success criteria.",
            failure_criteria="Fixture failure criteria.",
            evidence_requirements="Fixture evidence requirements.",
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="INVALID_TEST",
            rationale="Fixture attempt is invalid.",
        )
        gaps = self._gaps_of_type("ATTEMPT_NOT_EXECUTED")
        self.assertIn(str(attempt["test_attempt_id"]), [gap["id"] for gap in gaps])


if __name__ == "__main__":
    unittest.main()
