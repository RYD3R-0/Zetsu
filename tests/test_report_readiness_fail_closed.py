"""Report readiness must fail closed when the Critic was never run.

``ReportWriter.readiness`` computed ``no_material_objection`` as

    not (critic and critic[-1]["outcome"] == "MATERIAL_OBJECTION")

With no critic review at all, ``critic`` is empty, the whole expression is
``True``, and the critic half of readiness passed by never having been
exercised. That is the same defect class as DEF-052 one layer down: a gate whose
"pass" condition is satisfied by absence.

Readiness now requires an actual review (``critic_reviewed``) *and* that the
latest review is not a material objection.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


class ReportReadinessFailClosedTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "readiness-fail-closed",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.reporting = self.system["reporting"]
        self.evidence_store = self.system["evidence"]

    def _finding(self) -> tuple[str, list[str]]:
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Readiness fixture finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact=(
                "Observed a record mismatch across accounts: the alternate "
                "principal returned another account's record."
            ),
        )
        finding_id = str(finding["finding_id"])
        evidence_id, _ = self.evidence_store.save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="mock-http-exchange",
            raw_bytes=b'{"observed": true}',
            metadata={"fixture": "readiness"},
        )
        return finding_id, [evidence_id]

    def _make_reportable(self, finding_id: str, evidence_ids: list[str]) -> None:
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Deterministic local verification fixture.",
                evidence_ids=evidence_ids,
            )
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.store.set_finding_qualification(finding_id, "REPORTABLE")

    def test_unreviewed_finding_is_not_ready(self) -> None:
        """The exact defect: zero critic reviews must not read as 'no objection'."""
        finding_id, evidence_ids = self._finding()
        self._make_reportable(finding_id, evidence_ids)
        readiness = self.reporting.readiness(finding_id)
        # Primary property, independent of how it is expressed: an unreviewed
        # finding is not ready for a report.
        self.assertFalse(
            readiness["ready"],
            "readiness must fail closed when the critic never ran",
        )
        self.assertFalse(
            readiness["checks"].get("critic_reviewed", False),
            "an unreviewed finding must not report critic_reviewed",
        )
        self.assertIn("critic_reviewed", readiness["failed_checks"])

    def test_material_objection_blocks_readiness(self) -> None:
        finding_id, evidence_ids = self._finding()
        self._make_reportable(finding_id, evidence_ids)
        self.system["critic"].review(
            finding_id,
            evidence_ids=evidence_ids,
            material_objection=True,
            objection="The impact claim exceeds the Evidence.",
        )
        readiness = self.reporting.readiness(finding_id)
        self.assertTrue(readiness["checks"]["critic_reviewed"])
        self.assertFalse(readiness["checks"]["no_material_objection"])
        self.assertFalse(readiness["ready"])

    def test_reviewed_without_objection_is_ready(self) -> None:
        """The complement, so the fix does not simply block everything."""
        finding_id, evidence_ids = self._finding()
        self._make_reportable(finding_id, evidence_ids)
        self.system["critic"].review(
            finding_id,
            evidence_ids=evidence_ids,
            material_objection=False,
            objection="No material objection after review.",
        )
        # The panel is now required as well: an unreviewed finding must not
        # reach REPORTABLE by absence of a reviewer.
        from research_core.review_panel import ReviewPanel

        ReviewPanel(self.store).record(finding_id)
        readiness = self.reporting.readiness(finding_id)
        self.assertTrue(readiness["checks"]["critic_reviewed"])
        self.assertTrue(readiness["checks"]["no_material_objection"])
        self.assertTrue(readiness["checks"]["panel_reproduce"])
        self.assertTrue(readiness["checks"]["panel_novelty"])
        self.assertTrue(readiness["checks"]["panel_criterion"])
        self.assertTrue(readiness["checks"]["panel_impact"])
        self.assertTrue(readiness["ready"])
        self.assertEqual(readiness["failed_checks"], [])


    def test_unknown_critic_outcome_blocks_readiness(self) -> None:
        """An unrecognised outcome must not read as 'no objection'.

        Before this check, readiness tested only `!= MATERIAL_OBJECTION`, so a
        typo or a future enum value cleared the gate.
        """
        finding_id, evidence_ids = self._finding()
        self._make_reportable(finding_id, evidence_ids)
        # Write the unknown outcome directly: the store now refuses it, which is
        # the first line of defence, so this simulates a legacy row.
        self.system["critic"].review(
            finding_id,
            evidence_ids=evidence_ids,
            material_objection=False,
            objection="Placeholder review.",
        )
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE critic_reviews SET outcome = 'TOTALLY_BOGUS' "
                "WHERE finding_id = ?",
                (finding_id,),
            )
        readiness = self.reporting.readiness(finding_id)
        self.assertTrue(readiness["checks"]["critic_reviewed"])
        self.assertFalse(
            readiness["checks"]["no_material_objection"],
            "an unknown critic outcome must not clear the gate",
        )
        self.assertFalse(readiness["ready"])

    def test_insufficient_evidence_blocks_readiness(self) -> None:
        finding_id, evidence_ids = self._finding()
        self._make_reportable(finding_id, evidence_ids)
        self.store.create_critic_review(
            finding_id,
            outcome="INSUFFICIENT_EVIDENCE",
            objection="The critic could not establish the claim.",
            evidence_ids=evidence_ids,
        )
        self.assertFalse(self.reporting.readiness(finding_id)["ready"])


if __name__ == "__main__":
    unittest.main()
