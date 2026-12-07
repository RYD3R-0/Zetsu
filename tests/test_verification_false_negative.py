"""Verification failure must not be recorded as a negative claim (D07).

``VerificationEngine.verify`` used to write
``FindingQualification.NOT_EXPLOITABLE`` whenever the impact could not be
demonstrated. That asserts a negative the evidence does not support: "we could
not verify" is not "we verified it is absent". Architecture decision D07 keeps
confirmed / disproven / unresolved as distinct states, so a failed verification
leaves the Finding ``UNRESOLVED`` and says so in the stored rationale.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import FindingQualification
from research_core.factory import build_mock_system
from research_core.store import Store

_RATIONALE = "Deterministic mock verification of the claimed impact."


class VerificationFalseNegativeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "verification-false-negative",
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
        self.system = build_mock_system(self.store, self.root)
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Mock cross-account record read",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Mock deterministic cross-account read fixture.",
        )
        self.finding_id = str(finding["finding_id"])
        self.evidence_id, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="MOCK_EXCHANGE",
            raw_bytes=json.dumps(
                {
                    "request": {"account_context": "account-a"},
                    "response": {"status": 200, "body": '{"data": "mock"}'},
                },
                sort_keys=True,
            ).encode("utf-8"),
            metadata={"fixture": True, "mock_only": True},
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _verify(
        self,
        *,
        reproducible: bool,
        impact_demonstrated: bool,
        alternative_explanations_resolved: bool,
    ) -> tuple[dict[str, object], str]:
        record = self.system["verification"].verify(
            self.finding_id,
            evidence_ids=[self.evidence_id],
            reproducible=reproducible,
            impact_demonstrated=impact_demonstrated,
            alternative_explanations_resolved=alternative_explanations_resolved,
            rationale=_RATIONALE,
        )
        finding = self.store.get_finding(self.finding_id)
        self.assertIsNotNone(finding)
        return record, str(finding["qualification"])

    def test_unreproducible_verification_is_unresolved_not_not_exploitable(self) -> None:
        record, qualification = self._verify(
            reproducible=False,
            impact_demonstrated=True,
            alternative_explanations_resolved=True,
        )
        self.assertEqual(record["outcome"], "NOT_VERIFIED")
        self.assertEqual(qualification, FindingQualification.UNRESOLVED.value)
        self.assertNotEqual(qualification, FindingQualification.NOT_EXPLOITABLE.value)

    def test_missing_impact_is_unresolved_not_not_exploitable(self) -> None:
        record, qualification = self._verify(
            reproducible=True,
            impact_demonstrated=False,
            alternative_explanations_resolved=True,
        )
        self.assertEqual(record["outcome"], "NOT_VERIFIED")
        self.assertEqual(qualification, FindingQualification.UNRESOLVED.value)
        self.assertNotEqual(qualification, FindingQualification.NOT_EXPLOITABLE.value)

    def test_unresolved_alternatives_stay_inconclusive_and_unresolved(self) -> None:
        record, qualification = self._verify(
            reproducible=True,
            impact_demonstrated=True,
            alternative_explanations_resolved=False,
        )
        self.assertEqual(record["outcome"], "INCONCLUSIVE")
        self.assertEqual(qualification, FindingQualification.UNRESOLVED.value)
        self.assertNotEqual(qualification, FindingQualification.NOT_EXPLOITABLE.value)

    def test_fully_verified_claim_is_confirmed(self) -> None:
        record, qualification = self._verify(
            reproducible=True,
            impact_demonstrated=True,
            alternative_explanations_resolved=True,
        )
        self.assertEqual(record["outcome"], "VERIFIED")
        self.assertEqual(qualification, FindingQualification.CONFIRMED.value)

    def test_rationale_distinguishes_could_not_verify_from_verified_present(self) -> None:
        not_verified, _ = self._verify(
            reproducible=False,
            impact_demonstrated=False,
            alternative_explanations_resolved=True,
        )
        verified, _ = self._verify(
            reproducible=True,
            impact_demonstrated=True,
            alternative_explanations_resolved=True,
        )
        not_verified_rationale = str(not_verified["rationale"])
        verified_rationale = str(verified["rationale"])
        # The caller's text is preserved, never silently replaced.
        self.assertTrue(not_verified_rationale.startswith(_RATIONALE))
        self.assertTrue(verified_rationale.startswith(_RATIONALE))
        self.assertIn("could not be verified", not_verified_rationale)
        self.assertIn("not evidence that the condition is absent", not_verified_rationale)
        self.assertNotIn("could not be verified", verified_rationale)
        self.assertIn("Claim verified present", verified_rationale)


if __name__ == "__main__":
    unittest.main()
