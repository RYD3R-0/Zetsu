"""The critic verdict must be derived from stored state, not asserted.

`MockOrchestrator` used to pass a hardcoded ``material_objection=False`` at both
of its critic call sites, which reduced the critic half of the qualify gate to a
constant. These tests pin the replacement: a deterministic evaluator that reads
the finding, its Evidence, its latest verification, and any open objections.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.critic_evidence import CRITIC_CHECKS, derive_critic_review
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)

ORCHESTRATOR_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "research_core"
    / "orchestrator.py"
)

OLD_CANNED_SENTENCES = (
    "No material objection to the clearly labelled campaign mock demonstration.",
    "No material objection to the clearly labelled mock demonstration.",
)


def _critic_review_call_sites(source: str) -> list[str]:
    """Return the text of each balanced ``critic_engine.review(...)`` call.

    Naive ``str.count`` on a marker is not enough to prove that *every* call site
    is wired correctly, so each call's argument list is extracted by matching
    parentheses from the opening ``(``.
    """
    marker = "critic_engine.review("
    sites: list[str] = []
    start = 0
    while True:
        index = source.find(marker, start)
        if index == -1:
            return sites
        cursor = index + len(marker) - 1  # points at "("
        depth = 0
        while cursor < len(source):
            if source[cursor] == "(":
                depth += 1
            elif source[cursor] == ")":
                depth -= 1
                if depth == 0:
                    break
            cursor += 1
        sites.append(source[index : cursor + 1])
        start = cursor + 1


class EvidenceDerivedCriticTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self._engagement("critic evidence derived")
        self.system = build_mock_system(self.store, self.root)
        self.evidence = self.system["evidence"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _engagement(self, name: str, *, activate: bool = True):
        engagement = self.store.create_engagement(
            name,
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    path_prefix="/",
                    source_reference="deterministic local fixture",
                )
            ],
        )
        # Strict target focus allows only one active Engagement. A second
        # Engagement is still a real Engagement and Evidence target, so it is
        # created without activation when its Evidence is only used as a
        # cross-Engagement ownership probe.
        if activate:
            self.store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
        return engagement

    def _evidence(self, engagement_id: str | None = None) -> str:
        evidence_id, _ = self.evidence.save(
            engagement_id=engagement_id or self.engagement.engagement_id,
            evidence_type="mock-http-exchange",
            raw_bytes=b'{"observed": true}',
            metadata={"fixture": "critic-evidence"},
        )
        return evidence_id

    def _finding(self) -> str:
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Synthetic access-control finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Synthetic record mismatch across accounts.",
        )
        return str(finding["finding_id"])

    def _verify(self, finding_id: str, evidence_ids: list[str], outcome: str) -> None:
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                finding_id,
                outcome=outcome,
                rationale="Deterministic local verification fixture.",
                evidence_ids=evidence_ids,
            )

    def test_no_evidence_ids_yields_material_objection(self) -> None:
        finding_id = self._finding()
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, []
        )
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["evidence_present"])
        self.assertIn("evidence_present", derived["objection"])
        self.assertIn("no evidence cited", derived["objection"])
        self.assertIn("evidence_present", " ".join(derived["reasons"]))

    def test_foreign_engagement_evidence_yields_material_objection(self) -> None:
        other = self._engagement("critic evidence foreign", activate=False)
        foreign_evidence = self._evidence(other.engagement_id)
        own_evidence = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [own_evidence], "VERIFIED")
        # The verifier refuses foreign Evidence, so the cross-Engagement probe
        # is the evaluator input: the caller cites an Evidence id that resolves
        # but belongs to a different Engagement.
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [foreign_evidence]
        )
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["evidence_owned"])
        self.assertIn("evidence_owned", derived["objection"])
        self.assertIn(foreign_evidence, derived["objection"])
        self.assertIn(other.engagement_id, derived["objection"])

    def test_missing_verification_yields_material_objection(self) -> None:
        evidence_id = self._evidence()
        finding_id = self._finding()
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [evidence_id]
        )
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["verification_present"])
        self.assertIn("verification_present", derived["objection"])
        self.assertIn("no verification record exists", derived["objection"])

    def test_non_verified_outcome_is_quoted_in_objection(self) -> None:
        evidence_id = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [evidence_id], "NOT_VERIFIED")
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [evidence_id]
        )
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["verification_present"])
        self.assertIn("verification_present", derived["objection"])
        self.assertIn("NOT_VERIFIED", derived["objection"])

    def test_refuted_finding_yields_material_objection(self) -> None:
        evidence_id = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [evidence_id], "VERIFIED")
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [evidence_id]
        )
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["finding_not_refuted"])
        self.assertIn("finding_not_refuted", derived["objection"])
        self.assertIn("NOT_EXPLOITABLE", derived["objection"])

    def test_open_critic_objection_yields_material_objection(self) -> None:
        evidence_id = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [evidence_id], "VERIFIED")
        review = self.store.create_critic_review(
            finding_id,
            outcome="MINOR_CONCERN",
            objection="Prior concern recorded.",
            evidence_ids=[evidence_id],
        )
        self.store.create_critic_objection(
            self.engagement.engagement_id,
            critic_review_id=str(review["critic_review_id"]),
            finding_id=finding_id,
            category="UNSUPPORTED_IMPACT",
            claim="Impact exceeds Evidence.",
            reason="Only a synthetic mismatch is shown.",
            evidence_ids=[evidence_id],
            recommended_resolution="Narrow the impact claim.",
        )
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [evidence_id]
        )
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["no_open_objections"])
        self.assertIn("no_open_objections", derived["objection"])

    def test_critic_evidence_must_be_part_of_the_verification(self) -> None:
        """The critic and the verification must argue from the same Evidence.

        A verification that established the claim from Evidence A says nothing
        about Evidence B. If the critic cites B, both checks can pass while the
        two judgements are about different observations, so the cited set has to
        be a subset of what the verification actually looked at.
        """
        verified_evidence = self._evidence()
        other_evidence = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [verified_evidence], "VERIFIED")
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [other_evidence]
        )
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["evidence_bound_to_verification"])
        self.assertIn("evidence_bound_to_verification", derived["objection"])

    def test_critic_accepts_a_subset_of_the_verified_evidence(self) -> None:
        """Citing less than was verified is legitimate; citing more is not."""
        first = self._evidence()
        second = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [first, second], "VERIFIED")
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [first]
        )
        self.assertFalse(derived["material_objection"])
        self.assertTrue(derived["checks"]["evidence_bound_to_verification"])

    def test_empty_citation_cannot_bind_to_a_verification(self) -> None:
        """The binding check must not pass when there is nothing to bind.

        `evidence_present` already objects to an empty list, so the finding is
        rejected either way -- but a check that reports success while having
        compared two empty sets is the vacuity this session kept finding. Both
        checks must fail, and the objection must name the binding one.
        """
        evidence_id = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [evidence_id], "VERIFIED")
        derived = derive_critic_review(self.store, self.evidence, finding_id, [])
        self.assertTrue(derived["material_objection"])
        self.assertFalse(derived["checks"]["evidence_present"])
        self.assertFalse(derived["checks"]["evidence_bound_to_verification"])
        self.assertIn("evidence_bound_to_verification", derived["objection"])

    def test_fully_valid_finding_passes_every_check(self) -> None:
        evidence_id = self._evidence()
        finding_id = self._finding()
        self._verify(finding_id, [evidence_id], "VERIFIED")
        derived = derive_critic_review(
            self.store, self.evidence, finding_id, [evidence_id]
        )
        self.assertFalse(derived["material_objection"])
        self.assertEqual(derived["reasons"], [])
        self.assertTrue(all(derived["checks"][name] for name in CRITIC_CHECKS))
        self.assertEqual(
            set(derived["checks"]), set(CRITIC_CHECKS)
        )
        self.assertIn(
            f"All {len(CRITIC_CHECKS)} deterministic critic checks passed",
            derived["objection"],
        )
        for canned in OLD_CANNED_SENTENCES:
            self.assertNotIn(canned, derived["objection"])

    def test_orchestrator_critic_call_sites_are_not_hardcoded(self) -> None:
        """Every critic call site must take its verdict from the derivation.

        Counting occurrences is not enough: a future call site could be added
        with a hardcoded verdict while the count assertion still passed on the
        correct ones, or one correct site could be replaced. This inspects each
        ``critic_engine.review(...)`` call individually. The three sites are the
        campaign report path, the live report path, and the claim-probe path.
        """
        source = ORCHESTRATOR_PATH.read_text(encoding="utf-8")
        # Cheap textual guards first: they give a precise failure message without
        # dumping the whole file into the assertion output.
        self.assertFalse(
            "material_objection=False" in source,
            "a critic call site still hardcodes a material objection verdict",
        )
        self.assertFalse(
            "No material objection to the clearly labelled" in source,
            "a canned no-objection sentence survives",
        )
        call_sites = _critic_review_call_sites(source)
        self.assertEqual(
            len(call_sites),
            3,
            f"expected exactly 3 critic call sites, found {len(call_sites)}",
        )
        for index, call in enumerate(call_sites):
            with self.subTest(call_site=index):
                self.assertTrue(
                    "material_objection=derived[" in call,
                    f"critic call site {index} does not use the derived verdict",
                )
                self.assertTrue(
                    "objection=derived[" in call,
                    f"critic call site {index} does not use the derived objection",
                )


    def test_factory_critic_handler_cannot_be_silenced_by_caller(self) -> None:
        """The task-payload critic is the third honour-system surface.

        `factory.critic_handler` used to pass `material_objection` straight from
        the task payload. It now takes the derived verdict as a floor: a payload
        asking for no objection cannot clear one the store proves.
        """
        handler = self.system["agent_runtime"]._handlers["critic"]
        finding_id = self._finding()  # deliberately unverified
        evidence_id = self._evidence()
        result = handler(
            {
                "finding_id": finding_id,
                "evidence_ids": [evidence_id],
                "material_objection": False,
                "objection": "No material objection.",
            }
        )
        self.assertEqual(result["outcome"], "MATERIAL_OBJECTION")
        reviews = self.store.list_critic_reviews(finding_id)
        self.assertEqual(str(reviews[-1]["outcome"]), "MATERIAL_OBJECTION")
        self.assertNotIn(
            "No material objection.",
            str(reviews[-1]["objection"]),
            "the derived objection must replace the caller's canned text",
        )


if __name__ == "__main__":
    unittest.main()
