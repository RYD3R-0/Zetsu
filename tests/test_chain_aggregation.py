"""Composite verification chains aggregate by weakest link (DDR-05).

The chain verifier used to have two outcomes, and its `valid` flag conflated
three different situations: a step tested and supported, a step tested and
negated, and a step never tested. All non-supported cases became
`INVALID_VERIFICATION`, so a chain that was *broken* and a chain that was merely
*incomplete* recorded the same thing, and a chain could never be meaningfully
partial.

These tests pin the three-valued aggregation: all steps supported confirms, any
negated step disproves, and anything else stays unresolved. The important
property is that the three are distinguishable, because collapsing them is how a
negative test result turns into a missed finding or a false positive.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ChainStepResult, VerificationOutcome
from research_core.store import Store
from research_core.verification import ChainVerificationService


class ChainAggregationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "chain-aggregation",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        from research_core.factory import build_mock_system

        self.system = build_mock_system(self.store, self.root)
        self.evidence_store = self.system["evidence"]
        self.service = ChainVerificationService(self.store, self.evidence_store)
        self.finding_id = self._finding()

    def _finding(self) -> str:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Chain aggregation fixture",
            vulnerability_class="AZ-01",
            impact="Synthetic chain fixture.",
        )
        return str(finding["finding_id"])

    def _evidence(self) -> str:
        evidence_id, _ = self.evidence_store.save(
            engagement_id=self.engagement_id,
            evidence_type="mock-http-exchange",
            raw_bytes=b'{"step": "observed"}',
            metadata={"fixture": "chain-aggregation"},
        )
        return evidence_id

    def _step(self, result: str, *, evidence: bool = True) -> dict:
        step: dict = {"result": result, "description": f"step {result}"}
        if evidence:
            step["evidence_ids"] = [self._evidence()]
        else:
            step["evidence_ids"] = []
        return step

    def _chain_outcome(self) -> str:
        chains = self.store.list_verification_chains(self.finding_id)
        return str(chains[-1]["outcome"])

    def _finding_outcome(self) -> str:
        return str(self.store.list_verifications(self.finding_id)[-1]["outcome"])

    def test_all_supported_steps_confirm_the_chain(self) -> None:
        chain = self.service.verify(
            self.finding_id,
            steps=[self._step("SUPPORTED"), self._step("SUPPORTED")],
            rationale="Every step was established.",
        )
        self.assertEqual(str(chain["outcome"]), ChainStepResult.SUPPORTED.value)
        self.assertEqual(self._finding_outcome(), VerificationOutcome.VERIFIED.value)
        finding = self.store.get_finding(self.finding_id)
        self.assertEqual(str(finding["qualification"]), "CONFIRMED")

    def test_one_negated_step_disproves_the_whole_chain(self) -> None:
        """A chain is only as strong as its broken link."""
        self.service.verify(
            self.finding_id,
            steps=[self._step("SUPPORTED"), self._step("NEGATED")],
            rationale="One step was contradicted.",
        )
        self.assertEqual(self._chain_outcome(), ChainStepResult.NEGATED.value)
        self.assertEqual(
            self._finding_outcome(), VerificationOutcome.NOT_VERIFIED.value
        )
        finding = self.store.get_finding(self.finding_id)
        self.assertNotEqual(str(finding["qualification"]), "CONFIRMED")

    def test_untested_step_leaves_the_chain_unresolved(self) -> None:
        self.service.verify(
            self.finding_id,
            steps=[self._step("SUPPORTED"), self._step("UNTESTED", evidence=False)],
            rationale="One step was never exercised.",
        )
        self.assertEqual(self._chain_outcome(), ChainStepResult.UNTESTED.value)
        self.assertEqual(
            self._finding_outcome(), VerificationOutcome.NOT_VERIFIED.value
        )
        finding = self.store.get_finding(self.finding_id)
        self.assertNotEqual(str(finding["qualification"]), "CONFIRMED")

    def test_negated_step_outranks_an_untested_step(self) -> None:
        """Disproof is decisive even when other steps were never tested."""
        self.service.verify(
            self.finding_id,
            steps=[
                self._step("UNTESTED", evidence=False),
                self._step("NEGATED"),
            ],
            rationale="Contradicted, and also incomplete.",
        )
        self.assertEqual(self._chain_outcome(), ChainStepResult.NEGATED.value)

    def test_tested_negative_differs_from_never_tested(self) -> None:
        """The defect this replaced: these two recorded identically."""
        self.service.verify(
            self.finding_id,
            steps=[self._step("NEGATED")],
            rationale="Tested and contradicted.",
        )
        negated = self._chain_outcome()
        second_finding = self._finding()
        self.service.verify(
            second_finding,
            steps=[self._step("UNTESTED", evidence=False)],
            rationale="Never tested.",
        )
        untested = str(
            self.store.list_verification_chains(second_finding)[-1]["outcome"]
        )
        self.assertEqual(negated, ChainStepResult.NEGATED.value)
        self.assertEqual(untested, ChainStepResult.UNTESTED.value)
        self.assertNotEqual(negated, untested)

    def test_declared_support_without_readable_evidence_becomes_untested(self) -> None:
        """A claim of support with no usable Evidence was never established."""
        self.service.verify(
            self.finding_id,
            steps=[self._step("SUPPORTED", evidence=False)],
            rationale="Declared support, no Evidence.",
        )
        self.assertEqual(self._chain_outcome(), ChainStepResult.UNTESTED.value)

    def test_a_negated_step_requires_evidence(self) -> None:
        """Disproof is a claim about the target, so it needs Evidence too.

        One NEGATED step disproves the whole chain, so accepting a bare
        assertion would let a caller settle a finding by declaring it.
        """
        with self.assertRaises(ValueError) as caught:
            self.service.verify(
                self.finding_id,
                steps=[{"result": "NEGATED", "evidence_ids": []}],
                rationale="Bare assertion of disproof.",
            )
        self.assertIn("without usable Evidence", str(caught.exception))
        self.assertEqual(self.store.list_verification_chains(self.finding_id), [])

    def test_a_non_supporting_chain_withdraws_a_prior_confirmation(self) -> None:
        """Qualification must not outlive the verification that justified it."""
        from research_core.verification_writer import TEST_FIXTURE, verification_writer

        evidence = self._evidence()
        with verification_writer(TEST_FIXTURE):
            self.store.create_verification(
                self.finding_id,
                outcome="VERIFIED",
                rationale="fixture",
                evidence_ids=[evidence],
            )
        self.store.set_finding_qualification(self.finding_id, "CONFIRMED")
        self.assertEqual(
            str(self.store.get_finding(self.finding_id)["qualification"]), "CONFIRMED"
        )
        self.service.verify(
            self.finding_id,
            steps=[{"result": "NEGATED", "evidence_ids": [evidence]}],
            rationale="A later chain did not support the claim.",
        )
        self.assertEqual(
            str(self.store.get_finding(self.finding_id)["qualification"]),
            "UNRESOLVED",
        )

    def test_unknown_step_result_is_refused(self) -> None:
        with self.assertRaises(ValueError) as caught:
            self.service.verify(
                self.finding_id,
                steps=[self._step("PROBABLY_FINE")],
                rationale="Nonsense result.",
            )
        self.assertIn("unknown result", str(caught.exception))

    def test_per_step_results_are_persisted(self) -> None:
        """The chain record must show which step was which, not just the total."""
        self.service.verify(
            self.finding_id,
            steps=[self._step("SUPPORTED"), self._step("NEGATED")],
            rationale="Mixed outcome.",
        )
        chain = self.store.list_verification_chains(self.finding_id)[-1]
        import json

        steps = json.loads(str(chain["steps_json"]))
        self.assertEqual(
            [step["result"] for step in steps],
            [ChainStepResult.SUPPORTED.value, ChainStepResult.NEGATED.value],
        )

    def test_undeclared_step_is_inferred_from_its_evidence(self) -> None:
        """Callers that do not declare a result still get a sensible one."""
        with_evidence = {"description": "cited", "evidence_ids": [self._evidence()]}
        without_evidence = {"description": "silent", "evidence_ids": []}
        self.service.verify(
            self.finding_id,
            steps=[with_evidence, without_evidence],
            rationale="Undeclared results.",
        )
        self.assertEqual(self._chain_outcome(), ChainStepResult.UNTESTED.value)
        chain = self.store.list_verification_chains(self.finding_id)[-1]
        import json

        results = [
            step["result"] for step in json.loads(str(chain["steps_json"]))
        ]
        self.assertEqual(
            results,
            [ChainStepResult.SUPPORTED.value, ChainStepResult.UNTESTED.value],
        )


if __name__ == "__main__":
    unittest.main()
