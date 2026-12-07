"""Hypothesis lifecycle and conclusion are a closed vocabulary.

``Store.update_hypothesis`` used to store any string it was given, so a caller
could write ``conclusion="TOTALLY_BOGUS"`` and the row became indistinguishable
from a real conclusion. Every other closed vocabulary in this store is validated
at the write boundary; hypothesis conclusions were the exception.

The guard added here rejects values outside ``HypothesisConclusion`` and
``HypothesisLifecycle``. It deliberately does NOT require a verification record
for ``CONFIRMED``: the guarded conclusion path is ``evaluate_conclusion`` ->
``conclude_hypothesis``, which already consumes a structured verification, while
``update_hypothesis`` is also the revision/reopen path that legitimately clears a
conclusion back to ``UNRESOLVED``.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import (
    HypothesisConclusion,
    HypothesisLifecycle,
    ReconDepth,
)
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


class HypothesisVocabularyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "hypothesis-vocabulary",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Vocabulary",
            platform="local-fixture",
            source_reference="t",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        self.evidence_id = str(feature["evidence_id"])
        self.investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def _hypothesis(self) -> str:
        created = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Vocabulary hypothesis",
            claim="A claim to test.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[self.evidence_id],
            rationale="Fixture hypothesis.",
        )
        return str(created["hypothesis_id"])

    def _hypothesis(self) -> str:
        created = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Vocabulary hypothesis",
            claim="A claim to test.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[self.evidence_id],
            rationale="Fixture hypothesis.",
        )
        return str(created["hypothesis_id"])

    def _record(self, hypothesis_id: str) -> dict:
        record = self.store.get_hypothesis(hypothesis_id)
        assert record is not None
        return record

    # -- unknown values are refused ---------------------------------------

    def test_unknown_conclusion_is_refused(self) -> None:
        hypothesis_id = self._hypothesis()
        with self.assertRaises(ValueError) as caught:
            self.store.update_hypothesis(
                hypothesis_id, conclusion="TOTALLY_BOGUS", rationale="probe"
            )
        self.assertIn("Unknown hypothesis conclusion", str(caught.exception))
        self.assertEqual(
            self._record(hypothesis_id)["conclusion"],
            HypothesisConclusion.UNRESOLVED.value,
            "a refused conclusion must not change the stored value",
        )

    def test_unknown_lifecycle_is_refused(self) -> None:
        hypothesis_id = self._hypothesis()
        with self.assertRaises(ValueError) as caught:
            self.store.update_hypothesis(
                hypothesis_id, lifecycle="TOTALLY_BOGUS", rationale="probe"
            )
        self.assertIn("Unknown hypothesis lifecycle", str(caught.exception))
        self.assertEqual(
            self._record(hypothesis_id)["lifecycle"],
            HypothesisLifecycle.READY_FOR_TESTING.value,
        )

    # -- the legitimate vocabulary still works ----------------------------

    def test_every_declared_conclusion_is_accepted(self) -> None:
        """Each declared value is *storable*; CONFIRMED additionally needs evidence.

        The vocabulary check and the evidence check are separate rules. This test
        covers the vocabulary: every enum member must be a legal value. CONFIRMED
        is exercised with a real verification so it satisfies both, and the
        no-verification refusal has its own test below.
        """
        for conclusion in HypothesisConclusion:
            with self.subTest(conclusion=conclusion.value):
                hypothesis_id = self._hypothesis()
                if conclusion is HypothesisConclusion.CONFIRMED:
                    with verification_writer(TEST_FIXTURE):
                        self.store.record_conclusion_verification(
                            hypothesis_id,
                            engagement_id=self.engagement.engagement_id,
                            attempt_ids=[],
                            scope={},
                            evidence_mapping={},
                            outcome="VERIFIED_POSITIVE",
                            rationale="Vocabulary fixture verification.",
                            verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                            provider="local-claim-fixture",
                        )
                updated = self.store.update_hypothesis(
                    hypothesis_id,
                    conclusion=conclusion.value,
                    rationale="Declared vocabulary value.",
                )
                self.assertEqual(updated["conclusion"], conclusion.value)

    def test_every_declared_lifecycle_is_accepted(self) -> None:
        for lifecycle in HypothesisLifecycle:
            with self.subTest(lifecycle=lifecycle.value):
                hypothesis_id = self._hypothesis()
                updated = self.store.update_hypothesis(
                    hypothesis_id,
                    lifecycle=lifecycle.value,
                    rationale="Declared vocabulary value.",
                )
                self.assertEqual(updated["lifecycle"], lifecycle.value)

    def test_reopen_clears_conclusion_to_unresolved(self) -> None:
        """The reopen path writes UNRESOLVED and must keep working."""
        hypothesis_id = self._hypothesis()
        self.store.update_hypothesis(
            hypothesis_id, conclusion="DISPROVEN", rationale="fixture"
        )
        reopened = self.system["hypothesis"].reopen(
            hypothesis_id,
            new_evidence_ids=[self.evidence_id],
            rationale="New Evidence justifies reopening.",
        )
        self.assertEqual(reopened["conclusion"], "UNRESOLVED")
        self.assertEqual(
            reopened["lifecycle"], HypothesisLifecycle.READY_FOR_TESTING.value
        )


    # -- the same class of defect on the agent-task lifecycle --------------

    def test_unknown_agent_task_state_is_refused(self) -> None:
        """`update_agent_task` accepted any string; a typo became a non-terminal
        task that no consumer recognised as done."""
        created = self.store.create_agent_task(
            self.engagement.engagement_id,
            role="EXECUTION",
            task_type="probe",
            task_input={"fixture": True},
        )
        task_id = str(created["task_id"])
        with self.assertRaises(ValueError) as caught:
            self.store.update_agent_task(task_id, state="TOTALLY_BOGUS")
        self.assertIn("Unknown agent task state", str(caught.exception))
        self.assertNotEqual(
            str(self.store.get_agent_task(task_id)["state"]), "TOTALLY_BOGUS"
        )

    def test_declared_agent_task_states_are_accepted(self) -> None:
        created = self.store.create_agent_task(
            self.engagement.engagement_id,
            role="EXECUTION",
            task_type="probe",
            task_input={"fixture": True},
        )
        task_id = str(created["task_id"])
        for state in ("QUEUED", "READY", "RUNNING", "COMPLETED"):
            with self.subTest(state=state):
                updated = self.store.update_agent_task(task_id, state=state)
                self.assertEqual(str(updated["state"]), state)


    # -- asset scope/eligibility decide readiness, so they are closed too ---

    def test_unknown_asset_scope_status_is_refused(self) -> None:
        with self.assertRaises(ValueError) as caught:
            self.store.add_asset(
                self.engagement.engagement_id,
                origin="https://asset.example.test",
                kind="web",
                scope_status="TOTALLY_BOGUS",
                eligibility="ELIGIBLE",
                source_reference="t",
            )
        self.assertIn("Unknown asset scope status", str(caught.exception))

    def test_unknown_asset_eligibility_is_refused(self) -> None:
        with self.assertRaises(ValueError) as caught:
            self.store.add_asset(
                self.engagement.engagement_id,
                origin="https://asset.example.test",
                kind="web",
                scope_status="IN_SCOPE",
                eligibility="TOTALLY_BOGUS",
                source_reference="t",
            )
        self.assertIn("Unknown asset eligibility", str(caught.exception))

    def test_declared_asset_values_are_accepted(self) -> None:
        asset = self.store.add_asset(
            self.engagement.engagement_id,
            origin="https://asset.example.test",
            kind="web",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="t",
        )
        self.assertEqual(str(asset["scope_status"]), "IN_SCOPE")
        self.assertEqual(str(asset["eligibility"]), "ELIGIBLE")

    def test_both_eligibility_vocabularies_are_accepted(self) -> None:
        """Two eligibility vocabularies legitimately reach the asset column.

        `AssetEligibility` is used by recon/prioritisation and
        `TestingEligibility` by the policy/planner paths. Restricting the guard to
        one of them rejected a real fixture, which is the same mistake the
        verifier allow-list made under DEF-053.
        """
        from research_core.research_store import (
            _ASSET_ELIGIBILITIES,
            _ASSET_TESTING_ELIGIBILITIES,
        )

        self.assertEqual(
            _ASSET_ELIGIBILITIES,
            {"ELIGIBLE", "NOT_ELIGIBLE", "PENDING_REVIEW"},
        )
        self.assertEqual(
            _ASSET_TESTING_ELIGIBILITIES,
            {
                "ELIGIBLE_FOR_ACTIVE_TESTING",
                "NOT_ELIGIBLE_FOR_ACTIVE_TESTING",
            },
        )
        for index, eligibility in enumerate(
            sorted(_ASSET_ELIGIBILITIES | _ASSET_TESTING_ELIGIBILITIES)
        ):
            with self.subTest(eligibility=eligibility):
                asset = self.store.add_asset(
                    self.engagement.engagement_id,
                    origin=f"https://asset-{index}.example.test",
                    kind="WEB_APP",
                    scope_status="IN_SCOPE",
                    eligibility=eligibility,
                    source_reference="t",
                )
                self.assertEqual(str(asset["eligibility"]), eligibility)

    # -- evidence lifecycle feeds retention, so it is closed too ------------

    def test_evidence_lifecycle_requires_a_known_state_and_ownership(
        self,
    ) -> None:
        evidence_id = self.evidence_id
        with self.assertRaises(ValueError) as caught:
            self.store.set_evidence_lifecycle(
                evidence_id,
                engagement_id=self.engagement.engagement_id,
                state="TOTALLY_BOGUS",
                rationale="attempt",
            )
        self.assertIn("Unknown Evidence lifecycle state", str(caught.exception))

        other = self.store.create_engagement(
            "another-engagement",
            [ScopeRule.from_origin("https://other.example.test", source_reference="t")],
        )
        with self.assertRaises(ValueError) as caught:
            self.store.set_evidence_lifecycle(
                evidence_id,
                engagement_id=other.engagement_id,
                state="ACTIVE",
                rationale="cross-engagement attempt",
            )
        self.assertIn("Evidence Engagement", str(caught.exception))

        # A legitimate change still works.
        record = self.store.set_evidence_lifecycle(
            evidence_id,
            engagement_id=self.engagement.engagement_id,
            state="HELD",
            rationale="Legitimate hold.",
        )
        self.assertIsNotNone(record)


    def test_attempt_result_vocabulary_is_closed(self) -> None:
        """claim_integrity classifies attempts by exact string.

        The guard is checked on `complete_test_attempt`; the published set is
        asserted here so a future value must be added deliberately.
        """
        from research_core.research_store import _ATTEMPT_RESULTS

        self.assertEqual(
            _ATTEMPT_RESULTS,
            {
                "SUPPORTED",
                "NOT_SUPPORTED",
                "INCONCLUSIVE",
                "INVALID_TEST",
                "BLOCKED_BY_POLICY",
                "EXECUTION_ERROR",
            },
        )

    def test_unknown_conclusion_verification_outcome_is_refused(self) -> None:
        hypothesis_id = self._hypothesis()
        with self.assertRaises(ValueError) as caught:
            with verification_writer(TEST_FIXTURE):
                self.store.record_conclusion_verification(
                    hypothesis_id,
                    engagement_id=self.engagement.engagement_id,
                    attempt_ids=[],
                    scope={},
                    evidence_mapping={},
                    outcome="TOTALLY_BOGUS",
                    rationale="attempt",
                    verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                    provider="local-claim-fixture",
                )
        self.assertIn(
            "Unknown conclusion verification outcome", str(caught.exception)
        )


    # -- DEF-059: CONFIRMED needs a conclusion verification ----------------

    def test_confirmed_hypothesis_requires_a_verification(self) -> None:
        hypothesis_id = self._hypothesis()
        with self.assertRaises(ValueError) as caught:
            self.store.conclude_hypothesis(
                hypothesis_id,
                conclusion="CONFIRMED",
                rationale="No verification recorded.",
            )
        self.assertIn("recorded conclusion verification", str(caught.exception))
        self.assertEqual(
            self._record(hypothesis_id)["conclusion"], "UNRESOLVED"
        )

    def test_confirmed_hypothesis_requires_a_verified_positive_outcome(self) -> None:
        hypothesis_id = self._hypothesis()
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="INADEQUATE",
                rationale="Inadequate fixture verification.",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
            )
        with self.assertRaises(ValueError) as caught:
            self.store.conclude_hypothesis(
                hypothesis_id,
                conclusion="CONFIRMED",
                rationale="Inadequate verification.",
            )
        self.assertIn("VERIFIED_POSITIVE", str(caught.exception))

    def test_verified_positive_permits_confirmation(self) -> None:
        hypothesis_id = self._hypothesis()
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="VERIFIED_POSITIVE",
                rationale="Fixture verification.",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
            )
        applied, record = self.store.conclude_hypothesis(
            hypothesis_id,
            conclusion="CONFIRMED",
            rationale="Verified fixture.",
        )
        self.assertTrue(applied)
        self.assertEqual(record["conclusion"], "CONFIRMED")

    def test_update_hypothesis_cannot_bypass_the_confirmed_rule(self) -> None:
        """The revision path was a second, unguarded way to write CONFIRMED.

        `conclude_hypothesis` enforces DEF-059, but `update_hypothesis` also
        accepts `conclusion`, so without the same rule the guard would have been
        decorative. Production only writes UNRESOLVED through this path (reopen).
        """
        hypothesis_id = self._hypothesis()
        with self.assertRaises(ValueError) as caught:
            self.store.update_hypothesis(
                hypothesis_id,
                conclusion="CONFIRMED",
                lifecycle="CONCLUDED",
                rationale="Bypass attempt.",
            )
        self.assertIn("VERIFIED_POSITIVE", str(caught.exception))
        self.assertEqual(
            self._record(hypothesis_id)["conclusion"], "UNRESOLVED"
        )

    def test_disproven_needs_no_verification(self) -> None:
        """The safe direction stays cheap on purpose (see the method docstring)."""
        hypothesis_id = self._hypothesis()
        applied, record = self.store.conclude_hypothesis(
            hypothesis_id,
            conclusion="DISPROVEN",
            rationale="No evidence of the condition.",
        )
        self.assertTrue(applied)
        self.assertEqual(record["conclusion"], "DISPROVEN")


if __name__ == "__main__":
    unittest.main()
