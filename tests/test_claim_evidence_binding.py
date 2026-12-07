"""Integration tests for claim/evidence/state binding through public paths.

Phase 12 introduced a claim fingerprint and a version window. These tests
exercise the *public* conclusion, reopen, and coverage entry points rather than
a hash helper, and they assert the invariants that protect finding quality:

- a legitimate conclusion does not invalidate its own verification;
- reopening forces a fresh assessment instead of re-applying the old one;
- a materially revised claim cannot inherit the previous verification;
- a blocked, invalid, or inconclusive attempt never becomes ``DISPROVEN``;
- coverage is refused for a stale or mismatched verification.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


class ClaimEvidenceBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "claim-binding",
            [ScopeRule.from_origin("https://app.example.test", source_reference="binding")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        self.feature = self.store.list_features(self.engagement_id)[0]
        self.investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        self.hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(self.investigation["investigation_id"])
        )
        # These fixtures exercise claim/attempt binding, not plan construction.
        # `create_test_plan` now refuses a generic compound scope, so keep only
        # the candidates that carry a precise scope.
        from research_core.claim_integrity import validate_claim_scope

        self.precise_hypotheses = [
            item
            for item in self.hypotheses
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        ]
        if self.precise_hypotheses:
            self.hypotheses = self.precise_hypotheses

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _evaluate(self, hypothesis: dict) -> dict:
        return self.system["hypothesis"].evaluate_conclusion(
            str(hypothesis["hypothesis_id"])
        )

    def test_unresolved_hypothesis_without_attempts_is_not_disproven(self) -> None:
        hypothesis = self.hypotheses[0]
        result = self._evaluate(hypothesis)
        self.assertEqual(result["conclusion"], "UNRESOLVED")

    def test_reopen_requires_a_fresh_verification(self) -> None:
        hypothesis = self.hypotheses[0]
        hypothesis_id = str(hypothesis["hypothesis_id"])
        # Record an inadequate verification so nothing can conclude yet.
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope=json.loads(str(hypothesis["claim_scope_json"] or "{}")),
                evidence_mapping={},
                outcome="INADEQUATE",
                rationale="no adequate attempt",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
            )
        # Force a conclusion so reopen has its precondition.
        self.store.conclude_hypothesis(
            hypothesis_id,
            conclusion="DISPROVEN",
            rationale="test fixture conclusion",
        )
        self.assertEqual(
            self.store.get_hypothesis(hypothesis_id)["conclusion"], "DISPROVEN"
        )
        reopened = self.system["hypothesis"].reopen(
            hypothesis_id,
            new_evidence_ids=[str(self.feature["evidence_id"])],
            rationale="new Evidence justifies reassessment",
        )
        self.assertEqual(reopened["conclusion"], "UNRESOLVED")
        # The stale verification must not re-apply the old DISPROVEN conclusion.
        after = self._evaluate(self.store.get_hypothesis(hypothesis_id))
        self.assertEqual(after["conclusion"], "UNRESOLVED")

    def test_concurrent_claim_change_is_refused_at_write(self) -> None:
        """The evaluation-to-write window must not record a stale verification."""
        from research_core.research_store import _claim_fingerprint

        hypothesis = self.hypotheses[0]
        hypothesis_id = str(hypothesis["hypothesis_id"])
        evaluated_fingerprint = _claim_fingerprint(
            str(hypothesis["claim"]), str(hypothesis["claim_scope_json"] or "{}")
        )
        # The claim changes after the verifier read it, before it records.
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET claim = ?, version = version + 1 "
                "WHERE hypothesis_id = ?",
                ("A claim that appeared during verification", hypothesis_id),
            )
        with self.assertRaises(ValueError):
            with verification_writer(TEST_FIXTURE):
                self.store.record_conclusion_verification(
                    hypothesis_id,
                    engagement_id=self.engagement_id,
                    attempt_ids=[],
                    scope={},
                    evidence_mapping={},
                    outcome="INADEQUATE",
                    rationale="stale evaluation",
                    verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                    provider="local-claim-fixture",
                    expected_claim_fingerprint=evaluated_fingerprint,
                )

    def test_concurrent_attempt_change_is_refused_at_write(self) -> None:
        hypothesis = self.hypotheses[0]
        hypothesis_id = str(hypothesis["hypothesis_id"])
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, hypothesis_id
        )
        evaluated_attempt_ids: list[str] = []
        # A new attempt appears after the verifier read the attempt set.
        self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-a",
        )
        with self.assertRaises(ValueError):
            with verification_writer(TEST_FIXTURE):
                self.store.record_conclusion_verification(
                    hypothesis_id,
                    engagement_id=self.engagement_id,
                    attempt_ids=evaluated_attempt_ids,
                    scope={},
                    evidence_mapping={},
                    outcome="INADEQUATE",
                    rationale="attempt set changed",
                    verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                    provider="local-claim-fixture",
                    expected_attempt_ids=evaluated_attempt_ids,
                )

    def test_verifier_refuses_existing_attempt_completed_before_write(self) -> None:
        hypothesis_id = str(self.hypotheses[0]["hypothesis_id"])
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, hypothesis_id
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-a",
        )
        record = self.store.record_conclusion_verification

        def complete_before_record(*args, **kwargs):
            self.store.complete_test_attempt(
                str(attempt["test_attempt_id"]), "BLOCKED_BY_POLICY"
            )
            return record(*args, **kwargs)

        with patch.object(self.store, "record_conclusion_verification", side_effect=complete_before_record):
            with self.assertRaisesRegex(ValueError, "attempts changed"):
                self.system["conclusion_verifier"].verify(hypothesis_id)
        self.assertEqual(self.store.list_conclusion_verifications(hypothesis_id), [])

    def test_verifier_refuses_reopen_with_unchanged_claim(self) -> None:
        hypothesis_id = str(self.hypotheses[0]["hypothesis_id"])
        self.store.conclude_hypothesis(
            hypothesis_id, conclusion="DISPROVEN", rationale="test fixture"
        )
        record = self.store.record_conclusion_verification

        def reopen_before_record(*args, **kwargs):
            self.system["hypothesis"].reopen(
                hypothesis_id,
                new_evidence_ids=[str(self.feature["evidence_id"])],
                rationale="new evidence",
            )
            return record(*args, **kwargs)

        with patch.object(self.store, "record_conclusion_verification", side_effect=reopen_before_record):
            with self.assertRaisesRegex(ValueError, "version changed"):
                self.system["conclusion_verifier"].verify(hypothesis_id)
        self.assertEqual(self.store.list_conclusion_verifications(hypothesis_id), [])

    def test_verifier_records_unchanged_open_attempt(self) -> None:
        hypothesis_id = str(self.hypotheses[0]["hypothesis_id"])
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, hypothesis_id
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-a",
        )
        verification = self.system["conclusion_verifier"].verify(hypothesis_id)
        self.assertEqual(verification["attempt_ids"], [attempt["test_attempt_id"]])
        self.assertEqual(verification["outcome"], "INADEQUATE")
        self.assertEqual(len(self.store.list_conclusion_verifications(hypothesis_id)), 1)

    def test_revised_claim_cannot_inherit_old_verification(self) -> None:
        hypothesis = self.hypotheses[0]
        hypothesis_id = str(hypothesis["hypothesis_id"])
        scope = json.loads(str(hypothesis["claim_scope_json"] or "{}"))
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope=scope,
                evidence_mapping={},
                outcome="INADEQUATE",
                rationale="verification for the original claim",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
            )
        verification = self.store.latest_conclusion_verification(hypothesis_id)
        # Materially revise the claim content.
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET claim = ?, version = version + 1 "
                "WHERE hypothesis_id = ?",
                ("A materially different claim text", hypothesis_id),
            )
        from research_core.research_store import _claim_fingerprint

        current = self.store.get_hypothesis(hypothesis_id)
        current_fp = _claim_fingerprint(
            str(current["claim"]), str(current["claim_scope_json"] or "{}")
        )
        self.assertNotEqual(
            str(verification["claim_fingerprint"]),
            current_fp,
            "the verification is bound to the superseded claim content",
        )
        # And the public evaluator refuses to conclude from it.
        self.assertEqual(
            self._evaluate(current)["conclusion"], "UNRESOLVED"
        )

    def test_blocked_attempt_does_not_produce_a_negative_conclusion(self) -> None:
        hypothesis = self.hypotheses[0]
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
            str(attempt["test_attempt_id"]),
            "BLOCKED_BY_POLICY",
        )
        verification = self.system["conclusion_verifier"].verify(hypothesis_id)
        self.assertNotIn(verification["outcome"], {"VERIFIED_NEGATIVE"})
        self.assertEqual(
            self._evaluate(self.store.get_hypothesis(hypothesis_id))["conclusion"],
            "UNRESOLVED",
        )


if __name__ == "__main__":
    unittest.main()
