"""Regression tests for claim/evidence/version binding (Phase 1B).

The Phase 11 checkpoint flagged stale verification as a real risk: a
verification recorded against one hypothesis version must not authorise a
revised claim. These tests exercise the persisted record directly.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)


class ConclusionVersionBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "version-binding",
            [ScopeRule.from_origin("https://app.example.test", source_reference="binding")],
        )
        self.engagement_id = self.engagement.engagement_id

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_verification_records_the_supplied_version(self) -> None:
        feature_id, investigation_id = self._seed_investigation()
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=investigation_id,
            title="Version binding fixture",
            claim="A synthetic claim",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )
        with verification_writer(TEST_FIXTURE):
            verification = self.store.record_conclusion_verification(
                hypothesis["hypothesis_id"],
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="INADEQUATE",
                rationale="fixture",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
                hypothesis_version=int(hypothesis["version"]),
            )
        self.assertEqual(
            int(verification["hypothesis_version"]), int(hypothesis["version"])
        )
        latest = self.store.latest_conclusion_verification(
            hypothesis["hypothesis_id"]
        )
        self.assertIsNotNone(latest)
        self.assertEqual(
            int(latest["hypothesis_version"]), int(hypothesis["version"])
        )

    def test_stale_version_is_observable_and_distinguishable(self) -> None:
        hypothesis = self._seed_hypothesis()
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis["hypothesis_id"],
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="INADEQUATE",
                rationale="recorded at v1",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
                hypothesis_version=1,
            )
        latest = self.store.latest_conclusion_verification(
            hypothesis["hypothesis_id"]
        )
        # The record captures the claim content it actually evaluated.
        from research_core.research_store import _claim_fingerprint

        current = self.store.get_hypothesis(hypothesis["hypothesis_id"])
        self.assertEqual(
            str(latest["claim_fingerprint"]),
            _claim_fingerprint(
                str(current["claim"]), str(current["claim_scope_json"] or "{}")
            ),
        )

    def test_revised_claim_fingerprint_no_longer_matches(self) -> None:
        hypothesis = self._seed_hypothesis()
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis["hypothesis_id"],
                engagement_id=self.engagement_id,
                attempt_ids=[],
                scope={},
                evidence_mapping={},
                outcome="INADEQUATE",
                rationale="recorded for the original claim",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
                hypothesis_version=1,
            )
        # A real claim revision changes the content the verification covered.
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET version = 2, claim = ? "
                "WHERE hypothesis_id = ?",
                ("A materially different claim", hypothesis["hypothesis_id"]),
            )
        from research_core.research_store import _claim_fingerprint

        latest = self.store.latest_conclusion_verification(
            hypothesis["hypothesis_id"]
        )
        current = self.store.get_hypothesis(hypothesis["hypothesis_id"])
        self.assertNotEqual(
            str(latest["claim_fingerprint"]),
            _claim_fingerprint(
                str(current["claim"]), str(current["claim_scope_json"] or "{}")
            ),
            "the stale verification is visibly bound to the old claim content",
        )

    def _seed_investigation(self) -> tuple[str, str]:
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        from research_core.factory import build_mock_system

        system = build_mock_system(self.store, self.root)
        from research_core.entities import ReconDepth

        system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement_id)[0]
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={
                "endpoints": [],
                "security_assumptions": [],
            },
        )
        return str(feature["feature_id"]), str(investigation["investigation_id"])

    def _seed_hypothesis(self) -> dict:
        _, investigation_id = self._seed_investigation()
        return self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=investigation_id,
            title="Stale version fixture",
            claim="A synthetic claim",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )


if __name__ == "__main__":
    unittest.main()
