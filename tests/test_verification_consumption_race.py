"""Consumption-side race tests for verification -> coverage updates.

The verification write guard protects the verifier's own read-to-write interval.
It says nothing about a *consumer* that reads a verification and then performs
its own writes. These tests drive the real public path (Recon -> class fixture
scope -> Test Plan -> Attempt -> Execution -> Finding verification -> Conclusion
verification -> conclusion -> coverage consume) and then mutate the state the
consumer read, proving the consumer refuses instead of applying a stale result.

The guard narrows the window; it does not close it. ``record_evidence_update``
owns its transaction and accepts no expected-state argument, so a mutation
committed between the final re-read and that write is still consumed. These
tests assert the narrowed contract, not an atomicity claim.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import (
    ConclusionVerificationService,
    synthetic_class_claim_scope,
)
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


CLASS_KEY = "html_injection"
SUBCLASS_ID = "INJ-09"


class VerificationConsumptionRaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "consumption-race",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="consumption race",
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Consumption Race Program",
            platform="local-fixture",
            source_reference="consumption race",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.DEEP)
        self.feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if str(item["name"]) == "Synthetic class fixtures"
        )
        self.investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    # -- fixtures ---------------------------------------------------------

    def _concluded_hypothesis(self) -> dict:
        """Drive one synthetic class claim to a real verified conclusion."""
        scope = synthetic_class_claim_scope(
            feature_name=str(self.feature["name"]), class_key=CLASS_KEY
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Consumption race fixture",
            claim=(
                f"GET /synthetic/html-injection must enforce the approved control "
                f"for the synthetic {CLASS_KEY} fixture."
            ),
            mode="EVIDENCE",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Consumption race fixture.",
            claim_scope=scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        probe = self.system["orchestrator"]._execute_claim_probe(
            self.engagement_id,
            self.feature,
            self.store.get_application(str(self.feature["application_id"])),
            attempt,
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
            baseline_session_id=str(self._session("account-a", "tenant-a")["session_id"]),
            alternate_session_id=str(self._session("account-b", "tenant-b")["session_id"]),
        )
        self.assertIsNotNone(probe, "the synthetic class fixture must execute")
        self.assertIsNotNone(probe.get("finding_id"))
        verification = self.system["verification"].verify_claim_evidence(
            str(probe["finding_id"]),
            scope=scope,
            evidence_ids=[str(item) for item in probe["evidence_ids"]],
            rationale="Consumption race finding verification.",
        )
        self.assertEqual(verification["outcome"], "VERIFIED")
        ConclusionVerificationService(self.store, self.system["evidence"]).verify(
            str(hypothesis["hypothesis_id"])
        )
        conclusion = self.system["hypothesis"].evaluate_conclusion(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(conclusion["conclusion"], "CONFIRMED")
        return self.store.get_hypothesis(str(hypothesis["hypothesis_id"]))

    def _session(self, label: str, tenant: str) -> dict:
        return self.store.create_account_session(
            self.engagement_id, label=label, role="USER", tenant=tenant
        )

    def _vector(self) -> dict:
        return self.system["coverage"].get_vector(SUBCLASS_ID)

    # -- tests ------------------------------------------------------------

    def test_consumes_a_valid_verification(self) -> None:
        hypothesis = self._concluded_hypothesis()
        result = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="consumption-race",
            integration_tested=False,
        )
        self.assertTrue(result["recorded"], result)
        self.assertEqual(result["capability"], "positive_verification_supported")
        self.assertEqual(
            self._vector()["vector"]["positive_verification_supported"],
            "MOCK_TESTED",
        )

    def test_refuses_when_hypothesis_claim_changed_after_verification(self) -> None:
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET claim = ?, version = version + 1 "
                "WHERE hypothesis_id = ?",
                ("A claim that appeared during consumption", hypothesis_id),
            )
        result = self.system["coverage_evidence"].record_conclusion(
            hypothesis_id, actor="consumption-race"
        )
        self.assertFalse(result["recorded"], result)
        self.assertEqual(result["reason"], "verification_became_stale")
        self.assertIn("claim", " ".join(result["mismatched_fields"]))
        self.assertIn("claim fingerprint", result["detail"])

    def test_refuses_when_attempt_set_changed_after_verification(self) -> None:
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        plan = self.store.list_test_plans(self.engagement_id)
        self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(
                next(
                    item
                    for item in plan
                    if str(item["hypothesis_id"]) == hypothesis_id
                )["test_plan_id"]
            ),
            hypothesis_id=hypothesis_id,
            account_context="account-b",
            notes="Attempt opened after verification.",
        )
        result = self.system["coverage_evidence"].record_conclusion(
            hypothesis_id, actor="consumption-race"
        )
        self.assertFalse(result["recorded"], result)
        self.assertEqual(result["reason"], "verification_became_stale")
        self.assertIn("attempt", " ".join(result["mismatched_fields"]))
        self.assertIn("attempts", result["detail"])

    def test_happy_path_unchanged(self) -> None:
        hypothesis = self._concluded_hypothesis()
        before = self._vector()
        result = self.system["coverage_evidence"].record_conclusion(
            str(hypothesis["hypothesis_id"]),
            actor="consumption-race",
            integration_tested=False,
        )
        self.assertTrue(result["recorded"], result)
        outcome = result["subclasses"][0]
        # Assert the concrete transition rather than a prior-execution diff:
        # INJ-09 seeds at IMPLEMENTED_UNTESTED and one evidence-backed consume
        # moves it exactly one permitted step to MOCK_TESTED.
        self.assertEqual(outcome["capability"], "positive_verification_supported")
        self.assertEqual(outcome["previous"], "IMPLEMENTED_UNTESTED")
        self.assertEqual(outcome["target"], "MOCK_TESTED")
        self.assertTrue(outcome["applied"])
        self.assertTrue(outcome["transition_allowed"])
        self.assertEqual(int(outcome["version"]), int(before["version"]) + 1)
        self.assertEqual(outcome["recorded"], True)
        self.assertEqual(len(result["evidence_ids"]), 3)

    def test_refusal_writes_nothing(self) -> None:
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        before = self._vector()
        before_history = self.system["coverage"].history(SUBCLASS_ID)
        before_links = self.system["coverage"].evidence_links(
            SUBCLASS_ID, engagement_id=self.engagement_id
        )
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET claim = ?, version = version + 1 "
                "WHERE hypothesis_id = ?",
                ("A claim that appeared during consumption", hypothesis_id),
            )
        result = self.system["coverage_evidence"].record_conclusion(
            hypothesis_id, actor="consumption-race"
        )
        self.assertFalse(result["recorded"], result)
        after = self._vector()
        self.assertEqual(after["version"], before["version"])
        self.assertEqual(after["vector"], before["vector"])
        self.assertEqual(
            after["vector"]["positive_verification_supported"],
            before["vector"]["positive_verification_supported"],
        )
        self.assertEqual(
            self.system["coverage"].history(SUBCLASS_ID), before_history
        )
        self.assertEqual(
            self.system["coverage"].evidence_links(
                SUBCLASS_ID, engagement_id=self.engagement_id
            ),
            before_links,
        )

    def test_refuses_change_committed_before_final_recheck(self) -> None:
        """The guard must catch a mutation inside the call, not only before it.

        The pre-call validation reads the hypothesis and attempt set. A change
        committed after that read but before the final re-read is exactly the
        downstream-consumption race this guard narrows. Patch the re-read so the
        claim is revised immediately before it runs, and assert the write is
        refused with the coverage vector untouched.

        A change committed *after* this final re-read is still consumed; that
        residual window is documented at the write site and is not claimed as
        closed here.
        """
        from unittest.mock import patch

        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        before = self._vector()
        service = self.system["coverage_evidence"]
        original = service._stale_consumption_fields
        calls = {"count": 0}

        def mutate_then_recheck(*args, **kwargs):
            if calls["count"] == 0:
                with self.store._connect(immediate=True) as connection:
                    connection.execute(
                        "UPDATE hypotheses SET claim = ?, version = version + 1 "
                        "WHERE hypothesis_id = ?",
                        ("A claim that appeared mid-consumption", hypothesis_id),
                    )
            calls["count"] += 1
            return original(*args, **kwargs)

        with patch.object(
            service, "_stale_consumption_fields", side_effect=mutate_then_recheck
        ):
            result = service.record_conclusion(
                hypothesis_id, actor="consumption-race"
            )
        self.assertFalse(result["recorded"], result)
        self.assertEqual(result["reason"], "verification_became_stale")
        self.assertIn("claim_fingerprint", result["mismatched_fields"])
        after = self._vector()
        self.assertEqual(after["version"], before["version"])
        self.assertEqual(after["vector"], before["vector"])

    def test_repeated_valid_consume_is_idempotent(self) -> None:
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        first = self.system["coverage_evidence"].record_conclusion(
            hypothesis_id, actor="consumption-race", integration_tested=False
        )
        self.assertTrue(first["recorded"], first)
        after_first = self._vector()
        links_after_first = self.system["coverage"].evidence_links(
            SUBCLASS_ID, engagement_id=self.engagement_id
        )
        second = self.system["coverage_evidence"].record_conclusion(
            hypothesis_id, actor="consumption-race", integration_tested=False
        )
        self.assertTrue(second["recorded"], second)
        after_second = self._vector()
        # A same-target re-consume must not bump the vector again and must not
        # duplicate the Evidence links for the same verification.
        self.assertEqual(after_second["version"], after_first["version"])
        self.assertEqual(after_second["vector"], after_first["vector"])
        self.assertEqual(
            len(
                self.system["coverage"].evidence_links(
                    SUBCLASS_ID, engagement_id=self.engagement_id
                )
            ),
            len(links_after_first),
        )


if __name__ == "__main__":
    unittest.main()
