"""Atomic compare-and-consume tests for evidence-driven coverage updates.

``CoverageRegistry.record_evidence_update`` accepts optional expected state
(hypothesis version, claim fingerprint, attempt-id set) and re-reads it on the
same connection inside its own ``BEGIN IMMEDIATE`` transaction, immediately
before any write. These tests call that write directly, so a matching call
proves the comparison happened inside the transaction rather than in the
consumer that preceded it.

The load-bearing case is ``test_stale_version_is_refused_inside_the_write``:
the hypothesis is bumped and the write is invoked with the now-stale
expectation. Nothing in the consumer runs on that path, so a refusal can only
come from the check inside the write.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import (
    ConclusionVerificationService,
    synthetic_class_claim_scope,
)
from research_core.coverage import CoverageRegistry
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.research_store import _claim_fingerprint
from research_core.store import Store


CLASS_KEY = "html_injection"
SUBCLASS_ID = "INJ-09"
CAPABILITY = "positive_verification_supported"


class CoverageAtomicConsumeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "atomic-consume",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="atomic consume",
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
            name="Atomic Consume Program",
            platform="local-fixture",
            source_reference="atomic consume",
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
        self.coverage = CoverageRegistry(self.store)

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
            title="Atomic consume fixture",
            claim=(
                f"GET /synthetic/html-injection must enforce the approved control "
                f"for the synthetic {CLASS_KEY} fixture."
            ),
            mode="EVIDENCE",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Atomic consume fixture.",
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
            baseline_session_id=str(
                self._session("account-a", "tenant-a")["session_id"]
            ),
            alternate_session_id=str(
                self._session("account-b", "tenant-b")["session_id"]
            ),
        )
        self.assertIsNotNone(probe, "the synthetic class fixture must execute")
        self.assertIsNotNone(probe.get("finding_id"))
        verification = self.system["verification"].verify_claim_evidence(
            str(probe["finding_id"]),
            scope=scope,
            evidence_ids=[str(item) for item in probe["evidence_ids"]],
            rationale="Atomic consume finding verification.",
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
        for session in self.store.list_account_sessions(self.engagement_id):
            if str(session["label"]) == label:
                return session
        return self.store.create_account_session(
            self.engagement_id, label=label, role="USER", tenant=tenant
        )

    def _write_args(self, hypothesis: dict) -> dict:
        """The exact arguments a consumer would derive from the reviewed state."""
        hypothesis_id = str(hypothesis["hypothesis_id"])
        verification = self.store.latest_conclusion_verification(hypothesis_id)
        self.assertIsNotNone(verification)
        attempts = [
            item
            for item in self.store.list_test_attempts(self.engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        evidence_ids: list[str] = []
        evidence_hashes: dict[str, str] = {}
        for attempt in attempts:
            import json

            for evidence_id in json.loads(
                str(attempt.get("evidence_ids_json") or "[]")
            ):
                evidence_id = str(evidence_id)
                record = self.store.get_evidence(evidence_id)
                self.assertIsNotNone(record)
                if evidence_id not in evidence_hashes:
                    evidence_ids.append(evidence_id)
                    evidence_hashes[evidence_id] = str(record["sha256"])
        self.assertTrue(evidence_ids, "the attempt must reference Evidence")
        return {
            "subclass_id": SUBCLASS_ID,
            "capability": CAPABILITY,
            "engagement_id": self.engagement_id,
            "evidence_ids": evidence_ids,
            "evidence_hashes": evidence_hashes,
            "verification_id": str(verification["verification_id"]),
            "hypothesis_id": hypothesis_id,
            "test_reference": "atomic-consume-fixture",
            "result": "CONFIRMED",
            "target_status": "MOCK_TESTED",
            "rationale": "Atomic consume fixture rationale.",
            "updated_by": "atomic-consume",
        }

    def _expectations(
        self,
        hypothesis: dict,
        *,
        version: int | None = None,
        fingerprint: str | None = None,
        attempt_ids: list[str] | None = None,
    ) -> dict:
        hypothesis_id = str(hypothesis["hypothesis_id"])
        if version is None:
            version = int(hypothesis["version"])
        if fingerprint is None:
            fingerprint = _claim_fingerprint(
                str(hypothesis["claim"]),
                str(hypothesis.get("claim_scope_json") or "{}"),
            )
        if attempt_ids is None:
            attempt_ids = sorted(
                str(item["test_attempt_id"])
                for item in self.store.list_test_attempts(self.engagement_id)
                if str(item["hypothesis_id"]) == hypothesis_id
            )
        return {
            "expected_hypothesis_version": version,
            "expected_claim_fingerprint": fingerprint,
            "expected_attempt_ids": attempt_ids,
        }

    def _vector(self) -> dict:
        vector = self.coverage.get_vector(SUBCLASS_ID)
        self.assertIsNotNone(vector)
        return vector

    def _snapshot(self) -> dict:
        return {
            "version": self._vector()["version"],
            "vector": self._vector()["vector"],
            "history": self.coverage.history(SUBCLASS_ID),
            "links": self.coverage.evidence_links(
                SUBCLASS_ID, engagement_id=self.engagement_id
            ),
        }

    # -- tests ------------------------------------------------------------

    def test_valid_consume_succeeds(self) -> None:
        hypothesis = self._concluded_hypothesis()
        result = self.coverage.record_evidence_update(
            **self._write_args(hypothesis), **self._expectations(hypothesis)
        )
        self.assertTrue(result["applied"])
        self.assertTrue(result["transition_allowed"])
        self.assertEqual(result["previous"], "IMPLEMENTED_UNTESTED")
        self.assertEqual(result["target"], "MOCK_TESTED")
        self.assertEqual(
            self._vector()["vector"][CAPABILITY], "MOCK_TESTED"
        )

    def test_stale_version_is_refused_inside_the_write(self) -> None:
        """Load-bearing: no consumer code runs, so only the write can refuse."""
        hypothesis = self._concluded_hypothesis()
        args = self._write_args(hypothesis)
        expectations = self._expectations(hypothesis)
        before = self._snapshot()
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET version = version + 1 WHERE hypothesis_id = ?",
                (str(hypothesis["hypothesis_id"]),),
            )
        with self.assertRaises(ValueError) as raised:
            self.coverage.record_evidence_update(**args, **expectations)
        message = str(raised.exception)
        self.assertIn("stale", message)
        self.assertIn("hypothesis_version", message)
        self.assertEqual(getattr(raised.exception, "mismatched_fields"), ["hypothesis_version"])
        self.assertEqual(self._snapshot(), before)

    def test_comparison_runs_after_the_write_transaction_starts(self) -> None:
        """Prove placement, not just behaviour: mutate as BEGIN IMMEDIATE opens.

        The mutation is committed by a separate connection immediately before
        the write's own connection is handed back. A comparison performed before
        the transaction opened would already have passed and would miss it; only
        a comparison inside the transaction sees the committed change.
        """
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        args = self._write_args(hypothesis)
        expectations = self._expectations(hypothesis)
        before = self._snapshot()
        original_connect = self.store._connect
        injected = {"done": False}

        def connect_after_injecting(*, immediate: bool = False):
            if immediate and not injected["done"]:
                injected["done"] = True
                with original_connect(immediate=True) as connection:
                    connection.execute(
                        "UPDATE hypotheses SET version = version + 1 "
                        "WHERE hypothesis_id = ?",
                        (hypothesis_id,),
                    )
            return original_connect(immediate=immediate)

        from unittest.mock import patch

        with patch.object(self.store, "_connect", side_effect=connect_after_injecting):
            with self.assertRaises(ValueError) as raised:
                self.coverage.record_evidence_update(**args, **expectations)
        self.assertTrue(injected["done"])
        self.assertIn("stale", str(raised.exception))
        self.assertIn("hypothesis_version", str(raised.exception))
        self.assertEqual(self._snapshot(), before)

    def test_stale_attempts_are_refused_inside_the_write(self) -> None:
        hypothesis = self._concluded_hypothesis()
        args = self._write_args(hypothesis)
        expectations = self._expectations(hypothesis)
        before = self._snapshot()
        plan = next(
            item
            for item in self.store.list_test_plans(self.engagement_id)
            if str(item["hypothesis_id"]) == str(hypothesis["hypothesis_id"])
        )
        self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-b",
            notes="Attempt opened after the consume decision.",
        )
        with self.assertRaises(ValueError) as raised:
            self.coverage.record_evidence_update(**args, **expectations)
        message = str(raised.exception)
        self.assertIn("stale", message)
        self.assertIn("attempt_ids", message)
        self.assertEqual(getattr(raised.exception, "mismatched_fields"), ["attempt_ids"])
        self.assertEqual(self._snapshot(), before)

    def test_stale_fingerprint_is_refused_inside_the_write(self) -> None:
        hypothesis = self._concluded_hypothesis()
        args = self._write_args(hypothesis)
        expectations = self._expectations(hypothesis)
        before = self._snapshot()
        # Claim-only change: version and attempt set stay identical, so the
        # refusal is attributable to the fingerprint alone.
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET claim = ? WHERE hypothesis_id = ?",
                (
                    "A claim that appeared inside the write window",
                    str(hypothesis["hypothesis_id"]),
                ),
            )
        with self.assertRaises(ValueError) as raised:
            self.coverage.record_evidence_update(**args, **expectations)
        message = str(raised.exception)
        self.assertIn("stale", message)
        self.assertIn("claim_fingerprint", message)
        self.assertEqual(getattr(raised.exception, "mismatched_fields"), ["claim_fingerprint"])
        self.assertEqual(self._snapshot(), before)

    def test_all_expected_none_is_unchanged(self) -> None:
        hypothesis = self._concluded_hypothesis()
        args = self._write_args(hypothesis)
        result = self.coverage.record_evidence_update(**args)
        self.assertTrue(result["applied"])
        self.assertEqual(result["version"], self._vector()["version"])
        self.assertEqual(
            set(result),
            {
                "subclass_id",
                "capability",
                "previous",
                "target",
                "applied",
                "transition_allowed",
                "version",
                "evidence_ids",
            },
        )

    def test_refusal_writes_nothing(self) -> None:
        hypothesis = self._concluded_hypothesis()
        args = self._write_args(hypothesis)
        before = self._snapshot()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET version = version + 1, claim = ? "
                "WHERE hypothesis_id = ?",
                ("A revised claim inside the write window", hypothesis_id),
            )
        plan = next(
            item
            for item in self.store.list_test_plans(self.engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        )
        self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-b",
            notes="Attempt opened after the consume decision.",
        )
        with self.assertRaises(ValueError):
            self.coverage.record_evidence_update(**args, **self._expectations(hypothesis))
        after = self._snapshot()
        self.assertEqual(after, before)
        self.assertEqual(
            after["vector"][CAPABILITY], before["vector"][CAPABILITY]
        )
        self.assertEqual(after["version"], before["version"])
        self.assertEqual(after["history"], before["history"])
        self.assertEqual(after["links"], before["links"])

    def test_coverage_evidence_passes_the_expectations(self) -> None:
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        service = self.system["coverage_evidence"]

        valid = service.record_conclusion(hypothesis_id, actor="atomic-consume")
        self.assertTrue(valid["recorded"], valid)
        self.assertEqual(
            self._vector()["vector"][CAPABILITY], "MOCK_TESTED"
        )

        # A second hypothesis for the stale half, so the successful consume above
        # does not itself advance the capability the refusal must leave alone.
        stale_hypothesis = self._concluded_hypothesis_second()
        stale_id = str(stale_hypothesis["hypothesis_id"])
        before = self._snapshot()
        original = service.coverage.record_evidence_update

        def mutate_then_write(*args, **kwargs):
            with self.store._connect(immediate=True) as connection:
                connection.execute(
                    "UPDATE hypotheses SET claim = ? WHERE hypothesis_id = ?",
                    ("A claim revised after the pre-write re-check", stale_id),
                )
            return original(*args, **kwargs)

        from unittest.mock import patch

        with patch.object(
            service.coverage, "record_evidence_update", side_effect=mutate_then_write
        ):
            stale = service.record_conclusion(stale_id, actor="atomic-consume")
        self.assertFalse(stale["recorded"], stale)
        self.assertEqual(stale["reason"], "verification_became_stale")
        self.assertIn("claim_fingerprint", stale["mismatched_fields"])
        self.assertEqual(self._snapshot()["version"], before["version"])
        self.assertEqual(self._snapshot()["vector"], before["vector"])

    def _concluded_hypothesis_second(self) -> dict:
        """A second concluded hypothesis on a different feature investigation."""
        scope = synthetic_class_claim_scope(
            feature_name=str(self.feature["name"]), class_key=CLASS_KEY
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Atomic consume fixture two",
            claim=(
                f"GET /synthetic/html-injection must enforce the approved control "
                f"for the synthetic {CLASS_KEY} fixture, second fixture."
            ),
            mode="EVIDENCE",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Atomic consume fixture two.",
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
            baseline_session_id=str(
                self._session("account-a", "tenant-a")["session_id"]
            ),
            alternate_session_id=str(
                self._session("account-b", "tenant-b")["session_id"]
            ),
        )
        self.assertIsNotNone(probe, "the synthetic class fixture must execute")
        verification = self.system["verification"].verify_claim_evidence(
            str(probe["finding_id"]),
            scope=scope,
            evidence_ids=[str(item) for item in probe["evidence_ids"]],
            rationale="Atomic consume finding verification two.",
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


if __name__ == "__main__":
    unittest.main()
