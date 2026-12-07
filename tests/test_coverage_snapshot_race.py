"""Attempt-row snapshot compare-and-consume tests for coverage updates.

``CoverageRegistry.record_evidence_update`` accepts an optional canonical
attempt-row snapshot in addition to the hypothesis version, claim fingerprint,
and attempt-id set. The snapshot is re-read and compared on the same connection
inside the writer's own ``BEGIN IMMEDIATE`` transaction, so an in-place rewrite
of an existing attempt (same ``test_attempt_id``, changed ``result`` or
Evidence) is refused even though neither the id set nor the hypothesis version
moved.

The load-bearing case is ``test_in_place_attempt_rewrite_is_refused``: the
hypothesis version and attempt ids are unchanged and still match, so a refusal
can only come from the snapshot comparison.
"""
from __future__ import annotations

import json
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
from research_core.research_store import _attempt_snapshot, _claim_fingerprint
from research_core.store import Store


CLASS_KEY = "html_injection"
SUBCLASS_ID = "INJ-09"
CAPABILITY = "positive_verification_supported"
NOTES_SECRET = "attempt-note-secret-7f3c2d"


class CoverageSnapshotRaceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "snapshot-race",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="snapshot race",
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
            name="Snapshot Race Program",
            platform="local-fixture",
            source_reference="snapshot race",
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

    def _concluded_hypothesis(self, *, notes: str = "") -> dict:
        """Drive one synthetic class claim to a real verified conclusion."""
        scope = synthetic_class_claim_scope(
            feature_name=str(self.feature["name"]), class_key=CLASS_KEY
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Snapshot race fixture",
            claim=(
                f"GET /synthetic/html-injection must enforce the approved control "
                f"for the synthetic {CLASS_KEY} fixture."
            ),
            mode="EVIDENCE",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Snapshot race fixture.",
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
            notes=notes,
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
            rationale="Snapshot race finding verification.",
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

    def _attempts(self, hypothesis_id: str) -> list[dict]:
        return [
            item
            for item in self.store.list_test_attempts(self.engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]

    def _reviewed_snapshot(self, hypothesis_id: str) -> str:
        """The canonical snapshot a consumer would capture for this review."""
        return _attempt_snapshot(self._attempts(hypothesis_id))

    def _write_args(self, hypothesis: dict) -> dict:
        """The exact arguments a consumer would derive from the reviewed state."""
        hypothesis_id = str(hypothesis["hypothesis_id"])
        verification = self.store.latest_conclusion_verification(hypothesis_id)
        self.assertIsNotNone(verification)
        attempts = self._attempts(hypothesis_id)
        evidence_ids: list[str] = []
        evidence_hashes: dict[str, str] = {}
        for attempt in attempts:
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
            "test_reference": "snapshot-race-fixture",
            "result": "CONFIRMED",
            "target_status": "MOCK_TESTED",
            "rationale": "Snapshot race fixture rationale.",
            "updated_by": "snapshot-race",
        }

    def _expectations(
        self, hypothesis: dict, *, include_snapshot: bool = True
    ) -> dict:
        hypothesis_id = str(hypothesis["hypothesis_id"])
        expectations = {
            "expected_hypothesis_version": int(hypothesis["version"]),
            "expected_claim_fingerprint": _claim_fingerprint(
                str(hypothesis["claim"]),
                str(hypothesis.get("claim_scope_json") or "{}"),
            ),
            "expected_attempt_ids": sorted(
                str(item["test_attempt_id"])
                for item in self._attempts(hypothesis_id)
            ),
        }
        if include_snapshot:
            expectations["expected_attempt_snapshot"] = self._reviewed_snapshot(
                hypothesis_id
            )
        return expectations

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

    def _rewrite_attempt_in_place(self, attempt_id: str, *, result: str) -> None:
        """Rewrite an existing attempt row, keeping its id and Evidence set."""
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE test_attempts SET result = ? WHERE test_attempt_id = ?",
                (result, attempt_id),
            )

    # -- tests ------------------------------------------------------------

    def test_in_place_attempt_rewrite_is_refused(self) -> None:
        """Load-bearing: ids and version are unchanged, so only the snapshot sees it."""
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        args = self._write_args(hypothesis)
        expectations = self._expectations(hypothesis)
        attempt = self._attempts(hypothesis_id)[0]
        # Sanity: the reviewed state has already-identical id set and version.
        self.assertEqual(
            expectations["expected_attempt_ids"],
            [str(attempt["test_attempt_id"])],
        )
        before = self._snapshot()
        self._rewrite_attempt_in_place(
            str(attempt["test_attempt_id"]), result="INVALID_TEST"
        )
        # The id set and hypothesis version are still exactly what was reviewed.
        self.assertEqual(
            sorted(
                str(item["test_attempt_id"])
                for item in self._attempts(hypothesis_id)
            ),
            expectations["expected_attempt_ids"],
        )
        self.assertEqual(
            int(self.store.get_hypothesis(hypothesis_id)["version"]),
            expectations["expected_hypothesis_version"],
        )
        with self.assertRaises(ValueError) as raised:
            self.coverage.record_evidence_update(**args, **expectations)
        message = str(raised.exception)
        self.assertIn("stale", message)
        self.assertIn("attempt_snapshot", message)
        self.assertIn("attempt_snapshot", getattr(raised.exception, "mismatched_fields"))
        self.assertEqual(
            getattr(raised.exception, "mismatched_fields"), ["attempt_snapshot"]
        )
        self.assertEqual(self._snapshot(), before)

    def test_matching_snapshot_is_accepted(self) -> None:
        hypothesis = self._concluded_hypothesis()
        expectations = self._expectations(hypothesis)
        self.assertIsInstance(expectations["expected_attempt_snapshot"], str)
        result = self.coverage.record_evidence_update(
            **self._write_args(hypothesis), **expectations
        )
        self.assertTrue(result["applied"])
        self.assertEqual(result["previous"], "IMPLEMENTED_UNTESTED")
        self.assertEqual(result["target"], "MOCK_TESTED")
        self.assertEqual(
            self._vector()["vector"][CAPABILITY], "MOCK_TESTED"
        )

    def test_none_snapshot_is_backward_compatible(self) -> None:
        hypothesis = self._concluded_hypothesis()
        # Omitting the snapshot must behave exactly like the pre-snapshot API:
        # the other guards still apply, the snapshot guard is simply absent.
        expectations = self._expectations(hypothesis, include_snapshot=False)
        self.assertNotIn("expected_attempt_snapshot", expectations)
        result = self.coverage.record_evidence_update(
            **self._write_args(hypothesis), **expectations
        )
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
        # And the explicit ``None`` default is accepted too.
        self.assertIn("expected_attempt_snapshot", self.coverage.record_evidence_update.__kwdefaults__)
        self.assertIsNone(
            self.coverage.record_evidence_update.__kwdefaults__[
                "expected_attempt_snapshot"
            ]
        )

    def test_adding_a_new_attempt_still_fails_on_ids(self) -> None:
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        plan = next(
            item
            for item in self.store.list_test_plans(self.engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        )
        expectations = self._expectations(hypothesis)
        self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-b",
            notes="Attempt opened after the consume decision.",
        )
        with self.assertRaises(ValueError) as raised:
            self.coverage.record_evidence_update(
                **self._write_args(hypothesis), **expectations
            )
        message = str(raised.exception)
        self.assertIn("stale", message)
        self.assertIn("attempt_ids", message)
        self.assertIn("attempt_ids", getattr(raised.exception, "mismatched_fields"))
        # The snapshot also sees the added row; failing on ids alone is enough.
        self.assertIn("attempt_snapshot", getattr(raised.exception, "mismatched_fields"))

    def test_refusal_writes_nothing(self) -> None:
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        args = self._write_args(hypothesis)
        expectations = self._expectations(hypothesis)
        attempt = self._attempts(hypothesis_id)[0]
        before = self._snapshot()
        self._rewrite_attempt_in_place(
            str(attempt["test_attempt_id"]), result="EXECUTION_ERROR"
        )
        with self.assertRaises(ValueError):
            self.coverage.record_evidence_update(**args, **expectations)
        after = self._snapshot()
        self.assertEqual(after["version"], before["version"])
        self.assertEqual(
            after["vector"][CAPABILITY], before["vector"][CAPABILITY]
        )
        self.assertEqual(after["vector"], before["vector"])
        self.assertEqual(after["history"], before["history"])
        self.assertEqual(after["links"], before["links"])

    def test_snapshot_does_not_leak_attempt_notes(self) -> None:
        hypothesis = self._concluded_hypothesis(notes=NOTES_SECRET)
        hypothesis_id = str(hypothesis["hypothesis_id"])
        args = self._write_args(hypothesis)
        expectations = self._expectations(hypothesis)
        # The reviewed snapshot itself legitimately contains the note; only the
        # refusal message must omit it.
        self.assertIn(NOTES_SECRET, expectations["expected_attempt_snapshot"])
        attempt = self._attempts(hypothesis_id)[0]
        self._rewrite_attempt_in_place(
            str(attempt["test_attempt_id"]), result="INVALID_TEST"
        )
        with self.assertRaises(ValueError) as raised:
            self.coverage.record_evidence_update(**args, **expectations)
        message = str(raised.exception)
        self.assertIn("attempt_snapshot", message)
        self.assertIn(str(attempt["test_attempt_id"]), message)
        self.assertNotIn(NOTES_SECRET, message)

    def test_consumer_refuses_in_place_rewrite_in_the_write_window(self) -> None:
        """The real consumer path: mutate after its re-check, before the write."""
        hypothesis = self._concluded_hypothesis()
        hypothesis_id = str(hypothesis["hypothesis_id"])
        attempt = self._attempts(hypothesis_id)[0]
        service = self.system["coverage_evidence"]
        before = self._snapshot()
        original = service.coverage.record_evidence_update
        injected = {"done": False}

        def rewrite_then_write(*args, **kwargs):
            # Runs after the consumer's own pre-write re-check, so only the
            # in-transaction snapshot comparison can see this change.
            if not injected["done"]:
                injected["done"] = True
                self.assertEqual(
                    kwargs["expected_attempt_ids"],
                    [str(attempt["test_attempt_id"])],
                )
                self._rewrite_attempt_in_place(
                    str(attempt["test_attempt_id"]), result="INVALID_TEST"
                )
            return original(*args, **kwargs)

        from unittest.mock import patch

        with patch.object(
            service.coverage, "record_evidence_update", side_effect=rewrite_then_write
        ):
            stale = service.record_conclusion(
                hypothesis_id, actor="snapshot-race"
            )
        self.assertTrue(injected["done"])
        self.assertFalse(stale["recorded"], stale)
        self.assertEqual(stale["reason"], "verification_became_stale")
        self.assertIn("attempt_snapshot", stale["mismatched_fields"])
        self.assertEqual(self._snapshot(), before)


if __name__ == "__main__":
    unittest.main()
