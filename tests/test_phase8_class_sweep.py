"""Phase 8 class-coverage sweep tests.

Subclass-level coverage only means something if each representable subclass is
actually driven through the authoritative path. These tests exercise the sweep
end-to-end, prove it fails closed outside an active Engagement, prove it is
idempotent, and prove it does not create a report per class.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.class_mock import CLASS_FIXTURES
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class ClassCoverageSweepTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase8-sweep",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase8 sweep"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 8 Sweep Program",
            platform="local-fixture",
            source_reference="phase8",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_sweep_drives_every_fixture_to_verified_coverage(self) -> None:
        before = {
            item["subclass_id"]: item["vector"]["positive_verification_supported"]
            for item in self.system["coverage"].list_vectors()
        }
        result = self.system["class_coverage"].run(self.engagement.engagement_id)
        self.assertEqual(result["classes_requested"], len(CLASS_FIXTURES))
        self.assertEqual(result["classes_not_completed"], 0)
        self.assertEqual(
            result["classes_completed"], len(CLASS_FIXTURES)
        )
        for item in result["results"]:
            fixture = CLASS_FIXTURES[item["class_key"]]
            self.assertEqual(item["subclass_id"], fixture.subclass_id)
            self.assertEqual(item["status"], "SUPPORTED", item["class_key"])
            self.assertEqual(item["conclusion"], "CONFIRMED", item["class_key"])
            self.assertTrue(item["engagement_conclusion_recorded"], item["class_key"])
        after = {
            item["subclass_id"]: item["vector"]["positive_verification_supported"]
            for item in self.system["coverage"].list_vectors()
        }
        advanced = {
            key for key in after if before[key] != after[key]
        }
        self.assertEqual(
            advanced, {fixture.subclass_id for fixture in CLASS_FIXTURES.values()}
        )
        # A single verified run may advance a capability by one evidence-backed
        # step, never by a leap: an untested capability becomes MOCK_TESTED, and
        # an already mock-tested one becomes INTEGRATION_TESTED.
        for subclass_id in advanced:
            self.assertIn(after[subclass_id], {"MOCK_TESTED", "INTEGRATION_TESTED"})
            if before[subclass_id] == "IMPLEMENTED_UNTESTED":
                self.assertEqual(after[subclass_id], "MOCK_TESTED")

    def test_sweep_records_findings_but_no_reports(self) -> None:
        self.system["class_coverage"].run(self.engagement.engagement_id)
        findings = self.store.list_findings(self.engagement.engagement_id)
        self.assertEqual(len(findings), len(CLASS_FIXTURES))
        # A coverage sweep is not a reporting pass: drafting a report per class
        # would flood the researcher queue with duplicate drafts.
        self.assertEqual(
            self.store.list_reports(self.engagement.engagement_id), []
        )

    def test_sweep_is_idempotent_and_does_not_duplicate_attempts(self) -> None:
        first = self.system["class_coverage"].run(self.engagement.engagement_id)
        attempts_after_first = len(
            self.store.list_test_attempts(self.engagement.engagement_id)
        )
        second = self.system["class_coverage"].run(self.engagement.engagement_id)
        self.assertEqual(second["classes_completed"], len(CLASS_FIXTURES))
        self.assertTrue(
            all(item["status"] == "ALREADY_ATTEMPTED" for item in second["results"])
        )
        self.assertEqual(
            len(self.store.list_test_attempts(self.engagement.engagement_id)),
            attempts_after_first,
        )
        self.assertEqual(
            len(self.store.list_hypotheses(self.engagement.engagement_id)),
            len(first["results"]),
        )

    def test_sweep_subset_selection_is_honoured(self) -> None:
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        self.assertEqual(result["classes_requested"], 1)
        self.assertEqual(result["classes_completed"], 1)
        self.assertEqual(result["results"][0]["class_key"], "sql_injection")

    def test_sweep_reports_unknown_class_without_executing(self) -> None:
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["not_a_class"]
        )
        self.assertEqual(
            result["results"], [{"class_key": "not_a_class", "status": "UNKNOWN_CLASS_FIXTURE"}]
        )
        self.assertEqual(result["classes_completed"], 0)
        self.assertEqual(
            self.store.list_test_attempts(self.engagement.engagement_id), []
        )

    def test_sweep_reuses_only_a_fixture_scoped_hypothesis(self) -> None:
        # A claim string alone must never authorize reuse: a hypothesis with the
        # same wording but a different scope would execute under the wrong claim.
        fixture = CLASS_FIXTURES["sql_injection"]
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if str(item["name"]) == "Synthetic class fixtures"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        claim = (
            f"GET {fixture.path} must enforce the approved control for the "
            "synthetic sql_injection fixture."
        )
        decoy = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="decoy",
            claim=claim,
            mode="EVIDENCE",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="decoy scope",
            claim_scope={
                "vulnerability_class": "INJECTION",
                "dimensions": {"subclass_ids": ["INJ-01"]},
            },
        )
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        self.assertEqual(result["classes_completed"], 1)
        self.assertNotEqual(
            result["results"][0]["hypothesis_id"], str(decoy["hypothesis_id"])
        )
        self.assertEqual(
            [
                item
                for item in self.store.list_test_attempts(
                    self.engagement.engagement_id
                )
                if str(item["hypothesis_id"]) == str(decoy["hypothesis_id"])
            ],
            [],
        )

    def test_sweep_is_exposed_as_a_command(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "class-coverage",
                    self.engagement.engagement_id,
                    "--class-key",
                    "sql_injection",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["classes_requested"], 1)
        self.assertEqual(payload["classes_completed"], 1)

    def test_sweep_fails_closed_outside_an_active_engagement(self) -> None:
        self.store.await_researcher(
            self.engagement.engagement_id, reason="phase8 sweep wait"
        )
        before = len(self.store.list_test_attempts(self.engagement.engagement_id))
        with self.assertRaises(PermissionError):
            self.system["class_coverage"].run(self.engagement.engagement_id)
        # Nothing may be attempted while inactive: a policy denial recorded as
        # INCONCLUSIVE would misreport a policy block as a security result.
        self.assertEqual(
            len(self.store.list_test_attempts(self.engagement.engagement_id)), before
        )

    def test_sweep_denial_is_reported_as_json_not_a_traceback(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        self.store.await_researcher(
            self.engagement.engagement_id, reason="phase8 sweep wait"
        )
        before = len(self.store.list_test_attempts(self.engagement.engagement_id))
        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "class-coverage",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 1)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["status"], "DENIED")
        self.assertFalse(payload["sweep_executed"])
        self.assertIn("AWAITING_RESEARCHER", payload["reason"])
        # A denied sweep must not create or consume attempts.
        self.assertEqual(
            len(self.store.list_test_attempts(self.engagement.engagement_id)), before
        )

    def test_sweep_requires_the_class_fixture_feature(self) -> None:
        fresh = tempfile.TemporaryDirectory()
        self.addCleanup(fresh.cleanup)
        root = Path(fresh.name)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "phase8-sweep-norecon",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase8 sweep"
                )
            ],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        system = build_mock_system(store, root)
        with self.assertRaises(ValueError):
            system["class_coverage"].run(engagement.engagement_id)


if __name__ == "__main__":
    unittest.main()