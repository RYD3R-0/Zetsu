"""Deep verification must consult a supplied secure-control record.

A synthetic class-fixture run records three exchanges: baseline,
alternate-account, and a third ``secure-control`` pass that proves the fixture
control actually blocks. ``VerificationEngine.verify_with_evidence`` used to
scan only the first two, so a "deep" verification could call a run VERIFIED
without ever checking that the control blocked. These tests pin the guard:

1. the control is reported and a blocking control keeps VERIFIED reachable,
2. a present-but-non-blocking control blocks VERIFIED,
3. omitting the control leaves non-fixture/pre-existing behaviour unchanged,
4. ``verify_claim_evidence`` reports the control dimensions explicitly.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.claim_integrity import synthetic_class_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class VerificationControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "verification-control",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="verification control"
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
            name="Verification Control Program",
            platform="local-fixture",
            source_reference="verification control",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        self.assertEqual(result["classes_completed"], 1)
        self.finding = self.store.list_findings(self.engagement.engagement_id)[0]
        attempt = self.store.list_test_attempts(self.engagement.engagement_id)[0]
        self.evidence_ids = [
            str(item) for item in json.loads(str(attempt["evidence_ids_json"]))
        ]
        self.assertEqual(len(self.evidence_ids), 3)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_deep_verification_requires_blocking_control(self) -> None:
        deep = self.system["verification"].verify_with_evidence(
            str(self.finding["finding_id"]),
            evidence_ids=self.evidence_ids,
            rationale="Deep verification with a blocking secure control.",
        )
        self.assertTrue(deep["checks"]["control_present"])
        self.assertTrue(deep["checks"]["control_blocks"])
        self.assertEqual(deep["outcome"], "VERIFIED")

    def test_deep_verification_refuses_non_blocking_control(self) -> None:
        control_id = self.evidence_ids[-1]
        original_read = self.system["evidence"].read_verified

        def read_with_broken_control(evidence_id, **kwargs):
            raw = original_read(evidence_id, **kwargs)
            if str(evidence_id) != control_id:
                return raw
            payload = json.loads(raw)
            body = json.loads(str(payload["response"]["body"]))
            body["blocked"] = False
            body["vulnerable"] = True
            payload["response"]["body"] = json.dumps(body, sort_keys=True)
            return json.dumps(payload).encode("utf-8")

        with mock.patch.object(
            self.system["evidence"],
            "read_verified",
            side_effect=read_with_broken_control,
        ):
            deep = self.system["verification"].verify_with_evidence(
                str(self.finding["finding_id"]),
                evidence_ids=self.evidence_ids,
                rationale="Deep verification with a non-blocking control.",
            )
        self.assertTrue(deep["checks"]["control_present"])
        self.assertFalse(deep["checks"]["control_blocks"])
        self.assertNotEqual(deep["outcome"], "VERIFIED")

    def test_deep_verification_with_no_control_is_unchanged(self) -> None:
        deep = self.system["verification"].verify_with_evidence(
            str(self.finding["finding_id"]),
            evidence_ids=self.evidence_ids[:2],
            rationale="Deep verification without a secure-control record.",
        )
        # The exact pre-existing check set and values still hold; the only new
        # signals are the control keys, which report absence.
        self.assertFalse(deep["checks"]["control_present"])
        self.assertFalse(deep["checks"]["control_blocks"])
        self.assertTrue(deep["checks"]["baseline_present"])
        self.assertTrue(deep["checks"]["alternate_present"])
        self.assertTrue(deep["checks"]["accounts_distinct"])
        self.assertTrue(deep["checks"]["baseline_status_ok"])
        self.assertTrue(deep["checks"]["alternate_status_ok"])
        self.assertTrue(deep["checks"]["baseline_boundary_ok"])
        self.assertTrue(deep["checks"]["alternate_boundary_failure"])
        self.assertTrue(deep["checks"]["owner_mismatch"])
        self.assertTrue(deep["checks"]["deterministic_fixture"])
        self.assertEqual(deep["outcome"], "VERIFIED")

    def test_claim_evidence_reports_control_state(self) -> None:
        scope = synthetic_class_claim_scope(
            feature_name="Synthetic class fixtures", class_key="sql_injection"
        )
        full = self.system["verification"].verify_claim_evidence(
            str(self.finding["finding_id"]),
            scope=scope,
            evidence_ids=self.evidence_ids,
            rationale="Claim verification with the secure-control record.",
        )
        self.assertIs(full["checks"]["control_required"], True)
        self.assertTrue(full["checks"]["control_present"])
        self.assertTrue(full["checks"]["control_blocks"])
        self.assertTrue(full["checks"]["claim_positive_conditions"])

        partial = self.system["verification"].verify_claim_evidence(
            str(self.finding["finding_id"]),
            scope=scope,
            evidence_ids=self.evidence_ids[:2],
            rationale="Claim verification without the secure-control record.",
        )
        self.assertFalse(partial["checks"]["control_present"])
        self.assertFalse(partial["checks"]["control_blocks"])
        self.assertFalse(partial["checks"]["claim_positive_conditions"])


if __name__ == "__main__":
    unittest.main()
