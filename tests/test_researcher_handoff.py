"""Tests for the AWAITING_RESEARCHER researcher handoff (RA40, STF02, OR04).

The handoff must be built from persisted state, must keep unresolved distinct
from disproven, must expose blockers and decisions, and must not invent
findings or claim coverage completeness.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class ResearcherHandoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "handoff",
            [ScopeRule.from_origin("https://app.example.test", source_reference="handoff")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.handoff = self.system["researcher_handoff"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_empty_engagement_handoff_is_honest(self) -> None:
        result = self.handoff.build(self.engagement_id)
        self.assertEqual(result["engagement"]["engagement_id"], self.engagement_id)
        self.assertEqual(result["counts"]["hypotheses"], 0)
        self.assertEqual(result["counts"]["findings"], 0)
        self.assertEqual(result["findings"]["unresolved_hypotheses"], [])
        # No work yet, so the only suggested step is to supply direction.
        self.assertEqual(
            result["suggested_next_steps"][0]["basis"], "no_open_opportunity"
        )

    def test_handoff_uses_persisted_recon_and_features(self) -> None:
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        result = self.handoff.build(self.engagement_id)
        self.assertGreater(result["counts"]["assets"], 0)
        self.assertGreater(result["counts"]["features"], 0)
        self.assertTrue(result["completed_work"]["recon"])
        self.assertTrue(result["completed_work"]["application_map"])

    def test_unresolved_is_not_reported_as_disproven(self) -> None:
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement_id)[0]
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        self.assertTrue(generated)
        result = self.handoff.build(self.engagement_id)
        unresolved_ids = {
            item["hypothesis_id"]
            for item in result["findings"]["unresolved_hypotheses"]
        }
        disproven_ids = {
            item["hypothesis_id"]
            for item in result["findings"]["disproven_hypotheses"]
        }
        self.assertTrue(unresolved_ids)
        self.assertFalse(unresolved_ids & disproven_ids)

    def test_handoff_is_serializable_and_has_no_raw_evidence_bytes(self) -> None:
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        result = self.handoff.build(self.engagement_id)
        encoded = json.dumps(result, sort_keys=True)
        self.assertIn("note", result)
        self.assertNotIn("raw_bytes", encoded)
        # Evidence references are metadata only.
        for reference in result["evidence"]["references"]:
            self.assertIn("sha256", reference)
            self.assertIn("evidence_id", reference)

    def test_handoff_cli_entry_point(self) -> None:
        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "handoff",
                    "researcher",
                    self.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["engagement"]["engagement_id"], self.engagement_id)
        self.assertIn("suggested_next_steps", payload)

    def test_manual_awaiting_does_not_claim_exhaustion(self) -> None:
        self.store.await_researcher(
            self.engagement_id,
            reason="researcher asked to pause here",
            stop_basis="RESEARCHER_REQUEST",
        )
        result = self.handoff.build(self.engagement_id)
        self.assertIn("by explicit request", result["stop_reason"])
        self.assertNotIn(
            "No further justified autonomous work remains",
            result["stop_reason"],
        )
        self.assertEqual(result["stop_evidence"]["basis"], "RESEARCHER_REQUEST")

    def test_unrecorded_basis_does_not_claim_exhaustion(self) -> None:
        # Calling without an explicit basis records the conservative default.
        # That must not be interpreted as proven exhaustion.
        self.store.await_researcher(
            self.engagement_id, reason="Mock-only orchestration pass completed"
        )
        result = self.handoff.build(self.engagement_id)
        self.assertNotIn(
            "No further justified autonomous work remains",
            result["stop_reason"],
        )
        self.assertEqual(
            result["stop_evidence"]["basis"], "EXPLICIT_TRANSITION"
        )

    def test_scheduler_exhaustion_is_attributed(self) -> None:
        self.store.await_researcher(
            self.engagement_id,
            reason="Mock-only orchestration pass completed; awaiting researcher direction.",
            stop_basis="SCHEDULER_EXHAUSTION",
        )
        result = self.handoff.build(self.engagement_id)
        self.assertIn("No further justified autonomous work remains", result["stop_reason"])
        self.assertEqual(
            result["stop_evidence"]["basis"], "SCHEDULER_EXHAUSTION"
        )

    def test_bounded_completion_is_not_exhaustion(self) -> None:
        self.store.await_researcher(
            self.engagement_id,
            reason="Bounded campaign finished",
            stop_basis="BOUNDED_COMPLETION",
        )
        result = self.handoff.build(self.engagement_id)
        self.assertIn("not proof", result["stop_reason"])
        self.assertEqual(
            result["stop_evidence"]["basis"], "BOUNDED_COMPLETION"
        )

    def test_reportable_label_without_verification_is_not_counted(self) -> None:
        """A bare status write must not produce a qualified finding.

        Two independent defences are asserted here, because the property matters
        more than the mechanism:

        1. Write time. The transition CANDIDATE -> REPORTABLE is refused, so the
           offending state is unreachable through the public API at all
           (finding qualification is a guarded lifecycle, architecture D11).
        2. Read time. Even if such a row existed, the handoff requires a
           VERIFIED verification record before counting a finding, so a label
           alone is never enough.
        """
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Label-only finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="fixture",
        )
        finding_id = str(finding["finding_id"])
        with self.assertRaises(ValueError):
            self.store.set_finding_qualification(finding_id, "REPORTABLE")
        self.assertEqual(
            str(self.store.get_finding(finding_id)["qualification"]),
            "CANDIDATE",
        )

        result = self.handoff.build(self.engagement_id)
        ids = {
            item["finding_id"]
            for item in result["findings"]["qualified_findings"]
        }
        self.assertNotIn(finding_id, ids)


    def test_legacy_reportable_row_without_verification_is_still_not_counted(
        self,
    ) -> None:
        """Defence in depth for pre-fix rows.

        The write-time guard makes CANDIDATE -> REPORTABLE unreachable through
        the API, but a local database written by the pre-fix code can still hold
        a REPORTABLE row with no verification. The handoff must not count it, so
        the read-time check is exercised here by writing that legacy state
        directly rather than through the guarded method.
        """
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Legacy label-only finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="fixture",
        )
        finding_id = str(finding["finding_id"])
        # Simulate the pre-fix state: the label exists, nothing verified it.
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE findings SET qualification = 'REPORTABLE' "
                "WHERE finding_id = ?",
                (finding_id,),
            )
        self.assertEqual(
            str(self.store.get_finding(finding_id)["qualification"]),
            "REPORTABLE",
        )
        result = self.handoff.build(self.engagement_id)
        ids = {
            item["finding_id"]
            for item in result["findings"]["qualified_findings"]
        }
        self.assertNotIn(
            finding_id,
            ids,
            "a legacy REPORTABLE row with no verification must not count",
        )


if __name__ == "__main__":
    unittest.main()
