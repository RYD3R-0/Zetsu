"""Technique knowledge CLI command tests.

These tests exercise the registered ``techniques`` command group end to end:
they build a real Store and mock system, run DEEP recon to populate Feature and
Evidence records, then invoke the CLI and assert the printed JSON contract. No
test contacts a network or asserts a finding; every command reports authored
knowledge only.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class TechniqueCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "technique-cli",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="technique-cli synthetic fixture",
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "REST tenant administration"
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run(self, argv: list[str]) -> tuple[int, str]:
        output = StringIO()
        with redirect_stdout(output):
            code = main([*argv, "--data-dir", str(self.root)])
        return code, output.getvalue()

    def test_coverage_reports_taxonomy_totals_and_honesty_note(self) -> None:
        code, output = self._run(["techniques", "coverage"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertIn("total_classes", payload)
        self.assertIn("note", payload)
        self.assertGreater(payload["total_classes"], 0)
        self.assertIn("not verified findings", payload["note"])

    def test_list_approved_only_returns_empty_honest_envelope(self) -> None:
        code, output = self._run(["techniques", "list", "--approved-only"])
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(set(payload), {"count", "techniques", "diagnostics"})
        # A broken registry also yields zero cards, so the envelope carries
        # diagnostics to distinguish "nothing approved" from "nothing readable".
        self.assertIs(payload["diagnostics"]["registry_ok"], True)
        self.assertEqual(payload["count"], len(payload["techniques"]))
        # Seeded Playbooks are drafts; approval must never be implied.
        self.assertEqual(payload["count"], 0)

    def test_list_filter_by_class_id_is_exact(self) -> None:
        code, output = self._run(
            ["techniques", "list", "--class-id", "AZ-01"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["count"], len(payload["techniques"]))
        self.assertGreater(payload["count"], 0)
        self.assertEqual(
            {item["class_id"] for item in payload["techniques"]}, {"AZ-01"}
        )

    def test_for_feature_ranks_authorization_candidates(self) -> None:
        code, output = self._run(
            [
                "techniques",
                "for-feature",
                self.engagement.engagement_id,
                str(self.feature["feature_id"]),
            ]
        )
        self.assertEqual(code, 0)
        payload = json.loads(output)
        self.assertEqual(payload["feature_name"], "REST tenant administration")
        self.assertGreaterEqual(payload["summary"]["candidates"], 1)
        self.assertGreaterEqual(len(payload["candidates"]), 1)
        self.assertTrue(
            any(
                candidate["class_id"].startswith("AZ-")
                for candidate in payload["candidates"]
            )
        )
        self.assertEqual(payload["observed"]["feature_name"], payload["feature_name"])

    def test_for_feature_rejects_mismatched_engagement(self) -> None:
        other = self.store.create_engagement(
            "technique-cli-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test",
                    source_reference="technique-cli synthetic fixture",
                )
            ],
        )
        # The CLI now reports an expected refusal as a structured error with a
        # non-zero status rather than letting the exception escape. Asserting the
        # exception would pin the old contract, where an operator saw a traceback.
        code, output = self._run(
            [
                "techniques",
                "for-feature",
                other.engagement_id,
                str(self.feature["feature_id"]),
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("does not belong", output)

    def test_for_feature_rejects_missing_feature(self) -> None:
        code, output = self._run(
            [
                "techniques",
                "for-feature",
                self.engagement.engagement_id,
                "00000000-0000-4000-8000-000000000000",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("does not exist", output)


if __name__ == "__main__":
    unittest.main()
