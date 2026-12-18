"""Class acceptance matrix artifact and honesty tests."""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from research_core.taxonomy import CLASSES
from research_core.vulnerability_coverage import OPERATIONAL_STATES, build_universe
from scripts.generate_class_acceptance_matrix import build_acceptance_matrix

ROOT = Path(__file__).resolve().parents[1]


class ClassAcceptanceMatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.document = build_acceptance_matrix()
        cls.universe = build_universe()

    def test_covers_all_canonical_classes_and_candidates(self) -> None:
        self.assertEqual(len(self.document["canonical_classes"]), len(CLASSES))
        self.assertEqual(
            {item["class_id"] for item in self.document["canonical_classes"]},
            {entry[0] for entry in CLASSES},
        )
        candidates = [e for e in self.universe["entries"] if not e["canonical"]]
        self.assertEqual(len(self.document["candidates"]), len(candidates))
        self.assertEqual(
            self.document["accepted_with_restrictions_count"]
            + self.document["not_accepted_canonical_count"],
            len(CLASSES),
        )

    def test_only_operational_classes_are_accepted(self) -> None:
        by_id = {
            entry["universe_id"]: entry
            for entry in self.universe["entries"]
            if entry["canonical"]
        }
        for item in self.document["canonical_classes"]:
            with self.subTest(class_id=item["class_id"]):
                operational = by_id[item["class_id"]]["support_state"] in OPERATIONAL_STATES
                accepted = item["acceptance_status"].startswith("ACCEPTED")
                self.assertEqual(operational, accepted)
                if operational:
                    self.assertTrue(item["implementation_paths"])
                    self.assertTrue(item["test_evidence"])
                    self.assertTrue(item["practical_benchmark_scenario"])
                    self.assertTrue(item["negative_controls"])
                else:
                    self.assertTrue(str(item["known_limitations_or_gap"]).strip())

    def test_every_candidate_has_explicit_disposition(self) -> None:
        for item in self.document["candidates"]:
            with self.subTest(candidate=item["universe_id"]):
                self.assertEqual(item["acceptance_status"], "CANDIDATE_DISPOSITION_RECORDED")
                self.assertTrue(str(item["disposition"]).strip())
                self.assertTrue(str(item["known_gap"]).strip())
                self.assertTrue(str(item["acceptance_criteria"]).strip())

    def test_checked_in_artifact_matches_generator(self) -> None:
        path = ROOT / "reports" / "zetsu-class-acceptance-matrix.json"
        self.assertTrue(path.is_file())
        committed = json.loads(path.read_text(encoding="utf-8"))
        expected = json.loads(json.dumps(self.document))
        self.assertEqual(committed, expected)


if __name__ == "__main__":
    unittest.main()
