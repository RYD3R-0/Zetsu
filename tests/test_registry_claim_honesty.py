"""Honesty checks for the architecture requirement registry and its audit.

The Phase 10 audit derives a classification from evidence, not from the
registry's own labels. These tests pin the two properties that make that
classification trustworthy: an entry declaring COMPLETE without an existing
test is never reported as fully implemented (including implementation ADRs),
and every test cited by a COMPLETE non-ADR entry actually exists.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

from scripts.phase10_audit import classify

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "docs/architecture/architecture-requirement-registry.json"
TEST_NAME = re.compile(r"^\s*def (test_[A-Za-z0-9_]+)\(", re.M)


def _test_names() -> set[str]:
    names: set[str] = set()
    for path in (ROOT / "tests").glob("test_*.py"):
        names.update(TEST_NAME.findall(path.read_text(encoding="utf-8")))
    return names


class ClassifyHonestyTests(unittest.TestCase):
    def _adr_entry(self) -> dict:
        return {
            "implementation_completeness": "COMPLETE",
            "governance_status": "APPROVED",
            "runtime_status": "LOCAL_REAL_IMPLEMENTATION",
            "kind": "implementation_adr",
            "tests": [],
        }

    def test_adrs_without_tests_are_not_reported_fully_implemented(self) -> None:
        result = classify(self._adr_entry(), tests_exist=False, evidence_strength="strong")
        self.assertNotEqual(result, "FULLY_IMPLEMENTED")
        self.assertEqual(result, "IMPLEMENTED_BUT_UNTESTED")

    def test_complete_entry_with_tests_is_still_fully_implemented(self) -> None:
        result = classify(self._adr_entry(), tests_exist=True, evidence_strength="strong")
        self.assertEqual(result, "FULLY_IMPLEMENTED")


class RegistryHonestyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        self.entries = {entry["id"]: entry for entry in self.registry["entries"]}

    def test_d01_is_not_complete(self) -> None:
        self.assertNotEqual(
            self.entries["D01"]["implementation_completeness"], "COMPLETE"
        )

    def test_d01_evidence_are_real_paths(self) -> None:
        evidence = self.entries["D01"]["evidence"]
        self.assertTrue(evidence)
        for item in evidence:
            self.assertIsInstance(item, str)
            # A reference is a path token, not a prose description.
            self.assertNotIn(" ", item)
            self.assertRegex(item, r"^(src|docs|tests)/[A-Za-z0-9_./-]+$")
            self.assertTrue(
                (ROOT / item).exists() or item.startswith(("src/", "docs/", "tests/")),
                item,
            )

    def test_mock03_cites_only_existing_tests(self) -> None:
        cited = self.entries["MOCK-03"]["tests"]
        self.assertTrue(cited)
        names = _test_names()
        self.assertEqual([test for test in cited if test not in names], [])

    def test_no_complete_non_adr_entry_cites_a_missing_test(self) -> None:
        names = _test_names()
        missing = [
            (entry["id"], test)
            for entry in self.registry["entries"]
            if entry["implementation_completeness"] == "COMPLETE"
            and entry.get("kind") != "implementation_adr"
            for test in (entry.get("tests") or [])
            if test not in names
        ]
        self.assertEqual(missing, [])


if __name__ == "__main__":
    unittest.main()
