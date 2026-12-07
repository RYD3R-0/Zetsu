"""`remaining-work-analysis.md` must agree with the registry it describes.

The document's central claim is quantitative: N of the `PARTIAL` entries carry a
specific `remaining_work` string and the rest carry the shared placeholder. Those
numbers drifted twice during this session (308→305, 27→30) because they were
maintained by hand.

This test recomputes both figures from the registry and asserts the document's
statement matches. It reads the *numbers*, not the prose, so rewording the
document is fine; publishing a stale count is not.
"""
from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "docs/architecture/architecture-requirement-registry.json"
DOCUMENT = ROOT / "docs/architecture/remaining-work-analysis.md"
PLACEHOLDER = (
    "See the implementation matrix and Phase 5 report for the remaining "
    "subrequirements."
)


def _measured() -> tuple[int, int, int]:
    registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    partial = [
        entry
        for entry in registry["entries"]
        if entry.get("implementation_completeness") == "PARTIAL"
    ]
    placeholder = [e for e in partial if e.get("remaining_work") == PLACEHOLDER]
    specific = [e for e in partial if e.get("remaining_work") != PLACEHOLDER]
    return len(partial), len(placeholder), len(specific)


class RemainingWorkCountTests(unittest.TestCase):
    def setUp(self) -> None:
        self.document = DOCUMENT.read_text(encoding="utf-8")
        self.total, self.placeholder, self.specific = _measured()

    def test_no_partial_entry_carries_an_empty_remaining_work(self) -> None:
        """Every PARTIAL entry must say something, even if it is the placeholder."""
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
        empty = [
            entry["id"]
            for entry in registry["entries"]
            if entry.get("implementation_completeness") == "PARTIAL"
            and not str(entry.get("remaining_work") or "").strip()
        ]
        self.assertEqual(empty, [])

    def test_document_placeholder_count_matches_the_registry(self) -> None:
        match = re.search(r"\*\*(\d+) of (\d+)\*\* carry the same placeholder", self.document)
        self.assertIsNotNone(
            match, "the placeholder-count sentence is missing or reworded"
        )
        documented_placeholder = int(match.group(1))
        documented_total = int(match.group(2))
        self.assertEqual(
            documented_placeholder,
            self.placeholder,
            "documented placeholder count is stale",
        )
        self.assertEqual(
            documented_total, self.total, "documented PARTIAL total is stale"
        )

    def test_document_specific_count_matches_the_registry(self) -> None:
        match = re.search(r"\*\*(\d+)\*\* carry specific remaining work", self.document)
        self.assertIsNotNone(
            match, "the specific-count sentence is missing or reworded"
        )
        self.assertEqual(
            int(match.group(1)),
            self.specific,
            "documented specific-work count is stale",
        )

    def test_document_heading_and_arithmetic_agree(self) -> None:
        heading = re.search(r"^## The (\d+) specific items$", self.document, re.M)
        self.assertIsNotNone(heading, "the specific-items heading is missing")
        self.assertEqual(int(heading.group(1)), self.specific)

        totals = re.search(r"Totals: ([\d\s+]+) = (\d+)\.", self.document)
        self.assertIsNotNone(totals, "the totals line is missing")
        operands = [
            int(part) for part in re.findall(r"\d+", totals.group(1))
        ]
        self.assertEqual(sum(operands), self.specific)
        self.assertEqual(int(totals.group(2)), self.specific)

    def test_document_group_counts_sum_to_the_specific_total(self) -> None:
        groups = [
            int(value)
            for value in re.findall(r"^\*\*(\d+) ", self.document, re.M)
        ]
        self.assertTrue(groups, "no per-group counts were found")
        self.assertEqual(
            sum(groups),
            self.specific,
            "the per-group counts no longer add up to the specific total",
        )


if __name__ == "__main__":
    unittest.main()
