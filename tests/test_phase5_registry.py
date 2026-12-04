"""Phase 5 WP-02 architecture requirement registry tests."""
from __future__ import annotations

import copy
import json
import unittest
from pathlib import Path

from research_core.architecture_registry import (
    REGISTRY_FILE,
    build_registry,
    validate_registry,
)

ROOT = Path(__file__).resolve().parents[1]


class ArchitectureRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.registry = build_registry(ROOT)

    def test_registry_is_valid_and_reconciles_base_counts(self) -> None:
        issues = validate_registry(self.registry, ROOT)
        self.assertEqual(issues, [])
        reconciliation = self.registry["id_reconciliation"]
        self.assertEqual(reconciliation["matrix_architecture_ids"], 254)
        self.assertEqual(reconciliation["matrix_implementation_adrs"], 9)
        self.assertEqual(reconciliation["matrix_total_rows"], 263)
        self.assertGreater(
            reconciliation["registry_entry_total"],
            reconciliation["matrix_total_rows"],
        )
        kinds = {
            item["kind"] for item in self.registry["entries"]
        }
        self.assertIn("architecture_requirement", kinds)
        self.assertIn("atomic_subrequirement", kinds)
        self.assertIn("supplemental_atomic_requirement", kinds)
        self.assertIn("implementation_adr", kinds)

    def test_committed_registry_matches_generator(self) -> None:
        path = ROOT / REGISTRY_FILE
        self.assertTrue(path.exists(), REGISTRY_FILE)
        committed = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(
            committed["entries"], self.registry["entries"]
        )
        self.assertEqual(committed["counts"], self.registry["counts"])

    def test_every_matrix_requirement_and_adr_is_represented(self) -> None:
        ids = {str(item["id"]) for item in self.registry["entries"]}
        matrix = {}
        for line in (ROOT / "docs/architecture/feature-implementation-matrix.md").read_text(
            encoding="utf-8"
        ).splitlines():
            if line.startswith("|"):
                cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
                if cells and cells[0] and cells[0][0].isalpha() and "-" not in cells[0][:3]:
                    if cells[0].startswith(("ADR-", "ID")):
                        continue
                    if len(cells[0]) <= 8 and cells[0][-2:].isdigit():
                        matrix[cells[0]] = True
        self.assertEqual(len(matrix), 254)
        self.assertEqual(set(matrix) - ids, set())
        for adr in [f"ADR-{number:03d}" for number in range(1, 15)]:
            self.assertIn(adr, ids)

    def test_deferred_researcher_decisions_stay_distinct_from_gaps(self) -> None:
        entries = {item["id"]: item for item in self.registry["entries"]}
        self.assertEqual(
            entries["RWA09"]["governance_status"], "DEFERRED_BY_RESEARCHER"
        )
        deferred = self.registry["deferred_researcher_decisions"]
        for identifier in ("DDR-02", "DDR-03", "DDR-05", "DDR-07"):
            self.assertIn(identifier, deferred)
        blocked = entries["D06"]
        self.assertEqual(blocked["runtime_status"], "BLOCKED")
        self.assertEqual(blocked["governance_status"], "APPROVED")
        self.assertIn("refuses instead of fabricating", blocked["behavior"])
        # RA21 is no longer blocked: the shared catalog and its local executors
        # exist, while the external MCP tool remains structurally disabled.
        shared_tools = entries["RA21"]
        self.assertEqual(shared_tools["runtime_status"], "LOCAL_REAL_IMPLEMENTATION")
        self.assertEqual(shared_tools["implementation_completeness"], "PARTIAL")
        self.assertEqual(shared_tools["governance_status"], "APPROVED")
        # The "MCP remains disabled" child is narrower than its parent.
        self.assertEqual(entries["RA21.03"]["runtime_status"], "DISABLED")

    def test_validator_rejects_duplicate_and_unreplaced_superseded_entries(self) -> None:
        broken = copy.deepcopy(self.registry)
        broken["entries"].append(copy.deepcopy(broken["entries"][0]))
        issues = validate_registry(broken, ROOT)
        self.assertTrue(any("Duplicate registry ID" in issue for issue in issues))

        broken = copy.deepcopy(self.registry)
        broken["entries"][0]["implementation_completeness"] = "SUPERSEDED"
        broken["entries"][0]["replacement_id"] = None
        issues = validate_registry(broken, ROOT)
        self.assertTrue(
            any("superseded entry lacks a replacement ID" in issue for issue in issues)
        )

    def test_supplemental_atomic_categories_are_present(self) -> None:
        ids = {str(item["id"]) for item in self.registry["entries"]}
        for required in (
            "RA11.05",
            "RA11.07",
            "RA12.03",
            "D02.02",
            "D02.04",
            "EE01.04",
            "ADP-01",
            "ADP-04",
            "ADP-06",
            "ADP-10",
            "ADP-13",
            "CLS-INJ",
            "CLS-XSS",
            "CLS-SSRF",
            "CLS-XXE",
            "CLS-DESER",
            "MOCK-01",
            "MOCK-02",
        ):
            self.assertIn(required, ids)


if __name__ == "__main__":
    unittest.main()
