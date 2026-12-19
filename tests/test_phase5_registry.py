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

    def test_validator_rejects_an_unsupported_availability_claim(self) -> None:
        """An INACTIVE/DEFERRED claim without its authority is not allowed.

        The generator supplies the justification, so this can only be reached by a
        hand-edited or corrupted registry -- which is exactly the case the check
        exists for.
        """
        from research_core.architecture_registry import (
            build_registry,
            validate_registry,
        )

        registry = build_registry()
        entry = next(
            item for item in registry["entries"] if item["id"] == "ADP-03"
        )
        entry["availability_decision"] = ""
        entry["availability_evidence"] = []
        issues = validate_registry(registry)
        self.assertTrue(
            any("ADP-03" in issue and "availability_decision" in issue for issue in issues),
            issues[:5],
        )
        self.assertTrue(
            any("ADP-03" in issue and "availability_evidence" in issue for issue in issues),
            issues[:5],
        )

    def test_validator_rejects_complete_marked_not_operational(self) -> None:
        from research_core.architecture_registry import (
            build_registry,
            validate_registry,
        )

        registry = build_registry()
        entry = next(
            item for item in registry["entries"] if item["id"] == "DDR-05"
        )
        entry["implementation_completeness"] = "COMPLETE"
        entry["operational_availability"] = "NOT_OPERATIONAL"
        issues = validate_registry(registry)
        self.assertTrue(
            any("NOT_OPERATIONAL" in issue for issue in issues), issues[:5]
        )

    def test_availability_is_a_separate_dimension_from_completeness(self) -> None:
        """The two questions must not be collapsed into one field again.

        Before this dimension existed, every live-gated capability read PARTIAL, so
        "nobody built it" and "built, verified, and deliberately dormant" were
        indistinguishable. These assertions pin the distinction.
        """
        from research_core.architecture_registry import build_registry

        registry = build_registry()
        for entry in registry["entries"]:
            self.assertIn("operational_availability", entry)
            self.assertIn(
                entry["operational_availability"],
                {
                    "ACTIVE",
                    "INACTIVE_BY_APPROVED_DESIGN",
                    "DEFERRED_BY_APPROVED_DESIGN",
                    "NOT_OPERATIONAL",
                },
            )
        counts = registry["counts"]["operational_availability"]
        self.assertEqual(
            sum(counts.values()), len(registry["entries"]), "every entry is classified"
        )

    def test_a_reviewed_live_capability_is_active_with_its_enforced_controls(self) -> None:
        """ADP-01 is enabled after the reviewed safety design, not a renamed gap."""
        from research_core.architecture_registry import build_registry

        entries = {
            item["id"]: item for item in build_registry()["entries"]
        }
        entry = entries["ADP-01"]
        self.assertEqual(entry["operational_availability"], "ACTIVE")
        self.assertTrue(entry["availability_reason"].strip())
        self.assertTrue(entry["availability_decision"].strip())
        self.assertTrue(entry["availability_restriction"].strip())
        self.assertTrue(entry["availability_evidence"])
        dormant = entries["ADP-03"]
        self.assertEqual(
            dormant["operational_availability"],
            "INACTIVE_BY_APPROVED_DESIGN",
        )
        self.assertTrue(dormant["availability_decision"].strip())
        self.assertTrue(dormant["availability_evidence"])

    def test_a_missing_implementation_is_never_called_merely_inactive(self) -> None:
        """A contract with nothing behind it is absent, not switched off.

        Lumping these together would launder unfinished work into an approved
        restriction, which is the failure this dimension is meant to prevent.
        """
        from research_core.architecture_registry import build_registry

        entries = {item["id"]: item for item in build_registry()["entries"]}
        # ADP-03 (browser) is deliberately absent from this list: it has a real
        # adapter over an MCP browser server, so it is inactive rather than
        # unimplemented. ADP-09 (governed generic public-web research) and
        # ADP-12 (rendered public program-page draft onboarding) now have real
        # local implementations and are active with their stated restrictions.
        # The rest remain contracts with nothing behind them.
        for identifier in (
            "ADP-04",
            "ADP-06",
            "ADP-10",
            "ADP-11",
            "ADP-13",
            "D06",
        ):
            self.assertEqual(
                entries[identifier]["operational_availability"],
                "NOT_OPERATIONAL",
                identifier,
            )
        for identifier in ("ADP-09", "ADP-12"):
            self.assertEqual(
                entries[identifier]["operational_availability"],
                "ACTIVE",
                identifier,
            )
            self.assertTrue(entries[identifier]["availability_restriction"].strip())
        # XSS and injection now have verifier-backed, reviewed live/DOM paths.
        # They are active with restrictions rather than absent or merely disabled.
        for identifier in ("CLS-XSS", "CLS-INJ", "CLS-XXE", "CLS-BRW"):
            self.assertEqual(
                entries[identifier]["operational_availability"],
                "ACTIVE",
                identifier,
            )
            self.assertTrue(entries[identifier]["availability_restriction"].strip())

    def test_inactive_and_deferred_entries_carry_their_authority(self) -> None:
        from research_core.architecture_registry import build_registry

        for entry in build_registry()["entries"]:
            if entry["operational_availability"] in {
                "INACTIVE_BY_APPROVED_DESIGN",
                "DEFERRED_BY_APPROVED_DESIGN",
            }:
                for field in (
                    "availability_reason",
                    "availability_decision",
                    "availability_restriction",
                ):
                    self.assertTrue(
                        str(entry[field]).strip(), (entry["id"], field)
                    )
                self.assertTrue(
                    entry["availability_evidence"], entry["id"]
                )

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
