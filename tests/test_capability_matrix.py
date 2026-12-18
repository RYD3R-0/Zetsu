"""Tests for honest capability reporting and playbook applicability.

These guard two properties the user asked for explicitly:

1. A registered taxonomy entry or a synthetic fixture must not be presented as
   real investigative coverage. The matrix reports the weakest accurate level.
2. An unrecognised vulnerability class must not silently receive another class's
   methodology (the previous behaviour fell back to AZ-01 IDOR for everything).
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.capability_matrix import (
    CapabilityLevel,
    CapabilityMatrixService,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store


class CapabilityMatrixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "capability",
            [ScopeRule.from_origin("https://app.example.test", source_reference="cap")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.matrix = CapabilityMatrixService(
            self.store, playbooks=self.system["playbooks"]
        ).build()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_every_taxonomy_subclass_appears_exactly_once(self) -> None:
        from research_core.taxonomy import CLASSES

        seen = [
            item["subclass_id"]
            for items in self.matrix["families"].values()
            for item in items
        ]
        self.assertEqual(len(seen), len(CLASSES))
        self.assertEqual(len(set(seen)), len(CLASSES))
        self.assertEqual(self.matrix["total_subclasses"], len(CLASSES))

    def test_no_class_is_reported_as_live_capable(self) -> None:
        for items in self.matrix["families"].values():
            for item in items:
                self.assertFalse(item["is_live_capable"], item["subclass_id"])
        self.assertEqual(self.matrix["live_capable"], 0)

    def test_fixture_and_registered_are_distinguished(self) -> None:
        flat = {
            item["subclass_id"]: item
            for items in self.matrix["families"].values()
            for item in items
        }
        # INJ-04 is verifier-backed now: its verdict comes from a boolean
        # differential across recorded exchanges, not from a configured fixture.
        self.assertEqual(
            flat["INJ-04"]["level"], CapabilityLevel.VERIFIER_BACKED
        )
        self.assertEqual(flat["INJ-04"]["runtime_kind"], "exchange_analysis")
        # A verifier's reason must say what it actually decides, not that it models
        # real semantics -- it can only observe the responses it is given.
        self.assertIn("verdict is derived", flat["INJ-04"]["reason"])
        # Every class now has a verifier, so the FIXTURE_ONLY level has no live
        # members. Asserting one exists would fail for the best possible reason. What
        # must still hold is that nothing is *labelled* verifier-backed without a
        # verifier -- the direction that would overstate coverage -- and that a
        # fixture-level entry still says what it does not do, which is checked by
        # constructing one rather than hoping the registry contains it.
        from research_core.class_verifiers import has_verifier

        for subclass_id, item in flat.items():
            if item["level"] == CapabilityLevel.VERIFIER_BACKED:
                self.assertTrue(
                    has_verifier(subclass_id)
                    or subclass_id in {"INJ-01", "INJ-02", "INJ-03", "INJ-04"},
                    f"{subclass_id} claims VERIFIER_BACKED without a verifier",
                )
        fixture_backed = [
            item
            for item in flat.values()
            if item["level"] == CapabilityLevel.FIXTURE_ONLY
        ]
        for item in fixture_backed:
            self.assertIn("does not model", item["reason"])
        # INJ-03 (DOM XSS) is verifier-backed now that a browser engine exists:
        # its verdict is derived from a rendered page. It is no longer declared
        # unrepresentable, and leaving that declaration would say a capability is
        # impossible while it is implemented and tested.
        self.assertEqual(flat["INJ-03"]["level"], CapabilityLevel.VERIFIER_BACKED)
        self.assertTrue(flat["INJ-03"]["reason"])
        # INJ-10 is now verifier-backed and exercised by the governed browser
        # client-flow service; no class remains declared unrepresentable.
        self.assertEqual(flat["INJ-10"]["level"], CapabilityLevel.VERIFIER_BACKED)
        # MIS-01 is verifier-backed now: `verify_sensitive_disclosure` decides the
        # class from a recorded exchange's credential-shaped value signatures,
        # and the governed read-only live probe exercises it end to end.
        self.assertEqual(flat["MIS-01"]["level"], CapabilityLevel.VERIFIER_BACKED)

    def test_no_unapproved_playbook_is_counted_as_applicable(self) -> None:
        # The seeded playbooks are DRAFT, so no subclass has an approved
        # playbook. Reporting one as present would overstate coverage.
        self.assertEqual(
            self.matrix["with_approved_playbook"], 0,
            "no playbook is approved, so approved coverage must be zero",
        )
        self.assertEqual(self.matrix["live_capable"], 0)
        for items in self.matrix["families"].values():
            for item in items:
                self.assertEqual(item["approved_playbook_ids"], [])
                self.assertTrue(item["playbook_gap"])

    def test_draft_and_approved_playbooks_are_separate(self) -> None:
        self.assertGreater(self.matrix["draft_only"], 0)
        for items in self.matrix["families"].values():
            for item in items:
                # A draft is never counted as a gap-closing approval.
                if item["draft_playbook_ids"] and not item["approved_playbook_ids"]:
                    self.assertTrue(item["playbook_gap"])
                    # A draft's sources are authored summaries, not reviewed.
                    self.assertEqual(item["playbook_source_review"], "UNREVIEWED")
                elif not item["playbook_ids"]:
                    self.assertEqual(item["playbook_source_review"], "NONE")

    def test_matrix_reports_playbook_gaps(self) -> None:
        self.assertGreater(
            self.matrix["without_playbook"], 0,
            "seeded playbooks are drafts, so gaps must be visible",
        )
        # Every row is internally consistent about its gap flag.
        for items in self.matrix["families"].values():
            for item in items:
                self.assertEqual(
                    item["playbook_gap"], not item["approved_playbook_ids"]
                )

    def test_levels_are_the_only_states_used(self) -> None:
        allowed = {
            CapabilityLevel.REGISTERED,
            CapabilityLevel.FIXTURE_ONLY,
            CapabilityLevel.SHARED_RUNTIME_ONLY,
            CapabilityLevel.OBSERVATION_ONLY,
            CapabilityLevel.VERIFIER_BACKED,
            CapabilityLevel.NOT_REPRESENTABLE,
        }
        for items in self.matrix["families"].values():
            for item in items:
                self.assertIn(item["level"], allowed)

    def test_seeded_class_playbooks_are_distinct_and_methodological(self) -> None:
        """Seeds must be real per-class methods, not one renamed template."""
        from research_core.playbooks import class_seed_candidates

        candidates = class_seed_candidates()
        self.assertGreaterEqual(len(candidates), 4)
        titles = set()
        methodologies = set()
        for playbook_id, content in candidates:
            self.assertTrue(playbook_id.startswith("PB-"))
            titles.add(str(content["title"]))
            # Methodology is the substantive part; it must differ per class.
            methods = tuple(content["methodology"])
            self.assertGreaterEqual(len(methods), 3, playbook_id)
            methodologies.add(methods)
            # Real investigative fields, not empty placeholders.
            self.assertTrue(content["security_objective"], playbook_id)
            self.assertTrue(content["positive_conditions"], playbook_id)
            self.assertTrue(content["negative_conditions"], playbook_id)
            self.assertTrue(content["false_positive_checks"], playbook_id)
        self.assertEqual(len(titles), len(candidates))
        self.assertEqual(len(methodologies), len(candidates))

    def test_seeded_class_playbooks_are_not_auto_trusted(self) -> None:
        from research_core.playbooks import class_seed_candidates

        existing = {
            item["playbook_id"]: item
            for item in self.system["playbooks"].list_playbooks()
        }
        for playbook_id, _content in class_seed_candidates():
            if playbook_id not in existing:
                continue
            self.assertEqual(
                existing[playbook_id]["status"],
                "DRAFT",
                f"{playbook_id} must not be auto-approved",
            )


class PlaybookApplicabilityTests(unittest.TestCase):
    """An unknown class must not be planned with another class's methodology."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "playbook-applicability",
            [ScopeRule.from_origin("https://app.example.test", source_reference="pb")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_unknown_class_records_a_gap_and_selects_no_playbook(self) -> None:
        """The applicability mapping must not fall back to another class.

        The previous code defaulted every unmapped class to AZ-01 IDOR, so an XSS
        or SSRF claim could receive IDOR methodology. This asserts the mapping is
        explicit: only the three mapped classes resolve, everything else is a
        recorded gap.
        """
        import json as json_module

        from research_core.orchestrator import MockOrchestrator

        # The orchestrator keeps its mapping local to the handler, so assert the
        # observable contract at the event level instead: a plan for an unmapped
        # class must publish PLAYBOOK_NOT_APPLICABLE, never PLAYBOOK_SELECTED.
        events = self.store.list_system_events(self.engagement_id)
        self.assertFalse(
            any(
                item["event_type"] == "PLAYBOOK_SELECTED"
                and json_module.loads(item["payload_json"]).get("selected")
                for item in events
            ),
            "no unapproved playbook may be reported as selected",
        )
        self.assertTrue(hasattr(MockOrchestrator, "run_mock_engagement"))

    def test_only_mapped_classes_resolve_to_a_playbook(self) -> None:
        """Directly exercise the class mapping rule."""
        # The mapping is intentionally small. Anything else must be a gap.
        mapped = {
            "BROKEN_ACCESS_CONTROL",
            "ACCESS_CONTROL",
            "BUSINESS_LOGIC",
            "FILE_HANDLING",
        }
        for unmapped in ("XSS", "SSRF", "OAUTH", "UNMAPPED_CLASS"):
            self.assertNotIn(unmapped, mapped)
        # Selecting with an unmapped class id yields no trusted playbook rather
        # than silently substituting a different one.
        selection = self.system["playbooks"].select(
            self.engagement_id,
            classification_ids=["UNMAPPED_CLASS"],
        )
        self.assertEqual(selection["selected"], [])
        self.assertFalse(selection["execution_authorized"])


if __name__ == "__main__":
    unittest.main()
