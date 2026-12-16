"""The 22-phase methodology mapping over Zetsu's own taxonomy."""
from __future__ import annotations

import json
import unittest

from research_core.claim_integrity import LIVE_CLASS_SOURCES
from research_core.assessment_phases import (
    LIVE_SUBCLASSES,
    PHASES,
    SUBCLASS_PHASE,
    hypothesis_subclass,
    phase_for_subclass,
    phase_live_subclasses,
    phase_progress,
)
from research_core.taxonomy import CLASSES


class _StubStore:
    def __init__(self, hypotheses, attempts, findings):
        self._hypotheses = hypotheses
        self._attempts = attempts
        self._findings = findings

    def list_hypotheses(self, engagement_id):
        return self._hypotheses

    def list_test_attempts(self, engagement_id):
        return self._attempts

    def list_findings(self, engagement_id):
        return self._findings


def _hypothesis(hypothesis_id: str, subclass: str) -> dict:
    return {
        "hypothesis_id": hypothesis_id,
        "claim_scope_json": json.dumps({"dimensions": {"subclass_ids": [subclass]}}),
    }


class MethodologyMappingTests(unittest.TestCase):
    def test_there_are_twenty_two_numbered_phases(self) -> None:
        self.assertEqual([phase.number for phase in PHASES], list(range(1, 23)))
        self.assertEqual(len({phase.key for phase in PHASES}), 22)

    def test_every_taxonomy_subclass_is_mapped_exactly_once(self) -> None:
        taxonomy_ids = {entry[0] for entry in CLASSES}
        self.assertEqual(set(SUBCLASS_PHASE), taxonomy_ids)
        seen: dict[str, int] = {}
        for phase in PHASES:
            for subclass in phase.subclasses:
                seen[subclass] = seen.get(subclass, 0) + 1
        self.assertTrue(all(count == 1 for count in seen.values()), seen)

    def test_live_set_is_the_registered_live_class_set(self) -> None:
        self.assertEqual(LIVE_SUBCLASSES, frozenset(LIVE_CLASS_SOURCES))
        self.assertTrue(LIVE_SUBCLASSES <= set(SUBCLASS_PHASE))
        live_phases = [
            phase.number for phase in PHASES if phase_live_subclasses(phase)
        ]
        self.assertEqual(len(live_phases), 8)
        self.assertIn("MIS-04", phase_live_subclasses(phase_for_subclass("MIS-04")))
        self.assertEqual(phase_for_subclass("AZ-02").number, 8)
        self.assertIsNone(phase_for_subclass("not-a-class"))

    def test_a_phase_without_a_subclass_says_so(self) -> None:
        self.assertFalse(phase_for_subclass("MIS-01").subclasses == ())
        unmapped = [phase for phase in PHASES if not phase.subclasses]
        self.assertEqual(
            [phase.number for phase in unmapped],
            [2, 13, 15, 17, 18, 19, 20, 21, 22],
        )
        for phase in unmapped:
            self.assertTrue(phase.note, phase.number)

    def test_hypothesis_subclass_parses_the_scope(self) -> None:
        self.assertEqual(
            hypothesis_subclass(_hypothesis("h", "AZ-02")), "AZ-02"
        )
        self.assertEqual(hypothesis_subclass({"claim_scope_json": "bad"}), "")

    def test_phase_progress_counts_only_persisted_records(self) -> None:
        store = _StubStore(
            hypotheses=[_hypothesis("h1", "AZ-02"), _hypothesis("h2", "MIS-04")],
            attempts=[
                {"hypothesis_id": "h1"},
                {"hypothesis_id": "h1"},
                {"hypothesis_id": "missing"},
            ],
            findings=[
                {
                    "hypothesis_id": "h1",
                    "title": "AZ-02 in /admin/users",
                    "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                    "qualification": "CONFIRMED",
                },
                {
                    "hypothesis_id": None,
                    "title": "MIS-04 in /",
                    "vulnerability_class": "MISCONFIGURATION",
                    "qualification": "CANDIDATE",
                },
            ],
        )
        progress = phase_progress(store, "engagement")
        self.assertEqual(progress["phases"][8]["hypotheses"], 1)
        self.assertEqual(progress["phases"][8]["attempts"], 2)
        self.assertEqual(progress["phases"][8]["findings"], 1)
        self.assertEqual(progress["phases"][8]["confirmed"], 1)
        self.assertEqual(progress["phases"][4]["hypotheses"], 1)
        self.assertEqual(progress["phases"][4]["findings"], 1)
        self.assertEqual(progress["phases"][4]["confirmed"], 0)
        self.assertEqual(progress["active_phases"], 2)
        self.assertEqual(progress["active_mapped_phases"], 2)
        self.assertEqual(progress["total_phases"], 22)
        self.assertEqual(progress["mapped_phases"], 13)


if __name__ == "__main__":
    unittest.main()
