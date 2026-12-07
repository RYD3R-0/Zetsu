"""End-to-end integration of learned technique knowledge into hypotheses.

These tests drive the real Store, ``build_mock_system`` and DEEP recon. They
assert only the frozen integration contract:

* technique-derived hypotheses are persisted through the ordinary hypothesis
  pipeline, as advisory ``PATTERN`` candidates;
* one ``TECHNIQUE_CANDIDATES_GENERATED`` event accompanies creation and states
  ``advisory_only``/``execution_authorized: False``;
* ``NEEDS_CONTEXT`` candidates are never planned, because
  ``create_test_plan`` must refuse them;
* regenerating an investigation does not duplicate an already covered class;
* constructing the engine without the service preserves baseline behavior.

No test asserts a vulnerability, and nothing here contacts a network.

Note on plan precision: the Orchestrator plan stage is the path this change
touches, and every hypothesis it selects carries a precise scope. Other
services invoked during the same run (the bounded campaign/adaptive loop) also
create plans and may select pre-existing compound baseline scopes; that is
outside this integration's contract and is asserted only for plan-stage
selections here.
"""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import validate_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.hunting import (
    VULNERABILITY_CLASS_TO_SUBCLASS,
    HypothesisEngine,
)
from research_core.store import Store

_CLASS_ID = re.compile(r"\b[A-Z]{2,5}-\d{2}\b")


class TechniqueIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self._create_engagement("technique-integration")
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

    def _create_engagement(self, name: str):
        engagement = self.store.create_engagement(
            name,
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="technique integration fixture",
                )
            ],
        )
        self.store.activate_engagement(
            engagement.engagement_id,
            f"ACTIVATE {engagement.engagement_id}",
        )
        return engagement

    def _start_investigation(self):
        return self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def _generate(self, investigation) -> list[dict[str, object]]:
        return self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
        )

    def _technique_hypotheses(
        self, investigation
    ) -> list[dict[str, object]]:
        return [
            item
            for item in self.store.list_hypotheses(self.engagement.engagement_id)
            if "technique" in str(item["claim"]).lower()
            and str(item["investigation_id"])
            == str(investigation["investigation_id"])
        ]

    def _technique_classes(
        self, investigation
    ) -> list[str]:
        return self._classes_of(self._technique_hypotheses(investigation))

    def _classes_of(self, hypotheses) -> list[str]:
        """Class ids for the given technique hypotheses.

        A scoped candidate carries ``dimensions.subclass_ids``; a preserved
        (NEEDS_CONTEXT) candidate has no scope, so its class is read from the
        advisory title (e.g. "Applicable technique awaiting scope: AZ-04 in").
        """
        classes: list[str] = []
        for item in hypotheses:
            scope = json.loads(str(item["claim_scope_json"] or "{}"))
            dimensions = scope.get("dimensions")
            if isinstance(dimensions, dict) and dimensions.get("subclass_ids"):
                classes.extend(
                    str(subclass_id)
                    for subclass_id in dimensions["subclass_ids"]
                )
                continue
            match = _CLASS_ID.search(str(item["title"]))
            self.assertIsNotNone(match, item["title"])
            classes.append(match.group(0))
        return classes

    def _run_fresh_engagement(self):
        """Run one complete mock engagement with no pre-existing investigation.

        A separate local Store is used because the product permits exactly one
        active Engagement, and this test needs a run that starts from Recon.
        """
        root = self.root / "fresh-run"
        root.mkdir()
        root.chmod(0o700)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "technique-integration-run",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="technique integration fixture",
                )
            ],
        )
        store.activate_engagement(
            engagement.engagement_id,
            f"ACTIVATE {engagement.engagement_id}",
        )
        system = build_mock_system(store, root)
        system["recon"].run(
            engagement.engagement_id, depth=ReconDepth.DEEP
        )
        program = store.create_program(
            engagement.engagement_id,
            name="Technique Integration Program",
            platform="local-fixture",
            source_reference="technique integration",
            roe={"mode": "mock-only"},
        )
        store.approve_program(str(program["program_id"]))
        summary = system["orchestrator"].run_mock_engagement(
            engagement.engagement_id
        )
        return store, engagement, summary

    def test_generation_adds_technique_candidates_and_event(self) -> None:
        investigation = self._start_investigation()
        created = self._generate(investigation)
        patterns = [item for item in created if item["mode"] == "PATTERN"]
        self.assertTrue(patterns, "expected at least one PATTERN candidate")
        self.assertTrue(
            any("technique" in str(item["claim"]).lower() for item in patterns),
            "expected a technique-derived claim among PATTERN candidates",
        )

        events = self.store.list_system_events(
            self.engagement.engagement_id,
            event_type="TECHNIQUE_CANDIDATES_GENERATED",
        )
        self.assertEqual(len(events), 1)
        payload = json.loads(str(events[0]["payload_json"]))
        self.assertIs(payload["advisory_only"], True)
        self.assertIs(payload["execution_authorized"], False)
        self.assertEqual(
            payload["count"], len(self._technique_hypotheses(investigation))
        )
        self.assertEqual(
            payload["class_ids"],
            sorted(self._technique_classes(investigation)),
        )

        hypotheses = self.store.list_hypotheses(self.engagement.engagement_id)
        quality = self.store.list_hypothesis_quality(
            self.engagement.engagement_id
        )
        self.assertEqual(len(quality), len(hypotheses))

    def test_needs_context_candidates_are_not_plannable(self) -> None:
        investigation = self._start_investigation()
        self._generate(investigation)
        needs_context = [
            item
            for item in self._technique_hypotheses(investigation)
            if item["lifecycle"] == "NEEDS_CONTEXT"
        ]
        self.assertTrue(needs_context, "expected a preserved technique candidate")
        with self.assertRaises(ValueError):
            self.system["hypothesis"].create_test_plan(
                self.engagement.engagement_id,
                str(needs_context[0]["hypothesis_id"]),
            )

        store, engagement, _summary = self._run_fresh_engagement()
        planned = {
            str(item["hypothesis_id"])
            for item in store.list_test_plans(engagement.engagement_id)
        }
        lifecycle_by_id = {
            str(item["hypothesis_id"]): str(item["lifecycle"])
            for item in store.list_hypotheses(engagement.engagement_id)
        }
        planned_needs_context = [
            hypothesis_id
            for hypothesis_id in planned
            if lifecycle_by_id.get(hypothesis_id) == "NEEDS_CONTEXT"
        ]
        self.assertEqual(planned_needs_context, [])
        self.assertTrue(
            any(
                lifecycle == "NEEDS_CONTEXT"
                for lifecycle in lifecycle_by_id.values()
            ),
            "expected the full run to preserve technique candidates",
        )

    def _classes_of(self, hypotheses) -> list[str]:
        classes: list[str] = []
        for item in hypotheses:
            scope = json.loads(str(item["claim_scope_json"] or "{}"))
            dimensions = scope.get("dimensions")
            if isinstance(dimensions, dict) and dimensions.get("subclass_ids"):
                classes.extend(
                    str(subclass_id) for subclass_id in dimensions["subclass_ids"]
                )
                continue
            match = _CLASS_ID.search(str(item["title"]))
            self.assertIsNotNone(match, item["title"])
            classes.append(match.group(0))
        return classes

    def _technique_classes(self, investigation) -> list[str]:
        return self._classes_of(self._technique_hypotheses(investigation))

    def test_no_duplicate_class_coverage(self) -> None:
        investigation = self._start_investigation()
        first = self._generate(investigation)
        first_techniques = [
            item
            for item in first
            if "technique" in str(item["claim"]).lower()
        ]
        self.assertTrue(first_techniques)
        first_classes = self._classes_of(first_techniques)

        # Count rows already attributable to the classes the first call covered.
        def covered_rows(classes: set[str]) -> int:
            return len(
                [
                    item
                    for item in self._technique_hypotheses(investigation)
                    if set(self._classes_of([item])) & classes
                ]
            )

        covered_before = covered_rows(set(first_classes))

        second = self._generate(investigation)
        second_techniques = [
            item
            for item in second
            if "technique" in str(item["claim"]).lower()
        ]
        second_classes = self._classes_of(second_techniques)

        # The second call may surface a distinct class further down the ranking,
        # but it must never re-create one the investigation already covers.
        self.assertEqual(
            set(second_classes) & set(first_classes),
            set(),
            "second call duplicated an already covered class",
        )
        self.assertEqual(
            covered_rows(set(first_classes)),
            covered_before,
            "rows for already covered classes grew on the second call",
        )
        all_classes = self._technique_classes(investigation)
        self.assertEqual(
            len(all_classes),
            len(set(all_classes)),
            "a technique class appears on more than one hypothesis",
        )

    def test_existing_behavior_when_service_absent(self) -> None:
        investigation = self._start_investigation()
        baseline = HypothesisEngine(self.store, self.system["evidence"])
        self.assertIsNone(baseline.technique_knowledge)
        created = baseline.generate_for_investigation(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
        )
        self.assertGreaterEqual(len(created), 4)
        self.assertFalse(
            any("technique" in str(item["claim"]).lower() for item in created)
        )
        self.assertEqual(
            self.store.list_system_events(
                self.engagement.engagement_id,
                event_type="TECHNIQUE_CANDIDATES_GENERATED",
            ),
            [],
        )

    def test_run_mock_engagement_still_completes(self) -> None:
        store, engagement, summary = self._run_fresh_engagement()
        self.assertGreaterEqual(summary.hypotheses, 1)
        hypotheses = store.list_hypotheses(engagement.engagement_id)
        self.assertGreaterEqual(len(hypotheses), 1)
        by_id = {
            str(item["hypothesis_id"]): item for item in hypotheses
        }
        plans = store.list_test_plans(engagement.engagement_id)
        self.assertTrue(plans)

        # The NEEDS_CONTEXT guard: a preserved candidate must never be planned.
        planned = {str(item["hypothesis_id"]) for item in plans}
        self.assertEqual(
            [
                hypothesis_id
                for hypothesis_id in planned
                if by_id[hypothesis_id]["lifecycle"] == "NEEDS_CONTEXT"
            ],
            [],
        )

        # The plan stage is the path this change touches: every hypothesis it
        # selects must already carry a precise scope, or planning would fail.
        stage_selected = set()
        for task in store.list_agent_tasks(engagement.engagement_id):
            if task["task_type"] != "control_plan" or not task["output_json"]:
                continue
            output = json.loads(str(task["output_json"]))
            if output.get("hypothesis_id"):
                stage_selected.add(str(output["hypothesis_id"]))
        self.assertTrue(stage_selected)
        for hypothesis_id in stage_selected:
            scope = json.loads(
                str(by_id[hypothesis_id]["claim_scope_json"] or "{}")
            )
            validation = validate_claim_scope(scope)
            self.assertTrue(
                validation["precise"],
                (hypothesis_id, validation["reasons"]),
            )

    def test_class_map_matches_canonical_coverage_table(self) -> None:
        from research_core.coverage import CLAIM_CLASS_TO_SUBCLASSES

        self.assertEqual(
            VULNERABILITY_CLASS_TO_SUBCLASS,
            {
                class_id: subclass_ids[0]
                for class_id, subclass_ids in CLAIM_CLASS_TO_SUBCLASSES.items()
                if subclass_ids
            },
        )


if __name__ == "__main__":
    unittest.main()
