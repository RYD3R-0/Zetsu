"""Lifecycle honesty for composite and merged hypotheses.

Composite relationship candidates and merged hypotheses cannot be planned until
a precise claim scope exists. They are preserved for review as NEEDS_CONTEXT
rather than advertised as READY_FOR_TESTING, and the plan-time gate refuses
them with a needs-context message.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class LifecycleHonestyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "lifecycle-honesty",
            [ScopeRule.from_origin("https://app.example.test", source_reference="lifecycle")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _start_investigations(self) -> list[dict[str, object]]:
        features = self.store.list_features(self.engagement.engagement_id)
        return [
            self.system["hunting"].start_feature_investigation(
                self.engagement.engagement_id,
                feature_id=str(feature["feature_id"]),
                feature_model={"roles": ["account-a", "account-b"]},
            )
            for feature in features[:2]
        ]

    def test_composite_hypotheses_are_needs_context(self) -> None:
        self._start_investigations()
        composite = self.system["hypothesis"].generate_composite_hypotheses(
            self.engagement.engagement_id
        )
        self.assertGreaterEqual(len(composite), 1)
        for hypothesis in composite:
            self.assertEqual(hypothesis["lifecycle"], "NEEDS_CONTEXT")
            scope = json.loads(str(hypothesis["claim_scope_json"]))
            self.assertEqual(
                scope["source"], "composite-relationship-candidate"
            )
            self.assertGreaterEqual(len(scope["unresolved_cases"]), 2)

    def test_composite_planning_is_refused(self) -> None:
        self._start_investigations()
        composite = self.system["hypothesis"].generate_composite_hypotheses(
            self.engagement.engagement_id
        )
        self.assertGreaterEqual(len(composite), 1)
        with self.assertRaises(ValueError) as raised:
            self.system["hypothesis"].create_test_plan(
                self.engagement.engagement_id,
                str(composite[0]["hypothesis_id"]),
            )
        self.assertIn("needs context", str(raised.exception))

    def test_merged_hypothesis_is_needs_context(self) -> None:
        investigation = self._start_investigations()[0]
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
        )
        self.assertGreaterEqual(len(generated), 2)
        merged = self.system["hypothesis"].merge_hypotheses(
            [str(item["hypothesis_id"]) for item in generated[:2]],
            title="Merged claim for lifecycle honesty",
            claim="Merged ownership claim across the generated candidates.",
            confidence="MEDIUM",
            rationale="Both candidates share an investigation and Evidence basis.",
        )
        self.assertEqual(merged["lifecycle"], "NEEDS_CONTEXT")

    def test_merged_planning_is_refused(self) -> None:
        investigation = self._start_investigations()[0]
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
        )
        merged = self.system["hypothesis"].merge_hypotheses(
            [str(item["hypothesis_id"]) for item in generated[:2]],
            title="Merged claim that cannot be planned",
            claim="Merged claim that still needs a precise scope.",
            confidence="MEDIUM",
            rationale="Merge inherits the compound scope of its sources.",
        )
        with self.assertRaises(ValueError) as raised:
            self.system["hypothesis"].create_test_plan(
                self.engagement.engagement_id,
                str(merged["hypothesis_id"]),
            )
        self.assertIn("needs context", str(raised.exception))

    def test_no_composite_is_ready_for_testing(self) -> None:
        investigation = self._start_investigations()[0]
        self.system["hypothesis"].generate_composite_hypotheses(
            self.engagement.engagement_id
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
        )
        self.system["hypothesis"].merge_hypotheses(
            [str(item["hypothesis_id"]) for item in generated[:2]],
            title="Merged regression guard",
            claim="Merged regression guard claim.",
            confidence="MEDIUM",
            rationale="Regression guard for merged lifecycle honesty.",
        )
        hypotheses = self.store.list_hypotheses(self.engagement.engagement_id)
        untestable_sources = {
            "composite-relationship-candidate",
            "merged-hypothesis",
        }
        offenders = [
            hypothesis
            for hypothesis in hypotheses
            if json.loads(str(hypothesis["claim_scope_json"] or "{}")).get("source")
            in untestable_sources
            and hypothesis["lifecycle"] == "READY_FOR_TESTING"
        ]
        self.assertEqual(offenders, [])


if __name__ == "__main__":
    unittest.main()
