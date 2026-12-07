"""Attempt rationale must survive to a readable surface.

``HypothesisEngine.record_attempt_result`` accepted a ``rationale`` and passed
it nowhere: ``Store.complete_test_attempt`` had no such parameter, so every
explanation for an ``INCONCLUSIVE``, ``INVALID_TEST``, or ``BLOCKED_BY_POLICY``
outcome was discarded. Fourteen call sites in the orchestrator supplied text
that no researcher could ever read.

The fix stores the rationale on the ``TEST_ATTEMPT_COMPLETED`` audit event. It is
an event field rather than a column so no schema migration is involved.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import validate_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class AttemptRationaleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "rationale",
            [ScopeRule.from_origin("https://app.example.test", source_reference="r")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id, f"ACTIVATE {self.engagement.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        precise = [
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        ]
        self.assertTrue(precise, "fixture needs at least one plannable hypothesis")
        self.hypothesis = precise[0]
        self.plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(self.hypothesis["hypothesis_id"])
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _attempt(self) -> dict:
        return self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(self.plan["test_plan_id"]),
            hypothesis_id=str(self.hypothesis["hypothesis_id"]),
            account_context="account-a",
        )

    def _completed_events(self) -> list[dict]:
        return [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TEST_ATTEMPT_COMPLETED"
        ]

    def test_rationale_is_persisted_on_the_event(self) -> None:
        attempt = self._attempt()
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="INCONCLUSIVE",
            rationale="Claim scope needs a narrower endpoint after review.",
        )
        events = self._completed_events()
        self.assertTrue(events)
        payload = json.loads(str(events[-1]["details_json"]))
        self.assertEqual(
            payload["rationale"],
            "Claim scope needs a narrower endpoint after review.",
        )
        self.assertEqual(payload["result"], "INCONCLUSIVE")
        self.assertEqual(payload["test_attempt_id"], attempt["test_attempt_id"])

    def test_blocked_reason_is_persisted(self) -> None:
        attempt = self._attempt()
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="BLOCKED_BY_POLICY",
            rationale="Policy denied the operation before dispatch.",
        )
        payload = json.loads(str(self._completed_events()[-1]["details_json"]))
        self.assertEqual(
            payload["rationale"], "Policy denied the operation before dispatch."
        )

    def test_rationale_defaults_to_empty_not_missing(self) -> None:
        attempt = self._attempt()
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]), result="SUPPORTED"
        )
        payload = json.loads(str(self._completed_events()[-1]["details_json"]))
        self.assertIn("rationale", payload)
        self.assertEqual(payload["rationale"], "")

    def test_store_level_rationale_is_accepted(self) -> None:
        """The store API itself must carry it, not only the engine wrapper."""
        attempt = self._attempt()
        self.store.complete_test_attempt(
            str(attempt["test_attempt_id"]),
            "INVALID_TEST",
            rationale="Attempt reused the same account for both contexts.",
        )
        payload = json.loads(str(self._completed_events()[-1]["details_json"]))
        self.assertEqual(
            payload["rationale"],
            "Attempt reused the same account for both contexts.",
        )


if __name__ == "__main__":
    unittest.main()
