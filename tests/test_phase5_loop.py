"""Phase 5 WP-04 durable bounded campaign loop tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.checkpoint import CheckpointService
from research_core.domain import (
    ExecutionStatus,
    PolicyOutcome,
    ScopeRule,
)
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class CampaignLoopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-loop",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 loop"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 5 Loop Program",
            platform="local-fixture",
            source_reference="phase5 loop",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.handoff = self.system["handoff"].build(
            self.engagement.engagement_id
        )
        self.loop = self.system["campaign_loop"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _run(self, **kwargs):
        kwargs.setdefault("max_rounds", 2)
        kwargs.setdefault("max_actions", 5)
        kwargs.setdefault("total_action_budget", 20)
        kwargs.setdefault(
            "execute_read_only_plan",
            lambda engagement_id, target_id: {"status": "INCONCLUSIVE"},
        )
        return self.loop.run(self.engagement.engagement_id, **kwargs)

    def test_multiple_bounded_rounds_run_automatically(self) -> None:
        result = self._run(max_rounds=2, total_action_budget=20)
        self.assertGreaterEqual(result["rounds_run"], 2)
        campaigns = self.system["campaign"].list_campaigns(
            self.engagement.engagement_id
        )
        self.assertGreaterEqual(len(campaigns), 2)
        self.assertEqual(
            [int(item["round_number"]) for item in campaigns],
            list(range(1, len(campaigns) + 1)),
        )
        loop = self.store.latest_campaign_loop(self.engagement.engagement_id)
        self.assertIsNotNone(loop)
        summary = json.loads(str(loop["summary_json"]))
        self.assertEqual(summary["rounds_run"], result["rounds_run"])
        self.assertFalse(summary["replayed_operations"])

    def test_max_rounds_and_budget_are_enforced(self) -> None:
        result = self._run(max_rounds=1, total_action_budget=50)
        self.assertEqual(result["rounds_run"], 1)
        self.assertEqual(result["stop_reason"], "MAX_ROUNDS")
        result = self._run(max_rounds=5, total_action_budget=1)
        self.assertEqual(result["rounds_run"], 1)
        self.assertEqual(result["stop_reason"], "BUDGET_EXHAUSTED")

    def test_pause_resume_and_stop_controls(self) -> None:
        self.loop.pause(self.engagement.engagement_id, reason="phase5 pause")
        engagement = self.store.get_engagement(self.engagement.engagement_id)
        self.assertEqual(engagement.state.value, "PAUSED")
        paused = self._run()
        self.assertEqual(paused["rounds_run"], 0)
        self.assertEqual(paused["stop_reason"], "ENGAGEMENT_PAUSED")

        self.loop.resume(self.engagement.engagement_id, reason="phase5 resume")
        engagement = self.store.get_engagement(self.engagement.engagement_id)
        self.assertEqual(engagement.state.value, "ACTIVE")

        self.loop.stop(self.engagement.engagement_id, reason="phase5 stop")
        engagement = self.store.get_engagement(self.engagement.engagement_id)
        self.assertIn(engagement.state.value, {"PAUSED", "AWAITING_RESEARCHER"})
        stopped = self.store.latest_campaign_loop(self.engagement.engagement_id)
        self.assertEqual(stopped["stop_reason"], "RESEARCHER_STOP")

    def test_pending_approval_is_a_stop_condition(self) -> None:
        from research_core.authority import operation_fingerprint
        from research_core.domain import OperationClass, OperationIntent

        intent = OperationIntent(
            self.engagement.engagement_id,
            "POST",
            "https://app.example.test/api/state",
            OperationClass.STATE_CHANGING,
            "Phase 5 pending approval stop condition.",
        )
        self.store.create_approval(
            self.engagement.engagement_id,
            operation_id="phase5-operation",
            operation_fingerprint=operation_fingerprint(intent),
            policy_version=1,
            request={"method": "POST"},
        )
        result = self._run()
        self.assertEqual(result["rounds_run"], 0)
        self.assertEqual(result["stop_reason"], "PENDING_APPROVAL")

    def test_missing_handoff_blocks_autonomous_rounds(self) -> None:
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "DELETE FROM recon_handoffs WHERE engagement_id = ?",
                (self.engagement.engagement_id,),
            )
        result = self._run()
        self.assertEqual(result["rounds_run"], 0)
        self.assertEqual(result["stop_reason"], "HANDOFF_NOT_READY")
        self.assertEqual(
            self.system["campaign"].list_campaigns(self.engagement.engagement_id),
            [],
        )

    def test_interrupted_round_resumes_without_duplicate_campaign(self) -> None:
        first = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=lambda engagement_id, target_id: {
                "status": "INCONCLUSIVE"
            },
            max_actions=3,
        )
        campaign_id = str(first["campaign_id"])
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE research_campaigns SET status = 'INTERRUPTED' "
                "WHERE campaign_id = ?",
                (campaign_id,),
            )
        resumed = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=lambda engagement_id, target_id: {
                "status": "INCONCLUSIVE"
            },
            max_actions=3,
            round_number=1,
        )
        self.assertTrue(resumed["resumed"])
        self.assertFalse(resumed["duplicate"])
        campaigns = self.system["campaign"].list_campaigns(
            self.engagement.engagement_id
        )
        self.assertEqual(len([c for c in campaigns if c["round_number"] == 1]), 1)
        self.assertEqual(campaigns[0]["campaign_id"], campaign_id)

    def test_in_flight_operations_are_reconciled_without_replay(self) -> None:
        self.store.record_execution(
            operation_id="phase5-in-flight",
            intent={
                "method": "GET",
                "url": "https://app.example.test/in-flight",
                "engagement_id": self.engagement.engagement_id,
                "operation_class": "READ_ONLY",
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="Phase 5 in-flight fixture.",
            evidence_id=None,
        )
        self.store.request_operation_cancellation(
            "phase5-in-flight",
            requested_by="phase5-researcher",
            reason="Phase 5 recovery fixture.",
        )
        result = self._run(max_rounds=1)
        self.assertTrue(result["reconciled_operations"])
        operation = self.store.get_execution_operation("phase5-in-flight")
        self.assertEqual(operation["execution_status"], "RECOVERY_REQUIRED")
        cancellation = self.store.get_operation_cancellation("phase5-in-flight")
        self.assertEqual(cancellation["state"], "UNABLE_TO_INTERRUPT")
        events = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("CAMPAIGN_IN_FLIGHT_RECONCILED", events)

    def test_checkpoint_includes_and_verifies_campaign_state(self) -> None:
        self._run(max_rounds=1)
        checkpoint = CheckpointService(self.store, self.system["evidence"]).create(
            self.engagement.engagement_id
        )
        inspected = CheckpointService(
            self.store, self.system["evidence"]
        ).inspect(checkpoint.checkpoint_id)
        state = inspected["state"]
        self.assertTrue(state["campaigns"])
        self.assertTrue(state["recon_handoffs"])
        self.assertTrue(state["campaign_loops"])
        restored = CheckpointService(
            self.store, self.system["evidence"]
        ).restore_live_state(checkpoint.checkpoint_id)
        self.assertGreaterEqual(restored["verified_campaigns"], 1)
        self.assertGreaterEqual(restored["verified_handoffs"], 1)
        self.assertFalse(restored["replay_permitted"])


if __name__ == "__main__":
    unittest.main()
