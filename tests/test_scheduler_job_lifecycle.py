"""A scheduler job must be claimed before it is finished, and terminal is terminal.

`finish_scheduler_job` validated the terminal *vocabulary* but not any
precondition:

- an unclaimed `READY` job could be moved straight to `COMPLETED` without ever
  running, which makes the scheduler's accounting meaningless;
- with `retryable=True` a `COMPLETED` job could be rewound to `READY`, which
  resurrects finished work.

Both are reproduced below and were fixed by requiring a claimed state and by
refusing to re-finish a terminal job. `CANCELLED` remains allowed from `READY`
because cancelling an unclaimed job is legitimate and is the only finish path
that does not imply execution.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store


class SchedulerJobLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "scheduler-lifecycle",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = self.engagement.engagement_id

    def _job(self, job_type: str = "CAMPAIGN_LOOP") -> str:
        job = self.store.enqueue_scheduler_job(
            self.engagement_id, job_type=job_type, payload={"fixture": True}
        )
        return str(job["job_id"])

    def _state(self, job_id: str) -> str:
        job = next(
            item
            for item in self.store.list_scheduler_jobs(self.engagement_id)
            if str(item["job_id"]) == job_id
        )
        return str(job["state"])

    # -- the two reproduced defects ----------------------------------------

    def test_unclaimed_job_cannot_be_completed(self) -> None:
        job_id = self._job()
        self.assertEqual(self._state(job_id), "READY")
        with self.assertRaises(ValueError) as caught:
            self.store.finish_scheduler_job(job_id, state="COMPLETED")
        self.assertIn("must be claimed", str(caught.exception))
        self.assertEqual(
            self._state(job_id),
            "READY",
            "a refused finish must not change the stored state",
        )

    def test_completed_job_cannot_be_rewound_or_refinished(self) -> None:
        job_id = self._job()
        self.store.claim_scheduler_job("owner", lease_seconds=60)
        self.store.finish_scheduler_job(job_id, state="COMPLETED")
        self.assertEqual(self._state(job_id), "COMPLETED")
        with self.assertRaises(ValueError) as caught:
            self.store.finish_scheduler_job(
                job_id, state="FAILED", retryable=True
            )
        self.assertIn("already COMPLETED", str(caught.exception))
        self.assertEqual(self._state(job_id), "COMPLETED")

    # -- legitimate paths still work ---------------------------------------

    def test_claimed_job_can_complete_and_fail(self) -> None:
        for terminal in ("COMPLETED", "FAILED", "BLOCKED"):
            with self.subTest(terminal=terminal):
                job_id = self._job()
                self.store.claim_scheduler_job("owner", lease_seconds=60)
                finished = self.store.finish_scheduler_job(job_id, state=terminal)
                self.assertEqual(str(finished["state"]), terminal)

    def test_unclaimed_job_can_still_be_cancelled(self) -> None:
        """Cancellation before execution is the one legitimate READY finish."""
        job_id = self._job()
        finished = self.store.finish_scheduler_job(job_id, state="CANCELLED")
        self.assertEqual(str(finished["state"]), "CANCELLED")


class CheckpointRestoreValidationTests(unittest.TestCase):
    """DEF-062: restore must not trust lifecycle values from checkpoint JSON.

    The checkpoint digest is an unkeyed SHA-256 over caller-controlled JSON, so it
    proves the payload was not corrupted, not that it was honest. Restore
    therefore validates the values it applies.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "checkpoint-validation",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )

    def _checkpoint(self, tasks: list[dict]) -> str:
        import hashlib
        import json

        state = {
            "checkpoint_version": 2,
            "tasks": tasks,
            "consumer_offsets": [],
        }
        core = {k: v for k, v in state.items() if k != "integrity_sha256"}
        state["integrity_sha256"] = hashlib.sha256(
            json.dumps(core, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        created = self.store.create_checkpoint(
            self.engagement.engagement_id, state=state
        )
        return str(created["checkpoint_id"])

    def test_unrecognised_task_state_is_refused_on_restore(self) -> None:
        from research_core.checkpoint import CheckpointService

        task = self.store.create_agent_task(
            self.engagement.engagement_id,
            role="EXECUTION",
            task_type="probe",
            task_input={"fixture": True},
        )
        task_id = str(task["task_id"])
        self.store.update_agent_task(task_id, state="READY")

        checkpoint_id = self._checkpoint([{"task_id": task_id, "state": "BOGUS"}])
        service = CheckpointService(self.store)
        with self.assertRaises(ValueError) as caught:
            service.restore_live_state(checkpoint_id)
        self.assertIn("unrecognised task state", str(caught.exception))
        self.assertEqual(
            str(self.store.get_agent_task(task_id)["state"]),
            "READY",
            "a refused restore must not change the live row",
        )

    def test_recognised_task_state_is_still_restored(self) -> None:
        from research_core.checkpoint import CheckpointService

        task = self.store.create_agent_task(
            self.engagement.engagement_id,
            role="EXECUTION",
            task_type="probe",
            task_input={"fixture": True},
        )
        task_id = str(task["task_id"])
        self.store.update_agent_task(task_id, state="READY")
        checkpoint_id = self._checkpoint([{"task_id": task_id, "state": "RUNNING"}])
        CheckpointService(self.store).restore_live_state(checkpoint_id)
        self.assertEqual(str(self.store.get_agent_task(task_id)["state"]), "RUNNING")


class RestoreValueValidationTests(unittest.TestCase):
    """DEF-062: every lifecycle value a checkpoint applies is validated."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "restore-validation",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )

    def _checkpoint(self, **state) -> str:
        import hashlib
        import json

        payload = {"checkpoint_version": 2, "consumer_offsets": [], **state}
        core = {k: v for k, v in payload.items() if k != "integrity_sha256"}
        payload["integrity_sha256"] = hashlib.sha256(
            json.dumps(core, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        created = self.store.create_checkpoint(
            self.engagement.engagement_id, state=payload
        )
        return str(created["checkpoint_id"])

    def _investigation(self) -> str:
        from research_core.entities import ReconDepth

        program = self.store.create_program(
            self.engagement.engagement_id,
            name="p",
            platform="local-fixture",
            source_reference="t",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        system = build_mock_system(self.store, self.root)
        system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["a", "b"]},
        )
        return str(investigation["investigation_id"])

    def test_unrecognised_investigation_state_is_refused(self) -> None:
        from research_core.checkpoint import CheckpointService

        investigation_id = self._investigation()
        checkpoint_id = self._checkpoint(
            investigations=[{"investigation_id": investigation_id, "state": "BOGUS"}]
        )
        with self.assertRaises(ValueError) as caught:
            CheckpointService(self.store).restore_live_state(checkpoint_id)
        self.assertIn("unrecognised investigation state", str(caught.exception))

    def test_recognised_investigation_state_restores(self) -> None:
        from research_core.checkpoint import CheckpointService

        investigation_id = self._investigation()
        checkpoint_id = self._checkpoint(
            investigations=[
                {"investigation_id": investigation_id, "state": "INVESTIGATING"}
            ]
        )
        CheckpointService(self.store).restore_live_state(checkpoint_id)
        record = self.store.get_feature_investigation(investigation_id)
        self.assertEqual(str(record["state"]), "INVESTIGATING")

    def test_unrecognised_hypothesis_conclusion_is_refused(self) -> None:
        from research_core.checkpoint import CheckpointService

        investigation_id = self._investigation()
        system = build_mock_system(self.store, self.root)
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=investigation_id,
            title="Restore fixture",
            claim="A claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )
        checkpoint_id = self._checkpoint(
            hypotheses=[
                {
                    "hypothesis_id": str(hypothesis["hypothesis_id"]),
                    "conclusion": "BOGUS",
                    "lifecycle": "CONCLUDED",
                }
            ]
        )
        with self.assertRaises(ValueError) as caught:
            CheckpointService(self.store).restore_live_state(checkpoint_id)
        self.assertIn("unrecognised hypothesis conclusion", str(caught.exception))

    def test_unrecognised_hypothesis_lifecycle_is_refused(self) -> None:
        from research_core.checkpoint import CheckpointService

        investigation_id = self._investigation()
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=investigation_id,
            title="Restore fixture",
            claim="A claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )
        checkpoint_id = self._checkpoint(
            hypotheses=[
                {
                    "hypothesis_id": str(hypothesis["hypothesis_id"]),
                    "conclusion": "UNRESOLVED",
                    "lifecycle": "BOGUS",
                }
            ]
        )
        with self.assertRaises(ValueError) as caught:
            CheckpointService(self.store).restore_live_state(checkpoint_id)
        self.assertIn("unrecognised hypothesis lifecycle", str(caught.exception))

    def test_update_feature_investigation_model_rejects_unknown_state(self) -> None:
        """A third writer of that column had no vocabulary check (DEF-060)."""
        investigation_id = self._investigation()
        with self.assertRaises(ValueError) as caught:
            self.store.update_feature_investigation_model(
                investigation_id,
                feature_model={"roles": []},
                state="TOTALLY_BOGUS",
                rationale="attempt",
            )
        self.assertIn("Unknown feature investigation state", str(caught.exception))

    def test_update_feature_investigation_model_accepts_reopened(self) -> None:
        """The production caller passes exactly this value."""
        investigation_id = self._investigation()
        updated = self.store.update_feature_investigation_model(
            investigation_id,
            feature_model={"roles": ["a", "b"]},
            state="REOPENED",
            rationale="Reconstructed by the independent reviewer.",
        )
        self.assertEqual(str(updated["state"]), "REOPENED")


if __name__ == "__main__":
    unittest.main()
