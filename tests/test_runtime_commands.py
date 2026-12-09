"""The Dashboard's command channel: issued, claimed, performed, reported.

The property under test is not "the endpoint accepts a form". It is that a command
shown as done was actually performed by a runtime, and a command that was not
performed is never shown as done.

That distinction is the whole design. The Dashboard and Zetsu are separate processes
under OpenCode, under the CLI, and when run beside one another. The browser cannot
reach into a running investigation, so it leaves a request; only the runtime can turn
a request into a state change. A dashboard that reports "paused" because a button was
clicked, rather than because a runtime paused something, is lying about the system.

So the tests are mostly about the gaps: between issuing and claiming, between two
runtimes racing for one command, and between a command that succeeded and one that
failed for a reason the researcher needs to read.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.runtime_commands import RuntimeCommandRunner
from research_core.store import Store


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "cmd", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, root)

    def _runner(self, name: str = "runtime-1") -> RuntimeCommandRunner:
        return RuntimeCommandRunner(self.store, self.system, claimed_by=name)

    def _issue(self, kind: str, *, rationale: str = "scope review", **payload):
        return self.store.issue_runtime_command(
            self.engagement_id,
            kind=kind,
            payload=payload,
            issued_by="researcher-1",
            rationale=rationale,
        )


class LifecycleTests(_Base):
    def test_an_issued_command_starts_pending(self) -> None:
        command = self._issue("PAUSE_TASKS")
        self.assertEqual(command["status"], "PENDING")
        self.assertIsNone(command["finished_at"])

    def test_a_claim_is_exclusive(self) -> None:
        """Two runtimes must not both perform one pause."""
        command = self._issue("PAUSE_TASKS")
        first = self.store.claim_runtime_command(
            command["command_id"], claimed_by="runtime-1"
        )
        second = self.store.claim_runtime_command(
            command["command_id"], claimed_by="runtime-2"
        )
        self.assertEqual(first["status"], "CLAIMED")
        self.assertIsNone(second)

    def test_only_a_claimed_command_can_complete(self) -> None:
        """Completing something nobody claimed would be a fabricated result."""
        command = self._issue("PAUSE_TASKS")
        with self.assertRaises(ValueError):
            self.store.complete_runtime_command(command["command_id"])

    def test_a_command_cannot_complete_twice(self) -> None:
        command = self._issue("PAUSE_TASKS")
        self.store.claim_runtime_command(command["command_id"], claimed_by="r1")
        self.store.complete_runtime_command(command["command_id"], result={"n": 1})
        with self.assertRaises(ValueError):
            self.store.complete_runtime_command(command["command_id"])

    def test_an_unknown_status_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.store.list_runtime_commands(self.engagement_id, status="DONE")

    def test_a_command_requires_a_kind_and_an_issuer(self) -> None:
        with self.assertRaises(ValueError):
            self.store.issue_runtime_command(
                self.engagement_id, kind="", issued_by="r"
            )
        with self.assertRaises(ValueError):
            self.store.issue_runtime_command(
                self.engagement_id, kind="PAUSE_TASKS", issued_by=""
            )

    def test_a_command_for_a_missing_engagement_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.store.issue_runtime_command(
                "eng_missing", kind="PAUSE_TASKS", issued_by="r"
            )


class RunnerTests(_Base):
    def test_draining_completes_the_command(self) -> None:
        command = self._issue("PAUSE_TASKS")
        outcomes = self._runner().drain(self.engagement_id)
        self.assertEqual(len(outcomes), 1)
        self.assertEqual(outcomes[0].status, "COMPLETED")
        stored = self.store.get_runtime_command(command["command_id"])
        self.assertEqual(stored["status"], "COMPLETED")

    def test_a_second_drain_finds_nothing(self) -> None:
        """A performed command must not be performed again."""
        self._issue("PAUSE_TASKS")
        self._runner().drain(self.engagement_id)
        self.assertEqual(self._runner("runtime-2").drain(self.engagement_id), [])

    def test_a_command_without_a_rationale_fails_rather_than_acting(self) -> None:
        """An unattributed state change must not happen quietly.

        The rationale is not decoration: the timeline is how the next person learns
        why a task stopped. A command that cannot produce one is failed and the
        reason is recorded, which is the opposite of acting anyway.
        """
        self._issue("PAUSE_TASKS", rationale="")
        outcome = self._runner().drain(self.engagement_id)[0]
        self.assertEqual(outcome.status, "FAILED")
        self.assertIn("rationale", str(outcome.result.get("reason", "")))

    def test_an_unimplemented_command_fails_with_a_reason(self) -> None:
        """A silently dropped command looks identical to a successful one."""
        self._issue("NOT_A_REAL_VERB", rationale="x")
        outcome = self._runner().drain(self.engagement_id)[0]
        self.assertEqual(outcome.status, "FAILED")
        self.assertIn("NOT_A_REAL_VERB", str(outcome.result.get("reason", "")))

    def test_a_failure_is_recorded_not_swallowed(self) -> None:
        command = self._issue("CANCEL_TASK", task_id="task_does_not_exist")
        outcome = self._runner().drain(self.engagement_id)[0]
        self.assertEqual(outcome.status, "FAILED")
        stored = self.store.get_runtime_command(command["command_id"])
        self.assertEqual(stored["status"], "FAILED")
        self.assertIn("error", json.loads(stored["result_json"]))

    def test_each_completion_publishes_an_event(self) -> None:
        """The Dashboard learns the outcome through the stream it issued on."""
        self._issue("PAUSE_TASKS")
        self._runner().drain(self.engagement_id)
        events = [
            item
            for item in self.store.events_after(self.engagement_id, 0, limit=500)
            if item.get("event_type") == "RUNTIME_COMMAND_COMPLETED"
        ]
        self.assertEqual(len(events), 1)
        payload = json.loads(events[0]["payload_json"])
        self.assertEqual(payload["kind"], "PAUSE_TASKS")
        self.assertEqual(payload["performed_by"], "runtime-1")

    def test_a_runner_requires_an_identity(self) -> None:
        with self.assertRaises(ValueError):
            RuntimeCommandRunner(self.store, self.system, claimed_by="  ")

    def test_drain_is_bounded(self) -> None:
        """An unbounded drain would hold the process while commands kept arriving."""
        for _ in range(5):
            self._issue("PAUSE_TASKS", rationale="batch")
        outcomes = self._runner().drain(self.engagement_id, limit=2)
        self.assertEqual(len(outcomes), 2)
        self.assertEqual(
            len(self.store.list_runtime_commands(self.engagement_id, status="PENDING")),
            3,
        )


class VerbTests(_Base):
    def test_pausing_the_engagement_moves_it_to_paused(self) -> None:
        self._issue("REQUEST_PAUSE_ENGAGEMENT", rationale="reviewing scope")
        outcome = self._runner().drain(self.engagement_id)[0]
        self.assertEqual(outcome.status, "COMPLETED")
        self.assertEqual(
            self.store.get_engagement(self.engagement_id).state.value, "PAUSED"
        )

    def test_resuming_from_paused_is_allowed(self) -> None:
        self._issue("REQUEST_PAUSE_ENGAGEMENT", rationale="reviewing scope")
        self._runner().drain(self.engagement_id)
        self._issue("REQUEST_RESUME_ENGAGEMENT", rationale="review complete")
        outcome = self._runner().drain(self.engagement_id)[0]
        self.assertEqual(outcome.status, "COMPLETED")
        self.assertEqual(
            self.store.get_engagement(self.engagement_id).state.value, "ACTIVE"
        )

    def test_an_illegal_lifecycle_transition_fails_cleanly(self) -> None:
        """The Dashboard must not be able to skip a transition the store forbids."""
        self.store.complete_engagement(self.engagement_id, reason="done")
        self._issue("REQUEST_PAUSE_ENGAGEMENT", rationale="too late")
        outcome = self._runner().drain(self.engagement_id)[0]
        self.assertEqual(outcome.status, "FAILED")


class StoreSeparationTests(_Base):
    def test_the_browser_executed_queue_and_the_runtime_queue_are_distinct(self) -> None:
        """Two different questions, two different tables.

        `researcher_commands` records a command the browser executed itself.
        `runtime_commands` records a request the *running system* performs. Merging
        them would make "the server accepted this" indistinguishable from "Zetsu
        did this".
        """
        import sqlite3

        connection = sqlite3.connect(
            str(Path(self.temp.name) / "state.sqlite3")
        )
        try:
            names = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type = 'table'"
                )
            }
        finally:
            connection.close()
        self.assertIn("researcher_commands", names)
        self.assertIn("runtime_commands", names)
