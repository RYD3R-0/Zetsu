"""Agent controls act only from states where the action makes sense.

`update_agent_task` accepts any state in the closed vocabulary, so it will happily
write COMPLETED -> RUNNING. That is right for the orchestrator, which knows what it
is doing, and wrong for a dashboard where a mis-click must not resurrect finished
work. These tests pin the human boundary, not the store's mechanism.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.agent_control import AgentControl, ControlRefused
from research_core.domain import ScopeRule
from research_core.store import Store


class AgentControlTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "control",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.control = AgentControl(self.store)
        self._n = 0

    def _task(self, state: str) -> str:
        self._n += 1
        task = self.store.create_agent_task(
            self.engagement_id,
            role="EXECUTION",
            task_type=f"t{self._n}",
            task_input={},
        )
        task_id = str(task["task_id"])
        if state != "QUEUED":
            self.store.update_agent_task(task_id, state=state)
        return task_id

    def _state(self, task_id: str) -> str:
        return str(self.store.get_agent_task(task_id)["state"])

    def _apply(self, task_id, **kwargs):
        """Call `apply` scoped to this engagement, as the route does.

        Scoping is mandatory, so the tests must supply it for the same reason the
        route does; omitting it would test a call shape that cannot occur.
        """
        return self.control.apply(
            task_id, engagement_id=self.engagement_id, **kwargs
        )

    # -- the allowed transitions -------------------------------------------
    def test_a_running_task_can_be_paused(self) -> None:
        task_id = self._task("RUNNING")
        result = self._apply(
            task_id, action="PAUSE", actor="researcher-1", rationale="checking scope"
        )
        self.assertEqual(result.to_state, "BLOCKED")
        self.assertEqual(self._state(task_id), "BLOCKED")

    def test_a_researcher_paused_task_can_be_resumed(self) -> None:
        task_id = self._task("RUNNING")
        self._apply(task_id, action="PAUSE", actor="r", rationale="x")
        result = self._apply(
            task_id, action="RESUME", actor="r", rationale="scope confirmed"
        )
        self.assertEqual(result.to_state, "READY")

    def test_a_system_blocked_task_cannot_be_resumed(self) -> None:
        """BLOCKED is shared with the orchestrator, which blocks for a real reason.

        Resuming it from the dashboard would silently discard that reason, so the
        rule is enforced on the single-task path as well as the bulk one.
        """
        task_id = self._task("BLOCKED")
        with self.assertRaises(ControlRefused) as caught:
            self._apply(task_id, action="RESUME", actor="r", rationale="x")
        self.assertIn("blocked by the system", str(caught.exception))
        self.assertEqual(self._state(task_id), "BLOCKED")

    def test_a_queued_task_can_be_cancelled(self) -> None:
        task_id = self._task("QUEUED")
        self._apply(task_id, action="CANCEL", actor="r", rationale="not needed")
        self.assertEqual(self._state(task_id), "CANCELLED")

    def test_a_failed_task_can_be_retried(self) -> None:
        task_id = self._task("FAILED")
        self._apply(task_id, action="RETRY", actor="r", rationale="transient")
        self.assertEqual(self._state(task_id), "READY")

    # -- the refusals that matter ------------------------------------------
    def test_a_completed_task_cannot_be_paused_or_resumed(self) -> None:
        """The mis-click this guard exists to stop."""
        task_id = self._task("COMPLETED")
        for action in ("PAUSE", "RESUME", "RETRY"):
            with self.assertRaises(ControlRefused) as caught:
                self._apply(task_id, action=action, actor="r", rationale="x")
            self.assertIn("completed or cancelled task is final", str(caught.exception))
        self.assertEqual(self._state(task_id), "COMPLETED")

    def test_a_cancelled_task_cannot_be_resumed(self) -> None:
        task_id = self._task("QUEUED")
        self._apply(task_id, action="CANCEL", actor="r", rationale="no")
        with self.assertRaises(ControlRefused):
            self._apply(task_id, action="RESUME", actor="r", rationale="x")
        self.assertEqual(self._state(task_id), "CANCELLED")

    def test_a_running_task_cannot_be_resumed(self) -> None:
        task_id = self._task("RUNNING")
        with self.assertRaises(ControlRefused) as caught:
            self._apply(task_id, action="RESUME", actor="r", rationale="x")
        self.assertIn("not permitted from RUNNING", str(caught.exception))

    def test_a_ready_task_cannot_be_paused(self) -> None:
        """Ready work has not started; 'pause' would be indistinguishable from queued."""
        task_id = self._task("READY")
        with self.assertRaises(ControlRefused):
            self._apply(task_id, action="PAUSE", actor="r", rationale="x")

    def test_an_unknown_action_is_refused(self) -> None:
        task_id = self._task("RUNNING")
        with self.assertRaises(ControlRefused):
            self._apply(task_id, action="SUSPEND", actor="r", rationale="x")

    def test_a_rationale_is_required(self) -> None:
        task_id = self._task("RUNNING")
        with self.assertRaises(ControlRefused) as caught:
            self._apply(task_id, action="PAUSE", actor="r", rationale="  ")
        self.assertIn("rationale", str(caught.exception))
        self.assertEqual(self._state(task_id), "RUNNING")

    def test_an_actor_is_required(self) -> None:
        task_id = self._task("RUNNING")
        with self.assertRaises(ControlRefused):
            self._apply(task_id, action="PAUSE", actor="", rationale="x")

    # -- what the page renders from ----------------------------------------
    def test_allowed_actions_match_the_backend_rules(self) -> None:
        task_id = self._task("RUNNING")
        actions = self.control.allowed_actions(self.store.get_agent_task(task_id))
        self.assertIn("PAUSE", actions)
        self.assertIn("CANCEL", actions)
        self.assertNotIn("RESUME", actions)

    def test_a_completed_task_offers_no_actions(self) -> None:
        task_id = self._task("COMPLETED")
        self.assertEqual(
            self.control.allowed_actions(self.store.get_agent_task(task_id)), ()
        )

    # -- bulk controls -----------------------------------------------------
    def test_pause_all_pauses_running_tasks_only(self) -> None:
        running = [self._task("RUNNING") for _ in range(3)]
        queued = self._task("QUEUED")
        results = self.control.pause_engagement_agents(
            self.engagement_id, actor="r", rationale="incident"
        )
        self.assertEqual(len(results), 3)
        for task_id in running:
            self.assertEqual(self._state(task_id), "BLOCKED")
        self.assertEqual(self._state(queued), "QUEUED")

    def test_resume_all_does_not_release_a_task_blocked_by_the_system(self) -> None:
        """A task the orchestrator blocked for a real reason must stay blocked."""
        paused = self._task("RUNNING")
        self._apply(paused, action="PAUSE", actor="r", rationale="x")
        system_blocked = self._task("BLOCKED")  # blocked with no control record
        results = self.control.resume_all_blocked(
            self.engagement_id, actor="r", rationale="clear"
        )
        self.assertEqual([r.task_id for r in results], [paused])
        self.assertEqual(self._state(system_blocked), "BLOCKED")

    def test_a_control_operation_preserves_the_tasks_own_output(self) -> None:
        """`update_agent_task` replaces output_json, so the control write must merge.

        A pause that erased the task's result would destroy work an operator paused
        in order to look at.
        """
        task_id = self._task("RUNNING")
        self.store.update_agent_task(
            task_id, state="RUNNING", output={"result": "in progress", "count": 7}
        )
        self._apply(task_id, action="PAUSE", actor="r", rationale="checking")
        output = json.loads(str(self.store.get_agent_task(task_id)["output_json"]))
        self.assertEqual(output["result"], "in progress")
        self.assertEqual(output["count"], 7)
        self.assertEqual(output["__human_control__"]["action"], "PAUSE")

    def test_the_pause_record_is_visible_to_the_bulk_reader(self) -> None:
        """The marker must round-trip through output_json, not live only in memory."""
        task_id = self._task("RUNNING")
        self._apply(task_id, action="PAUSE", actor="r", rationale="x")
        task = self.store.get_agent_task(task_id)
        self.assertEqual(
            json.loads(str(task["output_json"]))["__human_control__"]["action"],
            "PAUSE",
        )
        self.assertTrue(self.control._paused_by_human(task))

    def test_a_task_output_key_named_control_cannot_forge_a_pause(self) -> None:
        """Task output is handler-produced, so it cannot be trusted as a marker.

        A payload that happens to contain `control: "PAUSE"` must not make a
        system-blocked task resumable; the marker is namespaced for this reason.
        """
        task_id = self._task("BLOCKED")
        self.store.update_agent_task(
            task_id, state="BLOCKED", output={"control": "PAUSE", "result": "x"}
        )
        with self.assertRaises(ControlRefused):
            self._apply(task_id, action="RESUME", actor="r", rationale="x")
        self.assertEqual(self._state(task_id), "BLOCKED")

    def test_a_task_from_another_engagement_cannot_be_controlled(self) -> None:
        other = self.store.create_engagement(
            "other",
            [ScopeRule.from_origin("https://other.test", source_reference="t")],
        )
        foreign = self.store.create_agent_task(
            other.engagement_id, role="EXECUTION", task_type="foreign", task_input={}
        )
        foreign_id = str(foreign["task_id"])
        self.store.update_agent_task(foreign_id, state="RUNNING")
        with self.assertRaises(ControlRefused) as caught:
            self._apply(
                foreign_id,
                action="CANCEL",
                actor="r",
                rationale="x"
            )
        self.assertIn("not part of this Engagement", str(caught.exception))
        self.assertEqual(self._state(foreign_id), "RUNNING")

    def test_an_unknown_task_id_is_a_clean_refusal_not_a_crash(self) -> None:
        with self.assertRaises(KeyError):
            self._apply(
                "does-not-exist", action="CANCEL", actor="r", rationale="x"
            )

    def test_resume_is_not_offered_for_a_system_block(self) -> None:
        """Rendering asks the same question the backend enforces."""
        task_id = self._task("BLOCKED")
        actions = self.control.allowed_actions(self.store.get_agent_task(task_id))
        self.assertNotIn("RESUME", actions)
        self.assertIn("CANCEL", actions)

    def test_resume_is_offered_for_a_researcher_pause(self) -> None:
        task_id = self._task("RUNNING")
        self._apply(task_id, action="PAUSE", actor="r", rationale="x")
        actions = self.control.allowed_actions(self.store.get_agent_task(task_id))
        self.assertIn("RESUME", actions)

    def test_an_unscoped_call_is_refused_rather_than_bypassing_scope(self) -> None:
        """Fail closed: no engagement means no control, not "any engagement"."""
        task_id = self._task("RUNNING")
        with self.assertRaises(ControlRefused) as caught:
            self.control.apply(task_id, action="PAUSE", actor="r", rationale="x")
        self.assertIn("requires an Engagement", str(caught.exception))
        self.assertEqual(self._state(task_id), "RUNNING")

    def test_a_secret_in_a_control_rationale_is_redacted_before_storage(self) -> None:
        """The control form is also free text, so it needs the same treatment."""
        task_id = self._task("RUNNING")
        self._apply(
            task_id,
            action="PAUSE",
            actor="r",
            rationale="checking, key sk-ant-abcdefghij1234567890",
        )
        stored = str(self.store.get_agent_task(task_id)["output_json"])
        self.assertNotIn("sk-ant", stored)
        self.assertIn("REDACTED", stored)

    def test_a_non_string_actor_is_refused_not_a_crash(self) -> None:
        task_id = self._task("RUNNING")
        with self.assertRaises(ControlRefused):
            self._apply(task_id, action="PAUSE", actor=None, rationale="x")
        self.assertEqual(self._state(task_id), "RUNNING")

    def test_a_control_refusal_is_a_value_error_so_a_route_can_map_it(self) -> None:
        """The view layer maps refusals; they must be catchable by type."""
        task_id = self._task("COMPLETED")
        with self.assertRaises(ValueError):
            self._apply(task_id, action="PAUSE", actor="r", rationale="x")

    def test_an_empty_rationale_is_refused_before_any_state_change(self) -> None:
        task_id = self._task("RUNNING")
        with self.assertRaises(ControlRefused):
            self._apply(task_id, action="PAUSE", actor="r", rationale="   ")
        self.assertEqual(self._state(task_id), "RUNNING")

    def test_the_bulk_pause_requires_actor_and_rationale(self) -> None:
        self._task("RUNNING")
        with self.assertRaises(ControlRefused):
            self.control.pause_engagement_agents(
                self.engagement_id, actor="", rationale="x"
            )

    def test_a_control_operation_is_attributed_in_the_task_output(self) -> None:
        task_id = self._task("RUNNING")
        self._apply(
            task_id, action="PAUSE", actor="researcher-1", rationale="scope check"
        )
        output = json.loads(str(self.store.get_agent_task(task_id)["output_json"]))
        record = output["__human_control__"]
        self.assertEqual(record["action"], "PAUSE")
        self.assertEqual(record["actor"], "researcher-1")
        self.assertEqual(record["rationale"], "scope check")
