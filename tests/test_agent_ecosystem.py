"""Agent state is derived from tasks, so it cannot disagree with them.

The page shows what each specialist is doing. That state is not stored on the
agent -- it is a function of the tasks queued for its role. These tests pin the
derivation itself, because a wrong precedence here would be invisible: the page
would show a confident `IDLE` for an agent that is actually blocked.

Two things are worth stating about the mapping:

- The roster vocabulary and the task-role vocabulary are separate. `RECON` means
  the same thing in both, but `METHODOLOGY_RESEARCH` has no task role of its own and
  is advisory-only; the alias table is what stops a research specialist from
  silently inheriting the `LEARNING` queue and appearing to have run.
- Precedence is active > pending > terminal. A role with one running task and nine
  completed ones is RUNNING, not IDLE.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.agent_ecosystem import AgentEcosystem, AgentState
from research_core.domain import ScopeRule
from research_core.store import Store


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "ecosystem",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.ecosystem = AgentEcosystem(self.store)
        self._n = 0

    def _task(self, role: str, state: str = "QUEUED") -> str:
        self._n += 1
        task = self.store.create_agent_task(
            self.engagement_id,
            role=role,
            task_type=f"t{self._n}",
            task_input={},
        )
        task_id = str(task["task_id"])
        if state != "QUEUED":
            self.store.update_agent_task(task_id, state=state)
        return task_id

    def _snapshot(self, specialist_id: str):
        return next(
            item
            for item in self.ecosystem.snapshots(self.engagement_id)
            if item.specialist_id == specialist_id
        )


class VocabularyCoverageTests(unittest.TestCase):
    """The projection must classify every state the store can actually write.

    The two vocabularies drifted in separate modules, so a state added to the store
    could fall through to IDLE here -- reporting an unknown in-flight task as
    finished, which is the most reassuring possible answer.
    """

    def test_every_store_state_is_classified(self) -> None:
        from research_core.agent_ecosystem import (
            _ACTIVE_STATES,
            _PENDING_STATES,
            _TERMINAL_STATES,
        )
        from research_core.research_store import _AGENT_TASK_STATES

        classified = _ACTIVE_STATES | _PENDING_STATES | _TERMINAL_STATES
        self.assertEqual(set(_AGENT_TASK_STATES) - classified, set())

    def test_the_buckets_do_not_overlap(self) -> None:
        from research_core.agent_ecosystem import (
            _ACTIVE_STATES,
            _PENDING_STATES,
            _TERMINAL_STATES,
        )

        self.assertEqual(_ACTIVE_STATES & _PENDING_STATES, set())
        self.assertEqual(_ACTIVE_STATES & _TERMINAL_STATES, set())
        self.assertEqual(_PENDING_STATES & _TERMINAL_STATES, set())


class StateDerivationTests(_Base):
    def test_a_role_with_no_tasks_is_dormant(self) -> None:
        self.assertEqual(self._snapshot("RECON").state, AgentState.DORMANT)

    def test_a_running_task_makes_the_agent_running(self) -> None:
        self._task("RECON", "RUNNING")
        self.assertEqual(self._snapshot("RECON").state, AgentState.RUNNING)

    def test_a_queued_task_makes_the_agent_queued(self) -> None:
        self._task("RECON", "QUEUED")
        self.assertEqual(self._snapshot("RECON").state, AgentState.QUEUED)

    def test_a_ready_task_counts_as_queued(self) -> None:
        self._task("RECON", "READY")
        self.assertEqual(self._snapshot("RECON").state, AgentState.QUEUED)

    def test_a_blocked_most_recent_task_makes_the_agent_blocked(self) -> None:
        self._task("RECON", "BLOCKED")
        self.assertEqual(self._snapshot("RECON").state, AgentState.BLOCKED)

    def test_a_failed_most_recent_task_makes_the_agent_failed(self) -> None:
        self._task("RECON", "FAILED")
        self.assertEqual(self._snapshot("RECON").state, AgentState.FAILED)

    def test_all_terminal_tasks_make_the_agent_idle(self) -> None:
        self._task("RECON", "COMPLETED")
        self._task("RECON", "COMPLETED")
        self.assertEqual(self._snapshot("RECON").state, AgentState.IDLE)

    def test_running_outranks_a_queued_task(self) -> None:
        """Precedence: an active task defines the state, not a pending one."""
        self._task("RECON", "QUEUED")
        self._task("RECON", "RUNNING")
        self.assertEqual(self._snapshot("RECON").state, AgentState.RUNNING)

    def test_pending_outranks_a_completed_task(self) -> None:
        self._task("RECON", "COMPLETED")
        self._task("RECON", "QUEUED")
        self.assertEqual(self._snapshot("RECON").state, AgentState.QUEUED)

    def test_the_active_task_is_reported_not_just_the_state(self) -> None:
        task_id = self._task("RECON", "RUNNING")
        snapshot = self._snapshot("RECON")
        self.assertIsNotNone(snapshot.active_task)
        self.assertEqual(str(snapshot.active_task["task_id"]), task_id)

    def test_an_idle_agent_reports_no_active_task(self) -> None:
        self._task("RECON", "COMPLETED")
        self.assertIsNone(self._snapshot("RECON").active_task)


class CountTests(_Base):
    def test_counts_distinguish_queued_completed_and_failed(self) -> None:
        self._task("RECON", "QUEUED")
        self._task("RECON", "COMPLETED")
        self._task("RECON", "COMPLETED")
        self._task("RECON", "FAILED")
        snapshot = self._snapshot("RECON")
        self.assertEqual((snapshot.queued, snapshot.completed, snapshot.failed), (1, 2, 1))

    def test_tasks_for_other_roles_do_not_leak_into_the_counts(self) -> None:
        self._task("RECON", "COMPLETED")
        self._task("CRITIC", "COMPLETED")
        self.assertEqual(self._snapshot("RECON").completed, 1)
        self.assertEqual(self._snapshot("CRITIC").completed, 1)


class RosterCoverageTests(_Base):
    def test_every_roster_specialist_is_reported(self) -> None:
        from research_core.provider_readiness import SPECIALIST_ROSTER

        snapshots = self.ecosystem.snapshots(self.engagement_id)
        self.assertEqual(
            [item.specialist_id for item in snapshots],
            [item.specialist_id for item in SPECIALIST_ROSTER],
        )

    def test_an_advisory_specialist_does_not_inherit_another_roles_queue(self) -> None:
        """Event-driven advisory roles are not task queues behind another role."""
        self._task("RECON", "COMPLETED")
        self._task("LEARNING", "COMPLETED")
        self._task("ORCHESTRATOR", "COMPLETED")
        for identifier in (
            "METHODOLOGY_RESEARCH",
            "BLIND_SPOT_RESEARCH",
            "CROSS_AGENT_SYNTHESIS",
        ):
            snapshot = self._snapshot(identifier)
            self.assertEqual(snapshot.task_role, "EVENT_DRIVEN")
            self.assertEqual(snapshot.completed, 0)
            self.assertEqual(snapshot.state, AgentState.DORMANT)

    def test_event_driven_advisory_activity_is_projected_from_completion_events(self) -> None:
        self.store.publish_event(
            self.engagement_id,
            event_type="METHODOLOGY_RESEARCH_COMPLETED",
            aggregate_type="methodology_research",
            aggregate_id=self.engagement_id,
            payload={
                "findings": 2,
                "provider": "local-synthetic-methodology",
                "external_access": False,
                "advisory_only": True,
            },
        )
        snapshot = self._snapshot("METHODOLOGY_RESEARCH")
        self.assertEqual(snapshot.state, AgentState.IDLE)
        self.assertEqual(snapshot.completed, 1)
        timeline = self.ecosystem.activity(
            self.engagement_id, "METHODOLOGY_RESEARCH"
        )
        self.assertEqual(len(timeline), 1)
        self.assertEqual(timeline[0]["task_type"], "METHODOLOGY_RESEARCH_COMPLETED")
        self.assertIn("findings=2", timeline[0]["detail"])
        # A LEARNING task does not leak into the event-driven projection.
        self._task("LEARNING", "COMPLETED")
        self.assertEqual(self._snapshot("METHODOLOGY_RESEARCH").completed, 1)

    def test_the_model_flag_matches_the_roster(self) -> None:
        from research_core.provider_readiness import SPECIALIST_ROSTER

        by_id = {item.specialist_id: item for item in SPECIALIST_ROSTER}
        for snapshot in self.ecosystem.snapshots(self.engagement_id):
            self.assertEqual(
                snapshot.uses_model_provider,
                by_id[snapshot.specialist_id].uses_model_provider,
            )


class DelegationEdgeTests(_Base):
    def test_a_recorded_dependency_becomes_an_edge(self) -> None:
        parent = self._task("RECON", "RUNNING")
        child = self._task("HYPOTHESIS")
        self.store.add_task_dependency(child, parent)
        edges = self.ecosystem.delegation_edges(self.engagement_id)
        self.assertEqual(len(edges), 1)
        self.assertEqual((edges[0]["from"], edges[0]["to"]), ("RECON", "HYPOTHESIS"))

    def test_no_dependency_means_no_edge(self) -> None:
        self._task("RECON")
        self._task("HYPOTHESIS")
        self.assertEqual(self.ecosystem.delegation_edges(self.engagement_id), [])

    def test_an_edge_carries_the_child_state_for_rendering(self) -> None:
        parent = self._task("RECON", "RUNNING")
        child = self._task("HYPOTHESIS", "BLOCKED")
        self.store.add_task_dependency(child, parent)
        edge = self.ecosystem.delegation_edges(self.engagement_id)[0]
        self.assertEqual(edge["state"], "BLOCKED")


class ActivityTests(_Base):
    def test_a_task_appears_in_its_agents_timeline(self) -> None:
        self._task("CRITIC", "QUEUED")
        timeline = self.ecosystem.activity(self.engagement_id, "CRITIC")
        self.assertEqual(len(timeline), 1)
        self.assertEqual(timeline[0]["kind"], "TASK")

    def test_task_state_transition_events_are_merged_into_the_timeline(self) -> None:
        task_id = self._task("CRITIC", "RUNNING")
        timeline = self.ecosystem.activity(self.engagement_id, "CRITIC")
        self.assertEqual(timeline[0]["kind"], "TASK")
        transitions = [item for item in timeline if item["kind"] == "EVENT"]
        self.assertTrue(transitions)
        self.assertTrue(
            all(item["task_id"] == task_id for item in transitions)
        )
        self.assertEqual(transitions[-1]["state"], "RUNNING")

    def test_another_agents_task_does_not_appear(self) -> None:
        self._task("RECON", "RUNNING")
        self.assertEqual(self.ecosystem.activity(self.engagement_id, "CRITIC"), [])

    def test_the_timeline_is_ordered_oldest_first(self) -> None:
        self._task("CRITIC", "COMPLETED")
        self._task("CRITIC", "RUNNING")
        timeline = self.ecosystem.activity(self.engagement_id, "CRITIC")
        self.assertEqual(timeline, sorted(timeline, key=lambda item: item["at"]))

    def test_an_unknown_specialist_is_a_key_error_not_an_empty_list(self) -> None:
        """Silently returning [] would hide a typo in an agent identifier."""
        with self.assertRaises(KeyError):
            self.ecosystem.activity(self.engagement_id, "NOT_AN_AGENT")
