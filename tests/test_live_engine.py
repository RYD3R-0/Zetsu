"""The methodology live engine: phase scheduling, budgets, dispositions, gates.

The unit tests use a stub orchestrator with a real persisted Engagement so the
phase loop, budget accounting, telemetry and refusals are exercised without a
network. A separate integration test exercises the engine with the real live
orchestrator against the loopback lab.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.domain import ScopeRule
from research_core.live_engine import (
    LiveEngineRefused,
    MethodologyLiveEngine,
    normalize_phase_selection,
)
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from research_core import live_transport


class _LiveRuntime:
    is_mock = False


class _StubOrchestrator:
    def __init__(self, store, *, sweeps=None, on_plan=None, on_sweep=None):
        self.store = store
        self.execution_engine = type("Engine", (), {"runtime": _LiveRuntime()})()
        self.sweeps = sweeps or {}
        self.on_plan = on_plan
        self.on_sweep = on_sweep
        self.plan_calls = 0
        self.calls: list[dict] = []

    def run_mock_engagement(self, engagement_id):
        self.plan_calls += 1
        if self.on_plan is not None:
            self.on_plan(self.store, engagement_id)
        return type("Summary", (), {"findings": 0})()

    def run_live_class_sweep(self, engagement_id, **kwargs):
        self.calls.append(kwargs)
        if self.on_sweep is not None:
            self.on_sweep(self.store, engagement_id, kwargs)
        phases = kwargs.get("phases")
        key = phases[0] if phases else None
        return self.sweeps.get(
            key,
            {
                "status": "COMPLETED",
                "selected": 0,
                "executed": 0,
                "findings": [],
                "reports": [],
                "skipped": [],
            },
        )


def _approved_engagement(store: Store) -> str:
    engagement = store.create_engagement(
        "live-engine",
        [
            ScopeRule.from_origin(
                "https://app.example.test", source_reference="unit fixture"
            )
        ],
    )
    engagement_id = engagement.engagement_id
    store.activate_engagement(
        engagement_id, f"ACTIVATE {engagement_id}"
    )
    program = store.create_program(
        engagement_id,
        name="Local",
        platform="local",
        source_reference="unit fixture",
        roe={"mode": "mock-only", "allowed_origin": "https://app.example.test"},
    )
    store.approve_program(str(program["program_id"]))
    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name="Local",
        source_reference="unit fixture",
        text=(
            "# Local\n## In scope\n- app.example.test\n"
            "## Rules\n- Only GET and HEAD requests are permitted\n"
            "- 6000 requests per minute\n"
        ),
    )
    ingestor.review(
        policy["policy_id"],
        reviewer="tester",
        role="RESEARCHER",
        rationale="unit test",
    )
    return engagement_id


class PhaseSelectionTests(unittest.TestCase):
    def test_empty_selection_means_all_phases(self) -> None:
        self.assertEqual(normalize_phase_selection(""), ())
        self.assertEqual(normalize_phase_selection(()), ())

    def test_comma_string_and_iterable_are_normalized(self) -> None:
        self.assertEqual(normalize_phase_selection("8,1,1"), (1, 8))
        self.assertEqual(normalize_phase_selection([4, 8]), (4, 8))

    def test_invalid_phase_is_refused(self) -> None:
        for bad in ("0", "23", "x", ["1", "x"]):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    normalize_phase_selection(bad)


class LiveEngineUnitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        self.engagement_id = _approved_engagement(self.store)

    def _enable_transport(self):
        patcher = mock.patch.object(live_transport, "LIVE_TRANSPORT_ENABLED", True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_refuses_while_the_live_transport_is_disabled(self) -> None:
        with mock.patch.object(
            live_transport, "LIVE_TRANSPORT_ENABLED", False
        ):
            orchestrator = _StubOrchestrator(self.store)
            with self.assertRaises(LiveEngineRefused) as raised:
                MethodologyLiveEngine(self.store, orchestrator).run(
                    self.engagement_id, phases=(1,), plan=False
                )
        self.assertIn("LIVE_TRANSPORT_ENABLED", str(raised.exception))
        self.assertEqual(orchestrator.calls, [])

    def test_refuses_a_mock_or_missing_execution_runtime(self) -> None:
        self._enable_transport()
        orchestrator = _StubOrchestrator(self.store)
        orchestrator.execution_engine = type("Engine", (), {"runtime": None})()
        with self.assertRaises(LiveEngineRefused):
            MethodologyLiveEngine(self.store, orchestrator).run(
                self.engagement_id, phases=(1,), plan=False
            )

    def test_phase_scheduling_dispositions_budget_and_events(self) -> None:
        self._enable_transport()
        sweeps = {
            1: {
                "status": "COMPLETED",
                "selected": 2,
                "executed": 2,
                "findings": [{"finding_id": "f1"}],
                "reports": [],
                "skipped": [],
            },
            8: {
                "status": "COMPLETED",
                "selected": 1,
                "executed": 1,
                "findings": [],
                "reports": [],
                "skipped": [],
            },
        }
        orchestrator = _StubOrchestrator(self.store, sweeps=sweeps)
        result = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id,
            phases=(1, 9, 8, 13, 20, 21, 22),
            plan=False,
            max_hypotheses=3,
        )
        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["selected"], 3)
        self.assertEqual(
            result["budget"],
            {
                "max_hypotheses": 3,
                "used": 3,
                "remaining": 0,
                # Phase 9 has a live-enabled class now (AZ-07), so the budget
                # reaching zero before that phase is genuine exhaustion.
                "exhausted": True,
                "overrun": False,
            },
        )
        outcomes = {item["phase"]: item for item in result["phases"]}
        self.assertEqual(outcomes[1]["status"], "COMPLETED")
        self.assertEqual(outcomes[1]["findings"], 1)
        self.assertEqual(outcomes[9]["status"], "SKIPPED")
        self.assertIn("budget", outcomes[9]["reason"].lower())
        self.assertEqual(outcomes[8]["status"], "COMPLETED")
        self.assertEqual(outcomes[13]["status"], "SKIPPED")
        self.assertIn("No Zetsu subclass", outcomes[13]["reason"])
        self.assertEqual(outcomes[20]["status"], "COMPLETED")
        self.assertEqual(outcomes[21]["status"], "DEFERRED")
        self.assertEqual(outcomes[22]["status"], "SKIPPED")
        # Only phases with live classes were swept, each with its own filter.
        self.assertEqual([call["phases"] for call in orchestrator.calls], [(1,), (8,)])
        self.assertTrue(all(call["max_hypotheses"] <= 3 for call in orchestrator.calls))
        # A budget smaller than the next phase's selection stops further sweeps.
        events = [
            item["event_type"]
            for item in self.store.list_system_events(self.engagement_id)
        ]
        self.assertIn("LIVE_ENGINE_STARTED", events)
        self.assertIn("LIVE_ENGINE_PHASE_STARTED", events)
        self.assertIn("LIVE_ENGINE_PHASE_COMPLETED", events)
        self.assertIn("LIVE_ENGINE_COMPLETED", events)

    def test_budget_exhaustion_skips_later_phases(self) -> None:
        self._enable_transport()
        sweeps = {
            1: {
                "status": "COMPLETED",
                "selected": 5,
                "executed": 5,
                "findings": [],
                "reports": [],
                "skipped": [],
            }
        }
        orchestrator = _StubOrchestrator(self.store, sweeps=sweeps)
        result = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id, phases=(1, 8), plan=False, max_hypotheses=5
        )
        outcomes = {item["phase"]: item for item in result["phases"]}
        self.assertEqual(outcomes[8]["status"], "SKIPPED")
        self.assertIn("budget", outcomes[8]["reason"].lower())
        self.assertEqual(result["reason"], "BUDGET_EXHAUSTED")
        self.assertTrue(result["budget"]["exhausted"])
        self.assertEqual(len(orchestrator.calls), 1)

    def test_a_budget_overrun_stops_later_phases_and_is_flagged(self) -> None:
        self._enable_transport()
        sweeps = {
            1: {
                "status": "COMPLETED",
                "selected": 6,
                "executed": 6,
                "findings": [],
                "reports": [],
                "skipped": [],
            }
        }
        orchestrator = _StubOrchestrator(self.store, sweeps=sweeps)
        result = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id, phases=(1, 8), plan=False, max_hypotheses=3
        )
        self.assertTrue(result["budget"]["overrun"])
        self.assertEqual(result["budget"]["remaining"], 0)
        outcomes = {item["phase"]: item for item in result["phases"]}
        self.assertEqual(outcomes[8]["status"], "SKIPPED")
        self.assertIn("budget", outcomes[8]["reason"].lower())
        self.assertEqual(len(orchestrator.calls), 1)

    def test_cross_cutting_phases_derive_from_evidence(self) -> None:
        self._enable_transport()
        orchestrator = _StubOrchestrator(self.store)
        empty = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id, phases=(20, 21), plan=False
        )
        outcomes = {item["phase"]: item for item in empty["phases"]}
        self.assertEqual(outcomes[20]["status"], "SKIPPED")
        self.assertEqual(outcomes[21]["status"], "DEFERRED")

        no_reports = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id,
            phases=(22,),
            plan=False,
            draft_reports=True,
        )
        self.assertEqual(no_reports["phases"][0]["status"], "SKIPPED")
        self.assertIn("No verified finding", no_reports["phases"][0]["reason"])

    def test_refused_sweep_without_metrics_and_sweep_exception_are_recorded(self) -> None:
        self._enable_transport()
        refused = _StubOrchestrator(
            self.store, sweeps={1: {"status": "REFUSED", "reason": "policy"}}
        )
        result = MethodologyLiveEngine(self.store, refused).run(
            self.engagement_id, phases=(1, 8), plan=False
        )
        self.assertEqual(result["status"], "STOPPED")
        self.assertEqual(result["reason"], "REFUSED")
        outcomes = {item["phase"]: item for item in result["phases"]}
        self.assertEqual(outcomes[1]["status"], "BLOCKED")
        self.assertEqual(outcomes[8]["status"], "STOPPED")
        events = [
            item["event_type"]
            for item in self.store.list_system_events(self.engagement_id)
        ]
        self.assertIn("LIVE_ENGINE_STOPPED", events)

        failing = _StubOrchestrator(self.store)
        failing.run_live_class_sweep = mock.Mock(side_effect=RuntimeError("boom"))
        failed = MethodologyLiveEngine(self.store, failing).run(
            self.engagement_id, phases=(1, 8), plan=False
        )
        self.assertEqual(failed["status"], "STOPPED")
        self.assertEqual(failed["reason"], "EXCEPTION")
        outcomes = {item["phase"]: item for item in failed["phases"]}
        self.assertEqual(outcomes[1]["status"], "FAILED")
        self.assertIn("EXCEPTION", outcomes[1]["reason"])
        self.assertEqual(outcomes[8]["status"], "STOPPED")

    def test_invalid_input_is_refused_before_resume(self) -> None:
        self._enable_transport()
        self.store.pause_engagement(self.engagement_id, reason="paused")
        orchestrator = _StubOrchestrator(self.store)
        with self.assertRaises(ValueError):
            MethodologyLiveEngine(self.store, orchestrator).run(
                self.engagement_id,
                phases="bogus",
                plan=False,
                resume=True,
            )
        self.assertEqual(
            self.store.get_engagement(self.engagement_id).state.value, "PAUSED"
        )
        for value in (True, "5"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    MethodologyLiveEngine(self.store, orchestrator).run(
                        self.engagement_id,
                        phases=(1,),
                        plan=False,
                        max_hypotheses=value,  # type: ignore[arg-type]
                    )

    def test_planning_runs_and_resumes_before_sweeps(self) -> None:
        self._enable_transport()

        def pause(store, engagement_id):
            store.pause_engagement(engagement_id, reason="after planning")

        orchestrator = _StubOrchestrator(self.store, on_plan=pause)
        result = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id, phases=(1,), plan=True
        )
        self.assertEqual(orchestrator.plan_calls, 1)
        self.assertTrue(result["resumed"])
        self.assertEqual(self.store.get_engagement(self.engagement_id).state.value, "ACTIVE")

    def test_kill_switch_mid_run_stops_remaining_phases(self) -> None:
        self._enable_transport()

        def activate_after_phase_one(store, engagement_id, kwargs):
            if kwargs.get("phases") == (1,):
                store.set_global_kill_switch(True, reason="mid-run stop")

        orchestrator = _StubOrchestrator(
            self.store, on_sweep=activate_after_phase_one
        )
        result = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id, phases=(1, 8), plan=False
        )
        self.assertEqual(result["status"], "STOPPED")
        self.assertEqual(result["reason"], "KILL_SWITCH")
        outcomes = {item["phase"]: item for item in result["phases"]}
        self.assertEqual(outcomes[1]["status"], "COMPLETED")
        self.assertEqual(outcomes[8]["status"], "STOPPED")
        self.assertEqual(len(orchestrator.calls), 1)
        self.store.set_global_kill_switch(
            False,
            reason="test cleanup",
            confirmation="DISABLE GLOBAL KILL SWITCH",
        )

    def test_inactive_engagement_needs_explicit_resume(self) -> None:
        self._enable_transport()
        self.store.pause_engagement(self.engagement_id, reason="paused")
        orchestrator = _StubOrchestrator(self.store)
        with self.assertRaises(LiveEngineRefused):
            MethodologyLiveEngine(self.store, orchestrator).run(
                self.engagement_id, phases=(1,), plan=False
            )
        result = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id, phases=(1,), plan=False, resume=True
        )
        self.assertEqual(result["status"], "COMPLETED")
        self.assertTrue(result["resumed"])

    def test_unapproved_policy_is_refused(self) -> None:
        self._enable_transport()
        other = self.store.create_engagement(
            "draft",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        with self.assertRaises(LiveEngineRefused):
            MethodologyLiveEngine(
                self.store, _StubOrchestrator(self.store)
            ).run(other.engagement_id, phases=(1,), plan=False)


if __name__ == "__main__":
    unittest.main()
