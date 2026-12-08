"""D07 closed: the investigation state machine consumes finding qualification.

The gap was that an investigation moved through its states on its own schedule
while findings separately carried a qualification, and nothing connected them. An
investigation could be ready to close with a confirmed finding still unreported,
or still "investigating" when every finding had been refuted.

These tests pin the derivation in both directions: it cannot make an
investigation look further along than its evidence allows, and it cannot leave it
behind when the evidence has moved.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.investigation_planner import (
    InvestigationPlanner,
    NextStep,
)
from research_core.store import Store


class InvestigationPlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "investigation-planner",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        program = self.store.create_program(
            self.engagement_id,
            name="Planner",
            platform="local-fixture",
            source_reference="planner",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.QUICK)
        feature = self.store.list_features(self.engagement_id)[0]
        self.feature_id = str(feature["feature_id"])
        investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=self.feature_id,
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        self.investigation_id = str(investigation["investigation_id"])
        self.planner = InvestigationPlanner(self.store)

    def _hypothesis(self) -> str:
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=self.investigation_id,
            title="Planner hypothesis",
            claim="A claim to qualify.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )
        return str(hypothesis["hypothesis_id"])

    def _verify(self, finding_id: str) -> None:
        """Record a real verification, because CONFIRMED requires one.

        The qualification guard is not bypassed here: a test that asserted the
        planner's behaviour on an unverifiable CONFIRMED would be asserting a
        state the store refuses to create.
        """
        from research_core.verification_writer import TEST_FIXTURE, verification_writer

        evidence_id, _ = self.system["evidence"].save(
            engagement_id=self.engagement_id,
            evidence_type="mock-http-exchange",
            raw_bytes=b'{"observed": true}',
            metadata={"fixture": "investigation-planner"},
        )
        with verification_writer(TEST_FIXTURE):
            self.store.create_verification(
                finding_id,
                outcome="VERIFIED",
                rationale="Planner fixture verification.",
                evidence_ids=[evidence_id],
            )

    def _finding(self, hypothesis_id: str) -> str:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=hypothesis_id,
            test_attempt_id=None,
            title="Planner finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Observed a direct effect.",
        )
        return str(finding["finding_id"])

    # -- the four decisions ------------------------------------------------
    def test_no_findings_means_continue(self) -> None:
        decision = self.planner.decide(self.investigation_id)
        self.assertIs(decision.next_step, NextStep.CONTINUE)
        self.assertEqual(decision.recommended_state, "INVESTIGATING")
        self.assertIn("nothing to close on", decision.reasoning)

    def test_an_unqualified_finding_means_continue(self) -> None:
        self._finding(self._hypothesis())
        decision = self.planner.decide(self.investigation_id)
        self.assertIs(decision.next_step, NextStep.CONTINUE)
        self.assertEqual(decision.finding_counts.get("CANDIDATE"), 1)

    def test_a_confirmed_but_unreported_finding_means_report(self) -> None:
        """Established work left to do must not be buried by closing."""
        finding_id = self._finding(self._hypothesis())
        self._verify(finding_id)
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        decision = self.planner.decide(self.investigation_id)
        self.assertIs(decision.next_step, NextStep.REPORT)
        self.assertIn(finding_id, decision.blocking_findings)

    def test_all_reportable_findings_mean_close(self) -> None:
        finding_id = self._finding(self._hypothesis())
        self._verify(finding_id)
        self.store.set_finding_qualification(finding_id, "CONFIRMED")
        self.store.set_finding_qualification(finding_id, "REPORTABLE")
        decision = self.planner.decide(self.investigation_id)
        self.assertIs(decision.next_step, NextStep.CLOSE)
        self.assertEqual(decision.recommended_state, "READY_TO_CLOSE")

    def test_a_refuted_finding_means_reinvestigate(self) -> None:
        finding_id = self._finding(self._hypothesis())
        self.store.set_finding_qualification(finding_id, "NOT_EXPLOITABLE")
        decision = self.planner.decide(self.investigation_id)
        self.assertIs(decision.next_step, NextStep.REINVESTIGATE)
        self.assertEqual(decision.recommended_state, "REOPENED")

    # -- the rules that matter ---------------------------------------------
    def test_nothing_can_close_without_a_confirmed_finding(self) -> None:
        """The conservative direction: no conclusion, no closure."""
        self._finding(self._hypothesis())
        decision = self.planner.decide(self.investigation_id)
        self.assertNotIn(
            decision.next_step, {NextStep.CLOSE, NextStep.REPORT}
        )

    def test_a_refutation_alongside_a_confirmation_does_not_reopen(self) -> None:
        """A confirmed finding still counts even if another was refuted."""
        confirmed = self._finding(self._hypothesis())
        refuted = self._finding(self._hypothesis())
        self._verify(confirmed)
        self.store.set_finding_qualification(confirmed, "CONFIRMED")
        self.store.set_finding_qualification(confirmed, "REPORTABLE")
        self.store.set_finding_qualification(refuted, "NOT_EXPLOITABLE")
        decision = self.planner.decide(self.investigation_id)
        self.assertIs(decision.next_step, NextStep.CLOSE)

    def test_findings_from_another_investigation_are_ignored(self) -> None:
        """A finding belongs to the investigation its hypothesis belongs to."""
        second_feature = self.store.add_feature(
            self.engagement_id,
            application_id=str(
                self.store.list_features(self.engagement_id)[0]["application_id"]
            ),
            name="Second planner feature",
            description="A second feature for a second investigation.",
            evidence_id=str(
                self.store.list_features(self.engagement_id)[0]["evidence_id"]
            ),
        )
        other = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(second_feature["feature_id"]),
            feature_model={"endpoints": [], "security_assumptions": []},
        )
        foreign_hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(other["investigation_id"]),
            title="Foreign",
            claim="Not this investigation's claim.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[],
            rationale="fixture",
        )
        self._finding(str(foreign_hypothesis["hypothesis_id"]))
        decision = self.planner.decide(self.investigation_id)
        self.assertEqual(decision.finding_counts, {})
        self.assertIs(decision.next_step, NextStep.CONTINUE)

    def test_an_unqualified_finding_never_yields_close(self) -> None:
        """The close branch itself, not just the branches above it.

        A pure 'pending' finding must land on CONTINUE. Asserting the specific
        next step (rather than 'not CLOSE') is what makes the close condition
        load-bearing: without it, a planner that closed on any state would pass.
        """
        self._finding(self._hypothesis())
        decision = self.planner.decide(self.investigation_id)
        self.assertIs(decision.next_step, NextStep.CONTINUE)

    def test_the_decision_is_deterministic(self) -> None:
        decision = self.planner.decide(self.investigation_id)
        self.assertEqual(
            decision.to_dict(), self.planner.decide(self.investigation_id).to_dict()
        )

    def test_the_task_pipeline_publishes_the_next_step(self) -> None:
        """The planner must be consulted by the ordinary pipeline, not only by API.

        A capability reachable solely through a service call is not integrated.
        The learn stage derives this investigation's next step and publishes it,
        so the recommendation exists in the engagement's own event stream.
        """
        from research_core.entities import AgentRole

        orchestrator = self.system["orchestrator"]
        orchestrator.run_mock_engagement(self.engagement_id)
        # `list_events` is the audit/egress stream; published pipeline events
        # live in `system_events`, which is what the orchestrator writes to.
        events = [
            item
            for item in self.store.list_system_events(self.engagement_id)
            if item["event_type"] == "INVESTIGATION_NEXT_STEP"
        ]
        self.assertTrue(
            events,
            "the learn stage did not publish an investigation next step",
        )
        import json

        payload = json.loads(str(events[0]["payload_json"]))
        self.assertIn(payload["next_step"], {step.value for step in NextStep})
        self.assertTrue(payload["recommended_state"])

    def test_a_missing_investigation_is_refused(self) -> None:
        with self.assertRaises(KeyError):
            self.planner.decide("does-not-exist")


if __name__ == "__main__":
    unittest.main()
