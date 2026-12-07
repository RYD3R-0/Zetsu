"""Technique feedback must be an honest, read-only learning loop.

The loop these tests cover: learned techniques generate hypotheses, hypotheses
are planned and executed, and the result is projected back into a per-technique
usefulness record. The projection must reflect only persisted state, must not
invent an attribution the store cannot support, and must never present feedback
as execution authority.

Every test drives the real ``Store``, ``build_mock_system`` and DEEP recon. No
test contacts a network, sleeps, asserts a clock, or executes a live operation;
attempt results are recorded directly through the store because the projection
under test must not depend on the runtime that produced them.
"""
from __future__ import annotations

import json
import re
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.technique_feedback import (
    OUTCOME_FIELDS,
    SUMMARY_FIELDS,
    USEFULNESS_FIELDS,
    TechniqueFeedbackService,
)

FIXTURE_FEATURE = "Search and pagination"
REST_FEATURE = "REST tenant administration"
FIXTURE_PLAYBOOK = "PB-WSTG-INPV-04-SQLI"
FIXTURE_CLASS = "INJ-04"
UNATTRIBUTED_CLASS = "ZZ-99"

_RATIONALE = re.compile(
    r"Derived from learned technique\s+(?P<technique_id>\S*)\s+"
    r"\((?P<playbook_id>[^)]*)\)"
)


def _rationale_origin(store: Store, hypothesis_id: str) -> tuple[str, str]:
    """Technique and Playbook ids from the persisted creation rationale."""
    for version in store.list_hypothesis_versions(hypothesis_id):
        match = _RATIONALE.search(str(version["rationale"]))
        if match is not None:
            return match.group("technique_id"), match.group("playbook_id")
    raise AssertionError(f"no technique provenance for {hypothesis_id}")


class TechniqueFeedbackTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "technique-feedback",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="technique feedback fixture",
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.playbooks = self.system["playbooks"]
        # Only the two Playbooks that back this fixture's Features are approved.
        # Approving all 47 would make every suggested class executable and blur
        # the "suggested but never executed" case the projection must report.
        for playbook_id in (
            FIXTURE_PLAYBOOK,
            "PB-WSTG-CONFIG-05-METHODS",
        ):
            self._approve(playbook_id)
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.DEEP)
        program = self.store.create_program(
            self.engagement_id,
            name="Technique Feedback Program",
            platform="local-fixture",
            source_reference="technique feedback fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.features = {
            str(feature["name"]): feature
            for feature in self.store.list_features(self.engagement_id)
        }
        # Fixture-backed path: the INJ-04 candidate for this Feature is trusted
        # and precise, so it can become a Test Plan.
        self._generate(FIXTURE_FEATURE)
        self.fixture_hypothesis = self._technique_hypothesis(
            FIXTURE_FEATURE, FIXTURE_CLASS
        )
        # A second Feature supplies a suggested-but-unexecuted technique.
        self._generate(REST_FEATURE)

    def tearDown(self) -> None:
        self.temp.cleanup()

    # -- setup helpers --------------------------------------------------------

    def _approve(self, playbook_id: str) -> None:
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            self.playbooks.transition(
                playbook_id,
                1,
                status,
                actor=f"feedback-{role.lower()}",
                role=role,
                rationale="Technique feedback fixture approval.",
            )
        approved = self.playbooks.get_version(playbook_id, 1)
        self.assertIsNotNone(approved)
        self.assertEqual(approved["status"], "APPROVED")
        self.assertIs(approved["integrity_ok"], True)

    def _generate(self, feature_name: str) -> list[dict[str, object]]:
        feature = self.features[feature_name]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        return self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )

    def _technique_hypotheses(self) -> list[dict[str, object]]:
        result: list[dict[str, object]] = []
        for hypothesis in self.store.list_hypotheses(self.engagement_id):
            if any(
                _RATIONALE.search(str(version["rationale"]))
                for version in self.store.list_hypothesis_versions(
                    str(hypothesis["hypothesis_id"])
                )
            ):
                result.append(hypothesis)
        return result

    def _technique_hypothesis(
        self, feature_name: str, class_id: str
    ) -> dict[str, object]:
        feature_id = str(self.features[feature_name]["feature_id"])
        matches = []
        for hypothesis in self._technique_hypotheses():
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
            dimensions = scope.get("dimensions")
            subclasses = (
                dimensions.get("subclass_ids")
                if isinstance(dimensions, dict)
                else None
            )
            if (
                str(hypothesis["feature_id"]) == feature_id
                and isinstance(subclasses, list)
                and subclasses == [class_id]
            ):
                matches.append(hypothesis)
        self.assertEqual(len(matches), 1, (feature_name, class_id, len(matches)))
        return matches[0]

    def _planned_attempt(self, hypothesis, result: str) -> dict[str, object]:
        """Plan the hypothesis once and record one attempt with ``result``."""
        plans = [
            plan
            for plan in self.store.list_test_plans(self.engagement_id)
            if str(plan["hypothesis_id"]) == str(hypothesis["hypothesis_id"])
        ]
        if plans:
            plan = plans[0]
        else:
            plan = self.system["hypothesis"].create_test_plan(
                self.engagement_id, str(hypothesis["hypothesis_id"])
            )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        return self.store.complete_test_attempt(
            str(attempt["test_attempt_id"]),
            result,
            rationale=f"Technique feedback fixture recorded {result}.",
        )

    def _find_outcome(
        self, outcomes, *, technique_id: str, class_id: str
    ):
        matches = [
            item
            for item in outcomes
            if item.technique_id == technique_id and item.class_id == class_id
        ]
        self.assertEqual(
            len(matches),
            1,
            (technique_id, class_id, [item.as_dict() for item in outcomes]),
        )
        return matches[0]

    # -- 1. counts reflect persisted state ------------------------------------

    def test_outcomes_reflect_persisted_state(self) -> None:
        technique_id, playbook_id = _rationale_origin(
            self.store, str(self.fixture_hypothesis["hypothesis_id"])
        )
        self.assertEqual(playbook_id, FIXTURE_PLAYBOOK)
        self.assertTrue(technique_id.startswith("TECH-"))

        self._planned_attempt(self.fixture_hypothesis, "INCONCLUSIVE")

        knowledge = self.system["hypothesis"].technique_knowledge
        service = TechniqueFeedbackService(
            self.store, technique_knowledge=knowledge
        )
        outcome = self._find_outcome(
            service.outcomes(self.engagement_id),
            technique_id=technique_id,
            class_id=FIXTURE_CLASS,
        )
        self.assertGreaterEqual(outcome.suggested, 1)
        self.assertEqual(outcome.planned, 1)
        self.assertEqual(outcome.executed, 1)
        # The one attempt recorded above is the only comparable outcome.
        self.assertEqual(outcome.inconclusive, 1)
        self.assertEqual(outcome.supported, 0)
        self.assertEqual(outcome.not_supported, 0)
        self.assertEqual(outcome.blocked, 0)
        self.assertEqual(outcome.needs_context, 0)
        self.assertEqual(outcome.playbook_id, FIXTURE_PLAYBOOK)
        # An injected knowledge service supplies current governance labels.
        self.assertEqual(outcome.approval_state, "APPROVED")
        row = next(
            item
            for item in service.usefulness(self.engagement_id)
            if item["technique_id"] == technique_id
            and item["class_id"] == FIXTURE_CLASS
        )
        self.assertEqual(row["executions"], 1)
        self.assertEqual(row["score"], -0.5)
        self.assertEqual(row["status"], "undetermined")

    # -- 2. never call an unexecuted technique good ---------------------------

    def test_unexecuted_technique_is_unproven(self) -> None:
        # The AZ-02 candidate is actionable (READY_FOR_TESTING) but nothing in
        # this fixture plans or executes it. "Actionable" must never be
        # reported as "useful".
        ready = self._technique_hypothesis(REST_FEATURE, "AZ-02")
        self.assertEqual(ready["lifecycle"], "READY_FOR_TESTING")
        technique_id, _ = _rationale_origin(
            self.store, str(ready["hypothesis_id"])
        )
        usefulness = {
            (item["technique_id"], item["class_id"]): item
            for item in TechniqueFeedbackService(self.store).usefulness(
                self.engagement_id
            )
        }
        row = usefulness[(technique_id, "AZ-02")]
        self.assertEqual(row["executions"], 0)
        self.assertEqual(row["executed"], 0)
        self.assertEqual(row["status"], "unproven")
        self.assertLessEqual(row["score"], 0.0)
        self.assertIn("Unproven", row["reason"])
        self.assertNotIn("Promising", row["reason"])

        # A NEEDS_CONTEXT technique is likewise unproven, never positive.
        awaiting = [
            item
            for item in usefulness.values()
            if item["needs_context"] > 0
        ]
        self.assertTrue(awaiting, "expected a NEEDS_CONTEXT technique")
        for item in awaiting:
            self.assertEqual(item["executions"], 0)
            self.assertEqual(item["status"], "unproven")
            self.assertLessEqual(item["score"], 0.0)

        # An executed-but-inconclusive technique is undetermined, not
        # "unhelpful": the run neither supported nor refuted the claim.
        inconclusive_only = [
            item
            for item in usefulness.values()
            if item["executions"] > 0
            and item["supported"] == 0
            and item["not_supported"] == 0
        ]
        if inconclusive_only:
            for item in inconclusive_only:
                self.assertEqual(item["status"], "undetermined")
                self.assertNotIn("Unhelpful", item["reason"])

    # -- 3. deterministic ordering -------------------------------------------

    def test_usefulness_ordering_is_deterministic(self) -> None:
        service = TechniqueFeedbackService(self.store)
        first = service.usefulness(self.engagement_id)
        second = service.usefulness(self.engagement_id)
        self.assertEqual(first, second)
        self.assertGreaterEqual(len(first), 2)
        keys = [
            (
                -item["score"],
                item["technique_id"],
                item["class_id"],
                item["playbook_id"],
            )
            for item in first
        ]
        self.assertEqual(keys, sorted(keys))

    # -- 4. no authority ------------------------------------------------------

    def test_feedback_grants_no_authority(self) -> None:
        service = TechniqueFeedbackService(self.store)
        outcomes = service.outcomes(self.engagement_id)
        usefulness = service.usefulness(self.engagement_id)
        summary = service.summary(self.engagement_id)
        self.assertTrue(outcomes)
        self.assertTrue(usefulness)
        for item in outcomes:
            self.assertEqual(tuple(item.as_dict()), OUTCOME_FIELDS)
            self.assertEqual(set(item.as_dict()), set(OUTCOME_FIELDS))
        for item in usefulness:
            self.assertEqual(set(item), set(USEFULNESS_FIELDS))
        self.assertEqual(set(summary), set(SUMMARY_FIELDS))
        forbidden = {
            "execution_authorized",
            "authorization",
            "authorized",
            "execution_grant",
            "policy_grant",
            "approval",
            "approved",
            "write",
        }
        for record in [*[item.as_dict() for item in outcomes], *usefulness]:
            self.assertEqual(forbidden & set(record), set())
        self.assertEqual(forbidden & set(summary), set())
        self.assertIn("prioritisation", summary["note"])
        self.assertIn("no execution authority", summary["note"])

    # -- 5. honest unattributed fallback -------------------------------------

    def test_attribution_limitation_is_explicit(self) -> None:
        # The generation event stores only class_ids. Publishing a class that
        # no persisted hypothesis binds is the exact situation where a
        # technique id cannot be recovered; it must be counted under "".
        fixture_feature_id = str(self.features[FIXTURE_FEATURE]["feature_id"])
        self.store.publish_event(
            self.engagement_id,
            event_type="TECHNIQUE_CANDIDATES_GENERATED",
            aggregate_type="feature",
            aggregate_id=fixture_feature_id,
            payload={
                "count": 1,
                "class_ids": [UNATTRIBUTED_CLASS],
                "advisory_only": True,
                "execution_authorized": False,
            },
        )
        service = TechniqueFeedbackService(self.store)
        outcomes = service.outcomes(self.engagement_id)
        unattributed = self._find_outcome(
            outcomes, technique_id="", class_id=UNATTRIBUTED_CLASS
        )
        self.assertEqual(unattributed.suggested, 1)
        self.assertEqual(unattributed.executed, 0)
        self.assertEqual(unattributed.approval_state, "UNKNOWN")
        self.assertEqual(unattributed.source_review, "UNKNOWN")
        # It was not silently dropped and not assigned to an arbitrary technique.
        self.assertEqual(
            [
                item.technique_id
                for item in outcomes
                if item.class_id == UNATTRIBUTED_CLASS
            ],
            [""],
        )
        self.assertFalse(
            any(
                item["class_id"] == UNATTRIBUTED_CLASS
                and item["technique_id"]
                for item in service.usefulness(self.engagement_id)
            )
        )

    # -- 6. empty engagement --------------------------------------------------

    def test_empty_engagement_returns_empty_projection(self) -> None:
        empty = self.store.create_engagement(
            "technique-feedback-empty",
            [
                ScopeRule.from_origin(
                    "https://empty.example.test",
                    source_reference="technique feedback empty fixture",
                )
            ],
        )
        service = TechniqueFeedbackService(self.store)
        self.assertEqual(service.outcomes(empty.engagement_id), [])
        self.assertEqual(service.usefulness(empty.engagement_id), [])
        summary = service.summary(empty.engagement_id)
        self.assertEqual(summary["engagement_id"], empty.engagement_id)
        self.assertEqual(summary["techniques_observed"], 0)
        self.assertEqual(summary["executions"], 0)
        self.assertEqual(summary["supported"], 0)
        self.assertEqual(summary["not_supported"], 0)
        self.assertEqual(summary["inconclusive"], 0)
        self.assertEqual(summary["unproven"], 0)
        self.assertIn("no execution authority", summary["note"])

    # -- 7. optional knowledge wiring fails closed ---------------------------

    def test_default_governance_labels_are_unknown(self) -> None:
        service = TechniqueFeedbackService(self.store)
        outcomes = service.outcomes(self.engagement_id)
        self.assertTrue(outcomes)
        for outcome in outcomes:
            self.assertEqual(outcome.approval_state, "UNKNOWN")
            self.assertEqual(outcome.source_review, "UNKNOWN")

        explicit = TechniqueFeedbackService(
            self.store,
            approval_state="NOT_APPROVED",
            source_review="REVIEWED",
        )
        for outcome in explicit.outcomes(self.engagement_id):
            if outcome.technique_id:
                self.assertEqual(outcome.approval_state, "NOT_APPROVED")
                self.assertEqual(outcome.source_review, "REVIEWED")


    # -- 8. outcome vocabulary is not invented -------------------------------

    def test_attempt_results_map_only_to_their_own_bucket(self) -> None:
        technique_id, _ = _rationale_origin(
            self.store, str(self.fixture_hypothesis["hypothesis_id"])
        )
        self._planned_attempt(self.fixture_hypothesis, "SUPPORTED")
        self._planned_attempt(self.fixture_hypothesis, "NOT_SUPPORTED")
        self._planned_attempt(self.fixture_hypothesis, "BLOCKED_BY_POLICY")
        self._planned_attempt(self.fixture_hypothesis, "INVALID_TEST")
        service = TechniqueFeedbackService(self.store)
        outcome = self._find_outcome(
            service.outcomes(self.engagement_id),
            technique_id=technique_id,
            class_id=FIXTURE_CLASS,
        )
        self.assertEqual(outcome.supported, 1)
        self.assertEqual(outcome.not_supported, 1)
        self.assertEqual(outcome.blocked, 1)
        # INVALID_TEST produced no comparable security outcome, so it is not
        # silently folded into inconclusive or any other bucket.
        self.assertEqual(outcome.inconclusive, 0)
        self.assertEqual(outcome.executed, 1)

    def test_conclusion_supersedes_attempt_tallies(self) -> None:
        technique_id, _ = _rationale_origin(
            self.store, str(self.fixture_hypothesis["hypothesis_id"])
        )
        self._planned_attempt(self.fixture_hypothesis, "INCONCLUSIVE")
        self.store.conclude_hypothesis(
            str(self.fixture_hypothesis["hypothesis_id"]),
            conclusion="DISPROVEN",
            rationale="Deterministic review found the control present.",
        )
        outcome = self._find_outcome(
            TechniqueFeedbackService(self.store).outcomes(self.engagement_id),
            technique_id=technique_id,
            class_id=FIXTURE_CLASS,
        )
        self.assertEqual(outcome.not_supported, 1)
        # The same tested evidence is not also counted as inconclusive.
        self.assertEqual(outcome.inconclusive, 0)
        self.assertEqual(outcome.executed, 1)

    # -- 10. ambiguous attribution is not resolved by guessing ---------------

    def test_ambiguous_announcement_is_counted_without_a_technique(self) -> None:
        # Two persisted technique hypotheses bind the same feature/class to two
        # different technique ids. The generation event cannot distinguish
        # them, so neither may be chosen arbitrarily; each hypothesis keeps its
        # own row and no phantom ambiguous entry is added for the event.
        feature = self.features[REST_FEATURE]
        feature_id = str(feature["feature_id"])
        investigation = next(
            item
            for item in self.store.list_feature_investigations(self.engagement_id)
            if str(item["feature_id"]) == feature_id
        )
        evidence_ids = [str(feature["evidence_id"])]
        for technique_id in ("TECH-ambiguous-a", "TECH-ambiguous-b"):
            self.store.create_hypothesis(
                self.engagement_id,
                investigation_id=str(investigation["investigation_id"]),
                title=f"ZZ-98 technique from PB-AMBIGUOUS: {REST_FEATURE}",
                claim=f"Ambiguous attribution fixture {technique_id}.",
                mode="PATTERN",
                confidence="LOW",
                evidence_ids=evidence_ids,
                rationale=(
                    f"Derived from learned technique {technique_id} "
                    "(PB-AMBIGUOUS) with source review UNREVIEWED; "
                    "applicability came from observed feature facts. "
                    "Candidate is not a vulnerability claim."
                ),
                claim_scope=None,
                initial_lifecycle="NEEDS_CONTEXT",
            )
        self.store.publish_event(
            self.engagement_id,
            event_type="TECHNIQUE_CANDIDATES_GENERATED",
            aggregate_type="feature",
            aggregate_id=feature_id,
            payload={
                "count": 1,
                "class_ids": ["ZZ-98"],
                "advisory_only": True,
                "execution_authorized": False,
            },
        )
        outcomes = TechniqueFeedbackService(self.store).outcomes(
            self.engagement_id
        )
        ambiguous = [
            item
            for item in outcomes
            if item.class_id == "ZZ-98" and not item.technique_id
        ]
        # No phantom ambiguous row: the two persisted hypotheses are each
        # counted on their own real technique row.
        self.assertEqual(ambiguous, [])
        per_technique = {
            item.technique_id: item
            for item in outcomes
            if item.technique_id in {"TECH-ambiguous-a", "TECH-ambiguous-b"}
        }
        self.assertEqual(
            set(per_technique), {"TECH-ambiguous-a", "TECH-ambiguous-b"}
        )
        for item in per_technique.values():
            self.assertEqual(item.class_id, "ZZ-98")
            self.assertEqual(item.suggested, 1)
            self.assertEqual(item.needs_context, 1)
            self.assertEqual(item.executed, 0)


if __name__ == "__main__":
    unittest.main()
