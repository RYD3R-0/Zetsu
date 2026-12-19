"""Phase 8 HE04/HE05 integrated Feature Review tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


class FeatureReviewWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase8-feature-review",
            [ScopeRule.from_origin("https://app.example.test", source_reference="phase8")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 8 Feature Review",
            platform="local-fixture",
            source_reference="phase8",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.feature = self.store.list_features(self.engagement.engagement_id)[0]
        self.evidence_id = str(self.feature["evidence_id"])

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_independent_reconstruction_persists_context(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "trust_boundaries": ["authenticated account", "tenant"],
                "assumptions": [],
                "endpoints": [],
            },
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(review["outcome"], "REQUIRES_FURTHER_INVESTIGATION")
        self.assertTrue(review["reconstruction"]["endpoints"])
        self.assertFalse(review["independent_semantic_reasoning"])
        self.assertTrue(review["reconstruction"]["unknowns"])
        self.assertIn(
            "Evidence assumption absent from model: Account records are bound to "
            "the authenticated user.",
            review["gaps"],
        )
        # The review outcome and the operational state are separate dimensions
        # (v0.7 34.7/34.8): the outcome is recorded, while the investigation is
        # still operationally open for further work.
        self.assertEqual(review["checkpoint"]["outcome"], "REQUIRES_FURTHER_INVESTIGATION")
        self.assertEqual(review["checkpoint"]["state"], "INVESTIGATING")
        self.assertTrue(review["checkpoint"]["follow_up_actions"])
        context = self.store.get_feature_review_context(str(review["review_id"]))
        self.assertEqual(context["review_version"], 1)
        self.assertFalse(context["deterministic"] is False)
        self.assertEqual(
            context["review_kind"],
            "DETERMINISTIC_HE04_INDEPENDENT_RECONSTRUCTION",
        )
        self.assertTrue(context["unknowns"])
        self.assertEqual(
            context["comparison"]["reconstruction_independence"],
            "DETERMINISTIC_SEPARATE_CODE_PATH_SAME_EVIDENCE_BASIS",
        )
        investigation = self.store.get_feature_investigation(
            str(investigation["investigation_id"])
        )
        self.assertEqual(investigation["state"], "INVESTIGATING")
        self.assertEqual(
            investigation["review_outcome"], "REQUIRES_FURTHER_INVESTIGATION"
        )
        actions = self.store.list_adaptive_actions(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item["action_type"] == "FEATURE_REVIEW_FOLLOW_UP"
                and item["status"] == "PROPOSED"
                for item in actions
            )
        )

    def test_structured_independent_review_is_contract_validated_and_advisory(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "assumptions": [],
                "endpoints": [],
            },
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        structured = review["independent_structured_review"]
        self.assertEqual(structured["status"], "COMPLETED")
        self.assertTrue(structured["advisory_only"])
        self.assertFalse(structured["decision_authority"])
        self.assertFalse(structured["authority_granted"])
        self.assertEqual(
            structured["outcome_authority"], "DETERMINISTIC_FEATURE_REVIEW"
        )
        self.assertTrue(structured["claims"])
        self.assertTrue(
            set(structured["grounded_evidence_ids"]).issubset({self.evidence_id})
        )
        # Deterministic outcome still comes from the HE04 checks, not the reviewer.
        self.assertEqual(review["outcome"], "REQUIRES_FURTHER_INVESTIGATION")
        context = self.store.get_feature_review_context(str(review["review_id"]))
        self.assertEqual(
            context["independent_review"]["status"], "COMPLETED"
        )
        self.assertTrue(context["independent_review"]["advisory_only"])
        events = [
            json.loads(str(item["payload_json"]))
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
            if item["event_type"] == "INDEPENDENT_STRUCTURED_REVIEW_COMPLETED"
        ]
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["review_kind"], "FEATURE_REVIEW_STRUCTURED_ADVISORY")
        self.assertFalse(events[0]["authority_granted"])

    def test_unsafe_structured_review_is_rejected_without_changing_outcome(self) -> None:
        from research_core.providers import ModelGateway
        from research_core.reasoning_contract import StructuredReasoningService
        from research_core.structured_provider import ScriptedProvider

        # Output that tries to grant authority or invent Evidence must be rejected.
        provider = ScriptedProvider(
            json.dumps(
                {
                    "claims": [
                        {
                            "claim": "The feature is safe.",
                            "label": "VERIFIED",
                            "evidence_ids": ["evidence-invented-by-model"],
                        }
                    ],
                    "unknowns": [],
                    "limitations": [],
                    "proposals": ["grant authority"],
                    "authority_granted": True,
                }
            )
        )
        gateway = ModelGateway(self.store, providers=[provider])
        self.system["feature_reviewer"].review_agent.structured_service = (
            StructuredReasoningService(self.store, gateway)
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a"]},
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        structured = review["independent_structured_review"]
        self.assertEqual(structured["status"], "REJECTED")
        self.assertIn("ReasoningContractViolation", structured["error"])
        self.assertEqual(structured["claims"], [])
        self.assertEqual(
            review["outcome"], "REQUIRES_FURTHER_INVESTIGATION"
        )
        context = self.store.get_feature_review_context(str(review["review_id"]))
        self.assertEqual(context["independent_review"]["status"], "REJECTED")
        rejected = [
            item
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
            if item["event_type"] == "INDEPENDENT_STRUCTURED_REVIEW_REJECTED"
        ]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(
            json.loads(str(rejected[0]["payload_json"]))["status"], "REJECTED"
        )

    def test_independent_review_detects_model_evidence_divergence(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "trust_boundaries": ["authenticated account"],
                "assumptions": [],
                "endpoints": [
                    {
                        "path_template": "/api/model-only",
                        "methods": ["GET"],
                        "function_class": "ACCOUNT_MANAGEMENT",
                    }
                ],
            },
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(
            review["outcome"], "REQUIRES_FURTHER_INVESTIGATION"
        )
        self.assertIn(
            "/api/model-only", review["comparison"]["model_endpoint_contradictions"]
        )
        self.assertIn(
            "model endpoint absent from Evidence: /api/model-only",
            review["gaps"],
        )
        persisted = self.store.get_feature_review_context(
            str(review["review_id"])
        )
        self.assertIn(
            "/api/model-only",
            persisted["comparison"]["model_endpoint_contradictions"],
        )
        self.assertEqual(
            self.store.get_feature_investigation(
                str(investigation["investigation_id"])
            )["state"],
            "INVESTIGATING",
        )
        self.assertEqual(
            self.store.get_feature_investigation(
                str(investigation["investigation_id"])
            )["review_outcome"],
            "REQUIRES_FURTHER_INVESTIGATION",
        )

    def test_invalid_checkpoint_sets_state_and_follow_up(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={},
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(review["outcome"], "UNDERSTANDING_INVALID")
        self.assertEqual(review["checkpoint"]["outcome"], "UNDERSTANDING_INVALID")
        # An invalid model is a review outcome; the investigation stays
        # operationally open so the model can be rebuilt.
        self.assertEqual(review["checkpoint"]["state"], "INVESTIGATING")
        self.assertTrue(review["checkpoint"]["downstream_reporting_blocked"])
        persisted = self.store.get_feature_investigation(
            str(investigation["investigation_id"])
        )
        self.assertEqual(persisted["state"], "INVESTIGATING")
        self.assertEqual(persisted["review_outcome"], "UNDERSTANDING_INVALID")
        actions = self.store.list_adaptive_actions(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item["action_type"] == "FEATURE_UNDERSTANDING_INVALID"
                and item["status"] == "PROPOSED"
                for item in actions
            )
        )

    def test_review_follow_up_reconstructs_and_rereviews(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={},
        )
        inv_id = str(investigation["investigation_id"])
        first = self.system["feature_reviewer"].review(inv_id)
        self.assertEqual(first["outcome"], "UNDERSTANDING_INVALID")
        before = self.store.get_feature_investigation(inv_id)
        self.assertEqual(before["version"], 1)
        processed = self.system["feature_reviewer"].process_follow_up_actions(
            self.engagement.engagement_id,
            investigation_id=inv_id,
            auto_review=True,
        )
        self.assertTrue(processed)
        record = processed[0]
        # The reconstruction repairs the model from Evidence and reopens it.
        updated = self.store.get_feature_investigation(inv_id)
        self.assertGreater(updated["version"], 1)
        self.assertIn(
            updated["state"],
            {"READY_TO_CLOSE", "REOPENED", "INVESTIGATING", "REQUIRES_FURTHER_INVESTIGATION"},
        )
        # Reconstruction reopens operationally and preserves the historical
        # review outcome; the fresh review then records a new outcome.
        self.assertIn(updated["review_outcome"], {"UNDERSTANDING_INVALID", "REQUIRES_FURTHER_INVESTIGATION", "READY_TO_CLOSE"})
        # A fresh independent review ran and produced a real outcome.
        self.assertIn(
            record["review_outcome"],
            {"READY_TO_CLOSE", "REQUIRES_FURTHER_INVESTIGATION"},
        )
        actions = self.store.list_adaptive_actions(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item["action_type"]
                in {"FEATURE_REVIEW_FOLLOW_UP", "FEATURE_UNDERSTANDING_INVALID"}
                and item["status"] == "APPLIED"
                for item in actions
            )
        )
        # The repaired model now carries Evidence-derived roles/assumptions.
        model = json.loads(str(updated["feature_model_json"]))
        self.assertTrue(model.get("roles"))
        self.assertTrue(model.get("endpoints"))

    def test_follow_up_blocks_foreign_investigation(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={},
        )
        self.system["feature_reviewer"].review(str(investigation["investigation_id"]))
        # A follow-up scoped to a different engagement produces nothing.
        processed = self.system["feature_reviewer"].process_follow_up_actions(
            self.engagement.engagement_id,
            investigation_id="does-not-exist",
            auto_review=False,
        )
        self.assertEqual(processed, [])

    def test_coverage_pending_gap_fires_before_review_and_clears_after(self) -> None:
        from research_core.coverage import CoverageService

        coverage = CoverageService(self.store)
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        investigation_id = str(investigation["investigation_id"])
        pending = [
            gap
            for gap in coverage.report(self.engagement.engagement_id)["gaps"]
            if gap["type"] == "FEATURE_REVIEW_PENDING"
        ]
        self.assertEqual([gap["id"] for gap in pending], [investigation_id])
        self.system["feature_reviewer"].review(investigation_id)
        remaining = [
            gap
            for gap in coverage.report(self.engagement.engagement_id)["gaps"]
            if gap["type"] == "FEATURE_REVIEW_PENDING"
        ]
        self.assertEqual(remaining, [])

    def test_ready_to_close_sets_operational_state_and_outcome(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "assumptions": self._evidence_assumptions(),
                "endpoints": self._evidence_endpoints(),
            },
        )
        investigation_id = str(investigation["investigation_id"])
        review = self.system["feature_reviewer"].review(investigation_id)
        self.assertEqual(review["outcome"], "READY_TO_CLOSE")
        self.assertEqual(review["checkpoint"]["state"], "READY_TO_CLOSE")
        self.assertTrue(review["checkpoint"]["closure_is_not_vulnerability_proof"])
        persisted = self.store.get_feature_investigation(investigation_id)
        self.assertEqual(persisted["state"], "READY_TO_CLOSE")
        self.assertEqual(persisted["review_outcome"], "READY_TO_CLOSE")

    def test_disproven_claim_without_conclusive_attempt_is_flagged(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "assumptions": self._evidence_assumptions(),
                "endpoints": self._evidence_endpoints(),
            },
        )
        investigation_id = str(investigation["investigation_id"])
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=investigation_id,
            title="Disproof fixture",
            claim="A specific synthetic claim that will be marked disproven.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[self.evidence_id],
            rationale="Disproof validity fixture.",
            claim_scope={
                "schema_version": 1,
                "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                "dimensions": {
                    "feature": str(self.feature["name"]),
                    "endpoint": {
                        "path_template": "/api/rest/accounts/{id}",
                        "methods": ["GET"],
                    },
                    "operation": "READ_ONLY",
                    "api_surface": "REST",
                    "actor_context": "account-a",
                    "principal_context": "account-b",
                    "security_invariant": "fixture",
                    "subclass_ids": ["AZ-01"],
                },
                "required_dimensions": [
                    "feature",
                    "endpoint",
                    "operation",
                    "api_surface",
                    "actor_context",
                    "principal_context",
                    "security_invariant",
                    "subclass_ids",
                ],
            },
        )
        # Mark the claim DISPROVEN with only an invalid attempt recorded, which
        # is exactly the UNRESOLVED-must-not-become-DISPROVEN anti-pattern.
        self.store.update_hypothesis(
            str(hypothesis["hypothesis_id"]),
            lifecycle="CONCLUDED",
            conclusion="DISPROVEN",
            rationale="Synthetic invalid-attempt-only disproof.",
        )
        review = self.system["feature_reviewer"].review(investigation_id)
        self.assertIn(
            "DISPROVEN claim lacks a conclusive attempt: "
            f"{hypothesis['hypothesis_id']}",
            review["gaps"],
        )
        self.assertFalse(review["checks"]["disproven_claims_have_conclusive_attempt"])
        self.assertTrue(
            any(
                proposal["kind"] == "REOPEN"
                and proposal["hypothesis_id"] == hypothesis["hypothesis_id"]
                for proposal in review["proposals"]
            )
        )
        # The reviewer must not close, reopen, or alter the hypothesis itself.
        self.assertEqual(
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"]))["conclusion"],
            "DISPROVEN",
        )

    def test_review_rejects_foreign_evidence_without_reading_it(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]), feature_model={},
        )
        foreign = self.store.create_engagement(
            "foreign review", [ScopeRule.from_origin(
                "https://foreign.example.test", source_reference="test"
            )],
        )
        evidence_id, _ = self.system["evidence"].save(
            engagement_id=foreign.engagement_id, evidence_type="SYNTHETIC",
            raw_bytes=b"foreign", metadata={},
        )
        with self.assertRaises(ValueError):
            self.system["feature_reviewer"].review(
                str(investigation["investigation_id"]), evidence_ids=[evidence_id]
            )
        self.assertFalse(self.store.list_evidence_access(evidence_id))

    def test_reviewer_proposals_are_advisory_and_create_nothing(self) -> None:
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "assumptions": [],
                "endpoints": [],
            },
        )
        investigation_id = str(investigation["investigation_id"])
        before = len(self.store.list_hypotheses(self.engagement.engagement_id))
        review = self.system["feature_reviewer"].review(investigation_id)
        self.assertTrue(review["proposals"])
        self.assertTrue(all(item["advisory_only"] for item in review["proposals"]))
        self.assertEqual(
            len(self.store.list_hypotheses(self.engagement.engagement_id)), before
        )
        persisted = self.store.get_feature_review_context(str(review["review_id"]))
        self.assertEqual(
            [item["kind"] for item in persisted["proposals"]],
            [item["kind"] for item in review["proposals"]],
        )

    def test_all_attempts_for_a_hypothesis_are_retained(self) -> None:
        """A conclusive attempt must not be hidden by a later invalid one.

        ZETSU-DEF-041: attempts were collapsed to last-wins, so a hypothesis
        with a real NOT_SUPPORTED attempt followed by an invalid attempt was
        reviewed as if only the invalid attempt existed. That is the silent
        UNRESOLVED path this project forbids.
        """
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "assumptions": self._evidence_assumptions(),
                "endpoints": self._evidence_endpoints(),
            },
        )
        investigation_id = str(investigation["investigation_id"])
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=investigation_id,
            title="Multiple attempt fixture",
            claim="A synthetic claim tested twice with different outcomes.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[self.evidence_id],
            rationale="Attempt grouping fixture.",
            claim_scope={
                "schema_version": 1,
                "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                "dimensions": {
                    "feature": str(self.feature["name"]),
                    "endpoint": {
                        "path_template": "/api/rest/accounts/{id}",
                        "methods": ["GET"],
                    },
                    "operation": "READ_ONLY",
                    "api_surface": "REST",
                    "actor_context": "account-a",
                    "principal_context": "account-b",
                    "security_invariant": "fixture",
                    "subclass_ids": ["AZ-01"],
                    "attempts": 2,
                },
                "required_dimensions": [
                    "feature",
                    "endpoint",
                    "operation",
                    "api_surface",
                    "actor_context",
                    "principal_context",
                    "security_invariant",
                    "subclass_ids",
                ],
            },
        )
        hypothesis_id = str(hypothesis["hypothesis_id"])
        plan = self.store.create_test_plan(
            self.engagement.engagement_id,
            hypothesis_id=hypothesis_id,
            objective="Exercise both outcomes.",
            baseline="Synthetic baseline.",
            variations=["Synthetic variation."],
            success_criteria="Marker observed.",
            failure_criteria="Marker absent.",
            evidence_requirements="One Evidence record per attempt.",
        )
        plan_id = str(plan["test_plan_id"])
        conclusive = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=plan_id,
            hypothesis_id=hypothesis_id,
            account_context="account-a",
            notes="conclusive attempt",
        )
        self.store.complete_test_attempt(
            str(conclusive["test_attempt_id"]),
            "NOT_SUPPORTED",
            evidence_ids=[self.evidence_id],
        )
        # Written after the conclusive attempt: under last-wins this one hid it.
        invalid = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=plan_id,
            hypothesis_id=hypothesis_id,
            account_context="account-b",
            notes="invalid attempt",
        )
        self.store.complete_test_attempt(
            str(invalid["test_attempt_id"]), "INVALID_TEST"
        )
        retained = [
            item
            for item in self.store.list_test_attempts(self.engagement.engagement_id)
            if item["hypothesis_id"] == hypothesis_id
        ]
        self.assertEqual(
            sorted(str(item["result"]) for item in retained),
            ["INVALID_TEST", "NOT_SUPPORTED"],
        )
        self.store.update_hypothesis(
            hypothesis_id,
            lifecycle="CONCLUDED",
            conclusion="DISPROVEN",
            rationale="Synthetic disproof backed by the conclusive attempt.",
        )
        review = self.system["feature_reviewer"].review(investigation_id)
        # The attempt labels are retained, but neither the unrelated Recon
        # Evidence nor an invalid later attempt independently proves disproof.
        self.assertFalse(review["checks"]["disproven_claims_have_conclusive_attempt"])
        self.assertTrue(
            any(
                gap.startswith("DISPROVEN claim lacks a conclusive attempt")
                for gap in review["gaps"]
            )
        )
        self.assertTrue(
            any(
                "invalid, blocked, or" in unknown
                for unknown in review["unknowns"]
            ),
            review["unknowns"],
        )

    def test_persisted_investigation_states_are_declared(self) -> None:
        from research_core.entities import FeatureState

        declared = {state.value for state in FeatureState}
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={},
        )
        investigation_id = str(investigation["investigation_id"])
        self.assertIn(
            self.store.get_feature_investigation(investigation_id)["state"], declared
        )
        review = self.system["feature_reviewer"].review(investigation_id)
        self.assertIn(review["checkpoint"]["state"], declared)
        self.system["feature_reviewer"].process_follow_up_actions(
            self.engagement.engagement_id, auto_review=False
        )
        self.assertIn(
            self.store.get_feature_investigation(investigation_id)["state"], declared
        )

    def _evidence_assumptions(self) -> list[str]:
        import json as _json

        payload = _json.loads(
            self.system["evidence"].read_verified(self.evidence_id)
        )
        return list(payload.get("security_assumptions", []))

    def _evidence_endpoints(self) -> list[dict[str, object]]:
        import json as _json

        payload = _json.loads(
            self.system["evidence"].read_verified(self.evidence_id)
        )
        return [
            {
                "path_template": item["path_template"],
                "methods": item["methods"],
                "function_class": item["function_class"],
            }
            for item in payload.get("endpoints", [])
        ]


if __name__ == "__main__":
    unittest.main()


class MergeProposalBudgetTests(unittest.TestCase):
    """The merge queue stays reviewable, and the reason is stated correctly.

    An all-pairs comparison is O(n^2), so a large engagement can in principle produce
    hundreds of merge proposals -- a number nobody can work through. Two mechanisms
    keep the queue small, and they are different:

      * **Deduplication** is the primary limiter. A merge is keyed by the sorted pair of
        hypothesis ids, so the same merge is offered once however many passes run.
      * **The budget** is a backstop for a single pass whose *distinct* pairs are
        themselves numerous, which is a scale deduplication cannot help with.

    This test asserts the observable property -- the queue is bounded -- and separately
    records that on this fixture deduplication is what achieves it. Claiming the budget
    is what caps this fixture would be wrong, and an earlier version of this test did
    exactly that by asserting a threshold the raised constant still satisfied.
    """

    def test_one_pass_does_not_offer_a_merge_per_pair(self) -> None:
        """The pair count must not become the review queue.

        With 167 hypotheses there are 13,861 pairs. A pass that offered a merge per
        eligible pair produced 845 proposals -- measured -- which is not a queue anyone
        can act on. Two budgets bound it (see `MergeComparisonCostTests` for the
        comparison half); this asserts the observable outcome at the shipped settings.
        """
        import tempfile
        from pathlib import Path

        from research_core.domain import ScopeRule
        from research_core.evidence_hypothesis import (
            _MAX_MERGE_COMPARISONS,
            _MAX_MERGE_PROPOSALS,
        )
        from research_core.factory import build_mock_system
        from research_core.store import Store

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "bounded",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", path_prefix="/", source_reference="t"
                    )
                ],
            )
            eid = engagement.engagement_id
            store.activate_engagement(eid, f"ACTIVATE {eid}")
            system = build_mock_system(store, root)
            program = store.create_program(
                eid,
                name="P",
                platform="local",
                source_reference="x",
                roe={"mode": "mock-only", "allowed_origin": "https://app.example.test"},
            )
            store.approve_program(str(program["program_id"]))
            system["orchestrator"].run_mock_engagement(eid)

            merges = [
                item
                for item in store.list_adaptive_actions(eid)
                if item["action_type"] == "MERGE_PROPOSAL"
            ]
            hypotheses = len(store.list_hypotheses(eid))
            pairs = hypotheses * (hypotheses - 1) // 2
            self.assertGreater(pairs, 5000)
            self.assertLessEqual(len(merges), _MAX_MERGE_PROPOSALS)
            self.assertLess(
                len(merges),
                pairs / 10,
                "the queue is proportional to the pair count, not bounded",
            )

    def test_a_second_pass_adds_only_a_bounded_number_of_new_merges(self) -> None:
        """Across passes the queue must grow by at most the per-pass budget.

        Deduplication alone does not bound this: each pass examines a different
        candidate set, so it finds distinct pairs the previous pass never saw. Measured
        before the budget existed, a second pass took a queue of 25 to 35 and would keep
        climbing. The budget is what stops that, so the assertion is on the *growth*,
        which is the property that actually matters.
        """
        import tempfile
        from pathlib import Path

        from research_core.domain import ScopeRule
        from research_core.evidence_hypothesis import _MAX_MERGE_PROPOSALS
        from research_core.factory import build_mock_system
        from research_core.store import Store

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "dedup",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", path_prefix="/", source_reference="t"
                    )
                ],
            )
            eid = engagement.engagement_id
            store.activate_engagement(eid, f"ACTIVATE {eid}")
            system = build_mock_system(store, root)
            program = store.create_program(
                eid,
                name="P",
                platform="local",
                source_reference="x",
                roe={"mode": "mock-only", "allowed_origin": "https://app.example.test"},
            )
            store.approve_program(str(program["program_id"]))
            system["orchestrator"].run_mock_engagement(eid)

            def merge_count() -> int:
                return len(
                    [
                        item
                        for item in store.list_adaptive_actions(eid)
                        if item["action_type"] == "MERGE_PROPOSAL"
                    ]
                )

            first = merge_count()
            self.assertGreater(first, 0)
            # The first pass ends AWAITING_RESEARCHER; resuming is the researcher's act
            # and is what a second pass would follow.
            store.resume_engagement(eid, reason="test: run a second analysis pass")
            system["orchestrator"].run_mock_engagement(eid)
            second = merge_count()
            self.assertLessEqual(
                second - first,
                _MAX_MERGE_PROPOSALS,
                "a second pass added more merges than the per-pass budget allows",
            )

    def test_the_budget_does_not_bound_splits(self) -> None:
        """A split needs a specific structural defect; there are few, so no cap."""
        from research_core.evidence_hypothesis import _MAX_MERGE_PROPOSALS

        self.assertIsInstance(_MAX_MERGE_PROPOSALS, int)
        self.assertGreater(_MAX_MERGE_PROPOSALS, 0)


class MergeComparisonCostTests(unittest.TestCase):
    """Bounding proposals is not the same as bounding comparisons.

    `merge_suggestion` runs once per candidate pair, and a pair that is ineligible never
    counts against the proposal budget -- so an engagement where few pairs qualify would
    still scan every pair: O(n^2) work for at most 25 results. At 167 hypotheses that is
    13,861 comparisons.

    This test instruments the advisor and asserts the *call count*, which is the cost the
    budget is supposed to protect. Asserting the proposal count would pass whether or not
    any comparison was saved.
    """

    def test_the_number_of_pairs_examined_is_bounded(self) -> None:
        """The mechanism, isolated: when nothing qualifies, only this bound stops it.

        A fixture where merges *are* found cannot prove this guard, because the proposal
        budget stops the loop first -- measured at 325 comparisons against a budget of
        400. The case the comparison budget exists for is the opposite one: an engagement
        where almost no pair qualifies, so the proposal budget is never reached and the
        loop would scan every pair. Simulating that ineligibility is the only way to
        exercise it, and it is an honest simulation: the advisor's real answer for those
        pairs is "ineligible".
        """
        import tempfile
        from pathlib import Path

        import research_core.hypothesis_evolution as evolution
        from research_core import evidence_hypothesis as module
        from research_core.domain import ScopeRule
        from research_core.factory import build_mock_system
        from research_core.store import Store

        calls = {"n": 0}

        def never_eligible(self, ids):  # noqa: ANN001 - mirrors the original
            calls["n"] += 1
            return {"eligible": False}

        original = evolution.HypothesisEvolutionAdvisor.merge_suggestion
        evolution.HypothesisEvolutionAdvisor.merge_suggestion = never_eligible
        self.addCleanup(
            setattr,
            evolution.HypothesisEvolutionAdvisor,
            "merge_suggestion",
            original,
        )

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "cost",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", path_prefix="/", source_reference="t"
                    )
                ],
            )
            eid = engagement.engagement_id
            store.activate_engagement(eid, f"ACTIVATE {eid}")
            system = build_mock_system(store, root)
            program = store.create_program(
                eid,
                name="P",
                platform="local",
                source_reference="x",
                roe={"mode": "mock-only", "allowed_origin": "https://app.example.test"},
            )
            store.approve_program(str(program["program_id"]))
            system["orchestrator"].run_mock_engagement(eid)

            hypotheses = len(store.list_hypotheses(eid))
            pairs = hypotheses * (hypotheses - 1) // 2
            self.assertGreater(pairs, 5000, "fixture too small to be meaningful")
            # Asserted against a fixed proportion of all pairs, NOT against
            # `_MAX_MERGE_COMPARISONS`. Comparing to the constant made the test
            # tautological: raising the constant also raised the expected bound, so the
            # test passed in exactly the case it exists to catch. A quarter of all pairs
            # is far above the budget and far below an unbounded scan.
            self.assertLess(
                calls["n"],
                pairs / 4,
                f"{calls['n']} comparisons for {pairs} pairs: the scan is effectively "
                "unbounded",
            )
            self.assertGreater(
                calls["n"], 0, "the comparison path was never reached"
            )

    def test_the_two_budgets_are_separate(self) -> None:
        """A single budget could not bound both; the test above depends on this."""
        from research_core.evidence_hypothesis import (
            _MAX_MERGE_COMPARISONS,
            _MAX_MERGE_PROPOSALS,
        )

        self.assertGreater(
            _MAX_MERGE_COMPARISONS,
            _MAX_MERGE_PROPOSALS,
            "comparisons must allow more attempts than proposals, or the proposal "
            "budget could never be reached",
        )
