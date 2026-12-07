"""Playbook step execution records must be derived, not asserted.

A step listed in a Test Plan proves only that the instruction was written. These
tests guard the specific defect this module exists to prevent: reporting every
plan step as performed because one attempt completed.

The observed failure before the fix: a five-step playbook reported five
``PERFORMED`` rows after only two operations ran.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from research_core.claim_integrity import synthetic_class_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.playbooks import playbook_plan_instructions
from research_core.playbook_steps import (
    STEP_BLOCKED,
    STEP_INCONCLUSIVE,
    STEP_NOT_EXECUTED,
    STEP_PERFORMED,
    build_step_records,
    record_step_execution,
)
from research_core.store import Store


class BindingValidationTests(unittest.TestCase):
    def setUp(self) -> None:
        class MemoryStore:
            def get_test_plan(self, key):
                return self.plans.get(key)

            def get_test_attempt(self, key):
                return self.attempts.get(key)

            def get_evidence(self, key):
                return self.evidence.get(key)

            def get_execution_operation(self, key):
                return self.operations.get(key)

        self.store = MemoryStore()
        self.store.plans = {"plan": {
            "test_plan_id": "plan", "engagement_id": "eng",
            "coverage_json": json.dumps({"playbook_plan": {"steps": [
                {"order": 1, "playbook_id": "pb-a"},
                {"order": 2, "playbook_id": "pb-a"},
            ]}}),
        }}
        self.store.attempts = {"attempt": {
            "test_attempt_id": "attempt", "test_plan_id": "plan",
            "engagement_id": "eng", "result": "SUPPORTED",
            "evidence_ids_json": json.dumps(["ev-a", "ev-b"]),
        }}
        self.store.operations = {
            op: {"operation_id": op, "engagement_id": "eng", "execution_status": "COMPLETED"}
            for op in ("op-a", "op-b")
        }
        self.store.evidence = {
            ev: {"evidence_id": ev, "engagement_id": "eng",
                 "metadata_json": json.dumps({"operation_id": op})}
            for ev, op in (("ev-a", "op-a"), ("ev-b", "op-b"))
        }

    def records(self, binding=None):
        return build_step_records(
            self.store, test_plan_id="plan", test_attempt_id="attempt",
            step_bindings={1: binding} if binding is not None else None,
        )

    def test_swapped_evidence_is_not_attributed_to_operation(self) -> None:
        self.assertEqual(self.records({"operation_id": "op-a", "evidence_ids": ["ev-a"]})[0]["outcome"], STEP_PERFORMED)
        for evidence in (["ev-b"], ["ev-a", "ev-b"]):
            with self.subTest(evidence=evidence):
                self.assertEqual(self.records({"operation_id": "op-a", "evidence_ids": evidence})[0]["outcome"], STEP_INCONCLUSIVE)

    def test_cross_plan_and_engagement_attempt_rejected(self) -> None:
        binding = {"operation_id": "op-a", "evidence_ids": ["ev-a"]}
        for field, value in (("test_plan_id", "other-plan"), ("engagement_id", "other-engagement")):
            with self.subTest(field=field):
                original = self.store.attempts["attempt"][field]
                self.store.attempts["attempt"][field] = value
                self.assertEqual(self.records(binding)[0]["outcome"], STEP_INCONCLUSIVE)
                self.store.attempts["attempt"][field] = original
        del self.store.attempts["attempt"]
        self.assertEqual(self.records(binding)[0]["outcome"], STEP_INCONCLUSIVE)

    def test_duplicate_order_cannot_bind_either_playbook(self) -> None:
        plan = self.store.plans["plan"]
        coverage = json.loads(plan["coverage_json"])
        coverage["playbook_plan"]["steps"][1] = {"order": 1, "playbook_id": "pb-b"}
        plan["coverage_json"] = json.dumps(coverage)
        records = self.records({"operation_id": "op-a", "evidence_ids": ["ev-a"]})
        self.assertEqual([record["outcome"] for record in records], [STEP_INCONCLUSIVE] * 2)
        self.assertEqual([record["outcome"] for record in self.records()], [STEP_INCONCLUSIVE] * 2)

    def test_operation_and_evidence_must_be_well_formed_and_in_engagement(self) -> None:
        binding = {"operation_id": "op-a", "evidence_ids": ["ev-a"]}
        mutations = (
            (self.store.operations, "op-a", "execution_status", "RUNNING"),
            (self.store.operations, "op-a", "engagement_id", "other"),
            (self.store.evidence, "ev-a", "engagement_id", "other"),
            (self.store.evidence, "ev-a", "metadata_json", "[]"),
            (self.store.attempts, "attempt", "evidence_ids_json", '{"ev-a": true}'),
        )
        for table, key, field, value in mutations:
            with self.subTest(field=field, value=value):
                before = deepcopy(table[key])
                table[key][field] = value
                self.assertEqual(self.records(binding)[0]["outcome"], STEP_INCONCLUSIVE)
                table[key] = before
        for malformed in ("ev-a", {"ev-a": True}, ["ev-a", 3], None):
            with self.subTest(evidence=malformed):
                self.assertNotEqual(self.records({"operation_id": "op-a", "evidence_ids": malformed})[0]["outcome"], STEP_PERFORMED)


class PlaybookStepRecordTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "steps",
            [ScopeRule.from_origin("https://app.example.test", source_reference="steps")],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.DEEP)
        self.feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "Synthetic class fixtures"
        )
        self.session_a = self.store.create_account_session(
            self.engagement_id, label="account-a", role="USER", tenant="tenant-a"
        )
        self.session_b = self.store.create_account_session(
            self.engagement_id, label="account-b", role="USER", tenant="tenant-b"
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _approve(self, playbook_id: str) -> None:
        registry = self.system["playbooks"]
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            registry.transition(
                playbook_id, 1, status, actor=f"r-{role.lower()}", role=role,
                rationale="step record review",
            )

    def _planned_attempt(self):
        from research_core.claim_integrity import rest_api_claim_scope

        self.system["recon"].run(self.engagement_id, depth=ReconDepth.DEEP)
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = rest_api_claim_scope(
            feature_name=str(self.feature["name"]),
            path_template="/api/rest/accounts/{account_id}",
            method="GET",
            mechanism="BOLA",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-b",
            resource_id="account-a",
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Step record claim",
            claim="The REST endpoint must reject alternate-account access.",
            mode="LOGIC",
            confidence="HIGH",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="step record",
            claim_scope=scope,
        )
        self._approve("PB-WSTG-ATHZ-04-IDOR")
        selection = self.system["playbooks"].select(
            self.engagement_id,
            classification_ids=["AZ-01", "SURF-API-REST"],
            technologies=["rest"],
            capabilities=["read_only_execution", "two_account_contexts"],
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id,
            str(hypothesis["hypothesis_id"]),
            playbook_guidance=selection["selected"],
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        return plan, attempt, hypothesis

    # --- the defect this module prevents ------------------------------------

    def test_one_attempt_does_not_mark_every_step_performed(self) -> None:
        plan, attempt, hypothesis = self._planned_attempt()
        plan_coverage = json.loads(str(plan["coverage_json"]))
        step_count = len(plan_coverage["playbook_plan"]["steps"])
        self.assertGreaterEqual(step_count, 3)
        self.system["orchestrator"]._execute_claim_probe(
            self.engagement_id,
            self.feature,
            self.store.get_application(str(self.feature["application_id"])),
            attempt,
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
            baseline_session_id=str(self.session_a["session_id"]),
            alternate_session_id=str(self.session_b["session_id"]),
        )
        events = [
            json.loads(str(item["details_json"]))
            for item in self.store.list_events(self.engagement_id)
            if item["event_type"] == "PLAYBOOK_STEPS_EVALUATED"
        ]
        self.assertTrue(events)
        latest = events[-1]
        performed = [s for s in latest["steps"] if s["outcome"] == STEP_PERFORMED]
        # Two operations ran, so at most two steps can be attributed.
        self.assertLessEqual(len(performed), 2)
        self.assertLess(len(performed), step_count)
        for step in performed:
            self.assertTrue(step["bound_operation_id"])
            self.assertTrue(step["bound_evidence_ids"])

    # --- honest non-performed states ----------------------------------------

    def test_plan_only_step_is_not_reported_as_performed(self) -> None:
        plan, attempt, _ = self._planned_attempt()
        records = build_step_records(
            self.store,
            test_plan_id=str(plan["test_plan_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
        )
        self.assertTrue(records)
        for record in records:
            self.assertEqual(record["outcome"], STEP_NOT_EXECUTED)

    def test_completed_attempt_without_binding_is_inconclusive(self) -> None:
        plan, attempt, _ = self._planned_attempt()
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="SUPPORTED",
            rationale="result recorded without step binding",
        )
        records = build_step_records(
            self.store,
            test_plan_id=str(plan["test_plan_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
        )
        for record in records:
            self.assertEqual(record["outcome"], STEP_INCONCLUSIVE)

    def test_blocked_attempt_reports_blocked_steps(self) -> None:
        plan, attempt, _ = self._planned_attempt()
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="BLOCKED_BY_POLICY",
            rationale="policy denied",
        )
        records = build_step_records(
            self.store,
            test_plan_id=str(plan["test_plan_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
        )
        for record in records:
            self.assertEqual(record["outcome"], STEP_BLOCKED)

    def test_invalid_attempt_reports_inconclusive_steps(self) -> None:
        plan, attempt, _ = self._planned_attempt()
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="INVALID_TEST",
            rationale="invalid",
        )
        records = build_step_records(
            self.store,
            test_plan_id=str(plan["test_plan_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
        )
        for record in records:
            self.assertEqual(record["outcome"], STEP_INCONCLUSIVE)

    def test_binding_to_a_foreign_operation_is_rejected(self) -> None:
        plan, attempt, _ = self._planned_attempt()
        # Bind a fabricated operation id that does not belong to this attempt.
        records = build_step_records(
            self.store,
            test_plan_id=str(plan["test_plan_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
            step_bindings={1: {"operation_id": "op-not-real", "evidence_ids": []}},
        )
        self.assertEqual(records[0]["outcome"], STEP_INCONCLUSIVE)

    def test_recording_failure_is_visible(self) -> None:
        # A nonexistent plan yields no records but must not raise silently.
        records = record_step_execution(
            self.store,
            engagement_id=self.engagement_id,
            test_plan_id="plan-does-not-exist",
            test_attempt_id="attempt-does-not-exist",
        )
        self.assertEqual(records, [])


class PlanOrderTests(unittest.TestCase):
    """``order`` must identify a step uniquely across the whole plan."""

    def _guidance(self, playbook_id: str, version: int, methodology: list[str]):
        return {
            "playbook_id": playbook_id,
            "version": version,
            "guidance": {
                "methodology": methodology,
                "evidence_requirements": [f"{playbook_id}-evidence"],
            },
        }

    def test_orders_are_unique_across_multiple_playbooks(self) -> None:
        from research_core.playbooks import playbook_plan_instructions

        guidance = [
            self._guidance("PB-A", 1, ["A1", "A2", "A3"]),
            self._guidance("PB-B", 2, ["B1", "B2"]),
        ]
        plan = playbook_plan_instructions(guidance)
        self.assertEqual([s["order"] for s in plan["steps"]], [1, 2, 3, 4, 5])
        self.assertEqual(
            [s["playbook_id"] for s in plan["steps"]],
            ["PB-A", "PB-A", "PB-A", "PB-B", "PB-B"],
        )
        self.assertEqual(
            [s["instruction"] for s in plan["steps"]],
            ["A1", "A2", "A3", "B1", "B2"],
        )
        self.assertEqual(
            [s["version"] for s in plan["steps"]], [1, 1, 1, 2, 2]
        )
        for step in plan["steps"]:
            self.assertEqual(
                step["authorization"], "POLICY_AND_EXECUTION_ENGINE_REQUIRED"
            )
        self.assertEqual(
            [item["playbook_id"] for item in plan["acceptance"]], ["PB-A", "PB-B"]
        )
        self.assertEqual(
            plan["evidence_requirements"], ["PB-A-evidence", "PB-B-evidence"]
        )
        self.assertIs(plan["advisory_only"], True)
        self.assertIs(plan["execution_authorized"], False)

    def test_single_playbook_keeps_sequential_orders(self) -> None:
        from research_core.playbooks import playbook_plan_instructions

        plan = playbook_plan_instructions(
            [self._guidance("PB-A", 1, ["A1", "A2", "A3"])]
        )
        self.assertEqual([s["order"] for s in plan["steps"]], [1, 2, 3])

    def test_empty_guidance_yields_no_steps(self) -> None:
        from research_core.playbooks import playbook_plan_instructions

        plan = playbook_plan_instructions([])
        self.assertEqual(plan["steps"], [])
        self.assertEqual(plan["acceptance"], [])
        self.assertEqual(plan["evidence_requirements"], [])
        self.assertIs(plan["advisory_only"], True)
        self.assertIs(plan["execution_authorized"], False)


if __name__ == "__main__":
    unittest.main()
