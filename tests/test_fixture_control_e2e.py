"""End-to-end proof that a synthetic class fixture control gates the product path.

Unit tests already prove ``_conditions_match`` arithmetic. These tests exercise
the real product path instead:

    ClassCoverageSweep
      -> Orchestrator._execute_campaign_plan
      -> Orchestrator._execute_claim_probe (three passes)
      -> ExecutionEngine
      -> SyntheticClassRuntime
      -> Evidence -> map_attempt_evidence -> classify_evidence_against_scope
      -> HypothesisEngine.evaluate_conclusion

The load-bearing case is ``test_control_failure_blocks_confirmation_end_to_end``:
the third (secure-control) pass is made not to block by stripping the control
header inside the real ``SyntheticClassRuntime.execute``. The orchestrator,
execution engine, evidence mapper, and classifier all still run normally, so a
CONFIRMED conclusion here would mean the control genuinely does not gate the
product path.
"""
from __future__ import annotations

import dataclasses
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.class_mock import CLASS_FIXTURES, SyntheticClassRuntime
from research_core.domain import (
    ExecutionResult,
    ExecutionStatus,
    PolicyDecision,
    PolicyOutcome,
    ScopeRule,
    ScopeStatus,
    TestingEligibility,
)
from research_core.entities import (
    AttemptResult,
    HypothesisConclusion,
    ReconDepth,
)
from research_core.execution import ExecutionEngine
from research_core.factory import build_mock_system
from research_core.store import Store

SECURE_CONTROL_MISSING_RATIONALE = (
    "Secure control pass produced no Evidence; the "
    "fixture control could not be demonstrated."
)


def _evidence_payloads(system: dict, evidence_ids: list[str]) -> list[dict]:
    return [
        json.loads(system["evidence"].read_verified(str(evidence_id)))
        for evidence_id in evidence_ids
    ]


class FixtureControlEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "fixture-control-e2e",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="fixture control e2e"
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
            name="Fixture Control E2E Program",
            platform="local-fixture",
            source_reference="fixture control e2e",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    # -- helpers ---------------------------------------------------------

    def _sweep_sql_injection(self) -> dict:
        return self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )

    def _attempt(self) -> dict:
        attempts = self.store.list_test_attempts(self.engagement.engagement_id)
        self.assertEqual(len(attempts), 1)
        return attempts[0]

    def _attempt_evidence_ids(self, attempt: dict) -> list[str]:
        return [str(item) for item in json.loads(attempt["evidence_ids_json"])]

    def _hypothesis(self, hypothesis_id: str) -> dict:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        self.assertIsNotNone(hypothesis)
        return hypothesis

    def _findings_for(self, hypothesis_id: str) -> list[dict]:
        return [
            item
            for item in self.store.list_findings(self.engagement.engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]

    def _attempt_rationale(self) -> str:
        completed = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TEST_ATTEMPT_COMPLETED"
        ]
        self.assertEqual(len(completed), 1)
        return str(json.loads(str(completed[0]["details_json"]))["rationale"])

    # -- required tests --------------------------------------------------

    def test_real_sweep_runs_three_evidence_passes_per_class(self) -> None:
        result = self._sweep_sql_injection()
        self.assertEqual(result["classes_completed"], 1)

        attempt = self._attempt()
        evidence_ids = self._attempt_evidence_ids(attempt)
        self.assertEqual(len(evidence_ids), 3)

        payloads = _evidence_payloads(self.system, evidence_ids)
        self.assertEqual(
            [payload["request"]["variation"] for payload in payloads],
            ["baseline", "alternate-account", "secure-control"],
        )
        control_body = json.loads(payloads[2]["response"]["body"])
        self.assertIs(control_body["blocked"], True)
        self.assertIs(control_body["vulnerable"], False)

    def test_control_failure_blocks_confirmation_end_to_end(self) -> None:
        """The control header is removed inside the real runtime for the control pass.

        This is deliberately the narrowest possible fault: the orchestrator still
        issues the third request, the execution engine still records Evidence for
        it, and map/classify still evaluate it. Only the runtime's decision to
        honour ``x-mock-control`` is defeated, which is the "control does not
        block" condition the product must reject.
        """
        original_execute = SyntheticClassRuntime.execute

        def execute_without_control(runtime_self, intent):
            if intent.variation == "secure-control":
                intent = dataclasses.replace(
                    intent,
                    request_headers=tuple(
                        (name, value)
                        for name, value in intent.request_headers
                        if str(name).lower() != "x-mock-control"
                    ),
                )
            return original_execute(runtime_self, intent)

        with mock.patch.object(
            SyntheticClassRuntime, "execute", new=execute_without_control
        ):
            result = self._sweep_sql_injection()

        self.assertEqual(result["classes_completed"], 0)
        hypothesis_id = str(result["results"][0]["hypothesis_id"])
        attempt = self._attempt()
        self.assertEqual(attempt["result"], AttemptResult.INCONCLUSIVE.value)

        # The control was executed and recorded, but it observed no blocking. The
        # confirmation is rejected because classification evaluated that record,
        # not because evidence was silently dropped.
        evidence_ids = self._attempt_evidence_ids(attempt)
        self.assertEqual(len(evidence_ids), 3)
        control_body = json.loads(
            _evidence_payloads(self.system, evidence_ids)[2]["response"]["body"]
        )
        self.assertIs(control_body["blocked"], False)
        self.assertIs(control_body["vulnerable"], True)

        self.assertEqual(
            self._hypothesis(hypothesis_id)["conclusion"],
            HypothesisConclusion.UNRESOLVED.value,
        )
        self.assertEqual(self._findings_for(hypothesis_id), [])

    def test_missing_control_evidence_blocks_confirmation(self) -> None:
        original_execute = ExecutionEngine.execute

        def execute_without_control_evidence(engine_self, intent, **kwargs):
            if intent.variation == "secure-control":
                # Model an Evidence-capture failure for the control pass only:
                # no control record may exist downstream, so the attempt cannot
                # "omit" a broken control and fall back to two-pass confirmation.
                return ExecutionResult(
                    operation_id="control-evidence-capture-failed",
                    status=ExecutionStatus.EVIDENCE_CAPTURE_FAILED,
                    policy_decision=PolicyDecision(
                        outcome=PolicyOutcome.ALLOW,
                        reason="Synthetic control pass test fault.",
                        scope_status=ScopeStatus.IN_SCOPE,
                        testing_eligibility=(
                            TestingEligibility.ELIGIBLE_FOR_ACTIVE_TESTING
                        ),
                        policy_version=0,
                        policy_snapshot_id=None,
                    ),
                    evidence_id=None,
                    evidence_sha256=None,
                    message=(
                        "Synthetic control Evidence deliberately dropped by the "
                        "end-to-end test."
                    ),
                )
            return original_execute(engine_self, intent, **kwargs)

        with mock.patch.object(
            ExecutionEngine, "execute", new=execute_without_control_evidence
        ):
            result = self._sweep_sql_injection()

        self.assertEqual(result["classes_completed"], 0)
        self.assertEqual(
            result["results"][0]["status"], AttemptResult.INCONCLUSIVE.value
        )
        hypothesis_id = str(result["results"][0]["hypothesis_id"])
        attempt = self._attempt()
        self.assertEqual(attempt["result"], AttemptResult.INCONCLUSIVE.value)
        # The orchestrator records INCONCLUSIVE before binding any pass to the
        # attempt, so the attempt carries no evidence references. The Evidence
        # itself was still captured: baseline and alternate exist, and only the
        # control record is absent. That distinguishes "control missing" from
        # "the whole probe never ran".
        self.assertEqual(self._attempt_evidence_ids(attempt), [])
        variations = []
        for record in self.store.list_evidence(self.engagement.engagement_id):
            if str(record["evidence_type"]) != "MOCK_HTTP_EXCHANGE":
                continue
            payload = json.loads(self.system["evidence"].read_verified(
                str(record["evidence_id"])
            ))
            request = payload.get("request")
            if isinstance(request, dict) and "variation" in request:
                variations.append(str(request["variation"]))
        self.assertIn("baseline", variations)
        self.assertIn("alternate-account", variations)
        self.assertNotIn("secure-control", variations)
        self.assertIn(SECURE_CONTROL_MISSING_RATIONALE, self._attempt_rationale())
        self.assertEqual(self._findings_for(hypothesis_id), [])

    def test_verified_conclusion_carries_control_check(self) -> None:
        result = self._sweep_sql_injection()
        hypothesis_id = str(result["results"][0]["hypothesis_id"])
        hypothesis = self._hypothesis(hypothesis_id)
        self.assertEqual(
            hypothesis["conclusion"], HypothesisConclusion.CONFIRMED.value
        )
        findings = self._findings_for(hypothesis_id)
        self.assertEqual(len(findings), 1)
        finding_id = str(findings[0]["finding_id"])
        scope = json.loads(str(hypothesis["claim_scope_json"]))
        evidence_ids = self._attempt_evidence_ids(self._attempt())
        self.assertEqual(len(evidence_ids), 3)

        with_control = self.system["verification"].verify_claim_evidence(
            finding_id,
            scope=scope,
            evidence_ids=evidence_ids,
            rationale="Control record included in claim verification.",
        )
        self.assertIs(with_control["checks"]["claim_positive_conditions"], True)
        self.assertEqual(with_control["checks"]["invalid_evidence"], 0)
        self.assertIs(with_control["checks"]["coverage_complete"], True)

        without_control = self.system["verification"].verify_claim_evidence(
            finding_id,
            scope=scope,
            evidence_ids=evidence_ids[:2],
            rationale="Control record intentionally omitted from claim verification.",
        )
        self.assertIs(without_control["checks"]["claim_positive_conditions"], False)

    def test_secure_fixture_produces_disproven_not_confirmed(self) -> None:
        """All three fixture passes block, so the reachable conclusion is DISPROVEN.

        The fault is applied at the runtime boundary exactly as the secure-control
        pass requests it: the baseline and alternate passes are given the same
        ``X-Mock-Control`` header the orchestrator already sends on the third pass.
        The orchestrator, engine, mapper, verifier, and classifier all run on the
        normal path; DISPROVEN therefore remains reachable end to end.
        """
        original_execute = SyntheticClassRuntime.execute

        def execute_secure_for_every_pass(runtime_self, intent):
            if intent.variation in {"baseline", "alternate-account"}:
                headers = list(intent.request_headers)
                class_key = next(
                    (
                        str(value)
                        for name, value in headers
                        if str(name).lower() == "x-mock-class"
                    ),
                    "",
                )
                fixture = CLASS_FIXTURES.get(class_key)
                if fixture is not None:
                    headers.append(("X-Mock-Control", fixture.secure_control_value))
                intent = dataclasses.replace(intent, request_headers=tuple(headers))
            return original_execute(runtime_self, intent)

        with mock.patch.object(
            SyntheticClassRuntime, "execute", new=execute_secure_for_every_pass
        ):
            result = self._sweep_sql_injection()

        self.assertEqual(result["classes_completed"], 1)
        hypothesis_id = str(result["results"][0]["hypothesis_id"])
        attempt = self._attempt()
        self.assertEqual(attempt["result"], AttemptResult.NOT_SUPPORTED.value)
        evidence_ids = self._attempt_evidence_ids(attempt)
        self.assertEqual(len(evidence_ids), 3)
        payloads = _evidence_payloads(self.system, evidence_ids)
        self.assertEqual(
            [payload["request"]["variation"] for payload in payloads],
            ["baseline", "alternate-account", "secure-control"],
        )
        for payload in payloads:
            body = json.loads(payload["response"]["body"])
            self.assertIs(body["blocked"], True)
            self.assertIs(body["vulnerable"], False)
        self.assertEqual(
            self._hypothesis(hypothesis_id)["conclusion"],
            HypothesisConclusion.DISPROVEN.value,
        )
        self.assertEqual(self._findings_for(hypothesis_id), [])


if __name__ == "__main__":
    unittest.main()
