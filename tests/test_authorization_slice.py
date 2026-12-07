"""End-to-end authorization vertical slice (AZ-01, REST surface).

This drives one class through the whole system against a **vulnerable** and a
**secure** implementation using the *same* claim scope and request shape. The
difference comes from ownership enforcement in the runtime, not a label.

The genuine ownership path is the REST surface (`MockRestApiRuntime`), which
derives `authorized` / `cross_user_access` from the authenticated identity and
the stored object state. The `CLASS_FIXTURE` surface is a different path: its
`synthetic/privilege` fixture is a fixed marker and cannot prove ownership
behaviour, so it is deliberately not used to claim an authorization result.

Path exercised:

    approved playbook selection
      -> precise REST BOLA claim scope
      -> Test Plan with playbook steps
      -> baseline (owner) + alternate (non-owner) operations
      -> Execution Engine (policy, capability, session checks)
      -> Evidence with real operation provenance
      -> ownership-based result classification
      -> conclusion verification
      -> inconclusive step records without verified semantic mappings
      -> dashboard visibility

Blocked and invalid paths stay unresolved.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import rest_api_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.playbook_steps import STEP_INCONCLUSIVE, STEP_PERFORMED
from research_core.provenance import ProvenanceRejected
from research_core.store import Store


class AuthorizationSliceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "authz-slice",
            [ScopeRule.from_origin("https://app.example.test", source_reference="slice")],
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
        program = self.store.create_program(
            self.engagement_id,
            name="Slice Program",
            platform="local-fixture",
            source_reference="slice",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.session_a = self.store.create_account_session(
            self.engagement_id, label="account-a", role="USER", tenant="tenant-a"
        )
        self.session_b = self.store.create_account_session(
            self.engagement_id, label="account-b", role="USER", tenant="tenant-b"
        )
        self._approve_sourced("PB-WSTG-ATHZ-04-IDOR")

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _approve_sourced(self, playbook_id: str) -> None:
        registry = self.system["playbooks"]
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            registry.transition(
                playbook_id, 1, status,
                actor=f"slice-{role.lower()}", role=role,
                rationale="End-to-end slice review.",
            )

    def _plan_for(self, title: str, *, object_owner: str = "account-a"):
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        # A REST BOLA claim: this is the ownership-aware surface.
        scope = rest_api_claim_scope(
            feature_name=str(self.feature["name"]),
            path_template="/api/rest/accounts/{account_id}",
            method="GET",
            mechanism="BOLA",
            object_owner=object_owner,
            actor="account-a",
            principal_context="account-b",
            # The attacked resource is the owner's own object.
            resource_id=object_owner,
            source="authorization-slice",
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title=title,
            claim="The REST account endpoint must reject alternate-account access.",
            mode="LOGIC",
            confidence="HIGH",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Authorization vertical slice.",
            claim_scope=scope,
        )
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
        return hypothesis, plan, attempt

    def _probe(self, attempt, hypothesis):
        return self.system["orchestrator"]._execute_claim_probe(
            self.engagement_id,
            self.feature,
            self.store.get_application(str(self.feature["application_id"])),
            attempt,
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
            baseline_session_id=str(self.session_a["session_id"]),
            alternate_session_id=str(self.session_b["session_id"]),
        )

    # --- vulnerable ownership behaviour -------------------------------------

    def test_alternate_identity_crossing_is_recorded(self) -> None:
        hypothesis, plan, attempt = self._plan_for("Crossing slice")
        result = self._probe(attempt, hypothesis)
        self.assertTrue(result and result.get("evidence_ids"))
        parsed = []
        for evidence_id in result["evidence_ids"]:
            raw = self.system["evidence"].read_verified(str(evidence_id))
            parsed.append(json.loads(raw)["response"]["body"])
        bodies = [json.loads(body) for body in parsed]
        # The alternate-account exchange must show the ownership boundary result.
        self.assertTrue(
            any(b.get("cross_user_access") is True for b in bodies)
            or any(b.get("cross_tenant_access") is True for b in bodies),
            f"expected a crossing in {bodies}",
        )

    def test_baseline_is_authorized_for_the_owner(self) -> None:
        hypothesis, plan, attempt = self._plan_for("Baseline slice")
        result = self._probe(attempt, hypothesis)
        bodies = []
        for evidence_id in result["evidence_ids"]:
            raw = self.system["evidence"].read_verified(str(evidence_id))
            bodies.append(json.loads(json.loads(raw)["response"]["body"]))
        self.assertTrue(any(b.get("authorized") is True for b in bodies))

    # --- the whole chain -----------------------------------------------------

    def test_full_chain_has_every_required_artifact(self) -> None:
        hypothesis, plan, attempt = self._plan_for("Full chain slice")
        result = self._probe(attempt, hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))

        self.assertTrue(coverage["playbook_plan"]["steps"])
        self.assertEqual(
            coverage["playbook_plan"]["steps"][0]["authorization"],
            "POLICY_AND_EXECUTION_ENGINE_REQUIRED",
        )
        self.assertGreaterEqual(len(result["evidence_ids"]), 2)
        for evidence_id in result["evidence_ids"]:
            record = self.store.get_evidence(str(evidence_id))
            self.assertEqual(record["engagement_id"], self.engagement_id)
            metadata = json.loads(str(record["metadata_json"]))
            self.assertTrue(metadata.get("operation_id"))
            self.assertEqual(
                self.system["orchestrator"].provenance.list_for_evidence(
                    str(evidence_id)
                ),
                [],
            )

        step_events = [
            json.loads(str(item["details_json"]))
            for item in self.store.list_events(self.engagement_id)
            if item["event_type"] == "PLAYBOOK_STEPS_EVALUATED"
        ]
        self.assertTrue(step_events)
        performed = [
            s for s in step_events[-1]["steps"] if s["outcome"] == STEP_PERFORMED
        ]
        self.assertEqual(performed, [])
        for step in step_events[-1]["steps"]:
            self.assertEqual(step["outcome"], STEP_INCONCLUSIVE)
            self.assertIsNone(step["bound_operation_id"])
            self.assertEqual(step["bound_evidence_ids"], [])

    def test_provenance_requires_exact_unambiguous_binding(self) -> None:
        hypothesis, plan, attempt = self._plan_for("Provenance slice")
        result = self._probe(attempt, hypothesis)
        coverage = json.loads(str(plan["coverage_json"]))
        step = coverage["playbook_plan"]["steps"][0]
        evidence_id, other_evidence_id = result["evidence_ids"][:2]
        evidence = self.store.get_evidence(str(evidence_id))
        operation_id = json.loads(str(evidence["metadata_json"]))["operation_id"]
        bindings = {step["order"]: {
            "operation_id": operation_id, "evidence_ids": [evidence_id]
        }}
        orchestrator = self.system["orchestrator"]
        arguments = dict(
            engagement_id=self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
            evidence_ids=result["evidence_ids"],
            plan_coverage=coverage,
            scope={},
            step_bindings=bindings,
        )
        duplicate_coverage = json.loads(json.dumps(coverage))
        duplicate_coverage["playbook_plan"]["steps"].append(dict(step))
        with self.assertRaises(ProvenanceRejected):
            orchestrator._record_playbook_provenance(
                **{**arguments, "plan_coverage": duplicate_coverage}
            )
        with self.assertRaises(ProvenanceRejected):
            orchestrator._record_playbook_provenance(
                **{**arguments, "step_bindings": {step["order"]: {
                    "operation_id": operation_id,
                    "evidence_ids": [other_evidence_id],
                }}}
            )
        other_step = coverage["playbook_plan"]["steps"][1]
        other_evidence = self.store.get_evidence(str(other_evidence_id))
        other_operation = json.loads(str(other_evidence["metadata_json"]))["operation_id"]
        # Two valid bindings are now written atomically instead of being refused.
        # The provenance service records them in one write transaction, so either
        # both persist or neither does. Assert the atomic success and then roll
        # the state back so the single-record assertions below still hold.
        multi = orchestrator._record_playbook_provenance(
            **{**arguments, "step_bindings": {
                **bindings,
                other_step["order"]: {
                    "operation_id": other_operation,
                    "evidence_ids": [other_evidence_id],
                },
            }}
        )
        self.assertEqual(len(multi), 2)
        self.assertEqual(
            {record["plan_step_order"] for record in multi},
            {step["order"], other_step["order"]},
        )
        with self.store._connect(immediate=True) as connection:
            connection.execute("DELETE FROM playbook_evidence_provenance")
        self.assertEqual(orchestrator.provenance.list_for_evidence(evidence_id), [])
        self.assertEqual(orchestrator.provenance.list_for_evidence(other_evidence_id), [])
        records = orchestrator._record_playbook_provenance(**arguments)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["plan_step_order"], step["order"])
        self.assertEqual(records[0]["operation_id"], operation_id)
        self.assertEqual(records[0]["evidence_id"], evidence_id)
        self.assertEqual(orchestrator.provenance.list_for_evidence(other_evidence_id), [])

    # --- secure implementation, same request shape --------------------------

    def test_secure_rest_runtime_denies_the_crossing(self) -> None:
        from research_core.auth_mock import SYNTHETIC_ACCOUNTS
        from research_core.dispatch import dispatch_grant
        from research_core.domain import OperationClass, OperationIntent
        from research_core.rest_graphql_mock import MockRestApiRuntime

        auth = self.system["auth"]
        tokens: dict[str, str] = {}
        for label in ("account-a", "account-b"):
            login = auth.login(
                self.engagement_id,
                label=label,
                credential=SYNTHETIC_ACCOUNTS[label]["password"],
            )
            self.assertEqual(login["status"], 200, login)
            self.assertTrue(login["session_token"], login)
            tokens[label] = str(login["session_token"])

        def call(runtime, actor: str, owner: str, fallback: str):
            # Fallback label differs from the token's account to prove precedence.
            with dispatch_grant(f"authz-slice:{actor}:GET:{owner}"):
                return runtime.execute(
                    OperationIntent(
                        self.engagement_id,
                        "GET",
                        f"https://app.example.test/api/rest/accounts/{owner}",
                        OperationClass.READ_ONLY,
                        f"authorization slice GET /api/rest/accounts/{owner}",
                        account_context=fallback,
                        request_headers=(("x-mock-auth-session", tokens[actor]),),
                    )
                )

        secure = MockRestApiRuntime(
            self.system["auth"], self.system["stateful"], secure=True
        )
        vulnerable = MockRestApiRuntime(
            self.system["auth"], self.system["stateful"], secure=False
        )

        # account-b's session must not read account-a's object; fallback=owner.
        denied = call(secure, "account-b", "account-a", "account-a")
        denied_body = json.loads(str(denied.response["body"]))
        self.assertEqual(denied.response["status"], 403)
        self.assertIs(denied_body["authenticated"], True)
        self.assertIs(denied_body["authorized"], False)
        self.assertIs(denied_body["cross_user_access"], False)
        self.assertIs(denied_body["data_exposed"], False)
        # The identity is the resolved session, not the account_context fallback.
        self.assertIs(denied_body["auth_session_supplied"], True)
        self.assertEqual(denied_body["account"], "account-b")

        # Owner baseline: account-a's own session reads its object; fallback=non-owner.
        baseline = call(secure, "account-a", "account-a", "account-b")
        baseline_body = json.loads(str(baseline.response["body"]))
        self.assertEqual(baseline.response["status"], 200)
        self.assertIs(baseline_body["authorized"], True)
        self.assertIs(baseline_body["data_exposed"], False)

        # The vulnerable runtime exposes the same crossing to the same identity.
        exposed = call(vulnerable, "account-b", "account-a", "account-a")
        exposed_body = json.loads(str(exposed.response["body"]))
        self.assertEqual(exposed.response["status"], 200)
        self.assertIs(exposed_body["authorized"], False)
        self.assertIs(exposed_body["cross_user_access"], True)
        self.assertIs(exposed_body["data_exposed"], True)

    # --- blocked and invalid -------------------------------------------------

    def test_blocked_attempt_stays_unresolved(self) -> None:
        hypothesis, plan, attempt = self._plan_for("Blocked slice")
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="BLOCKED_BY_POLICY",
            rationale="policy denied the operation",
        )
        conclusion = self.system["hypothesis"].evaluate_conclusion(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(conclusion["conclusion"], "UNRESOLVED")

    def test_invalid_attempt_does_not_disprove(self) -> None:
        hypothesis, plan, attempt = self._plan_for("Invalid slice")
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="INVALID_TEST",
            rationale="same account used for both contexts",
        )
        conclusion = self.system["hypothesis"].evaluate_conclusion(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(conclusion["conclusion"], "UNRESOLVED")

    def test_dashboard_and_matrix_agree(self) -> None:
        hypothesis, plan, attempt = self._plan_for("Dashboard slice")
        self._probe(attempt, hypothesis)
        summary = self.system["dashboard"].summary(self.engagement_id)
        self.assertGreaterEqual(summary["counts"]["test_attempts"], 1)
        matrix = summary["capability_matrix"]
        self.assertEqual(matrix["live_capable"], 0)
        self.assertGreater(matrix["total_subclasses"], 0)


if __name__ == "__main__":
    unittest.main()
