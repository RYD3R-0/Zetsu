"""Agent-role enforcement on the production claim-probe path.

`capabilities.py` defines a per-role HTTP method table, and `PolicyEngine`
enforces it only when `OperationIntent.agent_role` is populated. The
orchestrator's `_execute_claim_probe` used to build every intent without a
role, which made the capability table decorative in the product pipeline.
These tests pin the enforcement in place:

* every pass (baseline, alternate-account, secure-control) carries a role;
* a method outside that role's table is denied by policy, named as a
  capability rule, proving the check is live rather than inert;
* an ordinary read-only claim probe still reaches Evidence and a result, so the
  enforcement did not break the working path.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.capabilities import ROLE_CAPABILITIES
from research_core.claim_integrity import (
    rest_api_claim_scope,
    synthetic_class_claim_scope,
)
from research_core.domain import (
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.entities import AgentRole, ReconDepth
from research_core.execution import ExecutionEngine
from research_core.factory import build_mock_system
from research_core.store import Store


class AgentRoleEnforcementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "agent-role-enforcement",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="agent role"
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Agent Role Program",
            platform="local-fixture",
            source_reference="agent role",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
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

    # --- helpers ---------------------------------------------------------

    def _investigation(self) -> dict:
        # The mock feature model permits one investigation per feature, so a
        # second claim in the same test reuses it rather than failing setup.
        existing = [
            item
            for item in self.store.list_feature_investigations(self.engagement_id)
            if str(item["feature_id"]) == str(self.feature["feature_id"])
        ]
        if existing:
            return existing[0]
        return self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def _rest_bola_attempt(self, title: str = "Role-enforced REST claim"):
        scope = rest_api_claim_scope(
            feature_name=str(self.feature["name"]),
            path_template="/api/rest/accounts/{account_id}",
            method="GET",
            mechanism="BOLA",
            object_owner="account-a",
            actor="account-a",
            principal_context="account-b",
            resource_id="account-a",
            source="agent-role-enforcement",
        )
        investigation = self._investigation()
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title=title,
            claim="The REST account endpoint must reject alternate-account access.",
            mode="LOGIC",
            confidence="HIGH",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Agent role enforcement fixture.",
            claim_scope=scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Agent role enforcement fixture.",
        )
        return hypothesis, attempt

    def _class_fixture_attempt(self, class_key: str = "sql_injection"):
        scope = synthetic_class_claim_scope(
            feature_name=str(self.feature["name"]), class_key=class_key
        )
        investigation = self._investigation()
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title=f"Role-enforced class fixture: {class_key}",
            claim=f"Class fixture {class_key} must enforce the approved control.",
            mode="EVIDENCE",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Agent role enforcement fixture.",
            claim_scope=scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Agent role enforcement fixture.",
        )
        return hypothesis, attempt

    def _probe_with_capture(self, hypothesis: dict, attempt: dict):
        captured: list[OperationIntent] = []
        original_execute = ExecutionEngine.execute

        def spy(engine_self, intent, **kwargs):
            captured.append(intent)
            return original_execute(engine_self, intent, **kwargs)

        with mock.patch.object(ExecutionEngine, "execute", new=spy):
            result = self.system["orchestrator"]._execute_claim_probe(
                self.engagement_id,
                self.feature,
                self.store.get_application(str(self.feature["application_id"])),
                attempt,
                self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
                baseline_session_id=str(self.session_a["session_id"]),
                alternate_session_id=str(self.session_b["session_id"]),
            )
        return result, captured

    # --- the enforced contract ------------------------------------------

    def test_claim_probe_sets_an_agent_role(self) -> None:
        hypothesis, attempt = self._rest_bola_attempt()
        result, captured = self._probe_with_capture(hypothesis, attempt)

        self.assertTrue(result and result.get("evidence_ids"))
        self.assertTrue(captured, "the claim probe must issue execution intents")
        known_roles = set(ROLE_CAPABILITIES)
        for intent in captured:
            self.assertIsNotNone(intent.agent_role)
            self.assertNotEqual(str(intent.agent_role).strip(), "")
            self.assertIn(intent.agent_role, known_roles)
            # The execution stage owns read-only claim probes.
            self.assertEqual(intent.agent_role, AgentRole.EXECUTION.value)

    def test_forbidden_method_is_rejected_by_policy(self) -> None:
        denied = self.system["policy"].evaluate(
            OperationIntent(
                self.engagement_id,
                "DELETE",
                "https://app.example.test/api/rest/accounts/account-a",
                OperationClass.STATE_CHANGING,
                "agent role capability probe",
                agent_role=AgentRole.EXECUTION.value,
            )
        )
        self.assertEqual(denied.outcome, PolicyOutcome.DENY)
        self.assertIn("capability", denied.reason.lower())
        self.assertIn("Agent role capability", denied.reason)

        # The same shape with a permitted method is allowed, so the denial is
        # attributable to the role-method mismatch rather than destination.
        allowed = self.system["policy"].evaluate(
            OperationIntent(
                self.engagement_id,
                "GET",
                "https://app.example.test/api/rest/accounts/account-a",
                OperationClass.READ_ONLY,
                "agent role capability probe",
                agent_role=AgentRole.EXECUTION.value,
            )
        )
        self.assertEqual(allowed.outcome, PolicyOutcome.ALLOW)

    def test_read_only_claim_probe_still_succeeds(self) -> None:
        hypothesis, attempt = self._rest_bola_attempt("Regression guard claim")
        result, _ = self._probe_with_capture(hypothesis, attempt)

        self.assertIsNotNone(result)
        self.assertIsNotNone(result.get("finding_id"))
        self.assertGreaterEqual(len(result["evidence_ids"]), 2)
        for evidence_id in result["evidence_ids"]:
            raw = self.system["evidence"].read_verified(str(evidence_id))
            self.assertTrue(json.loads(raw)["response"])
        completed = self.store.get_test_attempt(str(attempt["test_attempt_id"]))
        self.assertEqual(completed["result"], "SUPPORTED")

    def test_class_fixture_control_pass_also_sets_role(self) -> None:
        hypothesis, attempt = self._class_fixture_attempt()
        result, captured = self._probe_with_capture(hypothesis, attempt)

        self.assertTrue(result and result.get("evidence_ids"))
        self.assertEqual(
            [intent.variation for intent in captured],
            ["baseline", "alternate-account", "secure-control"],
        )
        control = captured[2]
        self.assertEqual(control.agent_role, AgentRole.EXECUTION.value)

    def test_no_probe_leaves_agent_role_unset(self) -> None:
        captured_all: list[OperationIntent] = []
        for hypothesis, attempt in (
            self._rest_bola_attempt("Unset-role REST claim"),
            self._class_fixture_attempt("path_traversal"),
        ):
            _, captured = self._probe_with_capture(hypothesis, attempt)
            captured_all.extend(captured)

        self.assertEqual(len(captured_all), 5)  # two REST passes + three fixture passes
        self.assertTrue(
            all(intent.agent_role is not None for intent in captured_all),
            [intent.variation for intent in captured_all if intent.agent_role is None],
        )
        self.assertTrue(
            all(intent.agent_role in set(ROLE_CAPABILITIES) for intent in captured_all)
        )


if __name__ == "__main__":
    unittest.main()
