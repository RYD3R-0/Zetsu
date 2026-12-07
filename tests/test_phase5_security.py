"""Phase 5 WP-01 adversarial GraphQL authority-boundary tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import graphql_claim_scope, validate_claim_scope
from research_core.dispatch import DispatchDenied
from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.graphql_protocol import (
    GraphQLDocumentError,
    resolve_graphql_intent,
    validate_graphql_intent,
)
from research_core.policy import PolicyEngine
from research_core.store import Store

RUNNING = "RUNNING"


class Phase5GraphQLSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-graphql-security",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 fixture"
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
            name="Phase 5 Program",
            platform="local-fixture",
            source_reference="phase5 fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.auth = self.system["auth"]
        self.auth.seed_engagement(self.engagement.engagement_id)
        self.session = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-a",
            role="USER",
            tenant="tenant-a",
        )
        self.policy = PolicyEngine(self.store)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _intent(
        self,
        *,
        document: str | None = None,
        operation_class: OperationClass = OperationClass.READ_ONLY,
        headers: tuple[tuple[str, str], ...] = (),
        protocol: str = "GRAPHQL_QUERY",
    ) -> OperationIntent:
        all_headers = list(headers)
        if document is not None:
            all_headers.insert(0, ("X-Mock-GraphQL-Query", document))
        return OperationIntent(
            self.engagement.engagement_id,
            "POST",
            "https://app.example.test/graphql",
            operation_class,
            "Phase 5 GraphQL adversarial fixture.",
            account_context="account-a",
            session_id=str(self.session["session_id"]),
            request_headers=tuple(all_headers),
            protocol=protocol,
        )

    def _execute(self, intent: OperationIntent):
        return self.system["execution"].execute(intent, runtime_key="graphql")

    def _role(self) -> str:
        return str(
            self.auth.get_account(self.engagement.engagement_id, "account-a")["role"]
        )

    def test_valid_query_is_accepted_on_read_only_path(self) -> None:
        decision = self.policy.evaluate(self._intent(document="query { viewer }"))
        self.assertEqual(decision.outcome.value, "ALLOW")
        result = self._execute(self._intent(document="query { viewer }"))
        self.assertEqual(result.status.value, "COMPLETED")
        self.assertEqual(self._role(), "USER")

    def test_mutation_declared_read_only_is_denied(self) -> None:
        intent = self._intent(
            document="mutation { updateProfile }",
            operation_class=OperationClass.READ_ONLY,
            headers=(
                ("X-Mock-GraphQL-Operation", "mutation"),
                ("X-Mock-GraphQL-Field", "updateProfile"),
                ("X-Mock-GraphQL-Property", "role"),
                ("X-Mock-GraphQL-Value", "ADMIN"),
            ),
        )
        decision = self.policy.evaluate(intent)
        self.assertEqual(decision.outcome.value, "DENY")
        self.assertIn("mutation", decision.reason.lower())
        result = self._execute(intent)
        self.assertEqual(result.status.value, "BLOCKED_BY_POLICY")
        self.assertEqual(self._role(), "USER")

    def test_forged_legacy_headers_conflicting_with_document_are_denied(self) -> None:
        intent = self._intent(
            document="query { viewer }",
            headers=(
                ("X-Mock-GraphQL-Operation", "mutation"),
                ("X-Mock-GraphQL-Field", "updateProfile"),
                ("X-Mock-GraphQL-Property", "role"),
                ("X-Mock-GraphQL-Value", "ADMIN"),
            ),
        )
        with self.assertRaises(GraphQLDocumentError):
            resolve_graphql_intent(intent)
        result = self._execute(intent)
        self.assertEqual(result.status.value, "BLOCKED_BY_POLICY")
        self.assertEqual(self._role(), "USER")

    def test_multiple_operations_require_unambiguous_name(self) -> None:
        document = (
            "query ReadViewer { viewer } "
            "mutation Escalate { updateProfile }"
        )
        ambiguous = self._intent(document=document)
        self.assertEqual(self.policy.evaluate(ambiguous).outcome.value, "DENY")

        wrong_name = self._intent(
            document=document,
            headers=(("X-Mock-GraphQL-Operation-Name", "Missing"),),
        )
        self.assertEqual(self.policy.evaluate(wrong_name).outcome.value, "DENY")

        mutation_by_name = self._intent(
            document=document,
            headers=(("X-Mock-GraphQL-Operation-Name", "Escalate"),),
        )
        self.assertEqual(self.policy.evaluate(mutation_by_name).outcome.value, "DENY")

        query_by_name = self._intent(
            document=document,
            headers=(("X-Mock-GraphQL-Operation-Name", "ReadViewer"),),
        )
        self.assertEqual(self.policy.evaluate(query_by_name).outcome.value, "ALLOW")

    def test_missing_malformed_and_partial_metadata_fail_closed(self) -> None:
        missing = self._intent()
        self.assertEqual(self.policy.evaluate(missing).outcome.value, "DENY")

        malformed = self._intent(document="query { viewer")
        self.assertEqual(self.policy.evaluate(malformed).outcome.value, "DENY")

        partial = self._intent(
            headers=(("X-Mock-GraphQL-Operation", "query"),)
        )
        self.assertEqual(self.policy.evaluate(partial).outcome.value, "DENY")

        wrong_field_for_operation = self._intent(
            document="query { updateProfile }"
        )
        self.assertEqual(
            self.policy.evaluate(wrong_field_for_operation).outcome.value, "DENY"
        )

        subscription = self._intent(document="subscription { viewer }")
        self.assertEqual(self.policy.evaluate(subscription).outcome.value, "DENY")

    def test_claim_scope_rejects_mutation_as_read_only(self) -> None:
        with self.assertRaises(ValueError):
            graphql_claim_scope(
                feature_name="GraphQL profile",
                mechanism="property",
                graphql_operation_type="mutation",
                root_field="updateProfile",
                operation_class="READ_ONLY",
            )
        with self.assertRaises(ValueError):
            graphql_claim_scope(
                feature_name="GraphQL profile",
                mechanism="object",
                graphql_operation_type="mutation",
                root_field="updateProfile",
                operation_class="READ_ONLY",
            )

    def test_persisted_inconsistent_claim_scope_is_not_precise(self) -> None:
        inconsistent = {
            "schema_version": 1,
            "vulnerability_class": "BROKEN_ACCESS_CONTROL",
            "dimensions": {
                "feature": "GraphQL profile",
                "endpoint": {"path_template": "/graphql", "methods": ["POST"]},
                "operation": "READ_ONLY",
                "api_surface": "GRAPHQL",
                "graphql_mechanism": "property",
                "graphql_operation_type": "mutation",
                "graphql_root_field": "updateProfile",
                "object_owner": "account-a",
                "actor_context": "account-a",
                "principal_context": "account-a",
                "security_invariant": "fixture",
                "subclass_ids": ["AZ-05"],
            },
            "required_dimensions": [
                "feature",
                "endpoint",
                "operation",
                "api_surface",
                "graphql_mechanism",
                "graphql_operation_type",
                "graphql_root_field",
                "actor_context",
                "principal_context",
                "security_invariant",
                "subclass_ids",
            ],
            "coverage": {
                "endpoints": [{"path_template": "/graphql", "methods": ["POST"]}],
                "resource_ids": ["account-a"],
            },
            "compound": False,
            "conclusion_conditions": {"CONFIRMED": {}, "DISPROVEN": {}},
        }
        validation = validate_claim_scope(inconsistent)
        self.assertFalse(validation["precise"])
        self.assertTrue(
            any("GraphQL" in reason for reason in validation["reasons"])
        )

    def test_state_changing_graphql_mutation_requires_one_use_approval(self) -> None:
        intent = self._intent(
            document="mutation { updateProfile }",
            operation_class=OperationClass.STATE_CHANGING,
            headers=(
                ("X-Mock-GraphQL-Property", "email"),
                ("X-Mock-GraphQL-Value", "phase5@example.test"),
            ),
        )
        pending = self._execute(intent)
        self.assertEqual(pending.status.value, "AWAITING_APPROVAL")
        from research_core.authority import operation_fingerprint

        fingerprint = operation_fingerprint(intent)
        approval = [
            item
            for item in self.store.list_approvals(self.engagement.engagement_id)
            if item["operation_fingerprint"] == fingerprint
            and item["state"] == "PENDING"
        ][-1]
        self.store.decide_approval(
            str(approval["approval_id"]),
            approved=True,
            approver="phase5-researcher",
        )
        approved = self.system["execution"].execute(
            intent,
            approval_id=str(approval["approval_id"]),
            runtime_key="graphql",
        )
        self.assertEqual(approved.status.value, "COMPLETED")
        replay = self.system["execution"].execute(
            intent,
            approval_id=str(approval["approval_id"]),
            runtime_key="graphql",
        )
        self.assertIn(
            replay.status.value, {"BLOCKED_BY_POLICY", "AWAITING_APPROVAL"}
        )

    def test_runtime_rejects_direct_dispatch_without_authority_grant(self) -> None:
        runtime = self.system["graphql"]
        with self.assertRaises(DispatchDenied):
            runtime.execute(self._intent(document="query { viewer }"))

    def test_runtime_rejects_mutation_even_with_dispatch_grant(self) -> None:
        from research_core.dispatch import dispatch_grant

        runtime = self.system["graphql"]
        mutation = self._intent(
            document="mutation { updateProfile }",
            operation_class=OperationClass.READ_ONLY,
            headers=(("X-Mock-GraphQL-Property", "role"),),
        )
        with dispatch_grant("phase5-test-grant"):
            with self.assertRaises(GraphQLDocumentError):
                runtime.execute(mutation)

    def test_campaign_does_not_trust_malformed_plan_operation_label(self) -> None:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "GraphQL profile"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        malformed_scope = {
            "schema_version": 1,
            "vulnerability_class": "BROKEN_ACCESS_CONTROL",
            "dimensions": {
                "feature": str(feature["name"]),
                "endpoint": {"path_template": "/graphql", "methods": ["POST"]},
                "operation": "READ_ONLY",
                "api_surface": "GRAPHQL",
                "graphql_mechanism": "property",
                "graphql_operation_type": "mutation",
                "graphql_root_field": "updateProfile",
                "object_owner": "account-a",
                "actor_context": "account-a",
                "principal_context": "account-a",
                "security_invariant": "fixture",
                "subclass_ids": ["AZ-05"],
            },
            "required_dimensions": [
                "feature",
                "endpoint",
                "operation",
                "api_surface",
                "graphql_mechanism",
                "graphql_operation_type",
                "graphql_root_field",
                "actor_context",
                "principal_context",
                "security_invariant",
                "subclass_ids",
            ],
            "coverage": {
                "endpoints": [{"path_template": "/graphql", "methods": ["POST"]}],
                "resource_ids": ["account-a"],
            },
            "compound": False,
            "conclusion_conditions": {"CONFIRMED": {}, "DISPROVEN": {}},
        }
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Malformed GraphQL campaign claim",
            claim="Malformed persisted GraphQL scope must not execute.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Phase 5 adversarial fixture.",
            claim_scope=malformed_scope,
        )
        # The engine correctly refuses to plan an imprecise scope, but this test's
        # subject is campaign distrust of a *persisted* malformed operation label.
        # Write the plan through the store so the campaign path is exercised with
        # the malformed scope intact instead of failing at plan creation.
        self.store.create_test_plan(
            self.engagement.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            objective="Persisted malformed GraphQL plan fixture.",
            baseline="Synthetic baseline.",
            variations=["Synthetic variation."],
            success_criteria="Marker observed.",
            failure_criteria="Marker absent.",
            evidence_requirements="One Evidence record per attempt.",
        )
        executed: list[str] = []

        def execute(engagement_id, hypothesis_id):
            executed.append(hypothesis_id)
            return {"status": "SUPPORTED"}

        result = self.system["campaign"].run_round(
            self.engagement.engagement_id,
            execute_read_only_plan=execute,
            max_actions=20,
        )
        self.assertNotIn(str(hypothesis["hypothesis_id"]), executed)
        self.assertIsNone(
            self.system["campaign"]._authoritative_plan_operation(
                self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
            )
        )
        direct = self.system["orchestrator"]._execute_campaign_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(direct["status"], "BLOCKED")
        blocked = [
            item
            for item in result["decisions"]
            if item["target_id"] == str(hypothesis["hypothesis_id"])
            and item["status"] != "APPLIED"
        ]
        self.assertTrue(blocked)
        self.assertEqual(
            blocked[0]["action_type"], "REVIEW_HYPOTHESIS"
        )
        self.assertEqual(
            blocked[0]["detail"]["reason"], "unsupported_or_imprecise_claim_scope"
        )
        self.assertEqual(self._role(), "USER")

    def test_rest_post_read_only_regression_remains_denied(self) -> None:
        intent = OperationIntent(
            self.engagement.engagement_id,
            "POST",
            "https://app.example.test/api/rest/accounts/account-a",
            OperationClass.READ_ONLY,
            "Phase 5 REST regression.",
            account_context="account-a",
            session_id=str(self.session["session_id"]),
        )
        self.assertEqual(self.policy.evaluate(intent).outcome.value, "DENY")


if __name__ == "__main__":
    unittest.main()
