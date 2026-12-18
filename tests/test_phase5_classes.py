"""Phase 5 WP-08 vulnerability-class extension readiness tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.class_readiness import (
    ClassReadinessRegistry,
    UnknownVulnerabilityClass,
    UnsupportedVulnerabilityClass,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store


class ClassReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-classes",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 classes"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.readiness = ClassReadinessRegistry(self.store)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_every_taxonomy_subclass_has_explicit_readiness(self) -> None:
        summary = self.readiness.summary()
        self.assertGreater(summary["taxonomy_registered"], 40)
        self.assertGreater(summary["runtime_supported"], 10)
        # Every canonical subclass now has an approved runtime (including the
        # browser client-flow and loopback parser-pair classes), so none is
        # declared unsupported.
        self.assertEqual(summary["unsupported_count"], 0)
        for status in self.readiness.all_statuses():
            for stage in (
                "reasoning",
                "claim_generation",
                "test_plan",
                "runtime",
                "evidence",
                "verification",
                "coverage",
                "reporting",
                "learning",
            ):
                self.assertIn(stage, status)

    def test_supported_and_unsupported_runtime_semantics(self) -> None:
        supported = self.readiness.status("AZ-01")
        self.assertTrue(supported["runtime_supported"])
        self.assertEqual(supported["readiness"], "MOCK_SUPPORTED")
        # DOM XSS is now browser-verified rather than unrepresentable. The class
        # that remains genuinely non-representable is the other client-side one,
        # which needs a live DOM and browser APIs this verifier does not model.
        browser_verified = self.readiness.status("INJ-03")
        self.assertTrue(browser_verified["runtime_supported"])
        self.assertEqual(browser_verified["runtime"], "VERIFIER_BACKED")
        client_flow = self.readiness.status("INJ-10")
        self.assertTrue(client_flow["runtime_supported"])
        self.assertEqual(client_flow["runtime"], "VERIFIER_BACKED")
        smuggling = self.readiness.status("BRW-05")
        self.assertTrue(smuggling["runtime_supported"])
        self.assertEqual(smuggling["runtime"], "VERIFIER_BACKED")
        observation = self.readiness.status("MIS-01")
        self.assertTrue(observation["runtime_supported"])
        self.assertEqual(observation["runtime"], "VERIFIER_BACKED")
        with self.assertRaises(UnknownVulnerabilityClass):
            self.readiness.status("FAKE-99")

    def test_every_declared_fixture_is_runtime_supported(self) -> None:
        from research_core.class_mock import CLASS_FIXTURES

        for class_key, fixture in CLASS_FIXTURES.items():
            status = self.readiness.status(fixture.subclass_id)
            self.assertTrue(status["runtime_supported"], class_key)
            # VERIFIER_BACKED is a real verifier over a recorded exchange: the
            # verdict is derived rather than configured, so it belongs in the set of
            # runtimes that actually exercise a class.
            self.assertIn(
                status["runtime"],
                {"MOCK", "OBSERVATION_ONLY", "VERIFIER_BACKED"},
                class_key,
            )

    def test_every_unsupported_subclass_states_a_reason(self) -> None:
        for status in self.readiness.all_statuses():
            if status["runtime_supported"]:
                continue
            self.assertEqual(status["readiness"], "NOT_MOCK_REPRESENTABLE")
            self.assertTrue(status["reason"], status["subclass_id"])

    def test_claim_scope_requires_an_approved_supported_subclass(self) -> None:
        scope = {
            "dimensions": {"subclass_ids": ["AZ-01"]},
        }
        statuses = self.readiness.require_scope(scope)
        self.assertEqual(statuses[0]["subclass_id"], "AZ-01")
        # The browser client-flow class is now supported and resolvable.
        self.assertEqual(
            self.readiness.require_scope(
                {"dimensions": {"subclass_ids": ["INJ-10"]}}
            )[0]["subclass_id"],
            "INJ-10",
        )
        with self.assertRaises(UnsupportedVulnerabilityClass):
            self.readiness.require_scope({"dimensions": {"subclass_ids": []}})
        with self.assertRaises(UnsupportedVulnerabilityClass):
            self.readiness.require_scope({})

    def test_unsupported_scope_is_not_executed_by_orchestrator(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a"]},
        )
        scope = {
            "schema_version": 1,
            "vulnerability_class": "BROWSER_SECURITY",
            "dimensions": {
                "feature": str(feature["name"]),
                "endpoint": {"path_template": "/api/rest/accounts/{id}", "methods": ["GET"]},
                "operation": "READ_ONLY",
                "api_surface": "UNKNOWN",
                "actor_context": "account-a",
                "principal_context": "account-b",
                "security_invariant": "fixture",
                "subclass_ids": ["INJ-10"],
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
            "coverage": {
                "endpoints": [
                    {"path_template": "/api/rest/accounts/{id}", "methods": ["GET"]}
                ],
                "resource_ids": ["account-a"],
            },
            "compound": False,
            "conclusion_conditions": {"CONFIRMED": {}, "DISPROVEN": {}},
        }
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Unsupported class claim",
            claim="Unsupported class must not execute.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Phase 5 class readiness fixture.",
            claim_scope=scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Unsupported class fixture.",
        )
        result = self.system["orchestrator"]._execute_claim_probe(
            self.engagement.engagement_id,
            feature,
            self.store.get_application(str(feature["application_id"])),
            attempt,
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
            baseline_session_id=str(
                self.store.create_account_session(
                    self.engagement.engagement_id,
                    label="baseline",
                    role="USER",
                    tenant="tenant-a",
                )["session_id"]
            ),
            alternate_session_id=str(
                self.store.create_account_session(
                    self.engagement.engagement_id,
                    label="alternate",
                    role="USER",
                    tenant="tenant-b",
                )["session_id"]
            ),
        )
        self.assertIsNone(result)
        completed = self.store.get_test_attempt(str(attempt["test_attempt_id"]))
        self.assertEqual(completed["result"], "INVALID_TEST")


if __name__ == "__main__":
    unittest.main()
