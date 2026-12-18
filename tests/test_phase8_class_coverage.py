"""Phase 8 class-runtime coverage invariants.

The vulnerability taxonomy is larger than the set of classes that can be
exercised deterministically without network, browser, transport, or cloud
capability. These tests hold the boundary:

* every declared class fixture is readiness-supported *and* has a coverage
  vector, so a claim for it can be generated, executed, verified and recorded;
* the three declarations (fixture table, readiness table, coverage table) are
  derived from one another, so they cannot drift;
* subclasses that are genuinely not mock-representable are declared with a
  reason and fail closed instead of silently reporting an unexplained gap.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.class_mock import CLASS_FIXTURES, SyntheticClassRuntime
from research_core.class_readiness import (
    FIXTURE_SUBCLASSES,
    NOT_MOCK_REPRESENTABLE,
    ClassReadinessRegistry,
    UnsupportedVulnerabilityClass,
)
from research_core.claim_integrity import synthetic_class_claim_scope
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.execution import ExecutionEngine
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.taxonomy import CLASSES


class ClassCoverageInvariantTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase8-class-coverage",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase8 classes"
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
            name="Phase 8 Class Program",
            platform="local-fixture",
            source_reference="phase8",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.session_a = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-a",
            role="USER",
            tenant="tenant-a",
        )
        self.session_b = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-b",
            role="USER",
            tenant="tenant-b",
        )
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "Synthetic class fixtures"
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    # --- declaration consistency -------------------------------------------
    def test_every_taxonomy_subclass_is_either_supported_or_explained(self) -> None:
        readiness = ClassReadinessRegistry(self.store)
        taxonomy_ids = {identifier for identifier, *_ in CLASSES}
        supported = set()
        explained = set()
        for status in readiness.all_statuses():
            if status["runtime_supported"]:
                supported.add(status["subclass_id"])
                continue
            self.assertEqual(
                status["readiness"],
                "NOT_MOCK_REPRESENTABLE",
                status["subclass_id"],
            )
            self.assertTrue(status["reason"], status["subclass_id"])
            explained.add(status["subclass_id"])
        self.assertEqual(supported | explained, taxonomy_ids)
        self.assertFalse(supported & explained)

    def test_fixture_readiness_and_coverage_declarations_agree(self) -> None:
        readiness = ClassReadinessRegistry(self.store)
        coverage = self.system["coverage"]
        for class_key, fixture in CLASS_FIXTURES.items():
            status = readiness.status(fixture.subclass_id)
            self.assertTrue(status["runtime_supported"], class_key)
            vector = coverage.get_vector(fixture.subclass_id)
            self.assertIsNotNone(vector, class_key)
            self.assertIn(
                vector["vector"]["mock_runtime_defined"],
                {"MOCK_TESTED", "INTEGRATION_TESTED"},
                class_key,
            )
            # The claim-scope mapping must accept the subclass id, not just the
            # class family, otherwise a precise claim is unresolvable.
            scope = synthetic_class_claim_scope(
                feature_name=str(self.feature["name"]), class_key=class_key
            )
            self.assertEqual(
                coverage.subclasses_for_claim_scope(scope),
                [fixture.subclass_id],
            )

    def test_fixture_table_and_readiness_table_cannot_drift(self) -> None:
        from research_core.class_mock import CLASS_FIXTURES as fixtures

        self.assertEqual(
            set(FIXTURE_SUBCLASSES),
            {fixture.subclass_id for fixture in fixtures.values()},
        )
        # The readiness map is keyed by subclass and must point back at the real
        # fixture for that subclass.
        for subclass_id, class_key in FIXTURE_SUBCLASSES.items():
            self.assertEqual(fixtures[class_key].subclass_id, subclass_id)

    def test_not_mock_representable_subclasses_have_no_fixture(self) -> None:
        fixture_subclasses = {item.subclass_id for item in CLASS_FIXTURES.values()}
        self.assertFalse(fixture_subclasses & set(NOT_MOCK_REPRESENTABLE))

    # --- fail-closed behaviour ---------------------------------------------
    def test_non_representable_subclass_fails_closed_without_execution(self) -> None:
        readiness = ClassReadinessRegistry(self.store)
        # BRW-05 now has a governed native parser-pair runtime; the fail-closed
        # check below exercises an unsupported execution shape instead of a
        # non-representable class.
        self.assertEqual(
            readiness.require_scope(
                {"dimensions": {"subclass_ids": ["BRW-05"]}}
            )[0]["subclass_id"],
            "BRW-05",
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = {
            "schema_version": 1,
            "vulnerability_class": "BROWSER_SECURITY",
            "dimensions": {
                "feature": str(self.feature["name"]),
                "endpoint": {"path_template": "/synthetic/smuggling", "methods": ["GET"]},
                "operation": "READ_ONLY",
                "api_surface": "UNKNOWN",
                "synthetic_payload": "marker",
                "actor_context": "account-a",
                "principal_context": "account-b",
                "security_invariant": "fixture",
                "subclass_ids": ["BRW-05"],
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
                    {"path_template": "/synthetic/smuggling", "methods": ["GET"]}
                ],
                "resource_ids": ["account-a"],
            },
            "compound": False,
            "conclusion_conditions": {"CONFIRMED": {}, "DISPROVEN": {}},
        }
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Non-representable class claim",
            claim="A transport-level class must not be executed by a mock runtime.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="Phase 8 fail-closed class coverage.",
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
            notes="Non-representable class fixture.",
        )
        before = len(self.store.list_evidence(self.engagement.engagement_id))
        result = self.system["orchestrator"]._execute_claim_probe(
            self.engagement.engagement_id,
            self.feature,
            self.store.get_application(str(self.feature["application_id"])),
            attempt,
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
            baseline_session_id=str(self.session_a["session_id"]),
            alternate_session_id=str(self.session_b["session_id"]),
        )
        self.assertIsNone(result)
        self.assertEqual(
            self.store.get_test_attempt(str(attempt["test_attempt_id"]))["result"],
            "INVALID_TEST",
        )
        # Fail closed means no runtime work and no Evidence was produced.
        self.assertEqual(
            len(self.store.list_evidence(self.engagement.engagement_id)), before
        )

    # --- verified negative path --------------------------------------------
    def test_secure_runtime_blocks_every_fixture(self) -> None:
        """Every fixture must be blocked in secure mode, through the engine path.

        Calling the runtime directly is refused by the dispatch gate, which is
        itself asserted here so a future refactor cannot route around authority.
        """
        from research_core.dispatch import DispatchDenied
        from research_core.domain import OperationClass, OperationIntent

        secure_runtime = SyntheticClassRuntime(secure=True)
        secure_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            secure_runtime,
            broker_required=False,
            runtimes={"class_mock": secure_runtime},
        )
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/synthetic/sql",
            OperationClass.READ_ONLY,
            "Direct-runtime authority check.",
            account_context="account-a",
            request_headers=(("X-Mock-Class", "sql_injection"),),
        )
        with self.assertRaises(DispatchDenied):
            secure_runtime.execute(intent)
        blocked = 0
        for class_key, fixture in CLASS_FIXTURES.items():
            exchange_intent = OperationIntent(
                self.engagement.engagement_id,
                "GET",
                f"https://app.example.test{fixture.path}",
                OperationClass.READ_ONLY,
                f"Secure class fixture: {class_key}",
                account_context="account-a",
                variation="baseline",
                request_headers=(
                    ("X-Mock-Class", class_key),
                    ("X-Mock-Payload", fixture.payload),
                ),
            )
            result = secure_engine.execute(
                exchange_intent, runtime_key="class_mock"
            )
            record = json.loads(
                self.system["evidence"].read_verified(str(result.evidence_id))
            )
            body = json.loads(record["response"]["body"])
            self.assertTrue(body["blocked"], class_key)
            self.assertFalse(body["vulnerable"], class_key)
            self.assertEqual(
                body["secure_control"], fixture.secure_control, class_key
            )
            blocked += 1
        self.assertEqual(blocked, len(CLASS_FIXTURES))

    def test_fixture_observations_are_distinct_and_deterministic(self) -> None:
        observations = [fixture.observation for fixture in CLASS_FIXTURES.values()]
        self.assertEqual(len(observations), len(set(observations)))
        paths = [fixture.path for fixture in CLASS_FIXTURES.values()]
        self.assertEqual(len(paths), len(set(paths)))
        subclass_ids = [fixture.subclass_id for fixture in CLASS_FIXTURES.values()]
        self.assertEqual(len(subclass_ids), len(set(subclass_ids)))


if __name__ == "__main__":
    unittest.main()