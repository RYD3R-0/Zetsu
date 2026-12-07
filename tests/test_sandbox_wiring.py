"""Registration and dispatch tests for the opt-in process-boundary sandbox.

The sandbox runtime is registered in ``factory.py`` under the explicit
``sandbox_class`` key. These tests prove three things:

1. an explicitly requested ``sandbox_class`` operation reaches the real local
   process boundary and records its ``_sandbox`` report in Evidence;
2. omitting ``runtime_key`` still selects the pre-existing ``access_control``
   default, so the sandbox is opt-in rather than the default; and
3. every pre-existing runtime key still resolves to the same runtime class.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.dispatch import dispatch_grant
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    ScopeRule,
    ScopeStatus,
)
from research_core.factory import build_mock_system
from research_core.store import Store

# Raw runtime classes that factory.py registered before the sandbox was wired.
# Derived by reading the ``raw_runtimes`` mapping in build_mock_system().
EXPECTED_RAW_RUNTIMES = {
    "access_control": "MockAccessControlRuntime",
    "business_logic": "MockBusinessLogicRuntime",
    "file_handling": "MockFileHandlingRuntime",
    "authentication": "MockAuthenticationRuntime",
    "rest_api": "MockRestApiRuntime",
    "graphql": "MockGraphQLRuntime",
    "class_mock": "SyntheticClassRuntime",
}


class SandboxWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "sandbox-wiring",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    path_prefix="/",
                    source_reference="deterministic sandbox wiring fixture",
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
            name="Local Mock Program",
            platform="local",
            source_reference="fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(program["program_id"])

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _intent(self) -> OperationIntent:
        return OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/accounts/1",
            OperationClass.READ_ONLY,
            "sandbox wiring test",
            account_context="account-a",
            variation="baseline",
        )

    def test_sandbox_runtime_is_registered_and_dispatchable(self) -> None:
        engine = self.system["execution"]
        self.assertIn("sandbox_class", engine.runtimes)
        wrapped = engine.runtimes["sandbox_class"]
        self.assertEqual(type(wrapped).__name__, "AdapterBackedRuntime")
        # The registered entry must be the very same service-map runtime, not
        # a second instance with a differently configured broker.
        self.assertIs(wrapped.runtime, self.system["sandbox_runtime"])
        self.assertIs(
            self.system["sandbox_runtime"].broker,
            self.system["sandbox_broker"],
        )

        # The ExecutionEngine issues the authority capability and publishes the
        # dispatch grant around runtime.execute(). The caller-level grant here
        # mirrors the frozen wiring spec; the inner grant used by the engine is
        # still the authority-issued one and is restored on exit.
        with dispatch_grant("sandbox-wiring-test"):
            result = engine.execute(self._intent(), runtime_key="sandbox_class")

        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertIsNotNone(result.evidence_id)
        payload = self.system["evidence"].read_verified(result.evidence_id)
        self.assertIn(b"_sandbox", payload)
        document = json.loads(payload)
        sandbox = document["response"]["_sandbox"]
        self.assertTrue(sandbox["process_boundary"])
        self.assertTrue(sandbox["environment_scrubbed"])
        self.assertEqual(document["response"]["status"], 200)

    def test_sandbox_is_not_the_default_runtime(self) -> None:
        engine = self.system["execution"]
        result = engine.execute(self._intent())

        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertIsNotNone(result.evidence_id)
        payload = self.system["evidence"].read_verified(result.evidence_id)
        self.assertNotIn(b"_sandbox", payload)
        self.assertIn(b"mock-access-control", payload)

        # The default runtime object and the "__default__" alias are still the
        # access-control runtime; the sandbox key did not displace either.
        self.assertIs(engine.runtime.runtime, engine.runtimes["__default__"].runtime)
        self.assertEqual(
            type(engine.runtime.runtime).__name__, "MockAccessControlRuntime"
        )
        self.assertIsNot(
            engine.runtime.runtime, engine.runtimes["sandbox_class"].runtime
        )

    def test_existing_runtime_keys_are_unchanged(self) -> None:
        engine = self.system["execution"]
        self.assertEqual(
            set(engine.runtimes),
            set(EXPECTED_RAW_RUNTIMES) | {"__default__", "sandbox_class"},
        )
        for key, expected_class in EXPECTED_RAW_RUNTIMES.items():
            with self.subTest(runtime_key=key):
                wrapped = engine.runtimes[key]
                self.assertEqual(type(wrapped).__name__, "AdapterBackedRuntime")
                self.assertEqual(type(wrapped.runtime).__name__, expected_class)
        self.assertIs(
            engine.runtimes["__default__"].runtime,
            engine.runtimes["access_control"].runtime,
        )

    def test_sandbox_refuses_out_of_scope_origin(self) -> None:
        engine = self.system["execution"]
        before = len(self.store.list_evidence(self.engagement.engagement_id))
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://not-a-mock-origin.example/api/accounts/1",
            OperationClass.READ_ONLY,
            "sandbox out-of-scope test",
        )

        result = engine.execute(intent, runtime_key="sandbox_class")

        self.assertNotEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(result.policy_decision.scope_status, ScopeStatus.OUT_OF_SCOPE)
        self.assertIsNone(result.evidence_id)
        self.assertEqual(
            len(self.store.list_evidence(self.engagement.engagement_id)), before
        )


if __name__ == "__main__":
    unittest.main()
