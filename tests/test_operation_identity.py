from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.dispatch import (
    DispatchDenied,
    current_operation_id,
    operation_scope,
)
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    ScopeRule,
)
from research_core.execution import ExecutionEngine, RuntimeExchange
from research_core.factory import build_mock_system
from research_core.store import Store


class RecordingRuntime:
    """Runtime that records the ambient operation id at dispatch time."""

    def __init__(self) -> None:
        self.observed: list[str | None] = []

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        self.observed.append(current_operation_id())
        return RuntimeExchange(
            request={"method": intent.method.upper(), "url": intent.url},
            response={"status": 200, "body": {"observed": "identity-test"}},
        )


class OperationIdentityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "operation-identity",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    path_prefix="/",
                    source_reference="deterministic fixture",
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
            "operation identity test",
            account_context="account-a",
        )

    def test_operation_id_is_visible_inside_execute(self) -> None:
        runtime = RecordingRuntime()
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            runtime,
        )

        result = engine.execute(self._intent())

        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertEqual(len(runtime.observed), 1)
        recorded = runtime.observed[0]
        self.assertIsInstance(recorded, str)
        self.assertTrue(recorded)

        operations = [
            operation
            for operation in self.store.list_execution_operations(
                self.engagement.engagement_id
            )
            if operation["operation_id"] == result.operation_id
        ]
        self.assertEqual(len(operations), 1)
        persisted_id = str(operations[0]["operation_id"])
        self.assertEqual(recorded, persisted_id)

    def test_operation_id_is_none_outside_execution(self) -> None:
        self.assertIsNone(current_operation_id())

        result = self.system["execution"].execute(self._intent())
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertIsNone(current_operation_id())

    def test_operation_scope_rejects_empty_id(self) -> None:
        with self.assertRaises(DispatchDenied):
            with operation_scope(""):
                self.fail("empty operation id must not open a scope")
        with self.assertRaises(DispatchDenied):
            with operation_scope("   "):
                self.fail("whitespace operation id must not open a scope")

    def test_existing_mock_runtimes_are_unaffected(self) -> None:
        result = self.system["execution"].execute(self._intent())

        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertIsNotNone(result.evidence_id)
        raw = self.system["evidence"].read_verified(result.evidence_id)
        self.assertIn(b"mock-access-control", raw)

    def test_nested_scopes_restore_correctly(self) -> None:
        with operation_scope("outer-operation"):
            self.assertEqual(current_operation_id(), "outer-operation")
            with operation_scope("inner-operation"):
                self.assertEqual(current_operation_id(), "inner-operation")
            self.assertEqual(current_operation_id(), "outer-operation")
        self.assertIsNone(current_operation_id())


if __name__ == "__main__":
    unittest.main()
