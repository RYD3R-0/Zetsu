from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.domain import (
    EngagementState,
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
    ScopeStatus,
    TestingEligibility,
)
from research_core.cli import main
from research_core.execution import ExecutionEngine, MockRuntime
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.store import EvidenceStore, Store


class CountingMockRuntime(MockRuntime):
    def __init__(self) -> None:
        self.calls = 0

    def execute(self, intent: OperationIntent):
        self.calls += 1
        return super().execute(intent)


class FailingMockRuntime:
    def execute(self, intent: OperationIntent):
        raise OSError("synthetic runtime failure")


class FoundationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.store = Store(self.root / "state.sqlite3")
        rule = ScopeRule.from_origin(
            "https://app.example.test",
            path_prefix="/api",
            source_reference="synthetic test fixture",
        )
        self.engagement = self.store.create_engagement("test engagement", [rule])
        self.policy = PolicyEngine(self.store)
        self.gateway = RequestPolicyGateway(self.store, self.policy)
        self.evidence = EvidenceStore(self.root / "evidence", self.store)
        self.runtime = CountingMockRuntime()
        self.engine = ExecutionEngine(
            self.store, self.evidence, self.gateway, self.runtime
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def activate(self) -> None:
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )

    def intent(
        self,
        url: str = "https://app.example.test/api/health",
        *,
        method: str = "GET",
        operation_class: OperationClass = OperationClass.READ_ONLY,
    ) -> OperationIntent:
        return OperationIntent(
            engagement_id=self.engagement.engagement_id,
            method=method,
            url=url,
            operation_class=operation_class,
            purpose="unit-test operation",
        )

    def test_engagement_and_scope_persist_separately_from_eligibility(self) -> None:
        stored = self.store.get_engagement(self.engagement.engagement_id)
        self.assertIsNotNone(stored)
        self.assertEqual(stored.state, EngagementState.DRAFT)
        self.assertFalse(stored.policy_approved)

        decision = self.policy.evaluate(self.intent())
        self.assertEqual(decision.scope_status, ScopeStatus.IN_SCOPE)
        self.assertEqual(
            decision.testing_eligibility,
            TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
        )
        self.assertEqual(decision.outcome, PolicyOutcome.DENY)

    def test_activation_requires_engagement_bound_confirmation(self) -> None:
        with self.assertRaises(PermissionError):
            self.store.activate_engagement(self.engagement.engagement_id, "yes")
        self.activate()
        stored = self.store.get_engagement(self.engagement.engagement_id)
        self.assertEqual(stored.state, EngagementState.ACTIVE)
        self.assertTrue(stored.policy_approved)
        self.assertEqual(stored.policy_version, 2)

    def test_pause_resume_and_awaiting_researcher_states_gate_execution(self) -> None:
        self.activate()
        paused = self.store.pause_engagement(
            self.engagement.engagement_id,
            reason="Researcher requested a pause.",
        )
        self.assertEqual(paused.state, EngagementState.PAUSED)
        blocked = self.engine.execute(self.intent())
        self.assertEqual(blocked.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(self.runtime.calls, 0)

        waiting = self.store.await_researcher(
            self.engagement.engagement_id,
            reason="No justified autonomous next step remains.",
        )
        self.assertEqual(waiting.state, EngagementState.AWAITING_RESEARCHER)
        self.assertNotEqual(waiting.state, EngagementState.COMPLETED)

        resumed = self.store.resume_engagement(
            self.engagement.engagement_id,
            reason="Researcher supplied a new objective.",
        )
        self.assertEqual(resumed.state, EngagementState.ACTIVE)
        result = self.engine.execute(self.intent())
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertEqual(self.runtime.calls, 1)

    def test_global_kill_switch_blocks_and_requires_confirmation_to_disable(self) -> None:
        self.activate()
        self.store.set_global_kill_switch(
            True,
            reason="Emergency stop test.",
        )
        blocked = self.engine.execute(self.intent())
        self.assertEqual(blocked.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(self.runtime.calls, 0)

        with self.assertRaises(PermissionError):
            self.store.set_global_kill_switch(
                False,
                reason="Attempted reset without confirmation.",
            )
        self.store.set_global_kill_switch(
            False,
            reason="Researcher confirmed local test reset.",
            confirmation="DISABLE GLOBAL KILL SWITCH",
        )
        result = self.engine.execute(self.intent())
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertEqual(self.runtime.calls, 1)

    def test_completed_engagement_is_terminal(self) -> None:
        self.activate()
        completed = self.store.complete_engagement(
            self.engagement.engagement_id,
            reason="Researcher marked the engagement complete.",
        )
        self.assertEqual(completed.state, EngagementState.COMPLETED)
        with self.assertRaisesRegex(ValueError, "not permitted"):
            self.store.resume_engagement(
                self.engagement.engagement_id,
                reason="Cannot resume a completed engagement.",
            )
        result = self.engine.execute(self.intent())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(self.runtime.calls, 0)

    def test_cli_creates_draft_and_requires_explicit_activation_confirmation(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            exit_code = main(
                [
                    "engagement",
                    "create",
                    "--name",
                    "CLI test engagement",
                    "--scope-origin",
                    "https://cli.example.test",
                    "--source-reference",
                    "synthetic fixture",
                    "--data-dir",
                    str(self.root / "cli-data"),
                ]
            )
        self.assertEqual(exit_code, 0)
        created = json.loads(output.getvalue())
        self.assertEqual(created["state"], EngagementState.DRAFT.value)
        self.assertFalse(created["policy_approved"])

        output = StringIO()
        with redirect_stdout(output):
            exit_code = main(
                [
                    "engagement",
                    "activate",
                    created["engagement_id"],
                    "--confirm",
                    f"ACTIVATE {created['engagement_id']}",
                    "--data-dir",
                    str(self.root / "cli-data"),
                ]
            )
        self.assertEqual(exit_code, 0)
        activated = json.loads(output.getvalue())
        self.assertEqual(activated["state"], EngagementState.ACTIVE.value)

    def test_in_scope_read_only_operation_reaches_only_mock_runtime(self) -> None:
        self.activate()
        result = self.engine.execute(self.intent())
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertEqual(result.policy_decision.outcome, PolicyOutcome.ALLOW)
        self.assertEqual(self.runtime.calls, 1)
        self.assertIsNotNone(result.evidence_id)
        raw = self.evidence.read_verified(result.evidence_id)
        exchange = json.loads(raw)
        self.assertEqual(exchange["response"]["status"], 200)
        self.assertEqual(exchange["response"]["body"], '{"fixture":"mock-runtime","network":"not-used"}')

    def test_out_of_scope_destination_is_denied_before_runtime(self) -> None:
        self.activate()
        result = self.engine.execute(self.intent("https://outside.example.test/api/health"))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(result.policy_decision.scope_status, ScopeStatus.OUT_OF_SCOPE)
        self.assertEqual(self.runtime.calls, 0)
        self.assertIsNone(result.evidence_id)

    def test_unresolved_destination_is_denied_before_runtime(self) -> None:
        self.activate()
        result = self.engine.execute(self.intent("not-a-url"))
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(result.policy_decision.scope_status, ScopeStatus.SCOPE_UNRESOLVED)
        self.assertEqual(self.runtime.calls, 0)

    def test_state_change_requires_approval_and_never_reaches_runtime(self) -> None:
        self.activate()
        result = self.engine.execute(
            self.intent(method="POST", operation_class=OperationClass.STATE_CHANGING)
        )
        self.assertEqual(result.status, ExecutionStatus.AWAITING_APPROVAL)
        self.assertEqual(result.policy_decision.outcome, PolicyOutcome.REQUIRE_APPROVAL)
        self.assertEqual(self.runtime.calls, 0)

    def test_unsupported_destructive_method_is_denied(self) -> None:
        self.activate()
        result = self.engine.execute(
            self.intent(method="DELETE", operation_class=OperationClass.STATE_CHANGING)
        )
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(result.policy_decision.outcome, PolicyOutcome.DENY)
        self.assertEqual(self.runtime.calls, 0)

    def test_scope_matching_is_exact_origin_and_path_segment_bounded(self) -> None:
        self.activate()
        allowed = self.policy.evaluate(self.intent("https://app.example.test/api/users"))
        wrong_port = self.policy.evaluate(self.intent("https://app.example.test:444/api/users"))
        sibling_path = self.policy.evaluate(self.intent("https://app.example.test/apix"))
        self.assertEqual(allowed.outcome, PolicyOutcome.ALLOW)
        self.assertEqual(wrong_port.scope_status, ScopeStatus.OUT_OF_SCOPE)
        self.assertEqual(sibling_path.scope_status, ScopeStatus.OUT_OF_SCOPE)

    def test_ambiguous_urls_fail_closed(self) -> None:
        self.activate()
        for url in (
            "https://user:pass@app.example.test/api/health",
            "https://app.example.test/api/../admin",
            "https://app.example.test/api%2fadmin",
            "https://*.example.test/api",
        ):
            with self.subTest(url=url):
                result = self.engine.execute(self.intent(url))
                self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(self.runtime.calls, 0)

    def test_evidence_is_hash_checked_and_metadata_is_immutable(self) -> None:
        self.activate()
        result = self.engine.execute(self.intent())
        record = self.store.get_evidence(result.evidence_id)
        self.assertEqual(record["sha256"], result.evidence_sha256)
        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE evidence SET sha256 = ? WHERE evidence_id = ?",
                    ("0" * 64, result.evidence_id),
                )
        artifact = self.root / "evidence" / record["artifact_path"]
        artifact.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "integrity"):
            self.evidence.read_verified(result.evidence_id)

    def test_audit_events_are_append_only(self) -> None:
        self.activate()
        self.engine.execute(self.intent("https://outside.example.test/path"))
        events = self.store.list_events(self.engagement.engagement_id)
        self.assertIn("POLICY_DECISION", [event["event_type"] for event in events])
        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute("DELETE FROM audit_events")

    def test_failed_runtime_preserves_failure_evidence_and_execution_record(self) -> None:
        self.activate()
        failing_engine = ExecutionEngine(
            self.store, self.evidence, self.gateway, FailingMockRuntime()
        )
        result = failing_engine.execute(self.intent())
        self.assertEqual(result.status, ExecutionStatus.EXECUTION_ERROR)
        self.assertIsNotNone(result.evidence_id)
        raw = self.evidence.read_verified(result.evidence_id)
        self.assertIn(b"synthetic runtime failure", raw)

    def test_no_scope_rules_means_unresolved_not_in_scope(self) -> None:
        empty = self.store.create_engagement("no-scope engagement", [])
        with self.assertRaisesRegex(ValueError, "without explicit scope"):
            self.store.activate_engagement(
                empty.engagement_id,
                f"ACTIVATE {empty.engagement_id}",
            )
        intent = OperationIntent(
            engagement_id=empty.engagement_id,
            method="GET",
            url="https://app.example.test/api/health",
            operation_class=OperationClass.READ_ONLY,
            purpose="test empty scope",
        )
        decision = self.policy.evaluate(intent)
        self.assertEqual(decision.outcome, PolicyOutcome.DENY)
        self.assertEqual(decision.scope_status, ScopeStatus.SCOPE_UNRESOLVED)

    def test_unknown_engagement_denial_is_audited_without_runtime_access(self) -> None:
        intent = OperationIntent(
            engagement_id="unknown-engagement",
            method="GET",
            url="https://app.example.test/api/health",
            operation_class=OperationClass.READ_ONLY,
            purpose="test unknown engagement",
        )
        result = self.engine.execute(intent)
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(result.policy_decision.outcome, PolicyOutcome.DENY)
        self.assertEqual(self.runtime.calls, 0)
        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            rows = connection.execute(
                "SELECT event_type, engagement_id, details_json FROM audit_events "
                "WHERE engagement_id IS NULL"
            ).fetchall()
        self.assertTrue(rows)
        self.assertIn("unknown-engagement", rows[0][2])


if __name__ == "__main__":
    unittest.main()
