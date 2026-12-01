from __future__ import annotations

import json
import os
import sqlite3
import stat
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
from pathlib import Path
from uuid import uuid4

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


class InspectingMockRuntime(MockRuntime):
    def __init__(self, store: Store) -> None:
        self.store = store
        self.status_at_runtime_entry: str | None = None

    def execute(self, intent: OperationIntent):
        with sqlite3.connect(self.store.database_path) as connection:
            row = connection.execute(
                """
                SELECT operation_id FROM execution_operations
                WHERE requested_engagement_id = ?
                ORDER BY created_at DESC, operation_id DESC LIMIT 1
                """,
                (intent.engagement_id,),
            ).fetchone()
        self.status_at_runtime_entry = self.store.get_execution_operation(row[0])[
            "execution_status"
        ]
        return super().execute(intent)


class FailingEvidenceStore:
    def save(self, **kwargs):
        raise OSError("synthetic evidence storage failure")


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

    def test_only_one_engagement_can_be_active(self) -> None:
        self.activate()
        second = self.store.create_engagement(
            "second engagement",
            [
                ScopeRule.from_origin(
                    "https://second.example.test",
                    source_reference="synthetic test fixture",
                )
            ],
        )
        with self.assertRaisesRegex(ValueError, "Another Engagement is already active"):
            self.store.activate_engagement(
                second.engagement_id,
                f"ACTIVATE {second.engagement_id}",
            )

        self.assertEqual(self.store.active_engagement_count(), 1)
        decision = self.policy.evaluate(
            OperationIntent(
                second.engagement_id,
                "GET",
                "https://second.example.test/",
                OperationClass.READ_ONLY,
                "one-active test",
            )
        )
        self.assertEqual(decision.outcome, PolicyOutcome.DENY)

    def test_resume_rejected_when_another_engagement_is_active(self) -> None:
        self.activate()
        self.store.pause_engagement(
            self.engagement.engagement_id,
            reason="Prepare alternate Engagement fixture.",
        )
        second = self.store.create_engagement(
            "second engagement",
            [
                ScopeRule.from_origin(
                    "https://second.example.test",
                    source_reference="synthetic test fixture",
                )
            ],
        )
        self.store.activate_engagement(
            second.engagement_id,
            f"ACTIVATE {second.engagement_id}",
        )

        with self.assertRaisesRegex(ValueError, "Another Engagement is already active"):
            self.store.resume_engagement(
                self.engagement.engagement_id,
                reason="Test conflicting resume.",
            )
        self.assertEqual(self.store.active_engagement_count(), 1)
        self.assertEqual(
            self.store.get_engagement(self.engagement.engagement_id).state,
            EngagementState.PAUSED,
        )

    def test_concurrent_activation_attempts_leave_exactly_one_active(self) -> None:
        engagements = [
            self.store.create_engagement(
                f"concurrent {index}",
                [
                    ScopeRule.from_origin(
                        f"https://concurrent-{index}.example.test",
                        source_reference="synthetic test fixture",
                    )
                ],
            )
            for index in range(2)
        ]
        start = threading.Barrier(2)

        def activate(engagement) -> str:
            start.wait(timeout=5)
            try:
                self.store.activate_engagement(
                    engagement.engagement_id,
                    f"ACTIVATE {engagement.engagement_id}",
                )
            except ValueError:
                return "blocked"
            return "activated"

        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(activate, engagements))

        self.assertCountEqual(outcomes, ["activated", "blocked"])
        self.assertEqual(self.store.active_engagement_count(), 1)

    def test_policy_denies_if_persisted_state_has_multiple_active_engagements(self) -> None:
        self.activate()
        second = self.store.create_engagement(
            "second engagement",
            [
                ScopeRule.from_origin(
                    "https://second.example.test",
                    source_reference="synthetic test fixture",
                )
            ],
        )
        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            connection.execute(
                """
                UPDATE engagements
                SET lifecycle_state = ?, policy_approved = 1
                WHERE engagement_id = ?
                """,
                (EngagementState.ACTIVE.value, second.engagement_id),
            )

        decision = self.policy.evaluate(self.intent())
        self.assertEqual(decision.outcome, PolicyOutcome.DENY)
        self.assertIn("Exactly one active Engagement", decision.reason)
        result = self.engine.execute(self.intent())
        self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(self.runtime.calls, 0)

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

    def test_cli_operation_history_is_read_only_and_omits_raw_url(self) -> None:
        self.activate()
        secret_url = "https://app.example.test/api/health?token=CLI_REVIEW_SECRET"
        result = self.engine.execute(self.intent(secret_url))
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)

        output = StringIO()
        with redirect_stdout(output):
            exit_code = main(
                [
                    "operations",
                    "show",
                    result.operation_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(exit_code, 0)
        view = json.loads(output.getvalue())
        self.assertEqual(
            view["operation"]["execution_status"],
            ExecutionStatus.COMPLETED.value,
        )
        self.assertEqual(
            [event["to_status"] for event in view["history"]],
            ["PREPARED", "STARTED", "COMPLETED"],
        )
        self.assertNotIn(secret_url, output.getvalue())
        self.assertNotIn("CLI_REVIEW_SECRET", output.getvalue())

    def test_cli_event_inspection_is_engagement_scoped_and_url_minimized(self) -> None:
        self.activate()
        result = self.engine.execute(
            self.intent("https://app.example.test/api/read?token=EVENT_REVIEW_SECRET")
        )
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)

        output = StringIO()
        with redirect_stdout(output):
            exit_code = main(
                [
                    "events",
                    "list",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(exit_code, 0)
        events = json.loads(output.getvalue())
        event_types = [event["event_type"] for event in events]
        self.assertIn("POLICY_DECISION", event_types)
        self.assertIn("EXECUTION_OPERATION_STATE_CHANGED", event_types)
        self.assertNotIn("EVENT_REVIEW_SECRET", output.getvalue())
        self.assertNotIn("/api/read", output.getvalue())

    def test_persisted_metadata_redacts_url_path_and_query_but_raw_evidence_keeps_them(self) -> None:
        self.activate()
        secret_path = "RESET_PATH_REVIEW_SECRET"
        secret_query = "QUERY_TOKEN_REVIEW_SECRET"
        secret_purpose = "PURPOSE_REVIEW_SECRET"
        url = (
            "https://app.example.test/api/reset/"
            f"{secret_path}?token={secret_query}"
        )
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            url,
            OperationClass.READ_ONLY,
            secret_purpose,
        )
        result = self.engine.execute(intent)
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)

        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            operation = connection.execute(
                "SELECT target_url FROM execution_operations WHERE operation_id = ?",
                (result.operation_id,),
            ).fetchone()
            policy_event = connection.execute(
                "SELECT details_json FROM audit_events "
                "WHERE event_type = 'POLICY_DECISION' AND details_json LIKE ?",
                (f"%{result.operation_id}%",),
            ).fetchone()
        self.assertEqual(
            operation[0],
            "https://app.example.test:443/[redacted]",
        )
        self.assertIsNotNone(policy_event)
        metadata_json = operation[0] + policy_event[0]
        self.assertNotIn(secret_path, metadata_json)
        self.assertNotIn(secret_query, metadata_json)
        self.assertNotIn(secret_purpose, metadata_json)

        raw_evidence = self.evidence.read_verified(result.evidence_id)
        self.assertIn(secret_path.encode(), raw_evidence)
        self.assertIn(secret_query.encode(), raw_evidence)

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
        operation = self.store.get_execution_operation(result.operation_id)
        self.assertEqual(operation["execution_status"], ExecutionStatus.COMPLETED.value)
        self.assertEqual(
            [event["to_status"] for event in self.store.get_execution_events(result.operation_id)],
            ["PREPARED", "STARTED", "COMPLETED"],
        )
        policy_events = [
            json.loads(event["details_json"])
            for event in self.store.list_events(self.engagement.engagement_id)
            if event["event_type"] == "POLICY_DECISION"
        ]
        self.assertIn(result.operation_id, [event["operation_id"] for event in policy_events])

    def test_write_ahead_state_is_persisted_before_runtime_entry(self) -> None:
        self.activate()
        runtime = InspectingMockRuntime(self.store)
        engine = ExecutionEngine(
            self.store,
            self.evidence,
            self.gateway,
            runtime,
        )
        result = engine.execute(self.intent())
        self.assertEqual(runtime.status_at_runtime_entry, ExecutionStatus.STARTED.value)
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)

    def test_evidence_persistence_failure_leaves_durable_operation_state(self) -> None:
        self.activate()
        engine = ExecutionEngine(
            self.store,
            FailingEvidenceStore(),
            self.gateway,
            self.runtime,
        )
        result = engine.execute(self.intent())
        self.assertEqual(result.status, ExecutionStatus.EVIDENCE_CAPTURE_FAILED)
        self.assertEqual(self.runtime.calls, 1)
        operation = self.store.get_execution_operation(result.operation_id)
        self.assertEqual(
            operation["execution_status"],
            ExecutionStatus.EVIDENCE_CAPTURE_FAILED.value,
        )
        self.assertEqual(
            [event["to_status"] for event in self.store.get_execution_events(result.operation_id)],
            ["PREPARED", "STARTED", "EVIDENCE_CAPTURE_FAILED"],
        )
        self.assertIsNone(operation["evidence_id"])

    def test_execution_operation_intent_and_history_are_append_only(self) -> None:
        self.activate()
        result = self.engine.execute(self.intent())
        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE execution_operations SET target_url = ? "
                    "WHERE operation_id = ?",
                    ("https://changed.example.test/", result.operation_id),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "DELETE FROM execution_operation_events WHERE operation_id = ?",
                    (result.operation_id,),
                )

    def test_v2_operation_row_missing_lifecycle_history_fails_closed(self) -> None:
        self.activate()
        result = self.engine.execute(self.intent())
        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            connection.execute("DROP TRIGGER operation_events_no_delete")
            connection.execute(
                "DELETE FROM execution_operation_events WHERE operation_id = ?",
                (result.operation_id,),
            )

        with self.assertRaisesRegex(RuntimeError, "without lifecycle events"):
            Store(self.root / "state.sqlite3")

    def test_stale_operation_transition_is_rejected(self) -> None:
        self.activate()
        result = self.engine.execute(self.intent())
        with self.assertRaisesRegex(ValueError, "Expected operation state PREPARED"):
            self.store.transition_execution(
                result.operation_id,
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.STARTED,
            )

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
        encoded_utf8 = self.policy.evaluate(
            self.intent("https://app.example.test/api/%E2%9C%93")
        )
        wrong_port = self.policy.evaluate(self.intent("https://app.example.test:444/api/users"))
        sibling_path = self.policy.evaluate(self.intent("https://app.example.test/apix"))
        self.assertEqual(allowed.outcome, PolicyOutcome.ALLOW)
        self.assertEqual(encoded_utf8.outcome, PolicyOutcome.ALLOW)
        self.assertEqual(wrong_port.scope_status, ScopeStatus.OUT_OF_SCOPE)
        self.assertEqual(sibling_path.scope_status, ScopeStatus.OUT_OF_SCOPE)

    def test_ambiguous_urls_fail_closed(self) -> None:
        self.activate()
        for url in (
            "https://user:pass@app.example.test/api/health",
            "https://app.example.test/api/../admin",
            "https://app.example.test/api%2fadmin",
            "https://*.example.test/api",
            "https://app.example.test../api/health",
            "https://app.example.test:/api/health",
            "https://app.example.test/api/%252e%252e/admin",
            "https://app.example.test/api/%zz",
            "https://app.example.test/api/%",
            "https://app.example.test/api?value=%zz",
            "https://app.example.test/api?",
            "https://app..example.test/api",
            "https://app.example.test#",
            "https://app.example.test/api/\nhealth",
        ):
            with self.subTest(url=url):
                result = self.engine.execute(self.intent(url))
                self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertEqual(self.runtime.calls, 0)

    def test_one_trailing_dot_is_normalized_but_double_dot_is_rejected(self) -> None:
        self.activate()
        accepted = self.policy.evaluate(
            self.intent("https://app.example.test./api/health")
        )
        self.assertEqual(accepted.outcome, PolicyOutcome.ALLOW)

        rejected = self.policy.evaluate(
            self.intent("https://app.example.test../api/health")
        )
        self.assertEqual(rejected.outcome, PolicyOutcome.DENY)
        self.assertEqual(rejected.scope_status, ScopeStatus.SCOPE_UNRESOLVED)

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

    def test_evidence_store_rejects_path_traversal_and_unknown_engagement(self) -> None:
        with self.assertRaisesRegex(ValueError, "canonical Engagement UUID"):
            self.evidence.save(
                engagement_id="../escaped",
                evidence_type="LOCAL_REVIEW",
                raw_bytes=b"fixture",
                metadata={},
            )
        with self.assertRaisesRegex(ValueError, "does not exist"):
            self.evidence.save(
                engagement_id=str(uuid4()),
                evidence_type="LOCAL_REVIEW",
                raw_bytes=b"fixture",
                metadata={},
            )
        self.assertFalse((self.root / "escaped").exists())

    def test_evidence_store_rejects_symlinked_engagement_directory(self) -> None:
        outside = self.root / "outside"
        outside.mkdir()
        engagement_dir = self.root / "evidence" / self.engagement.engagement_id
        engagement_dir.symlink_to(outside, target_is_directory=True)

        with self.assertRaisesRegex(ValueError, "must not be a symlink"):
            self.evidence.save(
                engagement_id=self.engagement.engagement_id,
                evidence_type="LOCAL_REVIEW",
                raw_bytes=b"fixture",
                metadata={},
            )
        self.assertEqual(list(outside.iterdir()), [])

    @unittest.skipUnless(os.name == "posix", "POSIX permission modes required")
    def test_new_local_database_and_evidence_paths_are_owner_only(self) -> None:
        self.assertEqual(
            stat.S_IMODE(self.store.database_path.parent.stat().st_mode) & 0o077,
            0,
        )
        self.assertEqual(
            stat.S_IMODE(self.store.database_path.stat().st_mode) & 0o077,
            0,
        )
        self.assertEqual(stat.S_IMODE(self.evidence.root.stat().st_mode) & 0o077, 0)

    @unittest.skipUnless(os.name == "posix", "POSIX permission modes required")
    def test_store_rejects_preexisting_permissive_database(self) -> None:
        database = self.root / "private-dir" / "preexisting.sqlite3"
        database.parent.mkdir(mode=0o700)
        connection = sqlite3.connect(database)
        connection.close()
        os.chmod(database, 0o644)

        with self.assertRaisesRegex(PermissionError, "must be owner-only"):
            Store(database)

    @unittest.skipUnless(os.name == "posix", "POSIX permission modes required")
    def test_store_rejects_preexisting_permissive_database_directory(self) -> None:
        database_dir = self.root / "public-db-dir"
        database_dir.mkdir(mode=0o700)
        os.chmod(database_dir, 0o755)

        with self.assertRaisesRegex(PermissionError, "Database directory"):
            Store(database_dir / "state.sqlite3")

    @unittest.skipUnless(os.name == "posix", "POSIX permission modes required")
    def test_evidence_store_rejects_preexisting_permissive_directories(self) -> None:
        evidence_root = self.root / "public-evidence"
        evidence_root.mkdir(mode=0o700)
        os.chmod(evidence_root, 0o755)
        with self.assertRaisesRegex(PermissionError, "Evidence root"):
            EvidenceStore(evidence_root, self.store)

        os.chmod(evidence_root, 0o700)
        evidence = EvidenceStore(evidence_root, self.store)
        engagement_dir = evidence_root / self.engagement.engagement_id
        engagement_dir.mkdir(mode=0o700)
        os.chmod(engagement_dir, 0o755)
        with self.assertRaisesRegex(PermissionError, "Evidence Engagement directory"):
            evidence.save(
                engagement_id=self.engagement.engagement_id,
                evidence_type="LOCAL_REVIEW",
                raw_bytes=b"fixture",
                metadata={},
            )

    def test_execution_evidence_must_belong_to_same_engagement(self) -> None:
        self.activate()
        second = self.store.create_engagement(
            "second engagement",
            [
                ScopeRule.from_origin(
                    "https://second.example.test",
                    source_reference="synthetic test fixture",
                )
            ],
        )
        evidence_id, _ = self.evidence.save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_REVIEW",
            raw_bytes=b"fixture for first engagement",
            metadata={},
        )

        with self.assertRaisesRegex(ValueError, "same Engagement"):
            self.store.record_execution(
                operation_id="cross-engagement-evidence-test",
                intent={
                    "engagement_id": second.engagement_id,
                    "method": "GET",
                    "url": "https://second.example.test/",
                    "operation_class": OperationClass.READ_ONLY.value,
                },
                status=ExecutionStatus.BLOCKED_BY_POLICY,
                policy_outcome=PolicyOutcome.DENY,
                reason="local test",
                evidence_id=evidence_id,
            )
        with sqlite3.connect(self.root / "state.sqlite3") as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM execution_operations "
                "WHERE operation_id = 'cross-engagement-evidence-test'"
            ).fetchone()[0]
        self.assertEqual(count, 0)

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

    @unittest.skipUnless(os.name == "posix", "POSIX permission modes required")
    def test_legacy_execution_records_migrate_to_append_only_event_log(self) -> None:
        database = self.root / "legacy.sqlite3"
        connection = sqlite3.connect(database)
        connection.executescript(
            """
            CREATE TABLE engagements (
                engagement_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                lifecycle_state TEXT NOT NULL,
                policy_version INTEGER NOT NULL,
                policy_approved INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE scope_rules (
                rule_id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                path_prefix TEXT NOT NULL,
                source_reference TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE TABLE audit_events (
                event_id TEXT PRIMARY KEY,
                engagement_id TEXT,
                event_type TEXT NOT NULL,
                details_json TEXT NOT NULL,
                occurred_at TEXT NOT NULL
            );
            CREATE TABLE evidence (
                evidence_id TEXT PRIMARY KEY,
                engagement_id TEXT NOT NULL,
                artifact_path TEXT NOT NULL UNIQUE,
                sha256 TEXT NOT NULL,
                byte_length INTEGER NOT NULL,
                evidence_type TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                captured_at TEXT NOT NULL
            );
            CREATE TABLE execution_operations (
                operation_id TEXT PRIMARY KEY,
                engagement_id TEXT,
                requested_engagement_id TEXT NOT NULL,
                method TEXT NOT NULL,
                target_url TEXT NOT NULL,
                operation_class TEXT NOT NULL,
                execution_status TEXT NOT NULL,
                policy_outcome TEXT NOT NULL,
                decision_reason TEXT NOT NULL,
                evidence_id TEXT,
                created_at TEXT NOT NULL
            );
            CREATE TRIGGER operations_no_update
            BEFORE UPDATE ON execution_operations
            BEGIN SELECT RAISE(ABORT, 'execution records are append-only'); END;
            CREATE TRIGGER operations_no_delete
            BEFORE DELETE ON execution_operations
            BEGIN SELECT RAISE(ABORT, 'execution records are append-only'); END;
            INSERT INTO engagements VALUES
                ('legacy-engagement', 'legacy', 'ACTIVE', 2, 1, '2026-01-01T00:00:00+00:00');
            INSERT INTO evidence VALUES
                ('legacy-evidence', 'legacy-engagement', 'legacy.bin',
                 'abc123', 7, 'LEGACY', '{}', '2026-01-01T00:00:30+00:00');
            INSERT INTO execution_operations VALUES
                ('legacy-operation', 'legacy-engagement', 'legacy-engagement',
                 'GET', 'https://legacy.example.test/', 'READ_ONLY',
                 'COMPLETED', 'ALLOW', 'legacy decision', 'legacy-evidence',
                 '2026-01-01T00:01:00+00:00');
            PRAGMA user_version = 1;
            """
        )
        connection.close()
        os.chmod(database, 0o600)

        migrated = Store(database)
        operation = migrated.get_execution_operation("legacy-operation")
        self.assertEqual(operation["execution_status"], ExecutionStatus.COMPLETED.value)
        self.assertEqual(operation["requested_engagement_id"], "legacy-engagement")
        self.assertEqual(operation["evidence_id"], "legacy-evidence")
        events = migrated.get_execution_events("legacy-operation")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["to_status"], ExecutionStatus.COMPLETED.value)
        connection = sqlite3.connect(database)
        try:
            operations = connection.execute(
                "SELECT operation_id, execution_status FROM execution_operations"
            ).fetchall()
            self.assertEqual(len(operations), 1)
            self.assertEqual(operations[0][0], "legacy-operation")
            self.assertEqual(operations[0][1], "COMPLETED")
            self.assertIsNone(
                connection.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table' AND name='execution_operations_legacy_v1'"
                ).fetchone()
            )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "UPDATE execution_operations SET target_url = ? "
                    "WHERE operation_id = ?",
                    ("https://modified.example.test/", "legacy-operation"),
                )
            with self.assertRaises(sqlite3.IntegrityError):
                connection.execute(
                    "DELETE FROM execution_operation_events "
                    "WHERE operation_id = ?",
                    ("legacy-operation",),
                )
            self.assertEqual(
                connection.execute("PRAGMA user_version").fetchone()[0],
                2,
            )
        finally:
            connection.close()


if __name__ == "__main__":
    unittest.main()
