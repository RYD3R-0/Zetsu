"""Full mock integration and adversarial tests.

These tests exercise the assembled system across subsystem boundaries. They are
deliberately scenario-oriented rather than duplicating unit coverage.
"""
from __future__ import annotations

import json
import multiprocessing as mp
import os
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from research_core.agents import AgentTaskManager, ModelRegistry
from research_core.dispatch import DispatchDenied, dispatch_grant
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyDecision,
    PolicyOutcome,
    ScopeRule,
    ScopeStatus,
    TestingEligibility,
)
from research_core.egress import EgressDenied, EgressPermit
from research_core.entities import AgentRole, ReconDepth
from research_core.factory import build_mock_system
from research_core.identity import IdentityDenied
from research_core.mock_targets import MockTargetRegistry
from research_core.sandbox import SandboxUnavailable
from research_core.store import Store
from research_core.verification_writer import (
    TEST_FIXTURE,
    verification_writer,
)
from research_core.task_orchestrator import TaskSpec


def _process_event_dispatch(
    db_path: str,
    engagement_id: str,
    owner_id: str,
    consumer_name: str,
    started,
    release,
    result_queue,
) -> None:
    from research_core.events import EventDispatcher
    from research_core.store import Store

    store = Store(Path(db_path))
    dispatcher = EventDispatcher(
        store, owner_id=owner_id, lease_ttl_seconds=30
    )

    def handler(payload):
        started.set()
        release.wait(10)

    dispatcher.subscribe("MP_LEASE_TEST", handler)
    report = dispatcher.dispatch(engagement_id, consumer_name=consumer_name)
    result_queue.put(
        (owner_id, report.lease_acquired, report.handled, report.stop_reason)
    )


def _process_crashing_event_dispatch(
    db_path: str,
    engagement_id: str,
    owner_id: str,
    consumer_name: str,
    started,
) -> None:
    from research_core.events import EventDispatcher
    from research_core.store import Store

    store = Store(Path(db_path))
    dispatcher = EventDispatcher(
        store, owner_id=owner_id, lease_ttl_seconds=1
    )

    def handler(payload):
        started.set()
        os._exit(17)

    dispatcher.subscribe("MP_LEASE_TEST", handler)
    dispatcher.dispatch(engagement_id, consumer_name=consumer_name)


def _process_task_claim(db_path: str, task_id: str, owner_id: str, result_queue) -> None:
    from research_core.agent_runtime import AgentRuntime
    from research_core.store import Store

    runtime = AgentRuntime(Store(Path(db_path)), owner_id=owner_id, lease_ttl_seconds=30)
    runtime.register("mp-task", lambda payload: {"owner": owner_id})
    try:
        execution = runtime.run_task(task_id)
        result_queue.put((owner_id, execution.state))
    except Exception as exc:
        result_queue.put((owner_id, type(exc).__name__, str(exc)))


def _process_run_ready_tasks(
    db_path: str, engagement_id: str, owner_id: str, result_queue
) -> None:
    from research_core.agent_runtime import AgentRuntime
    from research_core.store import Store

    runtime = AgentRuntime(Store(Path(db_path)), owner_id=owner_id, lease_ttl_seconds=30)
    runtime.register("stress", lambda payload: {"owner": owner_id})
    executions = runtime.run_ready(engagement_id, limit=20)
    result_queue.put(
        (owner_id, [execution.state for execution in executions])
    )


def _process_restore_checkpoint(
    db_path: str, checkpoint_id: str, result_queue, barrier=None
) -> None:
    from research_core.checkpoint import CheckpointService
    from research_core.store import Store

    try:
        service = CheckpointService(Store(Path(db_path)))
        if barrier is not None:
            barrier.wait(timeout=20)
        result = service.restore_live_state(checkpoint_id)
        result_queue.put(("ok", result))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


def _record_evidence_exchange(
    store,
    evidence_store,
    engagement_id,
    *,
    request,
    response,
    operation_class="READ_ONLY",
):
    import uuid

    operation_id = str(uuid.uuid4())
    raw = json.dumps(
        {
            "operation_id": operation_id,
            "request": request,
            "response": response,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    evidence_id, sha256 = evidence_store.save(
        engagement_id=engagement_id,
        evidence_type="MOCK_HTTP_EXCHANGE",
        raw_bytes=raw,
        metadata={"operation_id": operation_id, "fixture": True},
    )
    store.record_execution(
        operation_id=operation_id,
        intent={
            "engagement_id": engagement_id,
            "method": request["method"],
            "url": request["url"],
            "operation_class": operation_class,
            "purpose": "conclusion evidence fixture",
        },
        status=ExecutionStatus.PREPARED,
        policy_outcome=PolicyOutcome.ALLOW,
        reason="conclusion evidence fixture",
        evidence_id=evidence_id,
    )
    store.transition_execution(
        operation_id,
        expected_status=ExecutionStatus.PREPARED,
        new_status=ExecutionStatus.STARTED,
    )
    store.transition_execution(
        operation_id,
        expected_status=ExecutionStatus.STARTED,
        new_status=ExecutionStatus.COMPLETED,
        evidence_id=evidence_id,
    )
    return evidence_id, sha256


def _process_complete_attempt(
    db_path: str,
    data_dir: str,
    attempt_id: str,
    evidence_ids: list[str],
    barrier,
    result_queue,
) -> None:
    from research_core.factory import build_mock_system
    from research_core.store import Store

    try:
        store = Store(Path(db_path))
        system = build_mock_system(store, Path(data_dir))
        barrier.wait(timeout=20)
        result = system["hypothesis"].record_attempt_result(
            attempt_id,
            result="SUPPORTED",
            evidence_ids=evidence_ids,
            rationale="Multiprocess attempt fixture.",
        )
        result_queue.put(("ok", result["result"]))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


def _process_create_finding(
    db_path: str,
    engagement_id: str,
    hypothesis_id: str,
    attempt_id: str,
    barrier,
    result_queue,
) -> None:
    from research_core.store import Store

    try:
        store = Store(Path(db_path))
        barrier.wait(timeout=20)
        finding = store.create_finding(
            engagement_id,
            hypothesis_id=hypothesis_id,
            test_attempt_id=attempt_id,
            title="Multiprocess finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Multiprocess finding fixture.",
        )
        result_queue.put(("ok", finding["finding_id"], bool(finding.get("duplicate"))))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


def _process_consume_approval(
    db_path: str,
    data_dir: str,
    engagement_id: str,
    approval_id: str,
    barrier,
    result_queue,
) -> None:
    from research_core.domain import OperationClass, OperationIntent
    from research_core.factory import build_mock_system
    from research_core.store import Store

    try:
        store = Store(Path(db_path))
        system = build_mock_system(store, Path(data_dir))
        barrier.wait(timeout=20)
        intent = OperationIntent(
            engagement_id,
            "POST",
            "https://app.example.test/api/accounts/1",
            OperationClass.STATE_CHANGING,
            "integration test",
            account_context="account-a",
        )
        result = system["execution"].execute(intent, approval_id=approval_id)
        result_queue.put(("ok", result.status.value, result.message))
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


def _process_concurrent_recon(
    db_path: str,
    data_dir: str,
    engagement_id: str,
    barrier,
    result_queue,
) -> None:
    from research_core.entities import ReconDepth
    from research_core.factory import build_mock_system
    from research_core.store import Store

    try:
        store = Store(Path(db_path))
        system = build_mock_system(store, Path(data_dir))
        barrier.wait(timeout=20)
        result = system["recon"].run(engagement_id, depth=ReconDepth.STANDARD)
        result_queue.put(
            ("ok", result.assets, result.applications, result.features)
        )
    except Exception as exc:
        result_queue.put(("error", type(exc).__name__, str(exc)))


class FullMockIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "full-integration",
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
            name="Integration Program",
            platform="local-fixture",
            source_reference="deterministic fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _intent(
        self,
        *,
        url: str = "https://app.example.test/api/accounts/1",
        method: str = "GET",
        operation_class: OperationClass = OperationClass.READ_ONLY,
        purpose: str = "integration test",
        idempotency_key: str | None = None,
    ) -> OperationIntent:
        return OperationIntent(
            self.engagement.engagement_id,
            method,
            url,
            operation_class,
            purpose,
            account_context="account-a",
            idempotency_key=idempotency_key,
        )

    def test_complete_lifecycle_produces_integrated_artifacts(self) -> None:
        summary = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(summary.awaiting_researcher)
        self.assertGreaterEqual(summary.investigations, 1)
        self.assertGreaterEqual(summary.hypotheses, 1)
        self.assertGreaterEqual(summary.findings, 1)
        self.assertGreaterEqual(summary.reports, 1)
        self.assertEqual(
            self.store.get_engagement(self.engagement.engagement_id).state.value,
            "AWAITING_RESEARCHER",
        )
        reports = self.store.list_reports(self.engagement.engagement_id)
        self.assertTrue(any(report["lifecycle"] == "READY" for report in reports))
        findings = self.store.list_findings(self.engagement.engagement_id)
        readiness = self.system["reporting"].readiness(str(findings[0]["finding_id"]))
        self.assertTrue(readiness["ready"])

        event_types = {
            event["event_type"]
            for event in self.store.list_system_events(self.engagement.engagement_id)
        }
        for expected in (
            "RECON_COMPLETED",
            "FEATURE_HYPOTHESES_GENERATED",
            "FINDING_REPORT_DRAFTED",
            "ENGAGEMENT_AWAITING_RESEARCHER",
            "CROSS_AGENT_SYNTHESIS_COMPLETED",
            "ADAPTIVE_REASSESSMENT_COMPLETED",
            "INDEPENDENT_STRUCTURED_REVIEW_COMPLETED",
        ):
            self.assertIn(expected, event_types)
        synthesis_payloads = [
            json.loads(str(item["payload_json"]))
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
            if item["event_type"] == "CROSS_AGENT_SYNTHESIS_COMPLETED"
        ]
        self.assertIn(
            "ADAPTIVE_SIGNIFICANT_EVENT",
            {item.get("trigger") for item in synthesis_payloads},
        )
        self.assertIn(
            "FINALIZE", {item.get("trigger") for item in synthesis_payloads}
        )

        egress_outcomes = {
            event["outcome"]
            for event in self.store.list_egress_events(self.engagement.engagement_id)
        }
        self.assertIn("AUTHORIZED", egress_outcomes)
        self.assertIn("COMPLETED", egress_outcomes)

        evidence = self.store.list_evidence(self.engagement.engagement_id)
        self.assertGreaterEqual(len(evidence), 1)
        for record in evidence:
            stored = (self.root / "evidence" / str(record["artifact_path"])).read_bytes()
            self.assertTrue(stored.startswith(b"ZETSENC"))

        dashboard = self.system["dashboard"].summary(self.engagement.engagement_id)
        self.assertGreater(dashboard["counts"]["findings"], 0)
        self.assertGreater(dashboard["counts"]["system_events"], 0)
        self.assertEqual(dashboard["readiness"]["state"], "INITIAL_RECON_READY")

    def test_stale_worker_cannot_commit_after_recovery_epoch_change(self) -> None:
        import threading

        manager = self.system["agents"]
        runtime = self.system["agent_runtime"]
        started = threading.Event()
        release = threading.Event()

        def blocking(payload):
            started.set()
            release.wait(5)
            return {"stale": True}

        runtime.register("epoch-blocking", blocking)
        task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="epoch-blocking",
            task_input={},
        )
        task_id = str(task["task_id"])
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(runtime.run_task, task_id)
            self.assertTrue(started.wait(5))
            self.store.set_recovery_epoch(
                self.engagement.engagement_id, "recovery-epoch-new"
            )
            release.set()
            execution = running.result()
        self.assertEqual(execution.state, "BLOCKED")
        self.assertEqual(self.store.get_agent_task(task_id)["state"], "BLOCKED")
        self.assertIn(
            "RECOVERY_EPOCH_CHANGED", str(self.store.get_agent_task(task_id)["output_json"])
        )
        attempts = self.store.list_task_attempts(task_id)
        self.assertEqual(attempts[-1]["state"], "BLOCKED")

    def test_event_receipts_prevent_duplicate_logical_effect(self) -> None:
        from research_core.events import EventDispatcher

        self.store.publish_event(
            self.engagement.engagement_id,
            event_type="RECEIPT_TEST",
            aggregate_type="engagement",
            aggregate_id=self.engagement.engagement_id,
            payload={"sequence": 1},
        )
        dispatcher = EventDispatcher(self.store, owner_id="receipt-consumer")
        calls: list[int] = []
        dispatcher.subscribe("RECEIPT_TEST", lambda payload: calls.append(1))
        first = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="receipt-consumer"
        )
        self.assertGreaterEqual(first.handled, 1)
        self.assertEqual(len(calls), 1)
        receipts = self.store.list_event_receipts(self.engagement.engagement_id)
        self.assertTrue(
            any(item["consumer_name"] == "receipt-consumer" for item in receipts)
        )
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE event_consumer_offsets SET last_rowid = 0 "
                "WHERE consumer_name = ? AND engagement_id = ?",
                ("receipt-consumer", self.engagement.engagement_id),
            )
        duplicate = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="receipt-consumer"
        )
        self.assertEqual(len(calls), 1)
        self.assertGreaterEqual(duplicate.consumed, 1)

        self.store.publish_event(
            self.engagement.engagement_id,
            event_type="CRASH_WINDOW_TEST",
            aggregate_type="engagement",
            aggregate_id=self.engagement.engagement_id,
            payload={"sequence": 2},
        )
        crash_dispatcher = EventDispatcher(self.store, owner_id="crash-consumer")
        crash_calls: list[int] = []

        def crash_handler(payload):
            crash_calls.append(1)
            raise OSError("synthetic effect-before-offset crash")

        crash_dispatcher.subscribe("CRASH_WINDOW_TEST", crash_handler)
        first_crash = crash_dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="crash-consumer"
        )
        self.assertEqual(first_crash.failures, 1)
        self.assertFalse(
            any(
                item["consumer_name"] == "crash-consumer"
                and item["event_type"] == "CRASH_WINDOW_TEST"
                for item in self.store.list_event_receipts(
                    self.engagement.engagement_id
                )
            )
        )
        second_crash = crash_dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="crash-consumer"
        )
        self.assertGreaterEqual(second_crash.failures, 1)
        self.assertEqual(len(crash_calls), 2)

    def test_task_retry_repair_classification_and_budget(self) -> None:
        from research_core.agent_runtime import TaskRepairService

        manager = self.system["agents"]
        runtime = self.system["agent_runtime"]
        repair = TaskRepairService(self.store)
        counter = {"calls": 0}

        def transient_once(payload):
            counter["calls"] += 1
            if counter["calls"] == 1:
                raise OSError("synthetic transient failure")
            return {"ok": True}

        runtime.register("transient-once", transient_once)
        task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="transient-once",
            task_input={},
        )
        task_id = str(task["task_id"])
        first = runtime.run_task(task_id)
        self.assertEqual(first.state, "FAILED")
        self.assertEqual(repair.classify(task_id), "TRANSIENT_FAILURE")
        retried = repair.retry(task_id, max_attempts=3)
        self.assertEqual(retried["state"], "READY")
        second = runtime.run_task(task_id)
        self.assertEqual(second.state, "COMPLETED")
        self.assertEqual(len(repair.history(task_id)), 4)
        self.assertEqual(repair.classify(task_id), "COMPLETED")

        def permanent(payload):
            raise ValueError("synthetic permanent failure")

        runtime.register("permanent", permanent)
        permanent_task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="permanent",
            task_input={},
        )
        runtime.run_task(str(permanent_task["task_id"]))
        self.assertEqual(repair.classify(str(permanent_task["task_id"])), "PERMANENT_FAILURE")
        with self.assertRaisesRegex(ValueError, "not safely retryable"):
            repair.retry(str(permanent_task["task_id"]))

        def denied(payload):
            raise PermissionError("policy denied")

        runtime.register("denied", denied)
        denied_task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="denied",
            task_input={},
        )
        runtime.run_task(str(denied_task["task_id"]))
        self.assertEqual(repair.classify(str(denied_task["task_id"])), "BLOCKED_BY_POLICY")
        with self.assertRaisesRegex(ValueError, "not safely retryable"):
            repair.retry(str(denied_task["task_id"]))

        def always_transient(payload):
            raise OSError("synthetic persistent transient")

        runtime.register("always-transient", always_transient)
        budget_task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="always-transient",
            task_input={},
        )
        budget_id = str(budget_task["task_id"])
        for _ in range(3):
            runtime.run_task(budget_id)
            if repair.classify(budget_id) == "TRANSIENT_FAILURE":
                try:
                    repair.retry(budget_id, max_attempts=3)
                except ValueError:
                    break
        with self.assertRaisesRegex(ValueError, "not safely retryable|budget exhausted"):
            repair.retry(budget_id, max_attempts=3)

        def runtime_error(payload):
            raise RuntimeError("ambiguous runtime failure")

        runtime.register("runtime-error", runtime_error)
        runtime_task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="runtime-error",
            task_input={},
        )
        runtime.run_task(str(runtime_task["task_id"]))
        self.assertEqual(
            repair.classify(str(runtime_task["task_id"])), "NEEDS_RESEARCHER"
        )
        with self.assertRaisesRegex(ValueError, "not safely retryable"):
            repair.retry(str(runtime_task["task_id"]))

        unknown_task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="unknown",
            task_input={},
        )
        self.store.update_agent_task(str(unknown_task["task_id"]), state="RUNNING")
        self.assertEqual(repair.classify(str(unknown_task["task_id"])), "UNKNOWN_EFFECT")
        with self.assertRaisesRegex(ValueError, "not safely retryable"):
            repair.retry(str(unknown_task["task_id"]))

    def test_persistent_broker_reuse_and_restart(self) -> None:
        from research_core.broker_client import get_broker_client

        first_result = self.system["execution"].execute(self._intent())
        self.assertEqual(first_result.status, ExecutionStatus.COMPLETED)
        first = get_broker_client()
        first_pid = first.process.pid if first.process else None
        self.assertIsNotNone(first_pid)
        second_result = self.system["execution"].execute(self._intent())
        self.assertEqual(second_result.status, ExecutionStatus.COMPLETED)
        self.assertEqual(get_broker_client().process.pid, first_pid)

        first.process.terminate()
        first.process.wait(timeout=5)
        restarted_result = self.system["execution"].execute(self._intent())
        self.assertEqual(restarted_result.status, ExecutionStatus.COMPLETED)
        restarted = get_broker_client()
        self.assertNotEqual(restarted.process.pid, first_pid)
        self.assertIsNone(restarted.process.poll())

    def test_broker_is_mandatory_for_all_mock_runtimes_and_fails_closed(self) -> None:
        from unittest.mock import patch

        from research_core.broker_client import BrokerUnavailable
        from research_core.execution import (
            ExecutionEngine,
            MockBrowserRuntime,
            MockRuntime,
            MockScriptRuntime,
            MockToolRuntime,
        )

        for runtime in (
            MockRuntime(),
            MockBrowserRuntime(),
            MockToolRuntime(),
            MockScriptRuntime(),
        ):
            engine = ExecutionEngine(
                self.store,
                self.system["evidence"],
                self.system["gateway"],
                runtime,
            )
            result = engine.execute(self._intent())
            self.assertEqual(result.status, ExecutionStatus.COMPLETED)
            events = self.store.get_execution_events(result.operation_id)
            details = [
                json.loads(str(event["details_json"]))
                for event in events
                if event["to_status"] == "STARTED"
            ]
            self.assertTrue(details)
            self.assertIsNotNone(details[-1].get("broker_permit_id"))

        failing_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            MockRuntime(),
        )
        with patch(
            "research_core.execution.get_broker_client",
            side_effect=BrokerUnavailable("synthetic broker outage"),
        ), patch(
            "research_core.execution.restart_broker_client",
            side_effect=BrokerUnavailable("synthetic broker outage"),
        ):
            failed = failing_engine.execute(self._intent())
        self.assertEqual(failed.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertIn("broker", failed.message.lower())
        operation = self.store.get_execution_operation(failed.operation_id)
        self.assertEqual(operation["execution_status"], "BLOCKED_BY_POLICY")

    def test_lifecycle_cross_reference_integrity_rejects_foreign_entities(self) -> None:
        other = self.store.create_engagement(
            "cross-reference-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test",
                    source_reference="cross-reference fixture",
                )
            ],
        )
        foreign_evidence, _ = self.system["evidence"].save(
            engagement_id=other.engagement_id,
            evidence_type="FOREIGN_LIFECYCLE_EVIDENCE",
            raw_bytes=b'{"fixture":"foreign-lifecycle"}',
            metadata={"fixture": True},
        )
        foreign_asset = self.store.add_asset(
            other.engagement_id,
            origin="https://other.example.test",
            kind="WEB_APPLICATION",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="fixture",
        )
        foreign_application = self.store.add_application(
            other.engagement_id,
            asset_id=str(foreign_asset["asset_id"]),
            name="Foreign app",
            technology="fixture",
            evidence_id=foreign_evidence,
        )
        foreign_feature = self.store.add_feature(
            other.engagement_id,
            application_id=str(foreign_application["application_id"]),
            name="Foreign feature",
            description="Foreign feature fixture.",
            evidence_id=foreign_evidence,
        )
        foreign_investigation = self.store.create_feature_investigation(
            other.engagement_id,
            feature_id=str(foreign_feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        # A Test Plan requires a precise claim scope. These hypotheses exist only
        # to exercise cross-Engagement reference integrity, so give them an
        # explicit endpoint-specific scope rather than a feature-wide claim.
        from research_core.claim_integrity import access_control_claim_scope

        foreign_scope = access_control_claim_scope(
            feature_name=str(foreign_feature["name"]),
            path_template="/api/accounts/{account_id}",
            method="GET",
            resource_id="account-a",
        )
        first_hypothesis = self.store.create_hypothesis(
            other.engagement_id,
            investigation_id=str(foreign_investigation["investigation_id"]),
            title="Foreign hypothesis one",
            claim="Foreign claim one.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[foreign_evidence],
            rationale="Foreign fixture.",
            claim_scope=foreign_scope,
        )
        second_hypothesis = self.store.create_hypothesis(
            other.engagement_id,
            investigation_id=str(foreign_investigation["investigation_id"]),
            title="Foreign hypothesis two",
            claim="Foreign claim two.",
            mode="LOGIC",
            confidence="LOW",
            evidence_ids=[foreign_evidence],
            rationale="Foreign fixture.",
            claim_scope=foreign_scope,
        )
        foreign_plan = self.system["hypothesis"].create_test_plan(
            other.engagement_id, str(first_hypothesis["hypothesis_id"])
        )
        with self.assertRaisesRegex(ValueError, "Test Plan hypothesis"):
            self.store.create_test_attempt(
                other.engagement_id,
                test_plan_id=str(foreign_plan["test_plan_id"]),
                hypothesis_id=str(second_hypothesis["hypothesis_id"]),
                account_context="account-a",
            )
        foreign_attempt = self.store.create_test_attempt(
            other.engagement_id,
            test_plan_id=str(foreign_plan["test_plan_id"]),
            hypothesis_id=str(first_hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        with self.assertRaisesRegex(ValueError, "hypothesis must belong"):
            self.store.create_finding(
                self.engagement.engagement_id,
                hypothesis_id=str(first_hypothesis["hypothesis_id"]),
                test_attempt_id=None,
                title="Foreign hypothesis finding",
                vulnerability_class="IDOR",
                impact="Foreign fixture.",
            )
        with self.assertRaisesRegex(ValueError, "test attempt must belong"):
            self.store.create_finding(
                self.engagement.engagement_id,
                hypothesis_id=None,
                test_attempt_id=str(foreign_attempt["test_attempt_id"]),
                title="Foreign attempt finding",
                vulnerability_class="IDOR",
                impact="Foreign fixture.",
            )
        foreign_finding = self.store.create_finding(
            other.engagement_id,
            hypothesis_id=str(first_hypothesis["hypothesis_id"]),
            test_attempt_id=str(foreign_attempt["test_attempt_id"]),
            title="Foreign finding",
            vulnerability_class="IDOR",
            impact="Foreign fixture.",
        )
        with self.assertRaisesRegex(ValueError, "finding must belong"):
            self.store.create_report(
                self.engagement.engagement_id,
                finding_id=str(foreign_finding["finding_id"]),
                title="Cross-Engagement report",
                body_markdown="## Summary\n\nForeign.\n",
            )
        own_finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Own lifecycle finding",
            vulnerability_class="IDOR",
            impact="Own fixture.",
        )
        with self.assertRaisesRegex(ValueError, "Verification Evidence"):
            with verification_writer(TEST_FIXTURE):
                            self.store.create_verification(
                    str(own_finding["finding_id"]),
                    outcome="VERIFIED",
                    rationale="Foreign Evidence must fail.",
                    evidence_ids=[foreign_evidence],
                )
        with self.assertRaisesRegex(ValueError, "Critic Evidence"):
            self.store.create_critic_review(
                str(own_finding["finding_id"]),
                outcome="NO_OBJECTION",
                objection="Foreign Evidence must fail.",
                evidence_ids=[foreign_evidence],
            )
        with self.assertRaisesRegex(ValueError, "Verification Evidence"):
            with verification_writer(TEST_FIXTURE):
                            self.store.create_verification(
                    str(own_finding["finding_id"]),
                    outcome="VERIFIED",
                    rationale="Missing Evidence must fail.",
                    evidence_ids=["missing-evidence"],
                )
        with self.assertRaisesRegex(ValueError, "chain Evidence must belong"):
            self.store.create_verification_chain(
                str(own_finding["finding_id"]),
                steps=[
                    {"step": "foreign", "evidence_ids": [foreign_evidence]}
                ],
                outcome="INVALID_VERIFICATION",
                rationale="Foreign chain Evidence must fail.",
            )
        with self.assertRaisesRegex(ValueError, "at least one step"):
            self.store.create_verification_chain(
                str(own_finding["finding_id"]),
                steps=[],
                outcome="INVALID_VERIFICATION",
                rationale="Empty chain must fail.",
            )
        own_evidence, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="OWN_CHAIN_EVIDENCE",
            raw_bytes=b'{"fixture":"own-chain"}',
            metadata={"fixture": True},
        )
        own_chain = self.store.create_verification_chain(
            str(own_finding["finding_id"]),
            steps=[{"step": "own", "evidence_ids": [own_evidence]}],
            outcome="INVALID_VERIFICATION",
            rationale="Own chain fixture.",
        )
        self.assertEqual(own_chain["engagement_id"], self.engagement.engagement_id)

    def test_duplicate_report_revision_and_feedback_submissions_are_idempotent(self) -> None:
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Duplicate submission finding",
            vulnerability_class="IDOR",
            impact="Duplicate submission fixture.",
        )
        report = self.store.create_report(
            self.engagement.engagement_id,
            finding_id=str(finding["finding_id"]),
            title="Duplicate submission report",
            body_markdown="## Summary\n\nInitial.\n",
        )
        report_id = str(report["report_id"])
        body = "## Summary\n\nIdempotent revision.\n"
        first = self.store.revise_report(
            report_id, body_markdown=body, reason="Idempotent reason."
        )
        self.assertNotIn("duplicate", first)
        second = self.store.revise_report(
            report_id, body_markdown=body, reason="Idempotent reason."
        )
        self.assertTrue(second["duplicate"])
        self.assertEqual(len(self.store.list_report_revisions(report_id)), 2)

        def revise_concurrently(_):
            return self.store.revise_report(
                report_id,
                body_markdown="## Summary\n\nConcurrent body.\n",
                reason="Concurrent reason.",
            )

        with ThreadPoolExecutor(max_workers=4) as executor:
            results = list(executor.map(revise_concurrently, range(4)))
        self.assertEqual(sum(1 for item in results if item.get("duplicate")), 3)
        self.assertEqual(len(self.store.list_report_revisions(report_id)), 3)

        knowledge = self.system["learning"].record(
            layer="TARGET",
            title="Duplicate feedback knowledge",
            body="Tenant authorization observation.",
            provenance="duplicate-feedback-fixture",
            applicability="Engagement only.",
            confidence="MEDIUM",
            engagement_id=self.engagement.engagement_id,
        )

        def feedback_concurrently(_):
            return self.store.record_knowledge_feedback(
                str(knowledge["knowledge_id"]),
                engagement_id=self.engagement.engagement_id,
                decision="ACCEPTED",
                reason="Same feedback submission.",
            )

        with ThreadPoolExecutor(max_workers=4) as executor:
            feedback_results = list(
                executor.map(feedback_concurrently, range(4))
            )
        self.assertEqual(
            sum(1 for item in feedback_results if item.get("duplicate")), 3
        )
        history = self.store.list_knowledge_feedback(
            str(knowledge["knowledge_id"])
        )
        self.assertEqual(len(history), 1)

    def test_class_specific_test_plans_bind_claim_dimensions(self) -> None:
        from research_core.claim_integrity import (
            business_logic_claim_scope,
            file_handling_claim_scope,
        )
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "Checkout workflow"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        business_scope = business_logic_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/cart",
            method="GET",
            workflow_name="checkout",
            transition_name="place-order",
            source="test",
        )
        business = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Business plan fixture",
            claim="GET /api/cart must reject invalid workflow transitions.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Business plan fixture.",
            claim_scope=business_scope,
        )
        business_plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(business["hypothesis_id"])
        )
        coverage = json.loads(str(business_plan["coverage_json"]))
        self.assertEqual(coverage["vulnerability_class"], "BUSINESS_LOGIC")
        self.assertIn("workflow_name", coverage["required_dimensions"])
        self.assertIn("workflow", str(business_plan["baseline"]).lower())
        self.assertTrue(
            any("transition" in item.lower() for item in json.loads(
                str(business_plan["variations_json"])
            ))
        )
        file_scope = file_handling_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/files/{file_id}",
            method="GET",
            file_resource="file",
            resource_id="1",
            source="test",
        )
        file_hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="File plan fixture",
            claim="GET /api/files/{file_id} must reject cross-user access.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="File plan fixture.",
            claim_scope=file_scope,
        )
        file_plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id,
            str(file_hypothesis["hypothesis_id"]),
        )
        file_coverage = json.loads(str(file_plan["coverage_json"]))
        self.assertEqual(file_coverage["vulnerability_class"], "FILE_HANDLING")
        self.assertIn("file", str(file_plan["baseline"]).lower())
        self.assertTrue(
            any("file" in item.lower() for item in json.loads(
                str(file_plan["variations_json"])
            ))
        )

    def test_orchestrator_uses_class_specific_runtimes_end_to_end(self) -> None:
        summary = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(summary.awaiting_researcher)
        findings = self.store.list_findings(self.engagement.engagement_id)
        classes = {str(item["vulnerability_class"]) for item in findings}
        self.assertIn("BROKEN_ACCESS_CONTROL", classes)
        self.assertIn("BUSINESS_LOGIC", classes)
        self.assertIn("FILE_HANDLING", classes)
        for finding in findings:
            verification = self.store.list_verifications(
                str(finding["finding_id"])
            )
            self.assertTrue(verification)
            self.assertEqual(verification[-1]["outcome"], "VERIFIED")
            self.assertEqual(
                verification[-1]["guarantee"], "DETERMINISTIC_VALIDATION"
            )
            evidence_ids = json.loads(
                str(verification[-1]["evidence_ids_json"])
            )
            self.assertTrue(evidence_ids)
            for evidence_id in evidence_ids:
                record = self.store.get_evidence(str(evidence_id))
                self.assertEqual(
                    record["engagement_id"], self.engagement.engagement_id
                )
                payload = json.loads(
                    self.system["evidence"].read_verified(str(evidence_id))
                )
                self.assertEqual(payload["operation_id"], json.loads(
                    str(record["metadata_json"])
                )["operation_id"])
        confirmed = [
            item
            for item in self.store.list_hypotheses(
                self.engagement.engagement_id
            )
            if item["conclusion"] == "CONFIRMED"
        ]
        self.assertTrue(
            any(
                str(item["hypothesis_id"])
                == str(finding["hypothesis_id"])
                for finding in findings
                for item in confirmed
                if finding["hypothesis_id"] is not None
            )
        )
        for finding in findings:
            report = next(
                (
                    item
                    for item in self.store.list_reports(
                        self.engagement.engagement_id
                    )
                    if item["finding_id"] == finding["finding_id"]
                ),
                None,
            )
            if report is not None:
                self.assertEqual(report["lifecycle"], "READY")
        research_findings = self.store.list_methodology_research_findings(
            self.engagement.engagement_id
        )
        self.assertFalse(research_findings)
        self.assertTrue(
            self.store.list_blind_spot_findings(self.engagement.engagement_id)
        )
        self.assertTrue(
            self.store.list_synthesis_reports(self.engagement.engagement_id)
        )
        mismatch = self.system["execution"].execute(
            self._intent(), runtime_key="unregistered-class-runtime"
        )
        self.assertEqual(mismatch.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertIsNone(mismatch.evidence_id)
        # No live network or browser runtime was involved.
        event_types = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("CONTROL_PLANE_COMPLETED", event_types)

    def test_full_lifecycle_store_dashboard_browser_cli_consistency(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main
        from research_core.web_ui import WebControlCenter

        summary = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(summary.awaiting_researcher)
        engagement_id = self.engagement.engagement_id
        research_findings = self.store.list_methodology_research_findings(
            engagement_id
        )
        self.assertFalse(research_findings)
        plan_refinements = [
            refinement
            for plan in self.store.list_test_plans(engagement_id)
            for refinement in self.store.list_test_plan_refinements(
                str(plan["test_plan_id"])
            )
        ]
        self.assertFalse(plan_refinements)
        dashboard = self.system["dashboard"].summary(engagement_id)
        expected_counts = {
            "assets": len(self.store.list_assets(engagement_id)),
            "applications": len(self.store.list_applications(engagement_id)),
            "features": len(self.store.list_features(engagement_id)),
            "investigations": len(
                self.store.list_feature_investigations(engagement_id)
            ),
            "hypotheses": len(self.store.list_hypotheses(engagement_id)),
            "test_attempts": len(self.store.list_test_attempts(engagement_id)),
            "findings": len(self.store.list_findings(engagement_id)),
            "reports": len(self.store.list_reports(engagement_id)),
            "evidence": len(self.store.list_evidence(engagement_id)),
        }
        for key, value in expected_counts.items():
            self.assertEqual(dashboard["counts"][key], value)

        evidence_ids = {
            str(item["evidence_id"])
            for item in self.store.list_evidence(engagement_id)
        }
        for report in self.store.list_reports(engagement_id):
            finding = self.store.get_finding(str(report["finding_id"]))
            self.assertIsNotNone(finding)
            self.assertEqual(finding["engagement_id"], engagement_id)
            self.assertEqual(finding["qualification"], "REPORTABLE")
            self.assertEqual(report["lifecycle"], "READY")
            self.assertTrue(
                self.system["reporting"].readiness(
                    str(finding["finding_id"])
                )["ready"]
            )
            self.assertEqual(
                len(self.store.list_report_revisions(str(report["report_id"]))),
                1,
            )
        for finding in self.store.list_findings(engagement_id):
            verifications = self.store.list_verifications(
                str(finding["finding_id"])
            )
            self.assertTrue(verifications)
            self.assertEqual(verifications[-1]["outcome"], "VERIFIED")
            critic = self.store.list_critic_reviews(str(finding["finding_id"]))
            self.assertTrue(critic)
            self.assertEqual(critic[-1]["outcome"], "NO_OBJECTION")
        hypotheses = self.store.list_hypotheses(engagement_id)
        quality_ids = {
            item["hypothesis_id"]
            for item in self.store.list_hypothesis_quality(engagement_id)
        }
        for hypothesis in hypotheses:
            self.assertEqual(hypothesis["engagement_id"], engagement_id)
            feature = self.store.get_feature(str(hypothesis["feature_id"]))
            investigation = self.store.get_feature_investigation(
                str(hypothesis["investigation_id"])
            )
            self.assertIsNotNone(feature)
            self.assertIsNotNone(investigation)
            self.assertEqual(feature["engagement_id"], engagement_id)
            self.assertEqual(investigation["engagement_id"], engagement_id)
            self.assertIn(hypothesis["hypothesis_id"], quality_ids)
            for evidence_id in json.loads(str(hypothesis["evidence_ids_json"])):
                self.assertIn(evidence_id, evidence_ids)
        for attempt in self.store.list_test_attempts(engagement_id):
            plan = self.store.get_test_plan(str(attempt["test_plan_id"]))
            self.assertIsNotNone(plan)
            self.assertEqual(plan["engagement_id"], engagement_id)
            self.assertEqual(plan["hypothesis_id"], attempt["hypothesis_id"])
            self.assertTrue(attempt["result"] in {"SUPPORTED", "NOT_SUPPORTED", "INCONCLUSIVE", "BLOCKED"})
            hypothesis = self.store.get_hypothesis(
                str(attempt["hypothesis_id"])
            )
            if (
                attempt["result"] == "SUPPORTED"
                and hypothesis["lifecycle"] == "CONCLUDED"
            ):
                self.assertEqual(hypothesis["conclusion"], "CONFIRMED")
            elif (
                attempt["result"] == "NOT_SUPPORTED"
                and hypothesis["lifecycle"] == "CONCLUDED"
            ):
                self.assertEqual(hypothesis["conclusion"], "DISPROVEN")
            else:
                self.assertEqual(hypothesis["conclusion"], "UNRESOLVED")
        for investigation in self.store.list_feature_investigations(engagement_id):
            if investigation["review_outcome"]:
                records = self.store.list_feature_review_records(
                    str(investigation["investigation_id"])
                )
                self.assertTrue(records)
                self.assertEqual(
                    records[-1]["outcome"], investigation["review_outcome"]
                )
                self.assertEqual(
                    records[-1]["rationale"], investigation["review_rationale"]
                )
        for action in self.store.list_adaptive_actions(engagement_id):
            self.assertEqual(action["engagement_id"], engagement_id)
            self.assertIn(
                action["status"],
                {"PROPOSED", "APPLIED", "REJECTED", "BLOCKED", "EXPIRED"},
            )
        for lineage in self.store.list_hypothesis_lineage(engagement_id):
            self.assertEqual(lineage["engagement_id"], engagement_id)
            self.assertIsNotNone(
                self.store.get_hypothesis(str(lineage["source_hypothesis_id"]))
            )
            self.assertIsNotNone(
                self.store.get_hypothesis(str(lineage["target_hypothesis_id"]))
            )

        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "dashboard",
                    "summary",
                    engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        cli_summary = json.loads(stream.getvalue())
        self.assertEqual(cli_summary["counts"], dashboard["counts"])
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                ["reports", "list", engagement_id, "--data-dir", str(self.root)]
            )
        self.assertEqual(code, 0)
        cli_reports = json.loads(stream.getvalue())
        self.assertEqual(
            {item["report_id"] for item in cli_reports},
            {
                item["report_id"]
                for item in self.store.list_reports(engagement_id)
            },
        )
        center = WebControlCenter(self.system, self.store)
        rendered = center._render(dashboard, "integrity-session", "csrf-token")
        self.assertIn("Investigation tree", rendered)
        self.assertIn("Finding report readiness", rendered)
        self.assertIn("Reports", rendered)
        for report in self.store.list_reports(engagement_id):
            self.assertIn(str(report["title"]), rendered)
        self.assertNotIn("ZETSENC", rendered)

    def test_full_demo_is_driven_by_tasks_dependencies_and_events(self) -> None:
        summary = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(summary.awaiting_researcher)
        tasks = self.store.list_agent_tasks(self.engagement.engagement_id)
        by_type: dict[str, list[dict]] = {}
        for task in tasks:
            by_type.setdefault(str(task["task_type"]), []).append(task)
        expected_stages = {
            "control_investigate",
            "control_hypothesize",
            "control_plan",
            "control_attempt",
            "control_execute",
            "control_verify",
            "control_review",
            "control_critic",
            "control_qualify",
            "control_report",
            "control_learn",
        }
        self.assertEqual(len(by_type.get("control_recon", [])), 1)
        self.assertEqual(len(by_type.get("control_finalize", [])), 1)
        for stage in expected_stages:
            self.assertGreaterEqual(len(by_type.get(stage, [])), 1)
        self.assertTrue(all(task["state"] == "COMPLETED" for task in tasks))
        feature_tasks: dict[str, dict[str, str]] = {}
        for task in tasks:
            if task["task_type"] == "control_recon" or task["task_type"] == "control_finalize":
                continue
            input_doc = json.loads(str(task["input_json"]))
            feature_id = input_doc.get("feature_id")
            if feature_id:
                feature_tasks.setdefault(feature_id, {})[str(task["task_type"])] = str(
                    task["task_id"]
                )
        self.assertEqual(len(feature_tasks), len(by_type["control_investigate"]))
        dependencies = self.store.list_task_dependencies(
            self.engagement.engagement_id
        )
        dependency_map: dict[str, set[str]] = {}
        for row in dependencies:
            dependency_map.setdefault(str(row["task_id"]), set()).add(
                str(row["depends_on_task_id"])
            )
        chain = [
            "control_investigate",
            "control_hypothesize",
            "control_plan",
            "control_attempt",
            "control_execute",
            "control_verify",
            "control_critic",
            "control_qualify",
            "control_report",
            "control_learn",
        ]
        finalize_id = str(by_type["control_finalize"][0]["task_id"])
        terminals: set[str] = set()
        for mapping in feature_tasks.values():
            for index in range(1, len(chain)):
                self.assertIn(
                    mapping[chain[index - 1]],
                    dependency_map.get(mapping[chain[index]], set()),
                )
            self.assertIn(
                mapping["control_execute"],
                dependency_map.get(mapping["control_review"], set()),
            )
            terminals.update(
                {mapping["control_learn"], mapping["control_review"]}
            )
        adaptive_id = str(by_type["control_adaptive"][0]["task_id"])
        self.assertEqual(dependency_map.get(adaptive_id, set()), terminals)
        self.assertEqual(dependency_map.get(finalize_id, set()), {adaptive_id})
        event_types = {
            event["event_type"]
            for event in self.store.list_system_events(self.engagement.engagement_id)
        }
        self.assertIn("CONTROL_PLANE_STARTED", event_types)
        self.assertIn("RECON_COMPLETED", event_types)
        self.assertIn("CONTROL_PLANE_COMPLETED", event_types)
        self.assertIn("ENGAGEMENT_AWAITING_RESEARCHER", event_types)

    def test_recon_and_orchestrator_rerun_are_idempotent_after_resume(self) -> None:
        first = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(first.awaiting_researcher)
        counts = {
            "assets": len(self.store.list_assets(self.engagement.engagement_id)),
            "applications": len(
                self.store.list_applications(self.engagement.engagement_id)
            ),
            "features": len(self.store.list_features(self.engagement.engagement_id)),
            "investigations": len(
                self.store.list_feature_investigations(self.engagement.engagement_id)
            ),
            "hypotheses": len(
                self.store.list_hypotheses(self.engagement.engagement_id)
            ),
            "attempts": len(
                self.store.list_test_attempts(self.engagement.engagement_id)
            ),
            "findings": len(
                self.store.list_findings(self.engagement.engagement_id)
            ),
            "reports": len(self.store.list_reports(self.engagement.engagement_id)),
            "tasks": len(self.store.list_agent_tasks(self.engagement.engagement_id)),
        }
        self.store.resume_engagement(
            self.engagement.engagement_id, reason="idempotent rerun fixture"
        )
        second = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(second.awaiting_researcher)
        self.assertEqual(
            counts["assets"],
            len(self.store.list_assets(self.engagement.engagement_id)),
        )
        self.assertEqual(
            counts["applications"],
            len(self.store.list_applications(self.engagement.engagement_id)),
        )
        self.assertEqual(
            counts["features"],
            len(self.store.list_features(self.engagement.engagement_id)),
        )
        self.assertEqual(
            counts["investigations"],
            len(self.store.list_feature_investigations(self.engagement.engagement_id)),
        )
        self.assertEqual(
            counts["attempts"],
            len(self.store.list_test_attempts(self.engagement.engagement_id)),
        )
        self.assertEqual(
            counts["findings"],
            len(self.store.list_findings(self.engagement.engagement_id)),
        )
        self.assertEqual(
            counts["reports"],
            len(self.store.list_reports(self.engagement.engagement_id)),
        )
        tasks = self.store.list_agent_tasks(self.engagement.engagement_id)
        self.assertGreaterEqual(len(tasks), counts["tasks"])
        self.assertTrue(all(task["state"] == "COMPLETED" for task in tasks))
        feature_stage_tasks = [
            task
            for task in tasks
            if task["task_type"]
            in {
                "control_investigate",
                "control_hypothesize",
                "control_plan",
                "control_attempt",
                "control_execute",
                "control_verify",
                "control_critic",
                "control_qualify",
                "control_report",
                "control_learn",
                "control_review",
            }
        ]
        stage_keys = [
            (
                task["task_type"],
                json.loads(str(task["input_json"])).get("feature_id"),
            )
            for task in feature_stage_tasks
        ]
        self.assertEqual(len(stage_keys), len(set(stage_keys)))
        self.assertGreaterEqual(
            len(self.store.list_hypotheses(self.engagement.engagement_id)),
            counts["hypotheses"],
        )

    def test_concurrent_recon_processes_do_not_duplicate_surface_records(self) -> None:
        from research_core.entities import ReconDepth

        context = mp.get_context("spawn")
        barrier = context.Barrier(2)
        results = context.Queue()
        processes = [
            context.Process(
                target=_process_concurrent_recon,
                args=(
                    str(self.store.database_path),
                    str(self.root),
                    self.engagement.engagement_id,
                    barrier,
                    results,
                ),
            )
            for _ in range(2)
        ]
        for process in processes:
            process.start()
        outcomes = [results.get(timeout=45) for _ in processes]
        for process in processes:
            process.join(timeout=45)
            self.assertEqual(process.exitcode, 0)
        self.assertEqual([outcome[0] for outcome in outcomes], ["ok", "ok"], outcomes)
        assets = self.store.list_assets(self.engagement.engagement_id)
        applications = self.store.list_applications(self.engagement.engagement_id)
        features = self.store.list_features(self.engagement.engagement_id)
        self.assertTrue(assets)
        self.assertTrue(applications)
        self.assertTrue(features)
        self.assertEqual(
            len([asset["origin"] for asset in assets]),
            len({asset["origin"] for asset in assets}),
        )
        application_keys = [
            (item["asset_id"], item["name"]) for item in applications
        ]
        self.assertEqual(len(application_keys), len(set(application_keys)))
        feature_keys = [
            (item["application_id"], item["name"]) for item in features
        ]
        self.assertEqual(len(feature_keys), len(set(feature_keys)))
        baseline = (len(assets), len(applications), len(features))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.STANDARD
        )
        self.assertEqual(
            baseline,
            (
                len(self.store.list_assets(self.engagement.engagement_id)),
                len(self.store.list_applications(self.engagement.engagement_id)),
                len(self.store.list_features(self.engagement.engagement_id)),
            ),
        )

    def test_multiprocess_attempt_and_finding_effects_are_singular(self) -> None:
        from research_core.claim_integrity import validate_claim_scope
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        # A Test Plan requires a precise claim scope; the generic baseline
        # candidates are compound feature-wide claims. This test exercises
        # attempt/finding concurrency, not decomposition.
        hypothesis = next(
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
        )
        evidence = []
        for index in range(2):
            evidence_id, _ = self.system["evidence"].save(
                engagement_id=self.engagement.engagement_id,
                evidence_type="MULTIPROCESS_ATTEMPT_EVIDENCE",
                raw_bytes=f'{{"fixture":"mp-attempt-{index}"}}'.encode(),
                metadata={"fixture": True},
            )
            evidence.append(evidence_id)
        context = mp.get_context("spawn")
        barrier = context.Barrier(2)
        results = context.Queue()
        processes = [
            context.Process(
                target=_process_complete_attempt,
                args=(
                    str(self.store.database_path),
                    str(self.root),
                    str(attempt["test_attempt_id"]),
                    evidence,
                    barrier,
                    results,
                ),
            )
            for _ in range(2)
        ]
        for process in processes:
            process.start()
        outcomes = [results.get(timeout=45) for _ in processes]
        for process in processes:
            process.join(timeout=45)
            self.assertEqual(process.exitcode, 0)
        self.assertEqual([item[0] for item in outcomes], ["ok", "ok"], outcomes)
        completed = self.store.get_test_attempt(
            str(attempt["test_attempt_id"])
        )
        self.assertEqual(completed["result"], "SUPPORTED")
        self.assertEqual(
            sorted(json.loads(str(completed["evidence_ids_json"]))),
            sorted(evidence),
        )
        completion_events = [
            event
            for event in self.store.list_events(self.engagement.engagement_id)
            if event["event_type"] == "TEST_ATTEMPT_COMPLETED"
            and json.loads(str(event["details_json"]))["test_attempt_id"]
            == attempt["test_attempt_id"]
        ]
        self.assertEqual(len(completion_events), 1, (outcomes, completion_events))

        barrier = context.Barrier(2)
        results = context.Queue()
        processes = [
            context.Process(
                target=_process_create_finding,
                args=(
                    str(self.store.database_path),
                    self.engagement.engagement_id,
                    str(hypothesis["hypothesis_id"]),
                    str(attempt["test_attempt_id"]),
                    barrier,
                    results,
                ),
            )
            for _ in range(2)
        ]
        for process in processes:
            process.start()
        finding_outcomes = [results.get(timeout=45) for _ in processes]
        for process in processes:
            process.join(timeout=45)
            self.assertEqual(process.exitcode, 0)
        self.assertEqual(
            [item[0] for item in finding_outcomes], ["ok", "ok"], finding_outcomes
        )
        self.assertEqual(
            len({item[1] for item in finding_outcomes}),
            1,
        )
        self.assertEqual(
            sum(1 for item in finding_outcomes if item[2]), 1
        )
        self.assertEqual(
            len(self.store.list_findings(self.engagement.engagement_id)),
            1,
        )

    def test_multiprocess_approval_consumption_has_one_effect(self) -> None:
        pending = self.system["execution"].execute(
            self._intent(
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                url="https://app.example.test/api/accounts/1",
            )
        )
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )[0]["approval_id"]
        self.store.decide_approval(
            approval_id, approved=True, approver="multiprocess-approver"
        )
        context = mp.get_context("spawn")
        barrier = context.Barrier(2)
        results = context.Queue()
        processes = [
            context.Process(
                target=_process_consume_approval,
                args=(
                    str(self.store.database_path),
                    str(self.root),
                    self.engagement.engagement_id,
                    approval_id,
                    barrier,
                    results,
                ),
            )
            for _ in range(2)
        ]
        for process in processes:
            process.start()
        outcomes = [results.get(timeout=45) for _ in processes]
        for process in processes:
            process.join(timeout=45)
            self.assertEqual(process.exitcode, 0)
        statuses = [
            item[1] for item in outcomes if item[0] == "ok"
        ]
        self.assertEqual(
            statuses.count(ExecutionStatus.COMPLETED.value), 1, outcomes
        )
        self.assertEqual(
            statuses.count(ExecutionStatus.BLOCKED_BY_POLICY.value), 1, outcomes
        )
        approval = self.store.get_approval(approval_id)
        self.assertIsNotNone(approval["consumed_at"])

    def test_transient_workflow_failure_retries_without_duplicate_artifacts(self) -> None:
        from unittest.mock import patch

        from research_core.agent_runtime import TaskRepairService

        original_verify = self.system["verification"].verify
        calls = {"count": 0}

        def flaky_verify(*args, **kwargs):
            calls["count"] += 1
            if calls["count"] == 1:
                raise OSError("synthetic transient verification outage")
            return original_verify(*args, **kwargs)

        with patch.object(
            self.system["verification"], "verify", side_effect=flaky_verify
        ):
            first = self.system["orchestrator"].run_mock_engagement(
                self.engagement.engagement_id
            )
        self.assertFalse(first.awaiting_researcher)
        tasks = self.store.list_agent_tasks(self.engagement.engagement_id)
        verify_tasks = [
            item for item in tasks if item["task_type"] == "control_verify"
        ]
        failed_verify = [
            item for item in verify_tasks if item["state"] == "FAILED"
        ]
        self.assertTrue(failed_verify)
        repair = TaskRepairService(self.store)
        verify_id = str(failed_verify[0]["task_id"])
        self.assertEqual(repair.classify(verify_id), "TRANSIENT_FAILURE")
        retried = repair.retry(verify_id, max_attempts=3)
        self.assertEqual(retried["state"], "READY")
        findings_before = len(
            self.store.list_findings(self.engagement.engagement_id)
        )
        second = self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        self.assertTrue(second.awaiting_researcher)
        tasks = self.store.list_agent_tasks(self.engagement.engagement_id)
        self.assertTrue(
            all(item["state"] == "COMPLETED" for item in tasks)
        )
        verify_task = next(
            item for item in tasks if item["task_id"] == verify_id
        )
        self.assertEqual(verify_task["state"], "COMPLETED")
        self.assertGreaterEqual(
            len(self.store.list_task_attempts(verify_id)), 2
        )
        findings = self.store.list_findings(self.engagement.engagement_id)
        self.assertEqual(len(findings), findings_before)
        reports = self.store.list_reports(self.engagement.engagement_id)
        per_finding = {}
        for report in reports:
            key = str(report["finding_id"])
            per_finding[key] = per_finding.get(key, 0) + 1
        self.assertEqual(set(per_finding), {str(item["finding_id"]) for item in findings})
        self.assertTrue(all(value == 1 for value in per_finding.values()))
        for finding in findings:
            self.assertEqual(
                finding["qualification"],
                "REPORTABLE",
            )
            verifications = self.store.list_verifications(
                str(finding["finding_id"])
            )
            self.assertEqual(verifications[-1]["outcome"], "VERIFIED")

    def test_feature_stage_failure_blocks_downstream_tasks(self) -> None:
        from unittest.mock import patch

        with patch.object(
            self.system["verification"],
            "verify",
            side_effect=RuntimeError("synthetic verification failure"),
        ):
            summary = self.system["orchestrator"].run_mock_engagement(
                self.engagement.engagement_id
            )
        self.assertFalse(summary.awaiting_researcher)
        tasks = self.store.list_agent_tasks(self.engagement.engagement_id)
        by_type: dict[str, list[dict]] = {}
        for task in tasks:
            by_type.setdefault(str(task["task_type"]), []).append(task)
        self.assertTrue(by_type["control_verify"])
        self.assertIn(
            "FAILED",
            {task["state"] for task in by_type["control_verify"]},
        )
        self.assertEqual(by_type["control_finalize"][0]["state"], "QUEUED")

    def test_multi_asset_recon_and_crawling_stay_scope_consistent(self) -> None:
        second = self.store.create_engagement(
            "multi-asset",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="fixture app",
                ),
                ScopeRule.from_origin(
                    "https://api.example.test",
                    source_reference="fixture api",
                ),
            ],
        )
        # Only one Engagement may be active; pause the first before activating.
        self.store.pause_engagement(
            self.engagement.engagement_id, reason="multi-asset scenario"
        )
        self.store.activate_engagement(
            second.engagement_id, f"ACTIVATE {second.engagement_id}"
        )
        service = build_mock_system(self.store, self.root)
        run = service["recon"].run(second.engagement_id, depth=ReconDepth.DEEP)
        self.assertGreaterEqual(run.assets, 2)
        self.assertGreaterEqual(run.applications, 2)
        assets = self.store.list_assets(second.engagement_id)
        self.assertEqual(
            {asset["origin"] for asset in assets},
            {"https://app.example.test", "https://api.example.test"},
        )
        self.store.publish_event(
            second.engagement_id,
            event_type="SCENARIO_READY",
            aggregate_type="engagement",
            aggregate_id=second.engagement_id,
            payload={},
        )
        report = service["crawler"].crawl(
            second.engagement_id,
            origin="https://api.example.test",
            config=__import__(
                "research_core.crawler", fromlist=["CrawlConfig"]
            ).CrawlConfig(max_pages=5, max_depth=2, accounts=("tenant-a",)),
        )
        self.assertGreater(report["pages"], 0)
        pages = self.store.list_crawl_pages(second.engagement_id)
        self.assertTrue(all("api.example.test" in page["url"] for page in pages))

    def test_egress_permit_expiry_reuse_and_mismatch(self) -> None:
        broker = self.system["egress_broker"]
        decision = PolicyDecision(
            outcome=PolicyOutcome.ALLOW,
            reason="integration egress",
            scope_status=ScopeStatus.IN_SCOPE,
            testing_eligibility=TestingEligibility.ELIGIBLE_FOR_ACTIVE_TESTING,
            policy_version=1,
            policy_snapshot_id=None,
        )
        slow_broker = type(broker)(self.store, permit_ttl_seconds=0.001)
        permit = slow_broker.authorize("op-expiry", self._intent(), decision)
        time.sleep(0.01)
        with self.assertRaisesRegex(EgressDenied, "expired"):
            slow_broker.consume(permit, self._intent())

        valid = broker.authorize("op-valid", self._intent(), decision)
        with self.assertRaisesRegex(EgressDenied, "another Engagement|does not match"):
            broker.consume(
                valid,
                OperationIntent(
                    self.engagement.engagement_id,
                    "GET",
                    "https://app.example.test/api/accounts/1",
                    OperationClass.READ_ONLY,
                    "mismatch",
                ),
            )
        forged = EgressPermit(
            permit_id="forged",
            operation_id="op-valid",
            engagement_id=self.engagement.engagement_id,
            method="GET",
            destination="https://app.example.test:443",
            issued_at=time.monotonic(),
            ttl_seconds=30,
        )
        with self.assertRaisesRegex(EgressDenied, "Unknown or altered"):
            broker.consume(forged, self._intent())
        broker.consume(valid, self._intent())
        with self.assertRaisesRegex(EgressDenied, "already consumed"):
            broker.consume(valid, self._intent())

    def test_direct_runtime_and_sandbox_restrictions(self) -> None:
        runtime = self.system["execution"].runtime
        with self.assertRaises(DispatchDenied):
            runtime.execute(self._intent())
        sandbox = self.system["sandbox_runtime"]
        with self.assertRaises(DispatchDenied):
            sandbox.execute(self._intent())
        with dispatch_grant("sandbox-integration"):
            exchange = sandbox.execute(self._intent())
        self.assertTrue(exchange.response["_sandbox"]["process_boundary"])
        self.assertTrue(exchange.response["_sandbox"]["environment_scrubbed"])
        sandbox_meta = exchange.response["_sandbox"]
        self.assertIn(sandbox_meta["network_namespace_isolated"], {True, False})
        self.assertEqual(sandbox_meta["nonewprivs"], "1")
        self.assertIn(sandbox_meta["seccomp"], {"1", "2"})
        self.assertEqual(sandbox_meta["capeff"], "0000000000000000")
        self.assertLessEqual(int(sandbox_meta["open_fds"]), 8)
        self.assertIn("/zetsu-sandbox-", str(sandbox_meta["cwd"]))
        with dispatch_grant("sandbox-bad-origin"), self.assertRaises(SandboxUnavailable):
            sandbox.execute(
                self._intent(url="https://real-target.example/api")
            )
        with dispatch_grant("sandbox-bad-method"), self.assertRaises(SandboxUnavailable):
            sandbox.execute(self._intent(method="TRACE"))

    def test_sandbox_seccomp_actually_denies_socket_creation(self) -> None:
        from research_core.sandbox import _apply_limits

        completed = subprocess.run(
            [
                sys.executable,
                "-c",
                "import socket; socket.socket()",
            ],
            capture_output=True,
            text=True,
            preexec_fn=_apply_limits,
            close_fds=True,
            timeout=15,
        )
        self.assertNotEqual(completed.returncode, 0)
        combined = (completed.stdout + completed.stderr).lower()
        self.assertTrue(
            "operation not permitted" in combined
            or "permissionerror" in combined
            or "permission denied" in combined
        )

    def test_approval_expiry_reuse_and_policy_change(self) -> None:
        intent = self._intent(
            method="POST",
            operation_class=OperationClass.STATE_CHANGING,
            url="https://app.example.test/api/accounts/1",
        )
        pending = self.system["execution"].execute(intent)
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )[0]["approval_id"]
        self.store.decide_approval(
            approval_id, approved=True, approver="local-researcher"
        )
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE approvals SET expires_at = ? WHERE approval_id = ?",
                ("2000-01-01T00:00:00+00:00", approval_id),
            )
        expired = self.system["execution"].execute(intent, approval_id=approval_id)
        self.assertEqual(expired.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertIn("expired", expired.message.lower())

        fresh = self.system["execution"].execute(intent)
        fresh_id = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )[0]["approval_id"]
        self.store.decide_approval(fresh_id, approved=True, approver="local-researcher")
        with self.assertRaisesRegex(ValueError, "does not match"):
            self.store.consume_approval(
                fresh_id, operation_fingerprint="wrong", policy_version=1
            )
        with self.assertRaisesRegex(ValueError, "stale"):
            self.store.consume_approval(
                fresh_id,
                operation_fingerprint=__import__(
                    "research_core.authority", fromlist=["operation_fingerprint"]
                ).operation_fingerprint(intent),
                policy_version=999,
            )
        executed = self.system["execution"].execute(intent, approval_id=fresh_id)
        self.assertEqual(executed.status, ExecutionStatus.COMPLETED)
        reused = self.system["execution"].execute(intent, approval_id=fresh_id)
        self.assertEqual(reused.status, ExecutionStatus.BLOCKED_BY_POLICY)
        self.assertIsNotNone(pending.operation_id)

    def test_event_ordering_duplicate_and_failure_isolation(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        dispatcher = self.system["events_dispatcher"]
        seen: list[str] = []

        dispatcher.subscribe("RECON_COMPLETED", lambda payload: seen.append("recon"))
        dispatcher.subscribe(
            "ENGAGEMENT_AWAITING_RESEARCHER", lambda payload: seen.append("awaiting")
        )
        first = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="integration-consumer"
        )
        self.assertGreater(first.consumed, 0)
        self.assertEqual(first.handled, 2)
        self.assertEqual(seen, ["recon", "awaiting"])
        second = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="integration-consumer"
        )
        self.assertEqual(second.consumed, 0)

        def failing(payload):
            raise RuntimeError("synthetic event handler failure")

        other = self.system["events_dispatcher"]
        other.subscribe("RECON_COMPLETED", failing)
        failed = other.dispatch(
            self.engagement.engagement_id, consumer_name="failing-integration"
        )
        self.assertEqual(failed.failures, 1)
        offset = self.store.get_consumer_offset(
            "failing-integration", self.engagement.engagement_id
        )
        self.assertEqual(offset, failed.last_rowid)
        with self.store._connect() as connection:
            recon_rowid = connection.execute(
                "SELECT MIN(rowid) AS rowid FROM system_events "
                "WHERE engagement_id = ? AND event_type = 'RECON_COMPLETED'",
                (self.engagement.engagement_id,),
            ).fetchone()["rowid"]
        self.assertLess(offset, recon_rowid)

    def test_task_dependency_bypass_failure_and_batch_isolation(self) -> None:
        runtime = self.system["agent_runtime"]
        manager = self.system["agents"]

        def fail(payload):
            raise ValueError("synthetic task failure")

        runtime.register("fail", fail)
        runtime.register("echo", lambda payload: {"echo": payload.get("value")})
        prerequisite = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.RECON,
            task_type="fail",
            task_input={},
        )
        dependent = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="echo",
            task_input={"value": "blocked"},
            depends_on=[str(prerequisite["task_id"])],
        )
        with self.assertRaisesRegex(ValueError, "dependencies"):
            runtime.run_task(str(dependent["task_id"]))
        failed = runtime.run_task(str(prerequisite["task_id"]))
        self.assertEqual(failed.state, "FAILED")
        with self.assertRaisesRegex(ValueError, "dependencies"):
            runtime.run_task(str(dependent["task_id"]))

        task_ids = [
            str(
                manager.queue(
                    self.engagement.engagement_id,
                    role=AgentRole.HYPOTHESIS,
                    task_type="echo",
                    task_input={"value": f"batch-{index}"},
                )["task_id"]
            )
            for index in range(3)
        ]
        batch = self.system["task_orchestrator"].run_parallel(
            self.engagement.engagement_id, task_ids, max_workers=3
        )
        self.assertEqual(batch["completed"], 3)
        self.assertEqual(
            {item.output["echo"] for item in batch["executions"]},
            {"batch-0", "batch-1", "batch-2"},
        )

    def test_evidence_tamper_access_and_manifest_boundaries(self) -> None:
        result = self.system["execution"].execute(self._intent())
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        record = self.store.get_evidence(result.evidence_id)
        artifact = self.root / "evidence" / str(record["artifact_path"])
        with self.assertRaises(PermissionError):
            self.system["evidence_access"].read(
                principal_id="unknown-principal",
                evidence_id=result.evidence_id,
                purpose="integration",
            )
        manifest = self.system["evidence_manifest"].export(
            self.engagement.engagement_id, self.root / "manifest.json"
        )
        data = json.loads(manifest.read_text())
        self.assertNotIn("body", json.dumps(data))
        self.assertEqual(data["evidence_count"], len(data["entries"]))

        original = artifact.read_bytes()
        tampered = bytearray(original)
        tampered[-1] ^= 0xFF
        artifact.write_bytes(bytes(tampered))
        with self.assertRaisesRegex(ValueError, "decryption"):
            self.system["evidence"].read_verified(result.evidence_id)
        artifact.write_bytes(original)

    def test_critic_objection_and_unverified_report_blocking(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        verification = self.store.list_verifications(str(finding["finding_id"]))[-1]
        evidence_ids = json.loads(str(verification["evidence_ids_json"]))
        objection = self.system["critic"].review(
            str(finding["finding_id"]),
            evidence_ids=evidence_ids,
            material_objection=True,
            objection="The impact claim exceeds the Evidence.",
        )
        self.assertEqual(objection["outcome"], "MATERIAL_OBJECTION")
        readiness = self.system["reporting"].readiness(str(finding["finding_id"]))
        self.assertFalse(readiness["ready"])
        with self.assertRaises(PermissionError):
            self.system["reporting"].draft(str(finding["finding_id"]))

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "no-verification",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", source_reference="fixture"
                    )
                ],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            service = build_mock_system(store, Path(directory))
            run = service["orchestrator"].run_mock_engagement(engagement.engagement_id)
            self.assertGreaterEqual(run.findings, 1)
            with self.assertRaises(PermissionError):
                service["orchestrator"].run_mock_engagement(engagement.engagement_id)

    def test_checkpoint_recovery_and_idempotency_limits(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["recon"].run(self.engagement.engagement_id)
        service = CheckpointService(self.store)
        checkpoint = service.create(self.engagement.engagement_id)
        restore = service.restore(checkpoint.checkpoint_id)
        self.assertEqual(restore["restore_mode"], "metadata-only")
        self.assertFalse(restore["replay_permitted"])
        with self.assertRaises(KeyError):
            service.restore("missing-checkpoint")
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE checkpoints SET state_json = ? WHERE checkpoint_id = ?",
                ('{"checkpoint_version": 2, "integrity_sha256": "bad"}', checkpoint.checkpoint_id),
            )
        with self.assertRaisesRegex(ValueError, "integrity"):
            service.inspect(checkpoint.checkpoint_id)
        legacy = service.create(self.engagement.engagement_id)
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE checkpoints SET state_json = ? WHERE checkpoint_id = ?",
                ('{"checkpoint_version": 1}', legacy.checkpoint_id),
            )
        with self.assertRaisesRegex(ValueError, "Unsupported or legacy"):
            service.inspect(legacy.checkpoint_id)

        self.store.record_execution(
            operation_id="interrupted",
            intent={
                "engagement_id": self.engagement.engagement_id,
                "method": "GET",
                "url": "https://app.example.test/api/accounts/1",
                "operation_class": "READ_ONLY",
                "purpose": "failure injection",
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="failure injection",
            evidence_id=None,
        )
        self.store.transition_execution(
            "interrupted",
            expected_status=ExecutionStatus.PREPARED,
            new_status=ExecutionStatus.STARTED,
        )
        from research_core.recovery import RecoveryService

        recovery = RecoveryService(self.store).recover_started_operations(
            self.engagement.engagement_id
        )
        self.assertEqual(recovery.marked, ("interrupted",))
        self.assertEqual(
            self.store.get_execution_operation("interrupted")["execution_status"],
            ExecutionStatus.RECOVERY_REQUIRED.value,
        )
        with self.assertRaises(ValueError):
            self.store.transition_execution(
                "interrupted",
                expected_status=ExecutionStatus.STARTED,
                new_status=ExecutionStatus.COMPLETED,
            )

        intent = self._intent(idempotency_key="integration-idem")
        first = self.system["execution"].execute(intent)
        second = self.system["execution"].execute(intent)
        self.assertEqual(first.status, ExecutionStatus.COMPLETED)
        self.assertEqual(second.status, ExecutionStatus.DUPLICATE_SUPPRESSED)
        self.assertNotEqual(first.evidence_id, second.evidence_id)

    def test_concurrent_duplicate_idempotency_has_one_effect(self) -> None:
        intent = self._intent(idempotency_key="concurrent-idem")

        def run():
            return self.system["execution"].execute(intent).status

        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(lambda _: run(), range(2)))
        self.assertEqual(statuses.count(ExecutionStatus.COMPLETED), 1)
        self.assertEqual(statuses.count(ExecutionStatus.DUPLICATE_SUPPRESSED), 1)

    def test_signed_approval_cross_engagement_and_role_boundaries(self) -> None:
        authority = self.system["identity_authority"]
        service = self.system["approval_identity"]
        approval = self.store.create_approval(
            self.engagement.engagement_id,
            operation_id=None,
            operation_fingerprint="integration-approval",
            policy_version=1,
            request={"fixture": True},
        )
        wrong_role = authority.issue(principal_id="agent", role="AGENT")
        with self.assertRaisesRegex(IdentityDenied, "APPROVER"):
            service.decide(str(approval["approval_id"]), token=wrong_role, approved=True)
        foreign = authority.issue(
            principal_id="other",
            role="APPROVER",
            engagement_id="00000000-0000-0000-0000-000000000000",
        )
        with self.assertRaisesRegex(IdentityDenied, "another Engagement"):
            service.decide(str(approval["approval_id"]), token=foreign, approved=True)
        expired = authority.issue(
            principal_id="expired", role="APPROVER", ttl_seconds=1
        )
        # A tampered token must fail before any decision is recorded.
        with self.assertRaisesRegex(IdentityDenied, "signature"):
            service.decide(
                str(approval["approval_id"]), token=expired[:-2] + "xx", approved=True
            )
        short_lived = authority.issue(
            principal_id="short", role="APPROVER", ttl_seconds=1
        )
        time.sleep(2.1)
        with self.assertRaisesRegex(IdentityDenied, "expired"):
            authority.verify(short_lived)
        good = authority.issue(
            principal_id="researcher",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        decided = service.decide(str(approval["approval_id"]), token=good, approved=True)
        self.assertEqual(decided["state"], "APPROVED")
        key_path = self.root / "keys" / "identity.key"
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

    def test_cross_engagement_isolation_and_malformed_inputs(self) -> None:
        other = self.store.create_engagement(
            "isolation-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="fixture"
                )
            ],
        )
        self.store.create_account_session(
            other.engagement_id,
            label="foreign",
            role="USER",
            tenant="tenant-b",
        )
        foreign_session = self.store.list_account_sessions(other.engagement_id)[0]
        foreign_intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/accounts/1",
            OperationClass.READ_ONLY,
            "foreign session",
            session_id=str(foreign_session["session_id"]),
        )
        blocked = self.system["execution"].execute(foreign_intent)
        self.assertEqual(blocked.status, ExecutionStatus.BLOCKED_BY_POLICY)

        for bad_url in (
            "https://app.example.test.evil.example/api",
            "https://user:pass@app.example.test/api",
            "https://app.example.test/api?%zz",
            " https://app.example.test/api",
        ):
            result = self.system["execution"].execute(
                self._intent(url=bad_url, purpose="malformed integration")
            )
            self.assertIn(
                result.status,
                {ExecutionStatus.BLOCKED_BY_POLICY, ExecutionStatus.EXECUTION_ERROR},
            )
        empty_purpose = self.system["execution"].execute(
            self._intent(purpose=" ")
        )
        self.assertEqual(empty_purpose.status, ExecutionStatus.BLOCKED_BY_POLICY)
        with self.assertRaises(ValueError):
            self.store.transition_execution(
                "missing",
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.COMPLETED,
            )

    def test_multiprocess_task_stress_has_no_duplicate_execution(self) -> None:
        context = mp.get_context("spawn")
        manager = self.system["agents"]
        task_ids = [
            str(
                manager.queue(
                    self.engagement.engagement_id,
                    role=AgentRole.HYPOTHESIS,
                    task_type="stress",
                    task_input={"index": index},
                )["task_id"]
            )
            for index in range(8)
        ]
        results = context.Queue()
        started = time.monotonic()
        processes = [
            context.Process(
                target=_process_run_ready_tasks,
                args=(
                    str(self.store.database_path),
                    self.engagement.engagement_id,
                    f"stress-{index}",
                    results,
                ),
            )
            for index in range(4)
        ]
        for process in processes:
            process.start()
        outcomes = [results.get(timeout=30) for _ in processes]
        for process in processes:
            process.join(timeout=30)
            self.assertEqual(process.exitcode, 0)
        elapsed = time.monotonic() - started
        states = [state for _, states in outcomes for state in states]
        self.assertEqual(states.count("COMPLETED"), 8)
        for task_id in task_ids:
            self.assertEqual(
                self.store.get_agent_task(task_id)["state"], "COMPLETED"
            )
        self.assertLess(elapsed, 30)

    def test_checkpoint_restores_dependencies_offsets_and_reports_missing_evidence(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        service = CheckpointService(self.store, self.system["evidence"])
        checkpoint = service.create(self.engagement.engagement_id)
        dependencies = self.store.list_task_dependencies(self.engagement.engagement_id)
        self.assertTrue(dependencies)
        removed = dependencies[0]
        with self.store._connect() as connection:
            connection.execute(
                "DELETE FROM task_dependencies WHERE task_id = ? AND depends_on_task_id = ?",
                (removed["task_id"], removed["depends_on_task_id"]),
            )
            offsets = connection.execute(
                "SELECT consumer_name, last_rowid FROM event_consumer_offsets "
                "WHERE engagement_id = ? ORDER BY consumer_name LIMIT 1",
                (self.engagement.engagement_id,),
            ).fetchone()
            self.assertIsNotNone(offsets)
            connection.execute(
                "UPDATE event_consumer_offsets SET last_rowid = 0 "
                "WHERE consumer_name = ? AND engagement_id = ?",
                (offsets["consumer_name"], self.engagement.engagement_id),
            )
        evidence = self.store.list_evidence(self.engagement.engagement_id)[0]
        artifact = self.root / "evidence" / str(evidence["artifact_path"])
        original = artifact.read_bytes()
        artifact.unlink()

        old_epoch = self.store.get_recovery_epoch(self.engagement.engagement_id)
        restored = service.restore_live_state(checkpoint.checkpoint_id)
        self.assertTrue(restored["state_restored"])
        self.assertGreaterEqual(restored["restored_dependencies"], 1)
        task = self.store.list_agent_tasks(self.engagement.engagement_id)[0]
        self.store.update_agent_task(str(task["task_id"]), state="BLOCKED", output={})
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE event_consumer_offsets SET last_rowid = last_rowid + 10 "
                "WHERE consumer_name = ? AND engagement_id = ?",
                (offsets["consumer_name"], self.engagement.engagement_id),
            )
        skipped = service.restore_live_state(checkpoint.checkpoint_id)
        self.assertFalse(skipped["state_restored"])
        self.assertTrue(skipped["post_checkpoint_progress"])
        self.assertEqual(
            self.store.get_agent_task(str(task["task_id"]))["state"], "BLOCKED"
        )
        self.assertIn(
            {
                "task_id": removed["task_id"],
                "depends_on_task_id": removed["depends_on_task_id"],
            },
            self.store.list_task_dependencies(self.engagement.engagement_id),
        )
        self.assertGreaterEqual(
            self.store.get_consumer_offset(
                str(offsets["consumer_name"]), self.engagement.engagement_id
            ),
            int(offsets["last_rowid"]),
        )
        self.assertIn(str(evidence["evidence_id"]), restored["missing_evidence"])
        self.assertNotEqual(
            restored["new_recovery_epoch"],
            old_epoch,
        )
        self.assertEqual(
            self.store.get_recovery_epoch(self.engagement.engagement_id),
            skipped["new_recovery_epoch"],
        )
        artifact.write_bytes(original)
        self.system["evidence"].read_verified(evidence["evidence_id"])

    def test_checkpoint_restore_from_fresh_process(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["recon"].run(self.engagement.engagement_id)
        checkpoint = CheckpointService(self.store).create(
            self.engagement.engagement_id
        )
        context = mp.get_context("spawn")
        results = context.Queue()
        process = context.Process(
            target=_process_restore_checkpoint,
            args=(
                str(self.store.database_path),
                checkpoint.checkpoint_id,
                results,
            ),
        )
        process.start()
        outcome = results.get(timeout=20)
        process.join(timeout=10)
        self.assertEqual(process.exitcode, 0)
        self.assertEqual(outcome[0], "ok")
        self.assertEqual(
            outcome[1]["checkpoint_id"], checkpoint.checkpoint_id
        )
        self.assertFalse(outcome[1]["replay_permitted"])

    def test_concurrent_checkpoint_restores_preserve_missing_record_reporting(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["recon"].run(self.engagement.engagement_id)
        task = self.system["agents"].queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="checkpoint-missing-fixture",
            task_input={"fixture": True},
        )
        checkpoint = CheckpointService(self.store).create(
            self.engagement.engagement_id
        )
        missing_task_id = str(task["task_id"])
        with self.store._connect() as connection:
            connection.execute(
                "DELETE FROM agent_tasks WHERE task_id = ?",
                (missing_task_id,),
            )
        context = mp.get_context("spawn")
        barrier = context.Barrier(2)
        results = context.Queue()
        processes = [
            context.Process(
                target=_process_restore_checkpoint,
                args=(
                    str(self.store.database_path),
                    checkpoint.checkpoint_id,
                    results,
                    barrier,
                ),
            )
            for _ in range(2)
        ]
        for process in processes:
            process.start()
        outcomes = [results.get(timeout=45) for _ in processes]
        for process in processes:
            process.join(timeout=45)
            self.assertEqual(process.exitcode, 0)
        self.assertEqual([item[0] for item in outcomes], ["ok", "ok"], outcomes)
        for _, result in outcomes:
            self.assertFalse(result["replay_permitted"])
        self.assertEqual(
            self.store.get_agent_task(missing_task_id),
            None,
        )
        self.assertTrue(
            any(
                item["type"] == "task" and item["id"] == missing_task_id
                for item in outcomes[0][1]["missing_records"]
                + outcomes[1][1]["missing_records"]
            )
        )
        self.system["evidence"].read_verified(
            str(self.store.list_evidence(self.engagement.engagement_id)[0]["evidence_id"])
        )

    def test_checkpoint_live_state_restore_is_safe_and_idempotent(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["recon"].run(self.engagement.engagement_id)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a"]},
        )
        hypothesis = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )[0]
        task = self.system["agents"].queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="restore-fixture",
            task_input={},
        )
        original_hypothesis = self.store.get_hypothesis(str(hypothesis["hypothesis_id"]))
        original_investigation = self.store.get_feature_investigation(
            str(investigation["investigation_id"])
        )
        service = CheckpointService(self.store)
        checkpoint = service.create(self.engagement.engagement_id)

        self.store.update_agent_task(str(task["task_id"]), state="FAILED", output={})
        self.store.update_hypothesis(
            str(hypothesis["hypothesis_id"]),
            conclusion="DISPROVEN",
            lifecycle="CONCLUDED",
            rationale="Synthetic mutation before restore.",
        )
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE feature_investigations SET state = 'CLOSED' "
                "WHERE investigation_id = ?",
                (investigation["investigation_id"],),
            )
        restored = service.restore_live_state(checkpoint.checkpoint_id)
        self.assertGreaterEqual(restored["restored_investigations"], 1)
        self.assertGreaterEqual(restored["restored_hypotheses"], 1)
        self.assertGreaterEqual(restored["skipped_tasks"], 1)
        self.assertEqual(
            self.store.get_feature_investigation(
                str(investigation["investigation_id"])
            )["state"],
            original_investigation["state"],
        )
        restored_hypothesis = self.store.get_hypothesis(
            str(hypothesis["hypothesis_id"])
        )
        self.assertEqual(
            restored_hypothesis["conclusion"], original_hypothesis["conclusion"]
        )
        self.assertEqual(
            restored_hypothesis["lifecycle"], original_hypothesis["lifecycle"]
        )
        self.assertEqual(
            self.store.get_agent_task(str(task["task_id"]))["state"], "BLOCKED"
        )
        second = service.restore_live_state(checkpoint.checkpoint_id)
        self.assertEqual(
            self.store.get_feature_investigation(
                str(investigation["investigation_id"])
            )["state"],
            original_investigation["state"],
        )
        self.assertTrue(second["replay_permitted"] is False)

    def test_local_broker_process_signed_permits_and_ipc_hardening(self) -> None:
        import stat

        from research_core.broker_client import BrokerClient, BrokerUnavailable, SignedPermit

        client = BrokerClient(self.store.database_path)
        client.start()
        try:
            permit = client.authorize(self._intent(), operation_id="broker-op-1")
            permit.verify(self._intent(), operation_id="broker-op-1")
            self.assertEqual(
                permit.payload["engagement_id"], self.engagement.engagement_id
            )
            self.assertEqual(
                permit.payload["fingerprint"],
                __import__(
                    "research_core.authority", fromlist=["operation_fingerprint"]
                ).operation_fingerprint(self._intent()),
            )
            self.assertTrue(client.socket_path.exists())
            self.assertTrue(stat.S_ISSOCK(client.socket_path.stat().st_mode))
            self.assertEqual(client.socket_path.stat().st_mode & 0o777, 0o600)

            with self.assertRaises(PermissionError):
                permit.verify(self._intent(), operation_id="broker-op-other")
            tampered = SignedPermit(
                payload={**permit.payload, "fingerprint": "tampered"},
                signature=permit.signature,
                public_key=permit.public_key,
            )
            with self.assertRaises(PermissionError):
                tampered.verify(self._intent(), operation_id="broker-op-1")

            with self.assertRaises(PermissionError):
                client.authorize(
                    self._intent(url="https://real-target.example/api"),
                    operation_id="broker-op-denied",
                )
            with self.assertRaises(PermissionError):
                client.authorize(
                    self._intent(
                        method="POST",
                        operation_class=OperationClass.STATE_CHANGING,
                    ),
                    operation_id="broker-op-approval",
                )
        finally:
            client.stop()
        with self.assertRaises(BrokerUnavailable):
            client.authorize(self._intent(), operation_id="broker-op-stopped")

        restarted = BrokerClient(self.store.database_path)
        restarted.start()
        try:
            restarted.authorize(self._intent(), operation_id="broker-op-restart")
        finally:
            restarted.stop()

    def test_evidence_key_rotation_and_encrypted_backup_restore(self) -> None:
        from research_core.evidence_backup import EvidenceBackup
        from research_core.evidence_crypto import (
            EncryptedEvidenceStore,
            EvidenceKeyManager,
        )

        result = self.system["execution"].execute(self._intent())
        original = self.system["evidence"].read_verified(result.evidence_id)
        rotation = self.system["evidence"].rotate_keys(self.engagement.engagement_id)
        self.assertGreaterEqual(rotation["rotated"], 1)
        self.assertEqual(rotation["target_version"], 2)
        self.assertEqual(
            self.system["evidence"].read_verified(result.evidence_id), original
        )
        record = self.store.get_evidence(result.evidence_id)
        artifact = self.root / "evidence" / str(record["artifact_path"])
        stored = artifact.read_bytes()
        self.assertEqual(stored[:8], b"ZETSENC2")
        self.assertEqual(int.from_bytes(stored[8:10], "big"), 2)
        key_path = self.root / "keys" / "evidence.key.v2"
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)

        backup = self.system["evidence_backup"].backup(
            self.engagement.engagement_id,
            self.root / "backup.zetsu",
            passphrase="integration-backup-passphrase",
        )
        self.assertEqual(backup["entries"], 1)
        corrupt = self.root / "backup-corrupt.zetsu"
        blob = bytearray((self.root / "backup.zetsu").read_bytes())
        blob[-1] ^= 0xFF
        corrupt.write_bytes(bytes(blob))
        with self.assertRaisesRegex(ValueError, "decryption"):
            self.system["evidence_backup"].restore(
                corrupt,
                passphrase="integration-backup-passphrase",
                target_engagement_id=self.engagement.engagement_id,
            )

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "restore-target",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", source_reference="fixture"
                    )
                ],
            )
            restored_store = EncryptedEvidenceStore(
                Path(directory) / "evidence",
                store,
                EvidenceKeyManager(Path(directory) / "keys"),
            )
            restored = EvidenceBackup(store, restored_store).restore(
                self.root / "backup.zetsu",
                passphrase="integration-backup-passphrase",
                target_engagement_id=engagement.engagement_id,
            )
            self.assertTrue(restored["integrity_verified"])
            self.assertEqual(restored["restored"], 1)
            self.assertEqual(
                restored_store.read_verified(restored["evidence_ids"][0]),
                original,
            )

    def test_retention_deletion_requires_marking_and_confirmation(self) -> None:
        result = self.system["execution"].execute(self._intent())
        lifecycle = self.system["evidence_lifecycle"]
        lifecycle.set_state(
            result.evidence_id,
            state="RETENTION_ELIGIBLE",
            rationale="Retention integration test.",
        )
        pending = lifecycle.enforce_retention(
            self.engagement.engagement_id, older_than_days=0
        )
        self.assertTrue(pending["requires_confirmation"])
        self.assertFalse(pending["deletion_performed"])
        self.assertIn(b"mock-access-control", self.system["evidence"].read_verified(result.evidence_id))

        enforced = lifecycle.enforce_retention(
            self.engagement.engagement_id, older_than_days=0, confirm=True
        )
        self.assertTrue(enforced["deletion_performed"])
        self.assertEqual(enforced["deleted_count"], 1)
        self.assertEqual(
            self.store.get_evidence_lifecycle(result.evidence_id)["state"],
            "DELETED",
        )
        with self.assertRaises(FileNotFoundError):
            self.system["evidence"].read_verified(result.evidence_id)

    def test_separate_processes_event_lease_and_crash_expiry(self) -> None:
        context = mp.get_context("spawn")
        self.store.publish_event(
            self.engagement.engagement_id,
            event_type="MP_LEASE_TEST",
            aggregate_type="engagement",
            aggregate_id=self.engagement.engagement_id,
            payload={"fixture": True},
        )
        started = context.Event()
        release = context.Event()
        results = context.Queue()
        first = context.Process(
            target=_process_event_dispatch,
            args=(
                str(self.store.database_path),
                self.engagement.engagement_id,
                "process-a",
                "mp-consumer",
                started,
                release,
                results,
            ),
        )
        second = context.Process(
            target=_process_event_dispatch,
            args=(
                str(self.store.database_path),
                self.engagement.engagement_id,
                "process-b",
                "mp-consumer",
                started,
                release,
                results,
            ),
        )
        first.start()
        self.assertTrue(started.wait(10))
        second.start()
        blocked = results.get(timeout=10)
        self.assertEqual(blocked[0], "process-b")
        self.assertFalse(blocked[1])
        self.assertEqual(blocked[2], 0)
        release.set()
        completed = results.get(timeout=10)
        self.assertEqual(completed[0], "process-a")
        self.assertTrue(completed[1])
        first.join(timeout=10)
        second.join(timeout=10)
        self.assertEqual(first.exitcode, 0)
        self.assertEqual(second.exitcode, 0)

        crash_started = context.Event()
        crashing = context.Process(
            target=_process_crashing_event_dispatch,
            args=(
                str(self.store.database_path),
                self.engagement.engagement_id,
                "crashing-process",
                "mp-crash-consumer",
                crash_started,
            ),
        )
        crashing.start()
        self.assertTrue(crash_started.wait(10))
        crashing.join(timeout=10)
        self.assertEqual(crashing.exitcode, 17)
        self.assertFalse(
            self.store.acquire_event_consumer_lease(
                "mp-crash-consumer",
                self.engagement.engagement_id,
                owner_id="new-owner",
                ttl_seconds=5,
            )
        )
        time.sleep(1.1)
        self.assertTrue(
            self.store.acquire_event_consumer_lease(
                "mp-crash-consumer",
                self.engagement.engagement_id,
                owner_id="new-owner",
                ttl_seconds=5,
            )
        )

    def test_separate_processes_task_claim_is_exclusive(self) -> None:
        context = mp.get_context("spawn")
        task = self.system["agents"].queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="mp-task",
            task_input={},
        )
        results = context.Queue()
        first = context.Process(
            target=_process_task_claim,
            args=(
                str(self.store.database_path),
                str(task["task_id"]),
                "task-process-a",
                results,
            ),
        )
        second = context.Process(
            target=_process_task_claim,
            args=(
                str(self.store.database_path),
                str(task["task_id"]),
                "task-process-b",
                results,
            ),
        )
        first.start()
        second.start()
        outcomes = [results.get(timeout=15), results.get(timeout=15)]
        first.join(timeout=10)
        second.join(timeout=10)
        completed = [item for item in outcomes if item[1] == "COMPLETED"]
        refused = [item for item in outcomes if item[1] != "COMPLETED"]
        self.assertEqual(len(completed), 1)
        self.assertEqual(len(refused), 1)

    def test_cross_instance_event_and_task_leases(self) -> None:
        import threading

        from research_core.agent_runtime import AgentRuntime
        from research_core.events import EventDispatcher

        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        first = EventDispatcher(
            self.store, owner_id="consumer-a", lease_ttl_seconds=30
        )
        second = EventDispatcher(
            self.store, owner_id="consumer-b", lease_ttl_seconds=30
        )
        started = threading.Event()
        release = threading.Event()

        def slow_handler(payload):
            started.set()
            release.wait(2)

        first.subscribe("RECON_COMPLETED", slow_handler)
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(
                first.dispatch,
                self.engagement.engagement_id,
                consumer_name="cross-process-consumer",
            )
            self.assertTrue(started.wait(2))
            blocked = second.dispatch(
                self.engagement.engagement_id,
                consumer_name="cross-process-consumer",
            )
            self.assertFalse(blocked.lease_acquired)
            self.assertEqual(blocked.handled, 0)
            self.assertEqual(blocked.stop_reason, "CONSUMER_LEASE_HELD")
            release.set()
            completed = running.result()
        self.assertTrue(completed.lease_acquired)
        self.assertGreater(completed.consumed, 0)

        self.assertTrue(
            self.store.acquire_event_consumer_lease(
                "expiring-consumer",
                self.engagement.engagement_id,
                owner_id="owner-a",
                ttl_seconds=0.1,
            )
        )
        time.sleep(0.15)
        self.assertTrue(
            self.store.acquire_event_consumer_lease(
                "expiring-consumer",
                self.engagement.engagement_id,
                owner_id="owner-b",
                ttl_seconds=5,
            )
        )

        manager = self.system["agents"]
        task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="lease-test",
            task_input={},
        )
        runtime_a = AgentRuntime(self.store, owner_id="task-a", lease_ttl_seconds=30)
        runtime_b = AgentRuntime(self.store, owner_id="task-b", lease_ttl_seconds=30)
        task_started = threading.Event()
        task_release = threading.Event()

        def handler(payload):
            task_started.set()
            task_release.wait(2)
            return {"done": True}

        runtime_a.register("lease-test", handler)
        runtime_b.register("lease-test", handler)
        with ThreadPoolExecutor(max_workers=1) as pool:
            running = pool.submit(runtime_a.run_task, str(task["task_id"]))
            self.assertTrue(task_started.wait(2))
            with self.assertRaisesRegex(ValueError, "leased"):
                runtime_b.run_task(str(task["task_id"]))
            task_release.set()
            completed_task = running.result()
        self.assertEqual(completed_task.state, "COMPLETED")

    def test_persistent_scheduler_rate_limits_survive_instances(self) -> None:
        from research_core.scheduler import ExecutionScheduler, ScheduledOperation

        first = ExecutionScheduler(
            self.system["execution"],
            max_operations=5,
            max_per_origin=5,
            max_per_window=2,
            window_seconds=60,
            persistent_rate_limit=True,
            scheduler_key="persistent-rate",
        )
        initial = first.run_queue(
            self.engagement.engagement_id,
            [ScheduledOperation(self._intent()) for _ in range(2)],
        )
        self.assertEqual(len(initial.executed), 2)

        second = ExecutionScheduler(
            self.system["execution"],
            max_operations=5,
            max_per_origin=5,
            max_per_window=2,
            window_seconds=60,
            persistent_rate_limit=True,
            scheduler_key="persistent-rate",
        )
        blocked = second.run_queue(
            self.engagement.engagement_id,
            [ScheduledOperation(self._intent())],
        )
        self.assertEqual(len(blocked.executed), 0)
        self.assertEqual(blocked.skipped, 1)
        self.assertIn("Time-window", blocked.stop_reason or "")

    def test_concurrent_approval_consumption_has_one_effect(self) -> None:
        intent = self._intent(
            method="POST",
            operation_class=OperationClass.STATE_CHANGING,
            url="https://app.example.test/api/accounts/1",
        )
        pending = self.system["execution"].execute(intent)
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )[0]["approval_id"]
        self.store.decide_approval(
            approval_id, approved=True, approver="local-researcher"
        )

        def run():
            return self.system["execution"].execute(
                intent, approval_id=approval_id
            ).status

        with ThreadPoolExecutor(max_workers=2) as pool:
            statuses = list(pool.map(lambda _: run(), range(2)))
        self.assertEqual(statuses.count(ExecutionStatus.COMPLETED), 1)
        self.assertEqual(
            statuses.count(ExecutionStatus.BLOCKED_BY_POLICY), 1
        )

    def test_concurrent_event_dispatch_does_not_duplicate_handling(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        dispatcher = self.system["events_dispatcher"]
        handled: list[str] = []
        import threading

        lock = threading.Lock()

        def handler(payload):
            time.sleep(0.02)
            with lock:
                handled.append("recon")

        dispatcher.subscribe("RECON_COMPLETED", handler)

        def dispatch():
            return dispatcher.dispatch(
                self.engagement.engagement_id, consumer_name="concurrent-events"
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            reports = list(pool.map(lambda _: dispatch(), range(2)))
        self.assertLessEqual(len(handled), 1)
        self.assertLessEqual(sum(report.handled for report in reports), 1)

    def test_expanded_fixtures_and_test_plan_depth(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature_names = {
            feature["name"]
            for feature in self.store.list_features(self.engagement.engagement_id)
        }
        for name in (
            "Search and pagination",
            "Checkout workflow",
            "GraphQL profile",
            "Notifications",
        ):
            self.assertIn(name, feature_names)
        feature = next(
            feature
            for feature in self.store.list_features(self.engagement.engagement_id)
            if feature["name"] == "GraphQL profile"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypotheses[0]["hypothesis_id"])
        )
        self.assertIn("Expected secure behavior", plan["objective"])
        self.assertIn("Baseline-first", plan["baseline"])
        self.assertIn("Preconditions", plan["evidence_requirements"])
        self.assertIn("independent verification", plan["success_criteria"])

    def test_report_reference_markdown_is_escaped(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        self.system["report_library"].add_reference(
            title="<script>alert(1)</script>",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            summary="Local adversarial reference.",
            lessons="<img src=x onerror=alert(1)>",
            source="local-untrusted-fixture",
            quality_score=0.9,
        )
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        report = self.system["reporting"].draft(str(finding["finding_id"]))
        body = str(report["body_markdown"])
        self.assertIn("Reference research", body)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertNotIn("<img src=x onerror=alert(1)>", body)
        self.assertIn("&lt;script&gt;", body)

    def test_report_library_local_ingestion_and_completeness(self) -> None:
        import json as json_module

        references = [
            {
                "title": "Local cross-tenant reference",
                "vulnerability_class": "BROKEN_ACCESS_CONTROL",
                "summary": "Compare tenant identifiers.",
                "lessons": "Show baseline and alternate context.",
                "source": "supplied-local-fixture",
                "quality_score": 0.8,
            }
        ]
        path = self.root / "references.json"
        path.write_text(json_module.dumps(references), encoding="utf-8")
        library = self.system["report_library"]
        first = library.import_references(path)
        self.assertEqual(first["imported"], 1)
        self.assertEqual(first["source"], "local-file")
        second = library.import_references(path)
        self.assertEqual(second["imported"], 0)
        self.assertEqual(second["skipped"], 1)
        results = library.search(
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            query="tenant baseline alternate",
        )
        self.assertTrue(results)
        complete = library.assess_completeness(
            "# Finding\n\n## Summary\n\n## Business impact\n\n## Reproduction\n\n"
            "## Evidence and provenance\n\n## Impact and limitations\n"
        )
        self.assertTrue(complete["complete"])
        self.assertEqual(complete["score"], 1.0)
        partial = library.assess_completeness("## Summary\n")
        self.assertFalse(partial["complete"])
        self.assertLess(partial["score"], 1.0)

    def test_hypothesis_quality_prioritization_is_persisted(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        quality = self.store.list_hypothesis_quality(self.engagement.engagement_id)
        self.assertGreaterEqual(len(quality), 1)
        self.assertEqual(
            len(quality),
            len(self.store.list_hypotheses(self.engagement.engagement_id)),
        )
        priorities = [float(item["priority_score"]) for item in quality]
        self.assertEqual(priorities, sorted(priorities, reverse=True))
        for item in quality:
            self.assertGreaterEqual(float(item["quality_score"]), 0.0)
            self.assertLessEqual(float(item["quality_score"]), 1.0)
            self.assertTrue(item["expected_secure_behavior"])
            self.assertTrue(item["preconditions"])
            self.assertIn(":", item["dedup_group"])

    def test_feature_review_requires_role_context_and_reports_checks(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        incomplete = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"assumptions": ["ownership assumption"]},
        )
        review = self.system["feature_reviewer"].review(
            str(incomplete["investigation_id"])
        )
        self.assertEqual(review["outcome"], "REQUIRES_FURTHER_INVESTIGATION")
        self.assertIn("role/account", review["rationale"])
        self.assertIn("Checks:", review["rationale"])

    def test_cli_durable_researcher_session_roundtrip(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        token = self.system["identity_authority"].issue(
            principal_id="cli-session-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        token_path = self.root / "session.token"
        token_path.write_text(token, encoding="utf-8")
        token_path.chmod(0o600)
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "session",
                    "start",
                    self.engagement.engagement_id,
                    "--token-file",
                    str(token_path),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        session_id = json.loads(stream.getvalue())["session_id"]
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "session",
                    "execute",
                    session_id,
                    "status",
                    "--dedup-key",
                    "cli-once",
                    "--token-file",
                    str(token_path),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        executed = json.loads(stream.getvalue())
        self.assertEqual(executed["status"], "COMPLETED")
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "session",
                    "resume",
                    session_id,
                    "--token-file",
                    str(token_path),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        resumed = json.loads(stream.getvalue())
        self.assertEqual(resumed["context"]["command_count"], 1)
        self.assertEqual(
            len([item for item in resumed["commands"] if item["status"] == "COMPLETED"]),
            1,
        )

    def test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry(self) -> None:
        from research_core.adaptive import AdaptiveInvestigationService
        from research_core.claim_integrity import validate_claim_scope
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        # A Test Plan requires a precise claim scope; the generic baseline
        # candidates are compound feature-wide claims. This test exercises
        # adaptive reassessment, not decomposition.
        hypothesis = next(
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Adaptive evidence fixture.",
        )
        self.store.complete_test_attempt(str(attempt["test_attempt_id"]), "INCONCLUSIVE")
        self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_ADAPTIVE_EVIDENCE",
            raw_bytes=b'{"fixture":"adaptive-evidence"}',
            metadata={"fixture": True},
        )
        adaptive = AdaptiveInvestigationService(self.store, self.system["hypothesis"])
        result = adaptive.reassess(self.engagement.engagement_id)
        action = next(
            item
            for item in result["actions"]
            if item["action_type"] == "REVISE_OR_REOPEN"
            and item["hypothesis_id"] == hypothesis["hypothesis_id"]
        )
        self.assertIn("unreferenced Evidence", action["rationale"])
        self.assertIn("evidence_ids", str(action["payload_json"]))
        expired = adaptive.expire_proposals(
            self.engagement.engagement_id, older_than_hours=0
        )
        self.assertGreaterEqual(expired["count"], 1)
        self.assertTrue(
            all(
                item["status"] == "EXPIRED"
                for item in self.store.list_adaptive_actions(
                    self.engagement.engagement_id
                )
                if item["action_id"] in expired["expired"]
            )
        )

    def test_loopback_browser_control_center_login_and_approval_action(self) -> None:
        import http.client
        import re
        import threading
        from urllib.parse import urlencode

        from research_core.web_ui import WebControlCenter

        pending = self.system["execution"].execute(
            self._intent(
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                url="https://app.example.test/api/accounts/1",
            )
        )
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )[0]["approval_id"]
        token = self.system["identity_authority"].issue(
            principal_id="browser-researcher",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        session = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=token
        )
        center = WebControlCenter(self.system, self.store)
        with self.assertRaises(ValueError):
            center.create_server(host="0.0.0.0", port=0)
        server = center.create_server(port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/api/state")
            response = connection.getresponse()
            self.assertEqual(response.status, 401)
            response.read()
            connection.close()

            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = urlencode(
                {
                    "session_id": session["session_id"],
                    "token": token,
                }
            )
            connection.request(
                "POST",
                "/login",
                body=body,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 303)
            set_cookie = response.getheader("Set-Cookie") or ""
            self.assertIn("HttpOnly", set_cookie)
            self.assertIn("SameSite=Strict", set_cookie)
            self.assertIn("Max-Age=", set_cookie)
            cookie = set_cookie.split(";", 1)[0]
            response.read()
            connection.close()

            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/", headers={"Cookie": cookie})
            response = connection.getresponse()
            html_body = response.read().decode()
            self.assertEqual(response.status, 200)
            # The footer no longer says "Mock-Only": real adapters exist and are
            # registered, so that claim would be false. What it must still say is that
            # nothing external runs without an explicit, permitted request.
            self.assertIn("Zetsu loopback research console", html_body)
            self.assertIn("LIVE_TRANSPORT_ENABLED = True", html_body)
            self.assertNotIn("ZETSENC", html_body)
            csrf_match = re.search(r'name="csrf" value="([^"]+)"', html_body)
            self.assertIsNotNone(csrf_match)
            csrf = csrf_match.group(1)
            connection.close()

            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = urlencode({"action": "approve", "approval_id": approval_id})
            connection.request(
                "POST",
                "/action",
                body=body,
                headers={
                    "Cookie": cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
            connection.close()

            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = urlencode(
                {"action": "approve", "approval_id": approval_id, "csrf": "wrong"}
            )
            connection.request(
                "POST",
                "/action",
                body=body,
                headers={
                    "Cookie": cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
            connection.close()

            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = urlencode(
                {
                    "action": "approve",
                    "approval_id": approval_id,
                    "csrf": csrf,
                }
            )
            connection.request(
                "POST",
                "/action",
                body=body,
                headers={
                    "Cookie": cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "http://evil.example.test",
                },
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
            connection.close()

            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            body = urlencode(
                {
                    "action": "approve",
                    "approval_id": approval_id,
                    "csrf": csrf,
                }
            )
            connection.request(
                "POST",
                "/action",
                body=body,
                headers={
                    "Cookie": cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 303)
            response.read()
            connection.close()
            self.assertEqual(
                self.store.get_approval(approval_id)["state"], "APPROVED"
            )
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/logout", headers={"Cookie": cookie})
            response = connection.getresponse()
            self.assertEqual(response.status, 303)
            response.read()
            connection.close()
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/api/state", headers={"Cookie": cookie})
            response = connection.getresponse()
            self.assertEqual(response.status, 401)
            response.read()
            connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_feature_review_gap_history_is_persisted_and_exposed(self) -> None:
        from research_core.entities import ReconDepth
        from research_core.web_ui import WebControlCenter

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"assumptions": ["ownership assumption"]},
        )
        first = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(first["review_version"], 1)
        self.assertEqual(len(first["review_history"]), 1)
        self.assertTrue(first["gaps"])
        second = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(second["review_version"], 2)
        self.assertEqual(len(second["review_history"]), 2)
        comparison = self.system["feature_reviewer"].compare_reviews(
            str(investigation["investigation_id"])
        )
        self.assertTrue(comparison["available"])
        self.assertEqual(comparison["from_version"], 1)
        self.assertEqual(comparison["to_version"], 2)
        self.assertIn("->", comparison["summary"])
        self.assertEqual(
            self.store.latest_feature_review_record(
                str(investigation["investigation_id"])
            )["version"],
            2,
        )
        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        detail = next(
            item
            for item in summary["investigation_details"]
            if item["investigation_id"] == investigation["investigation_id"]
        )
        self.assertEqual(detail["latest_review"]["version"], 2)
        self.assertEqual(len(detail["review_history"]), 2)
        self.assertTrue(detail["latest_review"]["checks"])
        page = WebControlCenter(self.system, self.store)._investigation_page(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
            "csrf-token",
        )
        self.assertIn("Feature Review checks", page)
        self.assertIn("Feature Review gaps", page)
        self.assertIn("Feature Review history", page)
        self.assertIn("role/account", page)
        self.assertIn("Contextual learning", page)

    def test_feature_review_comparison_tracks_gap_resolution(self) -> None:
        from research_core.entities import ReconDepth
        from research_core.web_ui import WebControlCenter

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        investigation_id = str(investigation["investigation_id"])
        self.store.append_feature_review_record(
            investigation_id,
            outcome="REQUIRES_FURTHER_INVESTIGATION",
            rationale="First review.",
            checks={"roles": False, "endpoints": True},
            gaps=["role context missing", "endpoint coverage thin"],
            evolution_proposals=[],
        )
        self.store.append_feature_review_record(
            investigation_id,
            outcome="READY_TO_CLOSE",
            rationale="Second review.",
            checks={"roles": True, "endpoints": True},
            gaps=["endpoint coverage thin", "assumption drift"],
            evolution_proposals=[],
        )
        comparison = self.system["feature_reviewer"].compare_reviews(
            investigation_id
        )
        self.assertTrue(comparison["available"])
        self.assertTrue(comparison["outcome_changed"])
        self.assertEqual(comparison["new_gaps"], ["assumption drift"])
        self.assertEqual(
            comparison["resolved_gaps"], ["role context missing"]
        )
        self.assertEqual(
            comparison["unchanged_gaps"], ["endpoint coverage thin"]
        )
        self.assertEqual(
            comparison["check_changes"],
            [{"check": "roles", "from": False, "to": True}],
        )
        page = WebControlCenter(self.system, self.store)._investigation_page(
            self.engagement.engagement_id, investigation_id, "csrf-token"
        )
        self.assertIn("Feature Review comparison", page)
        self.assertIn("New gaps", page)
        self.assertIn("Resolved gaps", page)
        self.assertIn("assumption drift", page)

    def test_contextual_learning_recommendation_uses_investigation_context(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main
        from research_core.entities import ReconDepth
        from research_core.web_ui import WebControlCenter

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "File attachments"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={
                "roles": ["account-a", "account-b"],
                "assumptions": ["Attachments are scoped to the owning tenant."],
                "endpoints": [
                    {
                        "path_template": "/api/files/{file_id}",
                        "methods": ["GET"],
                        "function_class": "FILE_ACCESS",
                    }
                ],
            },
        )
        hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        knowledge = self.system["learning"].record(
            layer="TARGET",
            title="File attachment tenant boundary",
            body=(
                "GET /api/files/{file_id} must reject cross-tenant account context. "
                "FILE_ACCESS authorization is the relevant boundary."
            ),
            provenance="contextual-learning-fixture",
            applicability="File attachment investigation.",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        contextual = self.system["learning_advisor"].contextual_recommend(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
        )
        self.assertIn("feature", contextual["context"]["sources"])
        self.assertIn("investigation", contextual["context"]["sources"])
        self.assertIn("File attachments", contextual["context"]["query"])
        self.assertIn("GET", contextual["context"]["query"])
        self.assertTrue(
            any(
                item["knowledge_id"] == knowledge["knowledge_id"]
                for item in contextual["recommendations"]
            )
        )
        hypothesis_context = self.system["learning_advisor"].contextual_recommend(
            self.engagement.engagement_id,
            hypothesis_id=str(hypotheses[0]["hypothesis_id"]),
        )
        self.assertEqual(
            hypothesis_context["context"]["hypothesis_id"],
            hypotheses[0]["hypothesis_id"],
        )
        self.assertIn("hypothesis", hypothesis_context["context"]["sources"])
        self.assertIn("claim", str(hypotheses[0]).lower())
        impact = self.system["learning_advisor"].feedback_impact(
            str(knowledge["knowledge_id"]), decision="REJECTED"
        )
        self.assertEqual(impact["decision"], "REJECTED")
        self.assertLess(
            impact["projected_calibrated"], impact["current_calibrated"]
        )
        recorded = self.system["learning_advisor"].record_feedback(
            self.engagement.engagement_id,
            knowledge_id=str(knowledge["knowledge_id"]),
            decision="ACCEPTED",
            reason="Contextual fixture feedback.",
            investigation_id=str(investigation["investigation_id"]),
        )
        self.assertEqual(
            recorded["investigation_id"], investigation["investigation_id"]
        )
        self.assertIn("File attachments", str(recorded["context_query"]))
        explained = self.system["learning_advisor"].explain(
            str(knowledge["knowledge_id"])
        )
        self.assertEqual(explained["accepted_feedback"], 1)
        self.assertEqual(
            explained["feedback"][0]["investigation_id"],
            investigation["investigation_id"],
        )
        page = WebControlCenter(self.system, self.store)._learning_page(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
            "",
            "csrf-token",
        )
        self.assertIn("Contextual learning recommendations", page)
        self.assertIn("Context sources", page)
        self.assertIn("File attachment tenant boundary", page)
        self.assertIn("Impact preview", page)
        self.assertIn('name="investigation_id"', page)
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "knowledge",
                    "recommend",
                    self.engagement.engagement_id,
                    "--investigation",
                    str(investigation["investigation_id"]),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        cli_result = json.loads(stream.getvalue())
        self.assertIn("context", cli_result)
        self.assertIn("investigation", cli_result["context"]["sources"])

    def test_browser_report_readiness_comparison_and_learning_explanation(self) -> None:
        from research_core.web_ui import WebControlCenter

        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        report = self.store.list_reports(self.engagement.engagement_id)[0]
        report_id = str(report["report_id"])
        status = self.system["reporting"].status(report_id)
        self.assertTrue(status["readiness"]["ready"])
        self.assertTrue(status["readiness"]["explanations"]["verified"])
        self.assertTrue(status["profile_validation"]["complete"])
        initial_body = str(report["body_markdown"])
        revised = self.system["reporting"].revise(
            report_id,
            body_markdown=initial_body.replace(
                "I observed", "I confirmed in the deterministic fixture"
            ),
            reason="Clarified observed behavior.",
            profile="detailed",
        )
        self.assertEqual(revised["profile"], "detailed")
        comparison = self.system["reporting"].compare(report_id)
        self.assertEqual(comparison["from_version"], 1)
        self.assertEqual(comparison["to_version"], 2)
        self.assertTrue(comparison["changed_sections"])
        self.assertIn("similarity", comparison["stats"])
        self.assertGreater(comparison["stats"]["words_added"], 0)
        self.assertTrue(
            any(
                item["word_delta"] != 0
                for item in comparison["sections"]
                if item["change"] == "CHANGED"
            )
        )
        changed_section = next(
            item for item in comparison["sections"] if item["change"] == "CHANGED"
        )
        self.assertTrue(
            any(
                segment["op"] in {"INSERT", "DELETE"}
                for segment in changed_section["word_segments"]
            )
        )
        proposed_body = initial_body.replace(
            "I observed", "Preflight confirms"
        )
        preflight = self.system["reporting"].preflight(
            report_id,
            body_markdown=proposed_body,
            profile="detailed",
        )
        self.assertTrue(preflight["valid"])
        self.assertFalse(preflight["persisted"])
        self.assertGreater(preflight["comparison"]["stats"]["words_added"], 0)
        self.assertEqual(
            len(self.system["reporting"].revisions(report_id)), 2
        )
        invalid_preflight = self.system["reporting"].preflight(
            report_id,
            body_markdown="# Too short\n",
            profile="detailed",
        )
        self.assertFalse(invalid_preflight["valid"])
        self.assertIn("summary", invalid_preflight["profile_validation"]["missing"])
        with self.assertRaises(PermissionError):
            self.system["reporting"].revise(
                report_id,
                body_markdown="# Too short\n",
                reason="Invalid profile.",
                profile="detailed",
            )
        knowledge = self.system["learning"].record(
            layer="TARGET",
            title="Tenant authorization evidence",
            body="Cross-tenant access-control observations from the local fixture.",
            provenance="mock-integration-fixture",
            applicability="This Engagement only.",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        token = self.system["identity_authority"].issue(
            principal_id="browser-report-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        session = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=token
        )
        center = WebControlCenter(self.system, self.store)
        center._dispatch(
            self.engagement.engagement_id,
            str(session["session_id"]),
            token,
            {
                "action": "feedback",
                "knowledge_id": knowledge["knowledge_id"],
                "decision": "ACCEPTED",
                "reason": "Relevant to the tenant boundary.",
            },
        )
        explanation = self.system["learning_advisor"].explain(
            str(knowledge["knowledge_id"])
        )
        self.assertEqual(explanation["accepted_feedback"], 1)
        self.assertIn("browser-report-researcher", explanation["feedback_history"][0]["reason"])
        self.assertIn("freshness", explanation["reason"])
        page = center._report_page(
            self.engagement.engagement_id, report_id, "1", "2", "csrf-token"
        )
        self.assertIn("Readiness checks", page)
        self.assertIn("Revision comparison", page)
        self.assertIn("Clarified observed behavior.", page)
        self.assertIn("Preflight or revise report", page)
        preflight_page = center._report_page(
            self.engagement.engagement_id,
            report_id,
            "",
            "",
            "csrf-token",
            preflight=preflight,
        )
        self.assertIn("Preflight result", preflight_page)
        self.assertIn("persisted: False", preflight_page)
        self.assertIn('class="word-diff"', preflight_page)
        self.assertIn("<ins>", preflight_page)
        self.assertIn("<del>", preflight_page)
        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item.get("calibrated_confidence") is not None
                for item in summary["knowledge_details"]
            )
        )
        rendered = center._render(summary, str(session["session_id"]), "csrf-token")
        self.assertIn("Provenance and feedback history", rendered)
        self.assertIn("Learning recommendations", rendered)
        self.assertIn("Investigation tree", rendered)
        self.assertIn("Finding report readiness", rendered)
        self.assertNotIn("ZETSENC", rendered)
        if self.store.get_report(report_id)["lifecycle"] == "DRAFT":
            self.store.set_report_lifecycle(report_id, "READY")
        self.store.set_report_lifecycle(report_id, "SUBMITTED")
        immutable_page = center._report_page(
            self.engagement.engagement_id, report_id, "", "", "csrf-token"
        )
        self.assertIn("Submitted reports are immutable", immutable_page)
        with self.assertRaises(ValueError):
            center._dispatch(
                self.engagement.engagement_id,
                str(session["session_id"]),
                token,
                {
                    "action": "revise-report",
                    "report_id": report_id,
                    "body": initial_body,
                    "reason": "Submitted mutation attempt.",
                    "profile": "default",
                },
            )

    def test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation(self) -> None:
        import http.client
        import re
        import threading
        from urllib.parse import urlencode

        from research_core.entities import ReconDepth
        from research_core.web_ui import WebControlCenter

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "File attachments"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        first, second = hypotheses[0], hypotheses[1]
        suggestion = self.system["hypothesis_evolution"].merge_suggestion(
            [str(first["hypothesis_id"]), str(second["hypothesis_id"])]
        )
        self.assertTrue(suggestion["eligible"])
        self.assertIn("semantic_components", suggestion)
        self.assertIn("evidence_independence", suggestion)
        new_evidence, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_BROWSER_MERGE_EVIDENCE",
            raw_bytes=b'{"fixture":"browser-merge"}',
            metadata={"fixture": True},
        )
        action = self.store.create_adaptive_action(
            self.engagement.engagement_id,
            action_type="MERGE_PROPOSAL",
            reference_id="browser-merge-fixture",
            hypothesis_id=str(first["hypothesis_id"]),
            rationale="Browser merge fixture with new Evidence.",
            payload={
                "hypothesis_ids": [
                    first["hypothesis_id"],
                    second["hypothesis_id"],
                ],
                "evidence_ids": [new_evidence],
            },
        )
        token = self.system["identity_authority"].issue(
            principal_id="browser-merge-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        session = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=token
        )
        center = WebControlCenter(self.system, self.store)
        investigation_page = center._investigation_page(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
            "csrf-token",
        )
        self.assertIn("Feature model", investigation_page)
        self.assertIn("Hypotheses", investigation_page)
        server = center.create_server(port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request(
                "POST",
                "/login",
                body=urlencode(
                    {"session_id": session["session_id"], "token": token}
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            self.assertEqual(response.status, 303)
            cookie = response.getheader("Set-Cookie").split(";", 1)[0]
            response.read()
            connection.close()
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request("GET", "/", headers={"Cookie": cookie})
            response = connection.getresponse()
            page = response.read().decode()
            self.assertEqual(response.status, 200)
            csrf = re.search(r'name="csrf" value="([^"]+)"', page).group(1)
            connection.close()
            merge_body = urlencode(
                {
                    "action": "merge-action",
                    "action_id": action["action_id"],
                    "merge_title": "Browser merged hypothesis",
                    "merge_claim": "Merged browser claim preserving both boundaries.",
                    "merge_confidence": "MEDIUM",
                    "rationale": "Browser-driven merge.",
                    "csrf": csrf,
                }
            )
            for _ in range(2):
                connection = http.client.HTTPConnection(
                    "127.0.0.1", port, timeout=5
                )
                connection.request(
                    "POST",
                    "/action",
                    body=merge_body,
                    headers={
                        "Cookie": cookie,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )
                response = connection.getresponse()
                self.assertEqual(response.status, 303)
                response.read()
                connection.close()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)
        merged = [
            item
            for item in self.store.list_hypotheses(self.engagement.engagement_id)
            if item["title"] == "Browser merged hypothesis"
        ]
        self.assertEqual(len(merged), 1)

        split_form = {
            "action": "split-action",
            "action_id": action["action_id"],
            "child1_title": "Interrupted child one",
            "child1_claim": "One claim.",
            "child2_title": "Interrupted child two",
            "child2_claim": "Two claim.",
            "rationale": "Interrupted browser fixture.",
        }
        split_evidence = json.loads(
            str(self.store.get_hypothesis(str(first["hypothesis_id"]))["evidence_ids_json"])
        ) + [new_evidence]
        split_form["action"] = "split-action"
        split_action = self.store.create_adaptive_action(
            self.engagement.engagement_id,
            action_type="SPLIT_PROPOSAL",
            reference_id="browser-interrupted-split",
            hypothesis_id=str(first["hypothesis_id"]),
            rationale="Interrupted split fixture.",
            payload={"evidence_ids": split_evidence},
        )
        split_form["action_id"] = split_action["action_id"]
        fingerprint = self.system["evidence_hypothesis"]._fingerprint(
            "SPLIT",
            str(first["hypothesis_id"]),
            sorted(split_evidence),
            [
                {
                    "title": split_form["child1_title"],
                    "claim": split_form["child1_claim"],
                },
                {
                    "title": split_form["child2_title"],
                    "claim": split_form["child2_claim"],
                },
            ],
        )
        receipt = self.store.claim_hypothesis_operation(
            self.engagement.engagement_id,
            hypothesis_id=str(first["hypothesis_id"]),
            operation_type="SPLIT",
            fingerprint=fingerprint,
        )
        self.assertEqual(receipt["status"], "RUNNING")
        with self.assertRaises(ValueError):
            center._dispatch(
                self.engagement.engagement_id,
                str(session["session_id"]),
                token,
                split_form,
            )
        interrupted = next(
            item
            for item in self.store.list_hypothesis_operation_receipts(
                self.engagement.engagement_id
            )
            if item["receipt_id"] == receipt["receipt_id"]
        )
        self.assertEqual(interrupted["status"], "INTERRUPTED")

        other = self.store.create_engagement(
            "other-engagement",
            [
                ScopeRule.from_origin(
                    "https://other.example.test",
                    path_prefix="/",
                    source_reference="deterministic fixture",
                )
            ],
        )
        other_finding = self.store.create_finding(
            other.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Other engagement finding",
            vulnerability_class="IDOR",
            impact="Other engagement fixture.",
        )
        other_report = self.store.create_report(
            other.engagement_id,
            finding_id=str(other_finding["finding_id"]),
            title="Other engagement report",
            body_markdown="## Summary\n\nOther.\n",
        )
        with self.assertRaises(PermissionError):
            center._report_page(
                self.engagement.engagement_id,
                str(other_report["report_id"]),
                "",
                "",
                "csrf",
            )
        with self.assertRaises(PermissionError):
            center._dispatch(
                self.engagement.engagement_id,
                str(session["session_id"]),
                token,
                {
                    "action": "revise-report",
                    "report_id": other_report["report_id"],
                    "body": "## Summary\n\nChanged.\n",
                    "reason": "Cross-Engagement attempt.",
                    "profile": "default",
                },
            )
        other_action = self.store.create_adaptive_action(
            other.engagement_id,
            action_type="MERGE_PROPOSAL",
            reference_id="other-merge",
            hypothesis_id=None,
            rationale="Other engagement action.",
            payload={"hypothesis_ids": []},
        )
        with self.assertRaises(KeyError):
            center._dispatch(
                self.engagement.engagement_id,
                str(session["session_id"]),
                token,
                {"action": "merge-action", "action_id": other_action["action_id"]},
            )

    def test_browser_security_session_lifecycle_and_concurrent_actions(self) -> None:
        import http.client
        import re
        import threading
        from urllib.parse import urlencode

        from research_core.web_ui import WebControlCenter

        pending = self.system["execution"].execute(
            self._intent(
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                url="https://app.example.test/api/accounts/1",
            )
        )
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )[0]["approval_id"]
        token = self.system["identity_authority"].issue(
            principal_id="browser-security-researcher",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        session = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=token
        )
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Browser preflight finding",
            vulnerability_class="IDOR",
            impact="Preflight fixture.",
        )
        report = self.store.create_report(
            self.engagement.engagement_id,
            finding_id=str(finding["finding_id"]),
            title="Browser preflight report",
            body_markdown="## Summary\n\nOriginal.\n\n## Impact\n\nNo change.\n",
        )
        center = WebControlCenter(self.system, self.store)
        server = center.create_server(port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]

        def request(method, path, body=None, headers=None):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            payload = response.read().decode()
            result = (response.status, dict(response.getheaders()), payload)
            connection.close()
            return result

        def login():
            response = request(
                "POST",
                "/login",
                body=urlencode(
                    {
                        "session_id": session["session_id"],
                        "token": token,
                    }
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            return response

        try:
            status, _, _ = request(
                "GET",
                "/",
                headers={"Host": "evil.example.test"},
            )
            self.assertEqual(status, 403)
            first_login = login()
            self.assertEqual(first_login[0], 303)
            first_cookie = first_login[1]["Set-Cookie"].split(";", 1)[0]
            second_login = login()
            self.assertEqual(second_login[0], 303)
            second_cookie = second_login[1]["Set-Cookie"].split(";", 1)[0]
            self.assertEqual(
                request("GET", "/api/state", headers={"Cookie": first_cookie})[0],
                401,
            )
            other_principal_token = self.system["identity_authority"].issue(
                principal_id="other-browser-principal",
                role="APPROVER",
                engagement_id=self.engagement.engagement_id,
            )
            cross_principal_login = request(
                "POST",
                "/login",
                body=urlencode(
                    {
                        "session_id": session["session_id"],
                        "token": other_principal_token,
                    }
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            self.assertEqual(cross_principal_login[0], 403)
            page = request("GET", "/", headers={"Cookie": second_cookie})
            self.assertEqual(page[0], 200)
            self.assertNotIn(token, page[2])
            self.assertIn("frame-ancestors 'none'", page[1].get("Content-Security-Policy", ""))
            csrf = re.search(r'name="csrf" value="([^"]+)"', page[2]).group(1)
            self.assertIn("Learning knowledge", page[2])
            self.assertIn("Proposal detail", page[2])
            preflight_response = request(
                "POST",
                "/action",
                body=urlencode(
                    {
                        "action": "preflight-report",
                        "report_id": report["report_id"],
                        "profile": "default",
                        "body": "## Summary\n\nProposed.\n\n## Impact\n\nNo change.\n",
                        "csrf": csrf,
                    }
                ),
                headers={
                    "Cookie": second_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            self.assertEqual(preflight_response[0], 200)
            self.assertIn("Preflight result", preflight_response[2])
            self.assertEqual(
                len(self.system["reporting"].revisions(str(report["report_id"]))), 1
            )

            stale_cookie = "stale-browser-session"
            center.sessions[stale_cookie] = {
                "session_id": session["session_id"],
                "token": token,
                "csrf": "unused",
                "issued": 0,
            }
            self.assertEqual(
                request(
                    "GET",
                    "/api/state",
                    headers={"Cookie": "zetsu_browser=" + stale_cookie},
                )[0],
                401,
            )

            second_page = request("GET", "/", headers={"Cookie": second_cookie})
            csrf = re.search(
                r'name="csrf" value="([^"]+)"', second_page[2]
            ).group(1)
            approve_body = urlencode(
                {"action": "approve", "approval_id": approval_id, "csrf": csrf}
            )

            def approve():
                return request(
                    "POST",
                    "/action",
                    body=approve_body,
                    headers={
                        "Cookie": second_cookie,
                        "Content-Type": "application/x-www-form-urlencoded",
                    },
                )[0]

            with ThreadPoolExecutor(max_workers=2) as pool:
                statuses = list(pool.map(lambda _: approve(), range(2)))
            self.assertIn(303, statuses)
            self.assertIn(400, statuses)
            self.assertEqual(
                self.store.get_approval(approval_id)["state"], "APPROVED"
            )

            logout = request("GET", "/logout", headers={"Cookie": second_cookie})
            self.assertEqual(logout[0], 303)
            self.assertEqual(
                request("GET", "/api/state", headers={"Cookie": second_cookie})[0],
                401,
            )
            fresh_login = login()
            fresh_cookie = fresh_login[1]["Set-Cookie"].split(";", 1)[0]
            fresh_page = request("GET", "/", headers={"Cookie": fresh_cookie})
            fresh_csrf = re.search(
                r'name="csrf" value="([^"]+)"', fresh_page[2]
            ).group(1)
            close = request(
                "POST",
                "/action",
                body=urlencode(
                    {"action": "close-session", "csrf": fresh_csrf}
                ),
                headers={
                    "Cookie": fresh_cookie,
                    "Content-Type": "application/x-www-form-urlencoded",
                },
            )
            self.assertEqual(close[0], 303)
            self.assertEqual(
                self.store.get_researcher_session(str(session["session_id"]))["state"],
                "CLOSED",
            )
            self.assertEqual(
                request("GET", "/api/state", headers={"Cookie": fresh_cookie})[0],
                401,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_browser_split_action_uses_evidence_gated_service(self) -> None:
        from research_core.entities import ReconDepth
        from research_core.web_ui import WebControlCenter

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "File attachments"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypothesis = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )[0]
        extra, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_BROWSER_SPLIT_EVIDENCE",
            raw_bytes=b'{"fixture":"browser-split"}',
            metadata={"fixture": True},
        )
        split_action = self.store.create_adaptive_action(
            self.engagement.engagement_id,
            action_type="SPLIT_PROPOSAL",
            reference_id="browser-split-fixture",
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            rationale="Browser split fixture with new Evidence.",
            payload={"evidence_ids": [extra]},
        )
        token = self.system["identity_authority"].issue(
            principal_id="browser-split-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        session = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=token
        )
        center = WebControlCenter(self.system, self.store)
        center._dispatch(
            self.engagement.engagement_id,
            str(session["session_id"]),
            token,
            {
                "action": "split-action",
                "action_id": split_action["action_id"],
                "child1_title": "Browser child one",
                "child1_claim": "Browser child one claim.",
                "child2_title": "Browser child two",
                "child2_claim": "Browser child two claim.",
                "rationale": "Browser-driven split.",
            },
        )
        children = [
            item
            for item in self.store.list_hypotheses(self.engagement.engagement_id)
            if item["title"].startswith("Browser child")
        ]
        self.assertEqual(len(children), 2)

    def test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "File attachments"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        advisor = self.system["hypothesis_evolution"]
        split = advisor.split_suggestions(str(hypotheses[0]["hypothesis_id"]))
        self.assertTrue(split["eligible"])
        self.assertGreaterEqual(len(split["children"]), 2)
        for child in split["children"]:
            self.assertTrue(child["claim"])
            self.assertTrue(child["evidence_ids"])
            self.assertTrue(child["preconditions"])
            self.assertTrue(child["lineage_expected"].startswith("SPLIT_FROM:"))
            self.assertIn("evidence_mapping", child)
            self.assertIn("defensible", child)
            self.assertIn("evidence_support", child)
        self.assertTrue(split["review_note"])
        self.assertIn("quality_flags", split)
        merge = advisor.merge_suggestion(
            [str(hypotheses[0]["hypothesis_id"]), str(hypotheses[1]["hypothesis_id"])]
        )
        self.assertTrue(merge["eligible"])
        self.assertGreaterEqual(merge["semantic_compatibility"], 0.0)
        self.assertTrue(merge["shared_evidence_ids"])
        self.assertIn("MERGED_INTO", merge["lineage_expected"])
        self.assertTrue(merge["merged_claim_suggestion"])
        self.assertIn("claim_token_overlap", merge["semantic_components"])
        self.assertIn("scope_overlap", merge["semantic_components"])
        self.assertIn("basis_overlap", merge["semantic_components"])
        self.assertIn("evidence_independence", merge)
        self.assertIn("preserved_assumptions", merge)
        self.assertTrue(merge["lineage_changes"])
        self.assertGreaterEqual(merge["quality_score"], 0.0)
        self.system["evidence_hypothesis"].propose_actions(
            self.engagement.engagement_id
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertTrue(review["evolution_proposals"])
        self.assertTrue(
            any(
                item["action_type"] in {"SPLIT_PROPOSAL", "MERGE_PROPOSAL"}
                for item in review["evolution_proposals"]
            )
        )
        unrelated_evidence, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_UNRELATED_EVOLUTION_EVIDENCE",
            raw_bytes=b'{"fixture":"unrelated-evolution"}',
            metadata={"fixture": True},
        )
        unrelated = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Unrelated cache poisoning hypothesis",
            claim="A shared cache may retain authenticated responses.",
            mode="HYPOTHESIS",
            confidence="LOW",
            evidence_ids=[unrelated_evidence],
            rationale="Unrelated merge fixture.",
        )
        rejected = advisor.merge_suggestion(
            [str(hypotheses[0]["hypothesis_id"]), str(unrelated["hypothesis_id"])]
        )
        self.assertFalse(rejected["eligible"])
        self.assertTrue(rejected["contradictions"])
        self.assertTrue(
            any("shared Evidence" in item for item in rejected["contradictions"])
        )

    def test_evidence_threshold_proposals_for_split_and_merge(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        first, second = hypotheses[0], hypotheses[1]
        evidence = []
        for index in range(2):
            evidence_id, _ = self.system["evidence"].save(
                engagement_id=self.engagement.engagement_id,
                evidence_type="LOCAL_THRESHOLD_EVIDENCE",
                raw_bytes=f'{{"fixture":"threshold-{index}"}}'.encode(),
                metadata={"fixture": True},
            )
            evidence.append(evidence_id)
        self.store.update_hypothesis(
            str(first["hypothesis_id"]),
            claim="Broad claim across account and tenant boundaries.",
            evidence_ids=evidence,
            rationale="Threshold proposal fixture.",
        )
        self.store.update_hypothesis(
            str(second["hypothesis_id"]),
            claim="Second claim sharing threshold Evidence.",
            evidence_ids=evidence,
            rationale="Threshold proposal fixture.",
        )
        result = self.system["evidence_hypothesis"].propose_actions(
            self.engagement.engagement_id
        )
        action_types = {item["action_type"] for item in result["actions"]}
        self.assertIn("SPLIT_PROPOSAL", action_types)
        self.assertIn("MERGE_PROPOSAL", action_types)
        split_action = next(
            item
            for item in result["actions"]
            if item["action_type"] == "SPLIT_PROPOSAL"
            and item["hypothesis_id"] == first["hypothesis_id"]
        )
        self.assertIn(evidence[0], str(split_action["payload_json"]))
        merge_action = next(
            item for item in result["actions"] if item["action_type"] == "MERGE_PROPOSAL"
        )
        self.assertIn("hypothesis_ids", str(merge_action["payload_json"]))

    def test_learning_policy_controls_freshness_thresholds(self) -> None:
        from datetime import datetime, timedelta, timezone

        from research_core.learning import LearningAdvisor, LearningPolicy, LearningSystem
        from research_core.learning import ReportOutcomeIntelligence

        item = self.system["learning"].record(
            layer="TARGET",
            title="Old tenant observation",
            body="Tenant authorization observation for policy testing.",
            provenance="test:policy",
            applicability="Engagement only",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        old = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE knowledge_items SET created_at = ? WHERE knowledge_id = ?",
                (old, item["knowledge_id"]),
            )
        advisor = LearningAdvisor(
            self.store,
            LearningSystem(self.store),
            ReportOutcomeIntelligence(self.store, LearningSystem(self.store)),
            policy=LearningPolicy(fresh_days=1, stale_days=5),
        )
        report = advisor.recommend(
            self.engagement.engagement_id, "tenant authorization observation"
        )
        recommendation = next(
            entry
            for entry in report["recommendations"]
            if entry["knowledge_id"] == item["knowledge_id"]
        )
        self.assertEqual(recommendation["freshness"], "HISTORICAL")

    def test_evidence_gated_hypothesis_revision_split_and_merge(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        parent = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )[0]
        ev1, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_REVISION_EVIDENCE",
            raw_bytes=b'{"fixture":"revision-one"}',
            metadata={"fixture": True},
        )
        ev2, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_SPLIT_EVIDENCE",
            raw_bytes=b'{"fixture":"revision-two"}',
            metadata={"fixture": True},
        )
        service = self.system["evidence_hypothesis"]
        token = self.system["identity_authority"].issue(
            principal_id="evidence-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        blocked = service.evaluate(
            str(parent["hypothesis_id"]), evidence_ids=[]
        )
        self.assertFalse(blocked["eligible"])
        revised = service.apply_revision(
            str(parent["hypothesis_id"]),
            token=token,
            evidence_ids=[ev1],
            claim="Narrowed claim supported by new local Evidence.",
            confidence="MEDIUM",
            rationale="New local Evidence narrowed the claim.",
        )
        self.assertGreaterEqual(revised["version"], 2)
        duplicate = service.apply_revision(
            str(parent["hypothesis_id"]),
            token=token,
            evidence_ids=[ev1],
            claim="Narrowed claim supported by new local Evidence.",
            confidence="MEDIUM",
            rationale="New local Evidence narrowed the claim.",
        )
        self.assertTrue(duplicate["duplicate"])
        receipts = self.store.list_hypothesis_operation_receipts(
            self.engagement.engagement_id
        )
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["status"], "COMPLETED")
        split = service.apply_split(
            str(parent["hypothesis_id"]),
            token=token,
            evidence_ids=[ev2],
            children=[
                {"title": "Gated child one", "claim": "Child one claim."},
                {"title": "Gated child two", "claim": "Child two claim."},
            ],
            rationale="Evidence justifies splitting the broad claim.",
        )
        self.assertEqual(len(split["children"]), 2)
        merged = service.apply_merge(
            [str(item["hypothesis_id"]) for item in split["children"]],
            token=token,
            evidence_ids=[ev2],
            title="Merged gated hypothesis",
            claim="Merged claim with preserved provenance.",
            confidence="MEDIUM",
            rationale="Shared Evidence and investigation basis justify the merge.",
        )
        self.assertIn("hypothesis_id", merged)
        with self.assertRaises(ValueError):
            service.apply_revision(
                str(split["children"][0]["hypothesis_id"]),
                token=token,
                evidence_ids=[],
                claim="Unsupported revision.",
                confidence="HIGH",
                rationale="No new Evidence.",
            )

    def test_evidence_hypothesis_authorization_freshness_and_supported_gate(self) -> None:
        from datetime import datetime, timedelta, timezone

        from research_core.claim_integrity import validate_claim_scope
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        # A Test Plan requires a precise claim scope; the generic baseline
        # candidates are compound feature-wide claims. This test exercises the
        # Evidence/Hypothesis revision gates, not decomposition.
        hypothesis = next(
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        service = self.system["evidence_hypothesis"]
        fresh, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_GATE_EVIDENCE",
            raw_bytes=b'{"fixture":"gate-one"}',
            metadata={"fixture": True},
        )
        wrong_role = self.system["identity_authority"].issue(
            principal_id="agent", role="AGENT"
        )
        with self.assertRaisesRegex(Exception, "privileges"):
            service.apply_revision(
                str(hypothesis["hypothesis_id"]),
                token=wrong_role,
                evidence_ids=[fresh],
                claim="Unauthorized revision.",
                confidence="LOW",
                rationale="Must be rejected.",
            )
        service.max_evidence_age_days = -1
        stale_eval = service.evaluate(
            str(hypothesis["hypothesis_id"]), evidence_ids=[fresh]
        )
        self.assertFalse(stale_eval["eligible"])
        self.assertFalse(stale_eval["checks"]["evidence_fresh"])
        service.max_evidence_age_days = 30
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Supported gate fixture.",
        )
        self.store.complete_test_attempt(str(attempt["test_attempt_id"]), "SUPPORTED")
        token = self.system["identity_authority"].issue(
            principal_id="gate-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        with self.assertRaises(ValueError):
            service.apply_revision(
                str(hypothesis["hypothesis_id"]),
                token=token,
                evidence_ids=[fresh],
                claim="Revision after supported finding.",
                confidence="HIGH",
                rationale="Supported findings must block mutation.",
            )

    def test_hypothesis_conclusion_integrity_scenarios(self) -> None:
        from research_core.claim_integrity import access_control_claim_scope
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/accounts/{account_id}",
            method="GET",
            resource_id="1",
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
        )
        counter = {"value": 0}

        def make_hypothesis(claim: str, claim_scope=scope) -> dict:
            counter["value"] += 1
            return self.store.create_hypothesis(
                self.engagement.engagement_id,
                investigation_id=str(investigation["investigation_id"]),
                title=f"Conclusion fixture {counter['value']}",
                claim=claim,
                mode="LOGIC",
                confidence="MEDIUM",
                evidence_ids=[str(feature["evidence_id"])],
                rationale="Conclusion integrity fixture.",
                claim_scope=claim_scope,
            )

        def make_attempt(hypothesis: dict) -> dict:
            # This fixture deliberately exercises conclusion integrity, not plan
            # construction. Some cases below carry an imprecise scope (a
            # text-only claim), which ``HypothesisEngine.create_test_plan`` now
            # correctly refuses. Use the lower-level store API so the fixture can
            # still create the plan/attempt state it needs to test.
            claim_scope = json.loads(
                str(hypothesis.get("claim_scope_json") or "{}")
            )
            plan = self.store.create_test_plan(
                self.engagement.engagement_id,
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                objective=f"Conclusion integrity fixture: {hypothesis['title']}",
                baseline="Baseline exchange.",
                variations=["alternate-account exchange"],
                success_criteria="Observed condition matches the claim scope.",
                failure_criteria="Observed condition contradicts the claim scope.",
                evidence_requirements="Baseline and alternate-account Evidence.",
                coverage={
                    "vulnerability_class": claim_scope.get("vulnerability_class"),
                    "endpoints": claim_scope.get("coverage", {}).get(
                        "endpoints", []
                    ),
                },
            )
            return self.store.create_test_attempt(
                self.engagement.engagement_id,
                test_plan_id=str(plan["test_plan_id"]),
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                account_context="account-a",
            )

        def exchange(
            *,
            path="/api/accounts/1",
            owner="account-a",
            principal="account-b",
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            positive=True,
            operation_class="READ_ONLY",
        ):
            baseline = _record_evidence_exchange(
                self.store,
                self.system["evidence"],
                self.engagement.engagement_id,
                request={
                    "method": "GET",
                    "url": f"https://app.example.test{path}",
                    "account_context": owner,
                    "tenant": owner_tenant,
                    "variation": "baseline",
                },
                response={
                    "status": 200,
                    "body": json.dumps(
                        {
                            "fixture": "conclusion-fixture",
                            "simulated_boundary_failure": False,
                            "record_owner": owner,
                        }
                    ),
                },
            )[0]
            alternate = _record_evidence_exchange(
                self.store,
                self.system["evidence"],
                self.engagement.engagement_id,
                request={
                    "method": "GET",
                    "url": f"https://app.example.test{path}",
                    "account_context": principal,
                    "tenant": principal_tenant,
                    "variation": "alternate-account",
                },
                response={
                    "status": 200,
                    "body": json.dumps(
                        {
                            "fixture": "conclusion-fixture",
                            "simulated_boundary_failure": positive,
                            "record_owner": principal if positive else owner,
                        }
                    ),
                },
            )[0]
            return [baseline, alternate]

        def complete(attempt: dict, result: str, evidence_ids):
            return self.system["hypothesis"].record_attempt_result(
                str(attempt["test_attempt_id"]),
                result=result,
                evidence_ids=evidence_ids,
                rationale=f"{result} fixture.",
            )

        def verify(hypothesis: dict, **kwargs):
            service = self.system["conclusion_verifier"]
            if kwargs:
                service = type(service)(
                    self.store,
                    self.system["evidence"],
                    max_evidence_age_days=kwargs["max_evidence_age_days"],
                )
            return service.verify(str(hypothesis["hypothesis_id"]))

        def evaluate(hypothesis: dict):
            return self.system["hypothesis"].evaluate_conclusion(
                str(hypothesis["hypothesis_id"])
            )

        # Claim text alone, however precise it reads, is not a structured scope.
        text_only = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Text-only claim fixture",
            claim="GET /api/accounts/1 must deny account-b.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Text-only scope must not be treated as precise.",
            claim_scope={},
        )
        complete(make_attempt(text_only), "NOT_SUPPORTED", exchange(positive=False))
        self.assertFalse(verify(text_only)["scope_validation"]["precise"])
        self.assertEqual(evaluate(text_only)["conclusion"], "UNRESOLVED")

        # Attempt outcome alone is not a conclusion.
        unverified = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(make_attempt(unverified), "SUPPORTED", exchange())
        self.assertEqual(evaluate(unverified)["conclusion"], "UNRESOLVED")

        # Correct Evidence + independent conclusion verification + finding
        # verification establishes CONFIRMED for the tested scope.
        positive = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        positive_attempt = make_attempt(positive)
        positive_evidence = exchange()
        complete(positive_attempt, "SUPPORTED", positive_evidence)
        self.assertEqual(
            verify(positive)["outcome"],
            "ADEQUATE_POSITIVE_UNVERIFIED",
            verify(positive),
        )
        self.assertEqual(evaluate(positive)["conclusion"], "UNRESOLVED")
        finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(positive["hypothesis_id"]),
            test_attempt_id=str(positive_attempt["test_attempt_id"]),
            title="Positive conclusion finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Conclusion fixture.",
        )
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                str(finding["finding_id"]),
                outcome="VERIFIED",
                rationale="Verified conclusion fixture.",
                evidence_ids=positive_evidence,
            )
        self.assertEqual(verify(positive)["outcome"], "VERIFIED_POSITIVE")
        confirmed = evaluate(positive)
        self.assertEqual(confirmed["conclusion"], "CONFIRMED")
        self.assertEqual(confirmed["lifecycle"], "CONCLUDED")
        self.assertTrue(confirmed["claim_precise"])
        self.assertEqual(confirmed["scope_validation"]["coverage"]["resource_ids"], ["1"])
        hypothesis_versions = self.store.list_hypothesis_versions(
            str(positive["hypothesis_id"])
        )
        self.assertEqual(
            json.loads(str(hypothesis_versions[-1]["claim_scope_json"]))[
                "coverage"
            ]["resource_ids"],
            ["1"],
        )
        verifications = self.store.list_conclusion_verifications(
            str(positive["hypothesis_id"])
        )
        self.assertEqual(
            json.loads(str(verifications[-1]["scope_json"]))["coverage"][
                "resource_ids"
            ],
            ["1"],
        )
        self.assertIn(
            str(positive_attempt["test_attempt_id"]),
            json.loads(str(verifications[-1]["attempt_ids_json"])),
        )
        version = int(self.store.get_hypothesis(str(positive["hypothesis_id"]))["version"])
        verify(positive)
        self.assertEqual(evaluate(positive)["conclusion"], "CONFIRMED")
        self.assertEqual(
            int(self.store.get_hypothesis(str(positive["hypothesis_id"]))["version"]),
            version,
        )

        invalid_finding_verification = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        invalid_attempt = make_attempt(invalid_finding_verification)
        invalid_evidence = exchange()
        complete(invalid_attempt, "SUPPORTED", invalid_evidence)
        invalid_finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(invalid_finding_verification["hypothesis_id"]),
            test_attempt_id=str(invalid_attempt["test_attempt_id"]),
            title="Invalid finding verification",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Verification provenance fixture.",
        )
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                str(invalid_finding["finding_id"]),
                outcome="VERIFIED",
                rationale="Unapproved verification provenance.",
                evidence_ids=invalid_evidence,
                verifier_kind="FORGED_VERIFIER",
                provider="unapproved-verifier",
                guarantee="UNVERIFIED",
            )
        self.assertEqual(
            verify(invalid_finding_verification)["outcome"],
            "ADEQUATE_POSITIVE_UNVERIFIED",
        )
        self.assertEqual(
            evaluate(invalid_finding_verification)["conclusion"],
            "UNRESOLVED",
        )

        # Correct claim-relevant negative Evidence establishes DISPROVEN.
        negative = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(make_attempt(negative), "NOT_SUPPORTED", exchange(positive=False))
        self.assertEqual(verify(negative)["outcome"], "VERIFIED_NEGATIVE")
        self.assertEqual(evaluate(negative)["conclusion"], "DISPROVEN")
        reopened = self.system["hypothesis"].reopen(
            str(negative["hypothesis_id"]),
            new_evidence_ids=[exchange(positive=False)[0]],
            rationale="Reopen after new Evidence fixture.",
        )
        self.assertEqual(reopened["conclusion"], "UNRESOLVED")
        self.assertEqual(evaluate(negative)["conclusion"], "UNRESOLVED")

        # Irrelevant Evidence with enough IDs does not establish a conclusion.
        irrelevant = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(
            make_attempt(irrelevant),
            "NOT_SUPPORTED",
            exchange(path="/api/files/1", positive=False),
        )
        self.assertEqual(verify(irrelevant)["outcome"], "INADEQUATE")
        self.assertEqual(evaluate(irrelevant)["conclusion"], "UNRESOLVED")

        # Wrong principal and wrong resource are both irrelevant.
        wrong_principal = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(
            make_attempt(wrong_principal),
            "NOT_SUPPORTED",
            exchange(principal="account-c", positive=False),
        )
        self.assertEqual(verify(wrong_principal)["outcome"], "INADEQUATE")
        wrong_resource = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(
            make_attempt(wrong_resource),
            "NOT_SUPPORTED",
            exchange(path="/api/accounts/2", positive=False),
        )
        self.assertEqual(verify(wrong_resource)["outcome"], "INADEQUATE")

        wrong_tenant = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(
            make_attempt(wrong_tenant),
            "NOT_SUPPORTED",
            exchange(principal_tenant="tenant-c", positive=False),
        )
        self.assertEqual(verify(wrong_tenant)["outcome"], "INADEQUATE")
        wrong_operation_scope = json.loads(json.dumps(scope))
        wrong_operation_scope["dimensions"]["operation"] = "WRITE"
        wrong_operation = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access.",
            wrong_operation_scope,
        )
        complete(
            make_attempt(wrong_operation),
            "NOT_SUPPORTED",
            exchange(positive=False),
        )
        self.assertEqual(verify(wrong_operation)["outcome"], "INADEQUATE")

        blocking = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(make_attempt(blocking), "NOT_SUPPORTED", exchange(positive=False))
        complete(make_attempt(blocking), "INCONCLUSIVE", None)
        self.assertEqual(verify(blocking)["outcome"], "INADEQUATE")
        self.assertEqual(evaluate(blocking)["conclusion"], "UNRESOLVED")

        # Only baseline Evidence is inadequate, and an empty payload is not
        # silently treated as present.
        baseline_only = exchange(positive=False)[0]
        insufficient = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(make_attempt(insufficient), "NOT_SUPPORTED", [baseline_only])
        self.assertEqual(verify(insufficient)["outcome"], "INADEQUATE")
        missing = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        missing_evidence = exchange(positive=False)
        missing_attempt = make_attempt(missing)
        complete(missing_attempt, "NOT_SUPPORTED", missing_evidence)
        artifact = self.root / "evidence" / str(
            self.store.get_evidence(missing_evidence[1])["artifact_path"]
        )
        artifact.unlink()
        self.assertEqual(verify(missing)["outcome"], "INADEQUATE")

        # Foreign-Engagement Evidence cannot contribute even if injected into
        # an attempt record outside the normal completion API.
        other = self.store.create_engagement(
            "foreign-conclusion-engagement",
            [
                ScopeRule.from_origin(
                    "https://other.example.test",
                    source_reference="foreign conclusion fixture",
                )
            ],
        )
        foreign_evidence = _record_evidence_exchange(
            self.store,
            self.system["evidence"],
            other.engagement_id,
            request={
                "method": "GET",
                "url": "https://other.example.test/api/accounts/1",
                "account_context": "account-a",
                "tenant": "tenant-a",
                "variation": "baseline",
            },
            response={
                "status": 200,
                "body": json.dumps(
                    {
                        "fixture": "foreign",
                        "simulated_boundary_failure": False,
                        "record_owner": "account-a",
                    }
                ),
            },
        )[0]
        foreign = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        foreign_attempt = make_attempt(foreign)
        complete(foreign_attempt, "NOT_SUPPORTED", exchange(positive=False))
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE test_attempts SET evidence_ids_json = ? "
                "WHERE test_attempt_id = ?",
                (
                    json.dumps([foreign_evidence]),
                    str(foreign_attempt["test_attempt_id"]),
                ),
            )
        self.assertEqual(verify(foreign)["outcome"], "INADEQUATE")
        self.assertEqual(evaluate(foreign)["conclusion"], "UNRESOLVED")

        # Tampered Evidence fails the authoritative read path.
        tampered = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        tampered_evidence = exchange(positive=False)
        tampered_attempt = make_attempt(tampered)
        complete(tampered_attempt, "NOT_SUPPORTED", tampered_evidence)
        artifact = self.root / "evidence" / str(
            self.store.get_evidence(tampered_evidence[1])["artifact_path"]
        )
        original = artifact.read_bytes()
        data = bytearray(original)
        data[-1] ^= 0xFF
        artifact.write_bytes(bytes(data))
        self.assertEqual(verify(tampered)["outcome"], "INADEQUATE")
        artifact.write_bytes(original)

        # Stale Evidence is rejected by a stricter verifier age bound.
        stale = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(make_attempt(stale), "NOT_SUPPORTED", exchange(positive=False))
        self.assertEqual(
            verify(stale, max_evidence_age_days=-1)["outcome"], "INADEQUATE"
        )

        # Broad/compound scope cannot conclude from one tested boundary.
        broad_scope = json.loads(json.dumps(scope))
        broad_scope["compound"] = True
        broad_scope["coverage"]["endpoints"] = [
            {"path_template": "/api/accounts/{account_id}", "methods": ["GET"]},
            {"path_template": "/api/profile", "methods": ["GET"]},
        ]
        broad = make_hypothesis(
            "Cross-feature account and profile boundary must reject alternate access.",
            broad_scope,
        )
        complete(make_attempt(broad), "NOT_SUPPORTED", exchange(positive=False))
        self.assertFalse(verify(broad)["scope_validation"]["precise"])
        self.assertEqual(evaluate(broad)["conclusion"], "UNRESOLVED")

        # Conflicting positive and negative attempts remain UNRESOLVED.
        mixed = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        mixed_positive = make_attempt(mixed)
        complete(mixed_positive, "SUPPORTED", exchange())
        mixed_finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(mixed["hypothesis_id"]),
            test_attempt_id=str(mixed_positive["test_attempt_id"]),
            title="Mixed conclusion finding",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="Mixed conclusion fixture.",
        )
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                str(mixed_finding["finding_id"]),
                outcome="VERIFIED",
                rationale="Verified mixed fixture.",
                evidence_ids=exchange(),
            )
        complete(make_attempt(mixed), "NOT_SUPPORTED", exchange(positive=False))
        self.assertEqual(verify(mixed)["outcome"], "CONFLICT")
        self.assertEqual(evaluate(mixed)["conclusion"], "UNRESOLVED")

        forged = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        forged_attempt = make_attempt(forged)
        complete(forged_attempt, "NOT_SUPPORTED", exchange(positive=False))
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                str(forged["hypothesis_id"]),
                engagement_id=self.engagement.engagement_id,
                attempt_ids=[str(forged_attempt["test_attempt_id"])],
                scope=scope,
                evidence_mapping={"attempts": []},
                outcome="VERIFIED_NEGATIVE",
                rationale="Forged verifier provenance.",
                verifier_kind="EXTERNAL_MODEL_CLAIM",
                provider="unapproved-external",
            )
        self.assertEqual(evaluate(forged)["conclusion"], "UNRESOLVED")

        # Concurrent verification is replay-safe and does not establish a
        # conclusion for an unrelated/inadequate attempt set.
        replay = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(make_attempt(replay), "NOT_SUPPORTED", exchange(positive=False))
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(
                pool.map(lambda _: verify(replay), range(2))
            )
        self.assertEqual(
            {item["outcome"] for item in outcomes},
            {"VERIFIED_NEGATIVE"},
        )
        self.assertEqual(evaluate(replay)["conclusion"], "DISPROVEN")
        concurrent = make_hypothesis(
            "GET /api/accounts/{account_id} must reject alternate-account access."
        )
        complete(make_attempt(concurrent), "NOT_SUPPORTED", exchange(positive=False))
        self.assertEqual(verify(concurrent)["outcome"], "VERIFIED_NEGATIVE")
        before_version = int(
            self.store.get_hypothesis(str(concurrent["hypothesis_id"]))["version"]
        )
        with ThreadPoolExecutor(max_workers=2) as pool:
            evaluations = list(
                pool.map(lambda _: evaluate(concurrent), range(2))
            )
        self.assertEqual(
            {item["conclusion"] for item in evaluations}, {"DISPROVEN"}
        )
        after_version = int(
            self.store.get_hypothesis(str(concurrent["hypothesis_id"]))["version"]
        )
        self.assertEqual(after_version, before_version + 1)

        version = int(self.store.get_hypothesis(str(replay["hypothesis_id"]))["version"])
        self.assertEqual(evaluate(replay)["conclusion"], "DISPROVEN")
        self.assertEqual(
            int(self.store.get_hypothesis(str(replay["hypothesis_id"]))["version"]),
            version,
        )

    def test_methodology_research_is_contextual_source_attributed_and_advisory(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "File attachments"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypothesis = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )[0]
        class ExternalProvider:
            name = "unapproved-external"
            external_access = True

            def research(self, request):
                return []

        from research_core.methodology_research import MethodologyResearchService

        with self.assertRaisesRegex(ValueError, "disabled"):
            MethodologyResearchService(
                self.store, self.system["evidence"], provider=ExternalProvider()
            )
        before_operations = len(
            self.store.list_execution_operations(self.engagement.engagement_id)
        )
        research = self.system["methodology_agent"].research(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            vulnerability_class="BROKEN_ACCESS_CONTROL",
        )
        self.assertFalse(research["external_access"])
        self.assertTrue(research["advisory_only"])
        self.assertTrue(research["findings"])
        finding = research["findings"][0]
        self.assertEqual(finding["source_quality"], "SYNTHETIC_FIXTURE")
        sources = json.loads(str(finding["sources_json"]))
        self.assertEqual(sources[0]["source_type"], "LOCAL_SYNTHETIC_FIXTURE")
        self.assertFalse(sources[0]["external_access"])
        self.assertIn("fixture:methodology:", sources[0]["reference"])
        self.assertIn("File attachments", str(research["context"]))
        self.assertIn("endpoints", research["context"])
        self.assertEqual(
            len(self.store.list_execution_operations(self.engagement.engagement_id)),
            before_operations,
        )
        self.assertEqual(
            len(self.store.list_findings(self.engagement.engagement_id)),
            0,
        )
        findings = self.store.list_methodology_research_findings(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
        )
        self.assertEqual(len(findings), 1)
        proposed = self.system["methodology_agent"].propose_hypotheses(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
        )
        self.assertTrue(proposed)
        proposed_ids = {str(item["hypothesis_id"]) for item in proposed}
        for item in proposed:
            self.assertIn(item["hypothesis_id"], proposed_ids)
            self.assertNotIn(
                str(finding["finding_id"]),
                json.loads(str(item["evidence_ids_json"])),
            )
            version = self.store.list_hypothesis_versions(
                str(item["hypothesis_id"])
            )[-1]
            self.assertIn(str(finding["finding_id"]), str(version["rationale"]))
            self.assertIn("claim_scope_json", item)
            self.assertEqual(item["conclusion"], "UNRESOLVED")
        # The fixture's subject is methodology refinement, not plan
        # construction. A methodology candidate without a concrete resource id
        # stays NEEDS_CONTEXT rather than bypassing the plan gate; resolve it with
        # a researcher-supplied context before planning.
        self.assertEqual(proposed[0]["lifecycle"], "NEEDS_CONTEXT")
        from research_core.claim_integrity import access_control_claim_scope

        resolved_scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/files/{file_id}",
            method="GET",
            resource_id="file-123",
            source="researcher-methodology-test",
        )
        resolved = self.system["hypothesis"].resolve_missing_context(
            str(proposed[0]["hypothesis_id"]),
            claim=str(proposed[0]["claim"]),
            claim_scope=resolved_scope,
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Researcher supplied a concrete resource id for planning.",
        )
        self.assertEqual(resolved["lifecycle"], "READY_FOR_TESTING")
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id,
            str(proposed[0]["hypothesis_id"]),
        )
        refinement = self.system["methodology_agent"].suggest_test_plan_refinement(
            self.engagement.engagement_id,
            hypothesis_id=str(proposed[0]["hypothesis_id"]),
        )
        self.assertEqual(refinement["test_plan_id"], plan["test_plan_id"])
        self.assertIn(
            str(finding["finding_id"]),
            json.loads(str(refinement["research_finding_ids_json"])),
        )
        self.assertEqual(plan["hypothesis_id"], proposed[0]["hypothesis_id"])
        self.assertNotEqual(
            len(json.loads(str(refinement["suggested_variations_json"]))),
            0,
        )
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main
        from research_core.web_ui import WebControlCenter

        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "methodology",
                    "research",
                    self.engagement.engagement_id,
                    "--investigation",
                    str(investigation["investigation_id"]),
                    "--vulnerability-class",
                    "BROKEN_ACCESS_CONTROL",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        cli_research = json.loads(stream.getvalue())
        self.assertFalse(cli_research["external_access"])
        page = WebControlCenter(self.system, self.store)._investigation_page(
            self.engagement.engagement_id,
            str(investigation["investigation_id"]),
            "csrf-token",
        )
        self.assertIn("Methodology research", page)
        self.assertIn("Test plan refinements", page)
        self.assertIn("LOCAL_SYNTHETIC_FIXTURE", page)
        with self.assertRaisesRegex(ValueError, "Evidence"):
            self.system["hypothesis"].record_attempt_result(
                self.store.create_test_attempt(
                    self.engagement.engagement_id,
                    test_plan_id=str(plan["test_plan_id"]),
                    hypothesis_id=str(proposed[0]["hypothesis_id"]),
                    account_context="account-a",
                )["test_attempt_id"],
                result="SUPPORTED",
                evidence_ids=[str(finding["finding_id"])],
            )

    def test_blind_spot_and_cross_agent_synthesis_are_advisory(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        blind_spot = self.system["blind_spot_agent"].review(
            self.engagement.engagement_id
        )
        self.assertTrue(blind_spot["gaps"])
        self.assertFalse(blind_spot["external_access"])
        stored = self.store.list_blind_spot_findings(
            self.engagement.engagement_id
        )
        self.assertTrue(stored)
        self.assertTrue(
            all(item["source_quality"] == "SYNTHETIC_FIXTURE" for item in stored)
        )
        self.assertIn(
            "BLIND_SPOT_FINDING_RECORDED",
            [
                event["event_type"]
                for event in self.store.list_events(
                    self.engagement.engagement_id
                )
            ],
        )
        first = hypotheses[0]
        second = hypotheses[1]
        # CONFIRMED requires a recorded verification on both write paths
        # (DEF-059 covers conclude_hypothesis and update_hypothesis). This test is
        # about synthesis/contradiction handling, so record one first.
        self._record_positive_conclusion_verification(
            str(first["hypothesis_id"])
        )
        self.store.update_hypothesis(
            str(first["hypothesis_id"]),
            conclusion="CONFIRMED",
            lifecycle="CONCLUDED",
            rationale="Synthetic synthesis conflict fixture.",
        )
        self.store.update_hypothesis(
            str(second["hypothesis_id"]),
            conclusion="DISPROVEN",
            lifecycle="CONCLUDED",
            rationale="Synthetic synthesis conflict fixture.",
        )
        versions_before = {
            str(item["hypothesis_id"]): int(item["version"])
            for item in self.store.list_hypotheses(self.engagement.engagement_id)
        }
        synthesis = self.system["synthesis"].synthesize(
            self.engagement.engagement_id
        )
        self.assertTrue(synthesis["advisory_only"])
        self.assertTrue(synthesis["contradictions"])
        self.assertTrue(synthesis["blind_spot_reference_ids"])
        self.assertTrue(
            all(
                item["hypothesis_id"] in versions_before
                for item in synthesis["related_leads"] + synthesis["missing_tests"]
            )
        )
        self.assertEqual(
            self.store.get_hypothesis(str(first["hypothesis_id"]))[
                "conclusion"
            ],
            "CONFIRMED",
        )
        self.assertEqual(
            self.store.get_hypothesis(str(second["hypothesis_id"]))[
                "conclusion"
            ],
            "DISPROVEN",
        )
        self.assertEqual(
            versions_before,
            {
                str(item["hypothesis_id"]): int(item["version"])
                for item in self.store.list_hypotheses(
                    self.engagement.engagement_id
                )
            },
        )
        self.assertEqual(
            len(self.store.list_synthesis_reports(self.engagement.engagement_id)),
            1,
        )
        synthesis_events = [
            json.loads(str(item["payload_json"]))
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
            if item["event_type"] == "CROSS_AGENT_SYNTHESIS_COMPLETED"
        ]
        self.assertEqual(len(synthesis_events), 1)
        self.assertEqual(synthesis_events[0]["trigger"], "MANUAL")
        self.assertTrue(synthesis_events[0]["correlation_fingerprint"])
        # Replaying the same state is deduplicated by correlation fingerprint:
        # no duplicate report and no duplicate event, while force=True can still
        # record an explicit fresh advisory snapshot.
        replay = self.system["synthesis"].synthesize(
            self.engagement.engagement_id
        )
        self.assertTrue(replay["deduplicated"])
        self.assertFalse(replay["event_emitted"])
        self.assertEqual(replay["report_id"], synthesis["report_id"])
        self.assertEqual(
            len(self.store.list_synthesis_reports(self.engagement.engagement_id)),
            1,
        )
        self.assertEqual(
            len(
                [
                    item
                    for item in self.store.list_system_events(
                        self.engagement.engagement_id
                    )
                    if item["event_type"] == "CROSS_AGENT_SYNTHESIS_COMPLETED"
                ]
            ),
            1,
        )
        forced = self.system["synthesis"].synthesize(
            self.engagement.engagement_id, trigger="MANUAL_FORCE", force=True
        )
        self.assertFalse(forced["deduplicated"])
        self.assertTrue(forced["event_emitted"])
        self.assertEqual(
            len(self.store.list_synthesis_reports(self.engagement.engagement_id)),
            2,
        )

    def test_endpoint_specific_hypotheses_are_structured_and_bounded(self) -> None:
        from research_core.claim_integrity import validate_claim_scope
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        endpoint_claims = [
            item
            for item in generated
            if item["title"].startswith(
                (
                    "Endpoint authorization boundary:",
                    "Business workflow transition boundary:",
                    "File ownership boundary:",
                )
            )
        ]
        self.assertTrue(endpoint_claims)
        evidence = json.loads(
            self.system["evidence"].read_verified(str(feature["evidence_id"]))
        )
        endpoint_keys = {
            (str(endpoint.get("path_template")), str(method).upper())
            for endpoint in evidence.get("endpoints", [])
            for method in endpoint.get("methods", [])
        }
        for item in endpoint_claims:
            scope = json.loads(str(item["claim_scope_json"]))
            validation = validate_claim_scope(scope)
            self.assertTrue(validation["precise"], validation)
            endpoint = scope["coverage"]["endpoints"][0]
            self.assertIn(
                (endpoint["path_template"], endpoint["methods"][0]),
                endpoint_keys,
            )
            self.assertIn(endpoint["path_template"], item["claim"])
            self.assertEqual(item["conclusion"], "UNRESOLVED")
        # A generated generic claim without endpoint/coverage context remains
        # incomplete and cannot become conclusive.
        generic = next(
            item
            for item in generated
            if not item["title"].startswith(
                (
                    "Endpoint authorization boundary:",
                    "Business workflow transition boundary:",
                    "File ownership boundary:",
                )
            )
        )
        generic_scope = json.loads(str(generic["claim_scope_json"]))
        self.assertFalse(validate_claim_scope(generic_scope)["precise"])

    def _record_positive_conclusion_verification(self, hypothesis_id: str) -> None:
        """Record a VERIFIED_POSITIVE conclusion verification for a fixture.

        `Store.conclude_hypothesis` requires one for CONFIRMED (DEF-059). This
        helper exists so tests that need a concluded hypothesis as *setup* do not
        have to duplicate the verification plumbing.
        """
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        assert hypothesis is not None
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        attempts = [
            item
            for item in self.store.list_test_attempts(
                self.engagement.engagement_id
            )
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        with verification_writer(TEST_FIXTURE):
            self.store.record_conclusion_verification(
                hypothesis_id,
                engagement_id=self.engagement.engagement_id,
                attempt_ids=[str(item["test_attempt_id"]) for item in attempts],
                scope=scope,
                evidence_mapping={"attempts": []},
                outcome="VERIFIED_POSITIVE",
                rationale="Fixture conclusion verification.",
                verifier_kind="DETERMINISTIC_CLAIM_REVIEW",
                provider="local-claim-fixture",
            )

    def test_compound_hypothesis_decomposition_preserves_parent_and_child_scope(self) -> None:
        from research_core.claim_integrity import (
            access_control_claim_scope,
            validate_claim_scope,
        )
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/accounts/{account_id}",
            method="GET",
            resource_id="1",
        )
        scope["coverage"]["endpoints"] = [
            {"path_template": "/api/accounts/{account_id}", "methods": ["GET"]},
            {"path_template": "/api/profile", "methods": ["GET"]},
        ]
        scope["compound"] = True
        parent = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Compound decomposition fixture",
            claim="Account and profile authorization must remain scoped.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Compound decomposition fixture.",
            claim_scope=scope,
        )
        parent_version = int(parent["version"])
        children = self.system["hypothesis"].decompose_compound_hypothesis(
            str(parent["hypothesis_id"]),
            rationale="Independent endpoint boundaries justify decomposition.",
        )
        self.assertEqual(len(children), 2)
        for child in children:
            child_scope = json.loads(str(child["claim_scope_json"]))
            self.assertTrue(
                validate_claim_scope(child_scope)["precise"], child_scope
            )
            self.assertEqual(len(child_scope["coverage"]["endpoints"]), 1)
            lineage = self.store.list_hypothesis_lineage(
                self.engagement.engagement_id
            )
            self.assertTrue(
                any(
                    item["source_hypothesis_id"] == parent["hypothesis_id"]
                    and item["target_hypothesis_id"] == child["hypothesis_id"]
                    and item["relationship"] == "SPLIT_FROM"
                    for item in lineage
                )
            )
        parent_after = self.store.get_hypothesis(str(parent["hypothesis_id"]))
        self.assertGreater(int(parent_after["version"]), parent_version)
        parent_scope = json.loads(str(parent_after["claim_scope_json"]))
        self.assertEqual(
            len(parent_scope["decomposition"]["children"]), 2
        )
        self.assertEqual(parent_after["conclusion"], "UNRESOLVED")
        # CONFIRMED now requires a recorded conclusion verification (DEF-059).
        # This fixture records one so the parent/child scope assertion below is
        # exercising decomposition, not the conclusion guard.
        self._record_positive_conclusion_verification(
            str(children[0]["hypothesis_id"])
        )
        self.store.conclude_hypothesis(
            str(children[0]["hypothesis_id"]),
            conclusion="CONFIRMED",
            rationale="Child-only conclusion fixture.",
        )
        self.assertEqual(
            self.store.get_hypothesis(str(parent["hypothesis_id"]))[
                "conclusion"
            ],
            "UNRESOLVED",
        )
        self.store.conclude_hypothesis(
            str(children[1]["hypothesis_id"]),
            conclusion="DISPROVEN",
            rationale="Contradictory child fixture.",
        )
        reopened = self.system["hypothesis"].reopen(
            str(children[1]["hypothesis_id"]),
            new_evidence_ids=[str(feature["evidence_id"])],
            rationale="Child reopen fixture.",
        )
        self.assertEqual(reopened["conclusion"], "UNRESOLVED")

    def test_class_specific_claim_builders_and_evidence_conditions(self) -> None:
        from research_core.claim_integrity import (
            business_logic_claim_scope,
            file_handling_claim_scope,
        )
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        counter = {"value": 0}

        def make(claim: str, scope: dict) -> dict:
            counter["value"] += 1
            return self.store.create_hypothesis(
                self.engagement.engagement_id,
                investigation_id=str(investigation["investigation_id"]),
                title=f"Class fixture {counter['value']}",
                claim=claim,
                mode="LOGIC",
                confidence="MEDIUM",
                evidence_ids=[str(feature["evidence_id"])],
                rationale="Class claim fixture.",
                claim_scope=scope,
            )

        def attempt(hypothesis: dict) -> dict:
            plan = self.system["hypothesis"].create_test_plan(
                self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
            )
            return self.store.create_test_attempt(
                self.engagement.engagement_id,
                test_plan_id=str(plan["test_plan_id"]),
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                account_context="account-a",
            )

        def roundtrip(
            *,
            path,
            method,
            owner="account-a",
            principal="account-b",
            body_baseline,
            body_alternate,
            operation_class="READ_ONLY",
            alternate_status=200,
        ):
            baseline = _record_evidence_exchange(
                self.store,
                self.system["evidence"],
                self.engagement.engagement_id,
                request={
                    "method": method,
                    "url": f"https://app.example.test{path}",
                    "account_context": owner,
                    "variation": "baseline",
                },
                response={"status": 200, "body": json.dumps(body_baseline)},
                operation_class=operation_class,
            )[0]
            alternate = _record_evidence_exchange(
                self.store,
                self.system["evidence"],
                self.engagement.engagement_id,
                request={
                    "method": method,
                    "url": f"https://app.example.test{path}",
                    "account_context": principal,
                    "variation": "alternate-account",
                },
                response={
                    "status": alternate_status,
                    "body": json.dumps(body_alternate),
                },
                operation_class=operation_class,
            )[0]
            return [baseline, alternate]

        business_scope = business_logic_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/orders/checkout",
            method="POST",
            workflow_name="checkout",
            transition_name="place-order",
            source="test",
        )
        business_positive = make("Business positive fixture.", business_scope)
        business_attempt = attempt(business_positive)
        business_evidence = roundtrip(
            path="/api/orders/checkout",
            method="POST",
            body_baseline={"transition_applied": True, "state_owner": "account-a"},
            body_alternate={"transition_applied": True, "state_owner": "account-b"},
            operation_class="READ_ONLY",
        )
        self.system["hypothesis"].record_attempt_result(
            str(business_attempt["test_attempt_id"]),
            result="SUPPORTED",
            evidence_ids=business_evidence,
            rationale="Business positive fixture.",
        )
        business_verification = self.system["conclusion_verifier"].verify(
            str(business_positive["hypothesis_id"])
        )
        self.assertEqual(business_verification["outcome"], "ADEQUATE_POSITIVE_UNVERIFIED")
        business_finding = self.store.create_finding(
            self.engagement.engagement_id,
            hypothesis_id=str(business_positive["hypothesis_id"]),
            test_attempt_id=str(business_attempt["test_attempt_id"]),
            title="Business positive finding",
            vulnerability_class="BUSINESS_LOGIC",
            impact="Business positive fixture.",
        )
        with verification_writer(TEST_FIXTURE):
                    self.store.create_verification(
                str(business_finding["finding_id"]),
                outcome="VERIFIED",
                rationale="Verified business fixture.",
                evidence_ids=business_evidence,
            )
        self.assertEqual(
            self.system["conclusion_verifier"].verify(
                str(business_positive["hypothesis_id"])
            )["outcome"],
            "VERIFIED_POSITIVE",
        )
        self.assertEqual(
            self.system["hypothesis"].evaluate_conclusion(
                str(business_positive["hypothesis_id"])
            )["conclusion"],
            "CONFIRMED",
        )

        business_negative = make("Business negative fixture.", business_scope)
        business_negative_attempt = attempt(business_negative)
        business_negative_evidence = roundtrip(
            path="/api/orders/checkout",
            method="POST",
            body_baseline={"transition_applied": True, "state_owner": "account-a"},
            body_alternate={"transition_applied": False},
            operation_class="READ_ONLY",
        )
        self.system["hypothesis"].record_attempt_result(
            str(business_negative_attempt["test_attempt_id"]),
            result="NOT_SUPPORTED",
            evidence_ids=business_negative_evidence,
            rationale="Business negative fixture.",
        )
        self.assertEqual(
            self.system["conclusion_verifier"].verify(
                str(business_negative["hypothesis_id"])
            )["outcome"],
            "VERIFIED_NEGATIVE",
        )
        self.assertEqual(
            self.system["hypothesis"].evaluate_conclusion(
                str(business_negative["hypothesis_id"])
            )["conclusion"],
            "DISPROVEN",
        )

        file_scope = file_handling_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/files/{file_id}",
            method="GET",
            file_resource="file",
            resource_id="1",
            source="test",
        )
        file_negative = make("File negative fixture.", file_scope)
        file_attempt = attempt(file_negative)
        file_evidence = roundtrip(
            path="/api/files/1",
            method="GET",
            body_baseline={"file_owner": "account-a", "cross_user_access": False},
            body_alternate={
                "file_owner": "account-a",
                "cross_user_access": False,
            },
            operation_class="READ_ONLY",
            alternate_status=403,
        )
        self.system["hypothesis"].record_attempt_result(
            str(file_attempt["test_attempt_id"]),
            result="NOT_SUPPORTED",
            evidence_ids=file_evidence,
            rationale="File negative fixture.",
        )
        self.assertEqual(
            self.system["conclusion_verifier"].verify(
                str(file_negative["hypothesis_id"])
            )["outcome"],
            "VERIFIED_NEGATIVE",
        )
        self.assertEqual(
            self.system["hypothesis"].evaluate_conclusion(
                str(file_negative["hypothesis_id"])
            )["conclusion"],
            "DISPROVEN",
        )

    def test_engagement_evidence_freshness_policy_controls_conclusion(self) -> None:
        from unittest.mock import patch

        from research_core.claim_integrity import access_control_claim_scope
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template="/api/accounts/{account_id}",
            method="GET",
            resource_id="1",
            owner_tenant="tenant-a",
            principal_tenant="tenant-b",
            source="freshness-test",
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Freshness fixture",
            claim="GET /api/accounts/{account_id} must reject alternate access.",
            mode="LOGIC",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Freshness fixture.",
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
        )
        baseline = _record_evidence_exchange(
            self.store,
            self.system["evidence"],
            self.engagement.engagement_id,
            request={
                "method": "GET",
                "url": "https://app.example.test/api/accounts/1",
                "account_context": "account-a",
                "tenant": "tenant-a",
                "variation": "baseline",
            },
            response={
                "status": 200,
                "body": json.dumps(
                    {
                        "simulated_boundary_failure": False,
                        "record_owner": "account-a",
                    }
                ),
            },
        )[0]
        alternate = _record_evidence_exchange(
            self.store,
            self.system["evidence"],
            self.engagement.engagement_id,
            request={
                "method": "GET",
                "url": "https://app.example.test/api/accounts/1",
                "account_context": "account-b",
                "tenant": "tenant-b",
                "variation": "alternate-account",
            },
            response={
                "status": 200,
                "body": json.dumps(
                    {
                        "simulated_boundary_failure": False,
                        "record_owner": "account-a",
                    }
                ),
            },
        )[0]
        self.system["hypothesis"].record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="NOT_SUPPORTED",
            evidence_ids=[baseline, alternate],
            rationale="Freshness negative fixture.",
        )
        self.assertEqual(
            self.store.get_evidence_freshness_days(self.engagement.engagement_id),
            30,
        )
        self.store.set_evidence_freshness_days(
            self.engagement.engagement_id,
            days=1,
            reason="Tight freshness fixture.",
        )
        self.assertEqual(
            self.store.get_evidence_freshness_days(self.engagement.engagement_id),
            1,
        )
        with self.assertRaises(ValueError):
            self.store.set_evidence_freshness_days(
                self.engagement.engagement_id, days=0, reason="invalid"
            )
        with patch(
            "research_core.claim_integrity._evidence_age_days", return_value=2
        ):
            stale = self.system["conclusion_verifier"].verify(
                str(hypothesis["hypothesis_id"])
            )
            self.assertEqual(stale["outcome"], "INADEQUATE")
            self.assertEqual(
                self.system["hypothesis"].evaluate_conclusion(
                    str(hypothesis["hypothesis_id"])
                )["conclusion"],
                "UNRESOLVED",
            )
        self.store.set_evidence_freshness_days(
            self.engagement.engagement_id,
            days=10,
            reason="Relaxed freshness fixture.",
        )
        with patch(
            "research_core.claim_integrity._evidence_age_days", return_value=2
        ):
            fresh = self.system["conclusion_verifier"].verify(
                str(hypothesis["hypothesis_id"])
            )
            self.assertEqual(fresh["outcome"], "VERIFIED_NEGATIVE")
            self.assertEqual(
                self.system["hypothesis"].evaluate_conclusion(
                    str(hypothesis["hypothesis_id"])
                )["conclusion"],
                "DISPROVEN",
            )
        events = [
            item["event_type"]
            for item in self.store.list_events(self.engagement.engagement_id)
        ]
        self.assertGreaterEqual(
            events.count("EVIDENCE_FRESHNESS_POLICY_CHANGED"), 2
        )

    def test_feature_review_detects_model_evidence_contradiction(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        evidence = json.loads(
            self.system["evidence"].read_verified(str(feature["evidence_id"]))
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={
                "roles": ["account-a", "account-b"],
                "assumptions": evidence.get("security_assumptions", []),
                "endpoints": [
                    {"path_template": "/model-only-endpoint", "methods": ["GET"]}
                ],
            },
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertEqual(review["outcome"], "REQUIRES_FURTHER_INVESTIGATION")
        self.assertFalse(review["checks"]["no_endpoint_contradictions"])
        self.assertTrue(
            any("model endpoint absent" in gap for gap in review["gaps"])
        )

    def test_interactive_researcher_console_uses_authenticated_session(self) -> None:
        from io import StringIO

        from research_core.console import ResearcherConsole

        token = self.system["identity_authority"].issue(
            principal_id="console-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        started = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=token
        )
        console = ResearcherConsole(
            self.system["researcher_sessions"],
            str(started["session_id"]),
            token,
        )
        output = StringIO()
        code = console.run(
            StringIO("help\nstatus\napprovals\nhistory\nquit\n"), output
        )
        self.assertEqual(code, 0)
        text = output.getvalue()
        self.assertIn("Zetsu local researcher console", text)
        self.assertIn("researcher>", text)
        self.assertIn("command_id", text)
        self.assertIn("Session console closed", text)
        commands = self.store.list_researcher_commands(str(started["session_id"]))
        self.assertEqual(
            [item["status"] for item in commands],
            ["COMPLETED", "COMPLETED"],
        )

    def test_console_approval_action_uses_session_identity(self) -> None:
        from io import StringIO

        from research_core.console import ResearcherConsole

        pending = self.system["execution"].execute(
            self._intent(
                method="POST",
                operation_class=OperationClass.STATE_CHANGING,
                url="https://app.example.test/api/accounts/1",
            )
        )
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        approval_id = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )[0]["approval_id"]
        token = self.system["identity_authority"].issue(
            principal_id="console-approver",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        started = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=token
        )
        console = ResearcherConsole(
            self.system["researcher_sessions"],
            str(started["session_id"]),
            token,
            intervention=self.system["intervention"],
            approval_center=self.system["approval_center"],
            evidence_hypothesis=self.system["evidence_hypothesis"],
        )
        output = StringIO()
        console.run(StringIO(f"approve {approval_id}\nquit\n"), output)
        self.assertEqual(
            self.store.get_approval(approval_id)["state"], "APPROVED"
        )
        self.assertIn("APPROVED", output.getvalue())

    def test_durable_researcher_session_dedup_and_resume(self) -> None:
        sessions = self.system["researcher_sessions"]
        token = self.system["identity_authority"].issue(
            principal_id="session-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        started = sessions.start(self.engagement.engagement_id, token=token)
        session_id = str(started["session_id"])
        first = sessions.execute(
            session_id,
            token=token,
            command="status",
            dedup_key="status-once",
        )
        self.assertEqual(first["status"], "COMPLETED")
        duplicate = sessions.execute(
            session_id,
            token=token,
            command="status",
            dedup_key="status-once",
        )
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["command_id"], first["command_id"])
        self.assertEqual(
            len(self.store.list_researcher_commands(session_id)), 1
        )
        running = self.store.create_researcher_command(
            session_id,
            engagement_id=self.engagement.engagement_id,
            command_text="pause",
            dedup_key="interrupted-fixture",
        )
        resumed = sessions.resume(session_id, token=token)
        self.assertIn(running["command_id"], resumed["interrupted_commands"])
        interrupted = next(
            item
            for item in resumed["commands"]
            if item["command_id"] == running["command_id"]
        )
        self.assertEqual(interrupted["status"], "INTERRUPTED")
        self.assertEqual(resumed["context"]["command_count"], 1)
        self.assertIn("dashboard", resumed)
        self.assertIn("intervention", resumed)
        closed = sessions.close(session_id, token=token)
        self.assertEqual(closed["state"], "CLOSED")
        with self.assertRaises(ValueError):
            sessions.execute(session_id, token=token, command="status")
        wrong_principal = self.system["identity_authority"].issue(
            principal_id="other-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        with self.assertRaisesRegex(Exception, "does not own"):
            sessions.resume(session_id, token=wrong_principal)
        foreign = self.system["identity_authority"].issue(
            principal_id="foreign",
            role="RESEARCHER",
            engagement_id="00000000-0000-0000-0000-000000000000",
        )
        with self.assertRaisesRegex(Exception, "another Engagement"):
            sessions.start(self.engagement.engagement_id, token=foreign)

    def test_researcher_intervention_applies_safe_revision_action(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        # A Test Plan requires a precise scope; the generic baseline candidate
        # carries a compound feature-wide scope. This fixture is about
        # intervention, not decomposition, so select a precise candidate.
        from research_core.claim_integrity import validate_claim_scope

        hypothesis = next(
            item
            for item in generated
            if validate_claim_scope(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )["precise"]
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="Intervention fixture.",
        )
        self.store.complete_test_attempt(str(attempt["test_attempt_id"]), "INCONCLUSIVE")
        adaptive = self.system["intervention"].adaptive
        adaptive.reassess(self.engagement.engagement_id)
        action = next(
            item
            for item in self.store.list_adaptive_actions(
                self.engagement.engagement_id
            )
            if item["action_type"] == "REVISE_OR_REOPEN"
            and item["hypothesis_id"] == hypothesis["hypothesis_id"]
        )
        snapshot = self.system["intervention"].snapshot(
            self.engagement.engagement_id
        )
        self.assertIn(
            action["action_id"],
            {item["action_id"] for item in snapshot["adaptive_actions"]},
        )
        token = self.system["identity_authority"].issue(
            principal_id="intervention-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        result = self.system["intervention"].revise_from_action(
            self.engagement.engagement_id,
            str(action["action_id"]),
            token=token,
            claim="Narrowed claim based on the inconclusive baseline.",
            confidence="MEDIUM",
            rationale="Researcher reviewed the inconclusive result.",
        )
        self.assertGreaterEqual(result["version"], 2)
        updated_action = next(
            item
            for item in self.store.list_adaptive_actions(
                self.engagement.engagement_id
            )
            if item["action_id"] == action["action_id"]
        )
        self.assertEqual(updated_action["status"], "APPLIED")
        wrong_role = self.system["identity_authority"].issue(
            principal_id="agent", role="AGENT"
        )
        with self.assertRaisesRegex(Exception, "privileges"):
            self.system["intervention"].reject_action(
                self.engagement.engagement_id,
                str(action["action_id"]),
                token=wrong_role,
                reason="Should fail.",
            )
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        token_path = self.root / "intervention.token"
        token_path.write_text(token, encoding="utf-8")
        token_path.chmod(0o600)
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "intervention",
                    "list",
                    self.engagement.engagement_id,
                    "--token-file",
                    str(token_path),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        snapshot = json.loads(stream.getvalue())
        self.assertIn("adaptive_actions", snapshot)
        self.assertIn("open_objections", snapshot)

    def test_approval_center_context_and_identity_bound_decision(self) -> None:
        intent = self._intent(
            method="POST",
            operation_class=OperationClass.STATE_CHANGING,
            url="https://app.example.test/api/accounts/1",
        )
        pending = self.system["execution"].execute(intent)
        self.assertEqual(pending.status, ExecutionStatus.AWAITING_APPROVAL)
        center = self.system["approval_center"]
        queue = center.list_pending(self.engagement.engagement_id)
        self.assertEqual(len(queue), 1)
        context = queue[0]
        self.assertEqual(context["state"], "PENDING")
        self.assertIn("request", context)
        self.assertIn("operation_fingerprint", context)
        self.assertEqual(
            center.context(str(context["approval_id"]))["approval_id"],
            context["approval_id"],
        )
        with self.assertRaises(PermissionError):
            center.decide(
                "00000000-0000-0000-0000-000000000000",
                str(context["approval_id"]),
                token=self.system["identity_authority"].issue(
                    principal_id="other", role="APPROVER"
                ),
                approved=True,
            )
        token = self.system["identity_authority"].issue(
            principal_id="approval-center-researcher",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        decided = center.decide(
            self.engagement.engagement_id,
            str(context["approval_id"]),
            token=token,
            approved=True,
        )
        self.assertEqual(decided["state"], "APPROVED")
        self.assertEqual(decided["decided_by"], "approval-center-researcher")
        history = center.history(self.engagement.engagement_id)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["state"], "APPROVED")

    def test_local_report_profiles_validate_and_persist(self) -> None:
        from research_core.report_profiles import validate_body

        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        concise = self.system["reporting"].draft(
            str(finding["finding_id"]), profile="concise"
        )
        self.assertEqual(concise["profile"], "concise")
        detailed = self.system["reporting"].draft(
            str(finding["finding_id"]), profile="detailed"
        )
        self.assertEqual(detailed["profile"], "detailed")
        self.assertTrue(
            validate_body(str(detailed["body_markdown"]), "detailed")["complete"]
        )
        with self.assertRaises(ValueError):
            self.system["reporting"].draft(
                str(finding["finding_id"]), profile="unknown-profile"
            )

    def test_report_revision_history_preserves_versions(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        report = self.store.list_reports(self.engagement.engagement_id)[0]
        initial = self.system["reporting"].revisions(str(report["report_id"]))
        self.assertEqual([item["version"] for item in initial], [1])
        revised = self.system["reporting"].revise(
            str(report["report_id"]),
            body_markdown="# Revised report\n\n## Summary\n\nEvidence-backed revision.\n",
            reason="Clarified the evidence-backed summary.",
        )
        self.assertIn("Revised report", str(revised["body_markdown"]))
        revisions = self.system["reporting"].revisions(str(report["report_id"]))
        self.assertEqual([item["version"] for item in revisions], [1, 2])
        self.assertEqual(revisions[-1]["reason"], "Clarified the evidence-backed summary.")
        with self.assertRaises(ValueError):
            self.system["reporting"].revise(
                str(report["report_id"]),
                body_markdown="# Invalid",
                reason=" ",
            )
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "reports",
                    "revisions",
                    str(report["report_id"]),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        cli_revisions = json.loads(stream.getvalue())
        self.assertEqual([item["version"] for item in cli_revisions], [1, 2])
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "reports",
                    "show",
                    str(report["report_id"]),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        shown = json.loads(stream.getvalue())
        self.assertEqual(shown["revision_count"], 2)
        self.assertIn("profile", shown)
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                ["reports", "profiles", "--data-dir", str(self.root)]
            )
        self.assertEqual(code, 0)
        profiles = json.loads(stream.getvalue())
        self.assertEqual(
            {item["name"] for item in profiles},
            {"default", "concise", "detailed"},
        )

    def test_cli_evidence_view_and_redacted_export(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        result = self.system["execution"].execute(self._intent())
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "evidence",
                    "view",
                    self.engagement.engagement_id,
                    result.evidence_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(stream.getvalue())
        self.assertTrue(payload["redacted"])
        self.assertIn("mock-access-control", payload["content"])
        self.assertEqual(payload["sha256"], result.evidence_sha256)
        export_path = self.root / "cli-redacted-export.json"
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "evidence",
                    "export",
                    self.engagement.engagement_id,
                    "--output",
                    str(export_path),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertTrue(export_path.exists())
        self.assertEqual(export_path.stat().st_mode & 0o777, 0o600)
        other = self.store.create_engagement(
            "cli-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="fixture"
                )
            ],
        )
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "evidence",
                    "view",
                    other.engagement_id,
                    result.evidence_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 2)
        self.assertIn("does not belong", stream.getvalue())

    def test_learning_feedback_calibrates_recommendations(self) -> None:
        item = self.system["learning"].record(
            layer="TARGET",
            title="Tenant authorization observation",
            body="Tenant authorization checks apply to account records.",
            provenance="test:feedback",
            applicability="Engagement only",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        advisor = self.system["learning_advisor"]
        accepted = advisor.record_feedback(
            self.engagement.engagement_id,
            knowledge_id=str(item["knowledge_id"]),
            decision="ACCEPTED",
            reason="Used successfully in a local investigation.",
        )
        self.assertEqual(accepted["decision"], "ACCEPTED")
        advisor.record_feedback(
            self.engagement.engagement_id,
            knowledge_id=str(item["knowledge_id"]),
            decision="REJECTED",
            reason="Not applicable to this fixture context.",
        )
        history = advisor.feedback_history(str(item["knowledge_id"]))
        self.assertEqual(len(history), 2)
        report = advisor.recommend(
            self.engagement.engagement_id, "tenant authorization account", limit=5
        )
        recommendation = next(
            entry
            for entry in report["recommendations"]
            if entry["knowledge_id"] == item["knowledge_id"]
        )
        self.assertEqual(recommendation["accepted_feedback"], 1)
        self.assertEqual(recommendation["rejected_feedback"], 1)
        self.assertIn("feedback", recommendation["reason"])
        self.assertIn("freshness", recommendation["reason"])
        other = self.store.create_engagement(
            "feedback-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="fixture"
                )
            ],
        )
        with self.assertRaises(ValueError):
            advisor.record_feedback(
                other.engagement_id,
                knowledge_id=str(item["knowledge_id"]),
                decision="ACCEPTED",
                reason="Cross-Engagement feedback must fail.",
            )
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "knowledge",
                    "explain",
                    str(item["knowledge_id"]),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        explained = json.loads(stream.getvalue())
        self.assertEqual(explained["scope"], "TARGET")
        self.assertEqual(len(explained["feedback"]), 2)
        token = self.system["identity_authority"].issue(
            principal_id="feedback-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )
        token_path = self.root / "feedback.token"
        token_path.write_text(token, encoding="utf-8")
        token_path.chmod(0o600)
        stream = StringIO()
        with redirect_stdout(stream):
            code = main(
                [
                    "knowledge",
                    "feedback",
                    self.engagement.engagement_id,
                    str(item["knowledge_id"]),
                    "--decision",
                    "ACCEPTED",
                    "--reason",
                    "CLI feedback.",
                    "--token-file",
                    str(token_path),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        feedback = json.loads(stream.getvalue())
        self.assertEqual(feedback["decision"], "ACCEPTED")

    def test_adaptive_reassessment_and_exploration_allocation(self) -> None:
        from research_core.adaptive import AdaptiveInvestigationService
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        features = self.store.list_features(self.engagement.engagement_id)[:2]
        for feature in features:
            investigation = self.system["hunting"].start_feature_investigation(
                self.engagement.engagement_id,
                feature_id=feature["feature_id"],
                feature_model={"roles": ["account-a", "account-b"]},
            )
            self.system["hypothesis"].generate_for_investigation(
                self.engagement.engagement_id, str(investigation["investigation_id"])
            )
        adaptive = AdaptiveInvestigationService(
            self.store, self.system["hypothesis"]
        )
        result = adaptive.reassess(self.engagement.engagement_id)
        self.assertTrue(result["actions"])
        self.assertTrue(
            all(item["status"] == "PROPOSED" for item in result["actions"])
        )
        action_types = {item["action_type"] for item in result["actions"]}
        self.assertIn("PLAN_TEST", action_types)
        self.assertTrue(result["allocation"])
        allocation = result["allocation"]
        self.assertEqual(
            [item["score"] for item in allocation],
            sorted([item["score"] for item in allocation], reverse=True),
        )
        self.assertTrue(any(item["rationale"] for item in allocation))
        self.assertTrue(any(item["attempts"] == 0 for item in allocation))
        second = adaptive.reassess(self.engagement.engagement_id)
        self.assertEqual(
            len(second["actions"]),
            len(result["actions"]),
        )
        self.assertEqual(
            len(self.store.list_adaptive_actions(self.engagement.engagement_id)),
            len(result["actions"]),
        )
        plans_before = len(self.store.list_test_plans(self.engagement.engagement_id))
        applied = adaptive.apply_safe_actions(self.engagement.engagement_id)
        self.assertGreater(applied["applied_count"], 0)
        self.assertGreater(
            len(self.store.list_test_plans(self.engagement.engagement_id)),
            plans_before,
        )
        statuses = {
            item["status"]
            for item in self.store.list_adaptive_actions(
                self.engagement.engagement_id
            )
        }
        self.assertIn("APPLIED", statuses)

    def test_structured_critic_objections_block_and_resolve_report(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        verification = self.store.list_verifications(str(finding["finding_id"]))[-1]
        evidence_ids = json.loads(str(verification["evidence_ids_json"]))
        challenge = self.system["critic"].challenge(
            str(finding["finding_id"]),
            evidence_ids=evidence_ids,
            objections=[
                {
                    "category": "UNSUPPORTED_IMPACT",
                    "claim": "The impact statement exceeds the captured Evidence.",
                    "reason": "Only a synthetic record mismatch is shown.",
                    "recommended_resolution": "Narrow the impact claim or add Evidence.",
                }
            ],
            rationale="Structured adversarial challenge.",
        )
        self.assertEqual(len(challenge["objections"]), 1)
        objection = challenge["objections"][0]
        self.assertEqual(objection["status"], "OPEN")
        self.assertTrue(
            self.store.has_open_critic_objections(str(finding["finding_id"]))
        )
        self.assertFalse(
            self.system["reporting"].readiness(str(finding["finding_id"]))["ready"]
        )
        resolved = self.system["critic"].resolve_objection(
            str(objection["objection_id"]),
            resolution="Impact wording narrowed to the synthetic Evidence.",
        )
        self.assertEqual(resolved["status"], "RESOLVED")
        self.assertFalse(
            self.store.has_open_critic_objections(str(finding["finding_id"]))
        )
        self.assertFalse(
            self.system["reporting"].readiness(str(finding["finding_id"]))["ready"]
        )
        self.system["critic"].review(
            str(finding["finding_id"]),
            evidence_ids=evidence_ids,
            material_objection=False,
            objection="Objection resolved; no remaining material objection.",
        )
        self.assertTrue(
            self.system["reporting"].readiness(str(finding["finding_id"]))["ready"]
        )

        with self.assertRaises(ValueError):
            self.system["critic"].challenge(
                str(finding["finding_id"]),
                evidence_ids=["00000000-0000-0000-0000-000000000000"],
                objections=[
                    {
                        "category": "FOREIGN_EVIDENCE",
                        "claim": "Foreign Evidence claim.",
                        "reason": "Should be rejected.",
                    }
                ],
                rationale="Cross-Engagement objection must fail.",
            )

    def test_deep_verification_checks_baseline_and_alternate_evidence(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        verification = self.store.list_verifications(str(finding["finding_id"]))[-1]
        evidence_ids = json.loads(str(verification["evidence_ids_json"]))
        deep = self.system["verification"].verify_with_evidence(
            str(finding["finding_id"]),
            evidence_ids=evidence_ids,
            rationale="Deep baseline/alternate integration check.",
        )
        self.assertEqual(deep["outcome"], "VERIFIED")
        self.assertTrue(deep["checks"]["baseline_present"])
        self.assertTrue(deep["checks"]["alternate_present"])
        self.assertTrue(deep["checks"]["accounts_distinct"])
        self.assertTrue(deep["checks"]["owner_mismatch"])

        incomplete = self.system["verification"].verify_with_evidence(
            str(finding["finding_id"]),
            evidence_ids=[evidence_ids[0]],
            rationale="Incomplete evidence should not verify.",
        )
        self.assertNotEqual(incomplete["outcome"], "VERIFIED")
        self.assertFalse(incomplete["checks"]["alternate_present"])

    def test_hypothesis_split_merge_revision_and_lineage(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        parent = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )[0]
        children = self.system["hypothesis"].split_hypothesis(
            str(parent["hypothesis_id"]),
            children=[
                {
                    "title": "Split child one",
                    "claim": "Child one tests account ownership on the read path.",
                },
                {
                    "title": "Split child two",
                    "claim": "Child two tests tenant ownership on the update path.",
                },
            ],
            rationale="The parent claim combined two independently testable paths.",
        )
        self.assertEqual(len(children), 2)
        self.assertIsNotNone(
            self.store.get_hypothesis(str(parent["hypothesis_id"]))
        )
        lineage = self.store.list_hypothesis_lineage(self.engagement.engagement_id)
        self.assertEqual(
            sum(1 for item in lineage if item["relationship"] == "SPLIT_FROM"), 2
        )
        revised = self.system["hypothesis"].revise_hypothesis(
            str(children[0]["hypothesis_id"]),
            claim="Child one tests account ownership on a paginated read path.",
            confidence="HIGH",
            rationale="New endpoint detail narrowed the read path.",
        )
        self.assertEqual(revised["version"], 2)
        versions = self.store.list_hypothesis_versions(
            str(children[0]["hypothesis_id"])
        )
        self.assertGreaterEqual(len(versions), 2)
        merged = self.system["hypothesis"].merge_hypotheses(
            [str(item["hypothesis_id"]) for item in children],
            title="Merged ownership hypothesis",
            claim="Account and tenant ownership must both hold across read and update.",
            confidence="MEDIUM",
            rationale="Both children share the same authorization assumption and Evidence.",
        )
        self.assertNotEqual(merged["hypothesis_id"], parent["hypothesis_id"])
        merged_lineage = [
            item
            for item in self.store.list_hypothesis_lineage(
                self.engagement.engagement_id
            )
            if item["relationship"] == "MERGED_INTO"
        ]
        self.assertEqual(len(merged_lineage), 2)
        self.assertTrue(
            all(
                item["target_hypothesis_id"] == merged["hypothesis_id"]
                for item in merged_lineage
            )
        )

    def test_vulnerability_class_driven_hypotheses_are_contextual(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "File attachments"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id, str(investigation["investigation_id"])
        )
        class_hypotheses = [
            item
            for item in generated
            if "Vulnerability-class candidate" in str(item["claim"])
        ]
        self.assertTrue(class_hypotheses)
        combined = " ".join(str(item["claim"]) for item in class_hypotheses)
        self.assertIn("file_handling", combined)
        self.assertIn("Expected secure behavior", combined)
        quality = self.store.list_hypothesis_quality(
            self.engagement.engagement_id
        )
        class_ids = {str(item["hypothesis_id"]) for item in class_hypotheses}
        self.assertTrue(
            class_ids.issubset({str(item["hypothesis_id"]) for item in quality})
        )

    def test_learning_advisor_explains_target_and_global_recommendations(self) -> None:
        target = self.system["learning"].record(
            layer="TARGET",
            title="Tenant boundary observation",
            body="Compare tenant identifiers across account records.",
            provenance="test:learning-target",
            applicability="Engagement only",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        global_pattern = self.system["learning"].record(
            layer="PATTERN",
            title="Reusable tenant boundary pattern",
            body="Tenant identifiers require explicit ownership checks.",
            provenance="reviewed:global-pattern",
            applicability="Global pattern with review",
            confidence="MEDIUM",
        )
        other = self.store.create_engagement(
            "learning-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="fixture"
                )
            ],
        )
        self.system["learning"].record(
            layer="TARGET",
            title="Other tenant observation",
            body="Target-specific other-engagement fact.",
            provenance="test:learning-other",
            applicability="Other Engagement only",
            confidence="HIGH",
            engagement_id=other.engagement_id,
        )
        report = self.system["learning_advisor"].recommend(
            self.engagement.engagement_id, "tenant identifiers records", limit=5
        )
        ids = {item["knowledge_id"] for item in report["recommendations"]}
        self.assertIn(target["knowledge_id"], ids)
        self.assertIn(global_pattern["knowledge_id"], ids)
        self.assertEqual(len(ids), 2)
        explanation = self.system["learning_advisor"].explain(
            str(target["knowledge_id"])
        )
        self.assertEqual(explanation["scope"], "TARGET")
        self.assertEqual(explanation["provenance"], "test:learning-target")
        self.assertIn("matched", " ".join(
            item["reason"] for item in report["recommendations"]
        ))

    def test_protected_evidence_viewer_redacts_and_exports_safely(self) -> None:
        evidence_id, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_SENSITIVE_FIXTURE",
            raw_bytes=(
                b"GET /reset?token=SUPERSECRETTOKEN123456 HTTP/1.1\n"
                b"Authorization: Bearer abcdefghijklmnopqrstuvwxyz\n"
                b"user@example.test <script>alert(1)</script>\n"
            ),
            metadata={"fixture": True},
        )
        viewer = self.system["evidence_viewer"]
        view = viewer.view(
            principal_id="local-researcher",
            evidence_id=evidence_id,
            purpose="integration-view",
            max_bytes=40,
        )
        self.assertTrue(view["redacted"])
        self.assertTrue(view["truncated"])
        self.assertEqual(view["total_bytes"], len(
            self.system["evidence"].read_verified(evidence_id)
        ))
        page = viewer.view(
            principal_id="local-researcher",
            evidence_id=evidence_id,
            purpose="integration-view",
            offset=40,
            max_bytes=4096,
        )
        combined = str(view["content"]) + str(page["content"])
        self.assertNotIn("SUPERSECRETTOKEN123456", combined)
        self.assertNotIn("abcdefghijklmnopqrstuvwxyz", combined)
        self.assertNotIn("user@example.test", combined)
        rendered = viewer.render_html(view)
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("SUPERSECRETTOKEN123456", rendered)

        self.system["principals"].register(
            "limited-viewer",
            kind="AGENT",
            roles={"HYPOTHESIS"},
            engagement_ids={self.engagement.engagement_id},
        )
        with self.assertRaises(PermissionError):
            viewer.view(
                principal_id="limited-viewer",
                evidence_id=evidence_id,
                purpose="unauthorized-view",
            )
        with self.assertRaises(PermissionError):
            viewer.export_redacted(
                principal_id="limited-viewer",
                engagement_id=self.engagement.engagement_id,
                output_path=self.root / "limited-export.json",
            )
        exported = viewer.export_redacted(
            principal_id="local-researcher",
            engagement_id=self.engagement.engagement_id,
            output_path=self.root / "redacted-export.json",
        )
        self.assertTrue(exported["redacted"])
        content = (self.root / "redacted-export.json").read_text(encoding="utf-8")
        self.assertNotIn("SUPERSECRETTOKEN123456", content)
        self.assertEqual(
            (self.root / "redacted-export.json").stat().st_mode & 0o777, 0o600
        )

    def test_dashboard_json_and_html_expose_workflow_without_raw_evidence(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        html_path = self.system["dashboard"].export_html(
            self.engagement.engagement_id, self.root / "workflow.html"
        )
        text = html_path.read_text(encoding="utf-8")
        for heading in (
            "Applications",
            "Hypotheses",
            "Agent tasks",
            "Findings",
            "Reports",
            "Approval Center",
            "Open Critic objections",
            "Proposed adaptive actions",
            "Learning feedback",
            "Failed, blocked, or running tasks",
            "Recent system events",
        ):
            self.assertIn(heading, text)
        self.assertNotIn("ZETSENC", text)
        self.assertNotIn("mock-access-control", text)
        json_path = self.system["dashboard"].export_json(
            self.engagement.engagement_id, self.root / "workflow.json"
        )
        document = json.loads(json_path.read_text(encoding="utf-8"))
        for key in (
            "applications",
            "hypothesis_details",
            "test_plan_details",
            "attempt_details",
            "task_details",
            "evidence_details",
            "finding_details",
            "report_details",
            "approval_details",
            "open_objections",
            "adaptive_actions",
            "learning_feedback",
            "recovery_tasks",
        ):
            self.assertIn(key, document)
        self.assertGreater(document["counts"]["features"], 0)
        self.assertGreater(len(document["hypothesis_details"]), 0)
        self.assertGreater(len(document["task_details"]), 0)
        self.assertEqual(json_path.stat().st_mode & 0o777, 0o600)
        for command in ("approvals", "objections", "adaptive", "feedback", "recovery"):
            response = self.system["dashboard"].command(
                self.engagement.engagement_id, command
            )
            self.assertTrue(response["accepted"])

    def test_runtime_and_evidence_capture_failure_paths(self) -> None:
        from research_core.execution import ExecutionEngine

        class BoomRuntime:
            def execute(self, intent):
                raise OSError("synthetic runtime failure")

        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            BoomRuntime(),
        )
        result = engine.execute(self._intent())
        self.assertEqual(result.status, ExecutionStatus.EXECUTION_ERROR)
        self.assertIsNotNone(result.evidence_id)
        self.assertIn(b"runtime_error", self.system["evidence"].read_verified(result.evidence_id))
        self.assertIn(
            "EXECUTION_ERROR",
            {
                event["outcome"]
                for event in self.store.list_egress_events(
                    self.engagement.engagement_id
                )
            },
        )

        class FailingEvidenceStore:
            def save(self, **kwargs):
                raise OSError("synthetic evidence storage failure")

        failing_engine = ExecutionEngine(
            self.store,
            FailingEvidenceStore(),
            self.system["gateway"],
            __import__("research_core.execution", fromlist=["MockRuntime"]).MockRuntime(),
        )
        failed_capture = failing_engine.execute(self._intent())
        self.assertEqual(
            failed_capture.status, ExecutionStatus.EVIDENCE_CAPTURE_FAILED
        )
        self.assertIsNone(failed_capture.evidence_id)
        self.assertIn(
            "EVIDENCE_CAPTURE_FAILED",
            {
                event["outcome"]
                for event in self.store.list_egress_events(
                    self.engagement.engagement_id
                )
            },
        )

    def test_wildcard_exclusion_scope_through_execution_and_egress(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "scope-execution",
                [
                    ScopeRule.wildcard(
                        "*.example.test", source_reference="fixture wildcard"
                    ),
                    ScopeRule.from_origin(
                        "https://admin.example.test",
                        source_reference="fixture exclusion",
                    ).as_exclusion(),
                ],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            service = build_mock_system(store, Path(directory))

            def run(url: str):
                return service["execution"].execute(
                    OperationIntent(
                        engagement.engagement_id,
                        "GET",
                        url,
                        OperationClass.READ_ONLY,
                        "scope execution integration",
                    )
                )

            self.assertEqual(
                run("https://app.example.test/api/accounts/1").status,
                ExecutionStatus.COMPLETED,
            )
            for denied in (
                "https://example.test/api/accounts/1",
                "https://admin.example.test/api/accounts/1",
            ):
                result = run(denied)
                self.assertEqual(result.status, ExecutionStatus.BLOCKED_BY_POLICY)

    def test_scheduler_runs_are_serialized_and_cancellation_limits(self) -> None:
        from research_core.execution import ExecutionEngine, RuntimeExchange
        from research_core.scheduler import ExecutionScheduler, ScheduledOperation

        class SlowRuntime:
            def __init__(self):
                import threading

                self.lock = threading.Lock()
                self.active = 0
                self.max_active = 0

            def execute(self, intent):
                with self.lock:
                    self.active += 1
                    self.max_active = max(self.max_active, self.active)
                time.sleep(0.05)
                with self.lock:
                    self.active -= 1
                return RuntimeExchange(
                    request={"method": intent.method, "url": intent.url},
                    response={"status": 200, "fixture": True},
                )

        runtime = SlowRuntime()
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            runtime,
        )
        scheduler = ExecutionScheduler(engine, max_operations=2, max_per_origin=2)

        def run_one():
            return scheduler.run_queue(
                self.engagement.engagement_id,
                [ScheduledOperation(self._intent())],
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            reports = list(pool.map(lambda _: run_one(), range(2)))
        self.assertEqual(
            [len(report.executed) for report in reports], [1, 1]
        )
        self.assertEqual(runtime.max_active, 1)

        self.store.record_execution(
            operation_id="cancel-prepared",
            intent={
                "engagement_id": self.engagement.engagement_id,
                "method": "GET",
                "url": "https://app.example.test/api/accounts/1",
                "operation_class": "READ_ONLY",
                "purpose": "cancellation fixture",
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="cancellation fixture",
            evidence_id=None,
        )
        cancelled = self.store.cancel_operation(
            "cancel-prepared", reason="researcher cancelled before dispatch"
        )
        self.assertEqual(cancelled["execution_status"], "CANCELLED")
        self.store.record_execution(
            operation_id="cancel-started",
            intent={
                "engagement_id": self.engagement.engagement_id,
                "method": "GET",
                "url": "https://app.example.test/api/accounts/1",
                "operation_class": "READ_ONLY",
                "purpose": "in-flight cancellation fixture",
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="in-flight cancellation fixture",
            evidence_id=None,
        )
        self.store.transition_execution(
            "cancel-started",
            expected_status=ExecutionStatus.PREPARED,
            new_status=ExecutionStatus.STARTED,
        )
        with self.assertRaises(ValueError):
            self.store.cancel_operation(
                "cancel-started", reason="cannot cancel a started operation"
            )

    def test_cli_full_demo_and_dashboard_export_are_consistent(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO
        from research_core.cli import main

        stream = StringIO()
        with redirect_stdout(stream):
            code = main(["full-demo", "--data-dir", str(self.root / "cli")])
        self.assertEqual(code, 0)
        payload = json.loads(stream.getvalue())
        self.assertIn("network_request_sent", payload)
        self.assertFalse(payload["network_request_sent"])
        self.assertGreaterEqual(payload["orchestration"]["findings"], 1)
        report = self.system["dashboard"].export_html(
            self.engagement.engagement_id, self.root / "dashboard.html"
        )
        text = report.read_text(encoding="utf-8")
        self.assertIn("Mock-only view", text)
        self.assertNotIn("ZETSENC1", text)
        self.assertNotIn("mock-access-control", text)


if __name__ == "__main__":
    unittest.main()
