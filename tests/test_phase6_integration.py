"""Phase 6 integration tests: adapter path, scheduler, cancellation, classes."""
from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from pathlib import Path

from research_core.claim_integrity import synthetic_class_claim_scope
from research_core.class_mock import CLASS_FIXTURES, SyntheticClassRuntime
from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.entities import ReconDepth
from research_core.execution import CooperativeMockRuntime, ExecutionEngine
from research_core.factory import build_mock_system
from research_core.store import Store


class Phase6IntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase6",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase6"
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
            name="Phase 6 Program",
            platform="local-fixture",
            source_reference="phase6",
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

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _class_feature(self):
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        return next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "Synthetic class fixtures"
        )

    def test_target_execution_traverses_adapter_contract(self) -> None:
        result = self.system["execution"].execute(
            OperationIntent(
                self.engagement.engagement_id,
                "GET",
                "https://app.example.test/api/rest/accounts/account-a",
                OperationClass.READ_ONLY,
                "Phase 6 adapter path test.",
                account_context="account-a",
                session_id=str(self.session_a["session_id"]),
            ),
            runtime_key="rest_api",
        )
        self.assertEqual(result.status.value, "COMPLETED")
        payload = json.loads(
            self.system["evidence"].read_verified(str(result.evidence_id))
        )
        self.assertEqual(
            payload["request"]["adapter_id"],
            "mock-target-http-runtime-bridge",
        )
        event_types = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("ADAPTER_CALL_COMPLETED", event_types)

    def test_scheduler_leases_dedup_and_notifications(self) -> None:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.system["handoff"].build(self.engagement.engagement_id)
        first = self.system["scheduler"].enqueue_campaign(
            self.engagement.engagement_id,
            max_rounds=1,
            max_actions=2,
            total_action_budget=2,
            dedup_key="phase6-once",
        )
        second = self.system["scheduler"].enqueue_campaign(
            self.engagement.engagement_id,
            max_rounds=1,
            max_actions=2,
            total_action_budget=2,
            dedup_key="phase6-once",
        )
        self.assertEqual(first["job_id"], second["job_id"])
        outcome = self.system["scheduler"].run_once(owner_id="phase6-worker")
        self.assertTrue(outcome["claimed"])
        self.assertEqual(outcome["job"]["state"], "COMPLETED")
        self.assertGreaterEqual(
            len(self.system["campaign"].list_campaigns(
                self.engagement.engagement_id
            )),
            1,
        )
        status = self.system["scheduler"].status(
            self.engagement.engagement_id
        )
        self.assertGreaterEqual(len(status["jobs"]), 1)

        notification = self.system["notifications"].notify(
            self.engagement.engagement_id,
            event_type="PHASE6_TEST",
            title="Test notification",
            body="Persistent notification fixture.",
            severity="WARNING",
            dedup_key="phase6-notification",
        )
        self.assertEqual(notification["state"], "UNACKNOWLEDGED")
        acknowledged = self.system["notifications"].acknowledge(
            str(notification["notification_id"]),
            acknowledged_by="phase6-researcher",
        )
        self.assertEqual(acknowledged["state"], "ACKNOWLEDGED")

    def test_expired_scheduler_lease_is_reclaimed(self) -> None:
        job = self.system["scheduler"].enqueue_campaign(
            self.engagement.engagement_id,
            max_rounds=1,
            dedup_key="phase6-lease",
        )
        first = self.store.claim_scheduler_job(
            "owner-a", lease_seconds=60, job_type="CAMPAIGN_LOOP"
        )
        self.assertEqual(first["job_id"], job["job_id"])
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE scheduler_jobs SET lease_until = ? WHERE job_id = ?",
                ("2000-01-01T00:00:00+00:00", job["job_id"]),
            )
        second = self.store.claim_scheduler_job(
            "owner-b", lease_seconds=60, job_type="CAMPAIGN_LOOP"
        )
        self.assertEqual(second["job_id"], job["job_id"])
        self.assertEqual(second["owner_id"], "owner-b")
        self.assertEqual(int(second["attempts"]), 2)

    def test_scheduler_blocks_paused_engagement(self) -> None:
        self.store.pause_engagement(
            self.engagement.engagement_id, reason="phase6 scheduler pause"
        )
        self.system["scheduler"].enqueue_campaign(
            self.engagement.engagement_id,
            max_rounds=1,
            dedup_key="phase6-paused",
        )
        outcome = self.system["scheduler"].run_once(owner_id="phase6-worker")
        self.assertTrue(outcome["claimed"])
        self.assertEqual(outcome["job"]["state"], "BLOCKED")
        notifications = self.system["notifications"].list(
            self.engagement.engagement_id, unacknowledged_only=True
        )
        self.assertTrue(
            any(item["event_type"] == "SCHEDULER_JOB_BLOCKED" for item in notifications)
        )

    def test_cooperative_cancellation_during_runtime(self) -> None:
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            CooperativeMockRuntime(steps=100, step_delay=0.01),
            broker_required=False,
        )
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/health",
            OperationClass.READ_ONLY,
            "Phase 6 cooperative cancellation.",
            account_context="account-a",
            session_id=str(self.session_a["session_id"]),
        )
        outcome: dict[str, object] = {}

        def run() -> None:
            outcome["result"] = engine.execute(intent)

        thread = threading.Thread(target=run)
        thread.start()
        operation = None
        for _ in range(200):
            operations = [
                item
                for item in self.store.list_execution_operations(
                    self.engagement.engagement_id
                )
                if item["execution_status"] == "STARTED"
            ]
            if operations:
                operation = operations[-1]
                break
            time.sleep(0.01)
        self.assertIsNotNone(operation)
        engine.request_cancellation(
            str(operation["operation_id"]),
            requested_by="phase6-researcher",
            reason="phase6 cancellation",
        )
        thread.join(timeout=5)
        result = outcome["result"]
        self.assertEqual(result.status.value, "CANCELLED")
        self.assertTrue(result.evidence_id)
        cancellation = self.store.get_operation_cancellation(
            str(operation["operation_id"])
        )
        self.assertEqual(cancellation["state"], "ACKNOWLEDGED")
        payload = json.loads(
            self.system["evidence"].read_verified(str(result.evidence_id))
        )
        self.assertEqual(payload["runtime_error"], "OperationCancelled")

    def test_each_approved_class_fixture_executes_and_verifies(self) -> None:
        feature = self._class_feature()
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        for class_key in CLASS_FIXTURES:
            scope = synthetic_class_claim_scope(
                feature_name=str(feature["name"]), class_key=class_key
            )
            hypothesis = self.store.create_hypothesis(
                self.engagement.engagement_id,
                investigation_id=str(investigation["investigation_id"]),
                title=f"Phase 6 class claim: {class_key}",
                claim=f"Phase 6 synthetic {class_key} claim.",
                mode="EVIDENCE",
                confidence="MEDIUM",
                evidence_ids=[str(feature["evidence_id"])],
                rationale="Phase 6 class fixture test.",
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
                notes="Phase 6 class fixture.",
            )
            result = self.system["orchestrator"]._execute_claim_probe(
                self.engagement.engagement_id,
                feature,
                self.store.get_application(str(feature["application_id"])),
                attempt,
                self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
                baseline_session_id=str(self.session_a["session_id"]),
                alternate_session_id=str(self.session_b["session_id"]),
            )
            self.assertIsNotNone(result, class_key)
            self.assertIsNotNone(result.get("finding_id"), class_key)
            completed = self.store.get_test_attempt(
                str(attempt["test_attempt_id"])
            )
            self.assertEqual(completed["result"], "SUPPORTED", class_key)
            if class_key == "path_traversal":
                from research_core.claim_integrity import (
                    ConclusionVerificationService,
                )

                verification = self.system["verification"].verify_claim_evidence(
                    str(result["finding_id"]),
                    scope=scope,
                    evidence_ids=[
                        str(item) for item in result["evidence_ids"]
                    ],
                    rationale="Phase 6 class coverage verification.",
                )
                self.assertEqual(verification["outcome"], "VERIFIED")
                ConclusionVerificationService(
                    self.store, self.system["evidence"]
                ).verify(str(hypothesis["hypothesis_id"]))
                self.system["hypothesis"].evaluate_conclusion(
                    str(hypothesis["hypothesis_id"])
                )
                recorded = self.system["coverage_evidence"].record_conclusion(
                    str(hypothesis["hypothesis_id"]),
                    actor="phase6-researcher",
                    integration_tested=True,
                )
                self.assertTrue(recorded["recorded"])
                vector = self.system["coverage"].get_vector("SRF-03")
                self.assertIn(
                    vector["vector"]["mock_runtime_defined"],
                    {"MOCK_TESTED", "INTEGRATION_TESTED"},
                )

    def test_secure_class_runtime_produces_negative_result(self) -> None:
        feature = self._class_feature()
        secure_runtime = SyntheticClassRuntime(secure=True)
        secure_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            secure_runtime,
            broker_required=False,
            runtimes={"class_mock": secure_runtime},
        )
        self.system["orchestrator"].execution_engine = secure_engine
        scope = synthetic_class_claim_scope(
            feature_name=str(feature["name"]), class_key="path_traversal"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Phase 6 secure traversal",
            claim="Secure traversal fixture must be blocked.",
            mode="EVIDENCE",
            confidence="MEDIUM",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="Phase 6 secure class fixture.",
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
            notes="Phase 6 secure class fixture.",
        )
        result = self.system["orchestrator"]._execute_claim_probe(
            self.engagement.engagement_id,
            feature,
            self.store.get_application(str(feature["application_id"])),
            attempt,
            self.store.get_hypothesis(str(hypothesis["hypothesis_id"])),
            baseline_session_id=str(self.session_a["session_id"]),
            alternate_session_id=str(self.session_b["session_id"]),
        )
        self.assertIsNone(result)
        self.assertEqual(
            self.store.get_test_attempt(str(attempt["test_attempt_id"]))[
                "result"
            ],
            "NOT_SUPPORTED",
        )

    def test_report_traceability_preserves_claim_and_evidence(self) -> None:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        self.system["handoff"].build(self.engagement.engagement_id)
        self.system["orchestrator"].run_mock_engagement(
            self.engagement.engagement_id
        )
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        trace = self.system["reporting"].traceability(
            str(finding["finding_id"])
        )
        self.assertEqual(trace["engagement_id"], self.engagement.engagement_id)
        self.assertIsNotNone(trace["hypothesis"])
        self.assertIsNotNone(trace["test_attempt"])
        self.assertIsNotNone(trace["test_plan"])
        self.assertIsNotNone(trace["verification"])
        self.assertTrue(trace["evidence"])
        self.assertTrue(trace["reports"])
        self.assertFalse(trace["submission_enabled"])
        for item in trace["evidence"]:
            self.assertEqual(item["engagement_id"], self.engagement.engagement_id)

    def test_checkpoint_includes_scheduler_and_notifications(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["scheduler"].enqueue_campaign(
            self.engagement.engagement_id,
            max_rounds=1,
            dedup_key="phase6-checkpoint",
        )
        self.system["notifications"].notify(
            self.engagement.engagement_id,
            event_type="PHASE6_CHECKPOINT",
            title="Checkpoint notification",
            body="Persistent checkpoint fixture.",
            dedup_key="phase6-checkpoint-notification",
        )
        service = CheckpointService(self.store, self.system["evidence"])
        checkpoint = service.create(self.engagement.engagement_id)
        inspected = service.inspect(checkpoint.checkpoint_id)
        self.assertTrue(inspected["state"]["scheduler_jobs"])
        self.assertTrue(inspected["state"]["notifications"])
        restored = service.restore_live_state(checkpoint.checkpoint_id)
        self.assertGreaterEqual(restored["verified_scheduler_jobs"], 1)
        self.assertGreaterEqual(restored["verified_notifications"], 1)

    def test_dashboard_and_cli_expose_scheduler_notifications(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        self.system["notifications"].notify(
            self.engagement.engagement_id,
            event_type="PHASE6_UI",
            title="UI notification",
            body="UI fixture.",
            dedup_key="phase6-ui-notification",
        )
        summary = self.system["dashboard"].summary(
            self.engagement.engagement_id
        )
        self.assertIn("scheduler", summary)
        self.assertIn("notifications", summary)
        self.assertIn("jobs", summary["scheduler"])
        self.assertIn("recent", summary["notifications"])
        for arguments in (
            ["scheduler", "status", self.engagement.engagement_id],
            ["notifications", "list", self.engagement.engagement_id],
        ):
            output = StringIO()
            with redirect_stdout(output):
                code = main(arguments + ["--data-dir", str(self.root)])
            self.assertEqual(code, 0)
            self.assertTrue(output.getvalue().strip())

    def test_invalid_synthetic_payload_does_not_execute(self) -> None:
        fixture = CLASS_FIXTURES["sql_injection"]
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test" + fixture.path,
            OperationClass.READ_ONLY,
            "Phase 6 invalid payload.",
            account_context="account-a",
            session_id=str(self.session_a["session_id"]),
            request_headers=(
                ("X-Mock-Class", "sql_injection"),
                ("X-Mock-Payload", "arbitrary-attacker-payload"),
            ),
        )
        result = self.system["execution"].execute(intent, runtime_key="class_mock")
        self.assertEqual(result.status.value, "COMPLETED")
        body = json.loads(
            self.system["evidence"].read_verified(str(result.evidence_id))
        )["response"]["body"]
        decoded = json.loads(body)
        self.assertEqual(decoded["reason"], "invalid_synthetic_payload_marker")
        self.assertFalse(decoded["vulnerable"])


if __name__ == "__main__":
    unittest.main()
