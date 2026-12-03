"""Phase 7 cross-process, operational, and contextual-reasoning tests."""
from __future__ import annotations

import json
import multiprocessing
import tempfile
import threading
import time
import unittest
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.entities import ReconDepth
from research_core.execution import CooperativeMockRuntime, ExecutionEngine
from research_core.factory import build_mock_system
from research_core.store import Store


def _request_cancellation_from_process(db_path: str, result_queue) -> None:
    store = Store(Path(db_path))
    for _ in range(600):
        operations = [
            item
            for item in store.list_execution_operations()
            if item["execution_status"] == "STARTED"
        ]
        if operations:
            store.request_operation_cancellation(
                str(operations[-1]["operation_id"]),
                requested_by="phase7-separate-process",
                reason="Phase 7 cross-process cancellation.",
            )
            result_queue.put("REQUESTED")
            return
        time.sleep(0.01)
    result_queue.put("NOT_FOUND")


def _claim_job_from_process(db_path: str, owner: str, barrier, result_queue) -> None:
    store = Store(Path(db_path))
    barrier.wait(timeout=10)
    job = store.claim_scheduler_job(owner, lease_seconds=60)
    result_queue.put(
        (owner, str(job["job_id"]) if job is not None else None)
    )


class Phase7IntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase7",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase7"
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
            name="Phase 7 Program",
            platform="local-fixture",
            source_reference="phase7",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.session = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-a",
            role="USER",
            tenant="tenant-a",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_cross_process_cancellation(self) -> None:
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            CooperativeMockRuntime(steps=200, step_delay=0.01),
            broker_required=False,
        )
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/health",
            OperationClass.READ_ONLY,
            "Phase 7 cross-process cancellation.",
            account_context="account-a",
            session_id=str(self.session["session_id"]),
        )
        outcome = {}

        def run() -> None:
            outcome["result"] = engine.execute(intent)

        thread = threading.Thread(target=run)
        thread.start()
        context = multiprocessing.get_context("spawn")
        result_queue = context.Queue()
        process = context.Process(
            target=_request_cancellation_from_process,
            args=(str(self.store.database_path), result_queue),
        )
        process.start()
        process.join(timeout=20)
        self.assertEqual(result_queue.get(timeout=5), "REQUESTED")
        thread.join(timeout=10)
        self.assertEqual(outcome["result"].status.value, "CANCELLED")
        cancellation = self.store.get_operation_cancellation(
            str(outcome["result"].operation_id)
        )
        self.assertEqual(
            cancellation["requested_by"], "phase7-separate-process"
        )
        self.assertEqual(cancellation["state"], "ACKNOWLEDGED")

    def test_queued_scheduler_job_cancellation(self) -> None:
        job = self.system["scheduler"].enqueue_campaign(
            self.engagement.engagement_id,
            max_rounds=1,
            dedup_key="phase7-cancel-job",
        )
        cancelled = self.store.request_scheduler_job_cancellation(
            str(job["job_id"]),
            requested_by="phase7-researcher",
            reason="Phase 7 queued cancellation.",
        )
        self.assertEqual(cancelled["state"], "CANCELLED")
        outcome = self.system["scheduler"].run_once(owner_id="phase7-worker")
        self.assertFalse(outcome["claimed"])

    def test_two_processes_cannot_claim_same_job(self) -> None:
        job = self.system["scheduler"].enqueue_campaign(
            self.engagement.engagement_id,
            max_rounds=1,
            dedup_key="phase7-claim",
        )
        context = multiprocessing.get_context("spawn")
        barrier = context.Barrier(2)
        result_queue = context.Queue()
        processes = [
            context.Process(
                target=_claim_job_from_process,
                args=(
                    str(self.store.database_path),
                    owner,
                    barrier,
                    result_queue,
                ),
            )
            for owner in ("phase7-owner-a", "phase7-owner-b")
        ]
        for process in processes:
            process.start()
        for process in processes:
            process.join(timeout=20)
        results = [result_queue.get(timeout=5) for _ in processes]
        claimed = [item for item in results if item[1] is not None]
        self.assertEqual(len(claimed), 1)
        self.assertEqual(claimed[0][1], job["job_id"])

    def test_roles_materially_change_generated_claim_context(self) -> None:
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = next(
            item
            for item in self.store.list_features(self.engagement.engagement_id)
            if item["name"] == "REST tenant administration"
        )
        investigation_a = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        hypotheses = self.system["hypothesis"].generate_for_investigation(
            self.engagement.engagement_id,
            str(investigation_a["investigation_id"]),
        )
        scoped = [
            json.loads(str(item["claim_scope_json"]))
            for item in hypotheses
            if json.loads(str(item["claim_scope_json"])).get("dimensions")
        ]
        self.assertTrue(scoped)
        dimensions = scoped[0]["dimensions"]
        self.assertIn("account-a", json.dumps(dimensions))
        self.assertIn("account-b", json.dumps(dimensions))

    def test_health_cli_reports_mock_only_state(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(["health", "--data-dir", str(self.root)])
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["status"], "PASS")
        self.assertFalse(payload["checks"]["live_adapters"]["enabled"])

    def test_new_class_fixtures_are_readiness_supported(self) -> None:
        from research_core.class_mock import CLASS_FIXTURES

        for class_key, fixture in CLASS_FIXTURES.items():
            status = self.system["class_readiness"].status(fixture.subclass_id)
            self.assertTrue(status["runtime_supported"], class_key)


if __name__ == "__main__":
    unittest.main()
