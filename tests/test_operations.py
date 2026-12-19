from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.agents import AgentTaskManager, ModelRegistry
from research_core.cli import main
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.entities import AgentRole
from research_core.execution import (
    ExecutionEngine,
    MockAccessControlRuntime,
    MockBrowserRuntime,
    MockRuntime,
    MockScriptRuntime,
    MockToolRuntime,
)
from research_core.dispatch import DispatchDenied, dispatch_grant
from research_core.factory import build_mock_system
from research_core.learning import ReportOutcomeIntelligence
from research_core.coverage import CoverageService
from research_core.mock_targets import MockTargetRegistry
from research_core.investigation_loop import InvestigationLoopAdvisor
from research_core.recon import ReconEngine
from research_core.recovery import RecoveryService
from research_core.sensitive_data import SensitiveDataAnalyzer
from research_core.verification import ChainVerificationService
from research_core.scheduler import ExecutionScheduler, ScheduledOperation
from research_core.store import EvidenceStore, Store


class OperationsLayerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "operations",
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

    def _intent(self, variation: str = "baseline") -> OperationIntent:
        return OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/accounts/1",
            OperationClass.READ_ONLY,
            "operations test",
            account_context="account-a",
            variation=variation,
        )

    def test_agent_runtime_rejects_invalid_outputs_without_stuck_tasks(self) -> None:
        runtime = self.system["agent_runtime"]
        manager = self.system["agents"]
        for index, value in enumerate((None, ["not an object"], {"bad": object()}, {"bad": float("nan")})):
            with self.subTest(index=index):
                name = f"invalid-output-{index}"
                runtime.register(name, lambda payload, value=value: value)
                task = manager.queue(
                    self.engagement.engagement_id,
                    role=AgentRole.HYPOTHESIS,
                    task_type=name,
                    task_input={},
                )
                task_id = str(task["task_id"])
                result = runtime.run_task(task_id)
                self.assertEqual(result.state, "FAILED")
                self.assertEqual(self.store.get_agent_task(task_id)["state"], "FAILED")
                self.assertEqual(self.store.list_task_attempts(task_id)[-1]["state"], "FAILED")

    def test_scheduler_enforces_queue_limit_and_stop_conditions(self) -> None:
        scheduler = ExecutionScheduler(self.system["execution"], max_operations=1)
        with self.assertRaisesRegex(ValueError, "exceeds"):
            scheduler.run_queue(
                self.engagement.engagement_id,
                [ScheduledOperation(self._intent()), ScheduledOperation(self._intent())],
            )
        self.store.set_global_kill_switch(True, reason="scheduler stop test")
        report = scheduler.run_queue(
            self.engagement.engagement_id,
            [ScheduledOperation(self._intent())],
        )
        self.assertEqual(len(report.executed), 0)
        self.assertEqual(report.skipped, 1)
        self.assertIn("kill switch", report.stop_reason or "")

    def test_pipeline_records_independent_review_provenance(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        invocations = self.store.list_model_invocations(
            self.engagement.engagement_id
        )
        self.assertGreaterEqual(len(invocations), 2)
        kinds = {item["task_type"] for item in invocations}
        self.assertIn("verification", kinds)
        self.assertIn("critic", kinds)
        reviews = [
            event
            for event in self.store.list_system_events(self.engagement.engagement_id)
            if event["event_type"] == "INDEPENDENT_REVIEW_COMPLETED"
        ]
        self.assertGreaterEqual(len(reviews), 2)
        payload = json.loads(str(reviews[0]["payload_json"]))
        self.assertIn("content_sha256", payload)
        self.assertEqual(payload["provider"], "local-deterministic")
    def test_feature_review_records_independent_review_provenance(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a"]},
        )
        review = self.system["feature_reviewer"].review(
            str(investigation["investigation_id"])
        )
        self.assertIn(review["outcome"], {"READY_TO_CLOSE", "REQUIRES_FURTHER_INVESTIGATION"})
        invocations = self.store.list_model_invocations(
            self.engagement.engagement_id
        )
        self.assertTrue(any(item["task_type"] == "hypothesis" for item in invocations))
        events = self.store.list_system_events(self.engagement.engagement_id)
        feature_events = [
            json.loads(str(event["payload_json"]))
            for event in events
            if event["event_type"] == "INDEPENDENT_REVIEW_COMPLETED"
        ]
        self.assertTrue(
            any(payload["review_kind"] == "FEATURE_REVIEW" for payload in feature_events)
        )

    def test_model_gateway_records_telemetry_and_uses_fallback(self) -> None:
        from research_core.providers import ModelGateway

        class FailingProvider:
            name = "failing-local"

            def complete(self, request):
                raise RuntimeError("synthetic provider failure")

        gateway = self.system["model_gateway"]
        response = gateway.complete(
            self.engagement.engagement_id,
            task_type="critic",
            prompt="Challenge the evidence claim.",
            context={
                "evidence_summary": "mock evidence summary",
                "authorization_header": "must-not-be-forwarded",
            },
        )
        self.assertIn("Deterministic local analysis", response.content)
        telemetry = gateway.telemetry(self.engagement.engagement_id)
        self.assertEqual(telemetry["invocations"], 1)
        self.assertEqual(telemetry["failures"], 0)
        self.assertEqual(telemetry["cost_usd"], 0.0)

        fallback_gateway = ModelGateway(
            self.store,
            providers=[FailingProvider(), gateway.providers[0]],
        )
        fallback = fallback_gateway.complete(
            self.engagement.engagement_id,
            task_type="verification",
            prompt="Review this verification claim.",
        )
        self.assertEqual(fallback.provider, "local-deterministic")
        fallback_telemetry = fallback_gateway.telemetry(
            self.engagement.engagement_id
        )
        self.assertEqual(fallback_telemetry["failures"], 1)
        self.assertEqual(fallback_telemetry["fallbacks"], 1)

    def test_event_dispatcher_advances_durable_offset(self) -> None:
        dispatcher = self.system["events_dispatcher"]
        seen: list[dict[str, object]] = []
        dispatcher.subscribe("RECON_COMPLETED", seen.append)
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        first = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="orchestration-test"
        )
        self.assertGreater(first.consumed, 0)
        self.assertEqual(first.handled, 1)
        self.assertEqual(len(seen), 1)
        self.assertIn("assets", seen[0])
        second = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="orchestration-test"
        )
        self.assertEqual(second.consumed, 0)
        self.assertEqual(second.last_rowid, first.last_rowid)

    def test_event_dispatcher_stops_on_handler_failure(self) -> None:
        dispatcher = self.system["events_dispatcher"]

        def failing(payload: dict[str, object]) -> None:
            raise RuntimeError("synthetic handler failure")

        dispatcher.subscribe("RECON_COMPLETED", failing)
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        report = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="failing-consumer"
        )
        self.assertEqual(report.failures, 1)
        self.assertIn("RuntimeError", report.stop_reason or "")
        offset = self.store.get_consumer_offset(
            "failing-consumer", self.engagement.engagement_id
        )
        self.assertEqual(offset, report.last_rowid)
        with self.store._connect() as connection:
            recon_rowid = connection.execute(
                "SELECT MIN(rowid) AS rowid FROM system_events "
                "WHERE engagement_id = ? AND event_type = 'RECON_COMPLETED'",
                (self.engagement.engagement_id,),
            ).fetchone()["rowid"]
        self.assertLess(offset, recon_rowid)

    def test_dispatcher_drains_backlog_so_tail_lifecycle_event_is_not_starved(
        self,
    ) -> None:
        dispatcher = self.system["events_dispatcher"]
        seen: list[str] = []
        dispatcher.subscribe("TAIL_LIFECYCLE_TEST", seen.append)
        # Publish a backlog larger than the former 100-event batch, then the
        # lifecycle event last. A single dispatch must still reach the tail.
        for index in range(150):
            self.store.publish_event(
                self.engagement.engagement_id,
                event_type="BACKLOG_TEST",
                aggregate_type="engagement",
                aggregate_id=self.engagement.engagement_id,
                payload={"sequence": index},
            )
        self.store.publish_event(
            self.engagement.engagement_id,
            event_type="TAIL_LIFECYCLE_TEST",
            aggregate_type="engagement",
            aggregate_id=self.engagement.engagement_id,
            payload={"final": True},
        )
        report = dispatcher.dispatch(
            self.engagement.engagement_id, consumer_name="tail-consumer"
        )
        self.assertEqual(len(seen), 1)
        self.assertEqual(seen[0], {"final": True})
        self.assertEqual(report.handled, 1)
        self.assertEqual(report.failures, 0)

    def test_scheduler_enforces_time_window_limit(self) -> None:
        scheduler = ExecutionScheduler(
            self.system["execution"],
            max_operations=5,
            max_per_origin=5,
            max_per_window=2,
            window_seconds=60,
        )
        operations = [ScheduledOperation(self._intent()) for _ in range(3)]
        report = scheduler.run_queue(self.engagement.engagement_id, operations)
        self.assertEqual(len(report.executed), 2)
        self.assertEqual(report.skipped, 1)
        self.assertIn("Time-window operation limit", report.stop_reason or "")
        scheduler._window.clear()
        refreshed = scheduler.run_queue(
            self.engagement.engagement_id, [ScheduledOperation(self._intent())]
        )
        self.assertEqual(len(refreshed.executed), 1)

    def test_recovery_marks_started_operations_without_replay(self) -> None:
        operation_id = "recovery-fixture"
        self.store.record_execution(
            operation_id=operation_id,
            intent={
                "engagement_id": self.engagement.engagement_id,
                "method": "GET",
                "url": "https://app.example.test/api/accounts/1",
                "operation_class": "READ_ONLY",
                "purpose": "recovery fixture",
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="local fixture",
            evidence_id=None,
        )
        self.store.transition_execution(
            operation_id,
            expected_status=ExecutionStatus.PREPARED,
            new_status=ExecutionStatus.STARTED,
        )
        recovery = RecoveryService(self.store).recover_started_operations(
            self.engagement.engagement_id
        )
        self.assertEqual(recovery.marked, (operation_id,))
        operation = self.store.get_execution_operation(operation_id)
        self.assertEqual(
            operation["execution_status"],
            ExecutionStatus.RECOVERY_REQUIRED.value,
        )
        events = self.store.get_execution_events(operation_id)
        self.assertEqual(events[-1]["to_status"], "RECOVERY_REQUIRED")

    def test_agent_task_manager_selects_model_without_calling_provider(self) -> None:
        manager = AgentTaskManager(self.store, ModelRegistry())
        task = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HUNTING,
            task_type="hypothesis",
            task_input={"feature_id": "fixture"},
        )
        self.assertEqual(task["state"], "READY")
        output = json.loads(task["output_json"])
        self.assertEqual(output["selected_model"], "local-reasoning")

    def test_dashboard_reports_counts_and_command_intake(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        # run_mock_engagement moves the Engagement to AWAITING_RESEARCHER.
        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        self.assertGreaterEqual(summary["counts"]["findings"], 1)
        self.assertGreaterEqual(summary["counts"]["reports"], 1)
        command = self.system["dashboard"].command(
            self.engagement.engagement_id, "resume"
        )
        self.assertTrue(command["accepted"])
        self.assertEqual(command["state"], "ACTIVE")

    def test_report_outcome_intelligence_records_lessons_learned(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        report = self.store.list_reports(self.engagement.engagement_id)[0]
        outcome = ReportOutcomeIntelligence(
            self.store, self.system["learning"]
        ).record_outcome(
            report["report_id"],
            status="DUPLICATE",
            triager_message="Local synthetic duplicate.",
            analysis="Mock outcome only; not evidence of a live-target result.",
        )
        self.assertEqual(outcome["status"], "DUPLICATE")
        self.assertIn("DUPLICATE", outcome["categories"])
        classified = ReportOutcomeIntelligence.classify(
            "Duplicate of prior report; impact is not sufficiently demonstrated."
        )
        self.assertIn("DUPLICATE", classified)
        self.assertIn("WEAK_IMPACT", classified)
        lessons = [
            item
            for item in self.store.list_knowledge_items(self.engagement.engagement_id)
            if item["layer"] == "LESSONS"
        ]
        self.assertEqual(len(lessons), 1)

    def test_mock_runtime_families_are_deterministic_and_networkless(self) -> None:
        intent = self._intent()
        runtimes = (
            MockRuntime(),
            MockBrowserRuntime(),
            MockToolRuntime(),
            MockScriptRuntime(),
            MockAccessControlRuntime(),
        )
        with self.assertRaises(DispatchDenied):
            runtimes[0].execute(intent)
        with dispatch_grant("runtime-family-test"):
            for runtime in runtimes:
                first = runtime.execute(intent).response
                second = runtime.execute(intent).response
                self.assertEqual(first, second)
                self.assertNotIn(
                    "http", json.dumps(first).lower().replace("mock-http", "")
                )

    def test_disproven_hypothesis_reopens_only_with_new_evidence(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        hypotheses = self.store.list_hypotheses(self.engagement.engagement_id)
        hypothesis = hypotheses[0]
        self.store.update_hypothesis(
            hypothesis["hypothesis_id"],
            conclusion="DISPROVEN",
            lifecycle="CONCLUDED",
            rationale="Synthetic disproven fixture.",
        )
        feature = self.store.get_feature(hypothesis["feature_id"])
        with self.assertRaisesRegex(ValueError, "new Evidence"):
            self.system["hypothesis"].reopen(
                hypothesis["hypothesis_id"],
                new_evidence_ids=[],
                rationale="No new evidence.",
            )
        reopened = self.system["hypothesis"].reopen(
            hypothesis["hypothesis_id"],
            new_evidence_ids=[feature["evidence_id"]],
            rationale="New mock evidence requires reassessment.",
        )
        self.assertEqual(reopened["conclusion"], "UNRESOLVED")
        self.assertEqual(reopened["lifecycle"], "READY_FOR_TESTING")

    def test_account_session_must_belong_to_engagement_and_be_authenticated(self) -> None:
        other = self.store.create_engagement(
            "other session engagement",
            [
                ScopeRule.from_origin(
                    "https://other.example.test",
                    source_reference="fixture",
                )
            ],
        )
        foreign_session = self.store.create_account_session(
            other.engagement_id,
            label="foreign",
            role="USER",
            tenant="tenant-x",
        )
        foreign_intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/accounts/1",
            OperationClass.READ_ONLY,
            "cross-engagement session test",
            session_id=foreign_session["session_id"],
        )
        blocked = self.system["execution"].execute(foreign_intent)
        self.assertEqual(blocked.status, ExecutionStatus.BLOCKED_BY_POLICY)

        pending_session = self.store.create_account_session(
            self.engagement.engagement_id,
            label="pending",
            role="USER",
            tenant="tenant-a",
            auth_state="PENDING",
        )
        pending_intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/accounts/1",
            OperationClass.READ_ONLY,
            "unauthenticated session test",
            session_id=pending_session["session_id"],
        )
        blocked = self.system["execution"].execute(pending_intent)
        self.assertEqual(blocked.status, ExecutionStatus.BLOCKED_BY_POLICY)

    def test_policy_snapshot_insulates_active_scope_from_later_rule_edits(self) -> None:
        decision_before = self.system["policy"].evaluate(self._intent())
        self.assertEqual(decision_before.outcome.value, "ALLOW")
        self.assertIsNotNone(decision_before.policy_snapshot_id)
        with self.store._connect() as connection:
            connection.execute(
                "UPDATE scope_rules SET host = 'changed.example.test' "
                "WHERE engagement_id = ?",
                (self.engagement.engagement_id,),
            )
        decision_after = self.system["policy"].evaluate(self._intent())
        self.assertEqual(decision_after.outcome.value, "ALLOW")
        self.assertEqual(
            decision_after.policy_snapshot_id,
            decision_before.policy_snapshot_id,
        )

    def test_approval_records_approver_and_rejects_empty_identity(self) -> None:
        intent = OperationIntent(
            self.engagement.engagement_id,
            "POST",
            "https://app.example.test/api/accounts/1",
            OperationClass.STATE_CHANGING,
            "approval identity test",
        )
        self.system["execution"].execute(intent)
        with self.store._connect() as connection:
            approval = connection.execute(
                "SELECT * FROM approvals WHERE engagement_id = ?",
                (self.engagement.engagement_id,),
            ).fetchone()
        with self.assertRaisesRegex(ValueError, "approver identity"):
            self.store.decide_approval(
                approval["approval_id"], approved=True, approver=""
            )
        decided = self.store.decide_approval(
            approval["approval_id"], approved=True, approver="researcher-a"
        )
        self.assertEqual(decided["decided_by"], "researcher-a")

    def test_scheduler_per_origin_limit_stops_remaining_operations(self) -> None:
        scheduler = ExecutionScheduler(
            self.system["execution"], max_operations=4, max_per_origin=1
        )
        report = scheduler.run_queue(
            self.engagement.engagement_id,
            [ScheduledOperation(self._intent()), ScheduledOperation(self._intent())],
        )
        self.assertEqual(len(report.executed), 1)
        self.assertEqual(report.skipped, 1)
        self.assertIn("Per-origin", report.stop_reason or "")

    def test_checkpoint_records_state_without_replay(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["recon"].run(self.engagement.engagement_id)
        checkpoint = CheckpointService(self.store).create(self.engagement.engagement_id)
        state = CheckpointService(self.store).inspect(checkpoint.checkpoint_id)
        self.assertFalse(state["replay_permitted"])
        self.assertGreaterEqual(state["state"]["counts"]["features"], 1)
        self.assertEqual(
            len(self.store.list_checkpoints(self.engagement.engagement_id)), 1
        )

    def test_cli_search_relationships_and_checkpoints_are_available(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        for argv in (
            ["search", self.engagement.engagement_id, "account"],
            ["relationships", self.engagement.engagement_id],
            ["assets", "rank", self.engagement.engagement_id],
            ["coverage", self.engagement.engagement_id],
            ["knowledge", "search", self.engagement.engagement_id, "mock"],
            ["checkpoints", "create", self.engagement.engagement_id],
            ["checkpoints", "list", self.engagement.engagement_id],
            [
                "dashboard",
                "export",
                self.engagement.engagement_id,
                "--output",
                str(self.root / "cli-dashboard.html"),
            ],
        ):
            output = StringIO()
            with redirect_stdout(output):
                exit_code = main(argv + ["--data-dir", str(self.root)])
            self.assertEqual(exit_code, 0, argv)
            json.loads(output.getvalue())

    def test_agent_role_capabilities_constrain_methods(self) -> None:
        from research_core.capabilities import capability_profile
        from research_core.domain import PolicyOutcome

        allowed = self.system["policy"].evaluate(
            OperationIntent(
                self.engagement.engagement_id,
                "GET",
                "https://app.example.test/api/accounts/1",
                OperationClass.READ_ONLY,
                "agent role capability test",
                agent_role="RECON",
            )
        )
        self.assertEqual(allowed.outcome, PolicyOutcome.ALLOW)
        denied = self.system["policy"].evaluate(
            OperationIntent(
                self.engagement.engagement_id,
                "POST",
                "https://app.example.test/api/accounts/1",
                OperationClass.STATE_CHANGING,
                "agent role capability test",
                agent_role="RECON",
            )
        )
        self.assertEqual(denied.outcome, PolicyOutcome.DENY)
        self.assertIn("capability", denied.reason.lower())
        profile = capability_profile("RECON")
        self.assertIn("GET", profile["allowed_methods"])

    def test_report_lifecycle_history_and_transition_guards(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        report = self.store.list_reports(self.engagement.engagement_id)[0]
        history = self.store.list_report_lifecycle(report["report_id"])
        self.assertGreaterEqual(len(history), 2)
        self.assertEqual(history[0]["to_lifecycle"], "DRAFT")
        self.assertEqual(history[-1]["to_lifecycle"], "READY")
        self.store.set_report_lifecycle(report["report_id"], "SUBMITTED")
        self.assertEqual(
            self.store.list_report_lifecycle(report["report_id"])[-1]["to_lifecycle"],
            "SUBMITTED",
        )
        with self.assertRaisesRegex(ValueError, "not permitted"):
            self.store.set_report_lifecycle(report["report_id"], "DRAFT")

    def test_dashboard_exports_static_mock_html_without_evidence(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        output = self.root / "dashboard.html"
        exported = self.system["dashboard"].export_html(
            self.engagement.engagement_id, output
        )
        self.assertEqual(exported, output)
        content = output.read_text(encoding="utf-8")
        self.assertIn("Mock-only view", content)
        self.assertIn("mock-only", content.lower())
        self.assertNotIn("evidence_id", content.lower())
        self.assertEqual(output.stat().st_mode & 0o077, 0)

    def test_sensitive_data_analyzer_creates_redacted_lead(self) -> None:
        evidence_id, _ = self.system["evidence"].save(
            engagement_id=self.engagement.engagement_id,
            evidence_type="LOCAL_FIXTURE",
            raw_bytes=(
                b"GET /reset?token=SUPER_SECRET_TOKEN_1234567890 HTTP/1.1\n"
                b"Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"
            ),
            metadata={"fixture": True},
        )
        leads = SensitiveDataAnalyzer(
            self.store, self.system["evidence"]
        ).analyze(self.engagement.engagement_id)
        self.assertTrue(leads)
        serialized = json.dumps(leads)
        self.assertNotIn("SUPER_SECRET_TOKEN_1234567890", serialized)
        self.assertTrue(any(lead["category"] == "SENSITIVE_DATA" for lead in leads))
        self.assertTrue(
            any(
                evidence_id in json.loads(lead["evidence_ids_json"])
                for lead in leads
            )
        )

    def test_adaptive_investigation_advisor_recommends_next_actions(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id)
        advice = InvestigationLoopAdvisor(self.store).next_actions(
            self.engagement.engagement_id
        )
        self.assertEqual(advice["state"], "ACTIVE")
        actions = [item["action"] for item in advice["actions"]]
        self.assertIn("START_FEATURE_INVESTIGATION", actions)

    def test_report_library_ranks_and_feeds_draft_reference_research(self) -> None:
        library = self.system["report_library"]
        library.add_reference(
            title="Cross-tenant object reference",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            summary="Compare the owning account with an alternate account.",
            lessons="Show the baseline and the boundary-failing request side by side.",
            source="local-methodology-fixture",
            quality_score=0.9,
        )
        library.add_reference(
            title="Unrelated extension note",
            vulnerability_class="FILE_UPLOAD",
            summary="File extension handling.",
            lessons="Not relevant to this class.",
            source="local-methodology-fixture",
            quality_score=0.2,
        )
        references = library.search(
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            query="alternate account ownership",
        )
        self.assertEqual(references[0]["vulnerability_class"], "BROKEN_ACCESS_CONTROL")
        self.assertGreater(references[0]["score"], 0.5)
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        report = self.system["reporting"].draft(str(finding["finding_id"]))
        self.assertIn("Reference research", report["body_markdown"])
        self.assertIn("Cross-tenant object reference", report["body_markdown"])

    def test_report_public_reference_research_is_advisory_and_escaped(self) -> None:
        from research_core.external_research import PublicWebResearchProvider
        from tests.test_external_research import _fake_transport

        class Transport:
            def __call__(self, url: str):
                if url.startswith("https://portswigger.net/research/"):
                    return (
                        "text/html",
                        b"<html><body><h1>Request smuggling report writeup</h1>"
                        b"<p>Explain the reproduction sequence and observed response.</p></body></html>",
                    )
                return _fake_transport(url)

        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        provider = PublicWebResearchProvider(self.store, transport=Transport())
        self.system["report_library"].public_provider = provider
        report = self.system["reporting"].draft(
            str(finding["finding_id"]),
            reference_research=True,
        )
        metadata = report["reference_research"]
        self.assertEqual(metadata["external_access"], True)
        self.assertFalse(metadata["usable_as_evidence"])
        self.assertGreaterEqual(metadata["reference_count"], 1)
        body = str(report["body_markdown"])
        self.assertIn("Public advisory references", body)
        self.assertIn("https://", body)
        self.assertIn("not Evidence for this finding", body)
        # Public references can never substitute for the finding's Evidence IDs.
        stored = self.store.get_report(str(report["report_id"]))
        self.assertIn("Evidence references:", str(stored["body_markdown"]))

    def test_report_public_reference_research_failure_is_visible(self) -> None:
        class FailingProvider:
            name = "failing-provider"

            def search(self, *_args, **_kwargs):
                raise RuntimeError("network unavailable")

        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        self.system["report_library"].public_provider = FailingProvider()
        report = self.system["reporting"].draft(
            str(finding["finding_id"]),
            reference_research=True,
        )
        metadata = report["reference_research"]
        self.assertEqual(metadata["status"], "ERROR")
        self.assertEqual(metadata["reference_count"], 0)
        self.assertIn("error", metadata)
        body = str(report["body_markdown"])
        self.assertIn("Public reference research failed", body)
        self.assertIn("No public reference facts were invented", body)

    def test_report_readiness_blocks_before_qualification(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        readiness = self.system["reporting"].readiness(finding["finding_id"])
        self.assertTrue(readiness["ready"])
        self.assertTrue(readiness["checks"]["verified"])
        self.assertTrue(readiness["checks"]["evidence_available"])

    def test_task_dependencies_gate_ready_work(self) -> None:
        manager = self.system["agents"]
        prerequisite = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.RECON,
            task_type="recon",
            task_input={"step": "first"},
        )
        dependent = manager.queue(
            self.engagement.engagement_id,
            role=AgentRole.HUNTING,
            task_type="hypothesis",
            task_input={"step": "second"},
            depends_on=[prerequisite["task_id"]],
        )
        ready = [task["task_id"] for task in self.store.ready_tasks(self.engagement.engagement_id)]
        self.assertIn(prerequisite["task_id"], ready)
        self.assertNotIn(dependent["task_id"], ready)
        self.store.complete_task(prerequisite["task_id"], output={"done": True})
        ready = [task["task_id"] for task in self.store.ready_tasks(self.engagement.engagement_id)]
        self.assertIn(dependent["task_id"], ready)

    def test_knowledge_versioning_rollback_and_contradiction(self) -> None:
        first = self.system["learning"].record(
            layer="TARGET",
            title="Versioned mock fact",
            body="version one",
            provenance="test:knowledge",
            applicability="Engagement only",
            confidence="MEDIUM",
            engagement_id=self.engagement.engagement_id,
        )
        second = self.system["learning"].update(
            first["knowledge_id"],
            body="version two",
            confidence="HIGH",
            reason="new mock Evidence",
        )
        self.assertEqual(second["version"], 2)
        third = self.system["learning"].update(
            first["knowledge_id"],
            body="version three",
            reason="additional mock Evidence",
        )
        self.assertEqual(third["version"], 3)
        rolled = self.system["learning"].rollback(
            first["knowledge_id"], version=1, reason="correction"
        )
        self.assertEqual(rolled["body"], "version one")
        self.assertEqual(rolled["version"], 4)
        versions = self.store.list_knowledge_versions(first["knowledge_id"])
        self.assertEqual([item["version"] for item in versions], [1, 2, 3, 4])
        other = self.system["learning"].record(
            layer="TARGET",
            title="Conflicting mock fact",
            body="different observation",
            provenance="test:knowledge-2",
            applicability="Engagement only",
            confidence="LOW",
            engagement_id=self.engagement.engagement_id,
        )
        contradiction = self.system["learning"].record_contradiction(
            self.engagement.engagement_id,
            knowledge_id_a=first["knowledge_id"],
            knowledge_id_b=other["knowledge_id"],
            description="Synthetic unresolved contradiction.",
        )
        self.assertEqual(contradiction["status"], "UNRESOLVED")

    def test_report_outcome_pattern_analysis(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        reports = self.store.list_reports(self.engagement.engagement_id)
        intelligence = ReportOutcomeIntelligence(self.store, self.system["learning"])
        intelligence.record_outcome(
            reports[0]["report_id"],
            status="DUPLICATE",
            triager_message="Duplicate of a prior report.",
            analysis="Mock duplicate.",
        )
        intelligence.record_outcome(
            reports[1]["report_id"],
            status="REJECTED",
            triager_message="Severity is too high and impact is not demonstrated.",
            analysis="Mock severity disagreement.",
        )
        patterns = intelligence.analyze_patterns(self.engagement.engagement_id)
        self.assertEqual(patterns["outcome_count"], 2)
        self.assertGreaterEqual(patterns["category_counts"]["DUPLICATE"], 1)
        self.assertGreaterEqual(patterns["category_counts"]["SEVERITY_DISAGREEMENT"], 1)

    def test_coverage_report_surfaces_visible_gaps(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        report = CoverageService(self.store).report(self.engagement.engagement_id)
        self.assertGreaterEqual(report["counts"]["features"], 1)
        self.assertGreaterEqual(report["counts"]["hypotheses"], 1)
        self.assertIn("gaps", report)
        self.assertIn("coverage_note", report)

    def test_knowledge_retrieval_preserves_engagement_isolation(self) -> None:
        target = self.system["learning"].record(
            layer="TARGET",
            title="Engagement A mock fact",
            body="A-only observation about account-a.",
            provenance="test:engagement-a",
            applicability="Engagement A only.",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        other = self.store.create_engagement("knowledge other", [])
        self.store.create_knowledge_item(
            other.engagement_id,
            layer="TARGET",
            title="Engagement B mock fact",
            body="B-only observation about account-b.",
            provenance="test:engagement-b",
            applicability="Engagement B only.",
            confidence="HIGH",
        )
        results = self.system["learning"].retrieve(
            self.engagement.engagement_id, "observation"
        )
        ids = [item["knowledge_id"] for item in results]
        self.assertIn(target["knowledge_id"], ids)
        self.assertFalse(any(item["provenance"] == "test:engagement-b" for item in results))

    def test_chain_verification_requires_evidence_for_each_step(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        verification = self.store.list_verifications(finding["finding_id"])[0]
        evidence_ids = json.loads(verification["evidence_ids_json"])
        service = ChainVerificationService(self.store, self.system["evidence"])
        chain = service.verify(
            finding["finding_id"],
            steps=[
                {"step": "baseline", "evidence_ids": [evidence_ids[0]]},
                {"step": "alternate", "evidence_ids": [evidence_ids[1]]},
            ],
            rationale="Ordered mock chain verified against both Evidence records.",
        )
        # DDR-05: a chain now reports SUPPORTED / NEGATED / UNTESTED rather than
        # collapsing every non-supported case into INVALID_VERIFICATION. Both
        # steps cited readable Evidence, so the aggregate is SUPPORTED.
        self.assertEqual(chain["outcome"], "SUPPORTED")
        self.assertEqual(len(self.store.list_verification_chains(finding["finding_id"])), 1)

    def test_structured_events_and_browser_traffic_capture(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        events = self.store.list_system_events(self.engagement.engagement_id)
        types = [item["event_type"] for item in events]
        self.assertIn("RECON_COMPLETED", types)
        self.assertIn("ENGAGEMENT_AWAITING_RESEARCHER", types)
        capture = self.system["browser"].capture(
            self.engagement.engagement_id,
            origin="https://app.example.test",
            label="account-a-browser",
        )
        self.assertGreater(capture.event_count, 0)
        traffic = self.store.list_browser_traffic(capture.session_id)
        self.assertEqual(len(traffic), capture.event_count)
        streams = self.store.list_browser_stream_events(capture.session_id)
        self.assertEqual(len(streams), capture.stream_event_count)
        self.assertEqual(len(streams), 5)
        self.assertEqual({item["stream_kind"] for item in streams}, {"WEBSOCKET", "SSE"})
        self.assertIn("CLOSE", {item["direction"] for item in streams})
        raw = self.system["evidence"].read_verified(capture.evidence_id)
        self.assertIn(b"session_id", raw)
        self.assertIn(b"stream_events", raw)

    def test_agent_runtime_executes_registered_hypothesis_task(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id)
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement.engagement_id,
            feature_id=feature["feature_id"],
            feature_model={"roles": ["account-a"]},
        )
        task = self.system["agents"].queue(
            self.engagement.engagement_id,
            role=AgentRole.HYPOTHESIS,
            task_type="hypothesis",
            task_input={
                "engagement_id": self.engagement.engagement_id,
                "investigation_id": investigation["investigation_id"],
            },
        )
        execution = self.system["agent_runtime"].run_task(task["task_id"])
        self.assertEqual(execution.state, "COMPLETED")
        self.assertGreaterEqual(execution.output["created"], 1)

    def test_semantic_retrieval_ranks_relevant_knowledge(self) -> None:
        first = self.system["learning"].record(
            layer="TARGET",
            title="Tenant isolation observation",
            body="The tenant boundary controls account records.",
            provenance="test:semantic-1",
            applicability="Engagement only",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        self.system["learning"].record(
            layer="TARGET",
            title="Unrelated file note",
            body="A mock file extension observation.",
            provenance="test:semantic-2",
            applicability="Engagement only",
            confidence="LOW",
            engagement_id=self.engagement.engagement_id,
        )
        results = self.system["semantic"].search(
            self.engagement.engagement_id, "tenant boundary records"
        )
        self.assertTrue(results)
        self.assertEqual(results[0]["knowledge_id"], first["knowledge_id"])

    def test_idempotency_and_pre_dispatch_cancellation(self) -> None:
        intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/accounts/1",
            OperationClass.READ_ONLY,
            "idempotency test",
            idempotency_key="idem-001",
        )
        first = self.system["execution"].execute(intent)
        second = self.system["execution"].execute(intent)
        self.assertEqual(first.status, ExecutionStatus.COMPLETED)
        self.assertEqual(second.status, ExecutionStatus.DUPLICATE_SUPPRESSED)
        self.store.record_execution(
            operation_id="cancel-fixture",
            intent={
                "engagement_id": self.engagement.engagement_id,
                "method": "GET",
                "url": "https://app.example.test/api/accounts/1",
                "operation_class": "READ_ONLY",
                "purpose": "cancel fixture",
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="cancel fixture",
            evidence_id=None,
        )
        cancelled = self.store.cancel_operation(
            "cancel-fixture", reason="researcher cancelled before dispatch"
        )
        self.assertEqual(cancelled["execution_status"], ExecutionStatus.CANCELLED.value)

    def test_checkpoint_restore_is_metadata_only(self) -> None:
        from research_core.checkpoint import CheckpointService

        self.system["recon"].run(self.engagement.engagement_id)
        service = CheckpointService(self.store)
        checkpoint = service.create(self.engagement.engagement_id)
        restored = service.restore(checkpoint.checkpoint_id)
        self.assertEqual(restored["restore_mode"], "metadata-only")
        self.assertFalse(restored["replay_permitted"])
        self.assertIn("operations_requiring_review", restored)

    def test_evidence_is_encrypted_at_rest_and_tamper_is_rejected(self) -> None:
        result = self.system["execution"].execute(self._intent())
        record = self.store.get_evidence(result.evidence_id)
        artifact = self.root / "evidence" / str(record["artifact_path"])
        stored = artifact.read_bytes()
        self.assertTrue(stored.startswith(b"ZETSENC"))
        self.assertNotIn(b"mock-access-control", stored)
        plaintext = self.system["evidence"].read_verified(result.evidence_id)
        self.assertIn(b"mock-access-control", plaintext)
        key_path = self.root / "keys" / "evidence.key"
        self.assertEqual(key_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(key_path.read_bytes()), 32)

        tampered = bytearray(stored)
        tampered[-1] ^= 0xFF
        artifact.write_bytes(bytes(tampered))
        with self.assertRaisesRegex(ValueError, "decryption"):
            self.system["evidence"].read_verified(result.evidence_id)

    def test_sandbox_process_boundary_and_dispatch_grant(self) -> None:
        from research_core.sandbox import SandboxUnavailable

        runtime = self.system["sandbox_runtime"]
        intent = self._intent()
        with self.assertRaises(DispatchDenied):
            runtime.execute(intent)
        with dispatch_grant("sandbox-direct"):
            exchange = runtime.execute(intent)
        sandbox = exchange.response["_sandbox"]
        self.assertTrue(sandbox["process_boundary"])
        self.assertTrue(sandbox["environment_scrubbed"])
        self.assertIn("network_namespace_isolated", sandbox)
        self.assertEqual(exchange.response["status"], 200)

        blocked = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://not-a-mock-origin.example/api/accounts/1",
            OperationClass.READ_ONLY,
            "sandbox origin denial",
        )
        with dispatch_grant("sandbox-denied"), self.assertRaises(SandboxUnavailable):
            runtime.execute(blocked)

        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            runtime,
        )
        result = engine.execute(self._intent())
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertIsNotNone(result.evidence_id)
        self.assertIn("_sandbox", self.system["evidence"].read_verified(result.evidence_id).decode())

    def test_wildcard_exclusion_and_cidr_scope_semantics(self) -> None:
        from research_core.policy import PolicyEngine

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "scope-semantics",
                [
                    ScopeRule.wildcard(
                        "*.example.test", source_reference="fixture wildcard"
                    ),
                    ScopeRule.from_origin(
                        "https://admin.example.test",
                        source_reference="fixture exclusion",
                    ).as_exclusion(),
                    ScopeRule.from_cidr(
                        "10.10.0.0/16", source_reference="fixture cidr"
                    ),
                ],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            policy = PolicyEngine(store)

            def outcome(url: str) -> str:
                return policy.evaluate(
                    OperationIntent(
                        engagement.engagement_id,
                        "GET",
                        url,
                        OperationClass.READ_ONLY,
                        "scope semantics test",
                    )
                ).outcome.value

            self.assertEqual(outcome("https://app.example.test/api"), "ALLOW")
            self.assertEqual(
                outcome("https://deep.app.example.test/api"), "ALLOW"
            )
            self.assertEqual(outcome("https://example.test/api"), "DENY")
            self.assertEqual(outcome("https://admin.example.test/api"), "DENY")
            self.assertEqual(outcome("https://10.10.5.4/api"), "ALLOW")
            self.assertEqual(outcome("https://10.11.5.4/api"), "DENY")

    def test_recon_readiness_and_dashboard_export(self) -> None:
        from research_core.entities import ReconDepth

        before = self.system["readiness"].evaluate(self.engagement.engagement_id)
        self.assertFalse(before["ready"])
        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        after = self.system["readiness"].evaluate(self.engagement.engagement_id)
        self.assertTrue(after["ready"])
        self.assertEqual(after["state"], "INITIAL_RECON_READY")
        self.assertGreater(after["counts"]["browser_sessions"], 0)
        summary = self.system["dashboard"].summary(self.engagement.engagement_id)
        self.assertEqual(summary["readiness"]["state"], "INITIAL_RECON_READY")
        self.assertGreater(summary["counts"]["system_events"], 0)
        output = self.root / "reports" / "dashboard.html"
        exported = self.system["dashboard"].export_html(
            self.engagement.engagement_id, output
        )
        text = exported.read_text(encoding="utf-8")
        self.assertIn("Recon readiness", text)
        self.assertIn("Recent system events", text)
        self.assertNotIn("session_id", text.lower())

    def test_mock_discovery_resolution_does_not_transfer_authorization(self) -> None:
        report = self.system["discovery"].discover(
            self.engagement.engagement_id,
            base_domain="example.test",
            words=["app", "cdn", "www"],
        )
        self.assertFalse(report["dns_used"])
        records = {
            item["host"]: item
            for item in self.store.list_discovery_records(
                self.engagement.engagement_id
            )
        }
        self.assertEqual(records["app.example.test"]["state"], "IN_SCOPE")
        self.assertIsNotNone(records["app.example.test"]["resolution_ip"])
        for record in records.values():
            self.assertEqual(record["authorization_transfers"], 0)
        self.assertEqual(records["cdn.example.test"]["state"], "OUT_OF_SCOPE")
        self.assertEqual(
            records["cdn.example.test"]["indicator"], "POTENTIAL_DANGLING_CNAME"
        )
        self.assertIsNone(records["cdn.example.test"]["resolution_ip"])
        event_types = {
            event["event_type"]
            for event in self.store.list_system_events(self.engagement.engagement_id)
        }
        self.assertIn("DISCOVERY_COMPLETED", event_types)

    def test_methodology_feedback_applies_outcome_lessons_idempotently(self) -> None:
        self.system["orchestrator"].run_mock_engagement(self.engagement.engagement_id)
        report = self.store.list_reports(self.engagement.engagement_id)[0]
        outcomes = self.system["report_outcomes"]
        for message in (
            "Duplicate of an existing local report.",
            "Duplicate again; weak impact wording.",
        ):
            outcomes.record_outcome(
                str(report["report_id"]),
                status="DUPLICATE",
                triager_message=message,
                analysis="Local synthetic outcome.",
            )
        first = outcomes.apply_methodology_feedback(self.engagement.engagement_id)
        self.assertGreaterEqual(first["applied"], 1)
        lessons = [
            item
            for item in self.store.list_knowledge_items(self.engagement.engagement_id)
            if item["title"].startswith("Methodology adjustment:")
        ]
        self.assertTrue(lessons)
        second = outcomes.apply_methodology_feedback(self.engagement.engagement_id)
        self.assertEqual(second["applied"], 0)

    def test_synthetic_form_data_is_generated_but_not_submitted(self) -> None:
        from research_core.crawler import CrawlConfig

        self.system["crawler"].crawl(
            self.engagement.engagement_id,
            origin="https://app.example.test",
            config=CrawlConfig(max_pages=10, max_depth=2, accounts=("account-a",)),
        )
        plan = self.system["synthetic_data"].plan(self.engagement.engagement_id)
        self.assertGreaterEqual(plan["forms"], 1)
        self.assertFalse(plan["submitted"])
        for item in plan["plans"]:
            self.assertFalse(item["submitted"])
            self.assertIn("email", item["fields"])
            self.assertTrue(item["fields"]["email"].endswith("@example.test"))

    def test_tiered_analysis_batches_model_calls(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        before = len(
            self.store.list_model_invocations(self.engagement.engagement_id)
        )
        baseline = self.system["tiered_analysis"].analyze(
            self.engagement.engagement_id
        )
        after_baseline = len(
            self.store.list_model_invocations(self.engagement.engagement_id)
        )
        self.assertGreater(baseline["baseline"]["records"], 0)
        self.assertEqual(baseline["tier2_model_calls"], 0)
        self.assertEqual(before, after_baseline)
        summarized = self.system["tiered_analysis"].analyze(
            self.engagement.engagement_id, model_summary=True
        )
        self.assertEqual(summarized["tier2_model_calls"], 1)
        self.assertFalse(summarized["per_record_model_calls"])
        self.assertIsNotNone(summarized["model_summary"])

    def test_recon_planner_applies_depth_budgets_and_port_policy(self) -> None:
        from research_core.entities import ReconDepth
        from research_core.recon_planner import AssetOverride, ReconPlanConfig

        self.system["recon"].run(self.engagement.engagement_id)
        self.store.add_asset(
            self.engagement.engagement_id,
            origin="https://app.example.test:8443",
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE_FOR_ACTIVE_TESTING",
            source_reference="fixture nonstandard port",
        )
        planner = self.system["recon_planner"]
        plan = planner.plan(self.engagement.engagement_id)
        self.assertEqual(plan["default_depth"], "DEEP")
        self.assertTrue(plan["passive_first"])
        planned = plan["assets"]
        self.assertEqual(len(planned), 1)
        self.assertEqual(planned[0]["depth"], "DEEP")
        self.assertEqual(planned[0]["max_pages"], 40)
        self.assertEqual(planned[0]["freshness"], "FRESH")
        self.assertTrue(planned[0]["wordlist"])
        self.assertTrue(planned[0]["spa_aware"])
        self.assertTrue(planned[0]["spa_routes"])
        self.assertEqual(
            plan["skipped"][0]["reason"], "NONSTANDARD_PORT_NOT_AUTHORIZED"
        )

        overridden = planner.plan(
            self.engagement.engagement_id,
            config=ReconPlanConfig(
                overrides=(
                    AssetOverride(
                        origin="https://app.example.test",
                        depth=ReconDepth.QUICK,
                        max_pages=7,
                    ),
                    AssetOverride(
                        origin="https://app.example.test:8443",
                        allow_nonstandard_port=True,
                        max_pages=3,
                    ),
                )
            ),
        )
        budgets = {item["origin"]: item["max_pages"] for item in overridden["assets"]}
        self.assertEqual(budgets["https://app.example.test"], 7)
        self.assertEqual(budgets["https://app.example.test:8443"], 3)
        self.assertEqual(overridden["skipped"], [])

    def test_token_optimizer_retains_high_value_context(self) -> None:
        from research_core.token_optimizer import TokenOptimizer

        optimizer = TokenOptimizer(enabled=True, max_context_tokens=20)
        result = optimizer.optimize(
            {
                "verification_rationale": "high value context " * 3,
                "critic_objection": "objection text here",
                "feature_description": "low value context " * 10,
            }
        )
        self.assertIn("verification_rationale", result.retained_keys)
        self.assertNotIn("feature_description", result.retained_keys)
        self.assertGreater(result.saved_tokens, 0)
        self.assertIn("feature_description", result.dropped_keys)
        disabled = TokenOptimizer(enabled=False)
        unchanged = disabled.optimize({"verification_rationale": "kept"})
        self.assertEqual(unchanged.saved_tokens, 0)

    def test_methodology_and_blind_spot_agents_record_provenance(self) -> None:
        self.system["recon"].run(self.engagement.engagement_id)
        proposal = self.system["methodology_agent"].propose(
            self.engagement.engagement_id, vulnerability_class="BROKEN_ACCESS_CONTROL"
        )
        self.assertIn("proposal", proposal)
        knowledge = self.store.list_knowledge_items(self.engagement.engagement_id)
        self.assertTrue(
            any(
                item["knowledge_id"] == proposal["knowledge_id"]
                for item in knowledge
            )
        )
        review = self.system["blind_spot_agent"].review(
            self.engagement.engagement_id
        )
        self.assertTrue(review["gaps"])
        self.assertTrue(
            any(gap["kind"] == "UNINVESTIGATED_FEATURE" for gap in review["gaps"])
        )
        event_types = {
            event["event_type"]
            for event in self.store.list_system_events(self.engagement.engagement_id)
        }
        self.assertIn("METHODOLOGY_RESEARCH_COMPLETED", event_types)
        self.assertIn("BLIND_SPOT_REVIEW_COMPLETED", event_types)
        before = len(self.store.list_blind_spot_findings(self.engagement.engagement_id))
        repeated = self.system["blind_spot_agent"].review(self.engagement.engagement_id)
        self.assertEqual(len(repeated["opportunities"]), len(review["opportunities"]))
        self.assertEqual(
            len(self.store.list_blind_spot_findings(self.engagement.engagement_id)),
            before,
        )

    def test_synthetic_test_account_lifecycle_and_rotation(self) -> None:
        manager = self.system["test_accounts"]
        created = manager.create(
            self.engagement.engagement_id,
            label="account-a",
            role="USER",
            tenant="tenant-1",
            permissions=["read:self"],
        )
        self.assertNotIn("credential_hash", created)
        session = manager.authenticate(
            str(created["account_id"]), credential=str(created["credential"])
        )
        self.assertEqual(session["auth_state"], "AUTHENTICATED")
        self.assertEqual(session["role"], "USER")
        with self.assertRaises(PermissionError):
            manager.authenticate(
                str(created["account_id"]), credential="wrong-credential"
            )

        rotated = manager.rotate_credential(str(created["account_id"]))
        with self.assertRaises(PermissionError):
            manager.authenticate(
                str(created["account_id"]), credential=str(created["credential"])
            )
        renewed = manager.authenticate(
            str(created["account_id"]), credential=str(rotated["credential"])
        )
        self.assertEqual(renewed["tenant"], "tenant-1")

        manager.set_state(str(created["account_id"]), state="DISABLED")
        with self.assertRaisesRegex(PermissionError, "not active"):
            manager.authenticate(
                str(created["account_id"]), credential=str(rotated["credential"])
            )
        accounts = manager.list_accounts(self.engagement.engagement_id)
        self.assertEqual(accounts[0]["state"], "DISABLED")

    def test_mock_crawler_records_out_of_scope_as_denied(self) -> None:
        from research_core.crawler import CrawlConfig, MockCrawler
        from research_core.mock_targets import MockTargetRegistry

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "crawl-denied",
                [
                    ScopeRule.from_origin(
                        "https://other.example.test",
                        source_reference="fixture",
                    )
                ],
            )
            crawler = MockCrawler(store, MockTargetRegistry())
            report = crawler.crawl(
                engagement.engagement_id,
                origin="https://app.example.test",
                config=CrawlConfig(max_pages=5, max_depth=1, accounts=("account-a",)),
            )
            self.assertEqual(report["pages"], 0)
            self.assertGreaterEqual(report["skipped_out_of_scope"], 1)
            outcomes = [
                event["outcome"] for event in store.list_egress_events(engagement.engagement_id)
            ]
            self.assertIn("DENIED", outcomes)

    def test_evidence_retention_planning_preserves_artifacts(self) -> None:
        result = self.system["execution"].execute(self._intent())
        lifecycle = self.system["evidence_lifecycle"]
        plan = lifecycle.plan_retention(
            self.engagement.engagement_id, older_than_days=0
        )
        self.assertFalse(plan["deletion_performed"])
        self.assertTrue(
            any(
                item["evidence_id"] == result.evidence_id
                for item in plan["eligible"]
            )
        )
        updated = lifecycle.set_state(
            result.evidence_id,
            state="RETENTION_ELIGIBLE",
            rationale="Local retention review.",
        )
        self.assertEqual(updated["state"], "RETENTION_ELIGIBLE")
        self.assertIsNotNone(self.store.get_evidence(result.evidence_id))
        self.assertIn(
            b"mock-access-control",
            self.system["evidence"].read_verified(result.evidence_id),
        )
        held_plan = lifecycle.plan_retention(
            self.engagement.engagement_id, older_than_days=0
        )
        lifecycle.set_state(
            result.evidence_id,
            state="HELD",
            rationale="Hold for active investigation.",
        )
        held_plan = lifecycle.plan_retention(
            self.engagement.engagement_id, older_than_days=0
        )
        self.assertFalse(
            any(item["evidence_id"] == result.evidence_id for item in held_plan["eligible"])
        )

    def test_signed_approval_identity_and_role_enforcement(self) -> None:
        from research_core.identity import IdentityDenied

        authority = self.system["identity_authority"]
        service = self.system["approval_identity"]
        approval = self.store.create_approval(
            self.engagement.engagement_id,
            operation_id=None,
            operation_fingerprint="identity-fixture",
            policy_version=1,
            request={"fixture": True},
        )
        token = authority.issue(
            principal_id="researcher-alice",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        decided = service.decide(str(approval["approval_id"]), token=token, approved=True)
        self.assertEqual(decided["state"], "APPROVED")
        self.assertEqual(decided["decided_by"], "researcher-alice")

        second = self.store.create_approval(
            self.engagement.engagement_id,
            operation_id=None,
            operation_fingerprint="identity-fixture-2",
            policy_version=1,
            request={"fixture": True},
        )
        wrong_role = authority.issue(principal_id="agent-bob", role="AGENT")
        with self.assertRaisesRegex(IdentityDenied, "APPROVER"):
            service.decide(str(second["approval_id"]), token=wrong_role, approved=True)
        with self.assertRaisesRegex(IdentityDenied, "signature"):
            service.decide(
                str(second["approval_id"]), token=token[:-2] + "xx", approved=True
            )
        foreign = authority.issue(
            principal_id="researcher-eve",
            role="APPROVER",
            engagement_id="00000000-0000-0000-0000-000000000000",
        )
        with self.assertRaisesRegex(IdentityDenied, "another Engagement"):
            service.decide(str(second["approval_id"]), token=foreign, approved=True)

    def test_task_orchestrator_runs_dependency_chain(self) -> None:
        from research_core.task_orchestrator import TaskSpec

        runtime = self.system["agent_runtime"]

        def echo_handler(payload):
            return {"echo": payload.get("value")}

        runtime.register("echo", echo_handler)
        orchestrator = self.system["task_orchestrator"]
        report = orchestrator.run_specs(
            self.engagement.engagement_id,
            [
                TaskSpec(AgentRole.RECON, "echo", {"value": "one"}),
                TaskSpec(
                    AgentRole.HYPOTHESIS,
                    "echo",
                    {"value": "two"},
                    depends_on_indexes=(0,),
                ),
                TaskSpec(
                    AgentRole.VERIFICATION,
                    "echo",
                    {"value": "three"},
                    depends_on_indexes=(1,),
                ),
            ],
        )
        self.assertEqual(report["tasks"], 3)
        self.assertEqual(report["completed"], 3)
        self.assertEqual(
            [item.output["echo"] for item in report["executions"]],
            ["one", "two", "three"],
        )
        event_types = {
            event["event_type"]
            for event in self.store.list_system_events(self.engagement.engagement_id)
        }
        self.assertIn("TASK_WORKFLOW_STARTED", event_types)
        self.assertIn("TASK_WORKFLOW_COMPLETED", event_types)

    def test_parallel_agent_tasks_are_bounded_and_isolated(self) -> None:
        runtime = self.system["agent_runtime"]
        runtime.register("echo", lambda payload: {"echo": payload.get("value")})
        manager = self.system["agents"]
        task_ids = [
            str(
                manager.queue(
                    self.engagement.engagement_id,
                    role=AgentRole.HYPOTHESIS,
                    task_type="echo",
                    task_input={"value": f"task-{index}"},
                )["task_id"]
            )
            for index in range(4)
        ]
        report = self.system["task_orchestrator"].run_parallel(
            self.engagement.engagement_id, task_ids, max_workers=2
        )
        self.assertEqual(report["completed"], 4)
        self.assertEqual(
            {item.output["echo"] for item in report["executions"]},
            {"task-0", "task-1", "task-2", "task-3"},
        )

    def test_mock_crawler_respects_bounds_accounts_and_forms(self) -> None:
        from research_core.crawler import CrawlConfig

        report = self.system["crawler"].crawl(
            self.engagement.engagement_id,
            origin="https://app.example.test",
            config=CrawlConfig(
                max_pages=20,
                max_depth=2,
                accounts=("account-a", "account-b"),
            ),
        )
        self.assertGreaterEqual(report["pages"], 4)
        self.assertEqual(report["accounts"], 2)
        pages = self.store.list_crawl_pages(self.engagement.engagement_id)
        self.assertEqual(len(pages), report["pages"])
        self.assertEqual(
            {page["account_context"] for page in pages}, {"account-a", "account-b"}
        )
        self.assertTrue(
            any(json.loads(str(page["forms_json"])) for page in pages)
        )
        self.assertTrue(
            all(
                json.loads(str(page["forms_json"])) == []
                or all(
                    form["submitted"] is False
                    for form in json.loads(str(page["forms_json"]))
                )
                for page in pages
            )
        )
        bounded = self.system["crawler"].crawl(
            self.engagement.engagement_id,
            origin="https://app.example.test",
            config=CrawlConfig(max_pages=2, max_depth=2, accounts=("account-a",)),
        )
        self.assertEqual(bounded["pages"], 2)
        self.assertEqual(bounded["stop_reason"], "max_pages")

    def test_egress_broker_denies_non_mock_and_reuse(self) -> None:
        from research_core.egress import EgressDenied
        from research_core.domain import PolicyDecision, PolicyOutcome, ScopeStatus, TestingEligibility

        broker = self.system["egress_broker"]
        decision = PolicyDecision(
            outcome=PolicyOutcome.ALLOW,
            reason="broker test",
            scope_status=ScopeStatus.IN_SCOPE,
            testing_eligibility=TestingEligibility.ELIGIBLE_FOR_ACTIVE_TESTING,
            policy_version=1,
            policy_snapshot_id=None,
        )
        live_intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://real-target.example/api",
            OperationClass.READ_ONLY,
            "egress denial test",
        )
        with self.assertRaisesRegex(EgressDenied, "reserved local mock"):
            broker.authorize("egress-op-1", live_intent, decision)

        allowed = self._intent()
        permit = broker.authorize("egress-op-2", allowed, decision)
        broker.consume(permit, allowed)
        with self.assertRaisesRegex(EgressDenied, "already consumed"):
            broker.consume(permit, allowed)
        outcomes = [
            event["outcome"]
            for event in self.store.list_egress_events(self.engagement.engagement_id)
        ]
        self.assertIn("DENIED", outcomes)
        self.assertIn("AUTHORIZED", outcomes)
        self.assertIn("DISPATCHED", outcomes)

        result = self.system["execution"].execute(self._intent())
        self.assertEqual(result.status, ExecutionStatus.COMPLETED)
        self.assertIn(
            "COMPLETED",
            {
                event["outcome"]
                for event in self.store.list_egress_events(
                    self.engagement.engagement_id
                )
            },
        )

    def test_program_mandated_headers_are_enforced(self) -> None:
        from research_core.policy import PolicyEngine

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement(
                "header-program",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test",
                        source_reference="deterministic fixture",
                    )
                ],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            program = store.create_program(
                engagement.engagement_id,
                name="Header Fixture Program",
                platform="local-fixture",
                source_reference="deterministic fixture",
                roe={"required_headers": {"X-Bug-Bounty": "local-researcher"}},
            )
            store.approve_program(str(program["program_id"]))
            policy = PolicyEngine(store)
            blocked = policy.evaluate(
                OperationIntent(
                    engagement.engagement_id,
                    "GET",
                    "https://app.example.test/api/accounts/1",
                    OperationClass.READ_ONLY,
                    "program header test",
                )
            )
            self.assertEqual(blocked.outcome.value, "DENY")
            self.assertIn("request headers", blocked.reason.lower())
            allowed = policy.evaluate(
                OperationIntent(
                    engagement.engagement_id,
                    "GET",
                    "https://app.example.test/api/accounts/1",
                    OperationClass.READ_ONLY,
                    "program header test",
                    request_headers=(("X-Bug-Bounty", "local-researcher"),),
                )
            )
            self.assertEqual(allowed.outcome.value, "ALLOW")

    def test_traffic_analysis_normalizes_endpoint_templates(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        session = self.store.create_browser_session(
            self.engagement.engagement_id, label="template-analysis"
        )
        self.store.add_browser_traffic_event(
            str(session["session_id"]),
            page_url="https://app.example.test/app/accounts",
            request_method="GET",
            request_url="https://app.example.test/api/accounts/12345?limit=10",
            status=200,
            initiator="fetch",
            request={"method": "GET", "url": "https://app.example.test/api/accounts/12345"},
            response={"status": 200, "content_type": "application/json"},
        )
        report = self.system["traffic_analysis"].analyze(
            self.engagement.engagement_id
        )
        self.assertGreater(report["records"], 0)
        templates = {
            item["template"]
            for item in self.store.list_endpoint_templates(
                self.engagement.engagement_id
            )
        }
        self.assertIn("/api/accounts/{id}?limit={value}", templates)
        event_types = {
            event["event_type"]
            for event in self.store.list_system_events(self.engagement.engagement_id)
        }
        self.assertIn("BROWSER_TRAFFIC_ANALYZED", event_types)

    def test_protected_evidence_access_requires_authorized_principal(self) -> None:
        result = self.system["execution"].execute(self._intent())
        access = self.system["evidence_access"]
        content = access.read(
            principal_id="local-researcher",
            evidence_id=result.evidence_id,
            purpose="authorized-review",
        )
        self.assertIn(b"mock-access-control", content)
        events = self.store.list_evidence_access(result.evidence_id)
        self.assertEqual(events[-1]["accessor"], "local-researcher")
        self.assertEqual(events[-1]["outcome"], "SUCCESS")

        self.system["principals"].register(
            "limited-agent",
            kind="AGENT",
            roles={"HYPOTHESIS"},
            engagement_ids={self.engagement.engagement_id},
        )
        with self.assertRaises(PermissionError):
            access.read(
                principal_id="limited-agent",
                evidence_id=result.evidence_id,
                purpose="unauthorized-review",
            )
        denied = self.store.list_evidence_access(result.evidence_id)[-1]
        self.assertEqual(denied["outcome"], "DENIED")

        self.system["principals"].register(
            "foreign-researcher",
            kind="RESEARCHER",
            roles={"EVIDENCE_READ"},
            engagement_ids={"00000000-0000-0000-0000-000000000000"},
        )
        with self.assertRaises(PermissionError):
            access.read(
                principal_id="foreign-researcher",
                evidence_id=result.evidence_id,
                purpose="cross-engagement-review",
            )

    def test_evidence_manifest_contains_hashes_without_raw_content(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement.engagement_id, depth=ReconDepth.DEEP)
        output = self.system["evidence_manifest"].export(
            self.engagement.engagement_id, self.root / "evidence-manifest.json"
        )
        manifest = json.loads(output.read_text(encoding="utf-8"))
        self.assertGreaterEqual(manifest["evidence_count"], 1)
        self.assertEqual(manifest["evidence_count"], len(manifest["entries"]))
        for entry in manifest["entries"]:
            self.assertIn("sha256", entry)
            self.assertNotIn("raw", entry)
        self.assertEqual(output.stat().st_mode & 0o777, 0o600)

    def test_knowledge_generalization_requires_review_and_stays_isolated(self) -> None:
        source = self.system["learning"].record(
            layer="TARGET",
            title="Reusable tenant check",
            body="Compare tenant identifiers across account records.",
            provenance="test:generalization",
            applicability="Engagement only",
            confidence="HIGH",
            engagement_id=self.engagement.engagement_id,
        )
        proposal = self.store.propose_generalization(
            self.engagement.engagement_id,
            source_knowledge_id=str(source["knowledge_id"]),
            rationale="Reusable technique, not target-specific data.",
        )
        self.assertEqual(proposal["review_state"], "PENDING")
        self.assertEqual(self.store.list_global_knowledge(), [])
        reviewed = self.store.review_generalization(
            str(proposal["generalization_id"]),
            approved=True,
            rationale="Approved by local researcher.",
        )
        self.assertEqual(reviewed["review_state"], "APPROVED")
        global_items = self.store.list_global_knowledge()
        self.assertEqual(len(global_items), 1)
        self.assertEqual(global_items[0]["layer"], "PATTERN")
        self.assertIn("generalization:", str(global_items[0]["provenance"]))

    def test_cli_full_demo_runs_complete_mock_pipeline(self) -> None:
        output = StringIO()
        with redirect_stdout(output):
            exit_code = main(
                ["full-demo", "--data-dir", str(self.root / "cli-full")]
            )
        self.assertEqual(exit_code, 0)
        payload = json.loads(output.getvalue())
        self.assertFalse(payload["network_request_sent"])
        self.assertEqual(payload["mode"], "mock-only")
        self.assertGreaterEqual(payload["orchestration"]["findings"], 1)
        self.assertTrue(payload["orchestration"]["awaiting_researcher"])


if __name__ == "__main__":
    unittest.main()
