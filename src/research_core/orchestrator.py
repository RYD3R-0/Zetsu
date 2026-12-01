"""Dependency-aware local mock orchestrator for the complete research loop."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from research_core.agent_runtime import AgentRuntime
from research_core.agents import AgentTaskManager
from research_core.domain import EngagementState, OperationClass, OperationIntent
from research_core.entities import AgentRole
from research_core.events import EventDispatcher
from research_core.execution import ExecutionEngine
from research_core.hunting import HuntingEngine, HypothesisEngine
from research_core.learning import LearningSystem
from research_core.recon import ReconEngine
from research_core.reporting import ReportWriter
from research_core.store import EvidenceStore, Store
from research_core.verification import CriticEngine, VerificationEngine


@dataclass(frozen=True)
class OrchestrationSummary:
    recon_run_id: str
    investigations: int
    hypotheses: int
    test_attempts: int
    findings: int
    reports: int
    awaiting_researcher: bool
    notes: tuple[str, ...] = field(default_factory=tuple)


class MockOrchestrator:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        recon_engine: ReconEngine,
        hunting_engine: HuntingEngine,
        hypothesis_engine: HypothesisEngine,
        execution_engine: ExecutionEngine,
        verification_engine: VerificationEngine,
        critic_engine: CriticEngine,
        learning: LearningSystem,
        report_writer: ReportWriter,
        feature_reviewer: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.recon_engine = recon_engine
        self.hunting_engine = hunting_engine
        self.hypothesis_engine = hypothesis_engine
        self.execution_engine = execution_engine
        self.verification_engine = verification_engine
        self.critic_engine = critic_engine
        self.learning = learning
        self.report_writer = report_writer
        self.feature_reviewer = feature_reviewer

    def run_mock_engagement(self, engagement_id: str) -> OrchestrationSummary:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Orchestrator requires an existing Engagement")
        if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
            raise PermissionError("Orchestrator requires an active, approved Engagement")

        return self._run_task_driven(engagement_id)

    def _run_task_driven(self, engagement_id: str) -> OrchestrationSummary:
        manager = AgentTaskManager(self.store)
        runtime = AgentRuntime(self.store)
        dispatcher = EventDispatcher(self.store)
        baseline_session = self._ensure_session(
            engagement_id, "account-a", "USER", "tenant-a"
        )
        alternate_session = self._ensure_session(
            engagement_id, "account-b", "USER", "tenant-b"
        )
        feature_task_ids: list[str] = []

        def recon_handler(payload):
            recon = self.recon_engine.run(engagement_id)
            self.store.publish_event(
                engagement_id,
                event_type="RECON_COMPLETED",
                aggregate_type="recon_run",
                aggregate_id=recon.recon_run_id,
                payload={
                    "assets": recon.assets,
                    "applications": recon.applications,
                    "features": recon.features,
                },
            )
            return {
                "recon_run_id": recon.recon_run_id,
                "feature_ids": [
                    str(feature["feature_id"])
                    for feature in self.store.list_features(engagement_id)
                ],
            }

        def feature_handler(payload):
            feature = self.store.get_feature(str(payload["feature_id"]))
            if feature is None:
                return {
                    "investigations": 0,
                    "hypotheses": 0,
                    "test_attempts": 0,
                    "findings": 0,
                    "reports": 0,
                }
            return self._run_feature_workflow(
                engagement_id,
                feature,
                baseline_session_id=str(payload["baseline_session_id"]),
                alternate_session_id=str(payload["alternate_session_id"]),
            )

        def finalize_handler(payload):
            composite = self.hypothesis_engine.generate_composite_hypotheses(
                engagement_id
            )
            self.store.await_researcher(
                engagement_id,
                reason="Mock-only orchestration pass completed; awaiting researcher direction.",
            )
            self.store.publish_event(
                engagement_id,
                event_type="ENGAGEMENT_AWAITING_RESEARCHER",
                aggregate_type="engagement",
                aggregate_id=engagement_id,
                payload={"reason": "Mock-only orchestration pass completed"},
            )
            return {"composite_hypotheses": len(composite)}

        runtime.register("control_recon", recon_handler)
        runtime.register("control_feature", feature_handler)
        runtime.register("control_finalize", finalize_handler)
        self.store.publish_event(
            engagement_id,
            event_type="CONTROL_PLANE_STARTED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={},
        )
        recon_task = manager.queue(
            engagement_id,
            role=AgentRole.RECON,
            task_type="control_recon",
            task_input={"engagement_id": engagement_id},
        )
        recon_execution = runtime.run_task(str(recon_task["task_id"]))
        if recon_execution.state != "COMPLETED":
            raise RuntimeError("Recon control-plane task failed")
        feature_ids = list(recon_execution.output.get("feature_ids", []))
        recon_run_id = str(recon_execution.output.get("recon_run_id", ""))

        def on_recon_completed(payload):
            for feature_id in feature_ids:
                task = manager.queue(
                    engagement_id,
                    role=AgentRole.HYPOTHESIS,
                    task_type="control_feature",
                    task_input={
                        "engagement_id": engagement_id,
                        "feature_id": feature_id,
                        "baseline_session_id": str(baseline_session["session_id"]),
                        "alternate_session_id": str(alternate_session["session_id"]),
                    },
                    depends_on=[str(recon_task["task_id"])],
                )
                feature_task_ids.append(str(task["task_id"]))

        dispatcher.subscribe("RECON_COMPLETED", on_recon_completed)
        dispatcher.dispatch(
            engagement_id, consumer_name=f"control-plane:{engagement_id}"
        )
        finalize_task = manager.queue(
            engagement_id,
            role=AgentRole.ORCHESTRATOR,
            task_type="control_finalize",
            task_input={"engagement_id": engagement_id},
            depends_on=feature_task_ids,
        )
        runtime.run_ready(engagement_id, limit=100)

        investigations = hypotheses = attempts = findings = reports = 0
        for task_id in feature_task_ids:
            task = self.store.get_agent_task(task_id)
            output = json.loads(str(task["output_json"])) if task else {}
            investigations += int(output.get("investigations", 0))
            hypotheses += int(output.get("hypotheses", 0))
            attempts += int(output.get("test_attempts", 0))
            findings += int(output.get("findings", 0))
            reports += int(output.get("reports", 0))
        final_task = self.store.get_agent_task(str(finalize_task["task_id"]))
        final_output = (
            json.loads(str(final_task["output_json"])) if final_task else {}
        )
        hypotheses += int(final_output.get("composite_hypotheses", 0))
        awaiting = bool(final_task and final_task["state"] == "COMPLETED")
        self.store.publish_event(
            engagement_id,
            event_type="CONTROL_PLANE_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={"awaiting_researcher": awaiting},
        )
        return OrchestrationSummary(
            recon_run_id=recon_run_id,
            investigations=investigations,
            hypotheses=hypotheses,
            test_attempts=attempts,
            findings=findings,
            reports=reports,
            awaiting_researcher=awaiting,
            notes=(
                "Executed through the dependency-driven task/event control plane.",
                "All execution used deterministic local mock runtimes.",
                "No live target or external network request was made.",
            ),
        )

    def _run_feature_workflow(
        self,
        engagement_id: str,
        feature,
        *,
        baseline_session_id: str,
        alternate_session_id: str,
    ) -> dict[str, int]:
        application = self.store.get_application(str(feature["application_id"]))
        if application is None:
            return {
                "investigations": 0,
                "hypotheses": 0,
                "test_attempts": 0,
                "findings": 0,
                "reports": 0,
            }
        feature_evidence = json.loads(
            self.evidence_store.read_verified(str(feature["evidence_id"]))
        )
        investigation = self.hunting_engine.start_feature_investigation(
            engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "trust_boundaries": ["authenticated account", "tenant"],
                "assumptions": feature_evidence.get("security_assumptions", []),
                "endpoints": feature_evidence.get("endpoints", []),
            },
        )
        generated = self.hypothesis_engine.generate_for_investigation(
            engagement_id,
            str(investigation["investigation_id"]),
        )
        self.store.publish_event(
            engagement_id,
            event_type="FEATURE_HYPOTHESES_GENERATED",
            aggregate_type="feature",
            aggregate_id=str(feature["feature_id"]),
            payload={"count": len(generated)},
        )
        attempts = findings = reports = 0
        if generated:
            hypothesis = generated[0]
            plan = self.hypothesis_engine.create_test_plan(
                engagement_id, str(hypothesis["hypothesis_id"])
            )
            attempt = self.store.create_test_attempt(
                engagement_id,
                test_plan_id=str(plan["test_plan_id"]),
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                account_context="account-a",
                notes="Deterministic local mock access-control test.",
            )
            attempts += 1
            finding = self._execute_access_control_probe(
                engagement_id,
                feature,
                application,
                attempt,
                hypothesis,
                baseline_session_id=baseline_session_id,
                alternate_session_id=alternate_session_id,
            )
            if finding is not None:
                findings += 1
                report = self.report_writer.draft(str(finding["finding_id"]))
                reports += 1
                self.learning.record_verified_finding(
                    engagement_id=engagement_id,
                    finding_id=str(finding["finding_id"]),
                    evidence_ids=json.loads(
                        str(
                            self.store.list_verifications(
                                str(finding["finding_id"])
                            )[-1]["evidence_ids_json"]
                        )
                    ),
                    impact=str(finding["impact"]),
                )
                self.store.set_report_lifecycle(str(report["report_id"]), "READY")
                self.store.publish_event(
                    engagement_id,
                    event_type="FINDING_REPORT_DRAFTED",
                    aggregate_type="finding",
                    aggregate_id=str(finding["finding_id"]),
                    payload={"report_id": str(report["report_id"])},
                )
                review_outcome = "REQUIRES_FURTHER_INVESTIGATION"
                review_rationale = (
                    "A simulated boundary difference was recorded; coverage remains open."
                )
            else:
                if self.feature_reviewer is not None:
                    review = self.feature_reviewer.review(
                        str(investigation["investigation_id"])
                    )
                    review_outcome = str(review["outcome"])
                    review_rationale = str(review["rationale"])
                else:
                    review_outcome = "READY_TO_CLOSE"
                    review_rationale = (
                        "The deterministic mock coverage has no remaining justified next step."
                    )
            self.hunting_engine.record_feature_review(
                str(investigation["investigation_id"]),
                outcome=review_outcome,
                rationale=review_rationale,
            )
        return {
            "investigations": 1,
            "hypotheses": len(generated),
            "test_attempts": attempts,
            "findings": findings,
            "reports": reports,
        }

    def _execute_access_control_probe(
        self,
        engagement_id: str,
        feature: dict[str, object],
        application: dict[str, object],
        attempt: dict[str, object],
        hypothesis: dict[str, object],
        *,
        baseline_session_id: str,
        alternate_session_id: str,
    ) -> dict[str, object] | None:
        feature_evidence = json.loads(
            self.evidence_store.read_verified(str(feature["evidence_id"]))
        )
        endpoints = feature_evidence.get("endpoints", [])
        selected = next(
            (
                endpoint
                for endpoint in endpoints
                if "GET" in endpoint.get("methods", [])
            ),
            None,
        )
        if selected is None:
            self.store.complete_test_attempt(str(attempt["test_attempt_id"]), "INCONCLUSIVE")
            return None

        asset = self.store.get_asset(str(application["asset_id"]))
        if asset is None:
            self.store.complete_test_attempt(
                str(attempt["test_attempt_id"]), "INCONCLUSIVE"
            )
            return None
        origin = str(asset["origin"])
        path = str(selected["path_template"]).replace("{account_id}", "1").replace(
            "{file_id}", "1"
        ).replace("{org_id}", "1").replace("{key_id}", "1").replace(
            "{tenant_id}", "1"
        )
        url = origin + path
        baseline = self.execution_engine.execute(
            OperationIntent(
                engagement_id,
                "GET",
                url,
                OperationClass.READ_ONLY,
                "Baseline authorized mock ownership request.",
                account_context="account-a",
                variation="baseline",
                session_id=baseline_session_id,
            )
        )
        alternate = self.execution_engine.execute(
            OperationIntent(
                engagement_id,
                "GET",
                url,
                OperationClass.READ_ONLY,
                "Controlled alternate-account mock comparison.",
                account_context="account-b",
                variation="alternate-account",
                session_id=alternate_session_id,
            )
        )
        if not baseline.evidence_id or not alternate.evidence_id:
            self.store.complete_test_attempt(str(attempt["test_attempt_id"]), "INCONCLUSIVE")
            return None
        baseline_payload = json.loads(
            self.evidence_store.read_verified(baseline.evidence_id)
        )
        alternate_payload = json.loads(
            self.evidence_store.read_verified(alternate.evidence_id)
        )
        baseline_body = json.loads(baseline_payload["response"]["body"])
        alternate_body = json.loads(alternate_payload["response"]["body"])
        if not (
            baseline_body.get("simulated_boundary_failure") is False
            and alternate_body.get("simulated_boundary_failure") is True
            and alternate_body.get("record_owner") != baseline_body.get("record_owner")
        ):
            self.store.complete_test_attempt(str(attempt["test_attempt_id"]), "NOT_SUPPORTED")
            return None

        self.store.complete_test_attempt(str(attempt["test_attempt_id"]), "SUPPORTED")
        finding = self.store.create_finding(
            engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            test_attempt_id=str(attempt["test_attempt_id"]),
            title=f"Simulated cross-account access in {feature['name']}",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact=(
                "The deterministic mock alternate-account variation returned another "
                "account's record. This demonstrates a simulated authorization boundary "
                "failure only; it is not a live-target finding."
            ),
        )
        self.verification_engine.verify(
            str(finding["finding_id"]),
            evidence_ids=[baseline.evidence_id, alternate.evidence_id],
            reproducible=True,
            impact_demonstrated=True,
            alternative_explanations_resolved=True,
            rationale=(
                "Independent review of the deterministic baseline and alternate mock "
                "responses found a reproducible owner mismatch."
            ),
        )
        self.critic_engine.review(
            str(finding["finding_id"]),
            evidence_ids=[baseline.evidence_id, alternate.evidence_id],
            material_objection=False,
            objection="No material objection to the clearly labelled mock demonstration.",
        )
        self.store.set_finding_qualification(str(finding["finding_id"]), "REPORTABLE")
        return self.store.get_finding(str(finding["finding_id"]))

    def _ensure_session(
        self, engagement_id: str, label: str, role: str, tenant: str
    ) -> dict[str, object]:
        for session in self.store.list_account_sessions(engagement_id):
            if session["label"] == label:
                return session
        return self.store.create_account_session(
            engagement_id,
            label=label,
            role=role,
            tenant=tenant,
        )
