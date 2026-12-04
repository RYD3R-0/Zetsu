"""Dependency-aware local mock orchestrator for the complete research loop."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from research_core.adaptive import AdaptiveInvestigationService
from research_core.agent_runtime import AgentRuntime
from research_core.claim_integrity import ConclusionVerificationService
from research_core.class_readiness import (
    ClassReadinessRegistry,
    UnsupportedVulnerabilityClass,
)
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
        methodology_agent: object | None = None,
        playbooks: object | None = None,
        coverage_evidence: object | None = None,
        sensitive_data: object | None = None,
        campaign: object | None = None,
        campaign_loop: object | None = None,
        handoff: object | None = None,
        class_readiness: object | None = None,
        notifications: object | None = None,
        specialists: object | None = None,
        provenance: object | None = None,
        lead_intelligence: object | None = None,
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
        self.methodology_agent = methodology_agent
        self.playbooks = playbooks
        self.coverage_evidence = coverage_evidence
        self.sensitive_data = sensitive_data
        self.campaign = campaign
        self.campaign_loop = campaign_loop
        self.handoff = handoff
        self.class_readiness = class_readiness
        self.notifications = notifications
        self.specialists = specialists
        self.provenance = provenance
        self.lead_intelligence = lead_intelligence

    def _record_coverage_outcome(self, hypothesis_id: str) -> None:
        if self.coverage_evidence is None:
            return
        self.coverage_evidence.record_conclusion(
            hypothesis_id,
            actor="local-orchestrator",
            integration_tested=True,
        )

    def _execute_campaign_plan(
        self, engagement_id: str, hypothesis_id: str, *, draft_report: bool = True
    ) -> dict[str, object]:
        """Execute one read-only campaign plan through the authorized probe path.

        ``draft_report`` is false for pure coverage sweeps: they must prove the
        execution/verification/coverage chain without creating a report per class,
        which would flood the researcher queue with duplicate drafts.
        """
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
            return {"status": "BLOCKED", "reason": "hypothesis_not_found"}
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        dimensions = (
            scope.get("dimensions", {})
            if isinstance(scope.get("dimensions"), dict)
            else {}
        )
        from research_core.graphql_protocol import authoritative_claim_operation

        authoritative_operation = authoritative_claim_operation(scope)
        if authoritative_operation is None:
            return {"status": "BLOCKED", "reason": "invalid_claim_execution_semantics"}
        if authoritative_operation != "READ_ONLY":
            return {"status": "BLOCKED_REQUIRES_APPROVAL"}
        feature = self.store.get_feature(str(hypothesis["feature_id"]))
        if feature is None:
            return {"status": "BLOCKED", "reason": "feature_not_found"}
        application = self.store.get_application(str(feature["application_id"]))
        if application is None:
            return {"status": "BLOCKED", "reason": "application_not_found"}
        plans = [
            plan
            for plan in self.store.list_test_plans(engagement_id)
            if str(plan["hypothesis_id"]) == hypothesis_id
        ]
        plan = (
            plans[-1]
            if plans
            else self.hypothesis_engine.create_test_plan(engagement_id, hypothesis_id)
        )
        existing_attempts = [
            attempt
            for attempt in self.store.list_test_attempts(engagement_id)
            if str(attempt["test_plan_id"]) == str(plan["test_plan_id"])
        ]
        if existing_attempts:
            return {
                "status": str(existing_attempts[-1].get("result") or "INCONCLUSIVE"),
                "reason": "plan_already_attempted",
                "test_plan_id": plan["test_plan_id"],
            }
        attempt = self.store.create_test_attempt(
            engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-a",
            notes="Campaign read-only probe under Orchestrator authority.",
        )
        baseline_session = self._ensure_session(
            engagement_id, "account-a", "USER", "tenant-a"
        )
        alternate_session = self._ensure_session(
            engagement_id, "account-b", "USER", "tenant-b"
        )
        execution = self._execute_claim_probe(
            engagement_id,
            feature,
            application,
            attempt,
            hypothesis,
            baseline_session_id=str(baseline_session["session_id"]),
            alternate_session_id=str(alternate_session["session_id"]),
        )
        if execution and execution.get("finding_id"):
            verification = self.verification_engine.verify_claim_evidence(
                str(execution["finding_id"]),
                scope=scope,
                evidence_ids=[str(item) for item in execution["evidence_ids"]],
                rationale=(
                    "Campaign independent deterministic review of read-only "
                    "claim Evidence."
                ),
            )
            if verification["outcome"] != "VERIFIED":
                return {
                    "status": "VERIFICATION_BLOCKED",
                    "test_plan_id": plan["test_plan_id"],
                    "finding_id": execution["finding_id"],
                }
            ConclusionVerificationService(
                self.store, self.evidence_store
            ).verify(hypothesis_id)
            self.hypothesis_engine.evaluate_conclusion(
                hypothesis_id,
                rationale=(
                    "Campaign claim-specific Evidence and independent verification "
                    "were evaluated for the tested scope."
                ),
            )
            self._record_coverage_outcome(hypothesis_id)
            finding_id = str(execution["finding_id"])
            evidence_ids = [str(item) for item in execution["evidence_ids"]]
            critic = self.critic_engine.review(
                finding_id,
                evidence_ids=evidence_ids,
                material_objection=False,
                objection=(
                    "No material objection to the clearly labelled campaign "
                    "mock demonstration."
                ),
            )
            report_id = None
            if critic["outcome"] == "NO_OBJECTION":
                self.store.set_finding_qualification(finding_id, "REPORTABLE")
                if draft_report and self.report_writer is not None:
                    try:
                        report = self.report_writer.draft(finding_id)
                        self.store.set_report_lifecycle(
                            str(report["report_id"]), "READY"
                        )
                        report_id = str(report["report_id"])
                        self.store.publish_event(
                            engagement_id,
                            event_type="FINDING_REPORT_DRAFTED",
                            aggregate_type="finding",
                            aggregate_id=finding_id,
                            payload={"report_id": report_id, "campaign": True},
                        )
                        if self.notifications is not None:
                            self.notifications.notify(
                                engagement_id,
                                event_type="FINDING_REPORT_READY",
                                title="Qualified finding report ready",
                                body=f"Report {report_id} is ready for researcher review.",
                                severity="INFO",
                                dedup_key=f"report-ready:{finding_id}",
                            )
                    except Exception:
                        report_id = None
                # Learning consumes the verified finding, not the report draft:
                # a qualified, independently verified conclusion is learnable even
                # when no report is requested (class-coverage sweeps) or drafting
                # failed.
                finding = self.store.get_finding(finding_id)
                if finding is not None:
                    self.learning.record_verified_finding(
                        engagement_id=engagement_id,
                        finding_id=finding_id,
                        evidence_ids=evidence_ids,
                        impact=str(finding["impact"]),
                    )
            return {
                "status": "SUPPORTED",
                "test_plan_id": plan["test_plan_id"],
                "finding_id": finding_id,
                "report_id": report_id,
                "critic_outcome": critic["outcome"],
            }
        completed = self.store.get_test_attempt(str(attempt["test_attempt_id"]))
        return {
            "status": str((completed or {}).get("result") or "INCONCLUSIVE"),
            "test_plan_id": plan["test_plan_id"],
            "test_attempt_id": attempt["test_attempt_id"],
        }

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
        adaptive = AdaptiveInvestigationService(self.store, self.hypothesis_engine)
        baseline_session = self._ensure_session(
            engagement_id, "account-a", "USER", "tenant-a"
        )
        alternate_session = self._ensure_session(
            engagement_id, "account-b", "USER", "tenant-b"
        )
        stage_tasks: dict[str, list[str]] = {}
        terminal_task_ids: list[str] = []

        def output_of(task_id):
            task = self.store.get_agent_task(str(task_id))
            return json.loads(str(task["output_json"])) if task else {}

        def investigate_handler(payload):
            feature = self.store.get_feature(str(payload["feature_id"]))
            if feature is None:
                return {"investigation_id": None}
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
            assignments = []
            if self.specialists is not None:
                classes = [
                    str(item.get("function_class", ""))
                    for item in feature_evidence.get("endpoints", [])
                    if isinstance(item, dict) and item.get("function_class")
                ]
                assignments = self.specialists.assign_for_feature(
                    engagement_id,
                    feature_id=str(feature["feature_id"]),
                    function_classes=classes,
                    objective=f"Investigate {feature['name']}",
                )
                work_products = self.specialists.run_feature_assignments(
                    engagement_id, str(feature["feature_id"])
                )
                specialist_consumption = self.specialists.review_and_consume(
                    engagement_id,
                    [str(item["product_id"]) for item in work_products],
                )
            else:
                work_products = []
                specialist_consumption = []
            return {
                "investigation_id": str(investigation["investigation_id"]),
                "specialist_assignments": assignments,
                "specialist_work_products": work_products,
                "specialist_consumption": specialist_consumption,
            }

        def hypothesize_handler(payload):
            investigation_id = output_of(payload["investigate_task_id"]).get(
                "investigation_id"
            )
            if not investigation_id:
                return {"hypothesis_ids": []}
            generated = self.hypothesis_engine.generate_for_investigation(
                engagement_id, str(investigation_id)
            )
            research_hypotheses = []
            self.store.publish_event(
                engagement_id,
                event_type="FEATURE_HYPOTHESES_GENERATED",
                aggregate_type="feature",
                aggregate_id=str(payload["feature_id"]),
                payload={
                    "count": len(generated) + len(research_hypotheses),
                    "methodology_hypotheses": len(research_hypotheses),
                },
            )
            return {
                "hypothesis_ids": [
                    str(item["hypothesis_id"])
                    for item in generated + research_hypotheses
                ]
            }

        def plan_handler(payload):
            hypothesis_ids = output_of(payload["hypothesize_task_id"]).get(
                "hypothesis_ids", []
            )
            if not hypothesis_ids:
                return {"plan_id": None, "hypothesis_id": None}
            from research_core.claim_integrity import validate_claim_scope

            plans = {
                str(plan["hypothesis_id"])
                for plan in self.store.list_test_plans(engagement_id)
            }
            attempts_by_hypothesis: dict[str, list[dict]] = {}
            for attempt in self.store.list_test_attempts(engagement_id):
                attempts_by_hypothesis.setdefault(
                    str(attempt["hypothesis_id"]), []
                ).append(attempt)
            supported_classes = {
                "BROKEN_ACCESS_CONTROL",
                "ACCESS_CONTROL",
                "BUSINESS_LOGIC",
                "FILE_HANDLING",
                "INJECTION",
                "SSRF",
                "XXE",
                "PATH_TRAVERSAL",
                "DESERIALIZATION",
                "CACHE_POISONING",
                "MISCONFIGURATION",
                "OPEN_REDIRECT",
                "CSRF",
            }
            scored = []
            for candidate_id in hypothesis_ids:
                candidate = self.store.get_hypothesis(str(candidate_id))
                if candidate is None:
                    continue
                scope = json.loads(
                    str(candidate.get("claim_scope_json") or "{}")
                )
                validation = validate_claim_scope(scope)
                score = 0
                if validation["precise"]:
                    score += 30
                if str(scope.get("vulnerability_class")) in supported_classes:
                    score += 10
                score += {
                    "BUSINESS_LOGIC": 12,
                    "FILE_HANDLING": 12,
                    "AUTHENTICATION": 8,
                    "INJECTION": 10,
                    "SSRF": 10,
                    "XXE": 10,
                    "PATH_TRAVERSAL": 10,
                    "DESERIALIZATION": 10,
                    "CACHE_POISONING": 10,
                    "MISCONFIGURATION": 8,
                    "OPEN_REDIRECT": 10,
                    "CSRF": 10,
                }.get(str(scope.get("vulnerability_class")), 0)
                if str(
                    (scope.get("dimensions") or {}).get("api_surface", "")
                    if isinstance(scope.get("dimensions"), dict)
                    else ""
                ) in {"REST", "GRAPHQL"}:
                    score += 20
                if not attempts_by_hypothesis.get(str(candidate_id)):
                    score += 15
                if str(candidate_id) not in plans:
                    score += 10
                if candidate["conclusion"] == "UNRESOLVED":
                    score += 5
                scored.append(
                    (score, str(candidate.get("title") or ""), str(candidate_id))
                )
            scored.sort(key=lambda pair: (-pair[0], pair[1], pair[2]))
            hypothesis_id = scored[0][2] if scored else str(hypothesis_ids[0])
            selection_id = None
            playbook_guidance = []
            if self.playbooks is not None:
                hypothesis = self.store.get_hypothesis(str(hypothesis_id))
                scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
                class_map = {
                    "BROKEN_ACCESS_CONTROL": (
                        "AZ-01",
                        "SURF-API-REST",
                        ["rest", "json"],
                        ["read_only_execution", "two_account_contexts"],
                    ),
                    "ACCESS_CONTROL": (
                        "AZ-01",
                        "SURF-API-REST",
                        ["rest", "json"],
                        ["read_only_execution", "two_account_contexts"],
                    ),
                    "BUSINESS_LOGIC": (
                        "BL-01",
                        "SURF-WORKFLOW",
                        ["rest", "workflow"],
                        ["read_only_execution", "workflow_fixture"],
                    ),
                    "FILE_HANDLING": (
                        "SRF-05",
                        "SURF-FILE-RETRIEVAL",
                        ["rest", "file"],
                        ["read_only_execution", "file_fixture"],
                    ),
                }
                class_id, surface_id, technologies, capabilities = class_map.get(
                    str(scope.get("vulnerability_class", "")),
                    (
                        "AZ-01",
                        "SURF-API-REST",
                        ["rest", "json"],
                        ["read_only_execution", "two_account_contexts"],
                    ),
                )
                selection = self.playbooks.select(
                    engagement_id,
                    classification_ids=[class_id, surface_id],
                    technologies=technologies,
                    capabilities=capabilities,
                    investigation_id=str(hypothesis["investigation_id"]),
                )
                selection_id = selection["selection_id"]
                playbook_guidance = selection["selected"]
                self.store.publish_event(
                    engagement_id,
                    event_type="PLAYBOOK_SELECTED",
                    aggregate_type="hypothesis",
                    aggregate_id=str(hypothesis_id),
                    payload={
                        "selection_id": selection_id,
                        "selected": [
                            item["playbook_id"] for item in selection["selected"]
                        ],
                        "excluded": len(selection["excluded"]),
                        "advisory_only": True,
                    },
                )
            plan = self.hypothesis_engine.create_test_plan(
                engagement_id,
                hypothesis_id,
                playbook_guidance=playbook_guidance,
            )
            if self.methodology_agent is not None:
                try:
                    self.methodology_agent.suggest_test_plan_refinement(
                        engagement_id, hypothesis_id=hypothesis_id
                    )
                except ValueError:
                    pass
            return {
                "plan_id": str(plan["test_plan_id"]),
                "hypothesis_id": hypothesis_id,
                "playbook_selection_id": selection_id,
            }

        def attempt_handler(payload):
            plan = output_of(payload["plan_task_id"])
            if not plan.get("plan_id"):
                return {"attempt_id": None}
            attempt = self.store.create_test_attempt(
                engagement_id,
                test_plan_id=str(plan["plan_id"]),
                hypothesis_id=str(plan["hypothesis_id"]),
                account_context="account-a",
                notes="Deterministic local mock access-control test.",
            )
            return {"attempt_id": str(attempt["test_attempt_id"])}

        def execute_handler(payload):
            attempt = output_of(payload["attempt_task_id"])
            plan = output_of(payload["plan_task_id"])
            hypothesis_id = plan.get("hypothesis_id")
            feature = self.store.get_feature(str(payload["feature_id"]))
            if not attempt.get("attempt_id") or feature is None or not hypothesis_id:
                return {"finding_id": None, "evidence_ids": [], "executed": False}
            finding = self._execute_claim_probe(
                engagement_id,
                feature,
                self.store.get_application(str(feature["application_id"])),
                self.store.get_test_attempt(str(attempt["attempt_id"])),
                self.store.get_hypothesis(str(hypothesis_id)),
                baseline_session_id=str(payload["baseline_session_id"]),
                alternate_session_id=str(payload["alternate_session_id"]),
            )
            if finding is None:
                return {"finding_id": None, "evidence_ids": [], "executed": True}
            return {
                "finding_id": str(finding["finding_id"]),
                "evidence_ids": finding["evidence_ids"],
                "executed": True,
            }

        def verify_handler(payload):
            execution = output_of(payload["execute_task_id"])
            if not execution.get("finding_id"):
                return {"verified": False}
            finding = self.store.get_finding(str(execution["finding_id"]))
            scope = json.loads(
                str(
                    self.store.get_hypothesis(
                        str(finding["hypothesis_id"])
                    )["claim_scope_json"]
                )
            )
            verification = self.verification_engine.verify_claim_evidence(
                str(execution["finding_id"]),
                scope=scope,
                evidence_ids=[str(item) for item in execution["evidence_ids"]],
                rationale=(
                    "Independent deterministic review of class-specific baseline and "
                    "alternate mock Evidence."
                ),
            )
            if verification["outcome"] == "VERIFIED":
                finding = self.store.get_finding(str(execution["finding_id"]))
                if finding is not None and finding["hypothesis_id"]:
                    ConclusionVerificationService(
                        self.store, self.evidence_store
                    ).verify(str(finding["hypothesis_id"]))
                    self.hypothesis_engine.evaluate_conclusion(
                        str(finding["hypothesis_id"]),
                        rationale=(
                            "Claim-specific Evidence and independent verification "
                            "were evaluated for the tested scope."
                        ),
                    )
                    self._record_coverage_outcome(str(finding["hypothesis_id"]))
            return {
                "verified": verification["outcome"] == "VERIFIED",
                "checks": verification["checks"],
            }

        def review_handler(payload):
            investigation_id = output_of(payload["investigate_task_id"]).get(
                "investigation_id"
            )
            if not investigation_id:
                return {"review_outcome": None}
            execution = output_of(payload["execute_task_id"])
            if self.feature_reviewer is not None:
                review = self.feature_reviewer.review(
                    str(investigation_id),
                    finding_id=(
                        str(execution["finding_id"])
                        if execution.get("finding_id")
                        else None
                    ),
                    evidence_ids=[
                        str(item)
                        for item in execution.get("evidence_ids", [])
                    ],
                )
                return {
                    "review_outcome": str(review["outcome"]),
                    "review_id": review["review_id"],
                    "checkpoint": review["checkpoint"],
                }
            self.hunting_engine.record_feature_review(
                str(investigation_id),
                outcome="READY_TO_CLOSE",
                rationale="No remaining justified mock next step.",
            )
            return {"review_outcome": "READY_TO_CLOSE"}

        def critic_handler(payload):
            execution = output_of(payload["execute_task_id"])
            if not execution.get("finding_id"):
                return {"critic_outcome": None}
            review = self.critic_engine.review(
                str(execution["finding_id"]),
                evidence_ids=[str(item) for item in execution["evidence_ids"]],
                material_objection=False,
                objection="No material objection to the clearly labelled mock demonstration.",
            )
            return {"critic_outcome": str(review["outcome"])}

        def qualify_handler(payload):
            execution = output_of(payload["execute_task_id"])
            if not execution.get("finding_id"):
                return {"qualified": False}
            verification = output_of(payload["verify_task_id"])
            critic = output_of(payload["critic_task_id"])
            review = output_of(payload["review_task_id"])
            if review.get("review_outcome") == "UNDERSTANDING_INVALID":
                return {"qualified": False, "reason": "understanding_invalid"}
            if verification.get("verified") and critic.get("critic_outcome") == "NO_OBJECTION":
                self.store.set_finding_qualification(
                    str(execution["finding_id"]), "REPORTABLE"
                )
                return {"qualified": True}
            return {"qualified": False}

        def report_handler(payload):
            execution = output_of(payload["execute_task_id"])
            qualification = output_of(payload["qualify_task_id"])
            if not execution.get("finding_id") or not qualification.get("qualified"):
                return {"report_id": None}
            report = self.report_writer.draft(str(execution["finding_id"]))
            self.store.set_report_lifecycle(str(report["report_id"]), "READY")
            self.store.publish_event(
                engagement_id,
                event_type="FINDING_REPORT_DRAFTED",
                aggregate_type="finding",
                aggregate_id=str(execution["finding_id"]),
                payload={"report_id": str(report["report_id"])},
            )
            if self.lead_intelligence is not None:
                self.lead_intelligence.record_report_for_leads(
                    engagement_id,
                    finding_id=str(execution["finding_id"]),
                    report_id=str(report["report_id"]),
                )
            if self.notifications is not None:
                self.notifications.notify(
                    engagement_id,
                    event_type="FINDING_REPORT_READY",
                    title="Qualified finding report ready",
                    body=f"Report {report['report_id']} is ready for researcher review.",
                    severity="INFO",
                    dedup_key=f"report-ready:{execution['finding_id']}",
                )
            return {"report_id": str(report["report_id"])}

        def learn_handler(payload):
            execution = output_of(payload["execute_task_id"])
            report = output_of(payload["report_task_id"])
            if not execution.get("finding_id") or not report.get("report_id"):
                return {"learned": False}
            finding = self.store.get_finding(str(execution["finding_id"]))
            self.learning.record_verified_finding(
                engagement_id=engagement_id,
                finding_id=str(execution["finding_id"]),
                evidence_ids=[str(item) for item in execution["evidence_ids"]],
                impact=str(finding["impact"]),
            )
            return {"learned": True}

        def recon_handler(payload):
            recon = self.recon_engine.run(engagement_id)
            handoff_result = None
            if self.handoff is not None:
                handoff_result = self.handoff.build(engagement_id)
            self.store.publish_event(
                engagement_id,
                event_type="RECON_COMPLETED",
                aggregate_type="recon_run",
                aggregate_id=recon.recon_run_id,
                payload={
                    "assets": recon.assets,
                    "applications": recon.applications,
                    "features": recon.features,
                    "handoff_id": (
                        handoff_result.get("handoff_id")
                        if handoff_result is not None
                        else None
                    ),
                },
            )
            return {
                "recon_run_id": recon.recon_run_id,
                "handoff_id": (
                    handoff_result.get("handoff_id")
                    if handoff_result is not None
                    else None
                ),
                "feature_ids": [
                    str(feature["feature_id"])
                    for feature in self.store.list_features(engagement_id)
                ],
            }

        def adaptive_handler(payload):
            from research_core.evidence_hypothesis import (
                EvidenceDrivenHypothesisService,
            )
            from research_core.hypothesis_evolution import HypothesisEvolutionAdvisor

            from research_core.research_workflow import ResearchWorkflowService

            research_workflow = ResearchWorkflowService(self.store)
            research_needs = research_workflow.detect_concrete_needs(engagement_id)
            research_proposals = 0
            if self.methodology_agent is not None:
                for need in research_needs[:2]:
                    if need.get("duplicate") or need.get("status") != "PROPOSED":
                        continue
                    context = need.get("sanitized_context", {})
                    result = self.methodology_agent.research(
                        engagement_id,
                        investigation_id=context.get("investigation_id"),
                        hypothesis_id=need.get("hypothesis_id"),
                        vulnerability_class=context.get("vulnerability_class"),
                        research_question=str(need["question"]),
                    )
                    if result.get("findings"):
                        research_workflow.record_proposal(
                            str(need["need_id"]),
                            answer="; ".join(
                                str(item["methodology"])
                                for item in result["findings"]
                            ),
                            sources=result["findings"][0].get("sources", []),
                            source_verification_status="SYNTHETIC_FIXTURE",
                            limitations=(
                                "Local synthetic methodology; not external public "
                                "research and not application Evidence."
                            ),
                            provider=str(result["provider"]),
                        )
                        research_proposals += 1
            evidence_proposals = EvidenceDrivenHypothesisService(
                self.store,
                self.hypothesis_engine,
                self.evidence_store,
                evolution_advisor=HypothesisEvolutionAdvisor(
                    self.store, self.evidence_store
                ),
            ).propose_actions(engagement_id)
            reassessment = adaptive.reassess(engagement_id)
            applied = adaptive.apply_safe_actions(engagement_id)
            specialist_follow_ups = []
            if self.specialists is not None:
                specialist_follow_ups = self.specialists.apply_follow_up_actions(
                    engagement_id, self.hypothesis_engine
                )
            feature_review_follow_ups = []
            if self.feature_reviewer is not None:
                feature_review_follow_ups = (
                    self.feature_reviewer.process_follow_up_actions(
                        engagement_id, auto_review=True
                    )
                )
            campaign_result = None
            if self.campaign_loop is not None:
                campaign_result = self.campaign_loop.run(
                    engagement_id,
                    execute_read_only_plan=self._execute_campaign_plan,
                    max_rounds=3,
                    max_actions=5,
                    total_action_budget=15,
                )
            elif self.campaign is not None:
                campaign_result = self.campaign.run_round(
                    engagement_id,
                    execute_read_only_plan=self._execute_campaign_plan,
                    max_actions=5,
                )
            self.store.publish_event(
                engagement_id,
                event_type="ADAPTIVE_REASSESSMENT_COMPLETED",
                aggregate_type="engagement",
                aggregate_id=engagement_id,
                payload={
                    "actions": len(reassessment["actions"]),
                    "allocation": len(reassessment["allocation"]),
                    "safe_applied": applied["applied_count"],
                    "evidence_proposals": len(evidence_proposals["actions"]),
                    "evidence_proposal_types": evidence_proposals.get(
                        "action_types", {}
                    ),
                    "specialist_follow_ups": specialist_follow_ups,
                    "feature_review_follow_ups": feature_review_follow_ups,
                    "research_needs": len(research_needs),
                    "research_proposals": research_proposals,
                    "campaign": (
                        campaign_result.get("summary")
                        if campaign_result is not None
                        else None
                    ),
                },
            )
            return {
                "actions": len(reassessment["actions"]),
                "allocation": len(reassessment["allocation"]),
                "safe_applied": applied["applied_count"],
                "evidence_proposals": len(evidence_proposals["actions"]),
                "evidence_proposal_types": evidence_proposals.get(
                    "action_types", {}
                ),
                "specialist_follow_ups": specialist_follow_ups,
                "feature_review_follow_ups": feature_review_follow_ups,
                "research_needs": len(research_needs),
                "research_proposals": research_proposals,
                "campaign": (
                    campaign_result.get("summary")
                    if campaign_result is not None
                    else None
                ),
            }

        def finalize_handler(payload):
            from research_core.research_synthesis import (
                BlindSpotResearchService,
                CrossAgentSynthesisService,
            )

            composite = self.hypothesis_engine.generate_composite_hypotheses(
                engagement_id
            )
            BlindSpotResearchService(self.store).review(engagement_id)
            synthesis = CrossAgentSynthesisService(self.store).synthesize(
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
            return {
                "composite_hypotheses": len(composite),
                "synthesis_report_id": synthesis["report_id"],
            }

        for task_type, handler in {
            "control_recon": recon_handler,
            "control_investigate": investigate_handler,
            "control_hypothesize": hypothesize_handler,
            "control_plan": plan_handler,
            "control_attempt": attempt_handler,
            "control_execute": execute_handler,
            "control_verify": verify_handler,
            "control_review": review_handler,
            "control_critic": critic_handler,
            "control_qualify": qualify_handler,
            "control_report": report_handler,
            "control_learn": learn_handler,
            "control_adaptive": adaptive_handler,
            "control_finalize": finalize_handler,
        }.items():
            runtime.register(task_type, handler)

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

        def queue_stage(feature_id, task_type, role, inputs, depends_on):
            existing = [
                task
                for task in self.store.list_agent_tasks(engagement_id)
                if task["task_type"] == task_type
                and json.loads(str(task["input_json"])).get("feature_id") == feature_id
            ]
            if existing:
                return str(existing[0]["task_id"])
            task = manager.queue(
                engagement_id,
                role=role,
                task_type=task_type,
                task_input={"engagement_id": engagement_id, "feature_id": feature_id, **inputs},
                depends_on=depends_on,
            )
            return str(task["task_id"])

        def on_recon_completed(payload):
            for feature_id in feature_ids:
                investigate = queue_stage(
                    feature_id, "control_investigate", AgentRole.HYPOTHESIS,
                    {"recon_task_id": str(recon_task["task_id"])},
                    [str(recon_task["task_id"])],
                )
                hypothesize = queue_stage(
                    feature_id, "control_hypothesize", AgentRole.HYPOTHESIS,
                    {"investigate_task_id": investigate}, [investigate],
                )
                plan = queue_stage(
                    feature_id, "control_plan", AgentRole.HYPOTHESIS,
                    {"hypothesize_task_id": hypothesize}, [hypothesize],
                )
                attempt = queue_stage(
                    feature_id, "control_attempt", AgentRole.EXECUTION,
                    {"plan_task_id": plan}, [plan],
                )
                execute = queue_stage(
                    feature_id, "control_execute", AgentRole.EXECUTION,
                    {
                        "attempt_task_id": attempt,
                        "plan_task_id": plan,
                        "baseline_session_id": str(baseline_session["session_id"]),
                        "alternate_session_id": str(alternate_session["session_id"]),
                    },
                    [attempt],
                )
                verify = queue_stage(
                    feature_id, "control_verify", AgentRole.VERIFICATION,
                    {"execute_task_id": execute}, [execute],
                )
                critic = queue_stage(
                    feature_id, "control_critic", AgentRole.CRITIC,
                    {"execute_task_id": execute}, [verify],
                )
                review = queue_stage(
                    feature_id, "control_review", AgentRole.HYPOTHESIS,
                    {"investigate_task_id": investigate, "execute_task_id": execute},
                    [execute],
                )
                qualify = queue_stage(
                    feature_id, "control_qualify", AgentRole.VERIFICATION,
                    {"execute_task_id": execute, "verify_task_id": verify,
                     "critic_task_id": critic, "review_task_id": review},
                    [critic, review],
                )
                report = queue_stage(
                    feature_id, "control_report", AgentRole.REPORTING,
                    {"execute_task_id": execute, "qualify_task_id": qualify},
                    [qualify],
                )
                learn = queue_stage(
                    feature_id, "control_learn", AgentRole.LEARNING,
                    {"execute_task_id": execute, "report_task_id": report},
                    [report],
                )
                stage_tasks[feature_id] = [
                    investigate, hypothesize, plan, attempt, execute,
                    verify, critic, qualify, report, learn, review,
                ]
                terminal_task_ids.extend([learn, review])

        dispatcher.subscribe("RECON_COMPLETED", on_recon_completed)
        dispatcher.dispatch(
            engagement_id, consumer_name=f"control-plane:{engagement_id}"
        )
        adaptive_task = manager.queue(
            engagement_id,
            role=AgentRole.ORCHESTRATOR,
            task_type="control_adaptive",
            task_input={"engagement_id": engagement_id},
            depends_on=terminal_task_ids,
        )
        finalize_task = manager.queue(
            engagement_id,
            role=AgentRole.ORCHESTRATOR,
            task_type="control_finalize",
            task_input={"engagement_id": engagement_id},
            depends_on=[str(adaptive_task["task_id"])],
        )
        runtime.run_ready(engagement_id, limit=500)

        tasks = self.store.list_agent_tasks(engagement_id)
        outputs = {
            str(task["task_id"]): json.loads(str(task["output_json"]))
            for task in tasks
        }
        investigations = sum(
            1 for task in tasks if task["task_type"] == "control_investigate"
            and task["state"] == "COMPLETED"
        )
        hypotheses = sum(
            len(outputs.get(str(task["task_id"]), {}).get("hypothesis_ids", []))
            for task in tasks if task["task_type"] == "control_hypothesize"
        )
        attempts = sum(
            1 for task in tasks if task["task_type"] == "control_attempt"
            and outputs.get(str(task["task_id"]), {}).get("attempt_id")
        )
        findings = sum(
            1 for task in tasks if task["task_type"] == "control_execute"
            and outputs.get(str(task["task_id"]), {}).get("finding_id")
        )
        reports = sum(
            1 for task in tasks if task["task_type"] == "control_report"
            and outputs.get(str(task["task_id"]), {}).get("report_id")
        )
        final_task = self.store.get_agent_task(str(finalize_task["task_id"]))
        final_output = outputs.get(str(finalize_task["task_id"]), {})
        if self.sensitive_data is not None:
            analysis = self.sensitive_data.analyze_context(engagement_id)
            self.store.publish_event(
                engagement_id,
                event_type="SENSITIVE_DATA_ANALYZED",
                aggregate_type="engagement",
                aggregate_id=engagement_id,
                payload={
                    "observations": analysis["observations"],
                    "evidence_scanned": analysis["evidence_scanned"],
                    "categories": analysis["categories"],
                },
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
                "Executed through per-stage dependency-linked tasks and durable events.",
                "All execution used deterministic local mock runtimes.",
                "No live target or external network request was made.",
            ),
        )

    def _record_playbook_provenance(
        self,
        *,
        engagement_id: str,
        test_plan_id: str,
        test_attempt_id: str,
        evidence_ids: list[str],
        plan_coverage: dict[str, object],
        scope: dict[str, object],
    ) -> list[dict[str, object]]:
        from research_core.provenance import (
            ProvenanceRejected,
            playbook_contexts,
        )

        records = []
        contexts = playbook_contexts(plan_coverage)
        if not contexts or self.provenance is None:
            return records
        claim_requirement = str(scope.get("expected_secure_behavior", ""))
        verification_requirement = str(
            scope.get("candidate_insecure_behavior", "")
        )
        for evidence_id in evidence_ids:
            evidence = self.store.get_evidence(str(evidence_id))
            if evidence is None:
                raise ProvenanceRejected("Evidence disappeared before provenance recording")
            metadata = json.loads(str(evidence["metadata_json"]))
            operation_id = str(metadata["operation_id"])
            for context in contexts:
                records.append(
                    self.provenance.record(
                        context,
                        engagement_id=engagement_id,
                        test_plan_id=test_plan_id,
                        test_attempt_id=test_attempt_id,
                        operation_id=operation_id,
                        evidence_id=str(evidence_id),
                        claim_requirement=claim_requirement,
                        verification_requirement=verification_requirement,
                    )
                )
        for record in records:
            self.provenance.verify(str(record["provenance_id"]))
        return records

    def _execute_claim_probe(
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
        import json as _json

        from research_core.claim_integrity import (
            classify_evidence_against_scope,
            map_attempt_evidence,
            validate_claim_scope,
        )

        scope = _json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        validation = validate_claim_scope(scope)
        if not validation["precise"]:
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="INCONCLUSIVE",
                rationale=(
                    "Claim scope is not precise enough for class-specific execution: "
                    + "; ".join(validation["reasons"])
                ),
            )
            return None
        plan = self.store.get_test_plan(str(attempt.get("test_plan_id", "")))
        plan_coverage = {}
        if plan is not None:
            try:
                plan_coverage = json.loads(str(plan.get("coverage_json") or "{}"))
            except json.JSONDecodeError:
                plan_coverage = {}
        playbook_plan = plan_coverage.get("playbook_plan") if isinstance(plan_coverage, dict) else None
        if isinstance(playbook_plan, dict) and playbook_plan.get("steps"):
            steps = playbook_plan.get("steps")
            if playbook_plan.get("execution_authorized") is not False or not isinstance(steps, list):
                self.hypothesis_engine.record_attempt_result(
                    str(attempt["test_attempt_id"]),
                    result="INVALID_TEST",
                    rationale="Playbook plan is missing advisory-only safety markers.",
                )
                return None
            if any(step.get("authorization") != "POLICY_AND_EXECUTION_ENGINE_REQUIRED" for step in steps):
                self.hypothesis_engine.record_attempt_result(
                    str(attempt["test_attempt_id"]),
                    result="INVALID_TEST",
                    rationale="Playbook step attempts to bypass execution authority.",
                )
                return None
        if self.class_readiness is not None:
            try:
                self.class_readiness.require_scope(scope)
            except UnsupportedVulnerabilityClass as exc:
                self.hypothesis_engine.record_attempt_result(
                    str(attempt["test_attempt_id"]),
                    result="INVALID_TEST",
                    rationale=(
                        "No approved class runtime exists for this claim; the "
                        f"claim was not executed: {exc}"
                    ),
                )
                return None
        vulnerability_class = str(scope.get("vulnerability_class", ""))
        scope_dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        requested_operation = str(
            scope_dimensions.get("operation", "READ_ONLY")
            if isinstance(scope_dimensions, dict)
            else "READ_ONLY"
        )
        if requested_operation == "STATE_CHANGING":
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="INCONCLUSIVE",
                rationale=(
                    "State-changing claim requires an operation-specific approval; "
                    "the automatic mock orchestration path does not self-approve."
                ),
            )
            return None
        runtime_keys = {
            "BROKEN_ACCESS_CONTROL": "access_control",
            "ACCESS_CONTROL": "access_control",
            "BUSINESS_LOGIC": "business_logic",
            "FILE_HANDLING": "file_handling",
            "AUTHENTICATION": "authentication",
        }
        api_surface = str(
            scope_dimensions.get("api_surface", "")
            if isinstance(scope_dimensions, dict)
            else ""
        )
        runtime_key = {
            "REST": "rest_api",
            "GRAPHQL": "graphql",
            "CLASS_FIXTURE": "class_mock",
        }.get(api_surface, runtime_keys.get(vulnerability_class))
        if runtime_key is None:
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="INVALID_TEST",
                rationale="No approved class runtime exists for the claim class.",
            )
            return None
        coverage = scope.get("coverage", {}) if isinstance(scope, dict) else {}
        endpoints = coverage.get("endpoints", []) if isinstance(coverage, dict) else []
        if not isinstance(endpoints, list) or len(endpoints) != 1:
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="INCONCLUSIVE",
                rationale="Claim scope does not identify one executable endpoint.",
            )
            return None
        endpoint = endpoints[0]
        method = str(endpoint.get("methods", ["GET"])[0]).upper()
        path = str(endpoint.get("path_template", ""))
        import re as _re

        resource_ids = (
            coverage.get("resource_ids", [])
            if isinstance(coverage, dict)
            else []
        )
        replacement = (
            str(resource_ids[0])
            if isinstance(resource_ids, list) and len(resource_ids) == 1
            else "1"
        )
        path = _re.sub(r"\{[^}]+\}", replacement, path)
        extra_headers: list[tuple[str, str]] = []
        protocol = ""
        if str(scope_dimensions.get("api_surface", "")) == "CLASS_FIXTURE":
            extra_headers = [
                (
                    "X-Mock-Class",
                    str(scope_dimensions.get("class_key", "")),
                ),
                (
                    "X-Mock-Payload",
                    str(scope_dimensions.get("synthetic_payload", "")),
                ),
            ]
        if str(scope_dimensions.get("api_surface", "")) == "GRAPHQL":
            from research_core.graphql_protocol import graphql_document_for_scope

            graphql_document = graphql_document_for_scope(scope)
            if graphql_document is None:
                self.hypothesis_engine.record_attempt_result(
                    str(attempt["test_attempt_id"]),
                    result="BLOCKED_BY_POLICY",
                    rationale=(
                        "GraphQL claim semantics are invalid or inconsistent; "
                        "the probe was refused before policy evaluation."
                    ),
                )
                return None
            protocol = "GRAPHQL_QUERY"
            extra_headers = [
                ("X-Mock-GraphQL-Query", graphql_document),
                (
                    "X-Mock-GraphQL-Operation",
                    str(scope_dimensions.get("graphql_operation_type", "query")),
                ),
                (
                    "X-Mock-GraphQL-Field",
                    str(scope_dimensions.get("graphql_root_field", "viewer")),
                ),
                (
                    "X-Mock-GraphQL-Id",
                    str(scope_dimensions.get("object_owner", "account-a")),
                ),
                (
                    "X-Mock-GraphQL-Nested",
                    str(scope_dimensions.get("graphql_nested_path", "")),
                ),
            ]
        asset = self.store.get_asset(str(application["asset_id"]))
        if asset is None:
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="INCONCLUSIVE",
                rationale="The mock asset record was unavailable.",
            )
            return None
        origin = str(asset["origin"])
        url = origin + path
        baseline = self.execution_engine.execute(
            OperationIntent(
                engagement_id,
                method,
                url,
                OperationClass.READ_ONLY,
                "Baseline class-specific mock ownership request.",
                account_context="account-a",
                variation="baseline",
                session_id=baseline_session_id,
                request_headers=tuple(extra_headers),
                protocol=protocol,
            ),
            runtime_key=runtime_key,
        )
        alternate = self.execution_engine.execute(
            OperationIntent(
                engagement_id,
                method,
                url,
                OperationClass.READ_ONLY,
                "Controlled class-specific alternate-account mock comparison.",
                account_context="account-b",
                variation="alternate-account",
                session_id=alternate_session_id,
                request_headers=tuple(extra_headers),
                protocol=protocol,
            ),
            runtime_key=runtime_key,
        )
        if not baseline.evidence_id or not alternate.evidence_id:
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="INCONCLUSIVE",
                rationale="Baseline or alternate class Evidence was unavailable.",
            )
            return None
        evidence_ids = [baseline.evidence_id, alternate.evidence_id]
        mapping = map_attempt_evidence(
            self.store,
            self.evidence_store,
            engagement_id=engagement_id,
            scope=scope,
            attempt={
                "test_attempt_id": str(attempt["test_attempt_id"]),
                "evidence_ids_json": _json.dumps(evidence_ids),
            },
        )
        classification = classify_evidence_against_scope(scope, mapping)
        if classification["positive_ready"]:
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="SUPPORTED",
                evidence_ids=evidence_ids,
                rationale="Class-specific baseline and alternate Evidence matched.",
            )
            self._record_playbook_provenance(
                engagement_id=engagement_id,
                test_plan_id=str(plan["test_plan_id"]) if plan is not None else "",
                test_attempt_id=str(attempt["test_attempt_id"]),
                evidence_ids=evidence_ids,
                plan_coverage=plan_coverage,
                scope=scope,
            )
            finding = self.store.create_finding(
                engagement_id,
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                test_attempt_id=str(attempt["test_attempt_id"]),
                title=f"Simulated {vulnerability_class.lower()} in {feature['name']}",
                vulnerability_class=vulnerability_class,
                impact=(
                    "The deterministic mock class fixture demonstrated a simulated "
                    "boundary failure only; it is not a live-target finding."
                ),
            )
            if self.lead_intelligence is not None:
                self.lead_intelligence.record_finding_for_leads(
                    engagement_id,
                    hypothesis_id=str(hypothesis["hypothesis_id"]),
                    finding_id=str(finding["finding_id"]),
                )
            return {
                "finding_id": str(finding["finding_id"]),
                "evidence_ids": evidence_ids,
            }
        if classification["negative_ready"]:
            self.hypothesis_engine.record_attempt_result(
                str(attempt["test_attempt_id"]),
                result="NOT_SUPPORTED",
                evidence_ids=evidence_ids,
                rationale="Class-specific baseline and alternate Evidence were secure.",
            )
            self._record_playbook_provenance(
                engagement_id=engagement_id,
                test_plan_id=str(plan["test_plan_id"]) if plan is not None else "",
                test_attempt_id=str(attempt["test_attempt_id"]),
                evidence_ids=evidence_ids,
                plan_coverage=plan_coverage,
                scope=scope,
            )
            ConclusionVerificationService(
                self.store, self.evidence_store
            ).verify(str(hypothesis["hypothesis_id"]))
            self.hypothesis_engine.evaluate_conclusion(
                str(hypothesis["hypothesis_id"]),
                rationale="Class-specific negative Evidence evaluated for the tested scope.",
            )
            self._record_coverage_outcome(str(hypothesis["hypothesis_id"]))
            return None
        self.hypothesis_engine.record_attempt_result(
            str(attempt["test_attempt_id"]),
            result="INCONCLUSIVE",
            evidence_ids=evidence_ids,
            rationale="Class-specific Evidence did not satisfy either conclusion condition.",
        )
        return None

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
