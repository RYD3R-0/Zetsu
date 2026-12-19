"""Dependency-aware local mock orchestrator for the complete research loop."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from research_core.adaptive import AdaptiveInvestigationService
from research_core.agent_runtime import AgentRuntime
from research_core.claim_integrity import ConclusionVerificationService
from research_core.critic_evidence import derive_critic_review
from research_core.class_readiness import (
    ClassReadinessRegistry,
    UnsupportedVulnerabilityClass,
)
from research_core.agents import AgentTaskManager
from research_core.domain import EngagementState, OperationClass, OperationIntent
from research_core.entities import AgentRole
from research_core.events import EventDispatcher
from research_core.execution import ExecutionEngine, _runtime_is_mock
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
    # Work the run did not reach. A bounded run must not read as full coverage: these
    # tasks exist and are queued, not skipped.
    queued_tasks: int = 0
    # Features whose hypotheses yielded no executable plan. Their attempt stage has
    # nothing to create, and saying so is different from silently completing.
    unplanned_features: int = 0
    notes: tuple[str, ...] = field(default_factory=tuple)


def _interleave_candidates(
    candidates: list[tuple[int, str, dict[str, object], str]],
    priority: dict[str, int],
) -> list[tuple[int, str, dict[str, object], str]]:
    """Offer one candidate per class before any class gets a second turn.

    A global priority sort fills the bounded sweep with the first classes and
    leaves the tail of the enabled set unprobed. Interleaving by class keeps the
    per-feature bound intact while ensuring every class that has a candidate is
    reached before repeats.
    """
    by_subclass: dict[
        str, list[tuple[int, str, dict[str, object], str]]
    ] = {}
    for candidate in candidates:
        by_subclass.setdefault(candidate[3], []).append(candidate)
    class_order = sorted(
        by_subclass, key=lambda subclass: priority.get(subclass, 99)
    )
    ordered: list[tuple[int, str, dict[str, object], str]] = []
    while True:
        progressed = False
        for subclass in class_order:
            queue = by_subclass[subclass]
            if queue:
                ordered.append(queue.pop(0))
                progressed = True
        if not progressed:
            break
    return ordered


_LIVE_CLASS_IMPACTS: dict[str, str] = {
    "MIS-04": (
        "A document response was observed without the browser-security headers "
        "the policy expects."
    ),
    "MIS-02": "A debug response was observed disclosing internal detail.",
    "MIS-05": (
        "A backup-shaped response was observed exposing a sensitive file signature."
    ),
    "BRW-02": (
        "A cross-origin response was observed reflecting an arbitrary Origin with "
        "credentials."
    ),
    "BRW-04": (
        "A redirect was observed sending a request parameter to a different origin."
    ),
    "BRW-06": (
        "A redirect or generated link was observed using a forwarded host value."
    ),
    "INJ-09": (
        "The injected markup was observed reflected unescaped in the response."
    ),
    "INJ-07": (
        "The injected template expression was observed evaluated in the response."
    ),
    "INJ-01": (
        "The injected marker was observed reflected unescaped in an executing "
        "response context."
    ),
    "INJ-04": (
        "The true and false SQL predicates produced materially different results "
        "while the baseline matched neither."
    ),
    "INJ-06": (
        "The response contained shell command output that the control did not."
    ),
    "INJ-08": (
        "A directory or XML query parser returned a driver-specific exception "
        "for injected syntax."
    ),
    "INJ-05": (
        "The NoSQL true and false probes were observed returning different "
        "response lengths."
    ),
    "SRF-01": (
        "The application fetched an attacker-supplied callback URL, and the "
        "controlled OAST receiver recorded the request it made."
    ),
    "SRF-03": (
        "A response was observed returning a file signature from outside the "
        "intended directory."
    ),
    "BRW-07": (
        "The injected marker was observed reflected in a shared-cacheable response."
    ),
    "BRW-08": (
        "An authenticated response was observed carrying a shared-cache directive."
    ),
    "AZ-01": (
        "An object returned to the owning identity was observed returned to a "
        "second identity."
    ),
    "AUTH-01": (
        "Protected content returned for the baseline session was observed returned "
        "anonymously."
    ),
    "AZ-02": (
        "A privileged function returned its result to an identity without the "
        "required role."
    ),
    "MIS-01": (
        "A sensitive-configuration response was observed carrying a credential-"
        "shaped value."
    ),
    "MIS-03": (
        "A storage path was observed serving an anonymous listing of its contents."
    ),
    "MIS-07": (
        "A cache hit was observed serving the baseline identity's content to a "
        "second identity."
    ),
    "BRW-03": (
        "A state-changing page was observed served without any framing protection."
    ),
    "AZ-03": (
        "A privileged property submitted by the under-privileged identity was "
        "observed accepted and read back as elevated."
    ),
    "AZ-05": (
        "A privileged property the caller may not choose was observed persisted "
        "in the stored document."
    ),
    "AUTH-06": (
        "An authorization credential was observed redirected to a destination "
        "the client did not register."
    ),
    "AUTH-03": (
        "A recovery response was observed carrying the recovery token itself."
    ),
    "MIS-06": (
        "A login was observed accepted with a recognisable default credential."
    ),
    "AUTH-07": (
        "An account registration was observed accepted with no duplicate-"
        "identity control refusing the same request."
    ),
    "SRF-04": (
        "Active content was observed uploaded and returned intact by the store."
    ),
    "SRF-06": (
        "A file parser was observed disclosing internal detail in its response."
    ),
    "SRF-07": (
        "Deserializing the submitted payload was observed producing an execution "
        "artefact."
    ),
    "BRW-01": (
        "A state change was observed accepted without the anti-CSRF token the "
        "control request requires."
    ),
    "BRW-09": (
        "A state change was observed accepted from a foreign Origin or Referer."
    ),
    "INJ-02": (
        "Untrusted markup submitted by the probe was observed persisted and "
        "served unescaped on a later retrieval."
    ),
    "AUTH-02": (
        "An identity attribute was observed changed and the new identity then "
        "authenticated without the required verification."
    ),
    "AZ-07": (
        "The same resource was observed refused by one interface and returned "
        "by an equivalent discovered interface."
    ),
    "AUTH-04": (
        "A protected resource was observed returned to a first-factor-only "
        "session when the researcher-supplied MFA skip context was applied, "
        "while the same session was refused without it."
    ),
}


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
        researcher_handoff: object | None = None,
        auth_domain: object | None = None,
        technique_knowledge: object | None = None,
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
        self.researcher_handoff = researcher_handoff
        self.auth_domain = auth_domain
        self.class_readiness = class_readiness
        self.notifications = notifications
        self.specialists = specialists
        self.provenance = provenance
        self.lead_intelligence = lead_intelligence
        # Accepted so factory wiring stays uniform. The Orchestrator does not
        # generate technique candidates itself; the Hypothesis engine does.
        self.technique_knowledge = technique_knowledge
        # A researcher-supplied session for live class probes. The CLI sets this from
        # the owner-only session file; the services load scope/endpoint/application
        # from stored records, so the headers are the only caller-supplied input.
        self.live_request_headers: tuple[tuple[str, str], ...] = ()
        self.live_alternate_request_headers: tuple[tuple[str, str], ...] = ()
        self.live_auth_hosts: tuple[str, ...] = ()
        self.live_mfa_context: dict[str, object] | None = None
        self.capability_router: object | None = None
        self.live_alternate_auth_hosts: tuple[str, ...] = ()
        # An explicitly configured OAST service (with a public/loopback
        # callback base URL) enables the SSRF live class. It is never created
        # implicitly and no probe runs without it.
        self.live_oast_service: object | None = None
        self.live_oast_callback_timeout: float = 5.0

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
            derived = derive_critic_review(
                self.store, self.evidence_store, finding_id, evidence_ids
            )
            critic = self.critic_engine.review(
                finding_id,
                evidence_ids=evidence_ids,
                material_objection=derived["material_objection"],
                objection=derived["objection"],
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
        """Run the designed lifecycle for one Engagement.

        The name is historical. The pipeline is component-generic: with the default
        components it runs against fixtures, and with a live recon engine and a live
        execution engine it runs Discovery on real responses and stops at the execution
        boundary rather than accepting a mock verdict for a live target.
        """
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
            if self.methodology_agent is not None:
                # Consume methodology research findings that already exist for
                # this investigation (from a prior research pass or CLI) during
                # re-entry, so the results become persisted hypotheses rather
                # than remaining only in the dashboard/provenance tables.
                existing_findings = self.store.list_methodology_research_findings(
                    engagement_id, investigation_id=str(investigation_id)
                )
                if existing_findings:
                    research_hypotheses = self.methodology_agent.propose_hypotheses(
                        engagement_id,
                        investigation_id=str(investigation_id),
                        finding_ids=[
                            str(item["finding_id"]) for item in existing_findings
                        ],
                    )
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
                "AUTHENTICATION",
            }
            scored = []
            for candidate_id in hypothesis_ids:
                candidate = self.store.get_hypothesis(str(candidate_id))
                if candidate is None:
                    continue
                # Preserved candidates have no precise scope by construction and
                # cannot be planned; scoring them would only let one win and then
                # fail inside ``create_test_plan``.
                if candidate.get("lifecycle") == "NEEDS_CONTEXT":
                    continue
                scope = json.loads(
                    str(candidate.get("claim_scope_json") or "{}")
                )
                if str(
                    (scope.get("dimensions") or {}).get("operation", "")
                ).upper() == "STATE_CHANGING":
                    # Approval-bound state-changing live scopes belong to the
                    # governed live-class sweep, which supplies the researcher
                    # approvals; the standard per-feature attempt must not
                    # consume them.
                    continue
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
            if not scored:
                return {"plan_id": None, "hypothesis_id": None}
            hypothesis_id = scored[0][2]
            selection_id = None
            playbook_guidance = []
            if self.playbooks is not None:
                hypothesis = self.store.get_hypothesis(str(hypothesis_id))
                scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
                # Map a claim to its class/surface. There is deliberately NO
                # default entry: an unrecognised class must not silently receive
                # another class's methodology (previously every unknown class
                # fell back to AZ-01 IDOR). No mapping means no playbook, which is
                # recorded as a methodology gap rather than appearing covered.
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
                mapped = class_map.get(str(scope.get("vulnerability_class", "")))
                if mapped is None:
                    self.store.publish_event(
                        engagement_id,
                        event_type="PLAYBOOK_NOT_APPLICABLE",
                        aggregate_type="hypothesis",
                        aggregate_id=str(hypothesis_id),
                        payload={
                            "reason": "class_not_mapped_to_playbook",
                            "vulnerability_class": str(
                                scope.get("vulnerability_class", "")
                            ),
                            "advisory_only": True,
                        },
                    )
                else:
                    class_id, surface_id, technologies, capabilities = mapped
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
                return {
                    "attempt_id": None,
                    "reason": (
                        "No executable plan: every hypothesis for this feature needs "
                        "more context or has no precise scope."
                    ),
                }
            attempt = self.store.create_test_attempt(
                engagement_id,
                test_plan_id=str(plan["plan_id"]),
                hypothesis_id=str(plan["hypothesis_id"]),
                account_context="account-a",
                notes="Read-only claim probe; execution authority decides whether it may run.",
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
            if finding is None or not finding["hypothesis_id"]:
                return {"verified": False}
            hypothesis = self.store.get_hypothesis(str(finding["hypothesis_id"]))
            if hypothesis is None:
                return {"verified": False}
            scope = json.loads(str(hypothesis["claim_scope_json"]))
            from research_core.claim_integrity import live_class_identity

            verification = self._verify_finding(
                str(execution["finding_id"]),
                [str(item) for item in execution["evidence_ids"]],
                scope,
                live_class=live_class_identity(scope) is not None,
            )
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
            finding_id = str(execution["finding_id"])
            evidence_ids = [str(item) for item in execution["evidence_ids"]]
            derived = derive_critic_review(
                self.store, self.evidence_store, finding_id, evidence_ids
            )
            review = self.critic_engine.review(
                finding_id,
                evidence_ids=evidence_ids,
                material_objection=derived["material_objection"],
                objection=derived["objection"],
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
            # The role-separated panel is a readiness requirement, so it has to be
            # recorded before a draft is attempted. Running it here rather than
            # letting `draft` fail keeps the finding's state honest: the panel's
            # verdict is what decides whether a report may exist, not an
            # exception halfway through drafting.
            from research_core.review_panel import ReviewPanel

            panel_result = ReviewPanel(self.store).record(
                str(execution["finding_id"])
            )
            if not panel_result["all_passed"]:
                self.store.publish_event(
                    engagement_id,
                    event_type="FINDING_PANEL_BLOCKED",
                    aggregate_type="finding",
                    aggregate_id=str(execution["finding_id"]),
                    payload={
                        "blocked_by": panel_result["blocked_by"],
                        "summary": panel_result["summary"],
                    },
                )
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
            # D07: the investigation's next step is derived from what its
            # findings actually established, and the decision is recorded rather
            # than inferred later. It is not applied automatically: the
            # investigation state is a control state other workflows branch on,
            # so the pipeline publishes the recommendation and leaves the
            # transition to the caller that owns it.
            investigation_id = str(payload.get("investigation_id") or "")
            if not investigation_id and "investigate_task_id" in payload:
                investigation_id = str(
                    output_of(payload["investigate_task_id"]).get(
                        "investigation_id"
                    )
                    or ""
                )
            if investigation_id:
                from research_core.investigation_planner import (
                    InvestigationPlanner,
                )

                try:
                    decision = InvestigationPlanner(self.store).decide(
                        investigation_id
                    )
                except KeyError:
                    decision = None
                if decision is not None:
                    self.store.publish_event(
                        engagement_id,
                        event_type="INVESTIGATION_NEXT_STEP",
                        aggregate_type="feature_investigation",
                        aggregate_id=investigation_id,
                        payload=decision.to_dict(),
                    )
                    return {
                        "learned": True,
                        "next_step": decision.next_step.value,
                        "recommended_state": decision.recommended_state,
                    }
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
            research_hypotheses = 0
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
                        first_finding = result["findings"][0]
                        external = bool(result.get("external_access"))
                        raw_sources = first_finding.get("sources")
                        if not isinstance(raw_sources, list):
                            try:
                                raw_sources = json.loads(
                                    str(first_finding.get("sources_json") or "[]")
                                )
                            except (TypeError, ValueError):
                                raw_sources = []
                        research_workflow.record_proposal(
                            str(need["need_id"]),
                            answer="; ".join(
                                str(item["methodology"])
                                for item in result["findings"]
                            ),
                            sources=raw_sources,
                            source_verification_status=(
                                "REFERENCE_RECORDED"
                                if external
                                else "SYNTHETIC_FIXTURE"
                            ),
                            limitations=(
                                "Public-web research references retrieved under "
                                "DDR-03 sanitisation; unreviewed advisory provenance, "
                                "not application Evidence and not automatically "
                                "approved methodology."
                                if external
                                else "Local synthetic methodology; not external public "
                                "research and not application Evidence."
                            ),
                            provider=str(result["provider"]),
                        )
                        research_proposals += 1
                        investigation_id = (result.get("context") or {}).get(
                            "investigation_id"
                        )
                        if investigation_id:
                            proposed = self.methodology_agent.propose_hypotheses(
                                engagement_id,
                                investigation_id=str(investigation_id),
                                finding_ids=[
                                    str(item["finding_id"])
                                    for item in result["findings"]
                                ],
                            )
                            research_hypotheses += len(proposed)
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
            synthesis_result = None
            significant_discovery_event = bool(
                specialist_follow_ups
                or feature_review_follow_ups
                or evidence_proposals.get("actions")
                or research_hypotheses
                or applied.get("applied_count")
            )
            if significant_discovery_event:
                # RA20 event-driven trigger: correlate multi-agent results,
                # discoveries and conflicts during the adaptive stage rather
                # than waiting only for finalization. Synthesis is advisory,
                # deduplicated by correlation fingerprint, and never mutates
                # hypotheses, conclusions or Evidence.
                from research_core.research_synthesis import (
                    CrossAgentSynthesisService,
                )

                synthesis_result = CrossAgentSynthesisService(self.store).synthesize(
                    engagement_id, trigger="ADAPTIVE_SIGNIFICANT_EVENT"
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
                    "methodology_hypotheses": research_hypotheses,
                    "event_driven_synthesis_report_id": (
                        synthesis_result.get("report_id")
                        if synthesis_result is not None
                        else None
                    ),
                    "event_driven_synthesis_deduplicated": (
                        bool(synthesis_result.get("deduplicated"))
                        if synthesis_result is not None
                        else None
                    ),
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
                "methodology_hypotheses": research_hypotheses,
                "synthesis_report_id": (
                    synthesis_result.get("report_id")
                    if synthesis_result is not None
                    else None
                ),
                "synthesis_deduplicated": (
                    bool(synthesis_result.get("deduplicated"))
                    if synthesis_result is not None
                    else None
                ),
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
            blind_spot_service = BlindSpotResearchService(self.store)
            blind_spot_service.review(engagement_id)
            blind_spot_hypotheses = blind_spot_service.propose_hypotheses(
                engagement_id
            )
            synthesis = CrossAgentSynthesisService(self.store).synthesize(
                engagement_id, trigger="FINALIZE"
            )
            # The pass that just finished may have used the live read-only transport.
            # Saying "mock-only" then is false, and the researcher reads this reason to
            # decide what happens next.
            live_pass = bool(getattr(self.recon_engine, "is_live", False))
            stop_reason = (
                "Live orchestration pass completed; discovery used the read-only "
                "transport, execution is bounded by the reviewed policy and the "
                "available runtimes, and researcher direction is required."
                if live_pass
                else "Mock-only orchestration pass completed; awaiting researcher direction."
            )
            self.store.await_researcher(
                engagement_id,
                reason=stop_reason,
                stop_basis="BOUNDED_COMPLETION",
            )
            self.store.publish_event(
                engagement_id,
                event_type="ENGAGEMENT_AWAITING_RESEARCHER",
                aggregate_type="engagement",
                aggregate_id=engagement_id,
                payload={
                    "reason": stop_reason,
                    "researcher_handoff": (
                        self.researcher_handoff.build(engagement_id)
                        if self.researcher_handoff is not None
                        else None
                    ),
                },
            )
            return {
                "composite_hypotheses": len(composite),
                "blind_spot_hypotheses": len(blind_spot_hypotheses),
                "synthesis_report_id": synthesis["report_id"],
                "synthesis_deduplicated": bool(synthesis.get("deduplicated")),
                "synthesis_trigger": synthesis.get("trigger", "FINALIZE"),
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
                    feature_id, "control_investigate", AgentRole.HUNTING,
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
                    {
                        "execute_task_id": execute,
                        "report_task_id": report,
                        # The stage that owns the investigation id, so the learn
                        # handler can derive this investigation's next step
                        # instead of a generic one.
                        "investigate_task_id": investigate,
                    },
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
        # The batch bound must cover the whole dependency chain: every discovered
        # feature queues eleven stage tasks, so a fixed floor undercounts real
        # surfaces and silently leaves the tail features uninvestigated. The
        # chain is 11 stages per feature plus the control-plane tasks, with
        # headroom; the per-stage handlers remain individually bounded.
        runtime.run_ready(
            engagement_id, limit=max(500, len(feature_ids) * 12 + 50)
        )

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
        queued = sum(
            1
            for task in self.store.list_agent_tasks(engagement_id)
            if str(task.get("state")) == "QUEUED"
        )
        unplanned = sum(
            1
            for task in tasks
            if task["task_type"] == "control_attempt"
            and not outputs.get(str(task["task_id"]), {}).get("attempt_id")
        )
        base_notes = (
            (
                "Executed through per-stage dependency-linked tasks and durable events.",
                "Reconnaissance used the live read-only transport: GET/HEAD only, "
                "through the reviewed program policy and the engagement's own scope.",
                "Class execution and verification run only where recorded Evidence "
                "satisfies their contracts; a live engine refuses a scripted mock "
                "runtime rather than accepting its outcome.",
            )
            if getattr(self.recon_engine, "is_live", False)
            else (
                "Executed through per-stage dependency-linked tasks and durable events.",
                "All execution used deterministic local mock runtimes.",
                "No live target or external network request was made.",
            )
        )
        if queued:
            base_notes += (
                f"{queued} stage task(s) remain QUEUED for features outside this run's "
                "batch; they were not skipped.",
            )
        if unplanned:
            base_notes += (
                f"{unplanned} feature(s) had no executable plan; no attempt was "
                "recorded for them rather than inventing one.",
            )
        return OrchestrationSummary(
            recon_run_id=recon_run_id,
            investigations=investigations,
            hypotheses=hypotheses,
            test_attempts=attempts,
            findings=findings,
            reports=reports,
            awaiting_researcher=awaiting,
            queued_tasks=queued,
            unplanned_features=unplanned,
            notes=base_notes,
        )

    def _record_probe_steps(
        self,
        *,
        engagement_id: str,
        plan: dict[str, object] | None,
        attempt: dict[str, object],
        step_bindings: dict[int, dict[str, object]],
    ) -> None:
        """Record step outcomes after the attempt result is persisted.

        Recording earlier would read an empty attempt result and mislabel every
        step. A failure is recorded as an explicit event rather than swallowed.
        """
        if plan is None:
            return
        try:
            from research_core.playbook_steps import record_step_execution

            record_step_execution(
                self.store,
                engagement_id=engagement_id,
                test_plan_id=str(plan["test_plan_id"]),
                test_attempt_id=str(attempt["test_attempt_id"]),
                step_bindings=step_bindings,
            )
        except Exception as exc:
            self.store.record_event(
                engagement_id,
                "PLAYBOOK_STEPS_RECORDING_FAILED",
                {
                    "test_attempt_id": str(attempt["test_attempt_id"]),
                    "error_class": type(exc).__name__,
                },
            )

    def _bind_probe_steps(
        self,
        *,
        plan_coverage: dict[str, object],
        baseline_evidence_id: str,
        alternate_evidence_id: str,
    ) -> dict[int, dict[str, object]]:
        """Leave textual steps unbound without a verified semantic mapping."""
        return {}

    def _auth_token_for(self, engagement_id: str, label: str) -> str | None:
        """Return a synthetic auth session token for a seeded account label."""
        from research_core.auth_mock import SYNTHETIC_ACCOUNTS

        auth = getattr(self, "auth_domain", None)
        if auth is None:
            return None
        fixture = SYNTHETIC_ACCOUNTS.get(label)
        if fixture is None:
            return None
        try:
            result = auth.login(
                engagement_id,
                label=label,
                credential=str(fixture["password"]),
                mfa_code=str(fixture["mfa_code"]) if fixture["mfa_enabled"] else None,
                secure=True,
            )
        except Exception:
            return None
        token = result.get("session_token") if isinstance(result, dict) else None
        return str(token) if token else None

    def _operation_for_evidence(self, evidence_id: str) -> str | None:
        record = self.store.get_evidence(str(evidence_id))
        if record is None:
            return None
        try:
            metadata = json.loads(str(record.get("metadata_json") or "{}"))
        except (TypeError, ValueError):
            return None
        operation_id = metadata.get("operation_id")
        return str(operation_id) if operation_id else None

    def _record_playbook_provenance(
        self,
        *,
        engagement_id: str,
        test_plan_id: str,
        test_attempt_id: str,
        evidence_ids: list[str],
        plan_coverage: dict[str, object],
        scope: dict[str, object],
        step_bindings: dict[int, dict[str, object]] | None = None,
    ) -> list[dict[str, object]]:
        from research_core.provenance import (
            ProvenanceRejected,
            playbook_contexts,
        )
        from research_core.playbook_steps import STEP_PERFORMED, build_step_records

        records = []
        if not step_bindings or self.provenance is None:
            return records
        contexts = playbook_contexts(plan_coverage)
        contexts_by_order = {}
        for context in contexts:
            if context.plan_step_order in contexts_by_order:
                raise ProvenanceRejected("Ambiguous playbook step order")
            contexts_by_order[context.plan_step_order] = context
        steps = build_step_records(
            self.store,
            test_plan_id=test_plan_id,
            test_attempt_id=test_attempt_id,
            step_bindings=step_bindings,
        )
        steps_by_order = {step["order"]: step for step in steps}
        pending = []
        for order, binding in step_bindings.items():
            if type(order) is not int or not isinstance(binding, dict):
                raise ProvenanceRejected("Invalid playbook step binding")
            context = contexts_by_order.get(order)
            step = steps_by_order.get(order)
            if (
                context is None
                or step is None
                or step["outcome"] != STEP_PERFORMED
                or step["playbook_id"] != context.playbook_id
                or step["version"] != context.version
                or step["instruction"] != context.instruction
                or not set(step["bound_evidence_ids"]).issubset(evidence_ids)
            ):
                raise ProvenanceRejected("Unverified playbook step binding")
            for evidence_id in step["bound_evidence_ids"]:
                pending.append((context, step["bound_operation_id"], evidence_id))
        claim_requirement = str(scope.get("expected_secure_behavior", ""))
        verification_requirement = str(
            scope.get("candidate_insecure_behavior", "")
        )
        # Batch atomically: the service inserts and verifies every record in one
        # write transaction, so a failure on any record rolls all of them back.
        # This replaces an earlier guard that refused multi-record requests
        # outright because the service could only commit records one at a time.
        records = self.provenance.record_batch(
            [
                {
                    "context": context,
                    "engagement_id": engagement_id,
                    "test_plan_id": test_plan_id,
                    "test_attempt_id": test_attempt_id,
                    "operation_id": operation_id,
                    "evidence_id": evidence_id,
                    "claim_requirement": claim_requirement,
                    "verification_requirement": verification_requirement,
                }
                for context, operation_id, evidence_id in pending
            ]
        )
        return records

    def run_live_class_sweep(
        self,
        engagement_id: str,
        *,
        feature_id: str | None = None,
        draft_reports: bool = False,
        max_per_feature: int = 42,
        max_hypotheses: int = 100,
        phases: tuple[int, ...] | None = None,
    ) -> dict[str, object]:
        """Execute the live-class hypotheses the normal pipeline left unattempted.

        The standard pipeline attempts one hypothesis per feature. A real feature can
        be eligible for several live classes (for example headers and CORS on the same
        page), so this sweep creates a plan and attempt for the remaining live-class
        hypotheses. It is bounded per feature and per run, requires a non-mock engine,
        and refuses rather than fabricate when the execution path is not live.
        """
        import json as _json
        from collections import Counter

        from research_core.claim_integrity import live_class_identity

        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Sweep requires an existing Engagement")
        if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
            raise PermissionError(
                "Live class sweep requires an active, policy-approved Engagement"
            )
        if _runtime_is_mock(self.execution_engine.runtime):
            return {
                "status": "REFUSED",
                "reason": "A live execution engine is required.",
                "selected": 0,
                "executed": 0,
                "findings": [],
                "skipped": [],
            }
        attempts = self.store.list_test_attempts(engagement_id)
        # An attempt that executed the hypothesis excludes it from re-testing.
        # A BLOCKED_BY_POLICY attempt never sent a request, so the sweep may
        # retry that hypothesis once the block is resolved (for example after
        # the researcher approves the exact state-changing operation); replaying
        # it is not a replay of an executed test.
        _EXECUTED_RESULTS = {
            "SUPPORTED",
            "NOT_SUPPORTED",
            "INCONCLUSIVE",
            "INVALID_TEST",
        }
        attempted = {
            str(item["hypothesis_id"])
            for item in attempts
            if str(item["result"]) in _EXECUTED_RESULTS
        }
        hypotheses = {
            str(item["hypothesis_id"]): item
            for item in self.store.list_hypotheses(engagement_id)
        }
        existing_per_feature: Counter[str] = Counter()
        for attempt in attempts:
            if str(attempt["result"]) not in _EXECUTED_RESULTS:
                continue
            hypothesis = hypotheses.get(str(attempt["hypothesis_id"]))
            if hypothesis is None:
                continue
            try:
                attempt_scope = _json.loads(
                    str(hypothesis.get("claim_scope_json") or "{}")
                )
            except _json.JSONDecodeError:
                continue
            if live_class_identity(attempt_scope) is None:
                continue
            existing_per_feature[str(hypothesis["feature_id"])] += 1
        priority = {
            "MIS-04": 0,
            "MIS-02": 1,
            "MIS-05": 2,
            "BRW-02": 3,
            "BRW-04": 4,
            "BRW-06": 5,
            "INJ-09": 6,
            "SRF-03": 7,
            "INJ-07": 8,
            "INJ-05": 9,
            "BRW-07": 10,
            "BRW-08": 11,
            "AZ-01": 12,
            "AZ-04": 13,
            "AUTH-01": 14,
            "AZ-02": 15,
            "INJ-01": 16,
            "INJ-04": 17,
            "INJ-06": 18,
            "INJ-08": 19,
            "AZ-06": 20,
            "SRF-05": 21,
            "SRF-01": 22,
            "MIS-01": 23,
            "MIS-03": 24,
            "MIS-07": 25,
            "BRW-03": 26,
            "AZ-03": 27,
            "AZ-05": 28,
            "AUTH-06": 29,
            "AUTH-03": 30,
            "MIS-06": 31,
            "AUTH-07": 32,
            "SRF-04": 33,
            "SRF-06": 34,
            "SRF-07": 35,
            "BRW-01": 36,
            "BRW-09": 37,
            "INJ-02": 38,
            "AUTH-02": 39,
            "AZ-07": 40,
            "AUTH-04": 41,
        }
        candidates: list[tuple[int, str, dict[str, object], str]] = []
        from research_core.assessment_phases import phase_for_subclass

        phase_set = set(phases) if phases is not None else None
        for hypothesis in hypotheses.values():
            if str(hypothesis["hypothesis_id"]) in attempted:
                continue
            if feature_id is not None and str(
                hypothesis["feature_id"]
            ) != str(feature_id):
                continue
            try:
                scope = _json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
            except _json.JSONDecodeError:
                continue
            subclass = live_class_identity(scope)
            if subclass is None:
                continue
            if phase_set is not None:
                phase = phase_for_subclass(subclass)
                if phase is None or phase.number not in phase_set:
                    continue
            candidates.append(
                (
                    priority.get(subclass, 99),
                    str(hypothesis.get("created_at") or ""),
                    hypothesis,
                    subclass,
                )
            )
        candidates.sort(key=lambda item: (item[0], item[1], item[2]["hypothesis_id"]))
        candidates = _interleave_candidates(candidates, priority)
        selected: list[dict[str, object]] = []
        per_feature: Counter[str] = Counter()
        for _priority, _created, hypothesis, _subclass in candidates:
            if len(selected) >= max_hypotheses:
                break
            feature_id = str(hypothesis["feature_id"])
            if (
                existing_per_feature[feature_id] + per_feature[feature_id]
                >= max_per_feature
            ):
                continue
            selected.append(hypothesis)
            per_feature[feature_id] += 1
        findings: list[dict[str, object]] = []
        reports: list[dict[str, object]] = []
        skipped: list[dict[str, object]] = []
        for hypothesis in selected:
            feature = self.store.get_feature(str(hypothesis["feature_id"]))
            application = (
                self.store.get_application(str(feature["application_id"]))
                if feature is not None
                else None
            )
            try:
                plan = self.hypothesis_engine.create_test_plan(
                    engagement_id, str(hypothesis["hypothesis_id"])
                )
            except Exception as exc:  # noqa: BLE001 - a skipped class must not abort the sweep
                skipped.append(
                    {
                        "hypothesis_id": str(hypothesis["hypothesis_id"]),
                        "reason": f"{type(exc).__name__}: {exc}",
                    }
                )
                continue
            attempt = self.store.create_test_attempt(
                engagement_id,
                test_plan_id=str(plan["test_plan_id"]),
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                account_context="account-a",
                notes="Live class sweep; read-only claim probe.",
            )
            try:
                scope = _json.loads(str(hypothesis["claim_scope_json"]))
            except _json.JSONDecodeError:
                continue
            router = getattr(self, "capability_router", None)
            if router is not None and callable(
                getattr(router, "select_for_scope", None)
            ):
                selection = router.select_for_scope(
                    engagement_id, scope
                )
                if selection.get("selected") is None:
                    skipped.append(
                        {
                            "hypothesis_id": str(hypothesis["hypothesis_id"]),
                            "reason": (
                                "No configured capability matched the claim scope; "
                                "a governed improvement proposal was recorded."
                            ),
                        }
                    )
                    continue
            outcome = self._execute_live_class_probe(
                engagement_id, feature, attempt, scope
            )
            if outcome and outcome.get("finding_id"):
                finding_id = str(outcome["finding_id"])
                try:
                    verification = self._verify_finding(
                        finding_id,
                        [str(item) for item in outcome.get("evidence_ids", [])],
                        scope,
                        live_class=True,
                    )
                except Exception as exc:  # noqa: BLE001 - a failed verification is reported
                    skipped.append(
                        {
                            "finding_id": finding_id,
                            "reason": type(exc).__name__,
                        }
                    )
                    continue
                if verification.get("outcome") != "VERIFIED":
                    skipped.append(
                        {
                            "finding_id": finding_id,
                            "reason": "NOT_VERIFIED",
                        }
                    )
                    continue
                findings.append(
                    {
                        "finding_id": finding_id,
                        "hypothesis_id": str(hypothesis["hypothesis_id"]),
                    }
                )
                if draft_reports:
                    report_id = self._draft_live_report(
                        engagement_id,
                        finding_id,
                        [str(item) for item in outcome.get("evidence_ids", [])],
                        feature,
                    )
                    if report_id:
                        reports.append(
                            {
                                "finding_id": finding_id,
                                "report_id": report_id,
                            }
                        )
                    else:
                        skipped.append(
                            {
                                "finding_id": finding_id,
                                "reason": "REPORT_NOT_READY",
                            }
                        )
        return {
            "status": "COMPLETED",
            "selected": len(selected),
            "executed": len(selected) - len(skipped),
            "findings": findings,
            "reports": reports,
            "skipped": skipped,
        }

    def _draft_live_report(
        self,
        engagement_id: str,
        finding_id: str,
        evidence_ids: list[str],
        feature: dict[str, object],
    ) -> str | None:
        """Draft a live report only after the critic clears the finding.

        The report is a draft for researcher review, never a submission. The
        renderer uses live wording and the asset origin as the target label. A
        failed readiness check leaves the finding CONFIRMED and records a skip.
        """
        if self.report_writer is None or self.critic_engine is None:
            return None
        if not evidence_ids:
            return None
        report_id = None
        try:
            derived = derive_critic_review(
                self.store, self.evidence_store, finding_id, evidence_ids
            )
            critic = self.critic_engine.review(
                finding_id,
                evidence_ids=evidence_ids,
                material_objection=derived["material_objection"],
                objection=derived["objection"],
            )
            if str(critic.get("outcome")) != "NO_OBJECTION":
                return None
            from research_core.review_panel import ReviewPanel

            panel = ReviewPanel(self.store).record(finding_id)
            if any(
                str(review.get("outcome")) != "PASS"
                for review in panel.get("reviews", [])
            ):
                return None
            application = self.store.get_application(
                str(feature.get("application_id") or "")
            )
            asset = (
                self.store.get_asset(str(application.get("asset_id") or ""))
                if application is not None
                else None
            )
            target_label = str((asset or {}).get("origin") or "")
            report = self.report_writer.draft(
                finding_id,
                live=True,
                target_label=target_label,
            )
            report_id = str(report["report_id"])
            self.store.set_report_lifecycle(report_id, "READY")
            # Promote only after the draft exists and is READY. A failure before
            # this point leaves the finding CONFIRMED; a failure at promotion
            # leaves the report as a DRAFT rather than a ready report.
            self.store.set_finding_qualification(finding_id, "REPORTABLE")
        except Exception:  # noqa: BLE001 - optional output
            # A report is optional output; a failed draft must not turn a
            # verified finding into a failed sweep or leave it REPORTABLE
            # without a ready report.
            if report_id:
                try:
                    self.store.set_report_lifecycle(report_id, "DRAFT")
                except Exception:  # noqa: BLE001 - report the failed draft
                    pass
            return None
        self.store.publish_event(
            engagement_id,
            event_type="FINDING_REPORT_DRAFTED",
            aggregate_type="finding",
            aggregate_id=finding_id,
            payload={"report_id": report_id, "live": True},
        )
        return report_id

    def _execute_live_class_probe(
        self,
        engagement_id: str,
        feature: dict[str, object],
        attempt: dict[str, object],
        scope: dict[str, object],
    ) -> dict[str, object] | None:
        """Execute a live class probe and let its verifier decide the outcome."""
        from research_core.claim_integrity import LIVE_CLASS_SOURCES
        from research_core.live_class_attempt import LiveClassAttemptService

        service = LiveClassAttemptService(
            self.store,
            self.evidence_store,
            self.execution_engine,
            oast_service=getattr(self, "live_oast_service", None),
            oast_callback_timeout=float(
                getattr(self, "live_oast_callback_timeout", 5.0)
            ),
        )
        outcome = service.execute(
            engagement_id,
            hypothesis_id=str(attempt.get("hypothesis_id") or ""),
            attempt_id=str(attempt["test_attempt_id"]),
            request_headers=tuple(self.live_request_headers),
            alternate_request_headers=tuple(
                self.live_alternate_request_headers
            ),
            auth_hosts=tuple(self.live_auth_hosts),
            alternate_auth_hosts=tuple(self.live_alternate_auth_hosts),
            approvals_by_fingerprint=dict(
                getattr(self, "live_state_changing_approvals", None) or {}
            ),
            mfa_context=getattr(self, "live_mfa_context", None),
        )
        attempt_id = str(attempt["test_attempt_id"])
        if outcome is None:
            self.hypothesis_engine.record_attempt_result(
                attempt_id,
                result="INVALID_TEST",
                rationale="The live scope is not bound to an enabled class verifier.",
            )
            return None
        verdict = outcome["verdict"]
        evidence_ids = [str(item) for item in outcome.get("evidence_ids", [])]
        subclass = str(outcome.get("subclass_id") or "LIVE")
        rule = LIVE_CLASS_SOURCES.get(subclass)
        if rule is None:
            self.hypothesis_engine.record_attempt_result(
                attempt_id,
                result="INVALID_TEST",
                rationale="The live subclass is not registered for this release.",
            )
            return None
        status = str(verdict.get("verdict") or "INCONCLUSIVE")
        reason = str(verdict.get("reason") or "")
        if outcome.get("blocked"):
            # Nothing was sent: the policy boundary blocked the probe pending a
            # researcher approval. Recording INCONCLUSIVE would say a test ran
            # and could not decide; BLOCKED_BY_POLICY says no request happened,
            # which is what lets the sweep retry it after approval.
            self.hypothesis_engine.record_attempt_result(
                attempt_id,
                result="BLOCKED_BY_POLICY",
                rationale=reason or "The live probe was blocked before any request was sent.",
            )
            return None
        if status == "VULNERABLE":
            if not evidence_ids:
                self.hypothesis_engine.record_attempt_result(
                    attempt_id,
                    result="INCONCLUSIVE",
                    rationale="The live verdict carried no Evidence.",
                )
                return None
            self.hypothesis_engine.record_attempt_result(
                attempt_id,
                result="SUPPORTED",
                evidence_ids=evidence_ids,
                rationale=reason or "The live class verifier confirmed the claim.",
            )
            base_impact = _LIVE_CLASS_IMPACTS.get(
                subclass,
                "The live class verifier observed the claimed behavior in the "
                "recorded exchanges.",
            )
            impact = f"{base_impact} {reason}".strip()
            missing = verdict.get("missing")
            if isinstance(missing, list) and missing:
                impact += " Missing: " + ", ".join(str(item) for item in missing)
            finding = self.store.create_finding(
                engagement_id,
                hypothesis_id=str(attempt.get("hypothesis_id") or "") or None,
                test_attempt_id=attempt_id,
                title=f"{subclass} in {feature['name']}",
                vulnerability_class=rule["vulnerability_class"],
                impact=impact,
            )
            if self.lead_intelligence is not None:
                self.lead_intelligence.record_finding_for_leads(
                    engagement_id,
                    hypothesis_id=str(attempt.get("hypothesis_id") or ""),
                    finding_id=str(finding["finding_id"]),
                )
            return {
                "finding_id": str(finding["finding_id"]),
                "evidence_ids": evidence_ids,
            }
        if status == "NOT_VULNERABLE":
            self.hypothesis_engine.record_attempt_result(
                attempt_id,
                result="NOT_SUPPORTED",
                evidence_ids=evidence_ids,
                rationale=reason or "The live class verifier did not confirm the claim.",
            )
            return None
        self.hypothesis_engine.record_attempt_result(
            attempt_id,
            result="INCONCLUSIVE",
            evidence_ids=evidence_ids,
            rationale=reason or "The live class verifier could not decide the claim.",
        )
        return None

    def _verify_finding(
        self,
        finding_id: str,
        evidence_ids: list[str],
        scope: dict,
        *,
        live_class: bool,
    ) -> dict[str, object]:
        """Verify one finding and promote its hypothesis when the checks pass.

        The standard pipeline and the bounded live-class sweep both use this method.
        The sweep previously created findings without verification, so a finding the
        class verifier had confirmed still read as CANDIDATE.
        """
        rationale = (
            "Independent deterministic review of the registered class verifier's "
            "live baseline and alternate exchanges."
            if live_class
            else "Independent deterministic review of class-specific baseline and "
            "alternate mock Evidence."
        )
        verification = self.verification_engine.verify_claim_evidence(
            finding_id,
            scope=scope,
            evidence_ids=evidence_ids,
            rationale=rationale,
        )
        if verification["outcome"] == "VERIFIED":
            finding = self.store.get_finding(finding_id)
            if finding is not None and finding["hypothesis_id"]:
                ConclusionVerificationService(self.store, self.evidence_store).verify(
                    str(finding["hypothesis_id"])
                )
                self.hypothesis_engine.evaluate_conclusion(
                    str(finding["hypothesis_id"]),
                    rationale=(
                        "Live class verifier Evidence and independent verification "
                        "were evaluated for the tested scope."
                        if live_class
                        else "Claim-specific Evidence and independent verification "
                        "were evaluated for the tested scope."
                    ),
                )
                self._record_coverage_outcome(str(finding["hypothesis_id"]))
        return verification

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
        conditions = (
            scope.get("conclusion_conditions", {})
            if isinstance(scope, dict)
            else {}
        )
        if isinstance(conditions, dict) and "LIVE_VERIFIER" in conditions:
            from research_core.claim_integrity import live_class_identity

            if live_class_identity(scope) is None:
                self.hypothesis_engine.record_attempt_result(
                    str(attempt["test_attempt_id"]),
                    result="INVALID_TEST",
                    rationale=(
                        "A live class scope must carry the exact registered source, "
                        "subclass, vulnerability class, and read-only operation."
                    ),
                )
                return None
            if _runtime_is_mock(self.execution_engine.runtime):
                self.hypothesis_engine.record_attempt_result(
                    str(attempt["test_attempt_id"]),
                    result="INVALID_TEST",
                    rationale=(
                        "A live class scope cannot be answered by a mock runtime."
                    ),
                )
                return None
            return self._execute_live_class_probe(
                engagement_id, feature, attempt, scope
            )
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
        # Ownership claims in this system model "same resource, different
        # identity": both exchanges address the claim's resource id, and the
        # difference is which identity is authenticated. The baseline is the
        # resource owner reading its own object; the alternate is the attacker
        # reading that same object. This is what the claim conditions encode.
        is_ownership_claim = vulnerability_class in {
            "BROKEN_ACCESS_CONTROL",
            "ACCESS_CONTROL",
        }
        if is_ownership_claim and api_surface == "REST":
            # Real access-control comparison on one target resource:
            #   baseline : authenticated as the owner, reads the owner's object
            #   alternate: authenticated as the principal, reads that same object
            # Both address the owner's resource id, which is also the claim's
            # attacked resource. The only difference is the authenticated
            # identity, so a success/failure difference is genuinely authorization.
            owner_id = str(
                scope_dimensions.get("object_owner")
                or scope_dimensions.get("actor_context")
                or replacement
            )
            target_path = _re.sub(r"\{[^}]+\}", owner_id, path)
            baseline_path = target_path
            alternate_path = target_path
            path = target_path
        else:
            baseline_path = _re.sub(r"\{[^}]+\}", replacement, path)
            alternate_path = baseline_path
            path = baseline_path
        extra_headers: list[tuple[str, str]] = []
        account_label = str(
            scope_dimensions.get("actor_context")
            or scope_dimensions.get("account_context")
            or "account-a"
        )
        principal_label = str(
            scope_dimensions.get("principal_context")
            or scope_dimensions.get("resource_owner")
            or "account-b"
        )
        protocol = ""
        if str(scope_dimensions.get("api_surface", "")) == "CLASS_FIXTURE":
            extra_headers = [
                ("X-Mock-Class", str(scope_dimensions.get("class_key", ""))),
                ("X-Mock-Payload", str(scope_dimensions.get("synthetic_payload", ""))),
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

        # Build per-request headers now that the surface headers are final.
        baseline_extra_headers = list(extra_headers)
        alternate_extra_headers = list(extra_headers)
        if vulnerability_class in {"BROKEN_ACCESS_CONTROL", "ACCESS_CONTROL"}:
            baseline_extra_headers.extend(
                [
                    ("X-Mock-Account", account_label),
                    ("X-Mock-Resource-Owner", account_label),
                ]
            )
            alternate_extra_headers.extend(
                [
                    ("X-Mock-Account", account_label),
                    ("X-Mock-Resource-Owner", principal_label),
                ]
            )

        actor_headers: list[tuple[str, str]] | None = None
        principal_headers: list[tuple[str, str]] | None = None
        if str(scope_dimensions.get("api_surface", "")) == "REST":
            owner_label = str(
                scope_dimensions.get("object_owner")
                or scope_dimensions.get("owner_context")
                or "account-a"
            )
            rest_principal = str(
                scope_dimensions.get("principal_context") or "account-b"
            )
            owner_token = self._auth_token_for(engagement_id, owner_label)
            principal_token = self._auth_token_for(engagement_id, rest_principal)
            if not owner_token or not principal_token:
                self.hypothesis_engine.record_attempt_result(
                    str(attempt["test_attempt_id"]),
                    result="INCONCLUSIVE",
                    rationale=(
                        "No synthetic auth session could be established for the "
                        "REST claim contexts, so the ownership test was not run."
                    ),
                )
                return None
            actor_headers = [("X-Mock-Auth-Session", owner_token)]
            principal_headers = [("X-Mock-Auth-Session", principal_token)]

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
                origin + baseline_path,
                OperationClass.READ_ONLY,
                "Baseline class-specific mock ownership request.",
                account_context=(
                    str(
                        scope_dimensions.get("object_owner")
                        or scope_dimensions.get("owner_context")
                        or "account-a"
                    )
                    if str(scope_dimensions.get("api_surface", "")) == "REST"
                    else "account-a"
                ),
                variation="baseline",
                session_id=baseline_session_id,
                agent_role=AgentRole.EXECUTION.value,
                request_headers=tuple(
                    actor_headers
                    if actor_headers is not None
                    else baseline_extra_headers
                ),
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
                account_context=(
                    principal_label
                    if str(scope_dimensions.get("api_surface", "")) == "REST"
                    else "account-b"
                ),
                variation="alternate-account",
                session_id=alternate_session_id,
                agent_role=AgentRole.EXECUTION.value,
                request_headers=tuple(
                    principal_headers
                    if principal_headers is not None
                    else alternate_extra_headers
                ),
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
        # Synthetic class fixtures need a third, secure-control pass. Without it
        # the control was never exercised, every fixture reported vulnerable, and
        # DISPROVEN was unreachable from any product path.
        if str(scope_dimensions.get("api_surface", "")) == "CLASS_FIXTURE":
            from research_core.class_mock import fixture_for

            class_key = str(scope_dimensions.get("class_key", ""))
            try:
                fixture = fixture_for(class_key)
            except ValueError:
                fixture = None
            if fixture is not None:
                control_headers = list(alternate_extra_headers)
                control_headers.append(
                    ("X-Mock-Control", str(fixture.secure_control_value))
                )
                control = self.execution_engine.execute(
                    OperationIntent(
                        engagement_id,
                        method,
                        url,
                        OperationClass.READ_ONLY,
                        "Secure-control pass proving the fixture control blocks.",
                        account_context=principal_label,
                        variation="secure-control",
                        session_id=alternate_session_id,
                        agent_role=AgentRole.EXECUTION.value,
                        request_headers=tuple(control_headers),
                        protocol=protocol,
                    ),
                    runtime_key=runtime_key,
                )
                if not control.evidence_id:
                    # A missing control record must not silently degrade into the
                    # old positive-only behaviour.
                    self.hypothesis_engine.record_attempt_result(
                        str(attempt["test_attempt_id"]),
                        result="INCONCLUSIVE",
                        rationale=(
                            "Secure control pass produced no Evidence; the "
                            "fixture control could not be demonstrated."
                        ),
                    )
                    return None
                evidence_ids.append(control.evidence_id)
        # Operations do not prove individual textual steps without a verified
        # semantic mapping; unbound step outcomes remain inconclusive.
        step_bindings = self._bind_probe_steps(
            plan_coverage=plan_coverage,
            baseline_evidence_id=str(baseline.evidence_id),
            alternate_evidence_id=str(alternate.evidence_id),
        )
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
            self._record_probe_steps(
                engagement_id=engagement_id,
                plan=plan,
                attempt=attempt,
                step_bindings=step_bindings,
            )
            self._record_playbook_provenance(
                engagement_id=engagement_id,
                test_plan_id=str(plan["test_plan_id"]) if plan is not None else "",
                test_attempt_id=str(attempt["test_attempt_id"]),
                evidence_ids=evidence_ids,
                plan_coverage=plan_coverage,
                scope=scope,
                step_bindings=step_bindings,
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
            self._record_probe_steps(
                engagement_id=engagement_id,
                plan=plan,
                attempt=attempt,
                step_bindings=step_bindings,
            )
            self._record_playbook_provenance(
                engagement_id=engagement_id,
                test_plan_id=str(plan["test_plan_id"]) if plan is not None else "",
                test_attempt_id=str(attempt["test_attempt_id"]),
                evidence_ids=evidence_ids,
                plan_coverage=plan_coverage,
                scope=scope,
                step_bindings=step_bindings,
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
        engine = getattr(self, "execution_engine", None)
        runtime = getattr(engine, "runtime", None)
        if runtime is not None and not _runtime_is_mock(runtime):
            # A live engagement has no authenticated test identities. Creating a session
            # row with `auth_state=AUTHENTICATED` would assert one, and the non-login
            # phase deliberately has none. The live engine refuses class runtimes before
            # a session could be used, so an empty id is the honest value.
            return {"session_id": ""}
        for session in self.store.list_account_sessions(engagement_id):
            if session["label"] == label:
                return session
        return self.store.create_account_session(
            engagement_id,
            label=label,
            role=role,
            tenant=tenant,
        )
