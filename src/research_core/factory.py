"""Assembly factory for the local, mock-only Zetsu subsystem graph."""
from __future__ import annotations

import os
from pathlib import Path

from research_core.adapters import (
    AdapterCategory,
    AdapterCallContext,
    MockAdapter,
    build_adapter_registry,
)
from research_core.access_control import EvidenceAccessController, PrincipalRegistry
from research_core.agents import AgentTaskManager, ModelRegistry
from research_core.agent_models import AgentModelAssigner
from research_core.agent_runtime import AgentRuntime
from research_core.adaptive import AdaptiveInvestigationService
from research_core.approval_center import ApprovalCenter
from research_core.auth_mock import SyntheticAuthDomain
from research_core.browser import MockBrowserCapture
from research_core.claim_integrity import ConclusionVerificationService
from research_core.class_mock import SyntheticClassRuntime
from research_core.capability_matrix import CapabilityMatrixService
from research_core.class_readiness import ClassReadinessRegistry
from research_core.class_coverage import ClassCoverageSweep
from research_core.cloud_observation import CloudObservationService
from research_core.coverage import CoverageRegistry
from research_core.coverage_evidence import CoverageEvidenceService
from research_core.campaign import ResearchCampaignService
from research_core.campaign_loop import CampaignLoopService
from research_core.crawler import MockCrawler
from research_core.dashboard import DashboardService
from research_core.engagement_console import EngagementConsoleService
from research_core.health import SystemHealthService
from research_core.discovery import DiscoveryService
from research_core.evidence_crypto import EncryptedEvidenceStore, EvidenceKeyManager
from research_core.evidence_backup import EvidenceBackup
from research_core.evidence_hypothesis import EvidenceDrivenHypothesisService
from research_core.evidence_lifecycle import EvidenceLifecycle
from research_core.evidence_manifest import EvidenceManifest
from research_core.evidence_viewer import EvidenceViewer
from research_core.events import EventDispatcher
from research_core.execution import (
    AdapterRuntimeBridge,
    ExecutionEngine,
    MockAccessControlRuntime,
    MockBusinessLogicRuntime,
    MockFileHandlingRuntime,
)
from research_core.feature_review import FeatureReviewer
from research_core.handoff import ReconHandoffService
from research_core.hunting import HuntingEngine, HypothesisEngine
from research_core.hypothesis_evolution import HypothesisEvolutionAdvisor
from research_core.identity import ApprovalIdentityService, LocalIdentityAuthority
from research_core.intervention import ResearcherInterventionService
from research_core.learning import LearningAdvisor, LearningSystem, ReportOutcomeIntelligence
from research_core.mailbox import (
    ImapMailboxAdapter,
    ResearcherIdentityService,
    SyntheticMailbox,
)
from research_core.mock_targets import MockTargetRegistry
from research_core.orchestrator import MockOrchestrator
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.playbooks import PlaybookRegistry
from research_core.lead_intelligence import LeadLifecycleService
from research_core.provenance import PlaybookProvenanceService
from research_core.technique_knowledge import TechniqueKnowledgeService
from research_core.providers import ModelGateway
from research_core.provider_readiness import (
    ProviderReadinessService,
    SpecialistRoster,
)
from research_core.research_agents import BlindSpotResearchAgent, MethodologyResearchAgent
from research_core.research_synthesis import CrossAgentSynthesisService
from research_core.readiness import ReconReadiness
from research_core.recon import ReconEngine
from research_core.recon_planner import ReconPlanner
from research_core.research_workflow import ResearchWorkflowService
from research_core.reasoning_contract import StructuredReasoningService
from research_core.researcher_handoff import ResearcherHandoffService
from research_core.sandbox import LocalProcessBroker, SandboxedMockRuntime
from research_core.report_library import ReportIntelligence
from research_core.researcher_session import ResearcherSessionService
from research_core.reporting import ReportWriter
from research_core.rest_graphql_mock import (
    MockAuthenticationRuntime,
    MockGraphQLRuntime,
    MockRestApiRuntime,
)
from research_core.sensitive_data import SensitiveDataAnalyzer
from research_core.review_agent import IndependentReviewAgent
from research_core.scheduler import ExecutionScheduler
from research_core.specialists import SpecialistOrchestrationService
from research_core.scheduler_service import (
    DurableSchedulerService,
    NotificationService,
)
from research_core.semantic import SemanticKnowledgeIndex
from research_core.stateful_mock import StatefulMockDomain
from research_core.taxonomy import TaxonomyRegistry
from research_core.store import Store
from research_core.structured_provider import LocalStructuredProvider
from research_core.synthetic_data import SyntheticDataProvider
from research_core.tiered_analysis import TieredAnalyzer
from research_core.task_orchestrator import TaskOrchestrator
from research_core.token_optimizer import TokenOptimizer
from research_core.tool_catalog import build_shared_tool_catalog
from research_core.tool_authority import ToolAuthority
from research_core.test_accounts import (
    TestAccountLifecycleService,
    TestAccountManager,
)
from research_core.traffic_analysis import TrafficAnalysis
from research_core.verification import CriticEngine, VerificationEngine


def build_mock_system(
    store: Store,
    data_dir: Path,
    *,
    host_browser_servers: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Build the system, optionally with a real browser adapter.

    `host_browser_servers` is the host's own declaration of its MCP servers. It is
    supplied by the caller rather than read from a fixed path, which is what keeps
    Zetsu environment-independent: on a machine with no browser server the adapter
    is absent and nothing pretends otherwise.
    """
    evidence_store = EncryptedEvidenceStore(
        Path(data_dir) / "evidence",
        store,
        EvidenceKeyManager(Path(data_dir) / "keys"),
    )
    taxonomy = TaxonomyRegistry(store)
    taxonomy.seed_default()
    coverage = CoverageRegistry(store)
    coverage.seed_from_taxonomy()
    coverage_evidence = CoverageEvidenceService(store, evidence_store, coverage)
    class_readiness = ClassReadinessRegistry(store)
    playbooks = PlaybookRegistry(store)
    playbooks.seed_initial_candidates()
    playbooks.import_sourced_playbooks()
    # Authored methodology knowledge derived from the registry above. It only
    # proposes advisory candidates; it never grants execution authority.
    technique_knowledge = TechniqueKnowledgeService(store, playbooks)
    research_workflow = ResearchWorkflowService(store)
    policy = PolicyEngine(store)
    gateway = RequestPolicyGateway(store, policy)
    token_optimizer = TokenOptimizer(enabled=True, max_context_tokens=512)
    # One model-selection authority for the whole system. The gateways and the task
    # manager both consult it, so a per-agent assignment written from the dashboard
    # reaches execution instead of being overwritten by a second selector.
    agent_models = AgentModelAssigner(store)
    model_gateway = ModelGateway(
        store, optimizer=token_optimizer, resolver=agent_models
    )
    # `StructuredReasoningService` rejects non-JSON output, so it needs a
    # provider that emits the reasoning contract. The general gateway's prose
    # provider would raise `ReasoningContractViolation` on every call.
    reasoning_gateway = ModelGateway(
        store,
        providers=[LocalStructuredProvider()],
        optimizer=token_optimizer,
        resolver=agent_models,
    )
    structured_reasoning = StructuredReasoningService(store, reasoning_gateway)
    provider_readiness = ProviderReadinessService(model_gateway)
    specialist_roster = SpecialistRoster()
    review_agent = IndependentReviewAgent(
        store, model_gateway, structured_service=structured_reasoning
    )
    principals = PrincipalRegistry()
    principals.register(
        "local-researcher",
        kind="RESEARCHER",
        roles={"EVIDENCE_READ", "EVIDENCE_EXPORT"},
    )
    evidence_access = EvidenceAccessController(store, evidence_store, principals)
    identity_authority = LocalIdentityAuthority(Path(data_dir) / "keys")
    approval_identity = ApprovalIdentityService(store, identity_authority)
    stateful = StatefulMockDomain(store)
    auth = SyntheticAuthDomain(store)
    identities = ResearcherIdentityService(store)
    mailbox = SyntheticMailbox(store, identities)
    imap_adapter = ImapMailboxAdapter()
    test_accounts = TestAccountManager(store)
    test_account_lifecycle = TestAccountLifecycleService(
        store, test_accounts, mailbox
    )
    adapters = build_adapter_registry(store)
    tool_authority = ToolAuthority(store, identity_authority)
    tool_catalog = build_shared_tool_catalog(
        store, evidence_store=evidence_store, authority=tool_authority
    )
    cloud_observation = CloudObservationService(store, evidence_store)

    def mailbox_adapter_handler(context, operation, payload):
        if operation == "list_messages":
            return {
                "messages": mailbox.list_messages(
                    context.engagement_id,
                    alias_address=payload.get("alias_address"),
                ),
                "external_effect": False,
            }
        if operation == "consume_verification":
            return {
                "secret": mailbox.consume_verification(
                    context.engagement_id,
                    alias_address=str(payload.get("alias_address", "")),
                    accessor=context.authorization_reference,
                    purpose=context.purpose,
                    kind=payload.get("kind"),
                ),
                "external_effect": False,
            }
        return {
            "adapter": "synthetic-mailbox",
            "operation": operation,
            "external_effect": False,
        }

    def model_adapter_handler(context, operation, payload):
        if operation == "complete":
            return model_gateway.complete(
                context.engagement_id,
                task_type=str(payload.get("task_type", "planning")),
                prompt=str(payload.get("prompt", "")),
                context=payload.get("context") if isinstance(payload.get("context"), dict) else {},
            )
        return {
            "adapter": "local-deterministic-model",
            "operation": operation,
            "external_effect": False,
        }

    def browser_adapter_handler(context, operation, payload):
        return {
            "adapter": "mock-browser",
            "operation": operation,
            "network": "not-used",
            "external_effect": False,
        }

    adapters.register(
        MockAdapter(
            adapter_id="mock-mailbox-synthetic",
            category=AdapterCategory.MAILBOX,
            capabilities=("find_verification", "retrieve_link", "retrieve_otp"),
            handler=mailbox_adapter_handler,
        ),
        default_mock=True,
    )
    adapters.register(
        MockAdapter(
            adapter_id="mock-model-local-deterministic",
            category=AdapterCategory.MODEL_PROVIDER,
            capabilities=("complete", "telemetry", "fallback"),
            handler=model_adapter_handler,
        ),
        default_mock=True,
    )
    adapters.register(
        MockAdapter(
            adapter_id="mock-browser-synthetic",
            category=AdapterCategory.BROWSER,
            capabilities=("navigate", "capture_network", "session_isolation"),
            handler=browser_adapter_handler,
        ),
        default_mock=True,
    )
    # A real browser adapter is registered only when the host actually offers an MCP
    # browser server, and even then it is never the default: `register` gates default
    # selection to mock adapters. Registration is not permission -- the adapter is
    # reachable only by explicit id and its calls still pass the tool authority.
    #
    # The command comes from discovery, which is handed the host's server list. With
    # no list there is nothing to discover, so the adapter is simply absent rather
    # than pointing at a path that may not exist.
    browser_candidate = None
    try:
        from research_core.environment_discovery import discover_browser_server

        host_servers = list(host_browser_servers or ())
        browser_candidate = discover_browser_server(host_servers)
    except Exception:
        browser_candidate = None
    # A real DNS adapter over the strict resolver. Registered always: resolution
    # needs no external service beyond the resolver the process already has, and the
    # resolver's own policy decides what is admissible. It is not the default, so no
    # existing consumer changes behaviour.
    try:
        from research_core.adapters import DnsAdapter
        from research_core.live_resolver import StrictResolver

        adapters.register(
            DnsAdapter(
                adapter_id="real-dns-strict",
                resolver=StrictResolver(),
                allow_private=False,
            )
        )
    except Exception:
        pass

    if browser_candidate is not None and browser_candidate.get("command"):
        from research_core.adapters import McpBrowserAdapter
        from research_core.mcp_client import McpStdioClient

        command = list(browser_candidate["command"])

        def _browser_client(command=command):
            return McpStdioClient(command, timeout=90)

        adapters.register(
            McpBrowserAdapter(
                adapter_id="real-browser-mcp",
                client_factory=_browser_client,
                server_name=str(browser_candidate["server"]),
            )
        )
    authentication = MockAuthenticationRuntime(auth, secure=False)
    rest_api = MockRestApiRuntime(auth, stateful, secure=False)
    graphql = MockGraphQLRuntime(auth, stateful, secure=False)
    sensitive_data = SensitiveDataAnalyzer(store, evidence_store)
    # The target registry is in-memory fixture data. It is created before the
    # runtimes so the sandbox broker can bind its origin allowlist to the same
    # fixture catalogue that Recon uses below.
    registry = MockTargetRegistry()
    sandbox_broker = LocalProcessBroker(
        allowed_origins={
            target.application.origin for target in registry.list_targets()
        }
    )
    sandbox_runtime = SandboxedMockRuntime(
        sandbox_broker, kind="mock.access_control"
    )
    raw_runtimes = {
        "access_control": MockAccessControlRuntime(),
        "business_logic": MockBusinessLogicRuntime(state=stateful, secure=False),
        "file_handling": MockFileHandlingRuntime(state=stateful, secure=False),
        "authentication": authentication,
        "rest_api": rest_api,
        "graphql": graphql,
        "class_mock": SyntheticClassRuntime(secure=False),
        # Explicit opt-in only. No product path, feature, or claim-scope
        # mapping selects "sandbox_class": the orchestrator maps claims to the
        # existing keys above, and nothing falls back to this runtime. It is
        # reachable only by passing runtime_key="sandbox_class" directly, so
        # the default and every existing execution path stay unchanged.
        "sandbox_class": sandbox_runtime,
    }
    raw_runtimes["__default__"] = raw_runtimes["access_control"]
    execution = ExecutionEngine(
        store,
        evidence_store,
        gateway,
        raw_runtimes["access_control"],
        runtimes=raw_runtimes,
        adapters=adapters,
    )
    adapters.register(
        AdapterRuntimeBridge(raw_runtimes),
        default_mock=True,
    )
    hunting = HuntingEngine(store, evidence_store)
    hypothesis = HypothesisEngine(
        store, evidence_store, technique_knowledge=technique_knowledge
    )
    verification = VerificationEngine(store, evidence_store, review_agent)
    critic = CriticEngine(store, review_agent)
    learning = LearningSystem(store)
    learning_advisor = LearningAdvisor(
        store, learning, ReportOutcomeIntelligence(store, learning)
    )
    intervention = ResearcherInterventionService(
        store,
        identity_authority,
        hypothesis,
        critic,
        learning_advisor,
        AdaptiveInvestigationService(store, hypothesis),
    )
    conclusion_verifier = ConclusionVerificationService(store, evidence_store)
    public_research_provider = None
    if str(os.environ.get("ZETSU_PUBLIC_RESEARCH_ENABLED") or "").strip().lower() in {
        "1", "true", "yes", "on",
    }:
        # OpenCode/agent runs opt in explicitly. The deterministic test/mock
        # factory default remains synthetic unless that reviewed switch is set.
        from research_core.external_research import PublicWebResearchProvider

        public_research_provider = PublicWebResearchProvider(store)
    methodology_agent = MethodologyResearchAgent(
        store,
        evidence_store,
        model_gateway,
        learning,
        provider=public_research_provider,
    )
    blind_spot_agent = BlindSpotResearchAgent(
        store,
        model_gateway,
        provider=public_research_provider,
    )
    synthesis_service = CrossAgentSynthesisService(store)
    report_library = ReportIntelligence(store)
    evolution_advisor = HypothesisEvolutionAdvisor(store, evidence_store)
    reporting = ReportWriter(store, evidence_store, report_library)
    handoff = ReconHandoffService(store, evidence_store, coverage=coverage)
    researcher_handoff = ResearcherHandoffService(
        store, coverage=coverage, handoff=handoff
    )
    campaign = ResearchCampaignService(
        store,
        hypothesis,
        hunting,
        evidence_store,
        coverage=coverage,
        learning_advisor=learning_advisor,
        research_workflow=research_workflow,
        report_writer=reporting,
        handoff=handoff,
        class_readiness=class_readiness,
    )
    from research_core.research_reentry import ResearchReentryService

    research_reentry = ResearchReentryService(store, evidence_store, hunting, hypothesis)
    campaign_loop = CampaignLoopService(store, campaign, reentry=research_reentry)
    notifications = NotificationService(store)
    specialists = SpecialistOrchestrationService(store, evidence_store)
    provenance = PlaybookProvenanceService(store)
    lead_intelligence = LeadLifecycleService(store, evidence_store)
    campaign_loop.notifications = notifications
    dashboard_service = DashboardService(
        store,
        reporting,
        learning_advisor,
        taxonomy=taxonomy,
        coverage=coverage,
        playbooks=playbooks,
        research_workflow=research_workflow,
        stateful=stateful,
        auth=auth,
        rest_api=rest_api,
        graphql=graphql,
        sensitive_data=sensitive_data,
        campaign=campaign,
        handoff=handoff,
        campaign_loop=campaign_loop,
        mailbox=mailbox,
        test_accounts=test_accounts,
        adapters=adapters,
        class_readiness=class_readiness,
        provider_readiness=provider_readiness,
        notifications=notifications,
        specialists=specialists,
        researcher_handoff=researcher_handoff,
        capability_matrix=CapabilityMatrixService(
            store, playbooks=playbooks
        ),
    )
    # The host session bridge is attached when this process can identify its host
    # session. On a host that does not declare one, or with no OpenCode service, the
    # binder still exists but binds nothing: the Dashboard then says no session is
    # bound, which is true, rather than showing a plausible-looking guess.
    from research_core.opencode_bridge import SessionBinder

    dashboard_service.session_binder = SessionBinder(store)

    researcher_sessions = ResearcherSessionService(
        store, identity_authority, dashboard_service, intervention
    )
    engagement_console = EngagementConsoleService(store, identity_authority)
    recon = ReconEngine(store, evidence_store, registry)
    feature_reviewer = FeatureReviewer(store, evidence_store, review_agent)
    orchestrator = MockOrchestrator(
        store,
        evidence_store,
        recon,
        hunting,
        hypothesis,
        execution,
        verification,
        critic,
        learning,
        reporting,
        feature_reviewer,
        methodology_agent=methodology_agent,
        playbooks=playbooks,
        coverage_evidence=coverage_evidence,
        sensitive_data=sensitive_data,
        campaign=campaign,
        campaign_loop=campaign_loop,
        handoff=handoff,
        class_readiness=class_readiness,
        notifications=notifications,
        specialists=specialists,
        provenance=provenance,
        lead_intelligence=lead_intelligence,
        researcher_handoff=researcher_handoff,
        auth_domain=auth,
        technique_knowledge=technique_knowledge,
    )
    # Default advisory capability router: selection is based on configured
    # runtime attributes and catalog contracts; it never grants authority.
    from research_core.capability_router import (
        CapabilityRouter,
        default_execution_capabilities,
    )

    capability_router = CapabilityRouter(
        store=store,
        profiles=default_execution_capabilities(
            browser_configured=(
                browser_candidate is not None
                and bool(browser_candidate.get("command"))
            ),
            oast_configured=False,
            parser_pair_configured=True,
            mock_configured=True,
        ),
        tool_catalog=tool_catalog,
    )
    orchestrator.capability_router = capability_router
    # The bounded campaign command is driven by the Orchestrator's plan executor;
    # wiring it here keeps a single control plane instead of a second runner.
    dashboard_service.orchestrator = orchestrator
    dashboard_service.handoff = handoff
    class_coverage = ClassCoverageSweep(
        store, orchestrator=orchestrator, class_readiness=class_readiness
    )
    scheduler = DurableSchedulerService(
        store,
        campaign_loop,
        notifications=notifications,
        execute_read_only_plan=orchestrator._execute_campaign_plan,
    )
    dashboard_service.scheduler = scheduler
    agent_runtime = AgentRuntime(store)
    agent_manager = AgentTaskManager(store, ModelRegistry(), resolver=agent_models)
    task_orchestrator = TaskOrchestrator(store, agent_runtime, agent_manager)

    def recon_handler(payload):
        result = recon.run(str(payload["engagement_id"]))
        return {
            "recon_run_id": result.recon_run_id,
            "assets": result.assets,
            "features": result.features,
        }

    def hypothesis_handler(payload):
        created = hypothesis.generate_for_investigation(
            str(payload["engagement_id"]), str(payload["investigation_id"])
        )
        return {"created": len(created), "ids": [item["hypothesis_id"] for item in created]}

    def verification_handler(payload):
        verification_record = verification.verify(
            str(payload["finding_id"]),
            evidence_ids=[str(item) for item in payload["evidence_ids"]],
            reproducible=bool(payload["reproducible"]),
            impact_demonstrated=bool(payload["impact_demonstrated"]),
            alternative_explanations_resolved=bool(payload["alternative_explanations_resolved"]),
            rationale=str(payload["rationale"]),
        )
        return {"verification_id": verification_record["verification_id"], "outcome": verification_record["outcome"]}

    def report_handler(payload):
        report = reporting.draft(str(payload["finding_id"]))
        return {"report_id": report["report_id"], "lifecycle": report["lifecycle"]}

    def critic_handler(payload):
        # A task payload may RAISE an objection but may never clear one. The
        # stored-state derivation is the floor: if it objects, the caller's
        # `material_objection: false` cannot override it. This closes the third
        # honour-system critic surface (the orchestrator's two call sites were
        # fixed separately) without removing the ability to record a concrete
        # objection supplied by a task.
        from research_core.critic_evidence import derive_critic_review

        finding_id = str(payload["finding_id"])
        evidence_ids = [str(item) for item in payload["evidence_ids"]]
        derived = derive_critic_review(store, evidence_store, finding_id, evidence_ids)
        caller_objects = bool(payload["material_objection"])
        if derived["material_objection"]:
            material_objection = True
            objection = str(derived["objection"])
            if caller_objects and str(payload["objection"]).strip():
                objection = f"{objection}; caller objection: {payload['objection']}"
        else:
            material_objection = caller_objects
            objection = str(payload["objection"]) if caller_objects else str(
                derived["objection"]
            )
        review = critic.review(
            finding_id,
            evidence_ids=evidence_ids,
            material_objection=material_objection,
            objection=objection,
        )
        return {"critic_review_id": review["critic_review_id"], "outcome": review["outcome"]}

    for task_type, handler in {
        "recon": recon_handler,
        "hypothesis": hypothesis_handler,
        "verification": verification_handler,
        "report": report_handler,
        "critic": critic_handler,
    }.items():
        agent_runtime.register(task_type, handler)

    system: dict[str, object] = {
        "store": store,
        "agent_models": agent_models,
        "browser_server": browser_candidate,
        "evidence": evidence_store,
        "policy": policy,
        "gateway": gateway,
        "execution": execution,
        "egress_broker": execution.egress_broker,
        "scheduler": ExecutionScheduler(execution),
        "recon": recon,
        "hunting": hunting,
        "hypothesis": hypothesis,
        "verification": verification,
        "critic": critic,
        "learning": learning,
        "reporting": reporting,
        "orchestrator": orchestrator,
        "feature_reviewer": feature_reviewer,
        "dashboard": dashboard_service,
        "researcher_sessions": researcher_sessions,
        "engagement_console": engagement_console,
        "agents": agent_manager,
        "agent_runtime": agent_runtime,
        "task_orchestrator": task_orchestrator,
        "browser": MockBrowserCapture(store, evidence_store, registry),
        "crawler": MockCrawler(store, registry),
        "semantic": SemanticKnowledgeIndex(store),
        "sandbox_broker": sandbox_broker,
        "sandbox_runtime": sandbox_runtime,
        "report_outcomes": ReportOutcomeIntelligence(store, learning),
        "learning_advisor": learning_advisor,
        "intervention": intervention,
        "evidence_hypothesis": EvidenceDrivenHypothesisService(
            store,
            hypothesis,
            evidence_store,
            identity_authority,
            evolution_advisor=evolution_advisor,
        ),
        "hypothesis_evolution": evolution_advisor,
        "readiness": ReconReadiness(store),
        "evidence_manifest": EvidenceManifest(store),
        "evidence_lifecycle": EvidenceLifecycle(store, evidence_store),
        "evidence_backup": EvidenceBackup(store, evidence_store),
        "principals": principals,
        "evidence_access": evidence_access,
        "evidence_viewer": EvidenceViewer(
            store, evidence_store, evidence_access, principals
        ),
        "identity_authority": identity_authority,
        "approval_identity": approval_identity,
        "approval_center": ApprovalCenter(store, approval_identity),
        "events_dispatcher": EventDispatcher(store),
        "model_gateway": model_gateway,
        "token_optimizer": token_optimizer,
        "methodology_agent": methodology_agent,
        "conclusion_verifier": conclusion_verifier,
        "blind_spot_agent": blind_spot_agent,
        "synthesis": synthesis_service,
        "review_agent": review_agent,
        "taxonomy": taxonomy,
        "coverage": coverage,
        "coverage_evidence": coverage_evidence,
        "class_coverage": class_coverage,
        "stateful": stateful,
        "auth": auth,
        "authentication": authentication,
        "rest_api": rest_api,
        "graphql": graphql,
        "sensitive_data": sensitive_data,
        "campaign": campaign,
        "campaign_loop": campaign_loop,
        "research_reentry": research_reentry,
        "handoff": handoff,
        "researcher_handoff": researcher_handoff,
        "notifications": notifications,
        "lead_intelligence": lead_intelligence,
        "scheduler": scheduler,
        "specialists": specialists,
        "identities": identities,
        "mailbox": mailbox,
        "imap_adapter": imap_adapter,
        "test_accounts": test_accounts,
        "test_account_lifecycle": test_account_lifecycle,
        "adapters": adapters,
        "tool_catalog": tool_catalog,
        "tool_authority": tool_authority,
        "capability_router": capability_router,
        "structured_reasoning": structured_reasoning,
        "cloud_observation": cloud_observation,
        "class_readiness": class_readiness,
        "provider_readiness": provider_readiness,
        "specialist_roster": specialist_roster,
        "playbooks": playbooks,
        "research_workflow": research_workflow,
        "report_library": report_library,
        "traffic_analysis": TrafficAnalysis(store),
        "tiered_analysis": TieredAnalyzer(store, gateway=model_gateway),
        "synthetic_data": SyntheticDataProvider(store),
        "recon_planner": ReconPlanner(store, registry),
        "discovery": DiscoveryService(store),
        "test_accounts": TestAccountManager(store),
    }
    system["health"] = SystemHealthService(store, data_dir, system)
    return system
