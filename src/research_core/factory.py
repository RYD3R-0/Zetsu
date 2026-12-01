"""Assembly factory for the local, mock-only Zetsu subsystem graph."""
from __future__ import annotations

from pathlib import Path

from research_core.agents import AgentTaskManager, ModelRegistry
from research_core.agent_runtime import AgentRuntime
from research_core.browser import MockBrowserCapture
from research_core.dashboard import DashboardService
from research_core.evidence_manifest import EvidenceManifest
from research_core.execution import ExecutionEngine, MockAccessControlRuntime
from research_core.feature_review import FeatureReviewer
from research_core.hunting import HuntingEngine, HypothesisEngine
from research_core.learning import LearningSystem, ReportOutcomeIntelligence
from research_core.mock_targets import MockTargetRegistry
from research_core.orchestrator import MockOrchestrator
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.readiness import ReconReadiness
from research_core.recon import ReconEngine
from research_core.reporting import ReportWriter
from research_core.scheduler import ExecutionScheduler
from research_core.semantic import SemanticKnowledgeIndex
from research_core.store import EvidenceStore, Store
from research_core.verification import CriticEngine, VerificationEngine


def build_mock_system(store: Store, data_dir: Path) -> dict[str, object]:
    evidence_store = EvidenceStore(Path(data_dir) / "evidence", store)
    policy = PolicyEngine(store)
    gateway = RequestPolicyGateway(store, policy)
    execution = ExecutionEngine(
        store,
        evidence_store,
        gateway,
        MockAccessControlRuntime(),
    )
    hunting = HuntingEngine(store, evidence_store)
    hypothesis = HypothesisEngine(store, evidence_store)
    verification = VerificationEngine(store, evidence_store)
    critic = CriticEngine(store)
    learning = LearningSystem(store)
    reporting = ReportWriter(store, evidence_store)
    recon = ReconEngine(store, evidence_store, MockTargetRegistry())
    feature_reviewer = FeatureReviewer(store, evidence_store)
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
    )
    agent_runtime = AgentRuntime(store)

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
        review = critic.review(
            str(payload["finding_id"]),
            evidence_ids=[str(item) for item in payload["evidence_ids"]],
            material_objection=bool(payload["material_objection"]),
            objection=str(payload["objection"]),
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

    return {
        "store": store,
        "evidence": evidence_store,
        "policy": policy,
        "gateway": gateway,
        "execution": execution,
        "scheduler": ExecutionScheduler(execution),
        "recon": recon,
        "hunting": hunting,
        "hypothesis": hypothesis,
        "verification": verification,
        "critic": critic,
        "learning": learning,
        "reporting": reporting,
        "orchestrator": orchestrator,
        "dashboard": DashboardService(store),
        "agents": AgentTaskManager(store, ModelRegistry()),
        "agent_runtime": agent_runtime,
        "browser": MockBrowserCapture(store, evidence_store, MockTargetRegistry()),
        "semantic": SemanticKnowledgeIndex(store),
        "report_outcomes": ReportOutcomeIntelligence(store, learning),
        "readiness": ReconReadiness(store),
        "evidence_manifest": EvidenceManifest(store),
    }
