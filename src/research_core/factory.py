"""Assembly factory for the local, mock-only Zetsu subsystem graph."""
from __future__ import annotations

from pathlib import Path

from research_core.agents import AgentTaskManager, ModelRegistry
from research_core.dashboard import DashboardService
from research_core.execution import ExecutionEngine, MockAccessControlRuntime
from research_core.feature_review import FeatureReviewer
from research_core.hunting import HuntingEngine, HypothesisEngine
from research_core.learning import LearningSystem, ReportOutcomeIntelligence
from research_core.mock_targets import MockTargetRegistry
from research_core.orchestrator import MockOrchestrator
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.recon import ReconEngine
from research_core.reporting import ReportWriter
from research_core.scheduler import ExecutionScheduler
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
        "report_outcomes": ReportOutcomeIntelligence(store, learning),
    }
