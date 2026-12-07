"""Domain vocabulary for the complete local, mock-only Zetsu system.

These types are intentionally independent from any live network transport.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class ProgramState(StrEnum):
    DRAFT = "DRAFT"
    REVIEW = "REVIEW"
    APPROVED = "APPROVED"
    RETIRED = "RETIRED"


class AssetScopeStatus(StrEnum):
    IN_SCOPE = "IN_SCOPE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    SCOPE_UNRESOLVED = "SCOPE_UNRESOLVED"


class AssetEligibility(StrEnum):
    ELIGIBLE = "ELIGIBLE"
    NOT_ELIGIBLE = "NOT_ELIGIBLE"
    PENDING_REVIEW = "PENDING_REVIEW"


class AssetKind(StrEnum):
    WEB_APP = "WEB_APP"
    API = "API"
    GRAPHQL = "GRAPHQL"
    SERVICE = "SERVICE"
    DOCUMENTATION = "DOCUMENTATION"
    UNKNOWN = "UNKNOWN"


class ReconDepth(StrEnum):
    QUICK = "QUICK"
    STANDARD = "STANDARD"
    DEEP = "DEEP"


class ReconState(StrEnum):
    NOT_STARTED = "NOT_STARTED"
    RUNNING = "RUNNING"
    READY = "READY"
    PAUSED = "PAUSED"
    COMPLETED = "COMPLETED"


class FeatureState(StrEnum):
    DISCOVERED = "DISCOVERED"
    UNDERSTOOD = "UNDERSTOOD"
    INVESTIGATING = "INVESTIGATING"
    PAUSED = "PAUSED"
    REOPENED = "REOPENED"
    READY_TO_CLOSE = "READY_TO_CLOSE"
    CLOSED = "CLOSED"


class FeatureReviewOutcome(StrEnum):
    READY_TO_CLOSE = "READY_TO_CLOSE"
    REQUIRES_FURTHER_INVESTIGATION = "REQUIRES_FURTHER_INVESTIGATION"
    UNDERSTANDING_INVALID = "UNDERSTANDING_INVALID"


class HypothesisLifecycle(StrEnum):
    DRAFT = "DRAFT"
    NEEDS_CONTEXT = "NEEDS_CONTEXT"
    READY_FOR_TESTING = "READY_FOR_TESTING"
    ACTIVE = "ACTIVE"
    BLOCKED = "BLOCKED"
    DEFERRED = "DEFERRED"
    CONCLUDED = "CONCLUDED"


class HypothesisConclusion(StrEnum):
    CONFIRMED = "CONFIRMED"
    DISPROVEN = "DISPROVEN"
    UNRESOLVED = "UNRESOLVED"


class HypothesisGenerationMode(StrEnum):
    LOGIC = "LOGIC"
    EVIDENCE = "EVIDENCE"
    PATTERN = "PATTERN"
    RELATIONSHIP = "RELATIONSHIP"


class AttemptResult(StrEnum):
    SUPPORTED = "SUPPORTED"
    NOT_SUPPORTED = "NOT_SUPPORTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    INVALID_TEST = "INVALID_TEST"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    EXECUTION_ERROR = "EXECUTION_ERROR"


class ChainStepResult(StrEnum):
    """What one step of a composite verification chain established.

    Added for DDR-05. A chain step can be tested and supported, tested and
    negated, or not tested at all. Having only two outcomes previously made
    "tested and negated" indistinguishable from "never tested", so a broken
    chain and an incomplete chain recorded the same result.
    """

    SUPPORTED = "SUPPORTED"
    NEGATED = "NEGATED"
    UNTESTED = "UNTESTED"


class VerificationOutcome(StrEnum):
    VERIFIED = "VERIFIED"
    NOT_VERIFIED = "NOT_VERIFIED"
    INCONCLUSIVE = "INCONCLUSIVE"
    BLOCKED = "BLOCKED"
    INVALID_VERIFICATION = "INVALID_VERIFICATION"


class CriticOutcome(StrEnum):
    NO_OBJECTION = "NO_OBJECTION"
    MINOR_CONCERN = "MINOR_CONCERN"
    MATERIAL_OBJECTION = "MATERIAL_OBJECTION"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class FindingQualification(StrEnum):
    CANDIDATE = "CANDIDATE"
    EXPLOITABLE = "EXPLOITABLE"
    CONFIRMED = "CONFIRMED"
    REPORTABLE = "REPORTABLE"
    NOT_EXPLOITABLE = "NOT_EXPLOITABLE"
    NOT_REPORTABLE = "NOT_REPORTABLE"
    UNRESOLVED = "UNRESOLVED"


class ApprovalState(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


class ReportLifecycle(StrEnum):
    DRAFT = "DRAFT"
    READY = "READY"
    SUBMITTED = "SUBMITTED"
    TRIAGED = "TRIAGED"
    DUPLICATE = "DUPLICATE"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"


class AgentRole(StrEnum):
    RECON = "RECON"
    HUNTING = "HUNTING"
    HYPOTHESIS = "HYPOTHESIS"
    EXECUTION = "EXECUTION"
    VERIFICATION = "VERIFICATION"
    CRITIC = "CRITIC"
    LEARNING = "LEARNING"
    REPORTING = "REPORTING"
    ORCHESTRATOR = "ORCHESTRATOR"


@dataclass(frozen=True)
class AssetRecord:
    asset_id: str
    engagement_id: str
    origin: str
    kind: AssetKind
    scope_status: AssetScopeStatus
    eligibility: AssetEligibility
    source_reference: str
    first_seen_at: str


@dataclass(frozen=True)
class ApplicationRecord:
    application_id: str
    engagement_id: str
    asset_id: str
    name: str
    technology: str
    evidence_id: str


@dataclass(frozen=True)
class FeatureRecord:
    feature_id: str
    engagement_id: str
    application_id: str
    name: str
    description: str
    evidence_id: str


@dataclass(frozen=True)
class FeatureInvestigationRecord:
    investigation_id: str
    engagement_id: str
    feature_id: str
    state: FeatureState
    feature_model_json: str
    version: int


@dataclass(frozen=True)
class HypothesisRecord:
    hypothesis_id: str
    engagement_id: str
    feature_id: str
    investigation_id: str
    title: str
    claim: str
    mode: HypothesisGenerationMode
    lifecycle: HypothesisLifecycle
    conclusion: HypothesisConclusion
    version: int
    confidence: str
    evidence_ids: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class TestPlanRecord:
    test_plan_id: str
    engagement_id: str
    hypothesis_id: str
    objective: str
    baseline: str
    variations_json: str
    success_criteria: str
    failure_criteria: str
    evidence_requirements: str
    created_at: str


@dataclass(frozen=True)
class TestAttemptRecord:
    test_attempt_id: str
    engagement_id: str
    test_plan_id: str
    hypothesis_id: str
    result: AttemptResult | None
    account_context: str
    notes: str
    created_at: str


@dataclass(frozen=True)
class FindingRecord:
    finding_id: str
    engagement_id: str
    hypothesis_id: str
    test_attempt_id: str
    title: str
    vulnerability_class: str
    impact: str
    qualification: FindingQualification
    created_at: str


@dataclass(frozen=True)
class ReportRecord:
    report_id: str
    engagement_id: str
    finding_id: str
    lifecycle: ReportLifecycle
    title: str
    body_markdown: str
    created_at: str
