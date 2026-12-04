"""Canonical architecture requirement registry builder and validator.

The registry is generated from the approved v0.7/v0.8 sources, the existing
feature matrix, the implementation ADRs, and an explicit supplemental list of
atomic subrequirements that do not have standalone requirement IDs in the
architecture prose. Compound requirements are decomposed into stable child IDs.

The three status dimensions are intentionally separate:
  implementation_completeness: COMPLETE | PARTIAL | MISSING | SUPERSEDED
  runtime_status: LOCAL_REAL_IMPLEMENTATION | SYNTHETIC_OR_MOCK |
                  LIVE_INTEGRATION | DISABLED | UNVERIFIED | BLOCKED
  governance_status: APPROVED | DEFERRED_BY_RESEARCHER |
                     REQUIRES_RESEARCHER_DECISION | NOT_APPLICABLE_TO_V1
"""
from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path

REGISTRY_SCHEMA_VERSION = 1
REGISTRY_FILE = "docs/architecture/architecture-requirement-registry.json"

V07 = "docs/architecture/v0.7_architecture.md"
V08 = "docs/architecture/v0.8_architecture_addendum.md"
MATRIX = "docs/architecture/feature-implementation-matrix.md"
TECH_ADR = "docs/development/technology-decisions.md"
ADR_DIR = "docs/architecture/adr"

IMPLEMENTATION_VALUES = {
    "COMPLETE",
    "PARTIAL",
    "MISSING",
    "SUPERSEDED",
}
RUNTIME_VALUES = {
    "LOCAL_REAL_IMPLEMENTATION",
    "SYNTHETIC_OR_MOCK",
    "LIVE_INTEGRATION",
    "DISABLED",
    "UNVERIFIED",
    "BLOCKED",
}
GOVERNANCE_VALUES = {
    "APPROVED",
    "DEFERRED_BY_RESEARCHER",
    "REQUIRES_RESEARCHER_DECISION",
    "NOT_APPLICABLE_TO_V1",
}

_HEADING = re.compile(r"^### ([A-Z]{2,5}\d{2}) — (.*)$")
_ADR_HEADING = re.compile(r"^## (ADR-\d{3}): (.*)$")
_SECTION = re.compile(r"^## (.+)$")
_MATRIX_ID = re.compile(r"[A-Z][A-Z0-9-]*\d{2}\Z")

_MATRIX_STATUS_MAP = {
    "IMPLEMENTED": "COMPLETE",
    "PARTIALLY_IMPLEMENTED": "PARTIAL",
    "DEFERRED_BY_APPROVED_DECISION": "PARTIAL",
    "BLOCKED_BY_ENVIRONMENT": "MISSING",
    "BLOCKED_BY_MOCK_ONLY": "MISSING",
    "SUPERSEDED": "SUPERSEDED",
}

# Requirements whose runtime is exercised only against synthetic fixtures.
_SYNTHETIC_RUNTIME_PREFIXES = ("RE", "RW")
_SYNTHETIC_RUNTIME_IDS = {
    "RA01",
    "RA04",
    "RA07",
    "AUTH_SURFACE",
    "API_SURFACE",
    "FILE_SURFACE",
}
_BLOCKED_IDS = {"D06"}
_DEFERRED_IDS = {"RWA09"}

# An atomic child can have a narrower runtime than its parent. RA21.03 is the
# "MCP stays disabled" requirement: the parent catalog is real local code, but
# that specific behaviour is a deliberate, enforced disablement.
_ATOMIC_RUNTIME_OVERRIDES: dict[str, str] = {
    "RA21.03": "DISABLED",
}

# Per-requirement prose that must stay truthful even though the matrix row is the
# historical base view. Only used where the generic text would misrepresent the
# actual state.
_ENTRY_TEXT_OVERRIDES: dict[str, dict[str, str]] = {
    "D06": {
        "behavior": (
            "External black-box, authenticated, source-assisted and external "
            "intelligence collection is unavailable: no approved external source "
            "exists, and the external-research adapter refuses instead of "
            "fabricating a result."
        ),
        "remaining_work": (
            "Requires researcher-approved external intelligence sources and an "
            "authorized live collection adapter. Local methodology research is a "
            "synthetic advisory fixture and is explicitly not external research or "
            "application Evidence."
        ),
    },
}

_OWNER_BY_PREFIX = {
    "D": "main-orchestrator",
    "AM": "agent-model-management",
    "CE": "critic-engine",
    "DA": "data-architecture",
    "EA": "evidence-and-authorization",
    "EE": "execution-engine",
    "EL": "lifecycle",
    "GI": "global-invariants",
    "HE": "hunting-engine",
    "HP": "hunting-principles",
    "LS": "learning-system",
    "OR": "orchestrator",
    "RE": "recon-engine",
    "ROI": "report-outcome-intelligence",
    "RR": "reliability-recovery",
    "RWA": "report-writing",
    "RA": "research-agent-roster",
    "RW": "recon-workflow",
    "SHE": "security-hypothesis-engine",
    "STF": "target-focus",
    "TF": "target-focus",
    "UI": "researcher-interface",
    "VE": "verification-engine",
}

_ATOMIC_SPLITS: dict[str, list[tuple[str, str, str]]] = {
    "D02": [
        ("01", "Bounded autonomous rounds execute without a manual per-round command.", "main-orchestrator"),
        ("02", "Investigation continues automatically when valid work and budget remain.", "main-orchestrator"),
        ("03", "Budget, policy, approval, error, and termination stop conditions are enforced.", "main-orchestrator"),
        ("04", "Campaign, handoff, attempt, and Evidence state is durable across restart.", "reliability-recovery"),
        ("05", "Researcher pause, resume, stop, and reprioritization remain authoritative.", "researcher-interface"),
    ],
    "RA11": [
        ("01", "Platform-specific researcher identity records are supported.", "identity"),
        ("02", "Program-specific researcher identifiers are recorded separately.", "identity"),
        ("03", "Researcher-provided alias rules are explicit and validated.", "mailbox"),
        ("04", "Aliases are associated with the owning researcher and Engagement.", "mailbox"),
        ("05", "A dedicated mailbox service contract supports authorized verification workflows.", "mailbox"),
        ("06", "A synthetic mailbox adapter exercises the full workflow with no external access.", "mailbox"),
        ("07", "The IMAP adapter contract and configuration exist but remain disabled and fail closed.", "mailbox"),
        ("08", "Message provenance and timestamps are retained.", "mailbox"),
        ("09", "Expired and already-used verification tokens are handled explicitly.", "mailbox"),
        ("10", "Mailbox operations are limited to the authorized testing workflow.", "mailbox"),
        ("11", "Mailbox credentials, OTPs, links, and cookies use secret references and audit.", "evidence-and-authorization"),
    ],
    "RA12": [
        ("01", "Controlled account registration is supported through the local contract.", "test-accounts"),
        ("02", "Verification messages are generated by the synthetic mailbox.", "mailbox"),
        ("03", "Verification links and OTPs are processed without exposing secrets to agents.", "mailbox"),
        ("04", "Account activation is recorded through the lifecycle contract.", "test-accounts"),
        ("05", "Profile and state changes are recorded for controlled accounts.", "test-accounts"),
        ("06", "Role changes are explicit and audited.", "test-accounts"),
        ("07", "Session issuance and rotation use the authorized session service.", "test-accounts"),
        ("08", "Account disablement and cleanup are recorded.", "test-accounts"),
        ("09", "Multi-account and multi-role contexts are supported.", "test-accounts"),
        ("10", "Only system-created or researcher-designated controlled accounts may be managed.", "test-accounts"),
    ],
    "RA15": [
        ("01", "Program rules, scope, volume limits, and approvals remain authoritative over accounts.", "execution-engine"),
        ("02", "Account operations are bound to the Engagement and authorized context.", "execution-engine"),
        ("03", "Account cleanup is explicit and auditable.", "test-accounts"),
    ],
    "RA21": [
        ("01", "A shared tool/MCP adapter contract exists.", "adapters"),
        ("02", "MCP calls require central authorization and audit.", "adapters"),
        ("03", "MCP remains disabled by default and cannot execute externally in this phase.", "adapters"),
    ],
    "RE07": [
        ("01", "A live browser adapter contract exists behind the Request Gateway.", "adapters"),
        ("02", "Authenticated browser contexts are isolated per account and role.", "browser"),
        ("03", "JavaScript-rendered and SPA navigation is observable.", "browser"),
        ("04", "No browser request can bypass the gateway or egress controls.", "execution-engine"),
    ],
    "RE08": [
        ("01", "Request and response bodies are captured as Evidence.", "browser"),
        ("02", "WebSocket messages are captured.", "browser"),
        ("03", "Initiator and causal context is retained.", "browser"),
        ("04", "Out-of-scope browser requests are recorded and denied by policy.", "browser"),
    ],
    "EE01": [
        ("01", "Every operation is policy-checked at execution time.", "execution-engine"),
        ("02", "One-use, operation-bound capabilities gate runtime dispatch.", "execution-engine"),
        ("03", "A signed broker permit binds operation identity and classification.", "execution-engine"),
        ("04", "Runtime classification is derived from the actual operation, not labels.", "execution-engine"),
        ("05", "Cooperative cancellation and in-flight operation tracking are explicit.", "reliability-recovery"),
    ],
    "EE11": [
        ("01", "Approvals are one-use.", "execution-engine"),
        ("02", "Approvals are bound to the operation fingerprint and policy version.", "execution-engine"),
        ("03", "No campaign or agent can self-approve a prohibited operation.", "execution-engine"),
    ],
    "EE13": [
        ("01", "Raw Evidence is captured for every executed operation.", "evidence-and-authorization"),
        ("02", "Evidence integrity hashes are recorded.", "evidence-and-authorization"),
        ("03", "Partial or failed execution Evidence is preserved.", "evidence-and-authorization"),
        ("04", "Evidence encryption and key boundaries are enforced locally.", "evidence-and-authorization"),
    ],
    "SHE08": [
        ("01", "Composite hypotheses retain parent and child claim scopes.", "security-hypothesis-engine"),
        ("02", "Aggregate chain conclusion semantics remain explicitly deferred under DDR-05.", "security-hypothesis-engine"),
    ],
    "RWA09": [
        ("01", "Detailed report-writing design remains deferred by researcher decision.", "report-writing"),
    ],
}

# Atomic requirements that have no standalone ID in the approved prose.
_SUPPLEMENTAL_TESTS: dict[str, list[str]] = {
    "ADP-01": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-02": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-03": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-04": ["test_mock_mailbox_adapter_uses_explicit_secret_handles"],
    "ADP-05": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-06": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-07": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-08": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-09": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-10": ["test_mcp_adapter_category_cannot_fabricate_success"],
    "ADP-11": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-12": ["test_every_category_has_mock_and_disabled_production_contract"],
    "ADP-13": ["test_every_category_has_mock_and_disabled_production_contract"],
    "CLS-INJ": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-XSS": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-SSRF": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-XXE": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-TRAV": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-DESER": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-MIS": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-BRW": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-CACHE": ["test_each_approved_class_fixture_executes_and_verifies"],
    "CLS-CLOUD": ["test_observation_is_deterministic"],
    "MOCK-01": ["test_mock_only_assertion_and_default_selection"],
    "MOCK-02": ["test_real_adapter_configuration_cannot_enable_execution"],
    "MOCK-03": ["test_mock_adapter_executes_through_contract"],
}

SUPPLEMENTAL_REQUIREMENTS = [
    {
        "id": "ADP-01",
        "title": "Target HTTP transport adapter",
        "parent": "EE02",
        "source": V08,
        "section": "37. Investigation & Testing Execution Engine",
        "anchor": "Specialized execution runtimes",
        "behavior": "A real target HTTP transport adapter can be configured behind the central gateway, disabled by default and fail-closed.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["EE01", "EE10", "EA05"],
        "remaining": "Enable only after an approved live Engagement and gateway isolation review.",
    },
    {
        "id": "ADP-02",
        "title": "DNS and infrastructure intelligence adapter",
        "parent": "RA07",
        "source": V07,
        "section": "1. Reconnaissance, Scope Validation, and Asset Strategy",
        "anchor": "DNS and IP Resolution",
        "behavior": "A DNS/infrastructure adapter contract exists but no DNS query is performed in this phase.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["RA02", "RA18"],
        "remaining": "Resolver/egress review and live authorization.",
    },
    {
        "id": "ADP-03",
        "title": "Browser automation and network-event capture adapter",
        "parent": "RE07",
        "source": V07,
        "section": "15. Browser Crawling and Full Traffic Capture",
        "anchor": "Browser-Driven Application Crawling",
        "behavior": "A browser adapter contract exists with mandatory gateway mediation; the real adapter is disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["RE07", "RE09", "EE01"],
        "remaining": "Browser process isolation and network interception.",
    },
    {
        "id": "ADP-04",
        "title": "Researcher mailbox and IMAP adapter",
        "parent": "RA11",
        "source": V07,
        "section": "2. Program Onboarding and Researcher Identity",
        "anchor": "Researcher Identity, Aliases, and Test-Account Mailbox Integration",
        "behavior": "An IMAP adapter contract exists, requires explicit secret references, and is disabled and fail-closed.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/mailbox.py", "tests/test_phase5_mailbox.py"],
        "dependencies": ["RA11", "RA12"],
        "remaining": "IMAP connectivity and credential custody approval.",
    },
    {
        "id": "ADP-05",
        "title": "Test-account and authentication provider adapter",
        "parent": "RA12",
        "source": V07,
        "section": "2. Program Onboarding and Researcher Identity",
        "anchor": "Test Accounts Created/Controlled by the System",
        "behavior": "The synthetic account lifecycle uses the same contract intended for future external providers; external providers remain disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/test_accounts.py", "src/research_core/mailbox.py", "tests/test_phase5_mailbox.py"],
        "dependencies": ["RA12", "RA15"],
        "remaining": "External provisioner integration.",
    },
    {
        "id": "ADP-06",
        "title": "LLM/model provider adapter",
        "parent": "AM01",
        "source": V08,
        "section": "45. Agent and Model Management",
        "anchor": "Model Registry",
        "behavior": "A provider adapter contract records provenance, enforces context minimization, and has no execution authority; external providers are disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/providers.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["AM01", "AM03", "AM05"],
        "remaining": "Provider selection, secret custody, and external-call approval.",
    },
    {
        "id": "ADP-07",
        "title": "Methodology research adapter",
        "parent": "RA18",
        "source": V07,
        "section": "4. Multi-Agent Architecture and Intelligence Roles",
        "anchor": "Methodology Research Agent",
        "behavior": "A methodology research adapter contract remains advisory, sanitizes Engagement context, and is disabled for external sources.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/methodology_research.py"],
        "dependencies": ["RA18", "RA20"],
        "remaining": "External research privacy review.",
    },
    {
        "id": "ADP-08",
        "title": "Blind-spot research adapter",
        "parent": "RA19",
        "source": V07,
        "section": "4. Multi-Agent Architecture and Intelligence Roles",
        "anchor": "Overlooked-Opportunity / Blind-Spot Research Agent",
        "behavior": "A blind-spot research adapter contract remains advisory and is disabled for external sources.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/research_synthesis.py"],
        "dependencies": ["RA19", "RA20"],
        "remaining": "External research privacy review.",
    },
    {
        "id": "ADP-09",
        "title": "External research source and public report intelligence adapter",
        "parent": "RWA03",
        "source": V08,
        "section": "49. Report Writing Engine",
        "anchor": "Public Report Reference Research",
        "behavior": "A public-research adapter contract requires authorization and sanitization; no scraping or external retrieval is enabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/report_library.py"],
        "dependencies": ["RWA03", "RWA04"],
        "remaining": "Source licensing and privacy approval.",
    },
    {
        "id": "ADP-10",
        "title": "MCP and shared-tool adapter",
        "parent": "RA21",
        "source": V07,
        "section": "4. Multi-Agent Architecture and Intelligence Roles",
        "anchor": "Shared Tool/MCP Availability",
        "behavior": "A shared internal tool/MCP catalog enforces central authorization and audit for every tool call; the external MCP tool has no executor and remains disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/adapters.py",
            "src/research_core/tool_catalog.py",
            "tests/test_phase5_adapters.py",
            "tests/test_ra21_tool_catalog.py",
        ],
        "dependencies": ["RA21"],
        "remaining": "Researcher approval for external MCP acquisition and execution; no external executor exists in this phase.",
    },
    {
        "id": "ADP-11",
        "title": "External Evidence and artifact storage adapter",
        "parent": "EA02",
        "source": V08,
        "section": "43. Unified Data Architecture",
        "anchor": "Evidence Storage and Provenance",
        "behavior": "An external evidence-storage adapter contract preserves local ownership/integrity semantics and is disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/evidence_backup.py"],
        "dependencies": ["EA01", "EA02"],
        "remaining": "Storage provider selection and key custody.",
    },
    {
        "id": "ADP-12",
        "title": "Program onboarding and Rules of Engagement ingestion adapter",
        "parent": "EA04",
        "source": V07,
        "section": "2. Program Onboarding and Researcher Identity",
        "anchor": "Program Onboarding",
        "behavior": "A program onboarding adapter contract validates RoE input and cannot override local scope/policy; external platform ingestion is disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/policy.py"],
        "dependencies": ["EA04", "EA06"],
        "remaining": "Platform API and approval workflow.",
    },
    {
        "id": "ADP-13",
        "title": "Report export and submission adapter",
        "parent": "RWA01",
        "source": V07,
        "section": "8. Reporting and Researcher Interaction",
        "anchor": "impact-first bug bounty report",
        "behavior": "A report export/submission adapter contract requires explicit researcher approval and remains disabled.",
        "owner": "adapters",
        "implementation": "PARTIAL",
        "runtime": "DISABLED",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/reporting.py"],
        "dependencies": ["RWA01", "RWA07"],
        "remaining": "Submission authorization and platform credentials.",
    },
    {
        "id": "CLS-INJ",
        "title": "Injection class runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Injection classes are registered in taxonomy and explicitly unsupported at runtime until class-specific reasoning, claims, execution, Evidence, verification, and coverage exist.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py", "src/research_core/coverage.py"],
        "dependencies": ["SHE01", "EE02"],
        "remaining": "Class-specific runtime and claim semantics.",
    },
    {
        "id": "CLS-XSS",
        "title": "XSS and DOM/client-side runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "XSS/DOM classes remain taxonomy-only and fail closed until a dedicated runtime exists.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["RE07", "EE02"],
        "remaining": "Browser/DOM runtime and payload Evidence.",
    },
    {
        "id": "CLS-SSRF",
        "title": "SSRF runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "SSRF remains taxonomy-only and cannot be executed or promoted.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["EE01", "EE02"],
        "remaining": "Egress mediation and callback Evidence.",
    },
    {
        "id": "CLS-XXE",
        "title": "XXE and parser runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "XXE remains taxonomy-only and parser execution is explicitly unsupported.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["SRF-06"],
        "remaining": "Inert parser fixtures and OOB Evidence.",
    },
    {
        "id": "CLS-TRAV",
        "title": "Path traversal runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Path traversal remains taxonomy-only until a safe fixture and claim evaluator exist.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["SHE01"],
        "remaining": "Filesystem fixture and containment Evidence.",
    },
    {
        "id": "CLS-DESER",
        "title": "Deserialization runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Deserialization remains taxonomy-only and never executes untrusted payloads.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["SRF-06"],
        "remaining": "Safe inert gadget simulation only.",
    },
    {
        "id": "CLS-MIS",
        "title": "Security misconfiguration runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Misconfiguration subclasses remain taxonomy-only except the sensitive-data observation capability.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/sensitive_data.py", "src/research_core/taxonomy.py"],
        "dependencies": ["EA07"],
        "remaining": "Per-subclass fixtures and evaluators.",
    },
    {
        "id": "CLS-BRW",
        "title": "Browser and protocol runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Browser/protocol classes remain taxonomy-only until live browser mediation is approved.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["RE07", "ADP-03"],
        "remaining": "Live browser adapter and protocol fixtures.",
    },
    {
        "id": "CLS-CACHE",
        "title": "Cache and request-smuggling runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Cache/smuggling classes remain taxonomy-only and no transport differential is executed.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": ["src/research_core/taxonomy.py"],
        "dependencies": ["EE01", "ODD-02"],
        "remaining": "Transport differential design and egress mediation.",
    },
    {
        "id": "CLS-CLOUD",
        "title": "Cloud and infrastructure web-security runtime readiness",
        "parent": "D01",
        "source": V07,
        "section": "17. Build Principles and Invariants",
        "anchor": "class-specific",
        "behavior": "Cloud/storage permission observation is available over synthetic local policy documents and stored as Evidence; live provider inventory remains disabled and fails closed.",
        "owner": "class-runtimes",
        "implementation": "PARTIAL",
        "runtime": "SYNTHETIC_OR_MOCK",
        "governance": "APPROVED",
        "evidence": [
            "src/research_core/cloud_observation.py",
            "src/research_core/class_readiness.py",
            "tests/test_cls_cloud.py",
        ],
        "dependencies": ["RA07", "ADP-02"],
        "remaining": "Live cloud inventory and provider metadata Evidence require an authorized provider adapter that does not exist in this phase.",
    },
    {
        "id": "MOCK-01",
        "title": "Default configuration cannot perform outbound external operations",
        "parent": "D04",
        "source": V07,
        "section": "4. Execution Policy & Safety Boundaries",
        "anchor": "Mock-Only",
        "behavior": "Adapter selection defaults to mock; no live HTTP, DNS, browser, mailbox, model, MCP, research, or submission call is reachable.",
        "owner": "adapters",
        "implementation": "COMPLETE",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["EE01"],
        "remaining": "Maintain as a release invariant.",
    },
    {
        "id": "MOCK-02",
        "title": "Disabled adapters fail closed and never silently fall back",
        "parent": "D04",
        "source": V07,
        "section": "4. Execution Policy & Safety Boundaries",
        "anchor": "Mock-Only",
        "behavior": "Unavailable/disabled adapters raise a typed failure; they do not downgrade to a permissive transport.",
        "owner": "adapters",
        "implementation": "COMPLETE",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "tests/test_phase5_adapters.py"],
        "dependencies": ["ADP-01", "ADP-04", "ADP-06", "ADP-10"],
        "remaining": "Re-validate per adapter before live enablement.",
    },
    {
        "id": "MOCK-03",
        "title": "No component has a direct unauthorized target egress path",
        "parent": "EE01",
        "source": V08,
        "section": "37. Investigation & Testing Execution Engine",
        "anchor": "Mandatory Per-Operation Policy Check",
        "behavior": "Agent, planner, browser, dashboard, and specialized services can only request target traffic through the Execution Engine and Request Gateway.",
        "owner": "execution-engine",
        "implementation": "COMPLETE",
        "runtime": "LOCAL_REAL_IMPLEMENTATION",
        "governance": "APPROVED",
        "evidence": ["src/research_core/adapters.py", "src/research_core/execution.py", "src/research_core/dispatch.py"],
        "dependencies": ["EE01", "EE10"],
        "remaining": "Live adapters must be integrated through the same gateway.",
    },
]

_DEFERRED_DECISIONS = {
    "DDR-02": "Taxonomy ownership in a future multi-user deployment.",
    "DDR-03": "Activation of external research sources.",
    "DDR-05": "Composite-chain aggregate conclusion semantics.",
    "DDR-07": "Live state-changing execution approval model.",
    "RWA09": "Detailed report-writing design remains deferred.",
}

PHASE7_WORK_PACKAGES = {
    "WP0": {"title": "Baseline and Phase 6 verification", "status": "IMPLEMENTED", "evidence": ["docs/architecture/phase7-implementation-report.md"]},
    "WP1": {"title": "Final-vision compliance and gap elimination", "status": "PARTIAL", "evidence": ["docs/architecture/architecture-requirement-registry.json"]},
    "WP2": {"title": "Core orchestration completion", "status": "PARTIAL", "evidence": ["src/research_core/orchestrator.py", "src/research_core/campaign_loop.py"]},
    "WP3": {"title": "Recon and application understanding", "status": "PARTIAL", "evidence": ["src/research_core/recon.py", "src/research_core/handoff.py"]},
    "WP4": {"title": "Hunting engine completion", "status": "PARTIAL", "evidence": ["src/research_core/hunting.py", "src/research_core/feature_review.py"]},
    "WP5": {"title": "Security hypothesis engine completion", "status": "PARTIAL", "evidence": ["src/research_core/hypothesis_evolution.py", "src/research_core/claim_integrity.py"]},
    "WP6": {"title": "Semantic reasoning and specialist collaboration", "status": "BLOCKED_BY_ACTIVE_POLICY", "evidence": ["src/research_core/provider_readiness.py"]},
    "WP7": {"title": "Execution and adapter completion", "status": "PARTIAL", "evidence": ["src/research_core/execution.py", "src/research_core/adapters.py"]},
    "WP8": {"title": "Approved vulnerability-class coverage", "status": "PARTIAL", "evidence": ["src/research_core/class_mock.py", "tests/test_phase6_integration.py"]},
    "WP9": {"title": "Evidence, verification and finding quality", "status": "PARTIAL", "evidence": ["src/research_core/verification.py", "src/research_core/reporting.py"]},
    "WP10": {"title": "Memory, knowledge and learning", "status": "PARTIAL", "evidence": ["src/research_core/learning.py"]},
    "WP11": {"title": "Accounts, identity and mailbox", "status": "IMPLEMENTED", "evidence": ["src/research_core/mailbox.py", "src/research_core/test_accounts.py"]},
    "WP12": {"title": "Campaigns, scheduler and long-running autonomy", "status": "PARTIAL", "evidence": ["src/research_core/scheduler_service.py", "src/research_core/cancellation.py"]},
    "WP13": {"title": "Researcher application and usability", "status": "PARTIAL", "evidence": ["src/research_core/dashboard.py", "src/research_core/web_ui.py", "scripts/zetsu"]},
    "WP14": {"title": "Reporting, impact and handoff", "status": "PARTIAL", "evidence": ["src/research_core/reporting.py"]},
    "WP15": {"title": "Product security, reliability and engineering quality", "status": "PARTIAL", "evidence": ["tests/test_phase5_security.py", "tests/test_phase7_integration.py"]},
    "WP16": {"title": "Deployment and local operational readiness", "status": "PARTIAL", "evidence": ["scripts/zetsu", "src/research_core/health.py", "docs/operations/phase7-operations.md"]},
    "WP17": {"title": "Strict boundary and real integration preparation", "status": "IMPLEMENTED", "evidence": ["src/research_core/adapters.py"]},
    "WP18": {"title": "Full end-to-end product validation", "status": "PARTIAL", "evidence": ["tests/test_full_mock_integration.py", "tests/test_phase7_integration.py"]},
    "WP19": {"title": "Performance and research-quality evaluation", "status": "PARTIAL", "evidence": ["docs/testing/phase7-research-quality.md"]},
}

PHASE6_WORK_PACKAGES = {
    "WP0": {"title": "Architecture-to-code reassessment", "status": "IMPLEMENTED", "evidence": ["docs/architecture/phase6-implementation-report.md", "docs/architecture/architecture-requirement-registry.json"]},
    "WP1": {"title": "Security and authority hardening", "status": "IMPLEMENTED", "evidence": ["tests/test_phase5_security.py", "tests/test_phase6_integration.py"]},
    "WP2": {"title": "Adapter architecture integration", "status": "IMPLEMENTED", "evidence": ["src/research_core/execution.py", "src/research_core/adapters.py", "tests/test_phase6_integration.py"]},
    "WP3": {"title": "End-to-end research lifecycle", "status": "PARTIAL", "evidence": ["src/research_core/orchestrator.py", "tests/test_full_mock_integration.py"]},
    "WP4": {"title": "Hunting, hypothesis, verification and critic integration", "status": "PARTIAL", "evidence": ["src/research_core/hunting.py", "src/research_core/verification.py", "src/research_core/feature_review.py"]},
    "WP5": {"title": "Durable scheduling, notifications and cancellation", "status": "IMPLEMENTED", "evidence": ["src/research_core/scheduler_service.py", "src/research_core/cancellation.py", "tests/test_phase6_integration.py"]},
    "WP6": {"title": "Persistent state, Evidence and recovery reliability", "status": "PARTIAL", "evidence": ["src/research_core/checkpoint.py", "src/research_core/evidence_backup.py", "tests/test_phase6_integration.py"]},
    "WP7": {"title": "Approved vulnerability-class behavior", "status": "PARTIAL", "evidence": ["src/research_core/class_mock.py", "src/research_core/claim_integrity.py", "tests/test_phase6_integration.py"]},
    "WP8": {"title": "Authentication, mailbox and session lifecycle", "status": "IMPLEMENTED", "evidence": ["src/research_core/mailbox.py", "src/research_core/test_accounts.py", "tests/test_phase5_mailbox.py"]},
    "WP9": {"title": "Specialist and research integration", "status": "PARTIAL", "evidence": ["src/research_core/provider_readiness.py", "src/research_core/research_agents.py"]},
    "WP10": {"title": "Researcher control and operational transparency", "status": "IMPLEMENTED", "evidence": ["src/research_core/dashboard.py", "src/research_core/web_ui.py", "src/research_core/cli.py"]},
    "WP11": {"title": "Reporting, finding quality and handoff", "status": "PARTIAL", "evidence": ["src/research_core/reporting.py", "src/research_core/report_library.py"]},
    "WP12": {"title": "End-to-end and adversarial validation", "status": "IMPLEMENTED", "evidence": ["tests/test_phase6_integration.py", "tests/test_full_mock_integration.py"]},
}

PHASE5_WORK_PACKAGES = {
    "WP-01": {
        "title": "Critical security stabilization",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/graphql_protocol.py",
            "src/research_core/policy.py",
            "src/research_core/rest_graphql_mock.py",
            "src/research_core/claim_integrity.py",
            "src/research_core/broker_process.py",
            "tests/test_phase5_security.py",
        ],
    },
    "WP-02": {
        "title": "Canonical architecture requirement registry",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/architecture_registry.py",
            "docs/architecture/architecture-requirement-registry.json",
            "scripts/architecture_registry.py",
            "tests/test_phase5_registry.py",
        ],
    },
    "WP-03": {
        "title": "Recon-to-Hunting handoff consumption",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/campaign.py",
            "src/research_core/handoff.py",
            "tests/test_phase5_handoff.py",
        ],
    },
    "WP-04": {
        "title": "Durable bounded autonomous investigation",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/campaign_loop.py",
            "src/research_core/campaign.py",
            "src/research_core/checkpoint.py",
            "tests/test_phase5_loop.py",
        ],
    },
    "WP-05": {
        "title": "Researcher identity, mailbox, and account lifecycle",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/mailbox.py",
            "src/research_core/test_accounts.py",
            "tests/test_phase5_mailbox.py",
        ],
    },
    "WP-06": {
        "title": "Production adapter architecture",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/adapters.py",
            "docs/architecture/adapter-architecture.md",
            "tests/test_phase5_adapters.py",
        ],
    },
    "WP-07": {
        "title": "Execution and Evidence readiness",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/execution.py",
            "src/research_core/evidence_backup.py",
            "src/research_core/store.py",
            "tests/test_phase5_execution.py",
        ],
    },
    "WP-08": {
        "title": "Vulnerability-class and runtime readiness",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/class_readiness.py",
            "tests/test_phase5_classes.py",
        ],
    },
    "WP-09": {
        "title": "Specialist reasoning and provider readiness",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/provider_readiness.py",
            "tests/test_phase5_providers.py",
        ],
    },
    "WP-10": {
        "title": "Researcher interface and operational control",
        "status": "IMPLEMENTED",
        "evidence": [
            "src/research_core/dashboard.py",
            "src/research_core/web_ui.py",
            "src/research_core/cli.py",
            "tests/test_phase5_ui.py",
        ],
    },
}


def _read(root: Path, relative: str) -> str:
    path = root / relative
    if not path.exists():
        raise FileNotFoundError(f"Architecture source is missing: {relative}")
    return path.read_text(encoding="utf-8")


def _requirement_headings(text: str) -> dict[str, dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    section = ""
    for number, line in enumerate(text.splitlines(), start=1):
        section_match = _SECTION.match(line)
        if section_match:
            section = section_match.group(1).strip()
        match = _HEADING.match(line)
        if match:
            found[match.group(1)] = {
                "title": match.group(2).strip(),
                "section": section,
                "line": number,
            }
    return found


def _table_only_ids(text: str, source: str) -> dict[str, dict[str, object]]:
    found: dict[str, dict[str, object]] = {}
    section = ""
    for number, line in enumerate(text.splitlines(), start=1):
        section_match = _SECTION.match(line)
        if section_match:
            section = section_match.group(1).strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        identifier = cells[0]
        if not re.fullmatch(r"[A-Z]{2,5}\d{2}", identifier):
            continue
        if identifier in found:
            continue
        found[identifier] = {
            "title": cells[1],
            "section": section,
            "line": number,
            "source": source,
        }
    return found


def _matrix_rows(text: str) -> dict[str, dict[str, object]]:
    rows: dict[str, dict[str, object]] = {}
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not cells or not _MATRIX_ID.match(cells[0]):
            continue
        if cells[0].startswith("ADR-"):
            continue
        if len(cells) < 6:
            continue
        rows[cells[0]] = {
            "title": cells[1],
            "reported_status": cells[2],
            "functional": cells[3],
            "integration": cells[4],
            "tests": [item.strip() for item in cells[5].split(";") if item.strip()],
            "sources": [item.strip() for item in cells[6].split(";") if item.strip()]
            if len(cells) > 6
            else [],
        }
    return rows


def _adr_entries(root: Path) -> dict[str, dict[str, object]]:
    entries: dict[str, dict[str, object]] = {}
    tech = _read(root, TECH_ADR)
    line = 0
    for number, text_line in enumerate(tech.splitlines(), start=1):
        match = _ADR_HEADING.match(text_line)
        if match:
            line = number
            entries[match.group(1)] = {
                "title": match.group(2).strip(),
                "source": TECH_ADR,
                "line": line,
                "section": "Technology decisions",
                "governance": "APPROVED",
                "implementation": "COMPLETE",
                "runtime": "LOCAL_REAL_IMPLEMENTATION",
                "behavior": "Approved technology/implementation decision.",
            }
    adr_dir = root / ADR_DIR
    for path in sorted(adr_dir.glob("ADR-*.md")):
        identifier = path.name.split("-", 2)[0] + "-" + path.name.split("-", 2)[1]
        text = path.read_text(encoding="utf-8")
        title = next(
            (item.lstrip("# ").strip() for item in text.splitlines() if item.startswith("#")),
            path.stem,
        )
        entries[identifier] = {
            "title": title,
            "source": f"{ADR_DIR}/{path.name}",
            "line": 1,
            "section": "Implementation ADR",
            "governance": "APPROVED",
            "implementation": "COMPLETE",
            "runtime": "LOCAL_REAL_IMPLEMENTATION",
            "behavior": "Approved additive implementation decision.",
        }
    return entries


def _runtime_for(identifier: str, implementation: str) -> str:
    if identifier in _BLOCKED_IDS:
        return "BLOCKED"
    if implementation == "SUPERSEDED":
        return "DISABLED"
    if identifier.startswith("RA1") and identifier in {"RA11", "RA12", "RA15"}:
        return "SYNTHETIC_OR_MOCK"
    if identifier.startswith(_SYNTHETIC_RUNTIME_PREFIXES) or identifier in _SYNTHETIC_RUNTIME_IDS:
        return "SYNTHETIC_OR_MOCK"
    if identifier == "D01":
        return "LOCAL_REAL_IMPLEMENTATION"
    return "LOCAL_REAL_IMPLEMENTATION"


def _governance_for(identifier: str) -> str:
    return "DEFERRED_BY_RESEARCHER" if identifier in _DEFERRED_IDS else "APPROVED"


def build_registry(root: Path | None = None) -> dict[str, object]:
    root = Path(root or Path(__file__).resolve().parents[2])
    v07 = _read(root, V07)
    v08 = _read(root, V08)
    matrix_text = _read(root, MATRIX)
    headings = {}
    for document, text in ((V07, v07), (V08, v08)):
        for identifier, item in _requirement_headings(text).items():
            headings[identifier] = {**item, "source": document}
    table_only = _table_only_ids(v07, V07)
    for identifier, item in _table_only_ids(v08, V08).items():
        if identifier not in headings:
            table_only[identifier] = item
    matrix = _matrix_rows(matrix_text)
    entries: list[dict[str, object]] = []
    seen: set[str] = set()

    for identifier in sorted(matrix):
        row = matrix[identifier]
        heading = headings.get(identifier)
        table = table_only.get(identifier)
        if heading:
            source = str(heading["source"])
            section = str(heading["section"])
            line = int(heading["line"])
        elif table:
            source = str(table["source"])
            section = str(table["section"])
            line = int(table["line"])
        else:
            source = MATRIX
            section = "Feature Implementation Matrix"
            line = 1
        implementation = _MATRIX_STATUS_MAP.get(
            str(row["reported_status"]), "PARTIAL"
        )
        entry = {
            "id": identifier,
            "title": str(row["title"]),
            "kind": "architecture_requirement",
            "parent_id": None,
            "source_document": source,
            "source_section": section,
            "source_line": line,
            "behavior": str(row["title"]),
            "owner": _OWNER_BY_PREFIX.get(
                re.match(r"[A-Z]+", identifier).group(0)
                if re.match(r"[A-Z]+", identifier)
                else "",
                "unassigned",
            ),
            "implementation_completeness": implementation,
            "runtime_status": _runtime_for(identifier, implementation),
            "governance_status": _governance_for(identifier),
            "evidence": row["sources"] or [MATRIX],
            "tests": row["tests"],
            "dependencies": [],
            "remaining_work": (
                "See the implementation matrix and Phase 5 report for the "
                "remaining subrequirements."
                if implementation != "COMPLETE"
                else "None recorded for this requirement."
            ),
            "matrix_reported_status": row["reported_status"],
            "replacement_id": None,
        }
        entry.update(_ENTRY_TEXT_OVERRIDES.get(identifier, {}))
        entries.append(entry)
        seen.add(identifier)
        for suffix, behavior, owner in _ATOMIC_SPLITS.get(identifier, []):
            child_id = f"{identifier}.{suffix}"
            if child_id in seen:
                raise ValueError(f"Duplicate atomic requirement ID: {child_id}")
            child_runtime = _ATOMIC_RUNTIME_OVERRIDES.get(
                child_id, _runtime_for(identifier, implementation)
            )
            entries.append(
                {
                    "id": child_id,
                    "title": behavior,
                    "kind": "atomic_subrequirement",
                    "parent_id": identifier,
                    "source_document": source,
                    "source_section": section,
                    "source_line": line,
                    "behavior": behavior,
                    "owner": owner,
                    "implementation_completeness": implementation,
                    "runtime_status": child_runtime,
                    "governance_status": _governance_for(identifier),
                    "evidence": entry["evidence"],
                    "tests": entry["tests"],
                    "dependencies": [identifier],
                    "remaining_work": entry["remaining_work"],
                    "matrix_reported_status": row["reported_status"],
                    "replacement_id": None,
                }
            )
            seen.add(child_id)

    # Table-only requirements that are not present in the matrix (defensive).
    for identifier in sorted(set(headings) | set(table_only)):
        if identifier in seen:
            continue
        item = headings.get(identifier) or table_only[identifier]
        entries.append(
            {
                "id": identifier,
                "title": str(item["title"]),
                "kind": "architecture_requirement",
                "parent_id": None,
                "source_document": str(item.get("source", V07)),
                "source_section": str(item["section"]),
                "source_line": int(item["line"]),
                "behavior": str(item["title"]),
                "owner": _OWNER_BY_PREFIX.get(
                    re.match(r"[A-Z]+", identifier).group(0)
                    if re.match(r"[A-Z]+", identifier)
                    else "",
                    "unassigned",
                ),
                "implementation_completeness": "PARTIAL",
                "runtime_status": _runtime_for(identifier, "PARTIAL"),
                "governance_status": _governance_for(identifier),
                "evidence": [MATRIX],
                "tests": [],
                "dependencies": [],
                "remaining_work": "Not represented in the feature matrix; added from source headings.",
                "matrix_reported_status": "NOT_IN_MATRIX",
                "replacement_id": None,
            }
        )
        seen.add(identifier)

    for adr_id, item in _adr_entries(root).items():
        if adr_id in seen:
            continue
        entries.append(
            {
                "id": adr_id,
                "title": str(item["title"]),
                "kind": "implementation_adr",
                "parent_id": None,
                "source_document": str(item["source"]),
                "source_section": str(item["section"]),
                "source_line": int(item["line"]),
                "behavior": str(item["behavior"]),
                "owner": "architecture",
                "implementation_completeness": item["implementation"],
                "runtime_status": item["runtime"],
                "governance_status": item["governance"],
                "evidence": [str(item["source"])],
                "tests": [],
                "dependencies": [],
                "remaining_work": "None recorded for this decision.",
                "matrix_reported_status": "ADR",
                "replacement_id": None,
            }
        )
        seen.add(adr_id)

    decision_source = "docs/architecture/decisions/phase0-ddr-review.md"
    for decision_id, description in _DEFERRED_DECISIONS.items():
        if decision_id in seen:
            continue
        entries.append(
            {
                "id": decision_id,
                "title": description,
                "kind": "researcher_decision",
                "parent_id": None,
                "source_document": decision_source,
                "source_section": "Deferred researcher decisions",
                "source_line": _line_of_anchor(
                    _read(root, decision_source), decision_id
                ),
                "behavior": description,
                "owner": "researcher",
                "implementation_completeness": "PARTIAL",
                "runtime_status": (
                    "DISABLED" if decision_id != "DDR-02" else "LOCAL_REAL_IMPLEMENTATION"
                ),
                "governance_status": "DEFERRED_BY_RESEARCHER",
                "evidence": [decision_source],
                "tests": [],
                "dependencies": [],
                "remaining_work": (
                    "Researcher-owned decision. Runtime behavior may proceed only "
                    "within the approved safe default."
                ),
                "matrix_reported_status": "DEFERRED",
                "replacement_id": None,
            }
        )
        seen.add(decision_id)

    for supplemental in SUPPLEMENTAL_REQUIREMENTS:
        identifier = str(supplemental["id"])
        if identifier in seen:
            raise ValueError(f"Duplicate supplemental requirement ID: {identifier}")
        entries.append(
            {
                "id": identifier,
                "title": supplemental["title"],
                "kind": "supplemental_atomic_requirement",
                "parent_id": supplemental["parent"],
                "source_document": supplemental["source"],
                "source_section": supplemental["section"],
                "source_line": _line_of_anchor(
                    _read(root, str(supplemental["source"])),
                    str(supplemental["anchor"]),
                ),
                "behavior": supplemental["behavior"],
                "owner": supplemental["owner"],
                "implementation_completeness": supplemental["implementation"],
                "runtime_status": supplemental["runtime"],
                "governance_status": supplemental["governance"],
                "evidence": list(supplemental["evidence"]),
                "tests": list(_SUPPLEMENTAL_TESTS.get(identifier, [])),
                "dependencies": list(supplemental["dependencies"]),
                "remaining_work": supplemental["remaining"],
                "matrix_reported_status": "SUPPLEMENTAL",
                "replacement_id": None,
            }
        )
        seen.add(identifier)

    entries.sort(key=lambda item: str(item["id"]))
    counts = Counter(str(item["implementation_completeness"]) for item in entries)
    runtime_counts = Counter(str(item["runtime_status"]) for item in entries)
    governance_counts = Counter(str(item["governance_status"]) for item in entries)
    return {
        "schema_version": REGISTRY_SCHEMA_VERSION,
        "generated_from": {
            "v0.7": V07,
            "v0.8": V08,
            "feature_matrix": MATRIX,
            "technology_decisions": TECH_ADR,
            "implementation_adr_directory": ADR_DIR,
        },
        "id_reconciliation": {
            "matrix_architecture_ids": len(matrix),
            "matrix_implementation_adrs": 9,
            "matrix_total_rows": len(matrix) + 9,
            "requirement_headings": len(headings),
            "table_only_requirements": len(table_only),
            "atomic_split_entries": sum(len(items) for items in _ATOMIC_SPLITS.values()),
            "supplemental_atomic_requirements": len(SUPPLEMENTAL_REQUIREMENTS),
            "registry_entry_total": len(entries),
            "note": (
                "The 254 architecture IDs and 9 ADRs are distinct base rows. "
                "Registry entries are larger because compound requirements are "
                "atomized and prose-only subrequirements are added; the extra "
                "entries do not inflate the base requirement count."
            ),
        },
        "deferred_researcher_decisions": _DEFERRED_DECISIONS,
        "phase5_work_packages": PHASE5_WORK_PACKAGES,
        "phase6_work_packages": PHASE6_WORK_PACKAGES,
        "phase7_work_packages": PHASE7_WORK_PACKAGES,
        "entries": entries,
        "counts": {
            "implementation_completeness": dict(sorted(counts.items())),
            "runtime_status": dict(sorted(runtime_counts.items())),
            "governance_status": dict(sorted(governance_counts.items())),
        },
    }


def _line_of_anchor(text: str, anchor: str) -> int:
    for number, line in enumerate(text.splitlines(), start=1):
        if anchor.lower() in line.lower():
            return number
    return 1


def _test_function_names(root: Path) -> set[str]:
    names: set[str] = set()
    tests_dir = root / "tests"
    if not tests_dir.exists():
        return names
    pattern = re.compile(r"^\s*def (test_[A-Za-z0-9_]+)\(", re.M)
    for path in sorted(tests_dir.glob("test_*.py")):
        names.update(pattern.findall(path.read_text(encoding="utf-8")))
    return names


def validate_registry(registry: dict, root: Path | None = None) -> list[str]:
    root = Path(root or Path(__file__).resolve().parents[2])
    issues: list[str] = []
    entries = registry.get("entries", [])
    if not isinstance(entries, list) or not entries:
        return ["Registry contains no entries"]
    seen: set[str] = set()
    source_cache: dict[str, str] = {}
    for entry in entries:
        identifier = str(entry.get("id", ""))
        if not identifier:
            issues.append("Registry entry has no ID")
            continue
        if identifier in seen:
            issues.append(f"Duplicate registry ID: {identifier}")
        seen.add(identifier)
        for field, values in (
            ("implementation_completeness", IMPLEMENTATION_VALUES),
            ("runtime_status", RUNTIME_VALUES),
            ("governance_status", GOVERNANCE_VALUES),
        ):
            if str(entry.get(field, "")) not in values:
                issues.append(f"{identifier}: invalid {field}")
        source = str(entry.get("source_document", ""))
        if source not in source_cache:
            path = root / source
            if not path.exists():
                issues.append(f"{identifier}: source document missing: {source}")
                source_cache[source] = ""
            else:
                source_cache[source] = path.read_text(encoding="utf-8")
        text = source_cache[source]
        if text:
            line = int(entry.get("source_line", 0) or 0)
            if line < 1 or line > len(text.splitlines()):
                issues.append(f"{identifier}: source line is out of range")
        parent = entry.get("parent_id")
        if parent is not None and str(parent) not in seen and str(parent) not in {
            str(item.get("id")) for item in entries
        }:
            issues.append(f"{identifier}: parent {parent} is not in the registry")
        if entry["implementation_completeness"] == "SUPERSEDED" and not entry.get(
            "replacement_id"
        ):
            issues.append(f"{identifier}: superseded entry lacks a replacement ID")
        if not str(entry.get("behavior", "")).strip():
            issues.append(f"{identifier}: missing required behavior")

    test_names = _test_function_names(root)
    for entry in entries:
        for reference in entry.get("tests") or []:
            token = str(reference).strip()
            if not token:
                continue
            if not re.fullmatch(r"test_[A-Za-z0-9_]+", token):
                issues.append(
                    f"{entry.get('id')}: test reference is not a test function: "
                    f"{token!r}"
                )
            elif token not in test_names:
                issues.append(
                    f"{entry.get('id')}: test reference does not exist: {token}"
                )

    matrix = _matrix_rows(_read(root, MATRIX))
    for identifier in matrix:
        if identifier not in seen:
            issues.append(f"Matrix requirement missing from registry: {identifier}")
    for identifier in _adr_entries(root):
        if identifier not in seen:
            issues.append(f"Implementation ADR missing from registry: {identifier}")
    v07 = _read(root, V07)
    v08 = _read(root, V08)
    for document, text in ((V07, v07), (V08, v08)):
        for identifier in _requirement_headings(text):
            if identifier not in seen:
                issues.append(
                    f"{document} requirement heading missing from registry: {identifier}"
                )
    if len(matrix) != 254:
        issues.append(f"Feature matrix base ID count changed: {len(matrix)} (expected 254)")
    adr_count = len(_adr_entries(root))
    if adr_count != 14:
        issues.append(
            f"Implementation/technology ADR count is {adr_count} (expected 14: 9 technology + 5 architecture)"
        )
    return issues


def write_registry(root: Path | None = None) -> Path:
    root = Path(root or Path(__file__).resolve().parents[2])
    registry = build_registry(root)
    issues = validate_registry(registry, root)
    if issues:
        raise ValueError("Registry validation failed:\n" + "\n".join(issues))
    target = root / REGISTRY_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(registry, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    return target
