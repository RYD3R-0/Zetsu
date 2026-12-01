# Current Zetsu Capabilities

This document describes what the current repository can actually do from a
security researcher's perspective. It describes the current mock-only system,
not future production capabilities. Implementation claims are grounded in
`src/research_core/`, the CLI, SQLite records, and the test suite.

## 1. System Overview

Zetsu is a local, evidence-driven Web Bug Bounty research system. Its current
implementation is a **complete mock-only research loop**: it manages an
authorized Engagement, maps deterministic fixture applications, builds
persistent Feature Investigations, generates structured hypotheses, plans
tests, executes them through policy and capability controls using mock
runtimes, preserves Evidence, records Verification and Critic review, drafts a
report for qualified findings, and records learning and report outcomes.

The major subsystems are:

- **Engagement/Onboarding:** Engagement lifecycle, scope, Program and ROE
  records.
- **Recon:** deterministic fixture discovery, Asset Registry, Application Map,
  features, coverage, and Leads.
- **Hunting/Hypotheses:** Feature Investigations, four hypothesis modes,
  versioning, composite hypotheses, Test Plans.
- **Execution:** Policy snapshots, one-use capabilities, approvals, scheduler,
  session contexts, mock runtimes, operation lifecycle events.
- **Evidence:** hashed local artifacts, access auditing, path/permission
  controls, cross-Engagement checks.
- **Verification/Critic:** deterministic local verification and adversarial
  review records.
- **Learning/Reporting:** Target Memory, Lessons Learned, report outcome
  categorization, draft-only reporting.
- **Researcher interface:** CLI summary, inspection, approvals, reports,
  search, relationships, recovery, and checkpoints.

Everything runs locally. No live HTTP, Browser, socket, crawler, or external
target execution exists.

## 2. Current Researcher Capabilities

### Engagement and program management

A researcher can:

- Create a draft Engagement with explicit exact-origin scope and provenance.
- Activate it with an engagement-bound confirmation.
- Pause, resume, await researcher direction, or complete it.
- Enable/disable a global kill switch with explicit confirmation.
- Record local Program/ROE data and approve the Program record.
- Inspect the current policy snapshot and validation status.

### Recon and application understanding

A researcher can:

- Run Quick, Standard, or Deep mock Recon against deterministic local fixtures.
- Register in-scope and out-of-scope Assets separately from testing eligibility.
- Build an Application Map and discover features/endpoints.
- Inspect coverage and out-of-scope origins.
- Rank in-scope eligible assets with an explainable score and reasons.
- Review Evidence-backed discovery Leads.
- Traverse stored asset→application and application→feature relationships.
- Search features, hypotheses, findings, Leads, and knowledge items.

### Hunting and hypotheses

A researcher can:

- Open a persistent Feature Investigation from a discovered Feature.
- Generate Logic-, Evidence-, Pattern-, and Relationship-driven hypotheses.
- Generate cross-feature composite hypotheses.
- Inspect hypothesis versions and evidence references.
- Record feature-review outcomes.
- Reopen a disproven hypothesis only with new Evidence.
- Create Test Plans, including composite plans spanning multiple feature
  Evidence records.
- Create and complete Test Attempts with explicit result classifications.

### Execution and approvals

A researcher can:

- Submit structured mock operations bound to an Engagement and optionally a
  mock account session.
- Receive policy outcomes (`ALLOW`, `REQUIRE_APPROVAL`, `DENY`) based on a
  frozen policy snapshot.
- Approve or reject held operations with a local approver identity.
- Have approved operations consumed once, bound to the operation fingerprint
  and policy version.
- Rely on one-use capabilities bound to policy snapshot and stop generation.
- Run scheduled mock queues with total and per-origin limits.
- Inspect operation lifecycle history and audit events.
- Mark interrupted `STARTED` operations `RECOVERY_REQUIRED` without replay.

### Evidence and analysis

A researcher can:

- Retain local Raw Evidence with SHA-256 verification.
- Inspect Evidence metadata without exposing raw content through ordinary
  operation views.
- Record Evidence access attempts and integrity failures.
- Run deterministic sensitive-data pattern observation over captured Evidence,
  producing redacted Leads without copying raw secret values.
- Search and traverse relationship records.

### Verification, reporting, and learning

A researcher can:

- Record independent local verification outcomes from Evidence-backed checks.
- Record Critic objections, including material objections that block drafting.
- Inspect a report-readiness checklist.
- Generate a complete draft report only when the finding is qualified,
  verified, Evidence-backed, and not materially objected to.
- Record report outcomes and deterministic triage categories.
- Persist Target Memory and Lessons Learned with provenance.
- Create and inspect local checkpoints that explicitly prohibit replay.
- View a dashboard summary and issue basic local commands.

## 3. End-to-End Workflows

### Fully working: complete mock research pipeline

`full-demo` demonstrates:

1. Create and activate a synthetic Engagement with exact-origin scope.
2. Record and approve a local mock Program.
3. Run Recon and create Assets, Applications, Features, Leads, and coverage.
4. Open Feature Investigations and generate four hypothesis modes.
5. Create Test Plans and Test Attempts.
6. Execute deterministic baseline and alternate-account mock operations through
   the Policy Gateway, capability authority, and mock runtime.
7. Capture Raw Evidence and operation lifecycle history.
8. Verify the simulated boundary difference, record Critic review, qualify the
   finding, and create a report-readiness-checked draft.
9. Record Learned Target Memory and enter `AWAITING_RESEARCHER`.

The pipeline is fully local and deterministic. It is demonstrated by
`test_full_mock_pipeline_reaches_report_and_awaits_researcher` and
`test_cli_full_demo_runs_complete_mock_pipeline`.

### Working: approval workflow

State-changing requests are held. A local approval record includes a
fingerprint and policy version; approval requires an approver identity;
execution consumes it once. Reuse and stale approvals are rejected.

### Working: investigation inspection and recovery

The CLI can inspect search results, relationships, checkpoints, operation
history, audit events, reports, pending approvals, and recovery markings.

### Partial: adaptive investigation

An advisor can recommend next actions (start investigation, generate
hypotheses, create a plan, execute a plan, follow up on inconclusive attempts),
but it is deterministic dependency analysis—not autonomous model reasoning.

### Partial: independent review

Feature Review reconstructs from Evidence deterministically. Verification and
Critic accept deterministic criteria/records. They are not independent model
Agents.

## 4. Intelligence and Reasoning Capabilities

- **Feature understanding:** persisted mock feature models with roles,
  boundaries, assumptions, and endpoints.
- **Hybrid Hunting:** Feature/behavior-driven and vulnerability-class
  scaffolding are represented; actual investigation is deterministic fixture
  logic.
- **Hypothesis generation:** four approved modes are implemented as
  deterministic templates plus evidence linkage.
- **Cross-feature/composite hypotheses:** relationship-driven claims are
  generated from shared applications; composite Test Plans use all linked
  feature Evidence.
- **Adaptive investigation:** deterministic next-action recommendations exist;
  no autonomous model loop.
- **Independent Feature Review:** deterministic Evidence reconstruction and
  checkpoint outcome; not model reasoning.
- **Verification/Critic:** real persisted records and gating behavior, but the
  judgments are supplied by deterministic local checks/callers.
- **Learning:** four-layer persistence and provenance; retrieval is basic
  structured search, not semantic retrieval.

No component currently makes independent LLM-based security judgments.

## 5. Execution and Security Capabilities

Implemented:

- Independent deterministic Policy Engine.
- Immutable policy snapshots created at activation and bound into decisions.
- Mandatory application-level Gateway path for the Engine.
- One-use runtime capabilities bound to operation fingerprint, policy version,
  policy snapshot, and stop generation.
- Operation-bound approvals with expiry, approver identity, and one-use
  consumption.
- Account/session ownership and authentication checks for session-bound
  operations.
- Agent-role capability profiles constrain operation methods when a role is
  declared; they do not grant authorization.
- Write-ahead `PREPARED → STARTED → final` operation lifecycle.
- Total-queue and per-origin scheduler limits.
- Kill switch and Engagement stop checks before each scheduled operation.
- Evidence hashes, access logs, path containment, symlink rejection, and POSIX
  permission checks.
- Mock HTTP, Browser, Tool, Script, and access-control runtimes.

Not implemented:

- OS-level process/network isolation.
- A separate Execution Authority/Egress Broker.
- Structural prevention of arbitrary Python runtime calls.
- Authenticated researcher/approver identity.
- In-flight operation cancellation.
- Production rate limiting, full concurrency isolation, and reliable
  checkpoint restoration.

The current controls are **application-level enforcement**. They are not an
OS sandbox and do not establish live-network safety.

## 6. Reporting and Learning Capabilities

Zetsu can currently:

- Produce draft reports only for qualified, verified, Evidence-backed findings.
- Include business impact, summary, reproduction sequence, PoC Evidence
  references, verification rationale, and limitations.
- Use first-person, researcher-oriented prose and explicitly label mock-only
  demonstrations.
- Block drafting on failed readiness checks or material Critic objections.
- Record triage outcomes and classify triager messages into duplicate,
  insufficient PoC, reproducibility, impact, scope, severity, and related
  categories.
- Store Target Memory and Lessons Learned with provenance and applicability.

It cannot yet submit reports, ingest public reference reports, build a Report
Intelligence Library, or authenticate a submission workflow.

## 7. Current Limitations

- No live HTTP, Browser, Tool, or Script execution.
- No real target crawling, scanning, or network access.
- Exact-origin scope only; wildcard, IP/CIDR, DNS, redirects, and program-page
  parsing are absent.
- Deterministic mock reasoning only; no independent model-driven Agent.
- Verification/Critic criteria are not independently reasoned.
- Dashboard is CLI/local-service only; no browser UI or authentication.
- Evidence is plaintext in local owner-only storage; no encryption/key
  management.
- SQLite immutability is logical, not tamper-proof.
- No full checkpoint restore, replay-safe recovery, or in-flight cancellation.
- No production rate-limit windows or concurrency isolation.
- No OS-level egress enforcement.

## 8. Mock-Only Boundaries

The current system demonstrates:

- The complete local workflow and state transitions.
- Policy, capability, approval, stop-condition, Evidence, and audit logic.
- Deterministic simulated findings and reports.

It cannot establish:

- Real target behavior, live authentication, DNS, redirects, browser
  subresources, or network topology.
- Resistance to a same-process attacker or a malicious runtime.
- OS-level egress isolation.
- Any real-world reporting or target-data handling claim.

No real-target testing or live network activity is performed.

## 9. Architecture Coverage Matrix

| Approved requirement | Researcher capability | Implemented components | Status | Test evidence | Remaining limitation |
|---|---|---|---|---|---|
| D01/STF01 one active Engagement | Manage one active research engagement | `store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | activation/concurrency tests | Direct DB writer can bypass |
| EA03/EA04 policy/onboarding | Record Program/ROE, activate reviewed scope | `research_store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | onboarding/recon tests | No external program parser |
| EA05 Gateway | Route mock execution through policy | `policy.py`, `execution.py` | PARTIALLY_IMPLEMENTED | execution tests | Application-level only |
| EA07 sensitive data | Observe redacted sensitive patterns | `sensitive_data.py` | PARTIALLY_IMPLEMENTED | sensitive-data test | Pattern-only; no flow engine |
| EE01–EE13 execution | Capabilities, approvals, limits, Evidence | `execution.py`, `authority.py`, `scheduler.py`, `checkpoint.py` | PARTIALLY_IMPLEMENTED | execution/scheduler/approval tests | No OS isolation/in-flight cancel |
| EE03 Agent capabilities | Constrain methods by declared role | `capabilities.py`, `policy.py` | PARTIALLY_IMPLEMENTED | agent-role capability test | No runtime Agent; policy remains authoritative |
| EE09 sessions | Bind mock operations to identities | `research_store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | session test | No credential vault |
| HE01–HE05 Hunting | Feature Investigations and review | `hunting.py`, `feature_review.py` | PARTIALLY_IMPLEMENTED | feature-review tests | Deterministic reviewer |
| SHE01–SHE09 hypotheses | Generate/version/composite hypotheses and plans | `hunting.py`, `research_store.py` | PARTIALLY_IMPLEMENTED | hypothesis/composite tests | Template-based generation |
| VE01–VE06 verification | Record Evidence-backed verification | `verification.py` | PARTIALLY_IMPLEMENTED | pipeline test | Caller-supplied criteria |
| CE01–CE04 Critic | Record objections and block drafts | `verification.py` | PARTIALLY_IMPLEMENTED | pipeline test | No independent model |
| OR01–OR07 orchestration | Run full mock pipeline | `orchestrator.py` | PARTIALLY_IMPLEMENTED | pipeline tests | Serial, limited event coordination |
| LS01–LS06 learning | Persist Target Memory/Lessons | `learning.py` | PARTIALLY_IMPLEMENTED | outcome test | Basic retrieval |
| ROI01–ROI07 outcomes | Track/categorize report outcomes | `learning.py` | PARTIALLY_IMPLEMENTED | outcome test | Keyword categorization only |
| RWA01–RWA08 reports | Draft verified mock reports | `reporting.py` | PARTIALLY_IMPLEMENTED | readiness/pipeline tests | No reference library/submission |
| DA01–DA06 data | Persist entities, audit, relationships, search | `research_schema.py`, `research_store.py` | PARTIALLY_IMPLEMENTED | relationship/search tests | No semantic graph/search |
| RR01–RR06 reliability | Operation history, recovery, checkpoints | `recovery.py`, `checkpoint.py` | PARTIALLY_IMPLEMENTED | recovery/checkpoint tests | No replay/restore |
| AM01–AM05 models | Registry/task records | `agents.py` | PARTIALLY_IMPLEMENTED | agent test | No model calls |
| UI01–UI06 interface | CLI dashboard/approval/search | `dashboard.py`, `cli.py` | PARTIALLY_IMPLEMENTED | CLI tests | No browser UI/auth |
| Live execution | None | None | BLOCKED | No live tests | Requires future isolation review |
