# Current Zetsu Capabilities

This document describes what the repository could do at the Phase 5 milestone, from a
security researcher's perspective. Implementation claims are grounded in
`src/research_core/`, the CLI, SQLite records, and the test suite.

> **Status framing has moved.** This document is a Phase 5 snapshot and is kept for the
> subsystem detail it records. It is no longer the status authority, and its opening
> claim that the system is "mock-only" is now false: every approved vulnerability
> subclass has a class-specific verifier and none is decided by a fixture.
>
> For current status read, in this order:
>
> 1. `README.md` — what the system does and its honest limits.
> 2. `docs/architecture/architecture-requirement-registry.json` — generated status of
>    all 353 requirements, with implementation, availability and inventory kept separate.
> 3. `docs/reports/session_2026-12-10_work_log.md` — what changed most recently and why.
>
> **Scope note:** sections 1–8 describe the system as it stood at the Phase 5 milestone.
> The matrix in section 9 was reconciled against the phases that followed; where any part
> of this document disagrees with the registry, the registry is authoritative.

## 1. System Overview

Zetsu is a local, evidence-driven Web Bug Bounty research system. The current
implementation provides an operational **mock-only research loop**: it manages
an authorized Engagement, maps deterministic fixture applications, builds
persistent Feature Investigations, generates structured hypotheses, plans
tests, executes them through policy and capability controls using mock
runtimes, preserves Evidence, records deterministic Verification and Critic
records, drafts a report for qualified findings, and records learning and
report outcomes.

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
- View dimensional coverage counts and explicit remaining gaps.
- Export a static local HTML dashboard summary without running a server.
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
- Verify ordered composite chains against Evidence for every step.
- Record Critic objections, including material objections that block drafting.
- Inspect a report-readiness checklist.
- Generate a complete draft report only when the finding is qualified,
  verified, Evidence-backed, and not materially objected to.
- Record report outcomes and deterministic triage categories.
- Retrieve Engagement-scoped knowledge plus global Pattern Knowledge without
  mixing other target-specific facts.
- Version knowledge, roll them back, and record unresolved contradictions.
- Queue Agent tasks with explicit dependencies and inspect ready work.
- Analyze recurring report-outcome categories across local mock outcomes.
- Track guarded report lifecycle history from draft through triage outcomes.
- Persist Target Memory and Lessons Learned with provenance.
- Create and inspect local checkpoints that explicitly prohibit replay.
- Use metadata-only checkpoint restore validation to identify operations needing
  review without replaying them.
- Suppress duplicate mock effects with idempotency keys and cancel prepared
  operations before dispatch.
- Execute registered local Agent tasks with dependency and role checks.
- Capture deterministic mock Browser traffic and link it to Raw Evidence.
- Retrieve knowledge through local TF-IDF semantic ranking.
- Evaluate coverage-based Recon readiness and see it on the static dashboard.
- Export an Evidence manifest containing hashes and metadata only.
- Propose target knowledge for global Pattern review; only approved proposals
  create reusable global knowledge.
- Encrypt Evidence at rest with AES-256-GCM and a local owner-only key file.
- Reject direct runtime invocation unless an authority dispatch grant is active.
- Execute allowlisted mock operations in a separate, resource-limited local
  process with a scrubbed environment and best-effort network-namespace denial.
- Enforce time-windowed scheduler limits and serialize scheduler runs.
- Capture deterministic mock WebSocket/SSE stream events alongside traffic.
- Dispatch structured events through durable consumer offsets.
- Run local deterministic model adapters through a provider-agnostic gateway
  with context allowlisting, fallback, and token/cost telemetry.
- Record independent-review provenance for verification and critic stages.
- Search a local Report Intelligence Library and include matching reference
  research in report drafts.
- Use exact-origin, wildcard-subdomain, exclusion, and CIDR scope rules with
  exclusion-first evaluation and policy-snapshot persistence.
- Require a registered principal with `EVIDENCE_READ` and Engagement access for
  protected Evidence reads, recording denied attempts.
- Record independent-review provenance for Feature Review as well as
  verification and critic stages.
- Parse captured mock traffic deterministically and catalog normalized endpoint
  templates without discarding the original records.
- Deny operations that omit program-mandated request headers from an approved
  Program ROE.
- Mediate every mock dispatch through an independent Egress Broker that re-checks
  scope and reserved mock destinations and records permits/denials.
- Run dependency-aware task workflows and bounded-parallel Agent batches.
- Crawl local fixtures within page/depth bounds and per-account sessions, catalog
  forms without submitting them, and record out-of-scope requests as denials.
- Plan Recon with per-asset overrides, derived depth, freshness, budgets,
  nonstandard-port policy, SPA routes, and derived wordlists.
- Generate mock discovery candidates and static resolution records that never
  transfer authorization; keep takeover indicators intelligence-only.
- Generate synthetic form-data plans without submission and run batched tiered
  traffic analysis with no per-record model calls.
- Authenticate approval decisions with signed local approver identities and bind
  them to a role and Engagement.
- Create, authenticate, rotate, and disable synthetic test accounts with PBKDF2
  credential hashes.
- Run methodology/blind-spot research agents, apply outcome-driven methodology
  feedback, and budget model context by usefulness.
- Plan Evidence retention, mark records eligible, and enforce deletion only after
  explicit confirmation; export hash-only manifests.
- Rotate Evidence encryption keys with atomic per-artifact re-encryption and
  create passphrase-encrypted backups with integrity-verified restore.
- Acquire durable SQLite leases for event consumers and Agent tasks, preventing
  concurrent cross-process duplicate processing; leases expire for recovery.
- Enforce persistent time-window rate limits that survive scheduler restarts.
- Create versioned, SHA-256-integrity-checked checkpoints containing task,
  investigation, and hypothesis review plans.
- Require a separate local Unix-socket broker process to authorize every
  ExecutionEngine dispatch (HTTP, Browser, Tool, Script, access-control); it
  returns Ed25519-signed, operation-bound, one-time permits without exposing its
  private key. Broker outage fails closed. No network listener is opened.
- Run `full-demo` through dependency-linked Recon and finalize tasks plus
  independently scheduled per-Feature stages: investigate, hypothesize, plan,
  attempt, execute, verify, review, critic, qualify, report, and learn.
- Enforce `no_new_privs`, zero effective capabilities, a seccomp filter denying
  socket creation, closed inherited descriptors, a temporary cwd, scrubbed
  environment, `umask 077`, and resource limits in the mock worker. Network
  namespaces remain unavailable (`EPERM`) and are reported false.
- Restore checkpoint task dependencies, consumer offsets without rollback,
  recovery epochs that block stale in-flight commits, and Evidence availability
  verification. Checkpoints are read from a consistent SQLite snapshot.
- Retry only classified transient task failures with durable attempt history,
  bounded budgets, and optional backoff; refuse permanent, policy, unknown-effect,
  and recovery-required cases.
- Reuse one supervised local Broker process across dispatches and database paths,
  with per-request authentication and automatic restart on process death.
- Fail closed when required seccomp restrictions are unavailable; x86_64
  restrictions are tested with a real denied socket syscall.
- Acquire event/task leases across genuinely independent OS processes and test
  process crashes, lease expiry, and exclusive task claiming.
- Restore safe checkpoint state transactionally into investigations, hypothesis
  state, and non-completed task states from a fresh process, without replaying
  effects or regressing completed tasks.
- Export a detailed local HTML/JSON researcher view covering applications,
  investigations, hypotheses, Agent tasks, findings, reports, Evidence metadata,
  approvals, readiness, and events without raw Evidence.
- Inspect persisted hypothesis quality, priority ranking, information gain,
  expected secure behavior, preconditions, and deduplication groups.
- Use expanded synthetic fixtures covering search/pagination, checkout workflow,
  GraphQL profile/API, notifications, and bulk export.
- Generate Test Plans with baseline-first instructions, expected secure behavior,
  preconditions, success/failure criteria, and independent-verification
  requirements.
- Ingest supplied local report references, reject duplicates, assess report
  completeness, and escape untrusted reference text before report insertion.
- View protected Evidence through principal-authorized, redacted, paginated
  windows with HTML-safe rendering; export redacted Evidence only with explicit
  export permission and audit.
- Receive explainable local learning recommendations with matched terms,
  provenance, confidence, target/global scope, and outcome-derived advice.
- Generate contextual vulnerability-class-driven hypotheses from feature
  endpoint function classes, with expected secure behavior and quality metadata.
- Split broad hypotheses into independently testable children, merge related
  hypotheses with preserved provenance, revise claims with version history, and
  inspect durable lineage relationships.
- Perform deep verification that independently parses baseline and alternate
  Evidence, checks account separation, status, boundary behavior, owner mismatch,
  and fixture determinism before confirming a finding.
- Raise structured Critic objections with category, claim, reason, Evidence,
  recommended resolution, and OPEN/RESOLVED history. Open objections block report
  readiness; resolution is audited and a fresh no-objection review restores
  readiness.
- Run adaptive reassessment as a control-plane task: propose plan/revision/
  continuation/contradiction/recon actions with durable deduplicated action
  records, and allocate exploration using priority, novelty, coverage-gap, and
  starvation-prevention factors with explanations.
- Record ACCEPTED/REJECTED knowledge feedback, keep durable feedback history,
  calibrate recommendation confidence, and expose freshness in explanations.
- Feature Review independently reconstructs requirements for assumptions,
  endpoints, endpoint models, function classes, and role/account context; missing
  role context yields REQUIRES_FURTHER_INVESTIGATION with explicit checks.
- Safely apply only adaptive `PLAN_TEST` proposals automatically; revision,
  reopening, contradiction, and continuation proposals require review.
- Inspect an approval center with pending/history context, Engagement binding,
  signed approver decisions, and immutable decision context.
- Revise report drafts with durable version history and revision reasons; submitted
  reports cannot be revised.
- Apply or reject evidence-triggered hypothesis revision actions through a
  researcher-authenticated intervention service; reject invalid roles and
  foreign-Engagement tokens; reopen disproven hypotheses only with new Evidence;
  resolve Critic objections and record learning feedback under the same identity
  gate.
- See pending approvals, open Critic objections, proposed adaptive actions,
  learning feedback, and failed/blocked/running tasks in the local HTML/JSON
  dashboard, with commands `approvals`, `objections`, `adaptive`, `feedback`, and
  `recovery`.
- View redacted Evidence from the CLI (`evidence view`) and export a redacted
  Evidence package (`evidence export`); cross-Engagement Evidence IDs are
  rejected, exports are `0600`, and raw Evidence is not exposed.
- Start, execute, resume, and close durable researcher command sessions with
  signed identity/Engagement binding, dedup-key duplicate suppression, persisted
  command context, and interrupted-command marking without blind replay. CLI
  `session` commands use a token file.
- Feature Review independently compares persisted model endpoints/assumptions to
  reconstructed Evidence, flagging contradictions and uncovered assumptions.
- Report revision history is visible through dashboard metadata and the CLI
  (`reports revisions <report_id>`).
- Local report profiles (`default`, `concise`, `detailed`) validate required
  sections before drafting and are persisted on the report.
- Authenticated intervention actions are available through CLI `intervention`
  (`list`, `revise`, `reject`, `reopen`, `resolve-objection`, `feedback`).
- Evidence-gated hypothesis revision/split/merge validates new, Engagement-owned,
  integrity-verified, fresh Evidence, blocks when a supported attempt exists,
  requires signed researcher identity, suppresses duplicate operation receipts,
  and audits applied operations.
- Adaptive reassessment proposes revision when an inconclusive attempt has
  unreferenced Evidence; proposals can expire, be rejected, or remain pending.
- Interactive `console` runs authenticated researcher commands over a durable
  session (`status`, `pause`, `resume`, approvals/objections/adaptive/feedback/
  recovery views, history, help, quit).
- Adaptive revision proposals carry machine-readable unreferenced Evidence IDs;
  threshold proposals exist for split/merge candidates, while mutations remain
  researcher-gated.
- CLI `intervention split`/`merge` applies evidence-gated mutations with signed
  researcher identity.
- CLI `reports show`/`profiles` exposes report profile and revision state;
  `knowledge explain`/`feedback` exposes provenance, feedback history, and
  authenticated recommendation feedback.
- Interactive console supports actual `revise`, `split`, `merge`, `approve`,
  `reject-approval`, `resolve`, and `record-feedback` actions through the
  authenticated durable session.
- Loopback-only browser control center (`web serve`) renders an investigation
  tree, investigation/Feature Model pages, hypothesis version history and
  lineage, Evidence metadata mappings, approvals, objections, adaptive actions,
  reports/profiles, learning knowledge, and recovery. Authenticated
  CSRF-protected actions include approve/reject, resolve objection, feedback,
  report revision with profile selection, adaptive revision, evidence-gated
  split/merge, session commands, and durable-session close. Cookies are
  HttpOnly/SameSite=Strict with TTL; logout and close revoke the browser session;
  Host/Origin checks reject non-loopback requests. Raw Evidence is not rendered.
- Browser report review includes readiness checks with explanations, profile
  section validation and missing-section detail, versioned revision history,
  side-by-side section comparison, unified diff, revision rationale, word/line
  change statistics, and a non-persisting revision preflight. Submitted reports
  remain immutable.
- Browser hypothesis and investigation pages expose claim/Evidence mapping,
  version history, Feature Review checks/gaps/history, adaptive proposal
  payloads, expected lineage changes, and linked Critic objections without raw
  Evidence.
- Feature Review now persists versioned reviews with structured checks, gaps,
  and evolution-proposal snapshots; the latest review and full history are
  exposed through the dashboard and browser investigation page.
- Feature Review comparison reports check flips, changed outcome, new/resolved/
  unchanged gaps, and a human-readable trend summary.
- Contextual learning recommendations derive a query from persisted
  investigation/hypothesis/feature/endpoint data, explain the context sources,
  and are available in the browser (`/learning`) and CLI
  (`knowledge recommend`).
- Learning feedback can carry investigation/hypothesis context and query
  provenance; the browser shows projected ACCEPTED/REJECTED calibration impact
  before recording feedback.
- Report comparison includes inline word-level insert/delete highlighting in
  addition to line statistics and unified diff, and preflight comparisons use
  the same inline diff.
- Research lifecycle integrity validation covers Store/Dashboard/Browser/CLI
  counts, report/finding/verification/Critic consistency, Test Plan/Attempt and
  Finding cross-reference integrity, Verification/Critic Evidence ownership,
  report readiness Evidence ownership, and Feature Review record consistency.
- Recon/orchestrator reruns reuse Applications/Features; concurrent Recon
  processes converge on one canonical Asset/Application/Feature/relationship set;
  duplicate report revisions and learning feedback are idempotent; finalize
  retries are idempotent; transient workflow failures can be repaired without
  duplicate findings or reports.
- Verification, Critic, and Verification Chain Evidence must belong to the
  finding Engagement; report readiness independently enforces Evidence ownership.
- Attempt outcomes and hypothesis conclusions remain separate. Structured claim
  scopes persist dimensions, endpoint/method coverage, principal/tenant/resource
  bindings, operation, preconditions, and class-specific conclusion conditions.
  A claim-to-Evidence mapper validates operation provenance, integrity,
  freshness, endpoint, method, principal, tenant, resource, and
  baseline/alternate observations. A separate deterministic conclusion verifier
  records scope and Evidence mapping; `CONFIRMED` additionally requires
  independent finding verification. Invalid, blocked, inconclusive,
  insufficient-evidence, partial-negative, broad-supported, irrelevant-Evidence,
  and mixed multi-attempt cases remain `UNRESOLVED`.
- Concurrent conclusion evaluation is atomic and version-idempotent.
- A dedicated advisory Methodology Research Agent builds contextual,
  source-attributed methodology findings with a provider interface. The current
  provider is an explicit local synthetic fixture with `external_access: false`;
  findings feed hypotheses and Test Plan refinements but never satisfy Evidence,
  approve execution, or establish conclusions.
- Class-specific claim builders cover Broken Access Control, Business Logic, and
  File Handling with explicit dimensions, preconditions, positive/negative
  observations, unresolved cases, and deterministic limitations. Endpoint-specific
  hypothesis generation derives precise claims from observed Feature Model
  endpoints and keeps missing-context claims incomplete.
- Dedicated mock Business Logic and File Handling runtimes produce class-specific
  Evidence through the Execution Engine. The Orchestrator selects the runtime
  from the validated claim scope, rejects unknown runtime keys, and derives
  class findings and verification conditions from the actual Evidence.
- Class-specific Test Plan templates bind class, claim dimensions, endpoints,
  resources, baseline/alternate operations, success/failure criteria, and
  Evidence requirements. Adaptive plan selection prioritizes precise,
  executable, unattempted claims.
- Compound hypotheses can be decomposed into independently scoped children with
  lineage; child conclusions do not automatically conclude the parent.
- RA18 methodology research is trigger- and budget-gated rather than invoked for
  every investigation. RA19 blind-spot and RA20 synthesis remain advisory.
- RA19 blind-spot research records contextual, synthetic-fixture-attributed
  opportunities. RA20 cross-agent synthesis correlates contradictions,
  duplicates, related leads, cross-feature relationships, chains, missing tests,
  and research references while remaining advisory and non-mutating.
- Verification records carry explicit verifier kind, provider, guarantee, and
  hypothesis version; unsupported or stale provenance cannot gate a conclusion.
  Evidence freshness is configurable per Engagement and audited.
- Concurrent attempt completion and finding creation are idempotent for
  identical inputs and reject conflicting replay; multiprocess approval
  consumption remains single-effect.
- Concurrent checkpoint restores are serialized and report missing records and
  Evidence without recreating or claiming them.
- Structured hypothesis-evolution advisor generates split child suggestions and
  merge recommendations with claim scope, preconditions, security assumptions,
  function-class/endpoint basis, claim/Evidence mapping, contradictions,
  Evidence quality and independence, semantic components, confidence, and
  expected lineage changes. Split/merge proposals flow into adaptive actions,
  Feature Review output, and the browser UI; mutation remains
  researcher-authorized.
- Learning explanations expose provenance, scope, freshness, calibrated
  confidence, policy thresholds, and feedback history. Configurable
  freshness/feedback policy thresholds drive recommendation recalibration.
- View a dashboard summary and issue basic local commands.

- Phase 0 knowledge foundation: versioned multidimensional taxonomy
  (`VULNERABILITY_CLASS`, `ATTACK_SURFACE`, `ROOT_CAUSE`, `IMPACT`), API as an
  attack surface, subclass coverage vectors with provenance/history, immutable
  DRAFT Playbooks with content hashes and human approval lifecycle,
  Engagement-scoped overlays, advisory Playbook selection, and
  ResearchNeed/ResearchProposal lifecycles.
- Initial Playbook candidates are DRAFT only and cannot be selected until a
  human APPROVER promotes them. Reference URLs are recorded but no external
  source content was fetched or reviewed.
- Approved Playbooks can supply structured, advisory `playbook_guidance` to
  generated Test Plans with exact version/content-hash provenance. Guidance
  never authorizes execution or replaces Policy, Execution, or Evidence checks.
- Coverage tested states are Evidence-backed: `MOCK_TESTED` and
  `INTEGRATION_TESTED` require independent conclusion verification and
  integrity-checked Evidence. Coverage Evidence links are Engagement-scoped.
- Conflicting ResearchNeeds require overlapping structured claim scopes.
  Rejected proposals leave needs open, and proposal budgets are enforced.
- Phase 1 stateful Business Logic workflows model carts, orders, inventory,
  coupons, owner/tenant transitions, server-side price authority, coupon reuse,
  inventory reservation/release, stale-version detection, and idempotent
  replay. State-changing operations require real approval and create Evidence.
- Phase 1 File Handling models an inert upload → validation → storage →
  metadata-only processing → retrieval lifecycle. Cross-user/cross-tenant
  retrieval, public/private visibility, download-token expiry/reuse/binding,
  processing job ownership, failure, and retry are tested. No raw file bytes are
  accepted, parsed, executed, or externally retrieved.
- Stateful claims carry explicit subclass IDs and state/file invariants. Coverage
  distinguishes `BL-01`, `BL-03`, `BL-05`, `BL-06`, `SRF-04`, and `SRF-05`;
  unimplemented `SRF-06` and unsupported siblings are not credited.
- Phase 2 adds synthetic authentication and session investigation: login,
  enumeration behavior, account state, password reset/token binding/expiry/reuse,
  MFA partial versus complete authentication, session rotation/fixation, logout,
  expiry, revocation, and concurrent sessions. Credentials and tokens are hashed
  and redacted from ordinary views.
- Phase 2 adds REST and GraphQL as attack surfaces with shared identity, role,
  tenant, ownership, file, and workflow services. Supported examples include REST
  BOLA/BFLA and GraphQL object/function/property authorization, nested paths,
  depth/complexity limits, batching observations, and introspection.
- Phase 2 adds context-aware sensitive-data observations over captured Evidence:
  category/hash, source/destination context, object-owner mismatch, and
  conservative OBSERVED_VALUE / OBSERVED_FLOW / OBSERVED_EXPOSURE statuses.
- REST/GraphQL read-only claims are generated and executed by the Orchestrator.
  Authentication and other state-changing API operations require explicit
  approval and are not auto-executed.
- Phase 3 adds a structured Recon-to-Hunting handoff contract with assets,
  applications, features, endpoint templates, Leads, auth contexts, coverage
  gaps, unknowns, and recommendations.
- Phase 3 adds an explainable research portfolio planner that scores coverage
  gaps, unresolved claims, hypothesis quality, and learning recommendations.
  Bounded campaigns may create plans and execute read-only plans through the
  authorized probe path; state-changing plans remain approval-gated.
- Campaign decisions persist with rationale and status. Chain/contradiction
  opportunities remain advisory and do not create aggregate conclusions.
- Campaign findings use Critic review, qualification, report readiness, and
  verified learning.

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
- **Structured events:** orchestration stages publish typed system events with
  aggregate references and provenance.
- **Agent task runtime:** registered local handlers execute ready tasks with
  role checks, dependency gating, context copies, and failure records.
- **Mock Browser traffic:** deterministic sessions capture page/request/
  response events and Evidence without a browser process or socket. Deep Recon
  runs this capture automatically for in-scope fixture applications.
- **Semantic retrieval:** TF-IDF ranking over Engagement-scoped and global
  knowledge, preserving target isolation.
- **Learning:** four-layer persistence and provenance; retrieval is basic
  structured search, not semantic retrieval.

### Reasoning distinctions

| Mechanism | What it actually does | Status |
|---|---|---|
| Deterministic policy/capability/approval logic | Evaluates scope, snapshots, sessions, roles, approvals, and stop state | IMPLEMENTED / TESTED |
| Deterministic Evidence reconstruction | `FeatureReviewer` reads feature Evidence and reconstructs assumptions/endpoints before recording a checkpoint | IMPLEMENTED / TESTED |
| Deterministic Verification/Critic records | Persists outcomes and gating based on explicit caller-supplied criteria; does not reason independently | PARTIALLY_IMPLEMENTED |
| Independent Agent/model reasoning | A separate model-driven reviewer, verifier, or critic that forms its own conclusions | DESIGNED_NOT_IMPLEMENTED |
| Semantic knowledge retrieval | Embedding/context-aware retrieval across memory layers | DESIGNED_NOT_IMPLEMENTED |

No component currently makes independent LLM-based security judgments.
Deterministic reconstruction is independent of the Hunting model in the sense
that it re-reads Evidence, but it is not independent Agent reasoning.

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
- Static local HTML dashboard export (no server/socket) with mock-only banner
  and no Raw Evidence contents.

### Application-level vs OS-level enforcement

| Layer | Current implementation | What it establishes |
|---|---|---|
| Application policy | Deterministic Policy Engine, snapshots, sessions, role profiles | Application-level authorization decisions for the current process |
| Capability/approval | One-use capability, approval consumption, stop generation | Binding of a decision to a mock dispatch inside the application |
| Runtime | Mock runtimes only; no network client | Deterministic external-behavior simulation |
| OS isolation | Not implemented | Nothing about process/socket/egress confinement |
| Live network | Blocked | No live-target security property |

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
- Exact-origin, wildcard, and IP/CIDR scope rules exist; DNS resolution,
  redirects, transport differentials, and full program-page parsing remain open.
- Deterministic mock reasoning only; no independent model-driven Agent.
- Verification/Critic criteria are not independently reasoned.
- Class coverage is subclass-level for 32 fixtures, 15 shared-runtime
  subclasses, and 2 observation-only subclasses; 4 subclasses are declared not
  mock-representable with reasons (DOM XSS, client-side data flow, clickjacking,
  HTTP request smuggling).
- The shared tool/MCP catalog authorizes and audits every call, but its external
  MCP tool has no executor; external MCP execution is not available.
- External black-box/authenticated/source-assisted intelligence (D06) is
  unavailable; the external-research adapter refuses rather than fabricating a
  result.
- Local loopback browser control center, CLI, durable sessions, and CSRF exist;
  notifications, external SSO, and multi-user deployment remain open.
- Evidence is AES-256-GCM encrypted at rest with key rotation, encrypted
  backup/restore, access audit, and missing-payload recovery; external key
  custody remains open.
- SQLite immutability is logical, not tamper-proof.
- Campaign/checkpoint recovery, bounded multi-round resume, and pre-dispatch/
  pre-runtime cancellation exist; mid-effect live cancellation and continuous
  cross-process scheduling remain partial.
- Scheduler rate windows exist; live-network concurrency isolation remains open.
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

This matrix expands the high-level groups into individual decision IDs where
the implementation has meaningful, testable behavior. Recon workflow IDs
`RW01–RW59` remain tracked individually in
`docs/architecture/architecture-traceability.md` to avoid duplicating the full
register here. A row never implies more than its evidence supports.

### Core v0.7 decisions

| ID | Requirement | Status | Implementation / evidence |
|---|---|---|---|
| D01 | Web Bug Bounty focus | PARTIALLY_IMPLEMENTED | Mock web/API fixtures; `mock_targets.py`, `class_mock.py` (32 subclass fixtures), `class_coverage.py` sweep |
| D02 | L3 investigation autonomy | PARTIALLY_IMPLEMENTED | Bounded autonomous campaign rounds via `campaign.py`, `campaign_loop.py`; no unbounded Agent runtime |
| D03 | Autonomous + assistant modes | PARTIALLY_IMPLEMENTED | Autonomous campaign first; researcher console second |
| D04 | Code-enforced boundaries | PARTIALLY_IMPLEMENTED | Policy/capability/approval controls; application-level only |
| D05 | Hybrid intelligence | PARTIALLY_IMPLEMENTED | Feature + evidence + pattern + relationship templates |
| D06 | Black-box/authenticated/source/external sources | BLOCKED_BY_ENVIRONMENT | Deterministic fixtures only; the external-research adapter refuses instead of fabricating a result |
| D07 | Adaptive investigation | PARTIALLY_IMPLEMENTED | `investigation_loop.py` recommendations plus adaptive campaign follow-up actions |
| D08 | Parallel specialist Agents | PARTIALLY_IMPLEMENTED | Durable specialist roster (`specialists.py`), task records, role profiles; no semantic Agents |
| D09 | Dynamic scheduling | PARTIALLY_IMPLEMENTED | Serial scheduler with limits plus explainable prioritization |
| D10 | Provider-agnostic models | PARTIALLY_IMPLEMENTED | `agents.py` registry and a local deterministic model adapter; no external provider |
| D11 | Shared knowledge/Critic | PARTIALLY_IMPLEMENTED | Persisted reviews/knowledge plus deterministic verification; no independent Agent |
| D12 | Memory and Leads | PARTIALLY_IMPLEMENTED | Four-layer records, Lead Intelligence lifecycle, basic retrieval |

### Evidence and policy

| ID | Requirement | Status | Implementation / evidence |
|---|---|---|---|
| EA01 | Full raw Evidence retention | PARTIALLY_IMPLEMENTED | Local artifacts; mock data only |
| EA02 | Immutable Evidence records | PARTIALLY_IMPLEMENTED | Hashes, AES-256-GCM at rest, key file, principal authorization, access audit; no rotation/backup/retention |
| EA03 | Independent Policy Engine | PARTIALLY_IMPLEMENTED | `policy.py`; exact/wildcard/exclusion/CIDR scope; deterministic, application-level |
| EA04 | Program onboarding | PARTIALLY_IMPLEMENTED | Local Program/ROE records; no external parser |
| EA05 | Request Gateway | PARTIALLY_IMPLEMENTED | Engine path; dispatch requires authority grant; in-process, not OS-enforced |
| EA06 | Program-mandated requirements | PARTIALLY_IMPLEMENTED | ROE `required_headers` enforced by `policy.py` |
| EA07 | Sensitive-data analysis | PARTIALLY_IMPLEMENTED | `sensitive_data.py` pattern observation; no flow engine |

### Recon, assets, and hunting

| ID | Requirement | Status | Implementation / evidence |
|---|---|---|---|
| RA05 | Asset prioritization | PARTIALLY_IMPLEMENTED | `prioritization.py`; explainable heuristic |
| RA09–RA12 | Program rules, identity, test accounts | PARTIALLY_IMPLEMENTED | Program records, researcher identities/aliases, synthetic mailbox, test-account lifecycle; the IMAP adapter remains disabled and fails closed |
| RA13–RA16 | Approvals, test accounts, limits | PARTIALLY_IMPLEMENTED | Approval/limits implemented; no authenticated identity |
| RA17–RA22 | Agent roster and synthesis | PARTIALLY_IMPLEMENTED | Ten-role specialist roster with durable assignments and advisory work products, cross-agent synthesis, advisory-only execution boundary; no semantic Agents |
| RA23–RA30 | Plans, Leads, verification, critic | PARTIALLY_IMPLEMENTED | Persisted plans/Leads/reviews; Lead lifecycle with reopening; deterministic |
| RA31 | Evidence/sensitive data controls | PARTIALLY_IMPLEMENTED | Permissions/hashes/access audit/AES-256-GCM at rest; no key rotation or off-host backup |
| RA32 | Chaining | PARTIALLY_IMPLEMENTED | Composite hypotheses; no full chain verifier |
| RA33–RA35 | Scheduler, token effectiveness, recovery | PARTIALLY_IMPLEMENTED | Limits/recovery/checkpoints, Token Optimizer with ON/OFF; no cost model |
| RA36–RA40 | Reporting, POC, readiness, commands | PARTIALLY_IMPLEMENTED | Draft/readiness/commands/report-outcome intelligence; no submission |
| RA41–RA45 | Local-first, private repo, V1 success | PARTIALLY_IMPLEMENTED | Local CLI/Git and local static UI; no live readiness |
| RE01 | Balanced coverage | PARTIALLY_IMPLEMENTED | Mock fixture coverage |
| RE02 | Multi-stage Recon | PARTIALLY_IMPLEMENTED | Deterministic discovery stages |
| RE03 | Broad web discovery | BLOCKED_BY_ENVIRONMENT | No live discovery sources in Mock-Only; recon targets deterministic local fixtures |
| RE04 | Asset history/provenance | PARTIALLY_IMPLEMENTED | Asset timestamps/source references |
| RE05 | Dedicated Recon Engine | PARTIALLY_IMPLEMENTED | `recon.py` under local orchestration |
| RE06 | Depth profiles | PARTIALLY_IMPLEMENTED | Quick limits coverage; Standard/Deep partial |
| RE07 | Browser crawling | PARTIALLY_IMPLEMENTED | `browser.py` + `crawler.py` bounded mock sessions/traversal; no real browser |
| RE08 | Browser traffic capture | PARTIALLY_IMPLEMENTED | Mock page/request/response events and Evidence; no real network capture |
| RE09 | Browser Gateway enforcement | PARTIALLY_IMPLEMENTED | Policy + Egress Broker deny out-of-scope mock traffic; no live browser egress |
| RE10 | Raw traffic Evidence | PARTIALLY_IMPLEMENTED | Mock fixture Evidence only |
| RE11 | Recon workspace | PARTIALLY_IMPLEMENTED | SQLite tables; no full workspace layout |
| RE12 | Incremental handoff | PARTIALLY_IMPLEMENTED | Orchestrator uses Recon records |
| RE13 | Coverage readiness | PARTIALLY_IMPLEMENTED | Basic coverage JSON |
| RE14 | Connected Asset Map/Leads | PARTIALLY_IMPLEMENTED | Relationship graph and Leads |
| HE01 | Hybrid Hunting | PARTIALLY_IMPLEMENTED | Feature/evidence/pattern/relationship templates |
| HE02 | Persistent Feature Investigations | PARTIALLY_IMPLEMENTED | Investigation records/state |
| HE03 | Reassessment/reopening | PARTIALLY_IMPLEMENTED | Evidence-gated reopening method |
| HE04 | Independent Feature Review | PARTIALLY_IMPLEMENTED | `feature_review.py` deterministic reconstruction |
| HE05 | Mandatory Review Checkpoint | PARTIALLY_IMPLEMENTED | Review outcome recorded; no independent Agent |
| SHE01 | Four generation strategies | PARTIALLY_IMPLEMENTED | Deterministic templates |
| SHE02 | Structured/versioned hypotheses | PARTIALLY_IMPLEMENTED | Hypothesis/version tables |
| SHE03 | Validation/prioritization | PARTIALLY_IMPLEMENTED | Test-plan eligibility; basic confidence |
| SHE04 | Hypothesis graph/dedup | PARTIALLY_IMPLEMENTED | Exact-claim dedup; limited graph |
| SHE05 | Lifecycle ≠ conclusion | IMPLEMENTED / TESTED | Separate fields; status tests |
| SHE06 | Test Strategy Planning | PARTIALLY_IMPLEMENTED | Plans/baseline/variations |
| SHE07 | Revision/reopening/lineage | PARTIALLY_IMPLEMENTED | Versioning/reopening; no merge/split UI |
| SHE08 | Composite hypotheses | PARTIALLY_IMPLEMENTED | `generate_composite_hypotheses`, composite plans |
| SHE09 | Learning integration | PARTIALLY_IMPLEMENTED | Knowledge records; no semantic retrieval |

### Execution and verification (v0.8)

| ID | Requirement | Status | Implementation / evidence |
|---|---|---|---|
| EE01 | Centralized execution | PARTIALLY_IMPLEMENTED | `execution.py` requires a dispatch grant; `AdapterBackedRuntime` routes target mock traffic through the adapter boundary |
| EE02 | Specialized runtimes | PARTIALLY_IMPLEMENTED | Mock HTTP/Browser/Tool/Script classes |
| EE03 | Capability-based execution | PARTIALLY_IMPLEMENTED | Role profiles + one-use capability; no OS boundary |
| EE04 | Plan/Attempt/Operation separation | PARTIALLY_IMPLEMENTED | Persisted separate records; no full attempt workflow |
| EE05 | Structured instructions | PARTIALLY_IMPLEMENTED | `OperationIntent`; limited request context |
| EE06 | Baseline-first | PARTIALLY_IMPLEMENTED | Mock baseline/alternate execution |
| EE07 | Execution Scheduler | PARTIALLY_IMPLEMENTED | Serial scheduler/limits |
| EE08 | Concurrency/isolation | PARTIALLY_IMPLEMENTED | Separate-process task claim/lease with exclusive ownership; same-UID, not OS isolation |
| EE09 | Account/session contexts | PARTIALLY_IMPLEMENTED | Session records/validation |
| EE10 | Per-operation policy | PARTIALLY_IMPLEMENTED | Gateway + pre-runtime checks; not atomic at OS effect |
| EE11 | Risk-based approval | PARTIALLY_IMPLEMENTED | Approval records/identity/expiry; no authenticated IdP |
| EE12 | Limits/stop conditions | PARTIALLY_IMPLEMENTED | Queue/per-origin/kill switch; no in-flight cancel |
| EE13 | Mandatory Evidence capture | PARTIALLY_IMPLEMENTED | Mock exchanges/errors/audit; state-store failure limitation |
| EE14 | Result classification | PARTIALLY_IMPLEMENTED | Attempt result enum; not all outcomes exercised |
| EE15 | Retry/recovery | PARTIALLY_IMPLEMENTED | Recovery marking; no replay |
| VE01 | Independent verification | PARTIALLY_IMPLEMENTED | Deterministic Evidence checks |
| VE02 | Reproducibility | PARTIALLY_IMPLEMENTED | Mock baseline/alternate comparison |
| VE03 | Impact validation | PARTIALLY_IMPLEMENTED | Caller/evidence criteria; no independent model |
| VE04 | Alternatives | PARTIALLY_IMPLEMENTED | Explicit flag/rationale |
| VE05 | Chain verification | PARTIALLY_IMPLEMENTED | `verification.py` ChainVerificationService; ordered Evidence checks | No independent model review of chain semantics |
| VE06 | Outcome classification | PARTIALLY_IMPLEMENTED | Persisted outcomes |
| CE01–CE04 | Critic authority/records | PARTIALLY_IMPLEMENTED | Persisted review; no independent Agent |
| OR01–OR07 | Main Orchestrator | PARTIALLY_IMPLEMENTED | Serial mock orchestration, task dependencies, structured events, durable dispatcher offsets, class-coverage control loop | No concurrent consumers |
| LS01–LS06 | Learning system | PARTIALLY_IMPLEMENTED | Four-layer records; versioning/rollback/contradictions; TF-IDF retrieval |
| ROI01–ROI07 | Report outcome intelligence | PARTIALLY_IMPLEMENTED | Outcomes, categories, pattern counts; no broad analytics |
| DA01–DA06 | Unified data | PARTIALLY_IMPLEMENTED | Tables, foreign keys, audit, graph/search; no full graph query |
| RR01–RR06 | Reliability/recovery | PARTIALLY_IMPLEMENTED | Write-ahead/recovery/idempotency/cancellation/serialized scheduler/checkpoint metadata; no replay restore |
| AM01–AM05 | Agent/model management | PARTIALLY_IMPLEMENTED | Registry/task runtime/provider gateway/telemetry/fallback/local deterministic adapter; no external provider |
| UI01–UI06 | Researcher interface | PARTIALLY_IMPLEMENTED | Loopback authenticated console with navigation, overview, engagement management, workflow pages, coverage, governance, operations, and audit; identity-bound durable sessions and CSRF; no multi-user, SSO, or live deployment |
| EL01–EL06 | Engagement lifecycle | PARTIALLY_IMPLEMENTED | State transitions/orchestration; no full event lifecycle |
| STF01–STF03 | Strict target focus | PARTIALLY_IMPLEMENTED | One active Engagement; awaiting state |
| RWA01–RWA08 | Report writing | PARTIALLY_IMPLEMENTED | Draft/readiness/local reference library; no public-report ingestion or submission |
| RWA09 | Detailed design deferred | DEFERRED | No implementation assumption made |
| GI01–GI12 | Global invariants | PARTIALLY_IMPLEMENTED | Applied to implemented paths; not all architecture paths exist |
| Live execution | Production transition | BLOCKED | No live runtime; requires future isolation review |
