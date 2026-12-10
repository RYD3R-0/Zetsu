# Implementation status

> **Superseded as a status authority.** This file records the mock-only implementation
> milestone and is kept for the inventory it captured at that point. Coverage has moved
> well past it: every approved vulnerability subclass now has a class-specific verifier,
> and no class is decided by a fixture. For current status read `README.md`, then
> `docs/architecture/architecture-requirement-registry.json`, then
> `docs/reports/session_2026-12-10_work_log.md`.
>
> Last updated after the mock-only implementation milestone.

## Implemented and tested

### Foundation and security controls

- SQLite persistence, migrations, audit events, and append-only execution
  operation lifecycle events.
- Engagement lifecycle: draft, activation, pause/resume,
  `AWAITING_RESEARCHER`, completion, and global kill switch.
- Single-active-Engagement enforcement with serialized activation/resume and a
  policy fail-closed check for inconsistent stored state.
- Strict exact-origin scope evaluation and fail-closed URL normalization for
  the documented ambiguous cases.
- Evidence storage: SHA-256 verification, canonical Engagement IDs, path
  containment, symlink rejection, POSIX owner-only path checks, and
  same-Engagement Evidence link validation.
- Ordinary URL metadata minimization (origin only) in policy audit and
  operation rows; full URL retained only in local Raw Evidence.
- Immutable policy snapshots created at activation; Policy Engine, Recon, and
  execution capabilities are bound to the snapshot ID/version.
- Approval decisions require a non-empty local approver identity, recorded in
  the approval record and audit event.
- Scheduler enforces total-queue and per-origin operation limits plus stop
  conditions.
- Local checkpoint service records state metadata without permitting replay.
- Feature Review reconstruction from Evidence and cross-feature relationship
  hypotheses.
- Composite Test Plans include endpoint context from all linked feature
  Evidence records.
- Report Outcome Intelligence deterministically categorizes triager messages
  (duplicate, insufficient PoC, reproducibility, impact, scope, severity, and
  related categories) while preserving the original message.
- Agent role capability profiles constrain operation methods for operations that
  declare an Agent role; every operation still requires policy, capability,
  and approval checks.
- Sensitive-data observation over captured Evidence creates redacted Leads
  without copying raw values.
- Adaptive-investigation advisor recommends next dependency-aware mock actions.
- Report-readiness checklist gates draft generation on qualification,
  verification, Critic state, and Evidence availability.
- Explainable Asset prioritization scores in-scope/eligible assets using kind,
  mapped applications, and feature coverage.
- Coverage reporting exposes dimensional counts and visible gaps without
  collapsing coverage into a single percentage.
- Engagement-isolated knowledge retrieval returns target-scoped and global
  Pattern Knowledge without mixing other Engagements.
- Static HTML dashboard export produces a local mock-only researcher view
  without a server or raw Evidence.
- Report lifecycle history records guarded `DRAFT → READY → SUBMITTED → …`
  transitions.
- Dependency-aware Agent task queuing with readiness/completion/blocking.
- Knowledge version history, rollback, and unresolved contradiction records.
- Report Outcome Intelligence pattern analysis across local triage outcomes.
- Ordered composite-chain verification requires Evidence for every chain step
  and records both the chain and a verification outcome.
- Structured system-event publication for orchestration stages.
- Executing local Agent task runtime with role checks, dependencies, handlers,
  context copies, and failed-task records.
- Mock Browser session/traffic capture with page visits, request/response
  events, Evidence linkage, and no sockets or real browser; Deep Recon invokes
  the mock capture workflow.
- Coverage-based Recon readiness evaluation and dashboard exposure.
- Evidence manifest export with hashes and metadata only.
- Researcher-reviewed knowledge generalization into global Pattern Knowledge.
- AES-256-GCM Evidence encryption at rest with an owner-only local key file.
- Authority dispatch grants that reject direct runtime invocation.
- Local process-boundary sandbox with resource limits, scrubbed environment,
  origin/method allowlists, and best-effort network-namespace denial.
- Time-windowed scheduler limits and a serialized scheduler run lock.
- Mock WebSocket/SSE stream capture linked to the browser session Evidence.
- Durable event-dispatcher offsets with failure-stop semantics.
- Provider-agnostic model gateway with a local deterministic adapter, context
  allowlisting, fallback, and token/cost telemetry.
- Independent review provenance events for verification and critic stages.
- Local Report Intelligence Library with deterministic reference ranking and
  draft reference-research sections.
- Scope rules now support wildcard subdomains, explicit exclusions, and CIDR
  networks with exclusion-first evaluation and snapshot persistence.
- Protected Evidence reads require a registered principal role and Engagement
  authorization, with denied-access auditing.
- Feature Review records independent-review provenance through the model gateway.
- Deterministic traffic parsing and endpoint-template normalization preserve the
  original captured records while cataloging derived templates.
- Policy enforces program-mandated request headers from an approved Program ROE.
- Independent local Egress Broker re-checks scope and reserved mock destinations,
  issues single-use permits, and records authorized/denied/dispatched outcomes.
- Dependency-aware task orchestration plus bounded-parallel Agent batches.
- Bounded mock crawler with per-account sessions, breadth-first traversal,
  form discovery without submission, and out-of-scope denial records.
- Recon planner with per-asset overrides, derived depth, page budgets, freshness,
  nonstandard-port policy, SPA routes, discovery groups, and derived wordlists.
- Mock discovery and static resolution that never transfer authorization;
  takeover indicators stay intelligence-only.
- Synthetic non-submitting form-data plans and tiered traffic analysis.
- HMAC-signed local approver identity with role and Engagement binding.
- Synthetic test-account creation, PBKDF2 credential verification, rotation, and
  disable.
- Methodology and blind-spot research agents; outcome-driven methodology
  feedback; usefulness-weighted context budgeting.
- Evidence retention lifecycle metadata and export manifests without raw content.
- TF-IDF knowledge retrieval with Engagement isolation.
- Idempotency-key duplicate suppression and pre-dispatch operation cancellation.
- Metadata-only checkpoint restore validation with no replay.
- Recon depth profiles now affect mock feature coverage (Quick limits each
  application to its first fixture feature).
- Account/session context records bound to Engagement, role, tenant, and auth
  state; execution intents with a session ID are denied if the session is
  foreign or unauthenticated.
- Entity relationship graph persistence with Recon asset→application and
  application→feature relationships.
- Basic structured research search across features, hypotheses, findings,
  leads, and knowledge items.
- Evidence access audit records for successful reads and integrity failures.
- One-use mock execution capabilities bound to operation fingerprint, policy
  version, and stop-state generation, with pre-runtime revalidation.
- Operation-bound approval records with expiry, approval/rejection, fingerprint
  matching, policy-version matching, and single consumption.
- Mock HTTP, Browser, Tool, Script, and access-control runtimes. All are
  deterministic and networkless.

### Research workflow

- Program onboarding and approval records.
- Asset Registry, exact-origin scope classification, and testing eligibility.
- Mock Recon Engine: application map, features, endpoint fixtures, coverage,
  discovery Evidence, and Leads.
- Persistent Feature Investigations and Feature Review outcomes.
- Security Hypothesis Engine: Logic, Evidence, Pattern, and Relationship
  generation modes; versioned hypothesis records; Test Plans.
- Test Attempts with result separation.
- Orchestration from Recon through Hypothesis, Test Plan, mock execution,
  Verification, Critic, finding qualification, draft report, learning record,
  and `AWAITING_RESEARCHER`.
- Verification Engine with Evidence ownership/hash validation and
  `VERIFIED`/`NOT_VERIFIED`/`INCONCLUSIVE` outcomes.
- Critic reviews with material-objection blocking.
- Draft-only Report Writer for qualified, verified findings.
- Learning System records for Target Memory and Lessons Learned.
- Report Outcome Intelligence records outcomes and lessons with provenance.
- Execution Scheduler with queue limits and stop-condition checks.
- Recovery Service marks `STARTED` operations as `RECOVERY_REQUIRED` without
  blind replay.
- Agent/model registry and isolated task records (no model/provider calls).
- Researcher dashboard service, command intake, approval listing, report
  listing, and recovery command.
- CLI `full-demo` runs the complete local mock pipeline.

## Validation

- `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`: **260 tests passed**.
- Python compilation passed.
- Source search found no live HTTP client, socket API, Browser network client,
  or external transport implementation.
- CLI `full-demo` completed through the full mock pipeline with
  `network_request_sent: false`.

Test modules:
- `tests/test_phase0.py`: 11 Phase 0 taxonomy, coverage, Playbook, overlay,
  ResearchNeed/Proposal, and control-center governance tests.
- `tests/test_knowledge_workflow.py`: 5 Phase 0.1 guided-Test-Plan,
  evidence-backed coverage, claim-scope conflict, and proposal-budget tests.
- `tests/test_stateful_phase1.py`: 14 Phase 1 stateful workflow, file lifecycle,
  approval, Evidence, claim-verification, and subclass-coverage tests.
- `tests/test_phase2_web_security.py`: 19 Phase 2 authentication/session, REST,
  GraphQL, sensitive-data, and cross-domain integration tests.
- `tests/test_phase3_campaign.py`: 6 Phase 3 adaptive portfolio, campaign,
  structured handoff, chain-review, and interface tests.
- `tests/test_foundation.py`: policy, lifecycle, Evidence, capability,
  migration, and CLI security behavior.
- `tests/test_mock_pipeline.py`: onboarding, Recon, hypotheses, full pipeline,
  approvals, and stale capability.
- `tests/test_operations.py`: scheduler, recovery, agents/models, dashboard,
  outcomes, mock runtime families, hypothesis reopening, and full CLI demo.
- `tests/test_full_mock_integration.py`: 94 end-to-end, adversarial,
  failure-injection, multiprocessing, hardening, and concurrency tests; all
  confirmed defects retain regression coverage. See
  `docs/testing/full-mock-integration-test-report.md` and
  `docs/security/hardening-report.md`.
- Fix & Harden additions: mandatory broker-signed authorization for every
  ExecutionEngine runtime; SQLite event/task leases; persistent rate windows;
  versioned checkpoint integrity and transactional live restore; AES-GCM key
  rotation; encrypted backup/restore; confirmed retention deletion; explicit
  missing-artifact auditing; spawned-process lease/task/restore tests.
- `full-demo` now executes Recon and every Feature stage through dependency-linked
  tasks and a durable `RECON_COMPLETED` consumer.
- Fix & Harden Iteration 4: consistent SQLite-snapshot checkpoints; task attempt
  history and bounded transient-only retry/repair; supervised persistent broker
  reuse/restart; fail-closed seccomp requirement; x86_64 syscall denial verified
  in a spawned process; stale-worker epoch blocking.
- Recovery protocol and failure-window guarantees are documented in
  `docs/security/recovery-and-repair.md`.
- Post-acceptance expansion: detailed HTML/JSON researcher dashboard; persisted
  hypothesis quality/priority/information-gain/preconditions/dedup metadata;
  event receipts and expanded checkpoint restoration; hardened retry
  classification.
- Capability expansion: broader synthetic fixtures (search, checkout, GraphQL,
  notifications, bulk export); baseline-first Test Plan depth; local report
  reference ingestion, duplicate suppression, completeness scoring, and escaped
  reference rendering.
- Protected Evidence viewer with principal authorization, redaction, pagination,
  HTML-safe rendering, redacted export permission, and access audit.
- Explainable Learning Advisor with target/global scope reasons, matched terms,
  provenance, and outcome advice.
- Vulnerability-class-driven hypothesis candidates derived from endpoint function
  classes, with expected secure behavior and quality records.
- Hypothesis split, justified merge, evidence-backed revision, version history,
  and durable lineage provenance.
- Deep verification of baseline/alternate Evidence: account separation, status,
  boundary behavior, owner mismatch, and deterministic-fixture checks integrated
  into the control-plane verification stage.
- Structured Critic objections with Evidence ownership validation, actionable
  resolution, audit history, and open-objection report blocking.
- Adaptive reassessment task and explainable exploration allocation with
  deduplicated PROPOSED actions and starvation prevention.
- Knowledge feedback history and feedback-calibrated learning recommendations
  with freshness explanations.
- Feature Review expanded checks for assumptions, endpoints, endpoint models,
  function classes, and role/account context, with explicit review rationale.
- Safe adaptive action application (PLAN_TEST only), approval-center context and
  identity-bound decisions, and versioned report revisions with history.
- Researcher-authenticated intervention service for adaptive revision/rejection,
  hypothesis reopening, Critic objection resolution, and learning feedback.
- Dashboard approval/objection/adaptive/feedback/recovery sections and matching
  command intake.
- CLI redacted Evidence viewing and export with Engagement ownership checks.
- Durable identity-bound researcher command sessions with dedup suppression,
  context restoration, interrupted-command marking, and CLI start/execute/resume/
  close support.
- Feature Review model/Evidence contradiction checks and CLI report-revision
  inspection.
- Local report profiles with section validation and CLI authenticated
  intervention actions.
- Evidence-gated hypothesis revision/split/merge and configurable learning
  freshness/feedback policy.
- Evidence-hypothesis mutations now require signed researcher identity, enforce
  Evidence freshness and integrity, suppress duplicate operation receipts, and
  block SUPPORTED attempts.
- Evidence-aware adaptive proposals with payload Evidence IDs, proposal expiry,
  an interactive authenticated researcher console with mutation/approval/objection
  actions, CLI split/merge intervention, and CLI report-profile/knowledge-feedback
  inspection and actions.
- Threshold proposals for evidence-backed split/merge candidates integrated into
  control-plane adaptive reassessment.
- Structured hypothesis-evolution suggestions now evaluate claim scope,
  preconditions, assumptions, function classes, endpoints, Evidence quality and
  independence, contradictions, and expected lineage changes.
- Loopback-only interactive browser control center with investigation tree and
  detail pages, hypothesis version/Evidence/lineage views, proposal inspection,
  authenticated CSRF-protected split/merge and approval actions, report readiness,
  revision comparison and non-persisting preflight, learning explanations,
  session TTL/logout/close, and Host/Origin validation.
- Versioned Feature Review records persist structured checks, gaps, and
  evolution-proposal snapshots and are exposed through dashboard/browser views,
  including cross-version check/gap comparison.
- Context-aware learning recommendations derive query context from persisted
  Feature, investigation, hypothesis, endpoint, and finding records.
- Learning feedback records investigation/hypothesis/query context and exposes a
  non-persisting calibration-impact preview.
- Report comparison exposes inline word-level changes in addition to diff
  statistics and unified diff.
- Lifecycle integrity checks cover Store/Dashboard/Browser/CLI consistency and
  Test Plan/Attempt/Finding cross-references.
- Recon/orchestrator reruns are deduplicated; concurrent Recon processes
  converge on canonical surface records; duplicate report revisions and feedback
  are idempotent; finalize/await-researcher retries are idempotent; transient
  workflow repair avoids duplicate artifacts.
- Verification/Critic/Chain Evidence ownership is enforced at record creation
  and report readiness.
- Attempt outcomes remain separate from hypothesis conclusions. Structured
  claim scopes and claim-to-Evidence mapping validate dimensions, operation
  provenance, integrity, endpoint/method/context/resource relevance, and
  baseline/alternate conditions. A recorded deterministic conclusion verifier
  gates conclusions; positive conclusions also require finding verification.
- Concurrent conclusion evaluation is atomic; attempt completion and finding
  creation are idempotent for identical inputs.
- Concurrent checkpoint restore is serialized and reports missing records and
  Evidence without recreating them.
- Methodology Research Agent is contextual, source-attributed, advisory, and
  provider-based. Only a local synthetic provider is enabled; external research
  access remains disabled.
- Class-specific claim builders cover Broken Access Control, Business Logic, and
  File Handling. Endpoint-specific hypotheses bind observed endpoints, methods,
  identities, resources, and preconditions; missing context remains incomplete.
- Business Logic and File Handling have dedicated mock runtimes and class-specific
  Evidence producers. The Orchestrator selects runtimes from validated scope and
  fails closed on unknown runtime keys.
- Class-specific Test Plan templates persist claim coverage and drive adaptive
  plan selection.
- Compound hypotheses decompose into independently scoped children with lineage;
  child conclusions do not imply parent conclusions.
- RA18 is trigger/budget-gated. RA19 blind-spot research and RA20 synthesis are
  contextual, advisory, provenance-preserving, and non-mutating.
- Verification guarantees/provenance and hypothesis versions are persisted;
  stale/forged verification cannot gate a conclusion.
- Engagement-level Evidence freshness policy is persisted and audited.

- Phase 0 taxonomy registry, subclass coverage vectors, Playbook
  schema/version/lifecycle/overlay/selection services, and ResearchNeed/
  ResearchProposal workflows are implemented and tested in the Mock-Only slice.
  Initial Playbooks remain DRAFT; external research remains unavailable.
- API is represented as an attack surface; File Handling is represented as
  attack surfaces with underlying vulnerability classes preserved.
- RA18 now requires concrete ResearchNeeds instead of generic category/endpoint
  heuristics.
- Approved Playbook versions supply structured, advisory `playbook_guidance` to
  generated Test Plans with exact version/content-hash provenance. Guidance
  cannot authorize execution or replace Policy, Execution, or Evidence controls.
- Coverage tested states are Evidence-backed. Manual promotion to `MOCK_TESTED`
  or `INTEGRATION_TESTED` is rejected; verified conclusions update coverage only
  after current-scope/attempt verification and Evidence-integrity checks.
- Coverage Evidence links are Engagement-scoped; global coverage state does not
  expose another Engagement's link metadata.
- Conflicting conclusions create ResearchNeeds only when structured claim scopes
  overlap. Rejected proposals leave needs open, and proposal budgets are bounded.
- Global Playbooks reject Engagement-specific identifier/credential fields;
  overlays require an integrity-valid base version.
- Phase 1 adds an Engagement-scoped synthetic workflow state machine: carts,
  orders, inventory, coupons, owner/tenant transitions, server-side price
  authority, coupon reuse constraints, inventory reservation/release,
  stale-version detection, and idempotent replay.
- File Handling now models an inert descriptor lifecycle from upload validation
  through storage, metadata-only processing, processing jobs/retries, and
  retrieval. No file content is accepted, parsed, executed, or externally sent.
- State-changing workflow/file operations remain approval-gated and use the
  existing policy, capability, Egress Broker, execution, and Evidence path.
- Stateful Claim Scopes carry explicit subclass IDs and state/file invariants;
  coverage rejects wrong-family or unimplemented subclasses and keeps siblings
  distinct. `SRF-06`, SSRF, XXE, deserialization, injection, and unrelated
  classes remain unclaimed.
- Dashboard, browser control center, and CLI expose workflow/file/processing
  state without exposing raw file content.
- Phase 2 adds synthetic authentication and session state with hashed
  credentials/MFA codes, reset tokens, session rotation/expiry/logout/revocation,
  and MFA partial-authentication behavior.
- REST and GraphQL are implemented as attack surfaces with shared synthetic
  identity, role, tenant, object, file, and workflow authorization. Exact
  subclass claims cover authentication, REST BOLA/BFLA, GraphQL object/property,
  BL-03/BL-05, and SRF-04 behavior.
- Read-only GraphQL POST queries use explicit `GRAPHQL_QUERY` protocol semantics
  in policy and broker intent reconstruction; arbitrary POST read-only remains
  denied.
- Sensitive-data analysis adds context-aware observations while preserving the
  existing redacted Lead path. Observations never copy raw values into ordinary
  views.
- The Orchestrator generates/executes read-only REST and GraphQL claims;
  authentication and state-changing API operations remain approval-gated.
- Phase 3 adds a structured Recon-to-Hunting handoff with assets, applications,
  features, endpoint templates, Leads, auth contexts, coverage gaps, unknowns,
  and recommendations.
- A persisted research portfolio planner scores coverage/learning/unresolved
  work and creates explainable campaign decisions. A bounded campaign stage
  applies safe plans and executes read-only plans through the authorized probe
  path; state-changing plans require approval.
- Campaign findings use independent verification, Critic, qualification, report
  readiness, and verified learning. Chain/contradiction reviews remain advisory.
- Campaigns, handoffs, campaign decisions, and their provenance are exposed in
  the dashboard/control center and CLI.

## Partially implemented

- **Scope:** exact-origin/path, wildcard-subdomain, exclusion, and CIDR scope are
  implemented. Real DNS, redirect, and transport differential behavior remain open.
- **Recon:** deterministic fixture discovery, planning, bounded mock crawling,
  browser/stream capture, and traffic analysis exist. No live discovery, DNS,
  browser, or external sources.
- **Hunting/Hypotheses:** core lifecycle and four generation modes exist;
  cross-feature composite reasoning and calibrated prioritization are partial.
- **Execution:** capability/approval/stop checks, Egress Broker, and process
  sandbox are application-level; kernel isolation is unavailable. Scheduling is
  serial with time-window limits; in-flight cancellation remains partial.
- **Approval identity:** approval state, consumption, and signed local approver
  tokens are real; external SSO and researcher UI workflow are minimal.
- **Feature Review:** deterministic checkpoint records and local review
  provenance exist; external independent model reasoning is absent.
- **Verification/Critic:** deterministic local decisions plus local review
  provenance exist; external independent model reasoning is absent.
- **Learning:** semantic TF-IDF retrieval, provenance, contradictions, and
  rollback exist; embedding infrastructure and rollback UI are partial.
- **Report writing:** draft generation and local reference research work; public
  report ingestion and the deferred detailed design remain open.
- **Dashboard:** local service, loopback browser control center with durable
  sessions/CSRF, and CLI; notifications and multi-user SSO remain open.
- **Reliability:** write-ahead operation history, checkpoint restoration,
  idempotency keys, bounded campaign resume, and in-flight recovery marking
  exist; mid-effect live cancellation and continuous cross-process scheduling
  remain partial.

## Blocked / deferred

- Live HTTP, Browser, Tool, or Script execution.
- Real target crawling/scanning or external network access.
- OS-level egress isolation and an out-of-process Egress Broker
  design.

These remain outside the current mock-only development phase.

## Known security limitations

- The application-level capability authority is not an OS sandbox.
- Direct Python callers can still invoke a runtime object directly; the current
  live-network risk is zero only because all runtimes are mock-only.
- Policy decisions are bound to the active snapshot and fail closed when it
  changes; live immutable external scope sources remain open.
- Caller-provided `READ_ONLY` is independently derived for GraphQL from the
  parsed operation document; other future protocol semantics must be added the
  same way.
- Raw Evidence is encrypted at rest with AES-256-GCM, versioned key rotation,
  encrypted backup/restore, access audit, and missing-payload recovery; external
  key custody remains open.
- SQLite triggers are logical protections and can be removed by a database
  writer.
- Cross-Engagement Evidence ownership is enforced in application code, not by
  a composite database constraint.

## Phase 5 update

Phase 5 added a canonical requirement registry, GraphQL authority
classification, Recon Handoff consumption by the planner, a durable bounded
campaign loop with recovery controls, synthetic mailbox/account lifecycle,
disabled production adapter contracts for all integration categories, Evidence
payload recovery, class-runtime readiness, provider/specialist readiness, and
expanded researcher controls.

The authoritative implementation status is
`docs/architecture/architecture-requirement-registry.json`. Phase 5 details are
in `docs/architecture/phase5-implementation-report.md`. The current suite is
expected to total 323 tests after Phase 5; the exact final result is recorded in
`docs/testing/phase5-test-report.md`.

The system remains Mock-Only. No live target, DNS, browser, mailbox, provider,
MCP, research, or report-submission operation is enabled.

## Phase 6 update

Phase 6 added adapter-backed target execution, a lease-based durable scheduler
with persistent notifications, cooperative mid-runtime mock cancellation, eight
safe synthetic class fixtures with claim/Evidence/verification/coverage
integration, report traceability, and scheduler/notification UI/CLI controls.

Current limitations remain explicit:

- broad vulnerability-class runtimes outside the eight new fixtures;
- genuine semantic reasoning and external model providers remain blocked;
- live DNS/browser/mailbox/account/report-submission integrations remain
  disabled;
- same-UID process isolation is not an OS principal boundary;
- human semantic registry review remains open.

See `docs/architecture/phase6-implementation-report.md` and
`docs/testing/phase6-test-report.md`.
