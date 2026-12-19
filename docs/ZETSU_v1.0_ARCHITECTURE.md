# Zetsu v1.0 — Consolidated Architecture

> **Current release status note (2026-12-19):** This file consolidates the
> implemented architecture with the preserved v0.7/v0.8 specifications and
> historical decision/ledger snapshots. Some Part I and reference counts describe
> the earlier review snapshot. The current controlled release evidence is:
> **53/53 canonical classes** qualified in loopback labs (42-class live matrix —
> 30 read-only and 12 approval-bound state-changing — plus 11 specialized governed
> workflows), all 53 `ACCEPTED_WITH_RESTRICTIONS`, two unfamiliar-app black-box
> apps (11/11 seeds, 0 false positives), convergence 9/9, and a native OpenCode
> 2.x plugin qualified in a clean profile. See
> `docs/architecture/final-release-certification.md`,
> `docs/architecture/opencode-plugin-qualification.md` and
> `docs/architecture/full-class-qualification-report.md` for current status and
> exact limitations.

**Version:** 1.0  
**Consolidation date:** 2026-12-17  
**Status:** Implemented architecture, preserved specifications, decision records and reference ledgers in one canonical file.

Zetsu v1.0 is a local-first, evidence-first, policy-gated web and API security research
platform for authorized bug-bounty, penetration-testing and security-research work.
This document is the single consolidated architecture reference for Zetsu v1.0. It
combines the current implemented-system architecture with the preserved v0.7/v0.8
specifications, technology decisions, implementation ADRs, researcher decisions,
live-capability safety review and requirement/reference ledgers.

## Document map

- **Part I — Implemented Zetsu v1.0 Architecture**: the actual runtime, engines,
  authority model, live path, data/evidence model, console, validation and operations.
- **Part II — Original v0.7 Architecture Specification**: preserved cumulative baseline.
- **Part III — v0.8 Architecture Addendum**: preserved execution/verification/orchestration
  and intelligence addendum.
- **Part IV — Technology Decisions and Implementation ADRs**: ADR-001..ADR-014.
- **Part V — Researcher Decisions and Live-Capability Safety Review**: DDR register and
  reviewed live safety design/sign-off.
- **Part VI — Reference Ledgers and Analyses**: remaining-work analysis, feature matrix,
  Phase 10 ledger and component inventory.

## Preservation and machine-checked sources

The original files under `docs/architecture/`, `docs/development/` and the
implementation ADR directory remain in the repository because the generated
requirement registry (`docs/architecture/architecture-requirement-registry.json`),
`scripts/architecture_registry.py --check`, `scripts/phase10_audit.py` and the test
suite validate their paths, headings and line anchors. They are preserved sources,
not competing primary reading paths. The commands and operational guidance
below remain the Zetsu v1.0 canonical reference.

## Consolidated source inventory

| Source | Purpose |
|---|---|
| `docs/ARCHITECTURE.md` | Implemented-system architecture (Part I; now a compatibility pointer) |
| `docs/architecture/v0.7_architecture.md` | Original v0.7 specification (Part II) |
| `docs/architecture/v0.8_architecture_addendum.md` | v0.8 addendum (Part III) |
| `docs/development/technology-decisions.md` | ADR-001..ADR-009 (Part IV) |
| `docs/architecture/adr/ADR-010..ADR-014` | Implementation ADRs (Part IV) |
| `docs/architecture/decisions/phase0-ddr-review.md` | Researcher decision register (Part V) |
| `docs/architecture/live-capability-design-and-review.md` | Reviewed live safety design (Part V) |
| `docs/architecture/remaining-work-analysis.md` | Registry-derived remaining-work analysis (Part VI) |
| `docs/architecture/feature-implementation-matrix.md` | Requirement matrix (Part VI) |
| `docs/architecture/phase10-requirement-ledger.md` | Phase 10 requirement ledger (Part VI) |
| `docs/architecture/phase10-component-inventory.md` | Phase 10 component inventory (Part VI) |

Machine-readable companion artifacts retained separately:
`docs/architecture/architecture-requirement-registry.json`,
`docs/architecture/phase10-requirement-ledger.csv` and
`docs/architecture/feature-implementation-matrix.md`.


---

# Part I — Implemented Zetsu v1.0 Architecture

> **Source consolidated:** `docs/ARCHITECTURE.md`  
> Retained in the repository as a machine-checked/historical source; this v1.0 document is the canonical single-file reading copy.

# Zetsu Architecture (Implemented v1.0)

This part is the implemented-system section of the consolidated Zetsu v1.0
architecture. It describes the implemented system, how its engines fit
together, the authority and safety model, the data and evidence architecture,
the console, the policy-gated live engine, and the validation/operations gates.
The preserved sources and decision records follow in Parts II–VI.

- [README](../README.md) — public overview and quick start.
- [v0.7 architecture](architecture/v0.7_architecture.md) and
  [v0.8 addendum](architecture/v0.8_architecture_addendum.md) — original
  cumulative specifications, preserved verbatim.
- [Requirement registry](architecture/architecture-requirement-registry.json),
  [feature matrix](architecture/feature-implementation-matrix.md),
  [remaining-work analysis](architecture/remaining-work-analysis.md),
  [ADRs](architecture/adr/), [technology decisions](development/technology-decisions.md)
  and [researcher decisions](architecture/decisions/phase0-ddr-review.md) —
  machine-checked reference artifacts.

---

## 1. Design principles

1. **Local-first, single-operator.** State is a local SQLite database plus
   encrypted local Evidence; the console binds loopback only. No telemetry or
   cloud dependency is required.
2. **Evidence before claims.** A finding exists only if a class-specific
   verifier reaches a positive verdict from recorded Evidence. A `200`, a
   changed body length or an echoed value is never proof on its own.
3. **Policy before execution.** Every operation passes one policy gateway and
   one approval/permit path. No runtime or agent can widen scope, Rules of
   Engagement (ROE), or a program's own prohibitions.
4. **Fail closed.** Ambiguous input, unknown effect, missing evidence, stale
   permit, missing host binding or unavailable provider is refused or marked
   inconclusive — never treated as safe or successful.
5. **Honest states.** Lifecycle, qualification, verification and engine
   disposition are separate state dimensions with explicit values. A skipped or
   inconclusive check is labelled as such.
6. **Policy-gated live by default.** The live path is enabled in source
   (`LIVE_TRANSPORT_ENABLED = True`) after the researcher-approved review in
   [live-capability-design-and-review.md](architecture/live-capability-design-and-review.md),
   and every request still requires the explicit activation token, an ACTIVE
   policy-approved Engagement, a reviewed program policy, an explicit
   allowlist, scope validation and a single-use permit. `GET`/`HEAD` class
   probes are read-only; `POST`/`PUT`/`PATCH`/`DELETE` require `STATE_CHANGING`,
   a stated recovery plan, exact researcher approval bound to the operation
   fingerprint (including the body digest), and an effect-tier match, with the
   approval consumed at the effect boundary. Automated tests exercise the real
   transport against loopback labs; no external target is contacted by the
   suite. Scanners, shell tools, exploit automation, autonomous/public OAST
   callback infrastructure without an explicit receiver, and active browser DAST
   remain outside this boundary; the reviewed controlled OAST receiver,
   OAST-backed read-only SSRF class, governed loopback browser DOM probe,
   approval-bound AUTH-05 session lifecycle and OAST XXE body workflow, and the
   loopback stateful/concurrent scenario runner are explicit opt-in parts of the
   live path with their own enforcement tests.
7. **Human gate.** Reports are drafts for researcher review. Nothing is
   auto-submitted, and report readiness is computed from persisted state.
8. **Reproducible verification.** Deterministic loopback labs and a precision
   matrix make class correctness measurable offline.

---

## 2. System context

```mermaid
flowchart TB
    Operator["Researcher / operator<br/>(authorized target)"] --> CLI["CLI (zetsu)"]
    Operator --> Console["Loopback Dashboard"]
    Program["Program page / scope / ROE"] --> Onboard["Program discovery + policy ingest"]
    Onboard --> Engagement
    CLI --> Engagement["Engagement<br/>scope · policy · lifecycle"]
    Console --> Engagement

    Engagement --> Recon["Recon & application mapping"]
    Recon --> Hunting["Hypotheses & test plans"]
    Hunting --> Execution["Execution engine"]
    Execution --> Policy["Policy gateway<br/>scope · ROE · approvals · rate limit"]
    Policy -->|allow| Runtime["Runtime<br/>mock fixtures or policy-gated live"]
    Policy -->|deny| Audit["Refusal + audit event"]
    Runtime --> Evidence["Encrypted Evidence + events"]
    Evidence --> Verification["Deterministic verifiers"]
    Verification --> Review["Critic + review panel"]
    Review --> Findings["Findings & draft reports"]
    Findings --> Console
    Evidence --> Console
    CLI --> Evidence
```

### Entry points

| Entry point | Module | Purpose |
|---|---|---|
| CLI (`zetsu`) | `cli.py` | Engagement, scope, policy, recon, hunt, evidence, reports, console, registry, maintenance commands |
| Loopback web console | `web_ui.py`, `app_pages.py`, `live_client.py` | Server-rendered dashboard, SSE event stream, state API, durable commands |
| Python package | `research_core` | All engines and services use one local `Store` / schema |

---

## 3. Core engines

### 3.1 Orchestrator and research lifecycle

`orchestrator.py` drives the pipeline: onboarding result → recon/discovery →
application map → investigations/features → hypothesis generation → test
plans → execution → verification → findings/reports → research hand-off.

A pass ends by calling `await_researcher` with a reason and counts, unless the
engagement is completed. The orchestrator also hosts the bounded
`run_live_class_sweep` (with optional assessment-phase filtering) and the
critic/panel-gated live report draft path.

Disabled lifecycle states and transitions are explicit: `DRAFT`, `ACTIVE`,
`PAUSED`, `AWAITING_RESEARCHER`, `COMPLETED`; activation requires an
engagement-bound confirmation string.

### 3.2 Reconnaissance and discovery

`recon.py` (deterministic fixture recon) and `live_recon.py` (read-only live
recon) produce distinct engines behind one orchestrator seam:

- fixed well-known surface probes, bounded crawling of same-origin links,
  sitemap/index discovery, SPA bundle analysis for declared API paths;
- optional bounded read-only path wordlist (`--wordlist-file`): local absolute
  paths capped by depth and filtered for traversal/state-changing names, probed
  as GET through the policy/permit path and recorded as observations/features;
  one random missing-path calibration response fingerprints catch-all/soft-404
  pages so identical wordlist noise is discarded;
- optional governed browser DOM probe (`browser_dom_attempt.py`, `zetsu live
  dom-probe`): requires a trusted INJ-03 claim with stored canary/marker,
  ACTIVE Engagement, reviewed policy/scope, explicit host MCP browser server and
  explicit `--local-lab`; captures payload and benign rendered snapshots in one
  session and stores encrypted `BROWSER_DOM_OBSERVATION` Evidence;
- optional controlled OAST callback receiver (`oast.py`, `zetsu oast`):
  per-Engagement unguessable tokens, loopback-default HTTP listener, redacted
  headers, bounded callback bodies and encrypted `OAST_CALLBACK` Evidence; the
  read-only `SRF-01` live class requires explicit `--oast-base-url`, supplies a
  per-attempt callback URL, waits/correlates the callback token to the probe
  request and confirms only from that correlated Evidence;
- optional authenticated capture through a researcher-supplied, host-bound
  session (headers attached only to exact declared hosts);
- scope classification (`IN_SCOPE`, `OUT_OF_SCOPE`, `SCOPE_UNRESOLVED`) and
  asset eligibility kept separate from scope;
- budgeted depth profiles (Quick / Standard / Deep) and bounded DNS label
  enumeration only under an explicit wildcard scope.

Recon records every observation as Evidence and creates features only from
observed responses. Path policy refuses traversal sequences and
state-changing path/query words (`logout`, `delete`, `reset`, `confirm`, etc.)
for crawled links, sitemap entries and class candidates.

`traffic_analysis.py` analyzes captured browser traffic without sending
requests: it normalizes endpoint templates, computes a per-template response
baseline, flags status/content-type/length/redirect outliers as advisory
anomalies, and classifies parameter values by type without retaining raw values.
`anomaly.py` holds the deterministic baseline comparison and `parameter_intel.py`
the semantic parameter classifier/probe-strategy hints. The CLI exposes the
analysis as `zetsu traffic analyze <engagement-id>`.

`surface_import.py` adds an offline input path for real authenticated surface:
operator-supplied HAR, OpenAPI JSON, Postman JSON, Burp XML, WSDL/SOAP XML,
raw HTTP request, cURL command and URL-list artefacts are parsed into endpoint
shapes and mapped into the same Asset -> Application -> Feature -> Evidence
model. Postman URL variables can be supplied from a bounded local JSON file;
OpenAPI schemas, request bodies and captured parameter values produce advisory
`parameter_types` metadata (type names only, never raw values), and WSDL service
addresses are imported as documented POST endpoints. Import makes no network request, filters every endpoint through
active scope rules and any reviewed program policy, normalises away query
values and static assets, and never stores request headers, cookies, bodies or
query values. Secret-shaped path segments (long opaque tokens, token-like
colon segments) are skipped and counted rather than copied into Evidence. Each
observation records whether it is a captured response or a documented schema:
HAR captures retain captured status/content-type, while OpenAPI/Postman
documented values stay under `documented_response` with `response.status = 0`
and `provenance.observed_by_zetsu = false`. Import records only method, path,
parameter names and bounded response metadata, with a digest for provenance,
and reports endpoint-cap truncation. Imported assets carry the
`context-import:` provenance marker, so mock runtimes refuse them just as they
refuse live-discovered surface, and the hypothesis engine can derive live-class
candidates from the imported feature Evidence. The CLI entry point is
`zetsu context import`.

### 3.3 Application map and investigations

Discovery populates assets, applications, features and endpoint records.
`investigation_graph.py`, `investigation_board.py`, `investigation_planner.py`
and `feature_review.py` maintain feature investigations, review outcomes and
the relationship graph used by the case board and `/api/graph`.

### 3.4 Hypothesis and planning engines

`hunting.py` generates hypotheses in explicit modes (evidence, playbook,
technique, adaptive) with claim scopes built by `claim_integrity.py`.
`hypothesis_evolution.py`, `adaptive.py`, `prioritization.py` and
`investigation_planner.py` refine and prioritize them and create bounded test
plans.

The taxonomy (`taxonomy.py`) defines 53 classes across families
(`AUTH`, `AZ`, `INJ`, `SRF`, `BRW`, `BL`, `MIS`) with multidimensional
attributes (surface, root cause, impact). Playbooks (`playbooks.py`,
`sourced_playbooks.py`, `playbook_steps.py`) and the methodology research
service (`methodology_research.py`) provide advisory test guidance. These are
the original methodology authority and are preserved independently of the
assessment-phase overlay.

### 3.5 Execution engine

`execution.py` is the single dispatch point for test operations. It accepts an
`OperationIntent` (engagement, method, URL, operation class, purpose, account
context, variation, headers, rollback plan, bounded request body) and:

1. asks the request policy gateway for a decision;
2. refuses when the operation is not permitted or requires approval, creating a
   pending approval for state-changing operations when no approval is supplied;
3. dispatches through a configured runtime (mock fixture runtime or live
   policy-gated runtime);
4. records the operation lifecycle, Evidence and minimized event metadata,
   marking an uncertain state-changing runtime failure `RECOVERY_REQUIRED`.

Scripted mock runtimes are structurally detected and refused on engagements
holding live-discovered assets, preventing fabricated findings against a real
surface.

### 3.6 Live policy-gated path

The live path is composed by `live_stack.py` and enforced by
`live_transport.py`:

- `LIVE_TRANSPORT_ENABLED = True` in source after the reviewed safety design;
  construction still requires the explicit activation token (no default), and
  fetch re-checks the flag and token at the effect boundary.
- One request at a time, single-use permit, exact destination allowlist, scope
  validation, reviewed program-policy scope/header/rate enforcement, pinned DNS
  resolution, private-address policy, TLS validation, credential-safe header
  validation, response scrubbing. The transport advances the durable rate-limit
  window before dispatch, so configured limits govern real live traffic.
- `GET`/`HEAD` require `READ_ONLY`. `POST`/`PUT`/`PATCH`/`DELETE` require
  `STATE_CHANGING`, a reviewed program policy allowing the method, a stated
  recovery plan, an effect tier matching the permit, and an explicit researcher
  approval bound to the exact operation fingerprint. The body is bounded to
  256 KiB, hashed into the fingerprint and emitted with a sender-owned
  `Content-Length`. The approval is consumed at the effect boundary; permits are
  single-use per permit and operation.
- Redirect containment and host-bound session headers: credentials go only to
  exact hosts declared by the researcher.
- RFC 9112 chunked response decoding in the sender, plus bounded gzip/deflate
  content-coding decoding in the runtime before UTF-8 projection; unsupported or
  corrupt codings (including brotli/zstd without a runtime dependency) are
  surfaced as non-secret decode errors and leave the raw body unchanged.
- An uncertain state-changing outcome (timeout or malformed response after a
  possible send) poisons the transport and records the operation as
  `RECOVERY_REQUIRED` rather than retrying.

`sender.py`/`live_sender.py`, `live_resolver.py`, `live_permit_issuer`,
`live_runtime.py`, `live_request.py`, `live_recovery.py` and
`broker_client.py`/`broker_process.py` provide the socket sender, strict
resolver, permit issuance, runtime adapter, shared single-request service,
recovery sequence and the isolated broker boundary. `zetsu live request` and
the dashboard `/live` page call the same `execute_live_request` service; read-only
class sweeps remain on `zetsu live hunt`.

### 3.7 Live class attempts and the methodology live engine

`live_class_attempt.py` contains the class-specific probe plans and
`LiveClassAttemptService`. For each live class it selects probes (baseline,
alternate account, anonymous control, marker/payload variations), executes them
through the execution engine, projects evidence safely (object ids, non-secret
boolean markers, bounded excerpts) and calls the registered class verifier.

For `AZ-04` (tenant isolation), the two identities must additionally carry
different researcher-declared tenant labels (`--session-tenant` /
`--session-tenant-b`). `LiveClassRuntime`'s `tenant_resolver` attaches the label
only to an authenticated exchange, as non-secret request metadata that is never
sent to the target. The verifier requires both labels to be present and
different, and still requires the anonymous control to be refused. Without both
labels the result is `INCONCLUSIVE`; the labels remain researcher assertions,
not target-verified tenant identity.

`live_engine.py` (`MethodologyLiveEngine`) composes existing engines into the
assessment-phase run:

```mermaid
sequenceDiagram
    participant CLI as CLI / caller
    participant LE as MethodologyLiveEngine
    participant OR as Orchestrator
    participant RC as LiveReconEngine
    participant SW as run_live_class_sweep
    participant EX as ExecutionEngine
    participant PG as Policy gateway / permit / transport
    participant EV as Evidence + verifier

    CLI->>LE: run(engagement, phases, budgets, draft_reports)
    LE->>LE: gates (flag, kill switch, policy, ACTIVE/resume, live runtime)
    LE->>OR: planning pass (run_mock_engagement with live engines)
    OR->>RC: discovery (bounded crawl/sitemap/bundles)
    OR-->>LE: hypotheses & plans (awaits researcher)
    LE->>LE: resume for sweeps (event LIVE_ENGINE_RESUMED)
    loop selected phases in order
        LE->>LE: kill-switch check
        alt no subclass or no live class
            LE->>LE: disposition SKIPPED / DEFERRED
        else live phase with budget
            LE->>SW: phases=(n), remaining budget
            SW->>EX: class attempts (probes)
            EX->>PG: policy → permit → GET/HEAD
            PG-->>EX: response
            EX->>EV: Evidence + deterministic verification
            EV-->>SW: finding / not supported / inconclusive
            SW-->>LE: counts, findings, reports, skipped
            LE->>LE: disposition COMPLETED / BLOCKED / FAILED
        end
    end
    LE-->>CLI: result (status, phases, counts, budget, read_only)
```

Properties:

- phase outcomes are evidence-derived (verification/report phases complete
  only if findings executed / reports drafted);
- shared `max_hypotheses` budget with `granted` per phase and `exhausted` /
  `overrun` flags; the sweep itself enforces the grant;
- kill switch checked before the run and between phases; a mid-run stop leaves
  later phases `STOPPED` and publishes a terminal event;
- resumable: sweeps skip hypotheses that already have attempts;
- invalid input is refused before any state transition;
- telemetry publishes `LIVE_ENGINE_STARTED`, `LIVE_ENGINE_PHASE_STARTED`,
  `LIVE_ENGINE_PHASE_COMPLETED`, `LIVE_ENGINE_RESUMED`,
  `LIVE_ENGINE_COMPLETED`/`LIVE_ENGINE_STOPPED` with counts only (no finding
  text, hypothesis text or raw Evidence).

The 22 assessment phases live in `assessment_phases.py` as an additive overlay
mapped onto the 53 taxonomy subclasses. It does not modify or replace the
original WSTG-sourced playbook methodology or `methodology_research.py`; the
dashboard labels it "Phases" and says so explicitly. Thirteen phases map to
Zetsu classes (10 contain live classes); nine are shown as unmapped with a
reason.

### 3.8 Evidence and storage

- `research_schema.py` / `store.py` / `research_store.py`: SQLite schema and
  persisted state across engagements, scope rules, programs, assets,
  applications, features, investigations, hypotheses, test plans/attempts,
  operations, system events, Evidence metadata, approvals, findings,
  verifications, critic reviews, review-panel records, reports/revisions,
  knowledge, taxonomy, coverage, sessions, stateful fixtures and validations.
- `evidence_crypto.py`, `evidence_lifecycle.py`, `evidence_manifest.py`,
  `evidence_backup.py`, `evidence_viewer.py`: encrypted Evidence at rest,
  integrity hashes, manifest/backup and access auditing; raw Evidence bytes are
  never rendered in the console.
- `provenance.py`, `identity.py`, `researcher_session.py`: signed researcher
  identity tokens, durable command sessions and provenance records.

### 3.9 Verification, critic and report gate

- `class_verifiers.py` and `access_verifiers.py` implement the 48
  verifier-backed classes. Each verifier rejects the tempting false positive
  for its class and returns `VULNERABLE`, `NOT_VULNERABLE` or `INCONCLUSIVE`.
- `verification.py` / `verification_writer.py` persist verification records
  under a writer gate; a finding is not `CONFIRMED` without a verified record.
- `critic_evidence.py` derives the critic's input from recorded Evidence;
  `review_agent.py` / `review_panel.py` provide independent critic and
  role-separated review (`REPRODUCE`, `NOVELTY`, `CRITERION`, `IMPACT`).
- `reporting.py`, `report_library.py`, `report_profiles.py`,
  `report_render.py` compute report readiness from persisted state, support
  revisions/profiles, render safe Markdown, and keep reports as drafts until
  researcher review. `report_render.py` escapes all report text and provides a
  printable view (`@media print`). `zetsu reports export` writes a report as
  Markdown, structured JSON metadata, or a self-contained escaped HTML bundle
  with the stored CVSS triage when present.
- `risk.py` provides deterministic finding triage bands
  (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO`) for display/filtering only; it is
  explicitly not a CVSS score and never affects qualification, readiness or
  panel decisions.
- `cvss.py` validates and scores a researcher-supplied CVSS 3.1/3.0 base
  vector (base metrics only; temporal/environmental metrics are refused). The
  `finding_triage` table stores the validated vector, base score, severity,
  rationale, assessor and timestamp per finding. Missing or invalid vectors
  store nothing; Zetsu never derives a CVSS score from a class or title. Triage
  appears on the finding page, in the report's Severity section, and through
  `zetsu triage set|get|list`. Triage does not alter qualification, readiness or
  review-panel outcomes.

### 3.10 Learning, adaptation and agents

`learning.py`, `technique_knowledge.py`, `technique_discovery.py`,
`technique_feedback.py`, `research_synthesis.py`, `blindspot`/synthesis
services and `campaign.py`/`campaign_loop.py` handle knowledge/lessons and
bounded adaptive research. `agents.py`, `specialists.py`, `agent_runtime.py`,
`agent_control.py`, `agent_ecosystem.py`, `agent_models.py`,
`task_orchestrator.py` implement specialist roles, durable tasks and controls;
model providers are policy-sanitized with no execution authority
(`provider_readiness.py`, `providers.py`, `model_catalogue.py`).

### 3.11 Console / dashboard

`web_ui.py` is a loopback HTTP server; `app_pages.py` renders the console pages
using a very dark, sidebar-driven control-center design system (system-ui
typography, monospaced data, grouped navigation, responsive mobile tabs, sticky
table headers, focus states and print styles); `agent_pages.py` and
`case_board.py`/`investigation_board.py` render agent and graph views;
`live_client.py` provides the small script for the SSE-based live bar (CSP
nonce, no `unsafe-inline` script; `/` focuses the header search).

Routes include `/overview`, `/live`, `/search`, `/phases`, `/engagements`,
`/investigation-map`, `/investigations`, `/features`, `/feature`,
`/hypotheses`, `/hypothesis`, `/findings`, `/finding`, `/evidence`,
`/reports`, `/report`, `/coverage`, `/governance`, `/agents`, `/operations`,
`/settings`, `/audit`, `/login`, `/logout`, and APIs `/api/state`,
`/api/events` (SSE), `/api/graph`, `/api/live` (live gate, methods, active
program policy and recent operations), `/api/findings` (authenticated,
engagement-scoped finding metadata with `risk`/`class` filters; unknown risk
returns 400; no Evidence content). `/report?report_id=...&download=markdown`
returns the stored report body as raw Markdown attachment for an authenticated
Engagement member; open downloaded Markdown in a renderer with raw HTML
disabled.

The `/live` page exposes the same policy-gated live path as `zetsu live
request` through `live_request.py`: it shows transport/method/policy status,
creates a pending approval on the first state-changing submission, lets the
researcher approve/reject on the page, and resubmits with the consumed-at-send
approval ID. `/search` searches persisted engagement records and links to their
detail views without returning raw Evidence content.

Visual/UX invariants: server-rendered, no-script-safe views; explicit empty and
refusal states; risk/status pills consistent with state; findings filters are
GET-exact-match with escaped output; print stylesheet for reports; request
forms carry CSRF tokens; headers enforce CSP nonces, `SameSite=Strict` session
cookies and loopback binding.

---

## 4. Authority and safety architecture

### 4.1 Policy gateway

`policy.py` and `policy_enforcement.py` evaluate each `OperationIntent` against
the current policy snapshot:

- exactly one active engagement; active/eligible scope rule; exact origin/path
  matching; excluded-path enforcement;
- method rules (`GET`/`HEAD` require `READ_ONLY`; `POST`/`PUT`/`PATCH`/`DELETE`
  require `STATE_CHANGING` and produce `REQUIRE_APPROVAL`; `TRACE`/`CONNECT`/
  `OPTIONS` and read-only-class writes are denied);
- program policy/ROE rate limits and prohibited actions;
- approval requirement for state-changing effects;
- refusal outcomes are recorded as events without executing anything.

### 4.2 Effect authorisation and permits

`effect_authorisation.py` (DDR-07) classifies operation effects independently
of HTTP verb into `READ_ONLY`, `STATE_CHANGING` or `DESTRUCTIVE`; unknown effect
is refused. State-changing/destructive operations require a stated recovery
plan; on the live path every state-changing/destructive operation additionally
requires explicit researcher approval bound to the exact operation fingerprint
(including the request body SHA-256 and size). Consent never overrides
scope/ROE/prohibition. `egress.py` issues single-use, fingerprint-bound permits;
`live_transport.py` consumes and burns permits and the bound approval at the
effect boundary.

### 4.3 Approvals, kill switch, recovery

Approvals are created, decided and consumed with policy version and fingerprint
binding; approval-center services and CLI expose local review. A global kill
switch stops new execution; in-flight work is left for human reconciliation,
never automatically replayed. Recovery (`live_recovery.py`, `recovery.py`,
`checkpoint.py`) stops new work, reports in-flight state, discards poisoned
transports and restores safe state.

### 4.4 State-changing lab executor (P5 foundation)

`effect_execution.py` (`LabEffectExecutor`) and the `effect_executions` table
provide a **lab-only** approval-bound control plane over `StatefulMockDomain`:
kill-switch and engagement-state gates, strict action/resource binding and
approval matching, atomic approval consumption + `STARTED` row with pre-effect
hash, synthetic action, fixture reset, semantic-hash restoration verification,
duplicate-fingerprint refusal and `RECOVERY_REQUIRED` on uncertain outcomes.
The live state-changing path is separate: `zetsu live request` executes one
explicit operation through the same policy, effect-authorisation, permit and
Evidence gates with a researcher approval consumed at send. The lab executor is
still only the synthetic workflow fixture.

### 4.4.1 Shared tool catalog

`tool_catalog.py` exposes local read-only tools — `feature_lookup`,
`finding_lookup`, `research_search`, `coverage_lookup` and `evidence_digest` —
behind identity-bound, single-use grants from `tool_authority.py`. Local tools
require no network and never receive raw Evidence content; `finding_lookup` and
`research_search` return bounded metadata only. Host-provided external MCP tools
remain a separate disabled capability (`EXTERNAL_MCP_EXECUTION_ENABLED = False`)
requiring explicit named registration, a host-injected executor and untrusted
output markers. The dashboard Governance page lists the catalog and its boundary.

### 4.5 Session custody

Live sessions are researcher-supplied header files: owner-only (`0600`), one
credential mechanism per identity, host-bound exact hosts, distinct values for
two-identity classes, read once per run. Credentials never enter Evidence,
state, logs or exports. Account labels, role assumptions and the optional
tenant labels are researcher assertions and recorded as such; a tenant label is
local exchange metadata and is never added to the outgoing HTTP request.
`session_profile.py` lets the CLI load one or two session declarations from a
small JSON profile whose `headers_file` references resolve to those same
owner-only files; unknown keys, symlinks, oversized files and loose permissions
are refused, and no profile entry can carry a credential inline.

For the AUTH-05 lifecycle workflow, `session_lifecycle.py` keeps the cookie jar
only in process memory and sequences pre-auth GET, approval-bound login POST,
authenticated GET, approval-bound logout POST and post-logout GET through
`execute_live_request`. The `AUTH-05` Evidence projection replaces Cookie and
Set-Cookie values with SHA-256 session references and a status-only response
marker, so the verifier can compare rotation/revocation without retaining a
working credential.

### 4.6 Boundaries and non-goals

No external scanners, shell/terminal tool execution, exploit re-execution
against targets, active browser DAST, autonomous/public OOB callback
infrastructure without an explicitly configured receiver, LLM agent tool loops,
provider keys, runtime toolchain installation or external notification webhooks
are enabled. Live execution is policy-gated and enabled in source after the
reviewed safety design; a live request still requires explicit scope, reviewed
program policy, allowlist, activation token and (for writes) exact researcher
approval. The controlled local OAST receiver is explicitly opt-in and the
OAST-backed SSRF probe fails closed when it is not configured. The browser DOM
probe, AUTH-05 session lifecycle, OAST XXE body workflow and stateful/concurrent
scenario runner are loopback-lab only in this release and keep their documented
opt-in/approval requirements; active browser DAST, form submission, scanner/shell
execution and autonomous exploit chains remain outside the boundary. The
machine-readable and Markdown vulnerability coverage matrix lives under
`reports/vulnerability-coverage-matrix.{json,md}` and is generated by
`scripts/generate_vulnerability_coverage.py`.

---

## 5. Data and state model

### 5.1 State dimensions (kept separate)

- **Scope / eligibility**: scope rules, exclusions, asset scope status, testing
  eligibility.
- **Lifecycle**: engagement state, hypothesis lifecycle, finding qualification
  (`CANDIDATE`, `CONFIRMED`, `REPORTABLE`, cautionary states), report lifecycle
  (`DRAFT`, `REVIEWED`, `SUBMITTED` immutable).
- **Execution**: operation status, attempt result, engine/phase disposition.
- **Evidence**: opaque encrypted payloads + hash metadata + access audit.
- **Investigation**: investigation state, review outcome, research needs,
  adaptive proposals, lead lifecycle.
- **Assessment**: deterministic risk band and optional researcher-assigned
  CVSS triage (`finding_triage`, keyed by finding; separate from qualification
  and review gates).

### 5.2 Evidence projections

Live evidence is stored with bounded, non-secret projections per class (e.g.
object ids only for cross-identity classes, a marker/excerpt for injection
classes, a traversal signature only for path traversal, `body_is_html` from
content type only). Request records keep non-secret context flags
(`account_context`, `variation`, `authenticated`, `authorization`), never raw
headers or credentials. Stored response headers/bodies are scrubbed of
credential-shaped values.

### 5.3 Idempotency and replay safety

- Egress permits are single-use; the transport refuses an already-dispatched
  operation/permit.
- Live class sweeps skip hypotheses with prior attempts; engine resume does not
  replay completed probes.
- The lab executor enforces a unique `(engagement_id, operation_fingerprint)`
  execution row and never replays `RECOVERY_REQUIRED` rows.
- Reports, append-only events and integrity-hashed Evidence revisions support
  audit and recovery.

---

## 6. Testing and validation architecture

### 6.1 Test suite

`tests/` contains 2,532 unittest tests (1 skipped) covering policy, scope, execution,
evidence crypto/views, verifiers per class, access verifiers, critic/panel,
reporting, console/dashboard HTTP security, live recon/transport/stack,
live-engine unit + integration, fuzz, soak, lab fixtures, registry honesty and
documentation links. `./scripts/test.sh` runs `scripts/run_tests.py`, which
discovers the suite and runs test classes in parallel worker processes
(shared-setup classes stay in one job; `ZETSU_TEST_JOBS` overrides worker
count). Store initialisation uses a serialized empty-schema template and a
per-thread SQLite connection, and playbook seeding uses batch transactions, so
the suite and mock system builds avoid repeated schema/connection overhead.

### 6.2 Deterministic labs and precision matrix

- `lab/security_lab.py`: class-oriented vulnerable/secure endpoints used across
  live class tests.
- `lab/precision_lab.py`: 34 seeded issues and 34 controls across all 23 live
  classes, with root links and a `/sitemap.xml` so bounded discovery reaches
  every endpoint. The seed BRW-07 reflects any query into a cacheable response
  (no probe-token coupling); controls exercise every class. The AZ-04 cases
  declare tenant-a/tenant-b for the two sessions; its dedicated control endpoint
  refuses the second tenant. INJ-01 reuses the unescaped HTML reflection
  endpoint, and INJ-04/06/08 have dedicated boolean-differential, command-output
  and parser-error fixtures. SRF-01's seed fetches only a loopback OAST callback
  URL issued by the test receiver; its control does not fetch.
- `tests/test_precision_matrix.py` runs the real live pipeline and asserts:
  zero false positives over confirmed findings, 34/34 recall (threshold ≥80%),
  every lab path hypothesised, every control pair attempted, budget neither
  exhausted nor overrun, and no wildcard/template paths in confirmed findings.
  The matrix runs against the loopback lab only; its tenant labels are declared
  by the test harness and do not prove identity distinctness on an external
  target (that is separately enforced by the boundary-session checks).

### 6.3 Fuzzing, soak and guard tests

- `tests/test_parser_fuzz.py` seeded fuzzing for link extraction, sitemap XML,
  target URL parsing and header validation (no crashes, no off-origin,
  traversal or state-changing paths).
- `scripts/soak.py` and `tests/test_soak_harness.py`: local-only repeated mock
  pipeline soak measuring time, state, live allocations and RSS; never composes
  the live stack even when the transport flag is enabled and asserts each cycle
  sent no network request; growth thresholds require ≥2 cycles. Approved live
  state-changing loopback tests live in `tests/test_live_state_changing.py`.
- Revert-style security tests demonstrate guards fail when removed; invariant
  checks pin fail-closed behavior across policy, transport, evidence, session
  and reporting.

### 6.4 Requirement registry

`architecture_registry.py` generates
`docs/architecture/architecture-requirement-registry.json` from the preserved
specifications, feature matrix, technology decisions, ADRs, decision review and
code/test inventory. `scripts/architecture_registry.py --check` validates the
committed registry. Current counts: 355 entries — 20 complete, 334 partial,
1 missing; runtime split includes 219 local real implementations, 124
synthetic/mock, 11 disabled and 1 blocked.

---

## 7. Operations and release gate

### 7.1 Commands

```bash
./scripts/test.sh                                   # full test suite
PYTHONPATH=src python3 scripts/architecture_registry.py --check
PYTHONPATH=src python3 scripts/soak.py --cycles 3   # local-only mock soak
./scripts/release_check.sh --with-soak              # full gate
zetsu live recon <engagement-id> --wordlist-file paths.txt
zetsu oast issue <engagement-id> --label ssrf-probe --base-url http://127.0.0.1:8888
zetsu oast serve --port 8888
zetsu oast callbacks <engagement-id>
```

`scripts/release_check.sh` runs the full suite, validates the registry, imports
the live transport flag/token gate to assert the flag is enabled but a wrong or
missing activation token still refuses, and optionally runs a two-cycle
local-only soak. The soak never composes live I/O and evaluates growth only with
at least two cycles.

### 7.2 Release checklist

1. Working tree clean; live transport flag enabled with activation token gate
   intact; no credential or evidence in Git.
2. Scope/ROE loaded; engagement ACTIVE; kill-switch state known.
3. `./scripts/release_check.sh --with-soak` prints `release check: OK`.
4. Sessions supplied only in owner-only host-bound files; rotated after runs.
5. Live hunt with explicit `--resume`; phase dispositions and class verdicts
   reviewed; drafts remain researcher-gated. State-changing live requests use
   `zetsu live request`, an explicit recovery plan and an approved
   `--approval-id`.
6. Stop via global kill switch; in-flight state reconciled by a human, never
   replayed; findings human-reviewed before export; raw evidence stays outside
   Git.

### 7.3 Residual risks

- A target that changes state in response to a `GET` cannot be fully prevented
  by a read-only probe; the path/query filter reduces exposure but well-known
  fixed probes remain outside link filtering.
- A live state-changing operation's recovery plan is researcher-stated, not a
  guarantee that the remote application can be restored; uncertain effects are
  marked `RECOVERY_REQUIRED` for human reconciliation.
- Two-identity classes rely on researcher-asserted identity labels and shared
  object-id evidence; a legitimately shared object or coincident per-user id can
  resemble IDOR/BFLA.
- Anonymous 404/302 hides an authentication boundary rather than proving it.
- Lab rollback in the P5 executor is a fixture reset, not restoration of a real
  target.
- Fuzzing mutates curated fragments; it is not a proof of parser correctness.
- Exploit automation, scanners, autonomous/public OOB callback infrastructure
  without an explicitly configured receiver, active browser DAST and external
  tools remain out of scope pending separate design and safety review. The
  controlled local OAST receiver and OAST-backed read-only SSRF class are
  reviewed explicit opt-ins documented in Part V.
- `docs/architecture/remaining-work-analysis.md` records the registry-derived
  remaining-work itemisation.

---

## 8. Repository map

| Area | Modules (representative) |
|---|---|
| CLI / console | `cli.py`, `web_ui.py`, `app_pages.py`, `agent_pages.py`, `case_board.py`, `live_client.py`, `console.py`, `runtime_commands.py` |
| Orchestration | `orchestrator.py`, `campaign.py`, `campaign_loop.py`, `handoff.py`, `factory.py` |
| Recon / map | `recon.py`, `live_recon.py`, `surface_import.py`, `traffic_analysis.py`, `anomaly.py`, `parameter_intel.py`, `crawler.py`, `discovery.py`, `browser.py`, `environment_discovery.py`, `investigation_graph.py` |
| Session profiles | `session_profile.py` |
| Hunting / planning | `hunting.py`, `hypothesis_evolution.py`, `investigation_planner.py`, `prioritization.py`, `playbooks.py`, `sourced_playbooks.py`, `methodology_research.py`, `assessment_phases.py` |
| Taxonomy / coverage | `taxonomy.py`, `taxonomy_intelligence.py`, `coverage.py`, `class_readiness.py`, `capability_matrix.py`, `class_coverage.py` |
| Authority / safety | `policy.py`, `policy_enforcement.py`, `effect_authorisation.py`, `effect_execution.py`, `egress.py`, `origin_policy.py`, `identity.py`, `researcher_session.py`, `approval_center.py` |
| Execution / live | `execution.py`, `live_stack.py`, `live_transport.py`, `live_runtime.py`, `live_request.py`, `live_class_attempt.py`, `live_engine.py`, `live_resolver.py`, `live_sender.py`, `live_recovery.py`, `broker_client.py`, `broker_process.py`, `sandbox.py` |
| Evidence / verification | `evidence_crypto.py`, `evidence_viewer.py`, `evidence_lifecycle.py`, `evidence_manifest.py`, `evidence_backup.py`, `verification.py`, `verification_writer.py`, `class_verifiers.py`, `access_verifiers.py`, `critic_evidence.py`, `review_panel.py`, `review_agent.py`, `risk.py` |
| Reporting / learning | `reporting.py`, `report_render.py`, `report_library.py`, `report_profiles.py`, `cvss.py`, `learning.py`, `technique_knowledge.py`, `technique_discovery.py`, `technique_feedback.py`, `knowledge_workflow.py` |
| Agents / providers | `agents.py`, `specialists.py`, `agent_runtime.py`, `agent_control.py`, `agent_ecosystem.py`, `task_orchestrator.py`, `provider_readiness.py`, `providers.py`, `model_catalogue.py` |
| Persistence | `store.py`, `research_store.py`, `research_schema.py`, `domain.py`, `entities.py`, `events.py`, `checkpoint.py`, `recovery.py` |
| Labs / scripts | `lab/security_lab.py`, `lab/precision_lab.py`, `scripts/test.sh`, `scripts/run_tests.py`, `scripts/release_check.sh`, `scripts/soak.py`, `scripts/verify_engines.py`, `scripts/architecture_registry.py`, `scripts/phase10_audit.py` |

---

## 9. Status and roadmap

**Implemented and tested:** local engagement/scope/policy/ROE lifecycle;
mock and live policy-gated recon with bounded crawl/sitemap/bundle/DNS behavior;
offline HAR/OpenAPI JSON/Postman surface import; application map and
investigations; hypothesis generation and planning; policy gateway; mock +
live policy-gated execution including approval-bound state-changing
`zetsu live request`; encrypted evidence; 48 verifier-backed classes;
critic/review panel; report readiness/drafts/rendering; 23 live read-only
classes plus governed loopback DOM/AUTH-05/XXE/scenario workflows; methodology
live engine with phase dispositions, budgets, telemetry, kill switch and resume; console pages (Overview, Phases, Case board, Findings,
Evidence, Reports, Coverage, Governance, Agents, Settings, Audit); risk triage
bands and researcher-assigned CVSS 3.1 triage; precision matrix (34/34, 0 FP),
parser fuzzing, soak harness and release gate.

**Open / gated by design or decision:**

- Automatic state-changing class probes, business-logic class automation,
  exploit automation, autonomous/public OOB callback infrastructure without an
  explicit receiver and active browser DAST remain out of scope; state-changing
  testing is explicit per operation with researcher approval, recovery plan and
  Evidence. OAST-backed SSRF requires an explicitly started receiver and
  `--oast-base-url`; without it the SSRF probe fails closed.
- `AUTH-05` has a governed loopback cookie-session workflow with approval-bound
  login/logout; MFA/SSO/browser capture and non-loopback release remain open.
  `AZ-04` runs with two labelled sessions, but its tenant labels remain
  researcher assertions rather than target-verified tenant identity. DOM probe,
  XXE body workflow and scenario runner are loopback-lab only; stored-XSS live
  execution, clickjacking/request-smuggling/INJ-10 primitives, GraphQL/WebSocket
  live execution and cloud provider inventory remain documented gaps in the
  coverage matrix.
- External adapters remain contracts/disabled pending safety review.
- Higher-impact confirmation on an authorized target needs fresh sessions and an
  observable API surface; the target passes so far produced informational
  header observations only.
- The original `v0.7_architecture.md` / `v0.8_architecture_addendum.md` remain
  the preserved requirement specifications; this document describes how the
  implemented system satisfies and extends them.


---

# Part II — Original v0.7 Architecture Specification (preserved)

> **Source consolidated:** `docs/architecture/v0.7_architecture.md`  
> Retained in the repository as a machine-checked/historical source; this v1.0 document is the canonical single-file reading copy.

# Autonomous Web Bug Bounty Research System
## Living Architecture & Build Specification — v0.7 (Hunting & Hypothesis Engines Approved)

> **Status:** Architecture remains in active design. v0.7 is a cumulative checkpoint preserving the earlier decision history and recording formal researcher approval of Sensitive Data Exposure & Flow Analysis, the complete Hunting Engine, and the Security Hypothesis Engine. Recon workflow decisions remain approved. Exact implementation choices, schemas, thresholds, tools, resource values, and component contracts remain subject to later design.
>
> **Version note:** v0.7 is the latest checkpoint. It carries forward v0.6 and all earlier decision history. Sections 34–36 record newly approved architecture decisions and supersede conflicting proposal/status wording in earlier sections. The original prior versions remain separate historical checkpoints.
>
> **Purpose:** Build an autonomous, evidence-driven Web Bug Bounty research system with multi-agent investigation, persistent intelligence, controlled execution, rigorous verification, and human approval gates.

---

## 1. Product Vision

Build an **Autonomous Web Bug Bounty Research System** that accepts a target, explicit authorization/scope, and investigation objective; autonomously manages discovery, application understanding, hypothesis formation, authorized testing, evidence collection, verification, impact assessment, and report preparation.

The system is not a payload generator or a static scanner. It is an adaptive research orchestrator that:
- investigates application behavior and attack surface;
- creates and revisits security hypotheses;
- runs parallel, specialized investigations within shared permissions;
- records and preserves evidence;
- turns verified observations into reusable Leads;
- distinguishes confirmed vulnerabilities from unproven, non-exploitable, or non-reportable issues;
- learns from investigation and triage outcomes without overgeneralizing.

### Success criteria (directional, not yet finalized)
- Evidence-backed, reproducible conclusions.
- Reduced false positives and unsupported impact claims.
- Efficient use of models, tools, and investigation time.
- Useful, reusable Leads even when they do not become reportable vulnerabilities.
- Safe, scope-enforced execution.
- Ability to resume investigations without losing context or evidence.

---

## 2. V1 Scope

### In scope
- Web applications.
- REST APIs and GraphQL.
- Authentication and session behavior.
- Authorization and access-control testing.
- IDOR / Broken Access Control.
- Multi-tenant security.
- Business logic and workflow testing.
- File handling and upload/processing behavior.
- Web attack-surface investigation.
- Web-related misconfigurations within explicitly authorized scope.

### Out of V1
- Mobile application pentesting as a dedicated domain.
- Network pentesting as a dedicated domain.
- Binary exploitation.
- Specialized source-code auditing as a separate product domain.

**Source-assisted analysis is still permitted** where code, JavaScript bundles, schemas, or other materials are legitimately available and authorized.

### Expansion principle
Keep the architecture extensible, but avoid implementing out-of-scope domains in V1.

---

## 3. Autonomy and Operating Modes

### Autonomy level: L3 — Investigation (APPROVED)
The system can manage complete investigations autonomously:
1. Discover.
2. Understand.
3. Form hypotheses.
4. Plan.
5. Conduct permitted tests.
6. Verify.
7. Assess impact.
8. Revisit or branch investigations as justified.
9. Prepare reports.

Autonomy does **not** imply unrestricted authority. Enforcement must be implemented outside the model.

### Operating modes (APPROVED)
#### Autonomous Mode — primary
The researcher supplies target, scope, objective, relevant accounts/materials, and configuration. The system manages the investigation and requests human approval when required.

#### Researcher Assistant Mode — secondary
The researcher leads. The system assists with request/response analysis, investigation ideas, hypothesis review, evidence interpretation, verification, and report review.

Both modes share the same core engines, knowledge store, evidence infrastructure, and permission controls. They differ in task flow and interaction, not in duplicated architecture.

---

## 4. Execution Policy & Safety Boundaries

### Approved policy direction
**Autonomous within enforced boundaries.**

- Recon and safe, non-destructive tests may run automatically only within the explicitly authorized scope and configured operational limits.
- Sensitive or potentially impactful operations require approval.
- Out-of-scope activity is prohibited.
- Destructive actions and service disruption are prohibited.
- Access to other people's data without authorization is prohibited.
- Agents cannot override global policies or grant themselves additional permissions.
- Spawned agents inherit the same scope and policy.

### Enforcement requirements
The policy must be enforced in executable code/tool gateways, not only in model prompts.

A policy decision should record:
- requesting agent/task;
- requested operation and target;
- authorization/scope evaluation;
- applicable policy;
- allow/deny/approval-required decision;
- rationale;
- approval identity and timestamp when applicable;
- execution result, if executed.

### OPEN: detailed controls
- Scope parsing and wildcard semantics.
- Redirect and DNS resolution policy.
- Rate limits and concurrency limits.
- Test-account and account-role management.
- Sensitive-data handling during test execution.
- Approval UX and approval expiration.
- Emergency stop / kill switch.
- Policy testing and bypass-resistant tool architecture.

---

## 5. Intelligence Strategy

### Hybrid Intelligence (APPROVED)
The system combines discovery-driven and hypothesis-driven investigation.

Conceptual loop:

`Discovery → Understanding → Hypothesis → Investigation → Verification → Learning → (revisit Discovery/Understanding/Hypothesis as warranted)`

This is adaptive, not a fixed linear pipeline.

### Intelligence sources (APPROVED)
1. **Black-box:** baseline approach, observing and testing externally.
2. **Authenticated:** testing using explicitly authorized researcher-controlled accounts and roles.
3. **Source-assisted:** authorized code, JS bundles, schemas, and technical materials.
4. **External intelligence:** DNS, subdomains, technologies, and public assets only within program authorization and permitted boundaries.

The system selects sources based on scope, permissions, and available material. Black-box is the baseline.

---

## 6. Adaptive Investigation State Machine

### Approved design
Investigations are not constrained to a fixed pipeline. They may:
- advance or return to an earlier stage;
- repeat a test for a recorded reason;
- branch into child investigations;
- pause pending evidence or approval;
- merge related work where appropriate;
- close when termination conditions are satisfied.

Every transition must have a recorded reason.

### Required capabilities
- Investigation Memory.
- Dependency Tracking.
- Revisit Logic.
- Loop Prevention.
- Investigation Branching.
- Termination Conditions.

### Status semantics
Keep these distinct:
- `CONFIRMED`: conclusion is supported by the required verification.
- `DISPROVEN`: available evidence/tests contradict the hypothesis sufficiently under defined criteria.
- `UNRESOLVED`: evidence is insufficient or the investigation could not reach a conclusion.

An unresolved hypothesis must not be silently treated as disproven.

### OPEN
- State definitions and transition table.
- Transition guards.
- Retry/loop limits.
- Merge semantics.
- Closure criteria.
- Resume behavior after interruption.

---

## 7. Multi-Agent Architecture

### Approved direction
Parallel investigations are a core capability.

A central **Orchestrator** coordinates specialist agents, independent investigation contexts, shared evidence/knowledge, scheduling, collision prevention, and cross-investigation updates.

### Candidate specialist roles (illustrative, not a closed roster)
- Authentication & session agent.
- Authorization / IDOR agent.
- API security agent.
- Business-logic agent.
- File-handling agent.
- Injection-class agent.
- Recon / application-understanding agent.
- Additional specialists spawned when the target and evidence justify them.

### Dynamic Agent Creation (APPROVED)
Agents may be created, paused, reprioritized, merged, or redirected as warranted.

All agents inherit global permissions and boundaries. Creating or delegating an agent cannot expand authority.

### Collaboration requirements
- Independent investigation context.
- Shared evidence/knowledge via structured interfaces.
- Collision and duplicate-test prevention.
- Resource scheduling.
- Cross-investigation intelligence.
- Provenance for shared claims.
- Agents treat other agents' statements as claims, not established facts, unless backed by evidence.

### OPEN
- Agent roster and contracts.
- Concurrency ceiling.
- Resource isolation.
- Agent lifecycle and persistence.
- Shared-state locking/coordination.
- Delegation depth and recursion controls.

---

## 8. Dynamic Scheduling and Prioritization

### Approved principle
Use **Evidence-driven Dynamic Scheduling**, not equal allocation or a fixed unchanging priority score.

Priority may continuously change based on:
- vulnerability likelihood;
- potential impact;
- evidence strength;
- test cost/time;
- expected information gain;
- false-positive likelihood.

### OPEN
- Explainable scoring/rules.
- Fairness and starvation prevention.
- Priority decay and refresh.
- Resource-aware scheduling.
- Interaction between token budgets and test budgets.

---

## 9. Models, Providers, and Token Optimization

### Provider/model agnostic (APPROVED)
The system is not tied to one model or provider.

Initial deployment is expected to use the user's current provider/model setup through **OpenCode**, without requiring multi-provider or multi-model functionality to operate.

Architecture should permit additional providers/models and task-specific routing later. Multi-model use is not assumed to be inherently better.

### Token Optimization Engine (APPROVED)
An independent system component.

#### Token Saver OFF
- Allow broader context and deeper analysis when warranted.
- More model calls and parallel agents may be used, subject to configured resource limits.
- Preserve the detail required for reliable investigations.

#### Token Saver ON
- Reduce unnecessary model calls.
- Summarize and compress context without losing traceability.
- Deduplicate tasks.
- Use per-investigation budgets.
- Reduce agent allocation for low-priority paths.
- Reserve deeper reasoning for tasks that justify it.

**Invariant:** Token Saver must not weaken evidence verification, permission enforcement, or false-positive controls.

### Approved component concepts
- Context Manager.
- Memory Compression.
- Task Deduplication.
- Model Call Optimizer.
- Dynamic Token Budget.
- Agent Scheduler.
- Result Cache.

Cache reuse requires context/evidence freshness checks.

### Configurable controls
- Global token budget.
- Per-investigation token budget.
- Maximum concurrent agents.
- Maximum model calls.
- Usage and cost statistics.

Budgets may be configured to bounded or effectively unrestricted values, within operational safety/resource constraints.

### OPEN
- OpenCode integration contract.
- Provider adapters and configuration.
- Routing criteria.
- Token/cost telemetry and estimation when provider data is unavailable.
- Cache invalidation/freshness policy.

---

## 10. Agent Communication, Shared Knowledge, and Critic

### Shared Knowledge Store (APPROVED)
Conceptual categories:
- Confirmed facts.
- Raw evidence references.
- Active hypotheses.
- Disproven hypotheses.
- Unresolved hypotheses.
- Verified Leads.
- Target-specific observations.
- General patterns, when appropriately generalized.

### Structured communication events (APPROVED)
- `NEW_DISCOVERY`
- `EVIDENCE_AVAILABLE`
- `HYPOTHESIS_CONFLICT`
- `INVESTIGATION_REQUEST`
- `VERIFICATION_REQUEST`

Communication must carry provenance and enough context to evaluate the claim.

### Critic / Adversarial Reviewer (APPROVED)
A separate reviewer attempts to falsify or challenge candidate conclusions.

It reviews:
- original evidence;
- alternative explanations;
- authorization assumptions;
- controls and baseline behavior;
- impact claims;
- unsupported statements;
- reproducibility and limitations.

It may request additional investigation or raise an objection with rationale. It cannot independently delete a finding or close an investigation.

### Role separation (APPROVED)
- **Discovery Agent:** finds candidate issues and observations.
- **Verification Engine:** performs/coordinates defined verification and evidence validation.
- **Critic:** challenges interpretation and tries to falsify conclusions.
- **Orchestrator:** coordinates decisions, next steps, and resources.

The Critic does not replace deterministic checks or verification protocols.

### OPEN
- Event schemas.
- Shared-store API.
- Conflict-resolution workflow.
- Critic review checklist and triggers.
- Criteria for independent verification.

---

## 11. Memory, Learning, and Lead Intelligence

### Approved memory layers
1. **Investigation Memory:** history, hypotheses, tests, decisions, evidence, results, and progress for an investigation.
2. **Target Memory:** verified application-specific architecture, behavior, endpoints, workflows, access model, and related facts.
3. **Pattern Knowledge:** general vulnerability patterns and investigative/verification methods, only when justified for generalization.
4. **Lessons Learned:** past errors, false positives, accepted/rejected/duplicate/not-applicable report outcomes, and process improvements.

### Lead Intelligence Layer (APPROVED)
Verified factual observations are retained as reusable **Leads**, even if they do not become exploitable or reportable vulnerabilities.

Examples of Lead categories (illustrative):
- verified endpoint existence/behavior;
- observed parameter or token characteristics;
- verified authentication/authorization behavior;
- relationships between endpoints;
- application workflow facts;
- validation rules or controls.

Leads can inform future hypotheses, tests, investigations, or application understanding.

### Distinctions
- `OBSERVATION`: initial, not yet verified.
- `VERIFIED_LEAD`: fact confirmed by evidence.
- `HYPOTHESIS`: security possibility being investigated.
- `CONFIRMED_VULNERABILITY`: defect supported by verification.
- `REPORTABLE_FINDING`: finding meets the relevant program/reportability criteria after assessment.

Possible outcome labels include:
- `NOT_VULNERABLE`
- `NOT_EXPLOITABLE`
- `NOT_REPORTABLE`
- `UNRESOLVED`

Do not collapse these into one outcome. Preserve verified Leads even if a hypothesis is disproven or the finding is non-exploitable/non-reportable.

### Learning safeguards (APPROVED)
- Do not automatically convert target-specific facts into global truths.
- Preserve evidence provenance.
- Separate Target Memory from general Pattern Knowledge.
- Do not treat one triage outcome as a universal rule.
- Preserve the basis and limitations of learned knowledge.

### OPEN
- Memory schemas and storage.
- Retention, archival, and deletion policy.
- Generalization review criteria.
- Confidence and freshness tracking.
- Knowledge versioning and rollback.
- Cross-investigation retrieval strategy.

---

## 12. Evidence Architecture

### Evidence retention strategy: A — Full Raw Evidence (APPROVED)
Retain complete raw evidence rather than keeping only summaries or model-produced interpretations. Evidence may include:
- raw HTTP requests and responses;
- browser evidence (screenshots, DOM, console, network artifacts);
- tool outputs and execution logs;
- source artifacts and relevant code/schema material;
- behavioral comparisons;
- analysis and interpretation, linked back to source artifacts.

### Evidence principles
- Preserve raw artifacts.
- Record metadata.
- Compute hashes for integrity checking.
- Link artifacts to the investigation, agent, operation/test, target, and related hypotheses/Leads/findings.
- Store analysis separately; it must not replace the raw evidence.
- Do not silently discard evidence deemed important.
- Access, retention, redaction, and deletion must be governed by explicit policy, especially for secrets and sensitive data.

### Evidence types
| Type | Examples |
|---|---|
| HTTP | Raw request/response, headers, status, body, protocol metadata |
| Browser | Screenshots, DOM snapshots, console, network artifacts |
| Execution | Tool outputs, structured logs, run metadata |
| Source | Authorized code snippets, JS bundles, schemas |
| Behavioral | Controlled comparison of states/accounts/configurations |
| Analysis | Agent reasoning summaries/claims linked to underlying evidence |

### Earlier v0.3 Draft: Evidence Integrity & Provenance (SUPERSEDED BY EA02)

> **Status correction:** The v0.3 text originally described immutable evidence records as pending. That status is obsolete. **EA02 — Immutable Evidence Records — is APPROVED** in Appendix A and is authoritative.

The approved EA02 requirements include immutable evidence records, append-only corrections/re-captures linked to prior records, hash verification, provenance metadata, protected storage/registration paths, access/export logging, and explicit secret/PII retention and deletion controls. The exact storage engine, encryption/key management, backup, and lifecycle implementation remain open.

### OPEN — Evidence Implementation Details
- Artifact storage technology, encryption, and key management.
- Secret/PII redaction views and controlled access to original artifacts.
- Backup, retention, legal deletion, and export implementation.
- Evidence capture adapters and storage lifecycle.

---

## 13. Reportability and Reporting

### Approved conceptual flow
A confirmed vulnerability is assessed for practical applicability, impact, authorization context, and program reportability before being treated as a reportable finding.

Do not overstate impact or claim reportability based only on a lead, theoretical possibility, or unverified agent assertion.

### OPEN
- Report schema and templates.
- Platform-specific formatting.
- Severity/VRT mapping and CVSS support.
- Human final-severity/report approval.
- Report quality checklist.
- Submission workflow (whether direct submission is supported at all, and what approvals it requires).

---

## 14. Architecture Sketch

```mermaid
flowchart TD
    UI[Researcher Interface / OpenCode] --> P[Scope & Policy Enforcement]
    P --> O[Central Orchestrator]
    O --> I[Intelligence & Adaptive Investigation]
    O --> A[Specialist Agent Pool]
    I --> A
    A --> X[Authorized Execution / Tool Gateway]
    X --> E[Evidence Capture & Store]
    E --> K[Shared Knowledge & Lead Intelligence]
    K --> O
    E --> V[Verification Engine]
    V --> C[Critic / Adversarial Review]
    C --> O
    V --> R[Reportability Assessment & Reporting]
    K --> L[Learning & Memory]
    L --> O
    T[Token / Resource Optimizer] --> O
    T --> A
```

This is a conceptual diagram, not a finalized deployment diagram.

---

## 15. Architecture Decisions Record (Approved to date)

| ID | Decision | Status |
|---|---|---|
| D01 | V1 is focused on Web Bug Bounty; extensible later | APPROVED |
| D02 | L3 investigation autonomy | APPROVED |
| D03 | Autonomous-first; Researcher Assistant secondary | APPROVED |
| D04 | Autonomous execution within code-enforced boundaries and approval gates | APPROVED (principle) |
| D05 | Hybrid discovery/hypothesis-driven intelligence | APPROVED |
| D06 | Black-box, authenticated, source-assisted, external intelligence sources | APPROVED |
| D07 | Adaptive, non-linear investigation state machine; confirmed/disproven/unresolved distinct | APPROVED |
| D08 | Parallel/dynamic specialist agents under central orchestrator | APPROVED |
| D09 | Evidence-driven dynamic scheduling | APPROVED (principle) |
| D10 | Provider/model agnostic; start with current setup through OpenCode; Token Optimizer with ON/OFF | APPROVED |
| D11 | Shared structured knowledge/events; independent Critic; separate deterministic verification | APPROVED |
| D12 | Multi-layer memory and Lead Intelligence; preserve verified Leads; provenance and target isolation | APPROVED (direction) |
| EA01 | Full Raw Evidence retention | APPROVED |
| EA02 | Immutable evidence records and proposed record schema | APPROVED |

---

## 16. Remaining Design Work (Roadmap for Architecture Discussion)

Items below must be designed before treating this document as the complete build specification:

1. Evidence integrity/provenance schema and immutable-record decision.
2. Scope onboarding and policy engine (scope formats, exclusions, redirect/DNS handling, boundaries).
3. Execution/tool gateway, adapters, browser automation, HTTP tooling, and OpenCode interface.
4. Verification protocol, controls, repeatability, and acceptance criteria.
5. Lead schema, lifecycle, freshness, provenance, and retrieval.
6. Investigation state machine: states, transitions, guards, limits, closure, resume.
7. Agent contracts, lifecycle, concurrency, delegation, isolation, and collision prevention.
8. Scheduling/prioritization rules, explainability, fairness, and resource limits.
9. Storage architecture, encryption, secrets management, retention, export, and backups.
10. Human interface: CLI/dashboard, logs, timeline, approval flow, stop/resume.
11. Reporting and reportability rules, templates, severity support, human approval.
12. Learning/evaluation and regression framework.
13. MVP boundaries, build milestones, testing strategy, and definition of done.
14. Operational security, deployment, monitoring, updates, and recovery.

---

## 17. Build Principles and Invariants

These are architectural principles reflected by the approved decisions; detailed implementation requirements remain to be specified.

- **Authorization first:** execution permissions are enforced outside the model.
- **Evidence before claims:** conclusions must link to evidence.
- **Preserve raw evidence:** analysis does not replace source artifacts.
- **Provenance:** shared facts and leads retain origin and context.
- **Target isolation:** target-specific knowledge is not automatically generalized.
- **Adaptive investigation:** the process can branch and revisit with recorded rationale.
- **Parallelism with coordination:** agents share information but do not blindly trust one another.
- **Verification separate from critique:** validation and adversarial review are different roles.
- **Token savings cannot weaken verification or safety.**
- **Lead value is independent of reportability:** verified facts can be reused even when no report is produced.
- **Human approval for sensitive actions:** approval gates must be explicit and enforceable.
- **No silent evidence loss or claim escalation:** preserve provenance, limitations, and decision history.

---

## 18. Document Status and Change Process

This document is a living architecture baseline. As new decisions are approved:
1. Add/modify the relevant section.
2. Record the decision in the ADR table.
3. Mark previous choices superseded if applicable, retaining the history.
4. Keep open questions explicitly open.
5. Do not infer approval from a proposal.
6. Produce a final, consolidated implementation specification only when architecture design is complete.

**Next design area:** resolve the remaining implementation-level questions and turn the approved architecture into a build-ready specification.


---

# v0.2 Checkpoint — Approved Updates, Principles, and Remaining Design Questions

> This section supplements the original document. The original baseline is preserved above. Newly approved decisions are recorded below; proposed names/details not explicitly accepted remain open.

## A. Approved Evidence & Policy Architecture Decisions

### EA02 — Immutable Evidence Records (APPROVED)
- Evidence records are immutable after registration; original raw evidence is never overwritten.
- Corrections, additions, recaptures, or improved interpretations create new records linked to prior records and explain why.
- Evidence records should include, as applicable: `evidence_id`, `captured_at`, `source_agent`, `investigation_id`, `operation_id`, `target_id`, `artifact_reference`, `sha256`, `metadata`, `parent_evidence_ids`, and `evidence_type`.
- Hash verification should occur when evidence is read or used. A hash alone is not sufficient; the storage and registration path must also be protected.
- Evidence storage and write permissions are isolated from agents; access and export are auditable.
- Secret/PII access, retention, redaction, and deletion are explicit policies; there must be no silent destruction of original evidence.

### EA03 — Scope & Authorization Policy Engine (APPROVED)
- A dedicated policy engine, independent of agent prompts, evaluates every requested operation.
- Evaluation considers authorization, target scope, program requirements, operation class, and limits.
- Decision outcomes: `ALLOW`, `REQUIRE_APPROVAL`, `DENY`.
- Neither agents nor the Orchestrator can override or grant permissions.
- Spawned agents inherit the same or narrower permissions.

### EA04 — Program Onboarding (APPROVED)
- Researcher selects a platform and a specific program/engagement.
- System retrieves and reviews program scope, exclusions, ROE, restrictions, and special conditions.
- Source material and provenance are retained.
- Extracted rules are structured into proposed machine-enforceable scope/policy rules.
- Explicit statements are distinguished from inferred/ambiguous interpretation.
- Missing, conflicting, ambiguous, or stale rules trigger review rather than permissive assumptions.
- Proposed engagement policy is activated only after required validation and human confirmation.
- Program pages are sources of authorization information, not trusted executable instructions.
- If the system cannot reliably retrieve or interpret the program policy, it must not assume permissive authorization.

### EA05 — Request-Level Enforcement (APPROVED)
- Every outbound HTTP request passes through a mandatory Request Policy Gateway before destination access.
- This applies to agents, Orchestrator, HTTP clients, browser automation, navigation, and page/resource loads.
- There is no permitted direct execution path around the gateway.
- Agents cannot disable, bypass, or reconfigure the gateway.
- Fail closed if gateway validation is unavailable.
- Gateway checks include destination URL/host/port, in-scope status, resolved destination/IP and resolution changes, redirect destination before following, operation/request class, applicable program restrictions, required request properties, rate/concurrency/operational limits, current authorization, and active policy version.
- Out-of-scope or violating requests are blocked; approval-required requests are held.
- Browser automation must be isolated/controlled so browser-originated traffic is subject to the same enforcement.
- Detailed implementation and bypass-resistance testing remain open.

### EA06 — Program-mandated Request Requirements (APPROVED)
- Onboarding extracts mandatory request conditions, including headers and exact values/formats where applicable.
- If a required value depends on the researcher's platform username or other user-provided data, the system asks; it does not guess.
- Required values are presented for confirmation where appropriate and stored in the correct platform/program engagement context; usernames/identities are not assumed interchangeable.
- The Gateway enforces mandatory requirements on every request to which the program rule applies. Agents cannot remove, alter, or suppress them.
- The policy defines exactly which assets/request classes the requirement applies to.
- The same treatment applies to other explicit requirements, including User-Agent, rate limits, automation restrictions, testing windows, prohibited techniques, and special conditions.
- A proposed component name, **Engagement Requirements Registry**, has not yet been explicitly approved as a distinct named component.

## B. Target-Focus Operating Decisions (APPROVED)

### TF01 — Strict Target Focus
- System works on one Bug Bounty Program/Engagement at a time; this means the engagement/program, not a single hostname. All authorized assets within the active engagement may be investigated.
- Only one active engagement may receive discovery/testing at a time.
- Parallel specialist agents and investigations are allowed within the same active engagement.
- System may maintain a queue/list of other engagements, but must not recon or test them in parallel or in the background.
- The system should prioritize deep application understanding and exploitation-relevant investigation rather than shallow breadth across many programs.
- No fixed duration (such as one month) is imposed; duration is driven by investigation state and justified opportunities.

### TF02 — Pause, Human Direction, and Engagement Switching (APPROVED)
- When the active engagement has no currently justified autonomous next steps, the system does not switch engagements automatically or invent activity to stay busy.
- It persists investigation state, evidence, Leads, hypotheses, branches, and outstanding questions, then enters `AWAITING_RESEARCHER`.
- It provides the researcher a clear summary: explored attack surface, completed work, verified facts/Leads, confirmed/disproven/unresolved hypotheses, remaining opportunities, blockers, and suggested human-directed next steps.
- Researcher may direct a specific task, method, line of investigation, provide new information/evidence, or decide to switch engagement.
- The system still enforces Scope/ROE and policy for human-directed tasks. Human direction does not override policy.
- Switching to another engagement requires researcher direction/approval. The system should support resuming a paused engagement.

## C. Hunting Principles (APPROVED)

### HP01 — Go Deep, Not Wide (APPROVED)
- The system's investigation and scheduling strategy should favor depth in the active engagement over spreading effort across many engagements.
- It should develop an understanding of application features, workflows, trust boundaries, role/tenant relationships, and dependencies.
- Discovery of additional assets/features within the same authorized engagement is not a reason to abandon current investigation or fragment effort unnecessarily.
- Leads and evidence inform subsequent hypotheses and revisit decisions.
- This principle is implemented through Strict Target Focus, shared target understanding, adaptive scheduling, and investigation memory—not a fixed calendar duration.

### HP02 — Write for Impact (APPROVED)
- Technical anomaly or bug discovery alone is not sufficient; the system must establish and explain security impact.
- Investigation should establish affected security boundary, attacker capabilities and preconditions, actual demonstrated capability, affected data/functions/users, and limitations.
- Impact testing must remain safe and within authorization.
- Claims must distinguish demonstrated impact from inference or speculation.
- Reporting should be understandable to a triager unfamiliar with the target, clearly explaining scenario, impact, evidence, reproduction, preconditions, and limitations.
- Every substantive claim in a report must be traceable to evidence. Unsupported severity/impact escalation is prohibited.

### HP03 — Be Consistent, Not Heroic (APPROVED)
- System must persist state and progress incrementally, supporting stop/resume without loss of investigation context.
- Work is broken into manageable investigation cycles rather than depending on a single long-running session.
- Incomplete tasks, blockers, next steps, and reasons for pause are retained.
- Resume should avoid unnecessary repetition, while verifying freshness of cached context/evidence as appropriate.
- No fixed daily runtime or hours quota is imposed. This principle concerns sustainable, cumulative progress—not a rigid schedule.

## D. Architecture Status
- Earlier decisions D01–D12 and EA01 remain approved as recorded in the original sections.
- EA02–EA06 are approved as above.
- TF01–TF02 and HP01–HP03 are approved.
- The previously proposed B-style background exploration of other engagements is rejected in favor of Strict Target Focus (one active engagement at a time).
- The fixed-month target focus suggestion is not adopted.
- No engagement auto-switching when autonomous work pauses.
- Program statistics in external tips are not adopted as system rules or scheduling evidence without source validation.
- Detailed scope interpretation, gateway implementation, workflows, agent contracts, verification criteria, data schemas, report design, and build planning remain open.

## E. Remaining Architecture Design Questionnaire (Answer in One Message)

The following questions are grouped so the researcher can answer them in a single long reply. Suggested defaults are provided to make answering easier; they are not decisions until approved. User can accept defaults, edit them, or answer only selected questions.

### E1. Engagement Scope Model
1. **Asset representation:** What kinds of scope objects should V1 support? Suggested: domains/subdomains, exact URLs/path prefixes, IPs/CIDRs only when explicitly listed, API endpoints, wildcard rules, exclusions, and notes.
2. **Wildcard semantics:** Should wildcard entries be interpreted conservatively and literally according to program text, with ambiguous cases requiring researcher confirmation? Suggested: yes; wildcard does not imply apex domain unless explicitly covered.
3. **URL/path scope:** If an asset is in scope, should scope include all paths by default, or only explicitly defined paths? Suggested: preserve program semantics; never infer broader path coverage from incomplete wording.
4. **Redirects:** Should each redirect destination be independently checked by policy before following? Suggested: yes; do not automatically follow into out-of-scope destinations.
5. **DNS/IP resolution:** Should domain authorization remain domain-based while resolved IPs are checked for policy/routing constraints, rather than treating a shared IP as automatically in scope? Suggested: yes.
6. **Scope uncertainty:** When scope text conflicts, is incomplete, or cannot be reliably parsed, should the engagement pause affected actions pending researcher confirmation? Suggested: yes, fail closed.

### E2. Program Policy and Onboarding
7. **Program review:** Should onboarding collect and summarize all program rules, including scope, exclusions, rate limits, testing windows, disclosure restrictions, automation rules, and prohibited techniques? Suggested: yes.
8. **Policy activation:** Should onboarding produce a reviewable proposed policy and require confirmation before activating it? Suggested: yes.
9. **Rule provenance:** Should each policy rule retain the original source excerpt/page reference and a confidence/interpretation label? Suggested: yes.
10. **Policy changes:** If a program changes its rules during an engagement, should the system detect/review the change, pause affected operations, and request approval to apply the new policy? Suggested: yes.
11. **Program-specific identity/headers:** Should user-provided program-specific values (handle, headers, identifiers) be stored per engagement/platform and confirmed before activation? Suggested: yes.

### E3. Execution Safety and Approval Workflow
12. **Approval classes:** What actions should always require human approval? Suggested baseline: actions that may affect availability, destructive/state-changing operations beyond benign test state, high-volume tests, tests involving third-party users/data, external callbacks or infrastructure, or any policy-ambiguous action.
13. **Approval UX:** Should approval requests contain a plain-language explanation, exact proposed operation/request, target, policy check, expected impact, risk, and rollback/cleanup plan when applicable? Suggested: yes.
14. **Approval expiry:** Should approvals be one-use and tied to the exact operation/request context, with expiry and no blanket approval? Suggested: yes.
15. **State-changing tests:** Should safe, reversible state changes in researcher-controlled accounts be allowed autonomously if explicitly authorized and bounded, while other sensitive operations require approval? Suggested: conservative policy with human approval for uncertain or high-impact state changes.
16. **Rate/concurrency defaults:** Do you want configurable engagement-wide, host-wide, endpoint-class and agent-level limits with hard ceiling enforcement? Suggested: yes; default conservatively and tune per program.
17. **Emergency stop:** Should there be a global kill switch and engagement-specific pause that stops new operations and interrupts/cancels in-flight work where technically possible? Suggested: both.

### E4. Agent System and Orchestrator
18. **Agent roles:** Which specialists do you envision for V1? Suggested initial roles: Recon/Surface Mapping, Application Understanding, Auth & Session, Authorization/IDOR, API/GraphQL, Business Logic/Workflow, File Handling, Injection/Client-side, Misconfiguration, Verification Support. The roster can be dynamically assigned or spawned based on evidence.
19. **Agent lifecycle:** Should the Orchestrator create, pause, resume, merge, redirect, or retire specialist agents based on evidence and work priority? Suggested: yes, subject to shared resource/policy controls.
20. **Agent independence:** Should each specialist have a distinct task/context and avoid blindly inheriting another agent's conclusions, while sharing evidence and Leads through provenance? Suggested: yes.
21. **Agent tools:** Should agents have different tool permissions based on role, or all receive the same toolset but be restricted by policy? Suggested: least privilege, role-specific tool access, plus gateway/policy enforcement.
22. **Agent conflicts:** If agents disagree, should the Orchestrator keep both interpretations, assign independent verification, and avoid resolving by majority vote? Suggested: yes.

### E5. Investigation, Hypotheses, and Leads
23. **Investigation planning:** Should investigations have explicit objectives, hypotheses, test plans, prerequisites, success/failure criteria, risk classification, and evidence requirements? Suggested: yes.
24. **Hypothesis state model:** Should the existing `CONFIRMED`, `DISPROVEN`, and `UNRESOLVED` distinctions be retained, with additional statuses for blocked, awaiting approval, stale, or not applicable? Suggested: retain core statuses and add operational states where helpful.
25. **Lead structure:** What should each Lead contain? Suggested: observed fact, target/feature/endpoint, context/roles/accounts, evidence links, confidence, provenance, potential security relevance, dependencies, last-verified timestamp, revisit conditions, and status.
26. **Revisit logic:** Should Leads and unresolved hypotheses be revisited when new evidence, feature changes, role/tenant relationships, or related findings materially change their prerequisites? Suggested: yes, event-driven, with loop prevention.
27. **Loop prevention:** Should investigation repetition be controlled using explicit attempt history, similarity/dedup, cooldown or revisit conditions, and budget limits? Suggested: yes.
28. **Stopping criteria:** Should an investigation branch close only when criteria are met (confirmed, disproven, no justified next step, blocked, or human-paused), with rationale and retained evidence? Suggested: yes.

### E6. Verification and Critic
29. **Verification independence:** Should verification be separate from the agent that originated the hypothesis, whenever resources allow? Suggested: yes.
30. **Verification standards:** Should findings require reproducible evidence, baseline/control comparisons, clear preconditions, and explicit limitations, with safe verification prioritized? Suggested: yes.
31. **Critic role:** Should Critic challenge authorization assumptions, evidence quality, alternative explanations, impact claims, reproducibility, and report wording, but never directly erase or silently rewrite source evidence? Suggested: yes.
32. **Confidence:** Should confidence be evidence-based and explainable (not merely model-generated numeric certainty)? Suggested: yes.

### E7. Evidence, Data, Memory, and Security
33. **Evidence storage:** Should raw evidence be kept in encrypted storage with segregated permissions, integrity verification, controlled exports, and auditable access? Suggested: yes.
34. **Sensitive evidence:** Should secret/PII handling use explicit access controls, masking in working context where feasible, and defined retention/deletion rules? Suggested: yes; original raw evidence remains governed by the formal evidence policy.
35. **Memory structure:** Do the four approved memory layers (Investigation, Target, Pattern Knowledge, Lessons Learned) remain the V1 structure? Suggested: yes.
36. **Cross-target learning:** Should pattern knowledge generalize only through explicit abstraction, validation, and provenance—never by silently transferring target-specific facts or permissions? Suggested: yes.
37. **Lead vs finding:** Should Leads be stored independently of confirmed vulnerabilities and reportable findings, with explicit outcome labels and revisit metadata? Suggested: yes.
38. **Knowledge retrieval:** Should retrieval prioritize target-specific context, related evidence, and applicable validated patterns while avoiding unsupported analogies? Suggested: yes.

### E8. Scheduler, Token Optimization, and Reliability
39. **Scheduler inputs:** Should priority include vulnerability plausibility, potential impact, evidence strength, expected information gain, test cost, risk, false-positive probability, dependencies, and target focus? Suggested: yes.
40. **Starvation prevention:** Should the scheduler occasionally revisit lower-priority but potentially promising branches under controlled budgets, preventing indefinite starvation? Suggested: yes.
41. **Token saver:** Should Token Saver have ON/OFF modes, with ON optimizing context/calls and OFF allowing broader analysis, while both preserve safety and verification standards? Suggested: yes.
42. **Resource limits:** Should the researcher configure maximum parallel agents, model calls, token/cost budgets, and execution limits, with hard runtime enforcement? Suggested: yes.
43. **Provider failure:** Should the system retry within limits, checkpoint state, and pause/report when provider or tool failures persist rather than silently dropping tasks? Suggested: yes.
44. **Recovery:** Should restart/recovery reconstruct active work from persisted state, with integrity and freshness checks? Suggested: yes.

### E9. Reporting and Researcher Interface
45. **Finding report:** Should report generation include concise title, affected asset, vulnerability class, prerequisites, step-by-step reproducible proof, actual impact, evidence references, limitations, remediation direction, and severity rationale? Suggested: yes.
46. **Report readiness:** Should system maintain a report-readiness checklist and avoid submitting/claiming a finding automatically unless explicitly authorized? Suggested: prepare only; researcher controls submission.
47. **Researcher dashboard:** What are the essential views? Suggested: active engagement summary, attack-surface map, investigation tree, agent activity, Leads, hypotheses/status, evidence browser, approvals, policy decisions, resource/token stats, and draft findings.
48. **Notifications:** Should important events (confirmed finding, approval needed, scope ambiguity, policy change, blocking issue, engagement pause) trigger notifications, configurable by event/urgency? Suggested: yes.
49. **Researcher commands:** Should the researcher be able to redirect/stop/pause/resume investigations, request a specific test family/method, provide evidence, prioritize a Lead, or override scheduling priority—without ever overriding authorization/safety policy? Suggested: yes.
50. **Manual handoff:** When awaiting the researcher, should the system provide a structured handoff including what it tried, what remains, evidence/Leads, blockers, alternative hypotheses, and suggested next actions? Suggested: yes.

### E10. Build, Testing, and Deployment
51. **V1 deployment:** Where should V1 run? Suggested: local workstation initially, with isolated execution environment and durable local storage; optional remote components later.
52. **Operating environment:** Which environment should V1 target (Linux, Windows/WSL, Docker, VM)? Suggested: choose based on current OpenCode/tooling and isolation needs; container/VM isolation is worth considering.
53. **UI:** Is V1 primarily a CLI/terminal workflow, a local web dashboard, or both? Suggested: minimal dashboard plus CLI/control interface, but defer visual polish.
54. **Integration:** Should OpenCode initially serve as model/provider integration, with a provider abstraction to avoid coupling core architecture to it? Suggested: yes.
55. **Testing:** Should implementation include unit tests, gateway/policy tests, adversarial bypass tests, agent simulation, recovery tests, evidence-integrity tests, and end-to-end tests using deliberately safe mock targets/labs? Suggested: yes.
56. **Build order:** Should implementation be phased, with authorization/scope/gateway/evidence foundations built before autonomous investigation capabilities? Suggested: yes.
57. **MVP definition:** What would make you consider V1 useful enough to begin real authorized bug bounty engagements? Suggested: a fully enforced engagement setup, application/attack-surface understanding, persistent evidence/Leads, bounded multi-agent investigation, independent verification, impact-aware draft reporting, and reliable resume/pause.

### E11. Anything Else
58. **Additional constraints or ideas:** Anything not covered—desired workflow, limitations, integrations, performance, privacy, UI, or operational expectations—can be added here.

---


---

# v0.3 — Consolidated Researcher Responses and Architecture Decisions

This section records the researcher's answers to the v0.2 questionnaire. It supplements rather than replaces D01–D12, EA01–EA06, TF01–TF02, and HP01–HP03. Where the researcher gave a clear preference, it is treated as approved. Where a detail was inferred to complete the design, it is labelled as an inferred baseline and remains revisable.

## 1. Reconnaissance, Scope Validation, and Asset Strategy

### RA01 — Engagement-wide Deep Reconnaissance (APPROVED)
- Reconnaissance must be deep and comprehensive across the active Bug Bounty Program/Engagement, not limited to one initial hostname.
- When wildcard scope is present, the system should attempt broad subdomain discovery using multiple appropriate discovery approaches, subject to program rules, authorization, rate limits, and operational safety.
- The goal is to discover as much of the relevant web attack surface as can be justified within the engagement's authorization and constraints.
- Recon should collect and normalize candidate web assets, services, URLs, APIs, application entry points, technology indicators, relationships, and supporting evidence.
- Recon effort should be driven by coverage, evidence, and diminishing returns, not an arbitrary short time limit. "Take the time needed" does not mean unbounded or policy-free scanning.
- Discovery of a candidate asset is not itself proof that the asset is authorized for active testing.

### RA02 — Scope Validation After Discovery (APPROVED)
- After discovery, every candidate asset is evaluated against the approved Engagement Policy.
- Assets are classified at minimum as:
  - `IN_SCOPE`
  - `OUT_OF_SCOPE`
  - `SCOPE_UNRESOLVED`
- Out-of-scope assets are excluded from active testing and from the active in-scope attack-surface inventory; the discovery record and reason for exclusion may be retained for audit/provenance.
- Unresolved assets are not treated as in-scope by default.
- Scope matching must account for exact domains, wildcard semantics, explicit URLs/paths, IP/CIDR rules, exclusions, and program-specific conditions.
- The system must retain the source/provenance and explanation for each scope decision.

### RA03 — Wildcard Enumeration and Conservative Interpretation (APPROVED)
- Wildcards should trigger broad subdomain enumeration to identify as many candidate subdomains as reasonably possible.
- Each discovered hostname is evaluated against the literal, program-specific scope semantics and exclusions.
- The apex/root domain is not assumed in scope merely because a wildcard exists, unless program wording or researcher-approved policy explicitly covers it.
- A discovered subdomain is not automatically in scope if it is excluded, covered by an exception, or otherwise fails the program's rules.
- The system must distinguish "discovered" from "authorized for testing."

### RA04 — Web Asset Coverage (APPROVED)
- Any web-related asset that is demonstrably in scope is eligible for consideration in the engagement's asset inventory and hunting strategy.
- This includes relevant websites, web applications, APIs, GraphQL endpoints, web services, and other web-facing components, subject to the program's exact scope and restrictions.
- The system should not ignore a valid in-scope web asset solely because it is not the first or primary domain discovered.

### RA05 — Asset Prioritization (APPROVED)
- Once discovery and scope filtering have produced the verified in-scope inventory, the system evaluates and ranks assets to choose a strong starting point.
- Asset priority should account for security opportunity and research feasibility, including application functionality, authentication/authorization boundaries, tenant/role models, workflows, APIs, file handling, exposed functionality, evidence, potential impact, likely vulnerability classes, test cost, risk, and ease/feasibility of meaningful execution.
- The highest-ranked asset is a starting point, not a permanent lock. New evidence can change priorities.

### RA06 — Recon as a Persistent Capability (APPROVED)
- Reconnaissance and enumeration are not a one-time phase that becomes unavailable once Hunting begins.
- During Hunting, new evidence may trigger targeted or broader re-recon, subdomain enumeration, endpoint discovery, relationship discovery, or reclassification.
- The adaptive state machine may revisit earlier phases, including Recon and Application Understanding, whenever new facts make that useful.
- Such returns must have a recorded reason, scope/policy checks, and loop-prevention controls.

### RA07 — DNS and IP Resolution (APPROVED WITH IMPLEMENTATION DETAIL)
- DNS resolution changing or mapping a hostname to an IP should not automatically be treated as a new engagement or as an asset switch.
- The hostname remains the authorized logical asset unless the program explicitly defines authorization by IP or other infrastructure scope.
- Resolved IPs are retained as connection/routing metadata and checked by the Gateway to prevent routing or redirect-based scope bypass.
- A shared IP does not make every service or hostname on that IP authorized.
- Explicitly scoped IPs/CIDRs remain supported as their own scope objects.

### RA08 — Ambiguous Scope and Impact-Based Triage (APPROVED WITH HARD AUTHORIZATION BOUNDARY)
- Potential severity, business impact, and likelihood of a valuable vulnerability may increase the priority of resolving a scope ambiguity.
- The system may perform permitted, non-intrusive research to clarify asset ownership/scope from program materials and other authorized sources, and may escalate the question to the researcher.
- However, potential impact does not grant authorization. No active testing request may be sent to an asset while its status is `SCOPE_UNRESOLVED`.
- If the asset is confirmed `OUT_OF_SCOPE`, active testing is prohibited regardless of potential severity.
- The system proceeds with active testing only after the asset is positively classified `IN_SCOPE` under the approved policy.
- This resolves the distinction between prioritizing a promising lead and granting permission to test it.

## 2. Program Onboarding and Researcher Identity

### RA09 — Complete Program Rule Extraction (APPROVED)
- Onboarding must read and analyze all program materials relevant to testing, not scope alone.
- This includes Rules of Engagement, exclusions, rate limits, automation restrictions, prohibited techniques, testing windows, disclosure restrictions, required headers/User-Agent, account-creation requirements, and special conditions.
- Extracted rules are recorded with their source, interpretation, applicability, and status.
- No active testing begins until the Engagement Policy is reviewed/approved and required operational setup is complete.

### RA10 — Policy Provenance and Change Management (APPROVED)
- Rules remain linked to their original source material and exact source references/excerpts where available.
- Program changes are not applied silently.
- The system presents a change summary/Diff and source, re-evaluates affected assets, operations, Leads, and investigations, and pauses affected operations pending required review/approval.
- Every active operation is checked against the current active policy version, not merely the version present when an investigation began.

### RA11 — Researcher Identity, Aliases, and Test-Account Mailbox Integration (APPROVED CONCEPT; DETAILS OPEN)
- The system maintains platform-specific researcher identity data, including the relevant platform username/handle and any program-specific identifiers.
- It may use researcher-provided alias rules or addresses when creating authorized test accounts; it must not guess aliases or assume that platform identities are interchangeable.
- The researcher may connect an inbox to support automated registration and testing workflows, with IMAP identified as the likely initial integration.
- The inbox integration may support retrieval of relevant verification messages, signup links, one-time codes, and account-related messages needed for researcher-authorized tests.
- Mailbox access must be protected as a sensitive integration: credentials stored securely, access audited, message retrieval limited to the intended test workflow as far as technically possible, and secrets not exposed in general agent context or reports.
- Prefer a dedicated test mailbox or clearly separated aliases/folders where practical. The system must not treat mailbox access as permission to perform unrelated email actions.
- The exact IMAP authentication method, provider compatibility, folder/filter policy, and handling of links/one-time codes remain implementation details.

### RA12 — Test Accounts Created/Controlled by the System (APPROVED WITH BOUNDARIES)
- The system may manage test accounts that it created for the active engagement, or that the researcher explicitly designated as controlled test accounts.
- Within program rules and configured limits, it should be able to perform the account lifecycle and testing actions needed for investigation, including registration, verification, profile/state changes, role changes, and cleanup where supported.
- These permissions apply to the system's own controlled test accounts and resources, not arbitrary third-party accounts, customer data, or other users' identities.
- Account creation volume, use of aliases, email verification, and state-changing actions remain subject to the program's explicit requirements and the global Policy Engine.
- An account being controlled by the researcher does not authorize an otherwise prohibited operation or out-of-scope test.

## 3. Approvals and Execution Controls

### RA13 — Human Approval Classes (APPROVED)
- The suggested approval categories from v0.2 question 12 are accepted: availability-impacting, destructive, high-volume, third-party data/user impact, external infrastructure/callback, ambiguous, or program-restricted operations require approval or denial according to policy.
- The Policy Engine remains authoritative; researcher approval cannot override an explicit program prohibition or out-of-scope status.

### RA14 — Approval Request Content (APPROVED WITH ADDITION)
- Approval requests should include the proposed operation/request, target, hypothesis, evidence/context, policy decision, expected outcome and impact, risk, and rollback/cleanup plan when applicable.
- The request should also explain whether a stronger or safer alternative exists, compare relevant alternatives, and why the proposed operation is the best fit for the current research context.
- Approval remains one-use, context-bound, expiring, and non-transferable to materially different operations.

### RA15 — Test-Account Operational Control (APPROVED WITH BOUNDARIES)
- The system has broad operational control over test accounts it created or the researcher explicitly designated for the engagement, so that realistic multi-user/role/workflow testing can be performed.
- This does not grant access to third-party accounts or remove program rules, scope boundaries, impact controls, rate limits, or approval requirements.
- Any operation that affects other users, shared production state, availability, or prohibited areas continues through policy and approval checks.

### RA16 — Rate Limits and Emergency Controls (APPROVED)
- Configurable engagement-, host-, endpoint/operation-class-, and agent-level rate/concurrency limits are required, with centrally enforced hard ceilings.
- Global kill switch and engagement-level pause are required.
- Emergency stop should prevent new operations and interrupt/cancel in-flight work where technically possible; operations that cannot be interrupted must remain visible and audited.

## 4. Multi-Agent Architecture and Intelligence Roles

### RA17 — Specialist Agent Roster (APPROVED BASELINE)
- The proposed specialist roles are accepted as a V1 baseline:
  - Recon & Surface Mapping
  - Application Understanding
  - Authentication & Session
  - Authorization & IDOR
  - API Security (REST/GraphQL)
  - Business Logic & Workflow
  - File Handling
  - Injection & Client-side
  - Misconfiguration
  - Verification Support
- The roster is not a fixed always-on set; Orchestrator may create, pause, resume, redirect, merge, or retire roles based on evidence, workload, and priority.

### RA18 — Methodology Research Agent (APPROVED)
- Add a specialist agent whose function is to research relevant public methodologies, technical writeups, reports, hunting tips, vulnerability-class guidance, and testing approaches when the main investigation needs them.
- Example: while the main system investigates XSS, this agent researches modern XSS hunting methodology, context analysis, framework behaviors, relevant writeups, and approaches that may help with the current investigation.
- The role is general across vulnerability classes, not XSS-specific.
- It synthesizes researched material into actionable, contextualized methodology proposals for the main investigation and links each recommendation to sources/provenance.
- It does not blindly copy payload lists or execute target-side tests on its own. The main investigation/Orchestrator decides whether a proposal is applicable and schedules any authorized validation.
- External research must not disclose secrets, private evidence, credentials, or sensitive non-public target details to public services.

### RA19 — Overlooked-Opportunity / Blind-Spot Research Agent (APPROVED)
- Add a second background research role focused on finding less obvious, commonly overlooked attack surfaces, approaches, relationships, and test ideas that may be missed by conventional hunting.
- It may use public technical discussions, research articles, writeups, and community knowledge (including relevant public discussion platforms) to generate candidate opportunities.
- It must connect those ideas to the actual active engagement context and application understanding, rather than returning generic tips.
- Output is a set of reasoned candidate hypotheses/opportunities with source references, applicability, prerequisites, and proposed safe validation steps.
- It cannot treat a public tip as proof of a target vulnerability or bypass the Policy Engine.
- It must avoid sharing confidential engagement material with public sources.

### RA20 — Agent Independence and Cross-Agent Synthesis (APPROVED)
- Specialist agents maintain distinct task contexts and may form independent hypotheses.
- Shared Evidence and Leads are available with provenance; an agent must not treat another agent's conclusion as established fact without evaluating its evidence.
- Add a Cross-Agent Synthesis & Correlation capability to identify relationships, contradictions, duplicate work, cross-feature patterns, and potential vulnerability chains.
- Recommended implementation: an event-driven synthesis role/service invoked when significant discoveries, conflicts, related Leads, or multi-agent results arise—not a permanently running agent that consumes resources continuously.
- The Orchestrator remains the sole control-plane authority for scheduling, task assignment, lifecycle, and policy decisions. The synthesis capability advises and correlates; it does not become a second Orchestrator.

### RA21 — Shared Tool/MCP Availability (APPROVED WITH CENTRAL ENFORCEMENT)
- Researcher preference is for agents to have access to the common tool and MCP catalog available to the system, rather than imposing narrow role-based tool catalogs by default.
- This does not mean unrestricted execution. Every tool/MCP/local action must be evaluated by central policy and tool-execution controls; outbound HTTP remains subject to the mandatory Request Policy Gateway.
- Sensitive integrations such as mailbox access and credential stores must still enforce operation-level authorization, secret isolation, and audit logging.
- Tool/MCP calls must not create a route around the Scope & Authorization Policy Engine.

### RA22 — Conflict Resolution (APPROVED)
- Agent conflicts are retained with their supporting evidence and reasoning.
- Independent verification is preferred over majority voting.
- Methodology Research may identify a test or method that resolves a disagreement; the Verification role performs or coordinates authorized validation.
- The researcher may intervene, provide additional context/evidence, direct a specific test, or decide how to proceed, but cannot authorize an operation forbidden by policy.

## 5. Investigation State, Leads, and Verification

### RA23 — Structured Investigation Plans (APPROVED)
- Investigations should include objective, hypothesis, context, prerequisites, plan, proposed operations, expected results, success/failure criteria, evidence requirements, risk classification, dependencies, status, and next steps.
- Level of detail may scale with investigation complexity, but the core information must remain traceable.

### RA24 — Hypothesis and Operational States (APPROVED)
- Retain `CONFIRMED`, `DISPROVEN`, and `UNRESOLVED` as core hypothesis outcomes.
- Add operational states where useful (for example `BLOCKED`, `AWAITING_APPROVAL`, `STALE`, `NOT_APPLICABLE`) without confusing operational status with the underlying hypothesis conclusion.

### RA25 — Lead Future-Use Intelligence (APPROVED)
- The proposed Lead fields in v0.2 question 25 are accepted.
- Add explicit fields/relationships describing potential future usefulness: related features/endpoints, other relevant areas of the same target, reusable security concepts or methodology, possible dependencies, possible chain relationships, follow-up hypotheses, and conditions that could make the Lead valuable later.
- These future-use associations must be labelled as potential/candidate relevance, not established fact.
- Target-specific Leads remain distinguishable from generalized Pattern Knowledge.

### RA26 — Nonlinear Investigation and Revisit Logic (APPROVED; REAFFIRMED)
- Investigation is explicitly non-linear. It may advance, regress, branch, repeat, pause, merge, or revisit earlier stages when new evidence justifies it.
- New findings may cause the system to return to Recon, Enumeration, Application Understanding, Hypothesis Generation, or another earlier phase.
- Event-driven Revisit Logic is accepted; the system should reopen/re-evaluate only related Leads and hypotheses whose dependencies or assumptions are affected, rather than repeatedly scanning all prior work.
- Every regression/revisit records the triggering evidence, reason, affected state, and resulting decisions.
- Loop-prevention controls remain mandatory.

### RA27 — Loop Prevention and Investigation Closure (APPROVED)
- Attempt history, operation/hypothesis deduplication, similarity checks, evidence-based repetition, revisit conditions, cooldowns where appropriate, and budget limits are accepted.
- Branch closure criteria from v0.2 question 28 are accepted.
- A branch with no justified next step may pause/close operationally while retaining unresolved state, evidence, and Leads. It can reopen when new evidence or researcher direction justifies it.
- Do not misrepresent a paused, blocked, or unresolved branch as disproven.

### RA28 — Verification Required for Discoveries (APPROVED)
- Every agent that discovers a potential issue must perform an initial recheck/validation of its own observation before presenting it as a credible candidate.
- Independent verification by another agent or verification process is preferred when resources permit, especially for higher-impact or ambiguous findings.
- The original discovery agent's recheck does not replace independent verification when independent review is warranted.

### RA29 — Practical Security Impact and Attacker-Capability Test (APPROVED)
- Verification must establish more than an anomalous response or theoretical weakness.
- The finding should be expressible as a concrete attacker-capability statement:
  - "As an attacker with [defined prerequisites/access], I can [specific unauthorized action/capability] against [asset, data, function, or users], demonstrated by [reproducible POC], causing [real security/business impact]."
- The system should establish a real and relevant impact and a POC that supports the claim. The exact supporting criteria scale by vulnerability class; not every vulnerability requires the same checklist or the same kind of impact.
- Distinguish technical weakness, demonstrated exploitability, impact, and reportability.
- Do not overstate impact or severity beyond what the POC and evidence demonstrate.

### RA30 — Critic and Confidence Assessment (APPROVED)
- Critic adversarial review is accepted as described in v0.2 question 31.
- Confidence must be explainable and evidence-based, reflecting evidence quality, reproducibility, alternative explanations, dependencies, and limitations—not merely a model-generated score.
- Critic cannot delete or silently rewrite raw evidence, and cannot silently close findings.

## 6. Evidence, Memory, and Vulnerability Chains

### RA31 — Evidence and Sensitive Data Controls (APPROVED)
- The Evidence Storage Security controls proposed in v0.2 question 33 are accepted.
- Sensitive evidence handling from question 34 is accepted: explicit access controls, masking in working contexts where feasible, audited access, and clear retention/deletion rules, while preserving the integrity and governance of original raw evidence.
- The four approved memory layers remain the V1 baseline.
- Cross-target learning uses validated abstraction and provenance; target-specific facts and permissions do not transfer implicitly.
- Retrieval should prioritize relevant target context, related Leads/evidence, dependencies, and validated patterns.

### RA32 — Vulnerability/Lead Chaining (APPROVED)
- Leads and confirmed vulnerabilities may be related or chained when there is a technically justified path to a stronger combined impact.
- Chaining is optional, not a mandatory step for every finding.
- Preserve each component vulnerability/Lead independently, including its own evidence, status, preconditions, and standalone impact.
- Represent potential chains as relationships with explicit prerequisites and dependencies.
- Validate the combined path and its aggregate impact independently, and only within authorized scope and policy.
- Do not exaggerate severity or assume that two weaknesses combine successfully without a reproducible chain.
- A chain may produce a stronger composite finding while preserving independently reportable component findings where appropriate.

## 7. Scheduler and Token Effectiveness

### RA33 — Scheduler Prioritization (APPROVED)
- Existing scheduler inputs are accepted.
- Add practical feasibility/ease of execution and the realistic attack scenario: required attacker access, prerequisites, complexity, reliability, and the likelihood that the proposed test can actually demonstrate the hypothesis.
- Scheduler remains evidence-driven and explainable; it must balance expected information gain, security impact, cost, operational risk, false-positive likelihood, dependencies, and target focus.
- Starvation prevention is accepted.

### RA34 — Token Effectiveness, Not Token Minimization (APPROVED REFINEMENT)
- The primary objective is effective use of model tokens and calls, not simply minimizing token consumption.
- Optimize for useful research progress and information gain per unit of model/tool cost, while spending more resources when deeper reasoning or verification is justified.
- Use context management, traceable compression, deduplication, task/call selection, evidence references, cache freshness, dynamic budgets, and concurrency management.
- Preserve raw evidence outside compressed context; summaries must link back to source evidence and must not silently discard material facts.
- Token/resource optimization must never weaken scope enforcement, safety, verification, or report quality.
- The former Token Saver ON/OFF framing is secondary to adaptive efficiency and effectiveness; user-configurable limits remain useful.

### RA35 — Reliability and Recovery (APPROVED)
- Resource limits, provider/tool failure handling, checkpointing, bounded retries, recovery, and freshness/integrity checks proposed in v0.2 questions 42–44 are accepted.
- Failure of a provider/tool is not evidence that a vulnerability does not exist.
- After restart, reconstruct persisted state and validate policy version, operation status, evidence integrity, and context freshness before resuming; do not blindly replay prior requests.

## 8. Reporting and Researcher Interaction

### RA36 — Impact-First Report Structure (APPROVED)
- Default report order:
  1. Business Impact
  2. Summary
  3. Reproduction Steps
  4. POC
  5. Remaining report sections (affected asset, vulnerability details/class, prerequisites, evidence references, limitations, severity rationale, remediation, and any platform-required fields).
- The exact order/template adapts to the target Bug Bounty platform and program requirements while preserving material information.

### RA37 — POC Transparency (APPROVED)
- The POC must clearly and honestly show the triager what was done and what the evidence demonstrates.
- Do not hide, omit, or obscure important reproduction actions, prerequisites, exploit steps, relevant requests/responses, or limitations to make a report appear cleaner or more impactful.
- Separate reproducible steps from supporting POC artifacts where useful: requests/responses, screenshots, recordings, logs, test-account roles, and output.
- Redact credentials, live secrets, and unrelated personal data safely without concealing material security behavior.
- Every impact claim must be traceable to the demonstrated POC/evidence.

### RA38 — Report Readiness and Researcher Dashboard (APPROVED)
- Report Readiness Checklist is accepted.
- System prepares draft reports and does not submit them to a platform without explicit researcher authorization.
- A browser-accessible dashboard is approved for viewing and controlling active engagement, recon/asset inventory, investigation tree, agents, Leads, hypotheses, evidence, approval requests, policy decisions, findings, reports, timeline, blockers, notifications, and resource usage.
- Notifications for significant events are accepted and should be configurable.

### RA39 — Researcher Command Interface (APPROVED CONCEPT)
- Researcher may direct, pause, resume, stop, redirect, prioritize, provide evidence/context, request a vulnerability-class/method investigation, challenge a hypothesis, or request verification/Critic review.
- Add a Researcher Command Intake capability that receives natural-language researcher instructions and routes them to the Orchestrator as structured commands.
- Recommended implementation is a lightweight interface/service with an optional LLM-based intent parser, not an independent autonomous control-plane agent.
- The Orchestrator remains responsible for task changes and scheduling; the Policy Engine remains authoritative for authorization.
- The system should not stop all unrelated valid work merely because the researcher sends a command; the Orchestrator determines whether the command affects current work and how to integrate it safely.
- If a command is ambiguous or would materially change a sensitive operation, ask for clarification/approval rather than guessing.

### RA40 — Researcher Handoff (APPROVED)
- The `AWAITING_RESEARCHER` handoff should include completed work, attack-surface coverage, confirmed findings, Leads, active/disproven/unresolved hypotheses, evidence references, blockers, stop reasons, human-required decisions, and suggested next steps.
- Researcher can direct the next task or method, provide information/evidence, or approve switching to another engagement.
- The system does not auto-switch engagements.

## 9. Local Deployment, Interfaces, and Private Repository

### RA41 — Local-First Execution (APPROVED)
- The system is intended to run locally under the researcher's control; the core orchestrator, policy enforcement, evidence store, investigation state, and dashboard backend are local components.
- Runtime integration should support Claude Code, OpenCode, and a direct terminal/CLI execution path through replaceable adapters.
- These are execution/model-runtime integration options, not separate product architectures. Core system logic remains independent of a single runtime.
- A local browser dashboard is required and should be reachable from the researcher's local machine through a local host address.
- Default network binding should be loopback/local-only. LAN exposure or remote access must be an explicit, secured configuration rather than a default.
- "Local-first" does not automatically mean fully offline: model-provider calls and public methodology/recon research may require internet access. Data sent to external model providers or public research sources must follow explicit privacy, redaction, and provider settings. Fully local model support can remain an extensibility option.

### RA42 — OS and Execution Isolation (INFERRED BASELINE; FINAL OS OPEN)
- Keep the core architecture portable across host operating systems.
- Use an isolated Linux-compatible execution environment (for example containers or a VM) as the preferred initial path for security tooling and separation from the host, subject to implementation testing.
- Exact host OS, container runtime, VM choice, and installation packaging remain open implementation decisions; do not silently lock the project to one OS.

### RA43 — Private GitHub Repository (APPROVED)
- The project will be maintained in the researcher's private GitHub repository.
- Repository should contain source code, architecture/decision records, documentation, safe example configurations, tests, and setup instructions.
- Secrets, provider API keys, mailbox credentials, cookies, tokens, private evidence, and real engagement data must not be committed to Git.
- Provide secret-safe configuration templates and ensure local data/evidence directories are ignored or separately encrypted/protected.
- Repository privacy is not a substitute for secret management or evidence protection.

### RA44 — Testing and Build Strategy (INFERRED FROM RESEARCHER'S ACCEPTANCE/GOALS)
- Implementation should include unit, integration, policy/scope, gateway, redirect/DNS, adversarial bypass, agent simulation, investigation-state, evidence-integrity, recovery, and end-to-end tests.
- Use safe mock targets and authorized labs before any live engagement execution.
- Build order is foundation-first: persistence and core contracts, Scope Model and onboarding, Policy Engine and Request/Tool Gateways, Evidence Store, engagement/recon/asset intelligence, investigation and agent orchestration, Lead Intelligence, verification/Critic, reporting, dashboard, then optimization.
- Agents must not be treated as the foundation that can be made safe later; authorization, evidence, and execution controls precede autonomous live testing.

### RA45 — V1 Success Criteria (INFERRED BASELINE)
V1 should be considered useful for controlled, authorized engagements only when it can:
- Onboard a real program and create a researcher-approved Engagement Policy.
- Perform deep, bounded recon and enumerate candidate web assets.
- Filter and classify all candidates against scope, retaining provenance and blocking unresolved/out-of-scope active tests.
- Rank in-scope assets and maintain an engagement-wide attack-surface model.
- Revisit recon/enumeration during hunting when justified.
- Maintain persistent investigations, raw evidence, Leads, hypotheses, and state.
- Run bounded multi-agent investigations with shared tools under central enforcement.
- Use methodology and overlooked-opportunity research to improve investigation quality.
- Verify discoveries, establish practical attacker impact, and support optional vulnerability chains.
- Produce transparent, impact-first report drafts.
- Pause/resume/recover and accept researcher commands through terminal and dashboard.
- Pass policy/gateway bypass tests and safe end-to-end tests before live use.

## 10. Corrections to Earlier Interpretations

The following clarifications supersede any narrower or conflicting reading in earlier summaries:
- **Strict Target Focus** means one active Bug Bounty Program/Engagement at a time, not one domain at a time.
- All verified in-scope web assets in that engagement are available to the recon and hunting strategy.
- Asset switching inside the same engagement is allowed and expected when evidence and priorities justify it.
- Recon/Enumeration remains callable throughout Hunting; the investigation state machine is deliberately nonlinear.
- Deep Recon is a major strategic phase, not a quick preliminary scan.
- Potential vulnerability impact prioritizes resolving scope uncertainty but never overrides authorization.
- Agents may share the common tool/MCP catalog, but central operation-level policy enforcement remains mandatory.
- The Orchestrator remains the sole control-plane authority; Cross-Agent Synthesis correlates and advises.
- The two research roles (Methodology Research and Overlooked-Opportunity Research) are distinct from target-testing agents and do not prove target vulnerabilities by researching public content.
- Token use is optimized for effectiveness and research value, not minimized at the expense of quality.
- POC transparency is mandatory: do not hide material steps or evidence from the triager.
- Test-account control is broad only for researcher-controlled accounts, subject to program rules and global safety constraints.
- The planned product is local-first, supports Claude Code/OpenCode/terminal adapters, includes a local browser dashboard, and is maintained in a private GitHub repository.

## 11. Remaining Open Design Items

The questionnaire responses resolved the high-level preferences, but implementation still requires detailed design and explicit decisions for:
1. Exact Scope Model grammar and matching precedence (wildcard parsing, path normalization, IDN/case/trailing-dot handling, exclusions precedence, URL canonicalization).
2. Recon source taxonomy and execution policy: passive vs active discovery, permitted scanners, rate profiles, coverage metrics, stopping/diminishing-return criteria, and evidence provenance.
3. Asset scoring formula and how it updates as new information appears.
4. Exact state machine, event schema, branch lifecycle, checkpoints, and resume semantics.
5. Agent contracts, message formats, tool invocation contracts, and context isolation.
6. Methodology/Overlooked-Opportunity research source policy, source-quality scoring, citations, freshness, and privacy controls.
7. Tool/MCP gateway design beyond HTTP, including shell commands, browser, mailbox, local files, and connector actions.
8. Test-account manager, alias rules, IMAP integration, secret vault, and data lifecycle.
9. Evidence store schemas, encryption/key management, backup, retention, export, and redaction implementation.
10. Lead schema, relationship graph, chain representation, and future-use retrieval.
11. Verification rubrics by vulnerability class and report-readiness scoring.
12. Impact/severity reasoning and how to map demonstrated impact to program-specific severity guidance.
13. Token-effectiveness metrics, model/runtime routing, context budgeting, and cache invalidation.
14. Dashboard/CLI information architecture, local authentication, notifications, and researcher-command protocol.
15. Deployment packaging, supported host OS, isolation runtime, installation/update flow, and private-repository layout.
16. Detailed MVP milestones, acceptance tests, and implementation sequencing.

These are design/build details, not reasons to reopen already approved principles unless a concrete conflict is discovered.


---

# v0.4 — Recon Engine Direction Decisions

> **Decision status:** This section records the researcher's answers to the 44-question Reconnaissance, Scope Validation, and Asset Strategy questionnaire, plus the explicit Browser Traffic Capture addition. It establishes the direction and boundaries of the Recon subsystem. It does **not** claim that the detailed lifecycle, crawler behavior, data schemas, or implementation choices are fully specified; those are the subject of the next questionnaire.

## 12. Recon Strategy and Operating Philosophy

### RE01 — Balanced Coverage Across Main and Underexplored Assets (APPROVED)
- The system's objective is to discover **valid, non-duplicate vulnerabilities with real security/business impact**, not to maximize the number of discovered assets or endpoints.
- Recon is strategically important because it can expose overlooked applications, APIs, features, and attack surfaces that may receive less attention from other researchers.
- This does not mean neglecting the program's primary applications or the assets most obviously associated with the program.
- Every known in-scope web asset receives baseline reconnaissance. Main/primary assets remain in the active coverage and prioritization model while less-explored assets can receive increased priority when evidence suggests meaningful opportunity.
- Prioritization must balance attack-surface opportunity, likely impact, asset importance, current coverage, feasibility, and investigation cost.
- The system must not claim to know what other hunters have or have not tested unless it has reliable evidence. It may identify areas that are underexplored **within its own recorded coverage** or that appear less documented/visible.

### RE02 — Multi-Stage, Iterative Reconnaissance (APPROVED)
- Recon uses multiple passes and stages, including discovery, DNS/infrastructure mapping, web-service identification, technology fingerprinting, URL/endpoint discovery, application/feature mapping, authentication-surface discovery, API discovery, relationship mapping, and gap analysis.
- Recon results are correlated and deduplicated across sources and passes.
- Each pass is recorded so the system can compare new results, changed assets, stale observations, and diminishing returns.
- Recon remains callable during Hunting and can be revisited when new evidence, Leads, hypotheses, or coverage gaps justify it.

### RE03 — Broad Discovery, Web-Focused Mission (APPROVED WITH SCOPE CLARIFICATION)
- Use all relevant discovery categories and sources discussed in the questionnaire, subject to program authorization and the central Policy Engine.
- The product remains **Web Bug Bounty focused**. DNS and infrastructure intelligence are included where they help discover, classify, relate, or validate web assets.
- Collecting relevant DNS records does not expand V1 into a separate email-security or general network-pentesting product.
- Supporting records may include A, AAAA, CNAME, NS, TXT, MX when useful, DNS history, TTL, and observed changes. The exact collection policy and active/passive source controls remain to be designed.

### RE04 — Asset History and Provenance (APPROVED)
- Preserve first-seen/last-seen information, discovery source, verification history, DNS and hosting relationships, technology observations, endpoint changes, and relevant state transitions.
- Historical observations must not be represented as proof that an asset or behavior is currently live, in scope, or authorized for active testing.
- Asset and observation records must retain source provenance and confidence.

## 13. Recon Subsystem Boundary and Orchestration

### RE05 — Dedicated Recon Engine Under the Main Orchestrator (APPROVED DESIGN CHOICE)
- Recon is a **dedicated subsystem** under the Main Orchestrator, rather than a separate top-level autonomous control plane.
- It owns Recon task planning, discovery queues, coverage state, Recon history, asset-intelligence updates, and Recon-specific worker coordination.
- It may use specialized workers/agents for subdomain discovery, DNS/infrastructure intelligence, web crawling, browser-traffic analysis, JavaScript/documentation discovery, and application mapping. This list is extensible, not a fixed roster.
- The Main Orchestrator retains global scheduling and control-plane authority. Recon workers inherit the same or narrower permissions and cannot override the Policy Engine or Request Policy Gateway.
- Recon shares the Asset Registry, Evidence Store, Shared Knowledge, Lead Intelligence, and policy services with Hunting.
- Recon can continue in bounded/background work while Hunting is active, subject to resource-aware scheduling and no starvation of high-value investigations.

## 14. Recon Depth Profiles

### RE06 — Researcher-Selectable Recon Depth (APPROVED)
The researcher selects one of three Recon depth levels for an Engagement:

1. **Quick Recon** — lower-cost, bounded initial discovery and baseline coverage. Intended to establish the known asset landscape and identify obvious next steps.
2. **Standard Recon** — broader source correlation, deeper crawling and application mapping, authenticated coverage where available, and more complete endpoint/feature discovery.
3. **Deep Recon** — broadest practical discovery and enumeration, deeper crawl exploration across application states and roles, more extensive traffic analysis, repeated gap-driven passes, and richer relationship mapping.

- Depth controls breadth, persistence, crawl depth, source/tool diversity, analysis effort, and resource allocation.
- Depth **does not** modify authorization, scope, prohibited techniques, approval requirements, rate limits, or other Engagement restrictions.
- The depth level is an Engagement-level setting. Per-asset or per-application overrides are a candidate capability, but are not yet approved as a required feature.
- A default level (Standard is the current recommendation) remains a configurable design decision; the researcher has approved the three-level model, not a mandatory default.
- Exact per-level behavior, budgets, concurrency, crawl limits, and stopping thresholds remain OPEN for the next design phase.

## 15. Browser Crawling and Full Traffic Capture

### RE07 — Browser-Driven Application Crawling (APPROVED DIRECTION)
- The system must crawl and navigate the authorized web application rather than relying only on externally enumerated URLs or static endpoint lists.
- As it opens pages and navigates through application states, it records the browser activity and associated network traffic.
- The crawl should help reveal application behavior and attack surface that is not directly visible in the user interface, including background API calls and resources loaded dynamically.
- Crawl coverage should be tied to page visits, navigation context, browser session, and the researcher-controlled account/role used.
- Detailed navigation strategy (links, SPA routes, tabs, forms, pagination, stateful workflows, interaction depth, and crawl stopping rules) remains OPEN.

### RE08 — Capture All Observable Browser Network Traffic Without Content-Based Filtering (APPROVED)
- During controlled crawling, capture every observable request and corresponding response generated by browser activity, without filtering by resource type, URL appearance, HTTP method, status code, or whether the request is visible in the page UI.
- This includes, where observable: document requests, scripts, stylesheets, images and other resources, `fetch`, `XMLHttpRequest`, background/API calls, redirects, CORS preflight, and WebSocket handshakes/messages. Other browser network channels (for example EventSource/SSE, service-worker-mediated traffic, and browser cache behavior) must be evaluated during detailed implementation design so limitations are explicit.
- Capture relevant request/response components: URL, method, status, headers, cookies, query parameters, body, timing, initiator/source when available, redirect relationship, page/visit context, browser session, and account/role context.
- Pair each response with its originating request where possible. Preserve unmatched, failed, cancelled, blocked, or otherwise incomplete network events with an explicit state rather than silently dropping them.
- No content-based filtering is permitted at the collection stage. Relevance classification and prioritization occur **after** raw capture.
- This is a requirement for traffic generated or observed by the controlled browser crawl, not a mandate to generate arbitrary traffic or probe destinations.

### RE09 — Mandatory Scope and Request-Gateway Enforcement for Browser Traffic (APPROVED; DERIVED FROM EA05/EA06)
- Every outbound browser request must pass the already-approved Request Policy Gateway. Browser navigation, redirects, page resource loads, scripts, background API calls, and other browser-originated requests must not have a direct execution path around the gateway.
- The gateway evaluates each destination and operation using the active Engagement Policy, scope, program requirements, limits, and approval state.
- Out-of-scope or otherwise denied requests must not be sent. A blocked attempt may be recorded as a policy event with its intended destination and reason; the system must not fabricate a response or imply the destination was contacted.
- If a gateway or policy check is unavailable, browser egress fails closed.
- “Capture everything” means preserve all traffic the authorized browser is permitted to send and all observable responses; it does not supersede authorization or allow following an unauthorized redirect.

### RE10 — Raw Traffic Evidence and Analysis Separation (APPROVED)
- Raw request/response evidence is preserved in the Evidence Store according to EA01/EA02, with immutable evidence records, hashes, provenance, and links to the relevant Engagement, target, browser session, page visit, operation, and investigation.
- Analysis, indexing, summaries, endpoint extraction, and security observations are derived artifacts and must link back to the original evidence. They never replace or silently alter the raw capture.
- Every captured record receives baseline parsing/indexing. Deeper model-based or specialist analysis is scheduled by relevance, expected information gain, impact potential, uncertainty, and resource cost; the system does not need to make an expensive model call for every request individually.
- Low-priority records remain retained as evidence and remain searchable/retrievable for future investigations. Low priority is not a deletion rule.
- HAR may be provided as a convenient export/interchange artifact, but it is not the sole canonical evidence format and must not be assumed to preserve every browser/network detail.
- Credentials, session cookies, tokens, PII, and sensitive response data require protected storage and controlled access. Derived views and ordinary agent context should use redaction/minimization as appropriate without corrupting the protected original evidence.

## 16. Recon Workspace and File Organization

### RE11 — Structured Recon Workspace Per Engagement (APPROVED REQUIREMENT; DIRECTORY LAYOUT PROVISIONAL)
- Each Engagement must have a predictable, organized Recon workspace. Files must be grouped by purpose and linked to canonical records/evidence IDs rather than scattered or duplicated arbitrarily.
- The Evidence Store remains the authoritative source for immutable raw evidence. Files in the Recon workspace are indexes, exports, derived analysis, organized views, or references to canonical evidence.
- Proposed initial layout (subject to implementation refinement):

```text
recon/
├── README.md
├── engagement/
│   ├── engagement.json
│   └── recon-status.json
├── scope/
│   ├── source-material/
│   ├── parsed-rules/
│   └── policy-history/
├── assets/
│   ├── asset-registry.jsonl
│   ├── domains/
│   ├── subdomains/
│   └── unresolved-assets/
├── infrastructure/
│   ├── dns/
│   ├── ip-host-mapping/
│   └── technology-fingerprints/
├── discovery/
│   ├── sources/
│   ├── urls/
│   └── javascript-and-docs/
├── browser-traffic/
│   ├── sessions/
│   │   └── <session_id>/
│   │       ├── session.json
│   │       └── page-visits/
│   │           └── <visit_id>/
│   │               ├── page.json
│   │               ├── requests.jsonl
│   │               ├── responses.jsonl
│   │               ├── raw/
│   │               │   ├── <request_id>.req
│   │               │   └── <request_id>.res
│   │               └── export.har
│   └── traffic-index.jsonl
├── endpoints/
├── applications-and-features/
├── authentication-and-workflows/
├── analysis/
│   ├── traffic-analysis/
│   ├── relationships/
│   └── security-observations/
├── coverage-and-gaps/
├── leads/
└── reports/
```

- The exact physical layout, database/object-store mapping, naming conventions, rotation, export strategy, and size management remain OPEN.

## 17. Recon and Hunting Integration

### RE12 — Persistent Recon with Incremental Handoff (APPROVED)
- Recon is not a one-time phase that ends permanently before Hunting begins.
- Initial Recon may reach a readiness state and hand useful coverage to Hunting while known gaps remain.
- New discoveries update the Asset Registry, Application Map, endpoint inventory, coverage state, and relevant Leads.
- Recon may be triggered again when new domains, subdomains, API hosts, endpoints, features, relationships, evidence, stale observations, policy changes, or investigation needs justify it.
- New information should update affected priorities and investigations incrementally; do not restart all Recon from zero unless there is a concrete reason.
- Recon must not monopolize resources or starve high-value active investigations.

### RE13 — Readiness and Completion Are Coverage-Based, Not “Everything Found” (APPROVED DIRECTION)
- The system reports initial Recon readiness using coverage by discovery category, asset/scope classification, application and API understanding, browser-crawl coverage, traffic-capture coverage, authentication/role coverage where available, unresolved items, evidence freshness, and expected information gain from another pass.
- New-result rate/diminishing returns is one signal, not the sole completion condition.
- A readiness report should expose what is known, what remains unknown, why work stopped or paused, and which gaps could materially affect Hunting.
- The exact readiness thresholds and per-depth completion rules remain OPEN.

### RE14 — Asset Registry, Application Map, and Leads Stay Connected (APPROVED)
- Recon output is not a collection of disconnected lists. Assets, applications, features, endpoints, roles, workflows, browser visits, traffic records, and Leads should be connected through traceable relationships.
- Observed facts must be distinguished from inferred relationships and hypotheses.
- Useful verified observations may become Leads even when they do not yet prove an exploitable vulnerability or reportable finding, consistent with D12.

## 18. Recon Questionnaire Response Traceability

The following records the disposition of the previous 44-question questionnaire. “Approved” means the response accepted the proposed direction; implementation specifics may still remain open.

| Questionnaire | Recorded disposition |
|---|---|
| Q1 | Clarified: pursue impactful, non-duplicate vulnerabilities while maintaining coverage of primary and less-explored in-scope assets. |
| Q2–Q11 | Accepted the proposed multi-stage Recon, broad discovery sources, cross-tool correlation, custom wordlists, historical/public sources, app-driven discovery, and authorized source-assisted discovery. |
| Q12 | Web-focused system; retain DNS/infrastructure intelligence where useful to web asset discovery and relationships. |
| Q13–Q21 | Accepted the proposed DNS relationships, takeover indicators within authorization, infrastructure classification, web asset categories, permitted non-standard ports, confidence-aware fingerprinting, clustering, endpoint discovery, and authenticated crawling. |
| Q22–Q26 | Accepted Application Map, feature/relationship/workflow modeling, and researcher-controlled accounts/roles. |
| Q27–Q31 | Accepted Asset Registry, granular scope matching, unresolved scope state, separate scope/eligibility states, and asset/operation-specific policies. |
| Q32–Q35 | Accepted multi-dimensional prioritization, hierarchical priorities, and explainable/researcher-adjustable decisions. |
| Q36–Q40 | Accepted event-driven Recon revisits, resource-aware background Recon, incremental updates, hybrid readiness criteria, and a Recon/Hunting readiness report. |
| Q41 | Delegated architectural choice: dedicated Recon subsystem under the Main Orchestrator. |
| Q42–Q43 | Accepted cross-target reusable patterns with provenance/target isolation and useful public company/product intelligence. |
| Q44 | Added researcher-selectable Quick, Standard, and Deep Recon levels. |

## 19. Superseded or Clarified Earlier Recon Interpretations

- Recon prioritization must not mean ignoring the main application in favor of obscure assets. Maintain baseline coverage and continued visibility for all known in-scope web assets, then prioritize adaptively.
- Recon's goal is not asset enumeration for its own sake; it is to improve the probability of finding real, reproducible, non-duplicate security impact.
- “No filtering” applies to browser traffic collection and evidence retention before analysis. It does not grant permission to send unauthorized traffic or bypass the Request Policy Gateway.
- Traffic analysis may prioritize records, but the original permitted traffic remains preserved and retrievable.
- The Recon directory tree is an initial organization proposal, not a frozen storage implementation.
- The three depth levels affect the amount and depth of Recon work, never the authorization boundary.

## 20. Recon Workflow Questionnaire — Superseded by v0.5

This section originally identified the operational Recon lifecycle and contracts as the next open design pass. The researcher subsequently accepted all proposed defaults in the 59-question Recon Workflow questionnaire. The resulting decisions are recorded in Sections 21–31 below. Those sections supersede this earlier “remaining work” list at the architecture-decision level. Low-level implementation details remain open where explicitly noted.


# v0.5 — Recon Workflow Decisions (Researcher Approved)

> **Approval record:** The researcher explicitly approved the proposed defaults for all 59 questions in the Recon Workflow questionnaire. The decisions below capture those accepted directions. Approval of an architectural direction does not mean that exact numeric limits, concrete tools, final schemas, or implementation libraries have already been selected.

## 21. Recon Lifecycle and Orchestration

### RW01 — Automatic Recon Startup After Engagement Authorization (APPROVED)
- Recon starts automatically once the Engagement Policy has been validated and activated, required program-specific requirements have been configured, and the Engagement is ready to operate.
- Selecting an Engagement or discovering a candidate asset alone does not authorize execution. The active policy and Request Policy Gateway remain mandatory prerequisites.
- The researcher selects the initial Recon depth at Engagement setup, subject to later per-asset overrides.

### RW02 — Dependency-Aware Stages With Parallel Execution (APPROVED)
- Recon follows a logical multi-stage pipeline, but stages that do not depend on each other may run concurrently.
- Example: passive subdomain discovery and permitted DNS intelligence collection can proceed in parallel; Application Mapping consumes relevant results from discovery and crawling.
- The orchestrator tracks dependencies and prevents a downstream task from treating missing prerequisites as completed work.
- Stage order is adaptive when new evidence requires an earlier stage to be revisited.

### RW03 — Durable Checkpoints and Resume (APPROVED)
- Each stage persists its inputs, outputs, status, timestamps, tool/source provenance, errors, and continuation state.
- After a crash, interruption, pause, or restart, the system resumes from the last valid checkpoint where possible rather than repeating the entire Recon run.
- Re-execution that produces new evidence creates new records; it does not overwrite prior evidence or silently rewrite history.

### RW04 — Researcher Intervention During Recon (APPROVED)
- The researcher may provide context, add candidate assets or URLs, supply accounts/materials, reprioritize tasks, pause/resume work, or stop a specific task through the Dashboard or CLI.
- Researcher input may refine the investigation objective and priorities, but cannot weaken the global authorization boundary through an ordinary Recon command.
- Any intervention that changes scope, permissions, policy, or mandatory program requirements must follow the established policy-change and confirmation workflow.

### RW05 — Readiness Is a Handoff State, Not Exhaustive Completion (APPROVED)
- Recon does not require proof that every possible asset, page, route, or feature has been found.
- It can reach `INITIAL_RECON_READY` when the minimum configured coverage and readiness conditions are met, while gaps and background tasks remain visible.
- Recon remains an ongoing capability after Hunting begins; “ready” does not mean “finished forever.”

## 22. Recon Depth Profiles and Resource Control

### RW06 — Six Dimensions Define Recon Depth (APPROVED)
Quick, Standard, and Deep profiles differ across:
1. Number and diversity of discovery sources.
2. Enumeration depth and breadth.
3. Number of pages and application states explored.
4. Browser Traffic Analysis depth.
5. Application Mapping depth.
6. Resource/time allocation.

The profiles change research effort and coverage ambition, not authorization or safety rules.

### RW07 — Engagement Default With Per-Asset Overrides (APPROVED)
- Each Engagement has an overall Recon depth.
- The researcher may set a more specific depth for an application or asset, for example Standard across the Engagement and Deep for the primary application.
- Overrides are explicit, stored, visible, and auditable; they do not silently mutate the Engagement-wide default.

### RW08 — Evidence-Driven Depth Escalation (APPROVED)
- If a lower-depth run discovers indicators that justify deeper work, the system may recommend escalation or raise the priority of the relevant asset/task.
- Automatic escalation is permitted only within the configured autonomy and resource budget. Where the escalation requires additional authorization, materially higher resource expenditure, or a policy-sensitive operation, the system requests the appropriate approval.

### RW09 — Per-Profile Resource Budgets (APPROVED)
- Each depth profile has configurable budgets covering, at minimum, runtime, request volume, discovery-tool usage, Browser Sessions, and model calls.
- Budgets are operational ceilings, not permission grants. Program rate limits, request restrictions, approval requirements, and gateway policy always take precedence.
- Actual consumption and budget exhaustion are reported to the researcher.

### RW10 — Scheduler May Adapt Recon Depth Within Bounds (APPROVED)
- The Scheduler may increase the depth or effort assigned to a specific asset/task when evidence indicates high expected information gain or meaningful security value.
- This adaptation is constrained by the active profile, per-asset override, available budget, autonomy configuration, and authorization policy.
- The Scheduler must record why it escalated, what changed, and the expected value of the additional work.

## 23. Discovery Source Orchestration

### RW11 — Parallel Discovery Groups (APPROVED)
- Discovery sources are grouped by function, such as passive sources, DNS intelligence, search/archive sources, JavaScript/documentation discovery, and active enumeration.
- Independent sources may run in parallel under shared resource scheduling and policy constraints.
- Results are correlated and deduplicated at the intelligence/index layer while retaining each source's provenance.

### RW12 — Provenance and Confidence for Every Discovery Result (APPROVED)
- Each discovered item records its source, collection time, acquisition method, relevant raw evidence/reference, and verification state.
- Confidence is tracked separately from Scope Status and Asset Eligibility. High confidence that an asset exists does not imply that it is in scope or authorized for active testing.
- Independent corroboration may raise confidence; source disagreement remains visible rather than being silently collapsed.

### RW13 — Tool Diversity With Fallbacks, Not Wasteful Duplication (APPROVED)
- Multiple tools may be used for the same discovery task when they provide meaningfully different coverage, validation, or resilience.
- The system defines preferred tools and fallbacks per task and avoids redundant calls whose expected information gain is low.
- Tool selection, execution, and fallback calls remain subject to the shared policy gateway and resource scheduler.

### RW14 — Passive-First Default, Active Discovery When Authorized (APPROVED)
- The default sequence favors passive intelligence before active enumeration.
- Active discovery is not categorically prohibited; it may be used when the relevant asset, operation, technique, rate, and program rules permit it.
- “Passive-first” is a scheduling preference, not an authorization shortcut or a reason to omit useful permitted discovery.

### RW15 — Evidence-Driven Custom Wordlists (APPROVED)
- Custom/generated wordlists may use discovered application, service, environment, API, feature, and naming-pattern information.
- Generated entries are deduplicated, traceable to their source patterns, and prioritized based on expected value.
- Wordlist generation does not itself authorize active requests; all resulting operations must pass policy enforcement.

### RW16 — Retain Historical Discovery With Explicit Freshness States (APPROVED)
- Historical domains, URLs, endpoints, and infrastructure observations remain available as intelligence.
- Historical existence is not treated as current reachability, current scope eligibility, or permission to test.
- The system distinguishes current verified items, historical-only observations, and items whose current state is unverified.

## 24. Scope Validation and Infrastructure Handling

### RW17 — Register Candidate Assets and Evaluate Scope Immediately (APPROVED)
- Newly discovered items are first recorded as candidate assets with provenance, then evaluated against the active Engagement Policy as early as practical.
- Scope evaluation is repeated when relevant policy, DNS, destination, or asset identity information changes.
- Out-of-scope and unresolved items may remain in the intelligence registry, but active interaction is blocked unless separately authorized.

### RW18 — Domain-to-IP Resolution Does Not Transfer Authorization (APPROVED)
- A domain and its resolved IP are separate entities connected by time-bounded DNS evidence.
- Resolving an in-scope domain to an IP does not automatically authorize all services, virtual hosts, tenants, or unrelated domains reachable at that IP.
- Authorization is evaluated against the specific destination and operation under the active rules.

### RW19 — Shared Infrastructure Must Be Classified Conservatively (APPROVED)
- CDN, cloud, hosting, reverse-proxy, SaaS, and other shared infrastructure relationships are recorded and classified.
- A relationship such as CNAME, shared IP, or common provider is not sufficient to include third-party infrastructure in scope.
- The system distinguishes program-controlled assets from provider/shared components and records uncertainty where ownership or authorization is unclear.

### RW20 — Non-Standard Port Discovery Is Conditional (APPROVED)
- Non-80/443 services may be discovered and classified only where the engagement rules and permitted collection methods allow it.
- An in-scope IP does not make every port or service on that IP in scope.
- Active probing is permitted only after destination, port, operation class, and policy checks succeed.

### RW21 — Takeover Indicators Are Intelligence Until a Permitted Action Is Established (APPROVED)
- Potential dangling DNS/subdomain takeover indicators are recorded with supporting DNS/provider evidence and confidence.
- Indicator discovery does not authorize claiming a resource, changing ownership, deploying content, or performing a takeover attempt.
- Any validation beyond permitted non-invasive checks must satisfy the program's rules and approval requirements.

## 25. Browser Crawler Lifecycle and Interaction Policy

### RW22 — Crawl All Known Eligible Web Entry Points (APPROVED)
- The Crawler starts from all known eligible web entry points in the Engagement, not only one primary domain.
- New in-scope entry points discovered during crawling or other Recon tasks may be added to the crawl queue after scope and policy evaluation.
- Crawl seeds and their provenance are retained so coverage can be explained and reproduced.

### RW23 — Isolated Browser Context Per Account/Role (APPROVED)
- Browser contexts are isolated by account/role to prevent cookies, storage, sessions, and state from leaking across identities.
- Each visit and captured network event records the relevant account/role context where known.
- Context isolation is a correctness requirement for authorization comparisons, not merely a convenience.

### RW24 — Public and Authenticated Crawling (APPROVED)
- The Crawler explores public/unauthenticated surfaces and repeats relevant navigation under authorized authenticated accounts and roles.
- Differences between states are recorded and can reveal role-specific features, routes, endpoints, or behaviors.
- Account creation and use remain limited to researcher-controlled/authorized accounts and program conditions.

### RW25 — Adaptive Breadth-First Crawling With Priority (APPROVED)
- The default discovery strategy combines breadth-first exploration with evidence-based prioritization.
- The Crawler first seeks broad route/page coverage, then prioritizes pages, features, and states with higher expected information value.
- New discoveries can change the queue; the Crawler is not restricted to a fixed static URL list.

### RW26 — Single-Page Application Awareness (APPROVED)
- The Crawler recognizes client-side route changes, History API navigation, dynamic rendering, and other transitions that do not require a full document reload.
- Page/route identity and visit history must not rely solely on top-level document requests.

### RW27 — Follow Navigation Structures Within Policy (APPROVED)
- The Crawler may inspect links, tabs, iframes, new windows, and other navigation structures when the resulting destination and operation are permitted.
- New navigation contexts are connected to the originating page/action in the Crawl Graph.
- Repeated navigation and cycles are bounded by loop-prevention and crawl-budget controls.

### RW28 — Form Discovery Is Separate From Form Submission (APPROVED)
- The Crawler records forms, fields, methods, actions, validation cues, and related endpoints.
- Filling fields and submitting forms are distinct operations with separate risk/policy classification.
- Form discovery does not imply permission to submit or change application state.

### RW29 — Read-Only Navigation by Default; State Changes Need Explicit Policy (APPROVED)
- The default Crawler behavior is read-only navigation and observation.
- Actions such as create, delete, invite, pay, cancel, upload, or other state-changing operations require explicit operation-specific permission and may require human approval or be prohibited by program rules.
- Irreversible, destructive, financial, or service-impacting actions are not performed merely to improve crawl coverage.

### RW30 — Synthetic Test Data Only for Permitted Data Entry (APPROVED)
- When data entry is authorized, the system uses synthetic, non-sensitive test data associated with researcher-controlled accounts.
- It must not use another person's data or create real-world consequences as a shortcut to completing a workflow.
- Test data should be traceable to the account, test action, and relevant evidence.

### RW31 — Authentication and Session Handling Without Bypass (APPROVED)
- The Crawler uses authorized accounts and supported login/session workflows, records authentication outcomes, and tracks session expiry or invalidation.
- It does not bypass MFA, authentication gates, or account controls to continue crawling.
- When a required step cannot be completed through an authorized supported flow, it pauses that path and requests researcher assistance where appropriate.

### RW32 — Configurable Crawl Bounds and Loop Prevention (APPROVED)
- Crawl controls include configurable maximum page visits, navigation depth, time per application, and repeated-page/loop thresholds.
- Limits vary by Recon depth and resource budget.
- Bounds are intended to prevent runaway behavior, not to prematurely suppress high-value paths; skipped/unvisited areas remain visible as coverage gaps.

## 26. Browser Traffic Capture and Evidence Handling

### RW33 — Capture All Observable Browser Network Event Categories (APPROVED)
- The capture layer records all observable network events generated by the controlled browser, without content-based filtering at collection time.
- Categories include HTTP/S resources, API calls, Fetch/XHR, redirects, CORS preflight, WebSocket handshakes/messages where observable, and Server-Sent Events where supported.
- Browser/tool visibility limitations are explicitly recorded; the system must not claim complete capture of event types the selected capture mechanism cannot observe.

### RW34 — Preserve Full Request/Response Bodies Where Observable (APPROVED)
- Full request and response bodies are retained as raw evidence where the browser/capture mechanism exposes them and collection is permitted.
- Large or binary bodies may be stored as separate raw artifacts or chunked objects with integrity metadata.
- Storage constraints must not cause silent truncation or silent evidence loss. Any capture omission, truncation, or unsupported body must be represented as an explicit capture status with a reason.

### RW35 — Preserve Original Representation and Derived Decoded View (APPROVED)
- The originally captured representation is preserved as the primary raw record.
- Decompressed, decoded, normalized, or parsed forms are derived artifacts linked to the original; they never replace it.
- Transformations record the method/tool/version where relevant so analysis is reproducible.

### RW36 — Preserve Every Occurrence; Deduplicate Only Analytical Views (APPROVED)
- Repeated requests remain separate occurrence records because timing, session, page, role, and sequence may change their meaning.
- Fingerprints and normalization may deduplicate or cluster the Endpoint Inventory and analytical views, but must not delete or merge the underlying evidence occurrences.

### RW37 — Capture WebSocket Messages Where Observable (APPROVED)
- Where the selected browser instrumentation exposes WebSocket frames/messages, capture direction, timestamp, connection identity, and message payload as evidence.
- If only the handshake is observable, record that limitation explicitly rather than implying message-level visibility.
- Sensitive-data controls apply to message payloads as they do to HTTP bodies.

### RW38 — Initiator and Causal Context Tracking (APPROVED)
- Capture the initiator/source of a request when available, such as page, script, frame, resource, or user-triggered action.
- Link events to the Page Visit, navigation, browser context, account/role, and relevant action where known.
- Missing initiator data is represented as unknown, not guessed.

### RW39 — Record Failed, Cancelled, Blocked, and Incomplete Events (APPROVED)
- The traffic record includes failed, cancelled, timed-out, blocked, and response-missing events, not only successful request/response pairs.
- Event states distinguish network failure from policy block, browser cancellation, timeout, and capture limitation.
- A request with no response remains useful evidence of attempted behavior and is not discarded.

### RW40 — Out-of-Scope Browser Requests Are Recorded as Policy Decisions, Not Sent (APPROVED)
- Browser-generated requests to out-of-scope or unresolved destinations are evaluated by the mandatory Request Policy Gateway.
- Unauthorized requests are blocked before transmission; the system records the attempted destination, policy decision, and reason where safe and available.
- A page's attempt to load a resource does not grant authorization to contact its destination.

### RW41 — Protected Raw Secrets With Least-Privilege Access (APPROVED)
- Raw cookies, tokens, credentials, and sensitive bodies remain in protected evidence storage with explicit access controls and auditing.
- Routine analysis, dashboards, and general agent context use redacted or minimized views by default.
- Access to original secrets requires a justified, authorized need and is logged; redaction for ordinary views must not mutate the immutable original record.

## 27. Traffic Analysis and Application Intelligence

### RW42 — Deterministic Baseline Parsing for Every Captured Record (APPROVED)
- Each captured record receives baseline parsing/enrichment where technically possible, including method, host, path, parameters, headers, status, content type, body structure/JSON keys, timing, authentication context, and relationships to other records.
- Parsing results remain linked to source evidence and identify incomplete or unsupported fields.
- Baseline parsing is not a vulnerability verdict.

### RW43 — Endpoint Template Normalization Without Evidence Loss (APPROVED)
- Similar endpoint instances may be clustered into templates, such as `/users/123` and `/users/456` into `/users/{id}`.
- Original values, full paths, and request occurrences remain preserved in evidence; normalization applies to analytical inventory and grouping.
- Template inference records confidence and does not erase meaningful path differences.

### RW44 — Functional Endpoint Classification (APPROVED)
- Endpoints are classified by likely application function where supported by evidence, including authentication, account management, organizations, billing, administration, file handling, API keys, notifications, and integrations.
- The system distinguishes observed/verified purpose from inferred labels and unknown function.
- Classification is revisable as more traffic and workflow evidence becomes available.

### RW45 — Security-Signal Analysis Over Captured Traffic (APPROVED)
- Analysis looks for hidden/non-UI endpoints, administrative or internal-looking APIs, sensitive fields, identifiers, diagnostic/debug surfaces, unexpected data exposure, authentication/authorization differences, and workflow/relationship clues.
- Such signals generate observations or hypotheses; they are not automatically treated as vulnerabilities.
- Any follow-up active test requires separate scope, operation, and policy validation.

### RW46 — Tiered Analysis; No LLM Call Per Request by Default (APPROVED)
- Every record receives deterministic baseline parsing.
- Related records are grouped/correlated for broader analysis.
- LLM-based deep analysis is scheduled for high-value, anomalous, ambiguous, security-relevant, or hypothesis-linked records/groups rather than making a separate model call for every request.
- Analysis depth follows expected information gain, confidence, task priority, and token/resource budgets without lowering verification or safety standards.

### RW47 — Evidence-Backed Lead Creation (APPROVED)
- A Lead may be created when a verified observation has practical future research value, even if it does not prove exploitability or reportability.
- An unverified endpoint name or unsupported assumption is not promoted to a Verified Lead merely because it appears in traffic.
- Lead states and categories remain consistent with D12; each Lead references its evidence, context, confidence, and possible future investigative use.

### RW48 — Connected Application Map Graph (APPROVED)
- The Application Map is a connected graph linking Engagement, Asset, Application, Feature, Endpoint, Request/Response Evidence, Account/Role, Workflow, and Lead.
- Cross-application and cross-asset relationships are represented when supported by evidence.
- The graph is updated incrementally as Recon and Hunting produce new information.

### RW49 — Explicit Epistemic Status for Facts and Relationships (APPROVED)
- Relationships and conclusions distinguish `OBSERVED`, `VERIFIED`, `INFERRED`, and `HYPOTHESIS` states.
- Each nontrivial claim links to evidence and records confidence/reasoning provenance.
- Inferences must not be presented to agents or researchers as directly observed facts.

## 28. Coverage, Readiness, Background Recon, and Hunting Handoff

### RW50 — Multi-Dimensional Coverage Metrics (APPROVED)
- Coverage includes asset and source coverage, DNS/infrastructure, applications, pages/routes, endpoints, traffic categories, authentication states, roles, features, workflows, and relationships.
- URL count alone is not a sufficient coverage metric.
- Coverage reports identify unknown, unvisited, blocked, unsupported, stale, and unresolved areas separately where possible.

### RW51 — Hybrid Initial-Recon Readiness Criteria (APPROVED)
- `INITIAL_RECON_READY` uses minimum coverage expectations across categories, a sufficiently reliable Asset Inventory, useful understanding of primary applications, and explicit visibility into important unknowns/gaps.
- Readiness takes account of evidence quality/freshness and material blockers; it does not require exhaustive knowledge of every feature.
- Exact numerical thresholds and profile-specific values remain configurable design/implementation parameters to be defined later.

### RW52 — Event-Driven Recon Revisit Triggers (APPROVED)
Recon may be revisited when, among other things:
- a new domain, subdomain, API host, endpoint, feature, role, or relationship appears;
- a Lead or active Hypothesis needs additional enumeration/context;
- a test fails or remains unresolved because required application information is missing;
- relevant evidence becomes stale or behavior/technology/DNS changes;
- scope or program policy changes;
- a gap or expected-information-gain calculation justifies another pass.

### RW53 — Background Recon Under the Main Scheduler (APPROVED)
- Recon has its own queue and task state but remains coordinated by the Main Scheduler/Orchestrator.
- Resource allocation is bounded and configurable; background Recon must not starve urgent or high-value Hunting investigations.
- The scheduler may pause, resume, reprioritize, or redirect Recon tasks according to evidence and current workload.

### RW54 — Rich Recon-to-Hunting Handoff Contract (APPROVED)
Recon hands Hunting structured intelligence, not a flat asset list. The handoff includes:
- Asset Registry and scope/eligibility states.
- Application Map and relationship graph.
- Endpoint inventory and endpoint templates.
- Browser Traffic Intelligence and Evidence references.
- Authentication contexts, accounts, and roles.
- Features and observed/inferred workflows.
- Leads, observations, hypotheses, confidence, and provenance.
- Coverage gaps, unresolved questions, stale information, and restrictions.
- Prioritization recommendations with reasons.

### RW55 — Recon Recommends; Main Orchestrator/Hunting Scheduler Assigns Investigations (APPROVED)
- Recon provides intelligence, prioritization recommendations, and reasons for asset/feature/endpoint interest.
- The Main Orchestrator and Hunting Scheduler decide which investigation to launch or prioritize using opportunity value, evidence, impact potential, feasibility, cost, restrictions, and active workload.
- Recon does not unilaterally monopolize Hunting or force a fixed asset order.

### RW56 — Hunting Starts at Readiness While Recon Continues (APPROVED)
- Hunting may begin once `INITIAL_RECON_READY` is reached; it does not wait for every discovery task to finish.
- Recon continues on remaining assets and gaps in the background.
- Hunting Agents may request targeted Recon when an investigation exposes missing context or new discovery opportunities.

## 29. Reliability, Concurrency, and Researcher Visibility

### RW57 — Explicit Failure States, Bounded Retry, and Fallbacks (APPROVED)
- Discovery and capture failures are recorded with cause, time, affected stage/asset, and impact on coverage.
- The system may perform bounded retries or use a suitable fallback tool when expected value justifies it.
- Partial results remain available; failure of one source is not interpreted as evidence that an asset or endpoint does not exist.

### RW58 — Controlled Parallel Browser Sessions (APPROVED)
- Multiple Browser Sessions may run in parallel where useful, including separate applications or separate researcher-controlled accounts/roles.
- Concurrency is bounded by profile/resource budgets, application behavior, program rate limits, and gateway enforcement.
- Session/account isolation is maintained even under concurrency.

### RW59 — Recon Dashboard and CLI Visibility (APPROVED)
The researcher-facing interface should expose, at minimum:
- Current Recon profile and per-asset overrides.
- Stage states, active jobs, progress, and checkpoints.
- Coverage by category and the reasons for remaining gaps.
- New assets and their scope/eligibility classification.
- Endpoint counts/inventory and relevant application/feature coverage.
- Crawl visits, Browser Sessions, and captured traffic totals/status.
- High-value observations and Leads.
- Failures, retries, blocked requests, approval needs, and policy decisions.
- Resource consumption and budget status.
- Timeline/audit history for important Recon events.

## 30. Recon Workflow Decision Traceability

The researcher approved the proposed defaults for every question in the 59-question Recon Workflow questionnaire. The mapping below preserves traceability to the design discussion.

| Questionnaire area | Questions | Approved result |
|---|---:|---|
| A. Lifecycle and orchestration | 1–5 | Automatic authorized startup; dependency-aware parallel stages; durable checkpoints/resume; researcher intervention; readiness rather than exhaustive completion. |
| B. Depth profiles | 6–10 | Six profile dimensions; Engagement default and per-asset override; evidence-driven escalation; resource budgets; adaptive scheduling within limits. |
| C. Discovery sources | 11–16 | Parallel source groups; provenance/confidence; useful tool diversity/fallbacks; passive-first with permitted active discovery; generated wordlists; historical retention with freshness states. |
| D. Scope and infrastructure | 17–21 | Immediate candidate registration/scope evaluation; no domain-to-IP authorization transfer; conservative shared-infrastructure treatment; conditional non-standard ports; takeover indicators handled within policy. |
| E. Browser crawling | 22–32 | All eligible entry points; isolated account/role contexts; public and authenticated crawling; adaptive breadth-first navigation; SPA awareness; navigation structures; form discovery separate from submission; read-only default; synthetic data; no auth bypass; configurable crawl bounds. |
| F. Traffic capture | 33–41 | All observable event categories; full bodies where exposed/permitted; raw plus derived decoded views; every occurrence retained; WebSocket visibility; initiator tracking; failed/incomplete event retention; gateway-enforced blocking; protected secret access. |
| G. Analysis and mapping | 42–49 | Baseline parsing; endpoint normalization; functional classification; security-signal analysis; tiered LLM usage; evidence-backed Leads; connected Application Map; explicit observed/verified/inferred/hypothesis states. |
| H. Coverage and handoff | 50–56 | Multi-dimensional coverage; hybrid readiness; event-driven revisit; background Recon; structured handoff; central Hunting assignment; Hunting begins while Recon continues. |
| I. Reliability and visibility | 57–59 | Failure records/retries/fallbacks; bounded parallel Browser Sessions; Dashboard and CLI visibility. |

## 31. Boundaries and Remaining Implementation Details

The 59-question approval settles the Recon workflow direction at the architecture level. It does **not** silently decide low-level implementation choices that were not part of the questionnaire. The following remain to be specified during component/interface and implementation design:
- Browser automation and network-capture technology selection, including exact visibility/limitations for service workers, WebSockets, SSE, downloads, browser cache, and browser-generated traffic.
- Exact schemas and APIs for Crawl Jobs, Page Visits, Traffic Events, Endpoint Templates, Application Map nodes/edges, and Recon-to-Hunting handoff objects.
- Concrete numerical defaults for per-profile budgets, crawl bounds, concurrency, retries, timeouts, and readiness thresholds.
- Exact evidence storage layout/indexing, encryption/key management, retention, redaction/export controls, and large/binary artifact strategy, consistent with EA01/EA02.
- Exact deterministic parser rules, endpoint normalization strategy, classification taxonomy, security-signal detectors, and LLM escalation criteria.
- Browser isolation and enforcement implementation proving all browser-originated network traffic is mediated by the mandatory Request Policy Gateway, including redirects and subresources.
- Detailed state-transition/error-recovery model and operational tests proving resume, loop prevention, and no silent evidence loss.

These are implementation/design refinements, not unresolved disagreement about the 59 approved workflow defaults. The Recon workflow is approved. Hunting Engine and Security Hypothesis Engine are now also approved in Sections 34–35. The next architecture stage should focus on Investigation & Testing Execution, including execution planning, tool/browser/HTTP orchestration, Test Attempt lifecycle, execution evidence, and formal interfaces with Policy, Evidence, Verification, and the Orchestrator.


## 32. Sensitive Data Exposure & Flow Analysis (APPROVED — IMPLEMENTATION DETAILS OPEN)

### Purpose
Add an evidence-driven capability that detects and correlates sensitive values observed in captured traffic and application artifacts, and evaluates whether their appearance or movement between contexts indicates a meaningful exposure. This is not merely a generic secret-scanning pass: it analyzes context, data flow, exposure, and potential security impact.

### Candidate sensitive-data categories
- URL secrets, including password-reset, email-verification, and magic-link tokens.
- OAuth authorization codes, tokens, and related sensitive parameters.
- API credentials, client secrets, session material, and authentication tokens.
- Sensitive identifiers or parameters whose security significance depends on context.
- Personal or otherwise sensitive information unexpectedly exposed in responses or artifacts.

### Analysis and correlation
The capability should analyze existing, captured evidence locally and correlate observations across requests, responses, headers, URLs, browser events, page contexts, and navigation relationships. Correlation may use exact-value matching and safe local normalization (such as encoding variants), while preserving the distinction between a true match and merely similar values. It should associate values with source and destination contexts, relevant request/page/session relationships, and the available initiator or navigation evidence.

### Proposed analysis flow
1. **Observation:** identify a candidate sensitive value in an existing captured artifact.
2. **Correlation:** locate relevant occurrences in the Evidence Store and link the underlying evidence records.
3. **Flow/context identification:** determine observed contexts, source, destination, request relationship, and whether an observed destination is third-party.
4. **Contextual assessment:** evaluate the data type, context, exposure, applicable controls and available evidence; distinguish harmless presence or same-context echo from potentially meaningful exposure or cross-context flow.
5. **Evidence-backed disposition:** record the observation and assessment, and promote it to a Lead or investigation hypothesis only when justified. The value's mere presence is not itself a vulnerability.

### Evidence and Lead metadata
Candidate records should capture the sensitive-data category without unnecessarily duplicating raw secret values; references to immutable evidence; source/destination context; flow relationship; third-party classification where supported; confidence; unknowns; and impact assessment. Original evidence remains governed by EA01/EA02 and must not be silently modified. Raw secret display should be redacted by default, with protected access and auditing.

### Safety and execution boundaries
- Correlation and initial assessment are based on already captured evidence; this capability does not automatically replay requests, reuse tokens, or transmit secrets to additional destinations.
- Any further validation remains subject to the active engagement policy, scope, approval requirements, and mandatory Request Policy Gateway.
- Potential third-party leakage analysis must not authorize new traffic to an out-of-scope destination.
- Sensitive values should not be copied into general agent contexts, external research prompts, or report content unless strictly necessary and authorized.

### Candidate status vocabulary (IMPLEMENTATION SCHEMA OPEN)
Possible intermediate distinctions include `OBSERVED_SECRET`, `OBSERVED_EXPOSURE`, `OBSERVED_FLOW`, `POTENTIAL_LEAKAGE`, and `VERIFIED_VULNERABILITY`. The final status model and transitions remain open; these labels must not imply vulnerability or reportability without verification.

### Architecture integration
This capability is expected to integrate with Recon/Traffic Analysis, Browser Traffic Capture, immutable Evidence, Lead Intelligence, and the Verification workflow. The exact component boundary, implementation, normalization strategy, confidence criteria, and status schema remain open.

---

## 33. Version Checkpoint Note — Superseded

This section originally recorded Sensitive Data Exposure & Flow Analysis as a proposal awaiting confirmation. The researcher subsequently approved the capability. Section 32 is therefore APPROVED at the architecture level; its exact component boundary, implementation, normalization strategy, confidence criteria, and status schema remain open for detailed design.


## 34. Hunting Engine (APPROVED)

### 34.1 Purpose and core philosophy
The Hunting Engine conducts security-driven application investigation. Its purpose is to understand application behavior sufficiently to challenge security assumptions and discover vulnerabilities, not to perform open-ended business analysis or document business processes for their own sake.

Hunting uses three complementary reasoning modes within one integrated engine:
1. **Feature & Behavior Driven:** begin from features, workflows, roles, states, resources, transitions, and security boundaries; understand behavior to identify and test security assumptions.
2. **Opportunity & Evidence Driven:** continuously derive opportunities from observations, Leads, inconsistencies, unexpected behavior, relationships, and new evidence, including opportunities outside the currently active vulnerability class.
3. **Vulnerability-Class Driven:** provide contextual coverage of relevant known vulnerability classes and reduce blind spots without turning every endpoint into a generic checklist.

These are not separate competing systems. They are coordinated reasoning modes. Feature understanding is instrumental to security testing and must not become a bottleneck: when a clear, feasible, policy-permitted test exists, testing may begin while understanding continues to evolve.

### 34.2 Security-Driven Feature Understanding
Feature investigation captures only the business and technical context needed for security reasoning, including:
- roles and permissions;
- trust boundaries and identity context;
- resource ownership and tenant boundaries;
- preconditions and state transitions;
- workflow dependencies and ordering;
- backend enforcement and UI/API differences;
- relevant interactions with other features.

The model must distinguish observed facts, verified facts, inferences, and hypotheses. It is updated as evidence changes. The system must avoid spending disproportionate effort on business details that do not affect security assumptions, test selection, or impact.

### 34.3 Persistent Feature Investigation Model
Each Feature Investigation is a persistent security investigation context containing:
- versioned Feature Model and its evidence basis;
- independently managed Security Hypotheses;
- all Test Attempts and their outcomes;
- links to immutable Raw Evidence;
- Leads and cross-feature relationships;
- review findings, coverage gaps, unresolved questions, and closure rationale.

A Feature Investigation persists when the system pivots to another hypothesis or feature. Its history is not discarded when operational focus moves elsewhere. A failed or disproven hypothesis does not automatically close the feature investigation.

### 34.4 Adaptive Investigation Loop
After meaningful evidence or a test result, the engine evaluates test validity, preconditions, feature-model correctness, alternative explanations, information gain, and remaining opportunities. It may:
- continue the same hypothesis through a materially justified test path;
- revisit or rebuild Feature Understanding;
- pivot to another hypothesis in the same feature;
- investigate cross-feature interactions;
- move operational focus to another feature;
- pause while preserving state and evidence.

The choice is evidence-driven and considers expected impact, information gain, feasibility, cost, and remaining coverage. The system must avoid both Tunnel Vision (repeating the same path without new information) and Premature Abandonment (leaving a feature after a narrow or invalid test).

### 34.5 Hypothesis retention and evidence-triggered revisiting
All prior hypotheses, test attempts, results, and evidence links are retained across feature transitions. Retention does not imply constant retesting. Reassessment is event-driven, for example when new evidence, a changed Feature Model, a newly discovered endpoint/workflow, a changed role/permission understanding, a cross-feature relationship, or a newly recognized pattern materially changes the prior assessment.

`UNRESOLVED` is not equivalent to `DISPROVEN`. Previously `DISPROVEN` hypotheses may be reconsidered only when a documented new basis exists, such as new evidence, corrected preconditions, a material model change, or discovery that the previous test was invalid or incomplete. A different agent's unsupported disagreement is insufficient.

### 34.6 Independent Feature Review Agent
A dedicated Independent Feature Review Agent performs the Feature Review Checkpoint. It uses both:
- **Independent Reconstruction:** reconstruct its own understanding of the feature from Raw Evidence and Investigation History, rather than accepting the Hunting Agent's model as ground truth;
- **Adversarial Comparison:** compare its reconstruction with the Hunting Agent's model and challenge assumptions, gaps, inconsistencies, and alternative interpretations.

The reviewer examines roles, states, transitions, security assumptions, evidence consistency, untested paths, failed attempts, and cross-feature relations. It can propose new hypotheses, identify hypotheses for evidence-backed reopening, and recommend additional tests or model revisions.

The reviewer cannot delete or silently alter evidence, independently close hypotheses/findings, bypass policy, or execute operations beyond its inherited permissions. Its outputs are reasoned review findings with evidence references and uncertainty.

### 34.7 Mandatory Feature Review Checkpoint
Every Feature Investigation must pass a mandatory review checkpoint before closure. The checkpoint evaluates:
- Feature Model validity and evidence support;
- consistency and contradictions in the evidence;
- security-assumption and hypothesis coverage;
- missing states, transitions, roles, and relevant paths;
- whether failed attempts were valid and conclusive;
- alternative interpretations;
- relevant cross-feature interactions;
- explicit remaining unknowns and blocked/unexecuted tests.

Checkpoint outcomes:
- `READY_TO_CLOSE`: no currently known material gap justifies further investigation at this time; coverage and limitations are documented.
- `REQUIRES_FURTHER_INVESTIGATION`: identified gaps or hypotheses justify further work.
- `UNDERSTANDING_INVALID`: the feature model has a material error and must be revised, with affected hypotheses/tests reassessed.

`READY_TO_CLOSE` is not proof that no vulnerability exists. It is a reasoned closure-readiness decision based on available evidence, scope, resources, and documented coverage. The Orchestrator owns the operational closure decision, informed by the review and existing Critic/Verification responsibilities.

### 34.8 Responsibility boundaries
- **Hunting Agent:** feature security understanding, opportunity discovery, hypothesis investigation, and test direction.
- **Independent Feature Review Agent:** independent reconstruction and adversarial feature-level review.
- **Verification Engine:** deterministic/reproducible validation of candidate vulnerabilities and impact, as applicable.
- **Critic:** challenges evidence quality, alternative explanations, authorization, baselines, impact, claims, and reproducibility; it cannot delete evidence or silently close findings.
- **Orchestrator:** coordinates priorities, lifecycle, assignment, and closure decisions.

The Feature Review Agent does not replace the Critic or Verification Engine. Review may also be triggered before closure when material contradictory evidence or a significant model change appears.

### 34.9 Coverage and Leads
Feature coverage is multi-dimensional, not reduced to a single percentage. Track observed workflows, roles, states/transitions, tested security assumptions, hypothesis conclusions, unresolved/blocked paths, evidence gaps, and review findings. Distinguish observed, inferred, and untested areas. Verified Leads remain useful even when they do not produce a vulnerability and are retained under D12 with provenance and target isolation.

---

## 35. Security Hypothesis Engine (APPROVED)

### 35.1 Purpose
The Security Hypothesis Engine transforms application understanding, Recon outputs, observations, evidence, Leads, prior investigations, and relevant vulnerability knowledge into explicit, testable security hypotheses. It is not merely a payload generator or a list of known vulnerability classes. Its central purpose is to formulate security claims that can be investigated and falsified, especially claims that challenge application logic and security assumptions.

### 35.2 Hypothesis generation strategies
Four complementary generation strategies are approved:
1. **Logic-Driven:** derive hypotheses by challenging assumptions about roles, permissions, ownership, tenant isolation, workflow ordering, state transitions, revocation, trust boundaries, and backend enforcement. This is the primary strategic differentiator.
2. **Evidence-Driven:** derive hypotheses from observed inconsistencies, unexpected responses, parameter behavior, data exposure, differences between accounts/roles, and other evidence. Consider alternative explanations and design tests that distinguish them.
3. **Pattern-Driven:** use known vulnerability classes and reusable security patterns to improve coverage. A class is a source of candidate questions, not an instruction to test every endpoint indiscriminately; application context must justify the hypothesis.
4. **Relationship-Driven:** derive hypotheses from relationships among features, endpoints, resources, identities, roles, workflows, states, and Leads, including cross-feature opportunities.

The strategies operate together. A hypothesis may be generated from multiple sources and must preserve the provenance of each source.

### 35.3 Structured Hypothesis Record
Each hypothesis must have a durable structured record. The architecture-level record includes, as applicable:
- stable Hypothesis ID and version;
- concise title and falsifiable security claim;
- target, application, feature, endpoint/resource, and relevant identities/roles;
- security assumption being challenged;
- supporting evidence and contradicting evidence references;
- source/provenance and generation rationale;
- preconditions, dependencies, and required context;
- expected secure behavior and plausible insecure behavior;
- proposed test strategy and success/failure/inconclusive criteria;
- potential impact and affected security boundary;
- confidence, uncertainty, and unknowns;
- priority dimensions and rationale;
- operational status and security conclusion;
- relationships to other hypotheses;
- full history of changes, attempts, decisions, and evidence.

Confidence, priority, potential impact, exploitability, and test feasibility are distinct dimensions and must not be collapsed into a single ambiguous value. The hypothesis claim and its scope must be precise enough to test; broad claims should be decomposed when necessary.

### 35.4 Validation before scheduling
Before a hypothesis is scheduled for testing, validate:
- **Clarity:** the claim is specific and falsifiable;
- **Evidence Basis:** there is an observation, security assumption, relationship, or contextual pattern that justifies it;
- **Testability:** a meaningful test can distinguish secure from insecure behavior;
- **Preconditions:** required identities, states, resources, and setup are understood or explicitly marked unknown;
- **Policy Compatibility:** the proposed operation can be evaluated under the active engagement policy.

Validation does not require complete Feature Understanding. A clear, permitted, feasible hypothesis may be tested while feature understanding proceeds in parallel. If context is missing, preserve the hypothesis and identify the exact information needed rather than guessing or silently discarding it.

### 35.5 Prioritization and exploration
Use multi-factor ranking and dynamic scheduling rather than a single fixed score. Relevant factors include potential impact, evidence strength, likelihood, exploitability, feasibility, expected information gain, cost/time, uncertainty, novelty, coverage value, and false-positive risk. The system must explain why a hypothesis is prioritized or deferred.

Maintain an exploration allocation so the system does not spend all resources on currently obvious or high-scoring hypotheses. Exploration should enable novel and less conventional logic-driven opportunities while remaining bounded by engagement budgets, policy, and starvation prevention. Scheduling remains coordinated with the central Hunting Scheduler/Orchestrator; the Hypothesis Engine supplies validated opportunities and their rationale.

### 35.6 Deduplication and relationship graph
Maintain a Hypothesis Graph with explicit relationship types, including exact duplicates, related hypotheses, dependencies, shared assumptions/evidence, and potential composite chains. Exact duplicates may be consolidated while preserving all origins and history. Related hypotheses must remain separate when their claims, operations, controls, preconditions, or impacts differ. A dependency does not imply that proving one hypothesis proves another.

### 35.7 Separate operational lifecycle from security conclusion
The two dimensions must remain independent.

**Operational lifecycle** describes where the hypothesis is in the work process. The approved baseline includes:
- `DRAFT`
- `NEEDS_CONTEXT`
- `READY_FOR_TESTING`
- `ACTIVE`
- `BLOCKED`
- `DEFERRED`

Additional operational states may be introduced during detailed state-machine design, provided they preserve the separation and semantics.

**Security conclusion** describes what the investigation establishes:
- `CONFIRMED`
- `DISPROVEN`
- `UNRESOLVED`

A hypothesis may be operationally blocked or deferred while its conclusion remains unresolved. A test attempt being blocked, invalid, or inconclusive must not automatically mark the hypothesis disproven. `DISPROVEN` requires evidence and test adequacy relative to the precisely scoped claim. `UNRESOLVED` must never be silently treated as a negative result.

Each Test Attempt has its own result, independently recorded from the hypothesis conclusion. Candidate attempt outcomes include `SUPPORTED`, `NOT_SUPPORTED`, `INCONCLUSIVE`, `INVALID_TEST`, `BLOCKED_BY_POLICY`, and `EXECUTION_ERROR`; exact schema and transition criteria remain implementation details.

### 35.8 Test Strategy Planning
For an accepted hypothesis, produce a Test Plan that specifies:
- the hypothesis and security assumption under test;
- preconditions and required controlled accounts/roles;
- baseline behavior to capture;
- planned test variations and the question each is intended to answer;
- expected secure behavior and relevant insecure indicators;
- evidence to capture and comparison method;
- success, failure, invalid, and inconclusive criteria;
- safety constraints and policy/approval requirements;
- expected information gain and reason for the next step.

Baseline-first reasoning is required where a meaningful baseline can be obtained. Each Test Attempt must have a clear investigative purpose; repeated tests without a new question, changed condition, or expected information gain should be avoided.

### 35.9 Evolution and evidence-based reassessment
The Engine may revise, reopen, split, merge, or supersede hypotheses when justified by new evidence or corrected understanding. Material changes create a new version and preserve the prior claim, rationale, tests, and evidence; no silent mutation is permitted.

Reopening a previously `DISPROVEN` or otherwise concluded hypothesis requires a documented trigger, such as new evidence, changed preconditions, a material Feature Model correction, a newly discovered path, or proof that earlier tests were invalid/incomplete. Mere disagreement without new grounds is insufficient. Splitting a broad claim into narrower claims must preserve lineage and explain the distinction.

### 35.10 Cross-feature and composite hypotheses
Cross-feature and chain hypotheses are first-class candidates. The Engine may reason across multiple features, endpoints, resources, and state transitions. Each constituent step and the relationship between steps must be validated; composite impact must be independently established. A theoretical chain is not a confirmed vulnerability merely because its individual elements appear plausible. Chain testing remains optional and subject to scope, policy, and approval controls.

### 35.11 Learning and memory integration
Outcomes feed the existing D12 memory layers:
- Investigation Memory retains hypothesis/test history and context.
- Target Memory retains verified target-specific behavior and architecture facts.
- Pattern Knowledge retains reusable patterns with provenance and applicability conditions.
- Lessons Learned retains methodological successes, failures, and evaluation corrections.

Learning must distinguish invalid tests from meaningful negative results, avoid treating one failed hypothesis as a universal prohibition, preserve target isolation, and avoid generalizing target-specific behavior without supporting evidence.

### 35.12 Governance and component boundaries
The Hypothesis Engine reasons, records, validates, and plans; it does not grant execution authority. All proposed operations remain subject to the independent Policy Engine, mandatory Request Policy Gateway, scope, ROE, program requirements, rate limits, and approval gates. The Engine cannot override a denial or expand permissions by reframing a test.

Use deterministic modules/services for registry integrity, versioning, status transitions, deduplication support, graph storage, provenance, and scheduling interfaces. Use LLM reasoning where semantic interpretation, novel hypothesis generation, or adversarial reasoning is required. These are logical modules and do not require one independent Agent per function.

---

## 36. v0.7 Approval Record and Remaining Design Boundaries

### 36.1 Newly approved decisions
The researcher explicitly approved all previously pending proposals. The following decisions are therefore approved at the architecture level:

| ID | Decision | Status |
|---|---|---|
| EA07 | Sensitive Data Exposure & Flow Analysis capability described in Section 32 | APPROVED |
| HE01 | Hybrid Hunting Engine and Security-Driven Feature Understanding | APPROVED |
| HE02 | Persistent Feature Investigations and Adaptive Investigation Loop | APPROVED |
| HE03 | Retention and evidence-triggered reassessment/reopening of prior hypotheses | APPROVED |
| HE04 | Independent Feature Review Agent using Independent Reconstruction and Adversarial Comparison | APPROVED |
| HE05 | Mandatory Feature Review Checkpoint and its three outcomes | APPROVED |
| SHE01 | Four-strategy Security Hypothesis Generation | APPROVED |
| SHE02 | Structured, versioned Hypothesis Records with provenance | APPROVED |
| SHE03 | Hypothesis validation and multi-factor prioritization with exploration allocation | APPROVED |
| SHE04 | Hypothesis Graph, deduplication, relationships, and dependencies | APPROVED |
| SHE05 | Separate operational lifecycle and security conclusion | APPROVED |
| SHE06 | Test Strategy Planning and baseline-first, information-gain-oriented attempts | APPROVED |
| SHE07 | Evidence-based revision, reopening, splitting, merging, and lineage | APPROVED |
| SHE08 | Cross-feature/composite hypotheses and independently verified composite impact | APPROVED |
| SHE09 | Learning integration with D12 safeguards and external policy enforcement | APPROVED |

EA07 records approval of the capability, not a final detailed schema. Existing EA01–EA06 remain approved; the older EA02 table entry is corrected in this checkpoint to reflect its approved status.

### 36.2 Details intentionally left open
Approval of these components does not imply that every implementation detail is finalized. Remaining work includes:
- Sensitive-data detector taxonomy, safe normalization rules, confidence thresholds, exact status schema/transitions, secret-vault/access design, and component APIs.
- Feature Investigation, Feature Model, Hypothesis, Test Attempt, Review Finding, and Coverage schemas and persistence contracts.
- Exact lifecycle transition tables, guards, retry/loop limits, reopening criteria thresholds, and closure policy details.
- Hypothesis scoring/ranking calibration, exploration budget allocation, starvation prevention, and scheduler integration parameters.
- Hypothesis Graph relationship taxonomy and storage/query implementation.
- Test-plan templates, baseline capture standards, and attempt acceptance criteria by operation class.
- Agent runtime contracts, context isolation, concurrency, tool interfaces, and review/critic integration.
- Detailed integration contracts among Recon, Hunting, Hypothesis Engine, Investigation & Testing Execution, Evidence, Leads, Verification, Critic, Policy Gateway, and Orchestrator.

### 36.3 Next architecture stage
The next proposed component for design is the **Investigation & Testing Execution Engine**. It should define how approved Test Plans become controlled Test Attempts; how agents, HTTP clients, browsers, and tools are orchestrated; how baseline and result evidence are captured; how execution failures and partial results are handled; and how every outbound operation remains mediated by the Policy Engine and Request Policy Gateway. This component must consume the approved Hunting and Hypothesis designs rather than duplicate their reasoning responsibilities.


---

# Part III — v0.8 Architecture Addendum (preserved)

> **Source consolidated:** `docs/architecture/v0.8_architecture_addendum.md`  
> Retained in the repository as a machine-checked/historical source; this v1.0 document is the canonical single-file reading copy.

# Autonomous Web Bug Bounty Research System
## Architecture Addendum — v0.8 (Execution, Verification, Orchestration & Intelligence Approved)

> **Status:** Cumulative architecture addendum. This document extends `autonomous_bug_bounty_architecture_v0.7_hunting_hypothesis_approved.md`. All decisions approved in v0.7 and earlier versions remain in force unless explicitly superseded. This addendum records the subsequent approval of the Investigation & Testing Execution Engine, Verification Engine, Critic Engine, Main Orchestrator, Unified Learning System, Report Outcome Intelligence, Unified Data Architecture, Reliability & Recovery, Agent & Model Management, Researcher Interface, Unified Engagement Lifecycle, Strict Target Focus, and initial Report Writing Agent requirements.
>
> **Version note:** v0.8 is not a replacement for v0.7. Both documents must be read together. The v0.7 document remains the authoritative record of all earlier decisions, including D01–D12, Evidence Architecture EA01–EA07, Recon Architecture, Hunting Engine, and Security Hypothesis Engine. This addendum records decisions approved after that checkpoint.
>
> **Design status:** The architecture remains in active design. Approval of a component's responsibility and behavior does not mean that its complete schemas, APIs, thresholds, state-transition tables, or implementation choices have been finalized. Open design boundaries are explicitly identified in this document.
>
> **Purpose:** Extend the approved architecture with controlled execution, independent verification, adversarial review, centralized orchestration, persistent learning, report-outcome intelligence, unified data management, recovery, researcher interaction, and lifecycle coordination.

---

## 37. Investigation & Testing Execution Engine

### EE01 — Centralized Execution Control (APPROVED)

- Agents are responsible for reasoning, investigation, analysis, and proposing test operations.
- Agents submit structured Execution Instructions to the Investigation & Testing Execution Engine.
- The Execution Engine is the only component authorized to perform operations that produce outbound network activity or interact with external application state.
- This includes HTTP requests, browser navigation, form interactions, tool operations, and controlled scripts that produce external effects.
- Agents must not bypass the Execution Engine by using independent HTTP clients, browsers, tools, or alternative execution paths.
- Every executed operation creates an auditable record linked to its originating Agent, Investigation, Hypothesis, Test Plan, Test Attempt, and Evidence.
- The ability to propose an operation does not grant permission to execute it.
- The Execution Engine does not independently grant authorization. All operations remain subject to the independent Policy Engine and mandatory Request Policy Gateway.

### EE02 — Specialized Execution Runtimes (APPROVED)

- The Execution Engine coordinates specialized execution runtimes through a common control interface.
- The initial runtime categories are:
  - HTTP Runtime for controlled HTTP requests and response handling.
  - Browser Runtime for browser navigation, interaction, and browser-generated traffic.
  - Tool Runtime for approved MCP tools and other integrated execution tools.
  - Script Runtime for controlled local scripts and execution tasks.
- Specialized runtimes may implement different technical capabilities, but they must share the same policy enforcement, evidence capture, audit, and execution-control requirements.
- No runtime may introduce an alternative path that bypasses centralized execution control.
- Runtime-specific capabilities and limitations must be recorded and exposed to the scheduler.

### EE03 — Capability-Based Execution (APPROVED)

- Agents receive execution capabilities according to their assigned responsibilities and current task.
- Capabilities define which classes of execution operations an Agent may request.
- Capabilities are constrained by the current Engagement policy, Scope, Rules of Engagement, and approval requirements.
- Capabilities cannot expand the permissions granted by the Policy Engine.
- Spawned Agents inherit the same or narrower execution capabilities.
- Agent capabilities are not equivalent to authorization for a specific operation; every operation still requires a current per-operation policy check.
- Capability assignment and changes must be auditable.

### EE04 — Test Plan, Test Attempt, and Execution Operation Separation (APPROVED)

- The architecture distinguishes three related but separate objects:
  - **Test Plan:** Defines the intended test strategy, hypothesis, assumptions, preconditions, baseline, variations, expected behavior, evidence requirements, and success/failure criteria.
  - **Test Attempt:** Represents one concrete attempt to execute a Test Plan under specific conditions and account/session context.
  - **Execution Operation:** Represents an individual HTTP, browser, tool, or script operation performed as part of a Test Attempt.
- One Test Plan may contain multiple Test Attempts.
- One Test Attempt may contain multiple Execution Operations.
- Each object retains its own status, timestamps, relationships, and evidence references.
- An execution operation's result must not automatically determine the overall Test Attempt or Hypothesis conclusion.

### EE05 — Structured Execution Instructions (APPROVED)

- Agents must submit structured Execution Instructions rather than relying on unstructured natural-language commands as the sole execution input.
- An Execution Instruction must identify the requested operation, target, relevant Investigation and Hypothesis, preconditions, account/session context, required parameters, expected behavior, evidence requirements, and applicable safety constraints.
- The Execution Engine validates instruction completeness before execution.
- If required information is missing or ambiguous, the Engine requests clarification from the originating Agent or responsible component.
- The Engine must not invent missing values, silently infer security-sensitive parameters, or broaden the requested operation.
- The original instruction and any subsequent revisions remain traceable.

### EE06 — Baseline-First Execution (APPROVED)

- Test Plans must define a baseline where a meaningful baseline can be obtained.
- Baseline behavior is captured before relevant test variations.
- Test results are compared against the baseline under documented and comparable conditions.
- Baseline evidence must include relevant account, role, session, request, response, and application-state context where available.
- A missing or unreliable baseline must be explicitly recorded.
- Baseline collection does not itself prove or disprove a vulnerability.

### EE07 — Centralized Execution Scheduler (APPROVED)

- The Execution Engine includes a centralized Execution Scheduler responsible for scheduling concrete execution operations.
- The Execution Scheduler is separate from the Hypothesis Priority Scheduler.
- The Hypothesis Scheduler determines which security hypothesis or investigation deserves attention.
- The Execution Scheduler determines when and how approved operations are executed.
- Scheduling considers dependencies, operation priority, current workload, account/session availability, concurrency constraints, rate limits, runtime availability, approval state, and configured operational limits.
- Execution scheduling must not silently change the security objective or test strategy defined by the originating Test Plan.
- Scheduling decisions and reasons must be recorded.

### EE08 — Controlled Concurrency and Isolation (APPROVED)

- Concurrent execution is permitted only where it does not create unsafe interference, evidence ambiguity, or state conflicts.
- Operations using the same account, session, resource, or mutable application state must be coordinated.
- Browser contexts and account/session contexts must be isolated where required.
- State-changing operations must not overlap in ways that make their effects or evidence attribution ambiguous.
- The scheduler may serialize, pause, or defer operations when isolation cannot be guaranteed.
- Concurrency limits remain configurable and centrally enforced.

### EE09 — Account and Session Context Management (APPROVED)

- Execution operations must use explicitly configured and authorized account/session contexts.
- Account and Session Context records distinguish account identity, role, tenant, authentication state, session state, and relevant permissions.
- Test Attempts must identify the account/session contexts used.
- Multiple accounts and roles may be used for authorized differential testing.
- Session expiration, refresh, invalidation, and authentication failures must be recorded as operational conditions.
- Account/session management must not create authorization to access other users' accounts or data.
- Credentials, cookies, and tokens remain subject to the approved Evidence Architecture and protected-secret handling requirements.

### EE10 — Mandatory Per-Operation Policy Check (APPROVED)

- Every execution operation must undergo a current policy check immediately before execution.
- The check must consider the active Engagement policy, scope, destination, operation class, request characteristics, program requirements, approval state, and configured limits.
- Redirects, browser-generated requests, and dynamically discovered destinations must be evaluated independently.
- A previous approval or policy decision must not be reused when the relevant operation or destination changes.
- Policy enforcement must fail closed when authorization cannot be established.
- The Execution Engine cannot override a Policy Engine denial or reinterpret a denied operation as permitted.

### EE11 — Risk-Based Execution Approval (APPROVED)

- Operations are classified according to their potential impact and applicable program restrictions.
- Operations requiring human approval must remain blocked until approval is explicitly granted.
- Approval requests must present sufficient context for an informed decision, including the target, proposed operation, associated Hypothesis, evidence, expected result, potential impact, relevant risks, and available safer alternatives.
- Where applicable, the request must include cleanup or rollback considerations.
- Approval is limited to the operation and context presented.
- Material changes to the operation, target, parameters, or risk require a new policy evaluation and, where necessary, a new approval.
- Approval does not override an explicit policy denial.

### EE12 — Execution Limits and Stop Conditions (APPROVED)

- Execution is subject to centrally enforced operational limits.
- Limits may apply at global, Engagement, Asset, Host, Agent, account, or operation-class level.
- The system supports Engagement pause, Investigation pause, operation cancellation where technically possible, emergency stop, and global kill switch.
- Test Plans may define explicit stop conditions.
- Execution must stop when a relevant authorization expires, scope changes, an applicable limit is reached, or a safety condition is triggered.
- Stop events and their causes must be recorded.
- An operation that cannot be immediately cancelled must remain visible and monitored until its state is known.

### EE13 — Mandatory Evidence Capture (APPROVED)

- Execution results must be captured as Evidence wherever technically possible.
- HTTP operations retain the original request and response, including relevant headers and bodies.
- Browser operations retain relevant navigation, request/response, DOM, console, and screenshot evidence where available.
- Tool and script operations retain their inputs, outputs, logs, and execution status.
- Failed, blocked, cancelled, timed-out, and response-missing operations remain recorded.
- Evidence capture must preserve provenance and link records to the originating Test Attempt and Execution Operation.
- Raw Evidence remains governed by EA01–EA07 and must not be replaced by summaries or derived analysis.

### EE14 — Execution Result Classification (APPROVED)

- Every Test Attempt receives an explicit execution result classification.
- The approved result categories are:
  - `SUPPORTED`
  - `NOT_SUPPORTED`
  - `INCONCLUSIVE`
  - `INVALID_TEST`
  - `BLOCKED_BY_POLICY`
  - `EXECUTION_ERROR`
- `SUPPORTED` means the attempt produced evidence supporting the tested claim.
- `NOT_SUPPORTED` means the attempt did not support the tested claim under the recorded conditions; it does not automatically disprove the Hypothesis.
- `INCONCLUSIVE` means the attempt did not produce enough information to determine the result.
- `INVALID_TEST` means the attempt did not validly test the intended claim.
- `BLOCKED_BY_POLICY` means execution was prevented by authorization or policy controls.
- `EXECUTION_ERROR` means an operational failure prevented valid completion.
- Execution result classification is independent of the Hypothesis Security Conclusion and Verification Outcome.

### EE15 — Safe Retry, Recovery, and Reproducibility (APPROVED)

- Retries must be based on the reason for the previous failure and the expected value of another attempt.
- State-changing operations must not be retried blindly.
- Retry logic must consider idempotency, current application state, account/session state, and possible partial effects.
- Partial results and evidence from failed attempts must be retained.
- Reproduction attempts must record relevant environmental differences and changed preconditions.
- Recovery actions must be auditable.
- The system must distinguish an execution failure from a negative security result.

---

## 38. Verification Engine

### VE01 — Independent Verification Responsibility (APPROVED)

- The Verification Engine independently evaluates candidate vulnerabilities and security conclusions.
- Verification must not merely repeat or accept the Discovery or Hunting Agent's conclusion.
- The Engine reviews the original Hypothesis, Test Plans, Test Attempts, Raw Evidence, preconditions, account/role context, and claimed impact.
- Verification must reconstruct the relevant behavior from available evidence and conduct additional authorized tests where necessary.
- Verification is a separate responsibility from discovery, hypothesis generation, execution, and adversarial criticism.
- The Verification Engine cannot bypass the Policy Engine or Request Policy Gateway.

### VE02 — Reproducibility Validation (APPROVED)

- Candidate findings must be assessed for reproducibility.
- The Engine evaluates whether the reported behavior can be reproduced using clearly defined steps and preconditions.
- Reproduction must identify the required account, role, session, resource, and application state where relevant.
- Reproduction results must be linked to their corresponding Evidence and Test Attempts.
- Environmental differences, inconsistent behavior, and limitations must be recorded.
- Failure to reproduce does not automatically establish that the original observation was false; the reason and test adequacy must be evaluated.

### VE03 — Impact Validation (APPROVED)

- The Verification Engine independently validates the claimed security impact.
- Impact must be demonstrated through an authorized and evidence-backed attack scenario.
- The Engine distinguishes theoretical consequences from consequences actually established by the evidence.
- Required privileges, attacker capabilities, victim interaction, affected resources, and security boundaries must be explicit.
- Impact claims must not exceed what the verified behavior demonstrates.
- Severity assessment must remain separate from the existence of a vulnerability and must follow applicable program/platform guidance.

### VE04 — Alternative Explanation Analysis (APPROVED)

- Verification must consider plausible alternative explanations for observed behavior.
- Relevant alternatives include expected application behavior, existing permissions, cache effects, session contamination, test-environment artifacts, incorrect baselines, incomplete preconditions, and misinterpreted responses.
- The Engine records which alternatives were evaluated and the evidence supporting or rejecting them.
- Unresolved alternative explanations must remain visible and may prevent a `VERIFIED` outcome.
- The Engine must not silently discard contradictory Evidence.

### VE05 — Vulnerability Chain Verification (APPROVED)

- Composite vulnerability chains are verified as complete attack scenarios, not merely as collections of individually plausible steps.
- Each constituent step must be supported by Evidence.
- Dependencies and transitions between steps must be demonstrated.
- The Engine evaluates whether the steps can be executed in the required order and under realistic preconditions.
- Composite impact must be independently established.
- A theoretical chain must not be treated as a confirmed vulnerability solely because its individual components appear plausible.
- Chain verification remains subject to scope, policy, approval, and safety requirements.

### VE06 — Verification Outcome Classification (APPROVED)

- Verification produces one of the following outcomes:
  - `VERIFIED`
  - `NOT_VERIFIED`
  - `INCONCLUSIVE`
  - `BLOCKED`
  - `INVALID_VERIFICATION`
- `VERIFIED` means the vulnerability claim and relevant impact are sufficiently supported by the available verification evidence.
- `NOT_VERIFIED` means the claim was not established by an adequate verification process.
- `INCONCLUSIVE` means the evidence or conditions are insufficient for a reliable conclusion.
- `BLOCKED` means verification could not proceed because of policy, authorization, or approval restrictions.
- `INVALID_VERIFICATION` means the verification process itself was not valid for evaluating the claim.
- Verification outcomes remain distinct from Execution Results and Hypothesis Security Conclusions.
- The outcome, rationale, limitations, and supporting Evidence must be recorded.

---

## 39. Critic Engine

### CE01 — Independent Adversarial Review (APPROVED)

- The Critic Engine performs adversarial review of investigations, hypotheses, test plans, verification conclusions, and candidate findings.
- Its purpose is to challenge the current interpretation and identify unsupported assumptions, alternative explanations, missing evidence, and weaknesses in the investigation.
- The Critic must reason independently rather than merely paraphrasing the originating Agent's conclusions.
- Critic reviews must retain their own context, findings, and Evidence references.
- The Critic is complementary to the Verification Engine and does not replace it.

### CE02 — Evidence and Claim Challenge (APPROVED)

- The Critic evaluates whether every important security claim is supported by appropriate Evidence.
- It challenges:
  - Evidence sufficiency and integrity.
  - Baseline correctness.
  - Preconditions and authorization assumptions.
  - Test adequacy.
  - Alternative explanations.
  - Reproducibility.
  - Attack-scenario feasibility.
  - Impact claims.
  - Missing dependencies.
  - Unsupported severity or reportability conclusions.
- The Critic may request additional Evidence, propose further tests, or recommend independent verification.
- Critic objections must identify the specific claim or Evidence being challenged and explain the reason.

### CE03 — Independent Reasoning and Review Provenance (APPROVED)

- Critic conclusions must preserve their reasoning provenance and Evidence references.
- The Critic may use an independently constructed interpretation of the available investigation history and Evidence.
- Disagreement between the Critic and another Agent must be preserved as a review result rather than silently overwritten.
- The system may request additional review or verification when a material disagreement remains unresolved.
- Critic output must distinguish confirmed contradictions, plausible concerns, and speculative alternatives.

### CE04 — Critic Authority Boundaries (APPROVED)

- The Critic may challenge, recommend, and request further investigation.
- The Critic cannot delete or mutate Raw Evidence.
- The Critic cannot silently close Hypotheses or Findings.
- The Critic cannot override the Verification Engine, Policy Engine, or Request Policy Gateway.
- A Critic objection does not automatically invalidate a finding.
- Final state changes remain subject to the relevant component's responsibilities and documented transition rules.

---

## 40. Main Orchestrator

### OR01 — Central Engagement Orchestration (APPROVED)

- The Main Orchestrator coordinates the overall Engagement lifecycle.
- It manages task dispatch, dependencies, Agent coordination, resource allocation, investigation scheduling, pause/resume, and researcher intervention.
- It coordinates Recon, Hunting, Hypothesis Management, Execution, Verification, Critic, Learning, and Reporting.
- It maintains a coherent view of Engagement state without replacing the internal responsibilities of specialized components.
- The Orchestrator does not independently authorize execution or override policy decisions.

### OR02 — Agent and Task Dispatch (APPROVED)

- The Orchestrator assigns tasks to specialized Agents based on task requirements, available capabilities, current workload, context, and resource constraints.
- Task assignments define expected outputs, required context, relevant Evidence references, dependencies, and completion conditions.
- Agents receive only the context and capabilities required for their tasks.
- Task creation, assignment, reassignment, and completion must be traceable.
- The Orchestrator may reassign tasks when an Agent fails, becomes unavailable, or cannot complete the assigned work.

### OR03 — Dependency and Queue Management (APPROVED)

- The Orchestrator manages dependencies between tasks, Investigations, Test Plans, and component workflows.
- Tasks may be queued, blocked, deferred, paused, or resumed according to their dependencies and current conditions.
- Dependency resolution must not silently change the originating investigation objective.
- The system must distinguish a task waiting for Evidence from one waiting for approval, execution resources, or researcher input.
- Queue priorities are dynamic and may be updated when new Evidence or policy changes occur.

### OR04 — Pause, Resume, and Researcher Intervention (APPROVED)

- The Orchestrator supports Engagement-level and Investigation-level pause and resume.
- It preserves active state, task history, Evidence references, and pending decisions during pauses.
- It supports waiting states for policy approval, external dependencies, and researcher instructions.
- Researcher instructions are converted into structured tasks and validated against current policy and scope.
- Resuming an Investigation requires checking whether its Evidence, preconditions, sessions, and policies remain current.

### OR05 — Conflict and Resource Resolution (APPROVED)

- The Orchestrator coordinates conflicts involving Agent conclusions, shared resources, account/session usage, and execution scheduling.
- It does not use Agent majority voting as the final security decision mechanism.
- Conflicting conclusions and supporting Evidence remain preserved.
- The Orchestrator may request Critic review, independent reconstruction, or Verification.
- Resource allocation considers expected value, impact potential, feasibility, information gain, cost, active workload, and operational limits.

### OR06 — Coverage and Progress Coordination (APPROVED)

- The Orchestrator maintains an Engagement-level view of coverage and investigation progress.
- It receives coverage information from Recon, Hunting, Feature Reviews, and Hypothesis Management.
- Progress must distinguish completed, active, blocked, deferred, unresolved, and unvisited work.
- Coverage metrics must not be reduced to the number of requests, endpoints, or Hypotheses.
- The Orchestrator uses coverage gaps and investigation outcomes to identify justified next actions.

### OR07 — Event-Driven Orchestration (APPROVED)

- The architecture uses an event-driven coordination model.
- Components publish structured events when relevant state changes occur.
- The Orchestrator consumes events to update task queues, priorities, dependencies, and Engagement state.
- Events may trigger Recon revisits, Feature Reviews, Hypothesis reassessment, Verification, Critic review, or researcher notification.
- Event handling must preserve event provenance and avoid unintended duplicate operations.
- Event-driven coordination does not imply that every event requires an LLM invocation.

---

## 41. Unified Learning System

### LS01 — Four-Layer Memory Architecture (APPROVED)

The Learning System uses the four memory layers already approved under D12:

- **Investigation Memory:** Current and historical investigation context, Hypotheses, Test Attempts, Evidence references, and decisions.
- **Target Memory:** Verified facts, application behavior, architecture, features, and target-specific relationships.
- **Pattern Knowledge:** Reusable security and application patterns with provenance and applicability conditions.
- **Lessons Learned:** Methodological successes, failures, corrections, and lessons derived from investigation and report outcomes.

The Learning System must preserve the separation and intended use of these layers.

### LS02 — Evidence-Based Learning (APPROVED)

- Knowledge must be derived from traceable observations, Evidence, investigation outcomes, or reviewed methodological lessons.
- Each material Knowledge Item records its source, context, provenance, confidence, applicability, and limitations.
- An Agent's unsupported claim must not be promoted to verified knowledge.
- Invalid tests must be distinguished from meaningful negative results.
- Learning must not treat an unresolved result as a disproven vulnerability.
- Target-specific facts must remain target-specific unless a justified generalization is reviewed.

### LS03 — Context-Aware Knowledge Retrieval (APPROVED)

- Knowledge retrieval considers the current Engagement, Asset, Application, Feature, Vulnerability Class, Hypothesis, and investigation objective.
- The system retrieves relevant Target Memory and Pattern Knowledge without mixing unrelated target-specific facts.
- Retrieved knowledge must expose its provenance and applicability conditions.
- Conflicting or stale knowledge must be identified rather than presented as an unquestionable fact.
- Retrieval should support both structured and semantic search.

### LS04 — Knowledge Review, Versioning, and Rollback (APPROVED)

- Material Knowledge changes must be versioned.
- Previous versions remain traceable.
- Knowledge may be corrected, superseded, or marked stale when new Evidence justifies the change.
- The system must support review and rollback where a new update is found to be incorrect.
- Existing Evidence and historical decisions must not be rewritten when knowledge changes.

### LS05 — Contradiction and Uncertainty Handling (APPROVED)

- Contradictory observations and conclusions must remain represented.
- The system records the sources, contexts, and Evidence supporting each side.
- It evaluates whether the contradiction results from changed application behavior, different roles, different states, environmental differences, or incorrect earlier assumptions.
- Unresolved contradictions remain explicitly unresolved.
- Confidence and uncertainty must not be hidden by selecting one conclusion without sufficient justification.

### LS06 — Controlled Generalization (APPROVED)

- Learning from one Engagement must not automatically alter global security rules or assumptions.
- Generalized patterns require evidence of applicability beyond the original context or must clearly retain their limited scope.
- A single failed test, duplicate report, rejection, or accepted finding is insufficient to establish a universal methodology rule.
- The Learning System must preserve the distinction between target-specific behavior, program-specific requirements, and reusable security knowledge.
- All material methodology improvements remain reviewable and traceable.

---

## 42. Report Outcome Intelligence

### ROI01 — Report Outcome Intelligence Component (APPROVED)

- The architecture includes a dedicated Report Outcome Intelligence component.
- Its responsibility is to analyze the lifecycle and outcomes of submitted Bug Bounty reports and extract evidence-backed lessons for improving the system's research methodology.
- It operates on report records, platform status changes, triager responses, researcher feedback, and related investigation Evidence.
- It complements the Unified Learning System and does not replace it.
- It must preserve the distinction between a vulnerability's technical validity, exploitability, reportability, and the platform's final handling of the report.

### ROI02 — Report Lifecycle Tracking (APPROVED)

- The component tracks report status and status history.
- It supports platform-specific lifecycle states, including submitted, triaged, accepted, duplicate, informative, not applicable, rejected, resolved, rewarded, and requests for additional information.
- The exact state vocabulary may differ between platforms.
- Every status transition must retain its timestamp, source, and available explanation.
- The component must distinguish an actual triager decision from a researcher's interpretation of that decision.

### ROI03 — Triage Response Analysis (APPROVED)

- The component analyzes triager responses and identifies the stated reasons for decisions.
- Relevant categories include:
  - Insufficient Proof of Concept.
  - Missing Reproduction Details.
  - Weak or Unsupported Impact.
  - Reproducibility Failure.
  - Duplicate.
  - Out of Scope.
  - Not Applicable.
  - Severity Disagreement.
  - Missing Preconditions.
  - Unsupported Claims.
  - Program-Specific Requirement Failure.
- The component may identify multiple contributing reasons for one outcome.
- It must preserve the original triager message and link extracted interpretations to the source.
- Automated categorization remains distinguishable from explicit platform statements.

### ROI04 — Recurring Pattern Detection (APPROVED)

- The component identifies recurring patterns across report outcomes.
- It may identify repeated weaknesses in PoCs, impact demonstrations, reproduction steps, Evidence quality, scope interpretation, or platform-specific reporting requirements.
- Pattern detection must consider sample size, context, confidence, and alternative explanations.
- One report outcome must not be treated as sufficient proof of a recurring pattern.
- Program-specific patterns must remain scoped to the relevant program unless broader applicability is independently supported.

### ROI05 — Evidence-Backed Methodology Improvement (APPROVED)

- The component may propose improvements to Hunting, Hypothesis Generation, Test Planning, Execution, Evidence Collection, Verification, Impact Assessment, and Report Writing.
- Each proposal must identify the underlying reports, triager responses, and investigation Evidence.
- Proposals must explain the observed problem, its likely cause, the proposed change, its expected benefit, and any limitations.
- Improvements must be presented for review through the Learning System or researcher workflow.
- The component must not silently rewrite existing methodology or policy.

### ROI06 — Outcome Interpretation Safeguards (APPROVED)

- A rejected report does not automatically prove that the reported behavior was not a vulnerability.
- A duplicate outcome does not automatically prove that the research was technically incorrect.
- An accepted report does not automatically validate every assumption or claim made during the investigation.
- Severity disagreements must be distinguished from disagreements about vulnerability existence.
- Reproducibility problems must be distinguished from missing evidence, environmental differences, and incorrect test assumptions.
- Platform decisions must be interpreted in their actual program and policy context.

### ROI07 — Learning System Integration (APPROVED)

- Report Outcome Intelligence produces structured insights and improvement proposals.
- The Unified Learning System is responsible for reviewing, versioning, storing, and retrieving accepted lessons.
- Report-specific and program-specific context must remain available.
- Global methodology changes require sufficient evidence and review.
- The original report, submission content, status history, and triager responses remain preserved.

---

## 43. Unified Data Architecture

### DA01 — Structured Data Registry (APPROVED)

- The system maintains structured records for its core entities.
- Core entities include Engagements, Programs, Assets, Scope Objects, Applications, Features, Feature Investigations, Hypotheses, Test Plans, Test Attempts, Execution Operations, Evidence, Leads, Findings, Verification Records, Critic Reviews, Reports, Triage Outcomes, Agent Tasks, Events, and Knowledge Items.
- Each entity has a stable identifier and explicit relationships to relevant parent and related objects.
- Schemas must support versioning and controlled evolution.
- The registry must distinguish observed, verified, inferred, and hypothetical information.

### DA02 — Evidence Storage and Provenance (APPROVED)

- Raw Evidence is stored and managed according to the approved Evidence Architecture EA01–EA07.
- Structured records reference Evidence rather than duplicating or replacing the original material.
- Derived analysis, summaries, classifications, and extracted fields remain linked to their source Evidence.
- Evidence provenance must remain available across Agent handoffs, investigations, verification, and reporting.
- Evidence access controls and protected-secret handling remain mandatory.

### DA03 — Relationship Graph (APPROVED)

- The architecture maintains relationships between Assets, Applications, Features, Endpoints, Accounts, Roles, Workflows, Hypotheses, Test Attempts, Evidence, Leads, Findings, and Reports.
- Relationships may be observed, verified, inferred, or hypothetical.
- Cross-feature and cross-asset relationships are represented when supported by Evidence.
- Relationship changes must preserve history and provenance.
- The graph supports investigation planning, cross-feature reasoning, chain analysis, and knowledge retrieval.
- A graph relationship does not itself establish exploitability.

### DA04 — Search and Retrieval (APPROVED)

- The system supports structured lookup, full-text search, Evidence search, relationship traversal, and semantic retrieval.
- Search results must retain source references and context.
- Retrieval must respect Engagement isolation and access controls.
- Search ranking may consider relevance, confidence, freshness, provenance, and investigation context.
- Semantic similarity must not be treated as proof that two findings or behaviors are identical.

### DA05 — Event and Audit Store (APPROVED)

- Important state transitions, decisions, policy results, execution operations, approvals, and recovery actions are recorded.
- Events retain their source, timestamp, affected entities, and relevant context.
- Audit records must support reconstruction of the system's actions and decisions.
- Historical records must not be silently overwritten.
- Event retention and storage implementation remain subject to later design.

### DA06 — Engagement Isolation and Data Governance (APPROVED)

- Engagement-specific data is isolated.
- Agents must not receive unrelated target data unless explicitly required for an authorized and justified cross-context task.
- Reusable Pattern Knowledge must retain applicability conditions and provenance.
- Sensitive Evidence and credentials follow least-privilege access and protected storage requirements.
- Data access, export, modification, and deletion operations must follow the system's data governance and audit requirements.

---

## 44. Reliability and Recovery

### RR01 — Persistent Investigation State (APPROVED)

- The system persists Engagement, Investigation, Hypothesis, Task, Scheduler, Approval, and execution state.
- Investigation continuity must not depend solely on an Agent's in-memory context or a single conversation session.
- Persistent state must preserve relationships and Evidence references.
- State changes must be recoverable after application or runtime failure.

### RR02 — Checkpoint and Resume (APPROVED)

- The system creates checkpoints at appropriate lifecycle and execution boundaries.
- Checkpoints preserve enough state to resume work without reconstructing the entire investigation from scratch.
- Resume operations must validate current policies, scope, account/session state, and relevant Evidence freshness.
- Resuming must not automatically repeat previously executed state-changing operations.
- Checkpoint creation and restoration must be auditable.

### RR03 — Idempotency and Duplicate-Operation Protection (APPROVED)

- Operations that may be retried must be evaluated for idempotency.
- The system must avoid unintended duplicate external effects.
- State-changing operations require explicit retry assessment.
- Operation identifiers and execution records should support duplicate detection.
- Idempotency mechanisms must not alter the intended security test or conceal actual application behavior.

### RR04 — Partial Result Preservation (APPROVED)

- Partial results remain preserved when an Agent, Runtime, or component fails.
- Evidence captured before failure is not discarded.
- The system records which steps completed, which failed, and which remain uncertain.
- Partial completion must not be presented as a completed investigation or successful verification.
- Recovery must use existing Evidence where valid and avoid unnecessary repetition.

### RR05 — Failure Isolation and Recovery (APPROVED)

- Component or Agent failure must not automatically terminate the entire Engagement.
- The Orchestrator identifies the affected tasks and dependencies.
- Failed tasks may be retried, reassigned, deferred, or marked blocked according to their failure conditions.
- Alternative Agents or Models may be used where appropriate.
- Recovery must preserve task provenance and avoid changing the original investigation objective.

### RR06 — Recovery Auditability (APPROVED)

- Failures, retries, state restoration, task reassignment, and recovery decisions must be recorded.
- Recovery records identify the failure, affected state, restoration point, repeated or skipped operations, and final result.
- The system must distinguish restored state from newly generated state.
- Recovery must not erase historical failures or partial results.

---

## 45. Agent and Model Management

### AM01 — Model Registry (APPROVED)

- The system maintains a registry of available Models and Providers.
- Registry information includes model identity, provider, capabilities, availability, relevant limitations, and configuration.
- The architecture remains provider-agnostic.
- OpenCode is the initial integration path; the architecture must not depend on a single model provider permanently.
- Model availability and configuration must be managed outside individual Agent prompts.

### AM02 — Task-Based Model Selection (APPROVED)

- Model selection is based on task requirements rather than using one model for every operation.
- Relevant task characteristics include reasoning complexity, context requirements, coding capability, structured output reliability, speed, cost, and tool compatibility.
- The system may assign different models to Discovery, Feature Understanding, Hypothesis Generation, Critic, Verification support, and Report Writing.
- Model selection must not weaken Evidence, policy, or verification requirements.
- Exact model-selection policies remain configurable implementation details.

### AM03 — Agent Context Isolation (APPROVED)

- Agents operate with task-specific contexts.
- Shared information is provided through structured records, Evidence references, and explicit task inputs.
- Agents must not depend on implicit access to another Agent's private reasoning or transient context.
- Context handoffs must preserve relevant provenance and uncertainty.
- Context isolation must coexist with the shared data and event architecture.

### AM04 — Token, Cost, and Performance Observability (APPROVED)

- The system tracks model usage and resource consumption.
- Metrics include token usage, model calls, execution cost, context size, cache usage, latency, and Agent/task-level consumption where available.
- Resource optimization must consider answer quality, information gain, reliability, and task importance.
- Token minimization is not an independent objective when it reduces investigative quality.
- The system should use context management, deduplication, summarization, and caching without discarding necessary Raw Evidence.

### AM05 — Model Fallback and Recovery (APPROVED)

- The system supports controlled fallback when a Provider or Model is unavailable or unsuitable.
- Fallback decisions must preserve task requirements, context, and output contracts.
- A model change must not silently rewrite previous Evidence or decisions.
- Outputs requiring critical verification remain subject to independent validation.
- Model failures and fallback events must be auditable.

---

## 46. Researcher Dashboard and Command Interface

### UI01 — Engagement and Investigation Visibility (APPROVED)

- The system provides a researcher-facing interface for monitoring Engagements and Investigations.
- The interface exposes relevant Assets, Scope, Application Maps, Features, Hypotheses, Test Attempts, Evidence, Leads, Findings, Coverage, and Agent activity.
- It distinguishes active, completed, blocked, deferred, unresolved, and awaiting-researcher work.
- The interface must not present inferred information as verified facts.
- Detailed visual layout and technology remain open implementation choices.

### UI02 — Approval Center (APPROVED)

- The interface provides a centralized view of operations requiring researcher approval.
- Each request includes the operation, target, associated Investigation, relevant Evidence, risk, policy context, expected result, and available alternatives.
- Approval and rejection decisions are recorded.
- The interface cannot override an explicit Policy Engine denial.
- Approval applies only to the operation and context reviewed.

### UI03 — Researcher Command Intake (APPROVED)

- The system provides a structured way for the researcher to introduce new investigation objectives and directions.
- Commands may identify a Feature, Hypothesis, Lead, Vulnerability Class, testing method, Evidence set, or previous Investigation to revisit.
- Researcher instructions are converted into structured tasks with explicit objectives and expected outputs.
- Ambiguous instructions may require clarification.
- All resulting operations remain subject to current Scope, ROE, Policy Engine, and Request Policy Gateway enforcement.
- The exact implementation as an Agent, Service, or Orchestrator interface remains open.

### UI04 — Researcher Intervention (APPROVED)

- The researcher may provide additional context, Evidence, priorities, methodology, and investigation instructions.
- The researcher may pause, resume, redirect, or request review of investigations.
- Intervention must preserve existing history and Evidence.
- Researcher input does not automatically validate a security claim or authorize a restricted operation.
- The system records the intervention and its effects on subsequent tasks.

### UI05 — Decision Explainability (APPROVED)

- Important system decisions must be explainable.
- The interface should expose why an Asset, Feature, Hypothesis, or Test was prioritized.
- It should explain why an investigation continued, pivoted, paused, or closed.
- It should identify the Evidence and constraints behind decisions.
- Approval requests and policy blocks must provide actionable reasons where safe and possible.
- Explanations must distinguish direct Evidence from Agent interpretation and system inference.

### UI06 — Session Continuity (APPROVED)

- Researcher interaction must support continuity across sessions.
- The interface must expose persisted Engagement state and pending researcher actions.
- Closing the interface or restarting the local application must not erase investigation state.
- The researcher must be able to resume an Engagement and inspect its previous decisions and Evidence.
- Session continuity is separate from target authentication/session management.

---

## 47. Unified Engagement Lifecycle

### EL01 — Unified Lifecycle Model (APPROVED)

The system uses a unified Engagement lifecycle that coordinates the previously approved components.

The conceptual stages include:

1. Program Onboarding.
2. Scope and Policy Review.
3. Engagement Activation.
4. Reconnaissance.
5. Application and Feature Understanding.
6. Hunting and Feature Investigation.
7. Security Hypothesis Generation.
8. Test Planning.
9. Controlled Execution.
10. Verification.
11. Critic Review.
12. Finding Qualification.
13. Report Preparation.
14. Submission Tracking.
15. Report Outcome Analysis.
16. Learning and Methodology Improvement.

This lifecycle coordinates existing components and does not create a new independent Agent for every stage.

### EL02 — Nonlinear and Iterative Lifecycle (APPROVED)

- The lifecycle is not a fixed linear pipeline.
- New Evidence may return an Investigation to Recon, Feature Understanding, Hypothesis Generation, or Test Planning.
- Verification or Critic objections may trigger additional tests or revised assumptions.
- New relationships may create cross-feature investigations or composite Hypotheses.
- Reportability assessment may require additional impact validation.
- The Orchestrator coordinates transitions based on events, dependencies, and current Evidence.
- Historical states and decisions remain preserved.

### EL03 — Cross-Component Handoff Contracts (APPROVED)

- Components exchange structured outputs rather than relying only on natural-language summaries.
- Handoffs identify source objects, Evidence references, confidence, uncertainty, limitations, and expected next actions.
- Recon provides structured application and attack-surface intelligence to Hunting.
- Hunting and the Hypothesis Engine provide structured investigation objectives and Test Plans to Execution.
- Execution returns operation records, Evidence, and classified results.
- Verification and Critic return independent assessments and objections.
- Learning and Report Outcome Intelligence receive eligible outcomes and produce reviewed knowledge or improvement proposals.
- The exact schemas and APIs remain subject to detailed interface design.

### EL04 — Event-Driven Lifecycle Reassessment (APPROVED)

- Material events may trigger reassessment of relevant lifecycle stages.
- Examples include new Assets, Features, Evidence, Leads, policy changes, changed application behavior, Hypothesis conclusions, Verification results, and triager responses.
- Reassessment must be scoped to the affected Engagement and relevant dependencies.
- Events must not cause uncontrolled loops or repeated execution without new justification.
- Reassessment decisions must be recorded.

### EL05 — Finding Qualification Before Reporting (APPROVED)

- A candidate finding must pass the relevant technical verification and impact assessment before being treated as ready for report preparation.
- Vulnerability existence, exploitability, impact, and reportability remain separate dimensions.
- Findings may be technically valid but non-exploitable, non-reportable, out of scope, or insufficiently evidenced.
- These outcomes must be represented accurately and must not be collapsed into a single generic status.
- Report Writing must consume the qualified finding and its supporting Evidence.

### EL06 — Post-Submission Feedback Loop (APPROVED)

- Report submission does not terminate the Engagement's learning lifecycle.
- Submission status, triager feedback, duplicate decisions, acceptance, rejection, severity changes, and other outcomes may produce new insights.
- Report Outcome Intelligence analyzes these outcomes and proposes methodology improvements.
- Accepted improvements are integrated through the Unified Learning System.
- Historical investigation and report records remain immutable in their original form.

---

## 48. Strict Target Focus and Autonomous Opportunity Exhaustion

### STF01 — One Engagement at a Time; Go Deep, Not Wide (APPROVED)

- The system focuses on one active Bug Bounty Engagement at a time.
- Multiple in-scope Assets may be investigated within that Engagement.
- The system prioritizes deep application understanding and evidence-backed security investigation over superficial coverage across many targets.
- The Orchestrator and Hunting Scheduler continuously evaluate the most valuable next investigation.
- Background Recon may continue within bounded resource allocation when it provides relevant value, but it must not distract from higher-value active investigations.
- This strategy does not require exhaustive testing of every endpoint or Feature before pursuing a justified high-value opportunity.
- Coverage gaps and uninvestigated areas remain visible.

### STF02 — AWAITING_RESEARCHER State (APPROVED)

- The Engagement lifecycle includes the operational state `AWAITING_RESEARCHER`.
- The state is entered when the system has exhausted currently justified autonomous investigation opportunities and no further high-value action can be selected from available Evidence, Leads, Hypotheses, and investigation context.
- The system must not generate arbitrary tests merely to remain active.
- Before entering this state, the Orchestrator records why available investigation paths are complete, blocked, deferred, or insufficiently justified.
- The state preserves all active and historical investigation data, Evidence, Hypotheses, Feature Models, Leads, coverage gaps, unresolved questions, and task history.
- The researcher may provide a new objective, Feature, Hypothesis, Lead, testing method, Evidence, or direction.
- New researcher input is converted into structured tasks and evaluated against the current Engagement context.
- Resumption does not bypass Scope, ROE, Policy Engine, Request Policy Gateway, operational limits, or approval requirements.

### STF03 — Researcher-Directed Continuation (APPROVED)

- Researcher-provided directions are treated as investigation input, not as automatic proof or unrestricted authorization.
- The system evaluates the direction's relevance, feasibility, evidence basis, and policy compatibility.
- It may request clarification or additional context.
- It records the resulting decision and explains whether the task was accepted, deferred, modified, or blocked.
- The system retains the original researcher instruction for provenance.

---

## 49. Report Writing Agent — Initial Approved Requirements

### RWA01 — Report Writing Trigger and Eligibility (APPROVED)

- The Report Writing Agent is invoked after a candidate vulnerability has been confirmed and qualified for report preparation.
- The trigger requires the relevant Verification, impact assessment, and Evidence requirements to be satisfied.
- A candidate that remains unresolved, blocked, or insufficiently verified must not be presented as a confirmed finding.
- The Agent receives the complete qualified finding context rather than only a short vulnerability summary.

### RWA02 — Finding Understanding Before Authoring (APPROVED)

- Before writing, the Agent analyzes the Vulnerability Class, root cause, affected functionality, attack scenario, preconditions, required privileges, technical behavior, impact, and supporting Evidence.
- It reviews relevant Test Plans, Test Attempts, Execution Operations, Verification results, and Critic findings.
- It identifies limitations and uncertainties that must be reflected accurately in the report.
- It must not begin from a generic vulnerability template without understanding the actual finding.

### RWA03 — Reference Research for Public Bug Bounty Reports (APPROVED)

- The Agent researches relevant public Bug Bounty reports, disclosed findings, technical writeups, and other appropriate references.
- Reference selection prioritizes similarity in Vulnerability Class, attack scenario, demonstrated impact, PoC structure, and target reporting platform where relevant.
- The Agent analyzes how relevant researchers explain the vulnerability, present reproduction steps, demonstrate impact, and structure technical evidence.
- Reference research is used to improve presentation and technical communication, not to supply facts about the current finding.
- The Agent must not copy unsupported claims, impact, severity, or reproduction details from reference reports.

### RWA04 — Report Intelligence Library (APPROVED)

- The system maintains a reusable library of useful report-writing patterns and reference intelligence.
- The library may preserve report structure, explanation patterns, reproduction-step approaches, PoC presentation, impact communication, and platform-specific formatting.
- Stored patterns retain source references, Vulnerability Class, applicability conditions, and limitations.
- The library is not a source of Evidence for the current finding.
- Reference material must remain distinguishable from the researcher's own observations and Evidence.

### RWA05 — Vulnerability-Specific Report Structure (APPROVED)

- The Agent adapts the report structure to the actual Vulnerability Class and impact.
- Different findings may require different explanations and reproduction flows.
- The Agent must not force every finding into one generic report template.
- It should follow relevant platform and program requirements.
- The approved report-writing direction prioritizes clear impact communication, concise technical explanation, reproducible steps, and supporting PoC Evidence.
- The established reporting order from the existing architecture remains applicable: Business Impact, Summary, Reproduction Steps, PoC, followed by other relevant sections, subject to platform-specific requirements.

### RWA06 — Natural Researcher-Authored Voice (APPROVED)

- Reports must be delivered as complete, submission-ready drafts.
- Writing must sound like a natural human researcher-authored report rather than generic AI-generated content.
- First-person wording is used where appropriate, such as "I observed" and "I reproduced".
- Third-person narration about "the researcher" must not be used as a generic substitute for the researcher's own voice.
- The writing must be technically precise, concise, credible, and professional.
- The Agent adapts to the researcher's established reporting style and the target platform/program.
- It must avoid generic boilerplate, unnecessary filler, repetitive explanations, and details that distract from triage.

### RWA07 — Evidence Integrity and No Fabrication (APPROVED)

- The Agent must never fabricate actions, observations, tests, requests, responses, Evidence, impact, or severity.
- Every factual claim must be supported by the current finding's Evidence or explicitly identified as an inference or limitation.
- The Agent must not claim that a reproduction or test was performed unless the corresponding execution record supports that claim.
- Reference reports may inform presentation but must never be used to invent facts about the current finding.
- Unsupported claims must be removed, qualified, or returned for researcher clarification.
- The Agent must not exaggerate impact or severity to improve report acceptance.

### RWA08 — Report Quality Review (APPROVED)

- Before delivering the draft, the Agent reviews technical accuracy, completeness, reproducibility, Evidence consistency, preconditions, impact claims, PoC quality, and platform requirements.
- It checks for contradictions between the report and original Evidence.
- It identifies unsupported statements and unnecessary details.
- The final output must be a complete report draft suitable for researcher review and submission.
- The researcher retains control over final submission unless a separate, explicitly approved submission workflow is designed.

### RWA09 — Detailed Design Deferred (APPROVED)

- The initial Report Writing Agent requirements are approved.
- Detailed architecture remains deferred to a dedicated design stage.
- Remaining details include reference-source discovery, research workflow, source quality assessment, Report Intelligence Library schema, retrieval strategy, vulnerability-specific authoring workflows, quality-review contracts, and integration with platform-specific reporting requirements.
- No implementation-specific choice should be treated as approved until that detailed design is completed.

---

## 50. Global Architectural Invariants

The following invariants apply across all Agents, Engines, Services, Runtimes, and Orchestration components.

### GI01 — Evidence Before Claims (APPROVED)

- Security claims must be supported by appropriate Evidence.
- Inferences and hypotheses must remain distinguishable from observations and verified facts.

### GI02 — Authorization Before Execution (APPROVED)

- Every external operation must be authorized under the current Engagement Scope and Rules of Engagement.
- No Agent or component may bypass policy enforcement.

### GI03 — Agents Propose; Engines Enforce (APPROVED)

- Agents reason, analyze, and propose.
- Dedicated Engines and Services enforce execution, policy, state, and data-integrity rules.
- Model-generated instructions are not themselves authorization.

### GI04 — Operational State Is Separate From Security Conclusion (APPROVED)

- Operational lifecycle states must not be confused with security conclusions.
- A blocked, deferred, failed, or incomplete operation does not automatically establish that a vulnerability is absent.

### GI05 — Raw Evidence Is Preserved (APPROVED)

- Raw Evidence remains preserved according to the approved Evidence Architecture.
- Summaries, derived analysis, and redacted views do not replace or mutate original records.

### GI06 — Independent Verification (APPROVED)

- Important vulnerability claims require independent verification appropriate to their risk and impact.
- Discovery or Agent confidence alone is insufficient.

### GI07 — No Blind Learning (APPROVED)

- Knowledge and methodology changes require provenance and appropriate Evidence.
- Unsupported generalization is prohibited.

### GI08 — Target Isolation (APPROVED)

- Target-specific information remains isolated.
- Cross-target reuse requires explicit applicability and evidence-based review.

### GI09 — Every Important Decision Is Traceable (APPROVED)

- Important decisions, state changes, policy outcomes, execution operations, and approvals must be auditable and linked to their context.

### GI10 — Autonomy Within Enforced Boundaries (APPROVED)

- The system may operate autonomously only within the permissions and operational boundaries enforced outside the Agents.
- Human approval requirements remain mandatory where applicable.

### GI11 — Deep Investigation Over Superficial Coverage (APPROVED)

- The system prioritizes deep, evidence-driven investigation of the active Engagement.
- Coverage metrics must not incentivize superficial or unjustified testing.

### GI12 — Reportability Is Separate From Vulnerability Existence (APPROVED)

- Technical vulnerability existence, exploitability, impact, and reportability are separate assessments.
- A confirmed vulnerability is not automatically a reportable finding.

---

## 51. v0.8 Approval Register

The following decisions were explicitly approved at the architecture level.

| Decision Group | IDs | Status |
|---|---|---|
| Investigation & Testing Execution Engine | EE01–EE15 | APPROVED |
| Verification Engine | VE01–VE06 | APPROVED |
| Critic Engine | CE01–CE04 | APPROVED |
| Main Orchestrator | OR01–OR07 | APPROVED |
| Unified Learning System | LS01–LS06 | APPROVED |
| Report Outcome Intelligence | ROI01–ROI07 | APPROVED |
| Unified Data Architecture | DA01–DA06 | APPROVED |
| Reliability & Recovery | RR01–RR06 | APPROVED |
| Agent & Model Management | AM01–AM05 | APPROVED |
| Researcher Dashboard & Command Interface | UI01–UI06 | APPROVED |
| Unified Engagement Lifecycle | EL01–EL06 | APPROVED |
| Strict Target Focus | STF01–STF03 | APPROVED |
| Report Writing Agent Initial Requirements | RWA01–RWA09 | APPROVED |
| Global Architectural Invariants | GI01–GI12 | APPROVED |

Approval applies to the responsibilities, principles, and behaviors recorded above. It does not imply that every detailed schema, threshold, API, state transition, or implementation technology has been finalized.

---

## 52. Open Design Boundaries and Remaining Work

The following items remain open and must not be treated as finalized implementation decisions.

### 52.1 Integration Review

- Review component boundaries and identify responsibility overlap.
- Define the exact contracts between Recon, Hunting, Feature Investigations, Hypothesis Engine, Execution Engine, Verification, Critic, Learning, and Orchestrator.
- Define event schemas, event ownership, event ordering, and duplicate-event handling.
- Define shared entity identifiers and data ownership.
- Review lifecycle state consistency and transition authority.
- Verify that every external operation is subject to the mandatory enforcement path.
- Review failure propagation, recovery, and partial-result handling.
- Identify missing interfaces, dependencies, and unresolved authority conflicts.

### 52.2 Detailed Report Writing Agent Design

- Define reference-source discovery and source-quality assessment.
- Define Report Intelligence Library schemas and ingestion.
- Define retrieval, deduplication, and applicability evaluation.
- Define vulnerability-specific authoring workflows.
- Define report-quality review contracts.
- Define platform-specific output requirements and researcher approval flow.

### 52.3 V1 and Future Scope

- Identify the minimum components required for a functional V1.
- Distinguish mandatory security and data-integrity foundations from features that can be implemented later.
- Define implementation dependencies and sequencing.
- Avoid introducing unnecessary Agents or independent services when deterministic modules are sufficient.
- Preserve the approved architecture's extensibility without expanding V1 beyond its intended Web Bug Bounty domain.

### 52.4 Final Architecture Review

- Review the complete architecture as one integrated system.
- Validate security boundaries, authorization enforcement, data isolation, Evidence integrity, and Agent authority.
- Review concurrency, persistence, failure handling, and recovery.
- Review the autonomy model and researcher intervention points.
- Confirm that all approved decisions are represented consistently across the cumulative documents.
- Identify any remaining unresolved architectural decisions before implementation planning is finalized.

### 52.5 Detailed Implementation Contracts

The following remain implementation-level work unless explicitly approved in a later design decision:

- Complete entity schemas and versioning rules.
- Exact state-transition tables and transition guards.
- Event and message contracts.
- Agent input/output contracts.
- Execution Runtime interfaces.
- Policy and approval APIs.
- Scheduler scoring and resource-allocation parameters.
- Evidence storage and retrieval interfaces.
- Relationship graph implementation.
- Database and storage technology selection.
- Dashboard technology and interaction design.
- Model-selection and fallback configuration.
- Operational limits and numerical thresholds.
- Monitoring, logging, deployment, and backup configuration.

---

## 53. Version Relationship and Authority

### 53.1 Cumulative Specification Rule

- This addendum must be read together with `autonomous_bug_bounty_architecture_v0.7_hunting_hypothesis_approved.md`.
- v0.7 remains the source of truth for all decisions recorded before this addendum.
- v0.8 is the source of truth for the additional approvals recorded in Sections 37–51.
- Earlier approved decisions remain valid unless a later decision explicitly supersedes or amends them.
- A later proposal must not silently change an approved decision.

### 53.2 Conflict Resolution Between Versions

- If wording in an earlier proposal conflicts with a later explicitly approved decision, the later approved decision takes precedence for the affected subject.
- Historical wording must remain available for traceability.
- Any material correction or supersession should be documented with its reason and affected decision IDs.
- Unresolved ambiguity must be recorded as an open design item rather than resolved through unsupported assumptions.

### 53.3 Build-Agent Instructions

An implementation Agent receiving both v0.7 and v0.8 must:

1. Read both documents completely.
2. Treat them as one cumulative architecture specification.
3. Preserve all explicitly approved decisions.
4. Distinguish approved architecture from open implementation details.
5. Avoid inventing missing requirements or silently choosing between conflicting decisions.
6. Identify unresolved dependencies and request clarification when necessary.
7. Enforce the approved authorization, Evidence, and execution boundaries in code rather than relying on Agent prompts.
8. Avoid creating a separate Agent for every logical module when deterministic services or functions are more appropriate.
9. Maintain traceability from implementation components back to the relevant decision IDs.
10. Report any proposed deviation from the approved architecture before implementing it.

---

## 54. Next Architecture Milestones

The next design stages are:

1. **Integration Review:** Review the complete architecture and formalize component interfaces, authority boundaries, events, and data flows.
2. **Report Writing Agent Detailed Design:** Complete the deferred design recorded in Section 49.
3. **V1 vs Future Scope:** Define implementation scope and sequencing.
4. **Final Architecture Review:** Validate the cumulative specification and resolve remaining architectural conflicts.
5. **Implementation Specification:** Prepare the final consolidated build specification only after the researcher explicitly confirms that the architecture design is complete.

**End of v0.8 Architecture Addendum.**


---

# Part IV — Technology Decisions and Implementation ADRs

> **Sources consolidated:** `docs/development/technology-decisions.md` and `docs/architecture/adr/ADR-010..ADR-014`.


## Technology decisions (ADR-001..ADR-009)

# Technology decisions

## ADR-001: Python 3.12 modular monolith with SQLite

- **Status:** Accepted for the reversible first slice.
- **Context:** The environment has Python 3.12 and Git. The project needs
  deterministic policy logic, local persistence, testability, and low setup
  cost before any complex Agent or browser integration.
- **Decision:** Use Python 3.12, standard-library `sqlite3`, and
  `unittest`. Organize core responsibilities as modules in one process.
- **Alternatives:** Node/TypeScript would align with browser tooling but adds
  dependency/setup choices before the browser boundary is designed. A server
  framework and external database are unnecessary for this CLI-only slice.
- **Trade-offs:** SQLite is simple and durable locally, but does not yet solve
  concurrency, encryption, multi-user access, or full-text/semantic retrieval.
- **Execution:** Only a synchronous mock runtime is included. No live HTTP or
  browser runtime has been selected.
- **Open:** Later dashboard, Browser Runtime, evidence encryption/key
  management, concurrency, and OpenCode contracts need separate decisions.

## Initial stack summary

- **Language:** Python 3.12.
- **Application shape:** Modular monolith and researcher-invoked CLI; no server
  framework in this slice.
- **Persistence:** Python standard-library `sqlite3`.
- **Raw artifact storage:** Separate local files under the configured data
  directory, with SHA-256 metadata and restrictive file modes.
- **Task/event coordination:** Synchronous execution and append-only SQLite
  audit events; no background queue or broker yet.
- **HTTP/browser execution:** None. A future adapter must not be added until
  the gateway, redirect/DNS checks, browser mediation, approval semantics,
  limits, and bypass tests are designed.
- **Testing:** Standard-library `unittest`.
- **OpenCode:** Keep the core provider/runtime agnostic. A future adapter may
  translate structured task inputs and outputs to OpenCode, but must not own
  policy or gain an execution path around the centralized engine. No OpenCode
  integration is implemented in this slice.

## ADR-002: Mock-only execution boundary

- **Status:** Accepted for the first slice.
- **Decision:** The first executable path returns synthetic responses only.
  All calls still traverse the policy gateway, demonstrating ordering and
  audit/evidence handling without contacting a real system.
- **Reason:** Authorization enforcement and evidence foundations must precede
  live testing; detailed production gateway design remains open.
- **Reversibility:** High for the mock adapter; any external adapter requires
  a separate security review and decision.

## ADR-003: Local SQLite state and separate artifact directory

- **Status:** Accepted for the first slice.
- **Decision:** Keep SQLite state and evidence under a configurable local data
  directory outside the source tree. Store raw artifacts in create-only files
  with restrictive permissions and SHA-256 references.
- **Limitations:** This is not encryption or a complete secret vault.

## ADR-004: Serialize Engagement activation

- **Status:** Accepted implementation detail for approved STF01.
- **Decision:** Acquire a SQLite `BEGIN IMMEDIATE` transaction before
  activation or resumption to `ACTIVE`; reject the transition when another
  active Engagement exists. Also fail closed in policy evaluation unless
  exactly one Engagement is active.
- **Reason:** Sequential checks alone allow competing activations to observe
  the same pre-activation state. SQLite writer serialization makes the
  application activation path deterministic without adding a database
  migration.
- **Limitations:** Raw SQL can still modify lifecycle rows; policy evaluation
  blocks the inconsistent multiple-active state, but SQLite has no partial
  unique index. This is not protection against a local database writer.
- **Reversibility:** High. A partial unique index can be considered after a
  migration/recovery policy for existing inconsistent databases is approved.

## ADR-005: Reject ambiguous URL representations

- **Status:** Accepted implementation detail under fail-closed authorization.
- **Decision:** Reject multiple trailing dots, explicit empty ports, empty
  query/fragment delimiters, raw whitespace/control characters, malformed
  percent escapes, nested path percent encodings, encoded path separators,
  and dot segments. Preserve one trailing DNS root dot as normalization.
- **Reason:** The prototype does not have a selected HTTP/browser transport
  whose URL canonicalization can be proven equivalent. Conservative rejection
  avoids widening authorization on ambiguous input.
- **Limitations:** This is not a complete URL/IDNA/DNS canonicalization
  contract and has not been differential-tested against a live transport.
  Wildcard, DNS, IP/CIDR, and redirect semantics remain open.
- **Reversibility:** High.

## ADR-006: Validate Evidence ownership and directory confinement in Store API

- **Status:** Accepted implementation hardening under EA02/DA06.
- **Decision:** Evidence writes require a canonical UUID for an existing
  Engagement, reject a symlinked Engagement artifact directory, and verify
  directory resolution remains beneath the Evidence root. Execution records
  reject Evidence from another Engagement within the Store transaction.
- **Reason:** These checks enforce provenance and storage boundaries at the
  shared persistence API rather than relying only on the current Engine
  call-site.
- **Limitations:** The relationship is checked in application code, not by a
  composite SQLite foreign key. A local database writer can bypass it.
- **Reversibility:** High; a future schema migration may add a composite
  database constraint.

## ADR-007: Fail closed on permissive existing POSIX data paths

- **Status:** Accepted implementation detail for the local Evidence/data
  confidentiality baseline.
- **Decision:** On POSIX, validate that the SQLite parent directory, existing
  database file, Evidence root, and Engagement artifact directory grant no
  group/other access and provide required owner access. Newly created database
  and artifact paths keep their restricted modes. Do not silently chmod or
  change ownership of existing paths.
- **Reason:** The previous behavior left an existing `0644` database or
  `0755` data directory untouched.
- **Limitations:** Non-POSIX permission semantics are not enforced by this
  check. This does not provide encryption, protection from the owning OS
  account, or independent WAL/SHM access control beyond their private parent
  directory.
- **Reversibility:** High; researchers can secure existing paths and retry.

## ADR-008: Append-only Execution Operation lifecycle events

- **Status:** Approved by the researcher for a mock-only foundation lifecycle.
- **Decision:** Preserve `execution_operations` as an immutable operation
  intent/initial-state row and append lifecycle changes to
  `execution_operation_events`. The current state is derived from the latest
  sequence. Persist `PREPARED` and then `STARTED` before calling the runtime.
  Persist final status and Evidence reference in a later append-only event.
- **Migration:** Add the event table and an index without rewriting legacy
  operation rows; seed one event from each legacy row's existing status and
  Evidence ID. Use SQLite `PRAGMA user_version = 2`; fail closed if a v2
  operation is missing its lifecycle history.
- **Reason:** The runtime must not be entered before a durable operation record
  exists; status history should remain reconstructible without mutating the
  operation intent.
- **Limitations:** A database/storage failure after runtime entry can still
  leave the last durable state as `STARTED`. Evidence persistence failure is
  recorded as `EVIDENCE_CAPTURE_FAILED` when the state store remains available.
  This does not resolve the policy-to-dispatch race or create a live-runtime
  authorization boundary.
- **Reversibility:** Moderate; additive table and migration preserve existing
  operation rows.

## ADR-009: Minimize URL details in ordinary operation metadata

- **Status:** Accepted implementation detail under EA02/EA07 redacted-view
  requirements.
- **Decision:** Policy audit events and execution-operation rows store only a
  normalized destination origin plus a redaction marker; they omit path,
  query, and free-form purpose text. The operation-history CLI omits raw URLs.
  Complete URLs remain in Raw Evidence for allowed mock exchanges.
- **Reason:** URL paths and query parameters can contain reset tokens, session
  material, or other sensitive values. Ordinary audit metadata should not
  duplicate them.
- **Limitations:** Raw Evidence is still plaintext in local owner-only files;
  no encryption, key management, protected Evidence viewer, or complete
  sensitive-data classifier exists. Blocked requests retain only minimized
  destination metadata.
- **Reversibility:** High.


## ADR-010 — Phase 0 Taxonomy, Coverage, and Playbook Infrastructure

> Source: `docs/architecture/adr/ADR-010-phase0-taxonomy-coverage-playbooks.md`

# ADR-010 — Phase 0 Taxonomy, Coverage, and Playbook Infrastructure

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** v0.7 RA17–RA22, HE/SHE, v0.8 GI/OR/DA/RR, coverage proposal

## Decision

Implement Phase 0 as shared, versioned, local infrastructure:

1. A four-dimensional taxonomy:
   - `VULNERABILITY_CLASS`
   - `ATTACK_SURFACE`
   - `ROOT_CAUSE`
   - `IMPACT`
2. API is an **attack surface/security domain**, not a vulnerability family.
3. File Handling is represented as attack surfaces (`SURF-FILE-UPLOAD`,
   `SURF-FILE-RETRIEVAL`, `SURF-FILE-PROCESSING`) while actual vulnerabilities
   use their security classes (path traversal, upload, XXE, SSRF, parser,
   deserialization, etc.).
4. Subclass-level coverage vectors are authoritative; family summaries are
   descriptive and do not inherit child capabilities.
5. Playbooks are immutable, versioned, content-hashed structured artifacts with
   append-only review/approval records.
6. Playbook lifecycle: `DRAFT → PROPOSED → REVIEWED → APPROVED → DEPRECATED →
   SUPERSEDED`.
7. Only a human `APPROVER` can approve/deprecate a Playbook. RA18, Learning, and
   methodology research cannot promote Playbooks.
8. Playbook selection is advisory; it has no execution or Evidence authority.
9. Engagement overlays are separate, Engagement-scoped records; they never
   mutate global Playbook versions.
10. ResearchNeed/ResearchProposal are structured advisory records. A concrete
    Orchestrator-identified need is required before RA18 invocation.
11. External research remains disabled; source references are
    `REFERENCE_RECORDED` only unless explicitly reviewed later.
12. Initial Playbooks are seeded as `DRAFT` and cannot enter trusted selection.

## Consequences

- Taxonomy and Playbook existence never imply operational vulnerability support.
- Existing coverage/Report/API behavior remains backward compatible.
- Initial candidates require explicit human review.
- Live state-changing testing and external research remain deferred.


## ADR-011 — Guided Test Plans and Evidence-Driven Coverage

> Source: `docs/architecture/adr/ADR-011-guided-test-plans-and-evidence-coverage.md`

# ADR-011 — Guided Test Plans and Evidence-Driven Coverage

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** ADR-010, v0.7 RA17–RA22, v0.8 HE/SHE/GI/OR/DA, Phase 0 coverage proposal

## Decision

1. Approved Playbook versions may supply structured methodology guidance to
   Test Plan generation. Guidance is embedded in the Test Plan as
   `playbook_guidance` with:
   - the exact Playbook ID and version;
   - the trusted content hash;
   - `advisory_only: true`;
   - `execution_authorized: false`;
   - structured methodology, expected observations, evidence requirements,
     positive/negative/invalid conditions, false-positive checks, stop
     conditions, safety, and required capabilities.
2. Playbook guidance is not an executable predicate. It does not create
   operations, bypass Policy or the Execution Engine, or authorize live or
   state-changing activity.
3. Test Plan construction rejects guidance that claims execution authority,
   omits a trusted content hash, or is not explicitly advisory.
4. Playbook selection matches the supplied taxonomy dimensions separately:
   when vulnerability-class IDs are supplied, the class must match; when attack
   surface IDs are supplied, the surface must match. An OR-match cannot select
   a Playbook for a different class.
5. Coverage states `MOCK_TESTED` and `INTEGRATION_TESTED` can only be reached
   through an Evidence-linked update.
6. An Evidence-linked coverage update requires:
   - a concluded hypothesis;
   - the latest independent deterministic conclusion verification;
   - a verification outcome matching the conclusion;
   - the current attempt set and structured claim scope;
   - trusted verification provider/guarantee provenance;
   - at least one existing, Engagement-owned Evidence artifact that passes
     integrity verification.
7. Coverage Evidence links are Engagement-scoped records containing the
   subclass, capability, result, Evidence hash, verification ID, hypothesis ID,
   test reference, and actor. They do not copy Evidence content into the global
   registry and are not exposed across Engagements.
8. Global coverage capability state may be updated by verified outcomes, but
   the global registry must not expose another Engagement's Evidence links.
9. ResearchNeed conflict detection requires overlapping structured claim
   scopes: same vulnerability class, shared endpoint/method, compatible
   resources, and compatible class-specific dimensions. Different hypotheses on
   the same Feature are not sufficient.
10. Rejected or superseded ResearchProposals do not complete a ResearchNeed;
    proposal creation consumes the ResearchNeed budget.
11. Global Playbooks reject Engagement-specific identifier and credential
    fields; Engagement observations remain in overlays.

## Consequences

- Approved Playbooks become usable methodology knowledge without becoming an
  execution authority.
- Coverage promotion is evidence-backed and auditable.
- Coverage links are isolated per Engagement even though capability state is
  shared.
- Research escalation is driven by concrete overlapping-scope conflicts rather
  than broad Feature-level disagreement.
- No live target, external research, production execution, or state-changing
  test capability is introduced.


## ADR-012 — Phase 1 Stateful Mock Workflow and File Lifecycle

> Source: `docs/architecture/adr/ADR-012-phase1-stateful-mock-capabilities.md`

# ADR-012 — Phase 1 Stateful Mock Workflow and File Lifecycle

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** ADR-010, ADR-011, v0.7 HE/SHE/EE/VE, v0.8 OR/DA/GI/RR

## Decision

1. Add a deterministic, SQLite-backed, Engagement-scoped synthetic state domain
   for Business Logic and File Handling.
2. Business Logic models checkout/cart, order transitions, server-side price
   authority, coupon reuse, inventory reservation/release, stale-version
   detection, idempotent replay, ownership, role, and tenant boundaries.
3. File Handling models an inert descriptor lifecycle:
   `upload → validation → storage → metadata registration → processing →
   retrieval/download`, plus rejection, failure, retry, and unavailable states.
4. Uploaded content is never accepted, written, parsed, decompressed, executed,
   or sent to an external service. Only inert descriptors and hashes are stored.
5. State-changing mock operations use `OperationClass.STATE_CHANGING` and pass
   through the existing Policy Engine, approval, capability, Egress Broker,
   execution, and Evidence path. No automatic approval path is introduced.
6. Read-only stateful views remain read-only and can be inspected without an
   approval when policy permits.
7. Claim scopes may carry class-specific stateful extensions:
   - `stateful`
   - operation class
   - initial/expected states
   - transition and security invariant
   - file stage and validation/processing expectations
   - explicit `subclass_ids`
8. `subclass_ids` are validated against the taxonomy dimension, the claim's
   vulnerability family, and an implemented mock runtime. Unsupported
   subclasses such as `SRF-06` and `BL-02` cannot receive coverage credit.
9. Coverage remains subclass-level and Evidence-backed. Evidence links remain
   Engagement-scoped. A successful stateful test does not promote sibling
   subclasses or imply live readiness.
10. Dashboard, browser control center, and CLI expose workflow state, file
    lifecycle, processing jobs, and provenance without raw file content.

## Consequences

- Business Logic and File Handling are now coherent stateful mock slices rather
  than only request/response examples.
- The control plane authorizes every state-changing operation; the runtime does
  not self-approve.
- Deterministic sequential scenarios demonstrate modeled invariants but do not
  establish real-world concurrency, parser, malware, or live-target coverage.
- No SSRF, XXE, deserialization, injection, or unrelated class is claimed as
  covered merely because a file-processing surface exists.


## ADR-013 — Phase 2 Authentication, REST, GraphQL, and Sensitive-Data Capabilities

> Source: `docs/architecture/adr/ADR-013-phase2-auth-rest-graphql-sensitive-data.md`

# ADR-013 — Phase 2 Authentication, REST, GraphQL, and Sensitive-Data Capabilities

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-02  
**Supersedes:** None  
**Related:** ADR-010, ADR-011, ADR-012, v0.7 EA07/RA17/RW31, v0.8 EE09

## Decision

1. Add a deterministic local authentication and session domain with:
   - synthetic accounts, roles, tenants, and emails;
   - hashed synthetic credentials and MFA codes;
   - login, failed-login, account-state, and enumeration behavior;
   - password-reset initiation, token binding, expiry, reuse, and password reset;
   - MFA-required and MFA-bypass fixture behavior;
   - session creation, expiry, rotation/fixation behavior, logout, revocation,
     and concurrent sessions.
2. Raw credentials, MFA codes, session tokens, and reset tokens are never stored
   as plaintext at rest and are not placed in ordinary Evidence metadata or
   researcher views. Only hashes and redacted references are persisted.
3. REST and GraphQL are modeled as attack surfaces. Underlying weaknesses retain
   their taxonomy classes such as AZ-01, AZ-02, AZ-04, AZ-05, and AUTH-*.
4. Build deterministic REST and GraphQL runtimes sharing the same synthetic
   identity, session, role, tenant, ownership, file, and workflow services.
5. REST supports object-level, function-level, tenant, sensitive-field, and
   processing-result authorization scenarios. GraphQL supports object, function,
   property/mass-assignment, nested-path, depth/complexity, batching, and
   introspection scenarios.
6. GraphQL queries remain read-only despite using HTTP POST. A dedicated
   `OperationIntent.protocol = "GRAPHQL_QUERY"` and policy rule allow a
   semantically read-only POST query only at the `/graphql` path. The broker
   intent reconstruction and fingerprint include the protocol field.
7. Add class-specific Claim Scope builders for authentication, REST authorization,
   and GraphQL authorization. `owner_context`, actor/principal, tenant, object,
   function/property, auth stage, factors, tokens, and protocol dimensions are
   explicit and mapped to Evidence.
8. Authentication/API claims can produce class-specific Test Plans, independent
   verification, consequential findings, and exact subclass coverage.
9. The Orchestrator generates and executes read-only REST and GraphQL claims for
   the synthetic features. State-changing authentication/REST/GraphQL operations
   still require explicit operation-specific approval; no self-approval path is
   introduced.
10. Extend the sensitive-data analyzer with context-aware observations:
    - category and value hash only;
    - source/destination Evidence and context;
    - object owner versus requesting account;
    - conservative `OBSERVED_VALUE`, `OBSERVED_FLOW`, and
      `OBSERVED_EXPOSURE` statuses;
    - no raw value in observations, dashboards, or general-purpose contexts.
11. Preserve the existing sensitive-data Lead creation behavior as a compatibility
    path; contextual analysis is additional and Evidence-backed.
12. Coverage remains subclass-level and Evidence-backed. Authentication success,
    one REST endpoint, or one GraphQL resolver does not imply coverage of siblings
    or unrelated classes.

## Consequences

- Zetsu now has coherent synthetic authentication/session, REST, and GraphQL
  investigation slices rather than disconnected fixtures.
- Identity, role, tenant, and ownership authorization semantics are shared between
  REST and GraphQL where the underlying weakness is the same.
- GraphQL read-only query execution has an explicit policy/broker path and does not
  make arbitrary POST read-only.
- Sensitive-data observations are context-aware but remain observations, not
  confirmed vulnerabilities.
- Authentication and API state-changing execution remains approval-gated.
- No live identity provider, real GraphQL server, external parser, SSRF, XXE,
  deserialization, injection, or production capability is introduced.


## ADR-014 — Adaptive Research Portfolio and Structured Recon-to-Hunting Handoff

> Source: `docs/architecture/adr/ADR-014-adaptive-research-portfolio-and-handoff.md`

# ADR-014 — Adaptive Research Portfolio and Structured Recon-to-Hunting Handoff

**Status:** IMPLEMENTED (Mock-Only)  
**Date:** 2026-12-03  
**Supersedes:** None  
**Related:** ADR-010–013, v0.7 HE/OR/RA/LS/ROI, v0.8 EL/GI/UI

## Decision

1. Add a persisted, structured Recon-to-Hunting handoff containing:
   - assets and eligibility;
   - applications and features;
   - normalized endpoint templates;
   - Leads with Evidence references;
   - synthetic authentication contexts;
   - coverage gaps;
   - unknowns;
   - recommendations and provenance.
2. Add an explainable Research Portfolio Planner that scores Features and
   Hypotheses using:
   - missing investigation/hypothesis state;
   - unresolved hypothesis count and quality;
   - subclass coverage gaps;
   - local learning recommendations;
   - latest attempt outcomes;
   - advisory chain and contradiction opportunities.
3. Persist campaigns and decisions with budget, score, rationale, status, and
   provenance.
4. Campaign execution remains subordinate to the Orchestrator and Policy Engine:
   - safe planning actions may be applied;
   - read-only plans may use the Orchestrator's authorized probe path;
   - state-changing plans are marked `PLAN_REQUIRES_APPROVAL` and are never
     self-approved;
   - chain/contradiction decisions remain advisory.
5. Campaign rounds are Engagement-scoped, bounded, persist only once per round,
   and are idempotent on rerun.
6. Campaign findings use the same verification, Critic, qualification, report
   readiness, and verified-learning path as feature-pipeline findings.
7. Campaign plans never bypass Policy, Request Gateway, capability, broker,
   Evidence, verification, or Engagement isolation.
8. Expose handoff, campaign summaries, and decisions through dashboard, browser
   control center, and CLI.

## Consequences

- The system now has a structured bridge from Recon into prioritised Hunting
  rather than relying only on feature task order.
- Bounded autonomous read-only follow-up is possible without self-approval.
- Campaign decisions are inspectable and reproducible.
- Chain/contradiction intelligence remains advisory and does not silently change
  component conclusions.
- This is not unrestricted autonomy: budgets, local deterministic reasoning,
  policy, and approval gates still bound behavior.


---

# Part V — Researcher Decisions and Live-Capability Safety Review

> **Source consolidated:** `docs/architecture/decisions/phase0-ddr-review.md + docs/architecture/live-capability-design-and-review.md`  
> Retained in the repository as a machine-checked/historical source; this v1.0 document is the canonical single-file reading copy.

# Phase 0 DDR Review and Resolution Register

**Status:** ADDITIVE REVIEW  
**Date:** 2026-12-02  
**Scope:** Phase 0 coverage/Playbook proposal, v0.7 RA17–RA22, v0.8
HE/SHE/GI/OR/DA/RR, and researcher-approved decisions from the Phase 0 work.

The Phase 0 report referred to twelve remaining design-decision items. The
proposal records ten explicit `DDR-01`–`DDR-10` entries. The Phase 0.1 audit
adds two implementation-level decisions surfaced by integration work:
`DDR-11` (coverage-evidence isolation) and `DDR-12` (Playbook guidance vs
execution). All twelve are reviewed below.

| ID | Decision | Status | Resolution / reason |
|---|---|---|---|
| DDR-01 | Playbook authority and promotion | **RESOLVED** | Only a human `APPROVER` may approve or deprecate. RA18, Learning, and methodology research cannot promote Playbooks. Approval never grants execution. Implemented and regression-tested. |
| DDR-02 | Taxonomy granularity and ownership | **RESOLVED FOR RUNTIME; ORGANIZATIONAL OWNER DEFERRED** | Subclass IDs are the implementation/coverage unit. Taxonomy changes use versioned migrations. Multi-label classification is supported and overlapping classes do not force a single parent. The runtime does not assign an organizational team owner; this does not block implementation. |
| DDR-03 | External research activation | **UNRESOLVED — BLOCKED** | Strict Mock-Only and ADR-002 continue to prohibit external providers, scraping, and source fetching. A provider/sanitization/quality model is still required before activation. Not blocking the current batch. |
| DDR-04 | Playbook target-specific overlays | **RESOLVED** | Engagement overlays are separate, immutable records tied to a global Playbook version. They do not mutate global versions or leak across Engagements. |
| DDR-05 | Composite chain conclusion semantics | **UNRESOLVED — DEFERRED** | Component identity, Evidence, and conclusions must be preserved; no automatic parent conclusion. Aggregate conditions for partial/negative/conflicting components remain deferred until composite chains are implemented. Not blocking Phase 0.1. |
| DDR-06 | Specialist extensions | **RESOLVED** | Existing RA17 roles remain authoritative. No permanent new specialist roster entries are introduced. Specialist lenses are task annotations, not new approval or execution roles. |
| DDR-07 | Live state-changing approvals | **RESOLVED FOR LIVE PATH** | Implemented in `effect_authorisation.py`, `live_transport.py` and `zetsu live request`: live POST/PUT/PATCH/DELETE require STATE_CHANGING, a stated recovery plan, reviewed program-policy method allowance, effect-tier-matched permit and explicit researcher approval bound to the exact fingerprint; approval consumed at effect boundary. See live-capability-design-and-review. |
| DDR-08 | Coverage scoring and completion | **RESOLVED FOR EVIDENCE TRANSITIONS; AGGREGATE COMPLETION SCORING DEFERRED** | `MOCK_TESTED` and `INTEGRATION_TESTED` require an Evidence-linked update with independent conclusion verification and integrity-checked Evidence. Manual tested-state promotion is rejected. Cross-class completion percentages remain descriptive only. |
| DDR-09 | Playbook representation | **RESOLVED** | SQLite-backed structured content, canonical serialization, SHA-256 content hashes, schema validation, immutable versions, and append-only review records. Guidance is separated from executable predicates by explicit advisory/authorization flags. Cryptographic signing remains future work; hashes are integrity checks, not truth. |
| DDR-10 | ResearchNeed budget policy | **RESOLVED** | Concrete Orchestrator-identified needs, explicit trigger/gap/expected value, sanitized context, deduplication keys, and a bounded proposal budget. Generic class/endpoint-count triggers remain removed. |
| DDR-11 | Coverage Evidence link scope | **RESOLVED** | Coverage capability state is shared; Evidence links are Engagement-scoped and contain only provenance metadata. Cross-Engagement link exposure is rejected. Evidence content remains behind the Evidence access boundary. |
| DDR-12 | Playbook guidance in Test Plans | **RESOLVED** | Approved Playbook guidance is embedded as structured, advisory, non-executable `playbook_guidance`. It cannot authorize operations or bypass Policy/Execution. |

## Genuinely unresolved decisions

One DDR plus one organizational sub-decision remain unresolved:

1. **DDR-03** — external research provider, sanitization, quality, and approval
   model.
2. **DDR-05** — composite-chain aggregate conclusion conditions.
3. **DDR-02 organizational ownership** — which human role/team owns taxonomy
   change approval in a multi-user deployment.

DDR-07 was resolved and implemented for the live path under the reviewed
safety design; DDR-03 remains disabled by decision, DDR-05 is implemented, and
DDR-02 runtime behavior is implemented with versioned migrations and
researcher-controlled changes.

## Phase 1 note

Phase 1 stateful workflow and file-lifecycle implementation did not reopen any
previously resolved DDR. DDR-07 was later implemented for the live path under
the reviewed safety design; DDR-03 (external research), DDR-05 (composite chain
aggregation) and DDR-02 organizational taxonomy ownership remain as recorded.

## Phase 2 note

Phase 2 authentication, REST, GraphQL, and sensitive-data work did not reopen the
deferred DDRs. External research remains blocked (DDR-03), composite-chain
aggregation is implemented (DDR-05), live state-changing approval is implemented
and enabled behind exact researcher approval (DDR-07), and organizational
taxonomy ownership remains a future multi-user concern (DDR-02 sub-decision).

## Phase 3 note

Adaptive campaign and structured Recon-handoff work did not reopen the deferred
DDRs. Campaign class sweeps remain read-only/approval-gated; composite chain
aggregation is implemented (DDR-05); live state-changing requests are explicit
and approval-gated (DDR-07); external research and organizational taxonomy
ownership remain unchanged.


# Live Capability Design and Safety Review

**Status:** REVIEWED AND APPROVED FOR IMPLEMENTATION  
**Date:** 2026-12-17  
**Authority:** Repository owner / researcher authorisation to move Zetsu from
mock-only/read-only source gating to a policy-gated live path.  
**Scope:** `live_stack`, `live_transport`, `live_sender`, `live_runtime`,
`live_resolver`, `effect_authorisation`, `policy_enforcement`, `execution`,
`research_store`/`store`, `live_recovery`, and the `zetsu live` commands.

---

## 1. Decision

The live path is enabled in source (`LIVE_TRANSPORT_ENABLED = True`) with
read-only class probes and an explicit, approval-gated state-changing request
path.

The following was reviewed and decided:

1. **Credentials** stay researcher-supplied in owner-only (`0600`) header files
   outside Git, bound to exact hosts, read once per run and never written to
   Evidence, logs, state or exports. Header values are never echoed by errors.
2. **First/any target** requires an ACTIVE Engagement with approved policy, a
   reviewed program policy, an explicit destination allowlist derived from or
   narrowed by scope, and for local integration an explicit `--local-lab`
   argument. Private/loopback destinations remain refused without that argument;
   metadata, link-local, multicast, reserved and IPv4-embedded IPv6 transition
   addresses remain refused even with it.
3. **Human approval** is required for every live state-changing operation
   (`POST`, `PUT`, `PATCH`, `DELETE`, or any operation classified above
   `READ_ONLY`). Approval is bound to the exact operation fingerprint, which now
   includes method, URL, purpose, headers, rollback plan and request-body
   SHA-256/size. The researcher is the sole approval authority.
4. **Rollback** means the operation must state a recovery plan before approval.
   That is a planning requirement, not a claim that a remote target is
   reversible. Uncertain state-changing outcomes become `RECOVERY_REQUIRED` and
   are reconciled by a human, never automatically retried.

---

## 2. Enforced controls

| Risk | Control | Enforcement |
|---|---|---|
| Unintended live egress | Source flag + explicit activation token with no default + optional allowlist | `live_transport.py`; `test_live_transport.py`, `test_live_runtime.py` |
| Out-of-scope / excluded target | Scope validator and reviewed program-policy scope check at both issuer and effect boundary | `live_stack.py`, `policy_enforcement.py`, `program_policy.py` |
| DNS rebinding / SSRF | Strict resolver, pinned addresses, sender dials only pins, no re-resolution | `live_resolver.py`, `live_sender.py`, `live_transport.resolve_and_validate` |
| Redirect abuse | 3xx returned as result; sender never follows redirects; next hop needs a new permit | `live_transport.py`, `live_sender.py` |
| Method misuse | `GET`/`HEAD` require `READ_ONLY`; `POST`/`PUT`/`PATCH`/`DELETE` require `STATE_CHANGING`; all others refused | `live_transport._require_allowed_operation`, `policy.py` |
| Unapproved state change | Effect classification + explicit researcher approval + effect tier bound into permit + approval consumed at effect boundary | `effect_authorisation.py`, `live_transport.py`, `research_store.validate_approval/consume_approval` |
| Body substitution / replay | Request body digest in operation fingerprint; approval single-use; permit single-use per permit and operation | `authority.operation_fingerprint`, `live_transport.py` |
| Request smuggling / framing | Transport and sender own `Content-Length`; caller framing headers refused; bounded body/header/response sizes; strict response framing | `live_transport.py`, `live_sender.py`, `content_decode.py` |
| Policy rate/header breach | Policy enforcer checks scope, required headers and sliding-window rate at issuance; transport advances the durable rate window before dispatch | `policy_enforcement.py`, `live_transport._record_policy_dispatch` |
| Kill switch / cancellation / stale state | Re-read active engagement, approved policy, kill switch and cancellation at effect boundary | `live_transport._validate_store_state` |
| Uncertain effect | State-changing timeout/malformed response poisons the transport and marks the operation `RECOVERY_REQUIRED` | `live_transport._record_uncertainty`, `execution.py`, `live_recovery.py` |
| Credential leakage | Forbidden headers, owner-only session files, redaction of request headers and Evidence scrubbing | `cli.py`, `execution.py`, `live_runtime.py` |
| Blind callback attribution | Explicitly started receiver + base URL, per-attempt unguessable token with bounded TTL, redacted callback Evidence, and token-to-request correlation before confirmation | `oast.py`, `live_class_attempt.py`, `claim_integrity.py`, `class_verifiers.py`, `tests/test_live_oast.py` |
| Fabricated findings | Mock runtimes refused on live assets; live findings require deterministic verifier + Evidence | `execution.py`, `orchestrator.py`, `verification.py` |

---

## 3. Explicit live surface

- **Read-only class sweep (`zetsu live hunt`, `zetsu live recon`)**: 23
  read-only classes using `GET`/`HEAD` probes through the existing policy,
  permit, transport, Evidence and verifier path.
- **Single exact operation (`zetsu live request` and the dashboard `/live`
  page)**: both call the shared `live_request.execute_live_request` service and
  send one request through the full stack. State-changing methods create a
  pending approval on the first call; after approval (`approvals approve` or the
  dashboard decision form), re-running with the approval ID sends once and
  consumes the approval at the transport's effect boundary.
- **Bounded content discovery (`--wordlist-file`)**: `LiveReconEngine` accepts
  a local researcher-supplied path list, bounded to 1 MiB / 500 entries and
  capped per depth (Quick 25, Standard 100, Deep 250). Entries must be simple
  absolute paths; query strings, fragments, credentials, traversal and
  state-changing path words are refused or filtered before any request. Probes
  remain read-only `GET` requests through the policy gateway and permit path;
  observations create features/Evidence only, never automatic findings. A
  random missing-path calibration request fingerprints catch-all/soft-404
  responses; wordlist entries matching that signature are discarded rather
  than recorded as features.
- **Controlled OAST callback receiver (`zetsu oast`) and OAST-backed SSRF
  (`zetsu live hunt --oast-base-url ...`)**: an explicitly created local
  receiver issues unguessable per-Engagement callback tokens with a bounded TTL
  and records callbacks to those tokens only. It binds loopback by default and
  refuses non-loopback bind unless `--allow-non-loopback` is given. Captured
  callbacks are target-controlled input: sensitive headers are redacted, header
  values/body are bounded, and the observation is stored as encrypted
  `OAST_CALLBACK` Evidence when an Evidence store is configured. The SSRF live
  class is disabled unless the caller explicitly supplies an OAST base URL; it
  issues a per-attempt token, supplies that callback URL to the target through
  the read-only probe, waits up to the bounded timeout, correlates the callback
  token/evidence to the exact probe request, and only then can the registered
  verifier confirm. Without that explicit configuration the probe fails closed
  and sends nothing. Callback receipt proves a request arrived and correlates to
  the probe; it does not by itself prove the server-side cause beyond that scope.
- **Not enabled automatically**: autonomous state-changing class sweeps,
  exploit chains, shell/scanner execution, autonomous/public OOB callback
  infrastructure without an explicitly configured receiver, external research
  providers, and active browser DAST. A `GET` on a path that itself mutates
  target state remains a residual risk mitigated by path/query filters, scope
  and rate limits.

---

## 4. Reviewer sign-off checklist

- [x] Activation token still has no default and cannot be configured.
- [x] Allowlist/scope validation occurs before resolution and re-checked at
      effect time.
- [x] State-changing methods cannot be dispatched as `READ_ONLY` by transport
      construction or by the policy engine.
- [x] Every live state-changing operation requires explicit approval even when
      the generic effect classifier would consider the change low risk.
- [x] Approval consumption and permit burning happen at the effect boundary;
      replay and altered body are refused.
- [x] Program policy rate limits are advanced by real dispatches, not merely
      checked.
- [x] State-changing timeouts/parse failures become `RECOVERY_REQUIRED` and
      poison the transport.
- [x] Loopback end-to-end tests cover approval creation, body delivery,
      Content-Length ownership, Evidence capture, replay refusal, policy method
      allowlist, rate limiting, timeout recovery and the CLI flow.
- [x] Wordlist filtering, bounding, soft-404 calibration and read-only content
      discovery tests pass.
- [x] OAST token/TTL/redaction/Evidence/loopback-bind enforcement tests pass.
- [x] Live SSRF OAST tests prove no-OAST fail-closed behavior, callback-to-request
      correlation, encrypted callback Evidence, negative control behavior and a
      34/34 precision matrix with zero false positives.
- [x] `AGENTS.md`, README, architecture documentation and the generated registry
      describe the enabled state accurately.


---

# Part VI — Reference Ledgers and Analyses

> **Sources consolidated:** `docs/architecture/remaining-work-analysis.md`, `docs/architecture/feature-implementation-matrix.md`, `docs/architecture/phase10-requirement-ledger.md`, `docs/architecture/phase10-component-inventory.md`.


## Remaining-work analysis

> Source: `docs/architecture/remaining-work-analysis.md`

# Remaining work: what is actually left

## Why this note exists

The requirement registry holds 334 `PARTIAL` entries, which sounds like a large
backlog. Measured by `remaining_work`, it is not:

Counts below were measured from the registry in this pass; they drift as entries
are reworded, so re-measure rather than quoting these numbers from memory.

- **0 of 334** carry the same placeholder string, which is now retired: every
  entry carries either specific prose or a statement derived mechanically from
  registry facts (runtime status, cited test count, resolvable evidence paths)
  (`"See the implementation matrix and Phase 5 report ..."`).
- **29** carry specific remaining work. Closed or decided items such as
  `DDR-02`, `DDR-05`, `D11` and `DDR-07` keep their residual notes only where
  open; the remaining **305** carry a derived statement assembled from verifiable
  registry facts instead of the retired shared sentence.
- **4** `PARTIAL` entries cite no test at all; the rest cite at least one.

So the useful backlog is 29 specific items, not 334; this note records what they
are and why they are open, so planning does not mistake label count for work.

## The 29 specific items

**13 adapters (`ADP-01` … `ADP-13`)** — each concerns an external or platform
integration: live engagement/gateway isolation, resolver and egress review,
browser process isolation, IMAP credentials, an external provisioner, provider
secrets, external research privacy, source licensing, external MCP approval,
storage key custody, platform API onboarding, or submission credentials.
`ADP-01` is active after the reviewed live safety design and remains gated by
token/scope/policy/permit/approval; `ADP-03` has an opt-in read-only MCP browser
adapter with active browser DAST still disabled; `ADP-05` remains
`SYNTHETIC_OR_MOCK` with external provisioner integration remaining; the other
adapters are contracts or local-only paths with their external integrations
absent or deliberately disabled. Do not treat the registry-wide `DISABLED`
count as an adapter count.

**12 class-runtime entries (`CLS-*`)** — `CLS-INJ`, `CLS-XSS`, `CLS-SSRF`,
`CLS-XXE`, `CLS-TRAV`, `CLS-DESER`, `CLS-BRW`, `CLS-CACHE`, `CLS-MIS`,
`CLS-CLOUD`, `CLS-AUTH-SESSION`, `CLS-BUSINESS`. The reviewed read-only sweep
covers 23 classes; DOM XSS uses a governed browser probe; AUTH-05 and XXE request
bodies have approval-bound loopback workflows; and BL-01/BL-03/BL-06 have a
governed loopback scenario runner. Clickjacking, request smuggling, INJ-10,
cloud provider inventory and stored-XSS live execution remain absent.

**2 researcher-owned decisions with open work (`DDR-03`, `DDR-07`)** — both are
now decided. `DDR-03`'s governance machinery (sanitisation, source registry,
knowledge lifecycle) is implemented, and external egress is still disabled by
explicit decision, so what remains is the provider, controlled practice, and the
separate safety review. `DDR-07`'s classification, escalation and live
state-changing approval model is implemented and enforced at the permit and
transport effect boundary; it remains `PARTIAL` because the ownership
intelligence and autonomous minimum-harm planning the decision also requires
are not built.

`DDR-02` (taxonomy ownership), `DDR-05` (composite-chain conclusion semantics)
and `DDR-07` (live state-changing approval model) were decided. DDR-02 and DDR-05
are implemented: subclass IDs are now a permanent, APPROVER-gated, append-only
identity with a retired-entry rule and an adaptive proposal engine
(`taxonomy_intelligence.py`), and chains aggregate by weakest link across
`SUPPORTED` / `NEGATED` / `UNTESTED` steps instead of collapsing "tested and
negated" into "never tested". DDR-07's classification, escalation and
live state-changing approval model is implemented and enforced at the mock
egress broker and live permit/transport effect boundary
(`effect_authorisation.py`, `live_transport.py`), but it stays `PARTIAL` because
the ownership-intelligence and autonomous minimum-harm planning the decision
also requires are not built yet.

**2 requirement entries (`D07`, `D12`)** — their specific residual notes cover
making the investigation state machine consume finding qualification and
requiring verified Evidence for `CONFIRMED_VULNERABILITY`; the Critic ownership,
Evidence binding and review panel closed with `D11`.

Totals: 13 + 12 + 2 + 2 = 29.

## Conclusion

Apart from those 29, the remaining `PARTIAL` labels reflect requirements whose
local/mock portion is implemented and tested, with the remaining external or
broader live capability unavailable by design. The honest statement is:

> Mock-only scope is nearly exhausted. The remaining work is the live boundary
> and the researcher decisions that gate it.

That is why the current build effort is concentrated on the live transport and
its safeguards rather than on adding more mock fixtures. Adding mock breadth now
would increase the label count without increasing real capability.

## Derived descriptions are not a substitute for engineering decisions

305 entries carry mechanically derived statements assembled from registry facts.
They no longer share one placeholder sentence, but they still distinguish only
runtime status, cited tests and resolvable evidence paths; a derived description
is not a judgement that the remaining live semantics are implemented. Keep the
29 specific items and the per-requirement evidence fields as the engineering
backlog, and re-measure after each capability increment.

## Feature implementation matrix

> Source: `docs/architecture/feature-implementation-matrix.md`

# Feature Implementation Matrix

> **Phase 5 update:** The canonical, machine-readable source of truth is now
> `docs/architecture/architecture-requirement-registry.json`, generated and
> validated by `scripts/architecture_registry.py --write|--check`. The registry
> keeps implementation, runtime, and governance dimensions separate, atomizes
> compound requirements, and adds prose-only subrequirements. The matrix below
> remains the historical base-row view for the original 254 architecture IDs and
> 9 implementation ADRs; it is not the only requirement inventory.

Generated from the cumulative v0.7/v0.8 decision headings plus table-only decisions. Total decision IDs: **254**.

Statuses are audit statuses. Functional and integration dimensions are separate from test evidence. "None" means no behavioral test evidence was found, not that code is necessarily absent.

Full Mock Integration & Testing added `tests/test_full_mock_integration.py` with 94 scenario, adversarial, failure-injection, multiprocessing, per-stage control-plane, recoverability, retry/repair, broker-lifecycle, OS-restriction, and hardening tests. `tests/test_phase0.py` adds 11 taxonomy/coverage/Playbook/research governance tests, `tests/test_knowledge_workflow.py` adds 5 guided-Test-Plan, evidence-backed coverage, claim-scope conflict, and research-budget tests, and `tests/test_stateful_phase1.py` adds 14 stateful workflow/file, approval, Evidence, claim, and subclass-coverage tests. Results are recorded in `docs/testing/full-mock-integration-test-report.md` and `docs/security/hardening-report.md`; confirmed defects are recorded in `docs/testing/defect-registry.md`. Matrix statuses remain audit statuses and were not inflated by testing.

| ID | Requirement | Status | Functional | Integration | Test evidence | Source evidence |
|---|---|---|---|---|---|---|
| AM01 | Model Registry | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_agent_task_manager_selects_model_without_calling_provider; test_model_gateway_records_telemetry_and_uses_fallback | agents.py; providers.py; capabilities.py |
| AM02 | Task-Based Model Selection | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_agent_task_manager_selects_model_without_calling_provider; test_model_gateway_records_telemetry_and_uses_fallback | agents.py; providers.py |
| AM03 | Agent Context Isolation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_agent_runtime_executes_registered_hypothesis_task; test_pipeline_records_independent_review_provenance; test_file_upload_validation_and_inert_metadata | agent_runtime.py; providers.py; review_agent.py |
| AM04 | Token, Cost, and Performance Observability | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_model_gateway_records_telemetry_and_uses_fallback; test_pipeline_records_independent_review_provenance; test_processing_jobs_failure_retry_and_cross_user_processing | providers.py; research_store.py model_invocations |
| AM05 | Model Fallback and Recovery | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_model_gateway_records_telemetry_and_uses_fallback | providers.py fallback loop |
| CE01 | Independent Adversarial Review | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_pipeline_records_independent_review_provenance; test_structured_critic_objections_block_and_resolve_report | verification.py; review_agent.py; providers.py |
| CE02 | Evidence and Claim Challenge | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_pipeline_records_independent_review_provenance; test_structured_critic_objections_block_and_resolve_report | verification.py; review_agent.py |
| CE03 | Independent Reasoning and Review Provenance | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_pipeline_records_independent_review_provenance; test_structured_critic_objections_block_and_resolve_report | review_agent.py; providers.py; research_store.py |
| CE04 | Critic Authority Boundaries | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_pipeline_records_independent_review_provenance; test_critic_objection_and_unverified_report_blocking; test_structured_critic_objections_block_and_resolve_report | verification.py; review_agent.py |
| D01 | V1 is focused on Web Bug Bounty; extensible later | PARTIALLY_IMPLEMENTED | Partial | Mock pipeline only; live target execution absent | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline | src/research_core/policy.py; src/research_core/mock_targets.py |
| D02 | L3 investigation autonomy | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_task_orchestrator_runs_dependency_chain; test_methodology_and_blind_spot_agents_record_provenance; test_campaign_plans_and_executes_only_read_only_plans; test_campaign_orchestrator_integration_dashboard_and_cli | task_orchestrator.py; research_agents.py |
| D03 | Autonomous-first; Researcher Assistant secondary | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline | docs/architecture + implemented subset |
| D04 | Autonomous execution within code-enforced boundaries and approval gates | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline | docs/architecture + implemented subset |
| D05 | Hybrid discovery/hypothesis-driven intelligence | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline | docs/architecture + implemented subset |
| D06 | Black-box, authenticated, source-assisted, external intelligence sources | BLOCKED_BY_ENVIRONMENT | Blocked | Not integrated |  | Requires external black-box/authenticated/source-assisted intelligence; Mock-Only prohibits external sources |
| D07 | Adaptive, non-linear investigation state machine; confirmed/disproven/unresolved distinct | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_campaign_planner_retains_chain_and_contradiction_reviews | docs/architecture + implemented subset |
| D08 | Parallel/dynamic specialist agents under central orchestrator | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_parallel_agent_tasks_are_bounded_and_isolated; test_task_orchestrator_runs_dependency_chain; test_task_dependency_bypass_failure_and_batch_isolation; test_full_demo_is_driven_by_tasks_dependencies_and_events; test_separate_processes_task_claim_is_exclusive | task_orchestrator.py; agent_runtime.py |
| D09 | Evidence-driven dynamic scheduling | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_portfolio_scores_coverage_and_reports_explainable_decisions | docs/architecture + implemented subset |
| D10 | Provider/model agnostic; start with current setup through OpenCode; Token Optimizer with ON/OFF | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline | docs/architecture + implemented subset |
| D11 | Shared structured knowledge/events; independent Critic; separate deterministic verification | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline | docs/architecture + implemented subset |
| D12 | Multi-layer memory and Lead Intelligence; preserve verified Leads; provenance and target isolation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline | docs/architecture + implemented subset |
| DA01 | Structured Data Registry | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_execution_operation_intent_and_history_are_append_only; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable | research_schema.py; research_store.py; store.py |
| DA02 | Evidence Storage and Provenance | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_execution_operation_intent_and_history_are_append_only; test_protected_evidence_viewer_redacts_and_exports_safely; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable | research_schema.py; research_store.py; store.py |
| DA03 | Relationship Graph | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_execution_operation_intent_and_history_are_append_only | research_schema.py; research_store.py; store.py |
| DA04 | Search and Retrieval | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_execution_operation_intent_and_history_are_append_only | research_schema.py; research_store.py; store.py |
| DA05 | Event and Audit Store | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_event_dispatcher_advances_durable_offset; test_event_dispatcher_stops_on_handler_failure; test_concurrent_event_dispatch_does_not_duplicate_handling; test_cross_instance_event_and_task_leases; test_separate_processes_event_lease_and_crash_expiry; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable | research_store.py; events.py; research_schema.py |
| DA06 | Engagement Isolation and Data Governance | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_protected_evidence_access_requires_authorized_principal; test_knowledge_retrieval_preserves_engagement_isolation; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_dashboard_cli_and_cross_engagement_isolation | access_control.py; research_store.py; semantic.py |
| EA01 | Full Raw Evidence retention | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_evidence_retention_planning_preserves_artifacts; test_evidence_manifest_contains_hashes_without_raw_content; test_protected_evidence_viewer_redacts_and_exports_safely | store.py; evidence_lifecycle.py; evidence_manifest.py |
| EA02 | Immutable Evidence Records | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_evidence_retention_planning_preserves_artifacts; test_protected_evidence_access_requires_authorized_principal; test_evidence_tamper_access_and_manifest_boundaries; test_evidence_key_rotation_and_encrypted_backup_restore; test_retention_deletion_requires_marking_and_confirmation; test_protected_evidence_viewer_redacts_and_exports_safely; test_lifecycle_cross_reference_integrity_rejects_foreign_entities | store.py; evidence_crypto.py; access_control.py; evidence_lifecycle.py |
| EA03 | Scope & Authorization Policy Engine | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_wildcard_exclusion_and_cidr_scope_semantics; test_ambiguous_urls_fail_closed; test_state_changing_operation_requires_approved_consumed_approval | policy.py; domain.py scope semantics; store.py; authority.py |
| EA04 | Program Onboarding | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_ambiguous_urls_fail_closed; test_evidence_is_hash_checked_and_metadata_is_immutable; test_state_changing_operation_requires_approved_consumed_approval | policy.py; store.py; authority.py; research_store.py |
| EA05 | Request-Level Enforcement | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_egress_broker_denies_non_mock_and_reuse; test_egress_permit_expiry_reuse_and_mismatch; test_wildcard_exclusion_scope_through_execution_and_egress; test_local_broker_process_signed_permits_and_ipc_hardening; test_broker_is_mandatory_for_all_mock_runtimes_and_fails_closed | execution.py; egress.py; policy.py |
| EA06 | Program-mandated Request Requirements | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_mandated_headers_are_enforced; test_lifecycle_cross_reference_integrity_rejects_foreign_entities | policy.py; research_store.py program ROE |
| EA07 | Sensitive Data Exposure & Flow Analysis capability described in Section 32 | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_ambiguous_urls_fail_closed; test_evidence_is_hash_checked_and_metadata_is_immutable; test_state_changing_operation_requires_approved_consumed_approval; test_lifecycle_cross_reference_integrity_rejects_foreign_entities; test_sensitive_data_context_redaction_and_isolation; test_sensitive_data_analyzer_creates_redacted_lead | policy.py; store.py; authority.py; research_store.py |
| EE01 | Centralized Execution Control | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_orchestrator_uses_class_specific_runtimes_end_to_end | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE02 | Specialized Execution Runtimes | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_orchestrator_uses_class_specific_runtimes_end_to_end | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE03 | Capability-Based Execution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_orchestrator_uses_class_specific_runtimes_end_to_end | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE04 | Test Plan, Test Attempt, and Execution Operation Separation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_orchestrator_uses_class_specific_runtimes_end_to_end | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE05 | Structured Execution Instructions | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE06 | Baseline-First Execution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_orchestrator_uses_class_specific_runtimes_end_to_end | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE07 | Centralized Execution Scheduler | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE08 | Controlled Concurrency and Isolation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_parallel_agent_tasks_are_bounded_and_isolated; test_scheduler_enforces_queue_limit_and_stop_conditions; test_scheduler_runs_are_serialized_and_cancellation_limits; test_task_dependency_bypass_failure_and_batch_isolation | task_orchestrator.py; scheduler.py |
| EE09 | Account and Session Context Management | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_login_enumeration_and_mfa_boundaries; test_session_rotation_fixation_logout_expiry_and_concurrency | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE10 | Mandatory Per-Operation Policy Check | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE11 | Risk-Based Execution Approval | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_test_plan_rejects_untrusted_playbook_guidance; test_state_changing_workflow_requires_real_approval | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE12 | Execution Limits and Stop Conditions | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_scheduler_enforces_queue_limit_and_stop_conditions; test_scheduler_enforces_time_window_limit; test_scheduler_per_origin_limit_stops_remaining_operations; test_scheduler_runs_are_serialized_and_cancellation_limits; test_concurrent_approval_consumption_has_one_effect; test_persistent_scheduler_rate_limits_survive_instances; test_broker_is_mandatory_for_all_mock_runtimes_and_fails_closed; test_separate_processes_task_claim_is_exclusive; test_test_plan_rejects_untrusted_playbook_guidance; test_state_changing_workflow_requires_real_approval | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE13 | Mandatory Evidence Capture | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_orchestrator_uses_class_specific_runtimes_end_to_end | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE14 | Execution Result Classification | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE15 | Safe Retry, Recovery, and Reproducibility | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_in_scope_read_only_operation_reaches_only_mock_runtime; test_write_ahead_state_is_persisted_before_runtime_entry; test_state_changing_operation_requires_approved_consumed_approval; test_execution_records_capability_broker_and_classification; test_scheduler_enforces_queue_limit_and_stop_conditions; test_signed_approval_identity_and_role_enforcement; test_orchestrator_uses_class_specific_runtimes_end_to_end | execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EL01 | Unified Lifecycle Model | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; orchestrator.py; policy.py |
| EL02 | Nonlinear and Iterative Lifecycle | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; orchestrator.py; policy.py |
| EL03 | Cross-Component Handoff Contracts | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; orchestrator.py; policy.py |
| EL04 | Event-Driven Lifecycle Reassessment | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; orchestrator.py; policy.py |
| EL05 | Finding Qualification Before Reporting | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; orchestrator.py; policy.py |
| EL06 | Post-Submission Feedback Loop | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; orchestrator.py; policy.py |
| GI01 | Evidence Before Claims | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI02 | Authorization Before Execution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI03 | Agents Propose; Engines Enforce | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI04 | Operational State Is Separate From Security Conclusion | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI05 | Raw Evidence Is Preserved | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI06 | Independent Verification | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI07 | No Blind Learning | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_positive_conclusion_and_exact_subclass_coverage; test_authentication_claim_and_coverage; test_rest_bola_claim_and_token_redaction; test_portfolio_scores_coverage_and_reports_explainable_decisions | cross-cutting modules |
| GI08 | Target Isolation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI09 | Every Important Decision Is Traceable | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_positive_conclusion_and_exact_subclass_coverage; test_authentication_claim_and_coverage; test_rest_bola_claim_and_token_redaction; test_campaign_orchestrator_integration_dashboard_and_cli | cross-cutting modules |
| GI10 | Autonomy Within Enforced Boundaries | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| GI11 | Deep Investigation Over Superficial Coverage | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_file_claim_and_unsupported_subclass_guard; test_coverage_guards_for_unsupported_auth_and_api_subclasses; test_campaign_plans_and_executes_only_read_only_plans | cross-cutting modules |
| GI12 | Reportability Is Separate From Vulnerability Existence | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_event_dispatcher_advances_durable_offset; test_recovery_marks_started_operations_without_replay | cross-cutting modules |
| HE01 | Hybrid Hunting Engine and Security-Driven Feature Understanding | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_feature_review_and_composite_hypotheses; test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_detects_model_evidence_contradiction; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_stateful_positive_conclusion_and_exact_subclass_coverage | hunting.py; feature_review.py; research_store.py |
| HE02 | Persistent Feature Investigations and Adaptive Investigation Loop | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_feature_review_and_composite_hypotheses; test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_detects_model_evidence_contradiction; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_state_changing_workflow_requires_real_approval; test_campaign_planner_retains_chain_and_contradiction_reviews | hunting.py; feature_review.py; research_store.py |
| HE03 | Retention and evidence-triggered reassessment/reopening of prior hypotheses | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_feature_review_and_composite_hypotheses; test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_detects_model_evidence_contradiction; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_stateful_positive_conclusion_and_exact_subclass_coverage; test_campaign_planner_retains_chain_and_contradiction_reviews | hunting.py; feature_review.py; research_store.py |
| HE04 | Independent Feature Review Agent using Independent Reconstruction and Adversarial Comparison | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_feature_review_and_composite_hypotheses; test_feature_review_records_independent_review_provenance; test_feature_review_requires_role_context_and_reports_checks; test_feature_review_detects_model_evidence_contradiction; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_stateful_negative_conclusion_and_invalid_attempts | feature_review.py; review_agent.py; hunting.py |
| HE05 | Mandatory Feature Review Checkpoint and its three outcomes | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_feature_review_and_composite_hypotheses; test_feature_review_records_independent_review_provenance; test_feature_review_requires_role_context_and_reports_checks; test_feature_review_detects_model_evidence_contradiction; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_stateful_file_retrieval_claim_and_cross_engagement_evidence | feature_review.py; hunting.py |
| HP01 | Go Deep, Not Wide | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_hypothesis_quality_prioritization_is_persisted; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping | orchestrator.py; hunting.py; reporting.py |
| HP02 | Write for Impact | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_hypothesis_quality_prioritization_is_persisted; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping | orchestrator.py; hunting.py; reporting.py |
| HP03 | Be Consistent, Not Heroic | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_hypothesis_quality_prioritization_is_persisted; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping | orchestrator.py; hunting.py; reporting.py |
| LS01 | Four-Layer Memory Architecture | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_knowledge_versioning_rollback_and_contradiction; test_knowledge_retrieval_preserves_engagement_isolation; test_learning_advisor_explains_target_and_global_recommendations; test_learning_feedback_calibrates_recommendations; test_learning_policy_controls_freshness_thresholds; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_duplicate_report_revision_and_feedback_submissions_are_idempotent | learning.py; research_store.py |
| LS02 | Evidence-Based Learning | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_knowledge_versioning_rollback_and_contradiction; test_knowledge_retrieval_preserves_engagement_isolation; test_learning_advisor_explains_target_and_global_recommendations; test_learning_feedback_calibrates_recommendations; test_learning_policy_controls_freshness_thresholds; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_duplicate_report_revision_and_feedback_submissions_are_idempotent | learning.py; research_store.py |
| LS03 | Context-Aware Knowledge Retrieval | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_semantic_retrieval_ranks_relevant_knowledge; test_knowledge_retrieval_preserves_engagement_isolation; test_learning_advisor_explains_target_and_global_recommendations; test_learning_feedback_calibrates_recommendations; test_learning_policy_controls_freshness_thresholds; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_duplicate_report_revision_and_feedback_submissions_are_idempotent; test_portfolio_scores_coverage_and_reports_explainable_decisions | semantic.py; learning.py |
| LS04 | Knowledge Review, Versioning, and Rollback | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_knowledge_versioning_rollback_and_contradiction; test_knowledge_retrieval_preserves_engagement_isolation; test_learning_advisor_explains_target_and_global_recommendations; test_learning_feedback_calibrates_recommendations; test_learning_policy_controls_freshness_thresholds; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_duplicate_report_revision_and_feedback_submissions_are_idempotent | learning.py; research_store.py |
| LS05 | Contradiction and Uncertainty Handling | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_knowledge_versioning_rollback_and_contradiction; test_knowledge_retrieval_preserves_engagement_isolation; test_learning_advisor_explains_target_and_global_recommendations; test_learning_feedback_calibrates_recommendations; test_learning_policy_controls_freshness_thresholds; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_duplicate_report_revision_and_feedback_submissions_are_idempotent | learning.py; research_store.py |
| LS06 | Controlled Generalization | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_knowledge_versioning_rollback_and_contradiction; test_knowledge_retrieval_preserves_engagement_isolation; test_learning_advisor_explains_target_and_global_recommendations; test_learning_feedback_calibrates_recommendations; test_learning_policy_controls_freshness_thresholds; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_duplicate_report_revision_and_feedback_submissions_are_idempotent; test_portfolio_scores_coverage_and_reports_explainable_decisions | learning.py; research_store.py |
| OR01 | Central Engagement Orchestration | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_task_dependencies_gate_ready_work; test_coverage_report_surfaces_visible_gaps; test_full_demo_is_driven_by_tasks_dependencies_and_events; test_adaptive_reassessment_and_exploration_allocation; test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry; test_full_lifecycle_store_dashboard_browser_cli_consistency; test_recon_and_orchestrator_rerun_are_idempotent_after_resume; test_concurrent_recon_processes_do_not_duplicate_surface_records; test_hypothesis_conclusion_integrity_scenarios; test_multiprocess_attempt_and_finding_effects_are_singular; test_multiprocess_approval_consumption_has_one_effect; test_orchestrator_uses_class_specific_runtimes_end_to_end | orchestrator.py; agents.py; coverage.py; store.py |
| OR02 | Agent and Task Dispatch | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_agent_runtime_executes_registered_hypothesis_task; test_task_dependencies_gate_ready_work; test_adaptive_reassessment_and_exploration_allocation; test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry; test_orchestrator_uses_class_specific_runtimes_end_to_end | agent_runtime.py; agents.py |
| OR03 | Dependency and Queue Management | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_task_dependencies_gate_ready_work; test_coverage_report_surfaces_visible_gaps; test_adaptive_reassessment_and_exploration_allocation; test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry; test_full_lifecycle_store_dashboard_browser_cli_consistency; test_recon_and_orchestrator_rerun_are_idempotent_after_resume; test_concurrent_recon_processes_do_not_duplicate_surface_records; test_hypothesis_conclusion_integrity_scenarios; test_multiprocess_attempt_and_finding_effects_are_singular; test_multiprocess_approval_consumption_has_one_effect; test_orchestrator_uses_class_specific_runtimes_end_to_end | orchestrator.py; agents.py; coverage.py; store.py |
| OR04 | Pause, Resume, and Researcher Intervention | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_task_dependencies_gate_ready_work; test_coverage_report_surfaces_visible_gaps; test_adaptive_reassessment_and_exploration_allocation; test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry; test_orchestrator_uses_class_specific_runtimes_end_to_end | orchestrator.py; agents.py; coverage.py; store.py |
| OR05 | Conflict and Resource Resolution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_task_dependencies_gate_ready_work; test_coverage_report_surfaces_visible_gaps; test_adaptive_reassessment_and_exploration_allocation; test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry; test_orchestrator_uses_class_specific_runtimes_end_to_end; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable; test_conflicting_conclusions_require_overlapping_claim_scopes; test_state_changing_workflow_requires_real_approval; test_orchestrator_generates_and_executes_rest_graphql_claims | orchestrator.py; agents.py; coverage.py; store.py |
| OR06 | Coverage and Progress Coordination | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_task_dependencies_gate_ready_work; test_coverage_report_surfaces_visible_gaps; test_adaptive_reassessment_and_exploration_allocation; test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry; test_orchestrator_uses_class_specific_runtimes_end_to_end; test_research_proposal_source_and_status_guards; test_stateful_negative_conclusion_and_invalid_attempts; test_orchestrator_generates_and_executes_rest_graphql_claims; test_portfolio_scores_coverage_and_reports_explainable_decisions | orchestrator.py; agents.py; coverage.py; store.py |
| OR07 | Event-Driven Orchestration | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture; test_event_dispatcher_advances_durable_offset; test_event_dispatcher_stops_on_handler_failure; test_concurrent_event_dispatch_does_not_duplicate_handling; test_event_ordering_duplicate_and_failure_isolation; test_cross_instance_event_and_task_leases; test_full_demo_is_driven_by_tasks_dependencies_and_events; test_separate_processes_event_lease_and_crash_expiry; test_adaptive_reassessment_and_exploration_allocation; test_adaptive_reassessment_uses_unreferenced_evidence_and_expiry; test_full_lifecycle_store_dashboard_browser_cli_consistency; test_orchestrator_uses_class_specific_runtimes_end_to_end; test_campaign_orchestrator_integration_dashboard_and_cli | orchestrator.py; events.py; research_store.py |
| RA01 | Engagement-wide Deep Reconnaissance | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA02 | Scope Validation After Discovery | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_wildcard_exclusion_and_cidr_scope_semantics; test_program_onboarding_and_recon_build_asset_and_application_map | recon.py; policy.py; domain.py; prioritization.py |
| RA03 | Wildcard Enumeration and Conservative Interpretation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_wildcard_exclusion_and_cidr_scope_semantics | domain.py wildcard; policy.py exclusions |
| RA04 | Web Asset Coverage | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA05 | Asset Prioritization | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA06 | Recon as a Persistent Capability | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA07 | DNS and IP Resolution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_discovery_resolution_does_not_transfer_authorization | discovery.py static fixture resolver; no DNS |
| RA08 | Ambiguous Scope and Impact-Based Triage | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_wildcard_exclusion_and_cidr_scope_semantics; test_asset_prioritization_is_explainable_and_scope_aware | policy.py; prioritization.py |
| RA09 | Complete Program Rule Extraction | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA10 | Policy Provenance and Change Management | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA11 | Researcher Identity, Aliases, and Test-Account Mailbox Integration | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_signed_approval_identity_and_role_enforcement | identity.py signed local approver; no mailbox/aliases |
| RA12 | Test Accounts Created/Controlled by the System | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_synthetic_test_account_lifecycle_and_rotation | test_accounts.py |
| RA13 | Human Approval Classes | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA14 | Approval Request Content | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA15 | Test-Account Operational Control | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_synthetic_test_account_lifecycle_and_rotation | test_accounts.py rotation/disable |
| RA16 | Rate Limits and Emergency Controls | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_scheduler_enforces_time_window_limit; test_scheduler_per_origin_limit_stops_remaining_operations | scheduler.py; policy.py; research_store.py; prioritization.py |
| RA17 | Specialist Agent Roster | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware; test_taxonomy_is_multidimensional_and_api_is_a_surface; test_research_need_detection_requires_concrete_state; test_control_center_exposes_phase0_human_workflows; test_authentication_claim_and_coverage; test_rest_bfla_and_secure_tenant_boundary; test_graphql_object_property_and_depth | recon.py; policy.py; research_store.py; prioritization.py |
| RA18 | Methodology Research Agent | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_methodology_and_blind_spot_agents_record_provenance; test_methodology_research_is_contextual_source_attributed_and_advisory; test_endpoint_specific_hypotheses_are_structured_and_bounded; test_class_specific_claim_builders_and_evidence_conditions; test_orchestrator_uses_class_specific_runtimes_end_to_end; test_taxonomy_is_multidimensional_and_api_is_a_surface; test_research_need_detection_requires_concrete_state; test_control_center_exposes_phase0_human_workflows; test_approved_guidance_and_verified_coverage_are_traceable; test_conflicting_conclusions_require_overlapping_claim_scopes | methodology_research.py; claim_integrity.py; research_agents.py; providers.py |
| RA19 | Overlooked-Opportunity / Blind-Spot Research Agent | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_methodology_and_blind_spot_agents_record_provenance; test_blind_spot_and_cross_agent_synthesis_are_advisory; test_taxonomy_is_multidimensional_and_api_is_a_surface; test_research_need_detection_requires_concrete_state; test_control_center_exposes_phase0_human_workflows | research_synthesis.py; research_agents.py |
| RA20 | Agent Independence and Cross-Agent Synthesis | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware; test_blind_spot_and_cross_agent_synthesis_are_advisory; test_taxonomy_is_multidimensional_and_api_is_a_surface; test_research_need_detection_requires_concrete_state; test_control_center_exposes_phase0_human_workflows | research_synthesis.py; hunting.py; feature_review.py |
| RA21 | Shared Tool/MCP Availability | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_local_read_only_tools_execute_and_are_audited; test_caller_cannot_supply_its_own_permissions; test_external_mcp_call_is_disabled_and_has_no_executor; test_mcp_adapter_category_cannot_fabricate_success | tool_catalog.py; adapters.py |
| RA22 | Conflict Resolution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA23 | Structured Investigation Plans | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA24 | Hypothesis and Operational States | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA25 | Lead Future-Use Intelligence | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware; test_campaign_planner_retains_chain_and_contradiction_reviews | recon.py; policy.py; research_store.py; prioritization.py |
| RA26 | Nonlinear Investigation and Revisit Logic | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware; test_campaign_plans_and_executes_only_read_only_plans | recon.py; policy.py; research_store.py; prioritization.py |
| RA27 | Loop Prevention and Investigation Closure | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware; test_campaign_plans_and_executes_only_read_only_plans | recon.py; policy.py; research_store.py; prioritization.py |
| RA28 | Verification Required for Discoveries | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA29 | Practical Security Impact and Attacker-Capability Test | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA30 | Critic and Confidence Assessment | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA31 | Evidence and Sensitive Data Controls | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA32 | Vulnerability/Lead Chaining | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware; test_campaign_planner_retains_chain_and_contradiction_reviews | recon.py; policy.py; research_store.py; prioritization.py |
| RA33 | Scheduler Prioritization | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA34 | Token Effectiveness, Not Token Minimization | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_token_optimizer_retains_high_value_context | token_optimizer.py; providers.py |
| RA35 | Reliability and Recovery | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA36 | Impact-First Report Structure | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA37 | POC Transparency | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA38 | Report Readiness and Researcher Dashboard | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA39 | Researcher Command Interface | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA40 | Researcher Handoff | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA41 | Local-First Execution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA42 | OS and Execution Isolation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA43 | Private GitHub Repository | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA44 | Testing and Build Strategy | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RA45 | V1 Success Criteria | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_asset_prioritization_is_explainable_and_scope_aware | recon.py; policy.py; research_store.py; prioritization.py |
| RE01 | Balanced Coverage Across Main and Underexplored Assets | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage | recon.py; mock_targets.py; research_store.py |
| RE02 | Multi-Stage, Iterative Reconnaissance | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage | recon.py; mock_targets.py; research_store.py |
| RE03 | Broad Discovery, Web-Focused Mission | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_discovery_resolution_does_not_transfer_authorization | discovery.py fixture wordlist candidates; no live discovery |
| RE04 | Asset History and Provenance | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage | recon.py; mock_targets.py; research_store.py |
| RE05 | Dedicated Recon Engine Under the Main Orchestrator | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage | recon.py; mock_targets.py; research_store.py |
| RE06 | Researcher-Selectable Recon Depth | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage | recon.py; mock_targets.py; research_store.py |
| RE07 | Browser-Driven Application Crawling | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture | browser.py; research_store.py browser sessions/traffic |
| RE08 | Capture All Observable Browser Network Traffic Without Content-Based Filtering | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture | browser.py; research_store.py browser traffic/Evidence |
| RE09 | Mandatory Scope and Request-Gateway Enforcement for Browser Traffic | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture; test_wildcard_exclusion_scope_through_execution_and_egress | recon.py; browser.py; sandbox.py; research_store.py |
| RE10 | Raw Traffic Evidence and Analysis Separation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture; test_deep_recon_captures_mock_browser_traffic | recon.py; browser.py; research_store.py |
| RE11 | Structured Recon Workspace Per Engagement | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage | recon.py; mock_targets.py; research_store.py |
| RE12 | Persistent Recon with Incremental Handoff | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage; test_recon_handoff_contract_and_views | recon.py; mock_targets.py; research_store.py |
| RE13 | Readiness and Completion Are Coverage-Based, Not “Everything Found” | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage | recon.py; mock_targets.py; research_store.py |
| RE14 | Asset Registry, Application Map, and Leads Stay Connected | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_program_onboarding_and_recon_build_asset_and_application_map; test_quick_recon_limits_feature_coverage; test_recon_handoff_contract_and_views | recon.py; mock_targets.py; research_store.py |
| ROI01 | Report Outcome Intelligence Component | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_outcome_intelligence_records_lessons_learned; test_report_outcome_pattern_analysis; test_report_lifecycle_history_and_transition_guards | learning.py; research_store.py |
| ROI02 | Report Lifecycle Tracking | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_outcome_intelligence_records_lessons_learned; test_report_outcome_pattern_analysis; test_report_lifecycle_history_and_transition_guards | learning.py; research_store.py |
| ROI03 | Triage Response Analysis | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_outcome_intelligence_records_lessons_learned; test_report_outcome_pattern_analysis; test_report_lifecycle_history_and_transition_guards | learning.py; research_store.py |
| ROI04 | Recurring Pattern Detection | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_outcome_intelligence_records_lessons_learned; test_report_outcome_pattern_analysis; test_report_lifecycle_history_and_transition_guards | learning.py; research_store.py |
| ROI05 | Evidence-Backed Methodology Improvement | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_methodology_feedback_applies_outcome_lessons_idempotently; test_portfolio_scores_coverage_and_reports_explainable_decisions | learning.py outcome-driven methodology adjustments |
| ROI06 | Outcome Interpretation Safeguards | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_outcome_intelligence_records_lessons_learned; test_report_outcome_pattern_analysis; test_report_lifecycle_history_and_transition_guards | learning.py; research_store.py |
| ROI07 | Learning System Integration | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_outcome_intelligence_records_lessons_learned; test_report_outcome_pattern_analysis; test_report_lifecycle_history_and_transition_guards | learning.py; research_store.py |
| RR01 | Persistent Investigation State | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recovery_marks_started_operations_without_replay; test_checkpoint_records_state_without_replay | recovery.py; checkpoint.py; store.py |
| RR02 | Checkpoint and Resume | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recovery_marks_started_operations_without_replay; test_checkpoint_records_state_without_replay; test_checkpoint_records_state_without_replay; test_checkpoint_restore_is_metadata_only; test_checkpoint_live_state_restore_is_safe_and_idempotent; test_checkpoint_restore_from_fresh_process | recovery.py; checkpoint.py; store.py |
| RR03 | Idempotency and Duplicate-Operation Protection | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_idempotency_and_pre_dispatch_cancellation; test_concurrent_duplicate_idempotency_has_one_effect; test_checkpoint_recovery_and_idempotency_limits; test_cross_instance_event_and_task_leases; test_persistent_scheduler_rate_limits_survive_instances; test_recon_and_orchestrator_rerun_are_idempotent_after_resume; test_transient_workflow_failure_retries_without_duplicate_artifacts; test_duplicate_report_revision_and_feedback_submissions_are_idempotent; test_concurrent_recon_processes_do_not_duplicate_surface_records; test_multiprocess_attempt_and_finding_effects_are_singular; test_multiprocess_approval_consumption_has_one_effect; test_stale_version_and_idempotent_replay | execution.py; research_store.py idempotency_keys |
| RR04 | Partial Result Preservation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recovery_marks_started_operations_without_replay; test_checkpoint_records_state_without_replay; test_stale_version_and_idempotent_replay | recovery.py; checkpoint.py; store.py |
| RR05 | Failure Isolation and Recovery | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recovery_marks_started_operations_without_replay; test_checkpoint_records_state_without_replay; test_recon_and_orchestrator_rerun_are_idempotent_after_resume; test_transient_workflow_failure_retries_without_duplicate_artifacts; test_duplicate_report_revision_and_feedback_submissions_are_idempotent; test_concurrent_checkpoint_restores_preserve_missing_record_reporting | recovery.py; checkpoint.py; store.py |
| RR06 | Recovery Auditability | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recovery_marks_started_operations_without_replay; test_checkpoint_records_state_without_replay; test_recon_and_orchestrator_rerun_are_idempotent_after_resume; test_transient_workflow_failure_retries_without_duplicate_artifacts; test_duplicate_report_revision_and_feedback_submissions_are_idempotent; test_concurrent_checkpoint_restores_preserve_missing_record_reporting | recovery.py; checkpoint.py; store.py |
| RW01 | Automatic Recon Startup After Engagement Authorization | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_program_onboarding_and_recon_build_asset_and_application_map | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW02 | Dependency-Aware Stages With Parallel Execution | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_task_orchestrator_runs_dependency_chain | task_orchestrator.py |
| RW03 | Durable Checkpoints and Resume | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_checkpoint_records_state_without_replay | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW04 | Researcher Intervention During Recon | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_pause_resume_and_awaiting_researcher_states_gate_execution | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW05 | Readiness Is a Handoff State, Not Exhaustive Completion | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_recon_readiness_and_dashboard_export | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW06 | Six Dimensions Define Recon Depth | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_recon_planner_applies_depth_budgets_and_port_policy | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW07 | Engagement Default With Per-Asset Overrides | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py per-asset overrides |
| RW08 | Evidence-Driven Depth Escalation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py feature-driven depth |
| RW09 | Per-Profile Resource Budgets | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py profile budgets |
| RW10 | Scheduler May Adapt Recon Depth Within Bounds | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py bounded depth |
| RW11 | Parallel Discovery Groups | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py discovery groups |
| RW12 | Provenance and Confidence for Every Discovery Result | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_planner_consumes_persisted_handoff_and_records_provenance | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW13 | Tool Diversity With Fallbacks, Not Wasteful Duplication | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py tool chain/fallback |
| RW14 | Passive-First Default, Active Discovery When Authorized | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py passive-first |
| RW15 | Evidence-Driven Custom Wordlists | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py derived wordlist |
| RW16 | Retain Historical Discovery With Explicit Freshness States | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py freshness states |
| RW17 | Register Candidate Assets and Evaluate Scope Immediately | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_program_onboarding_and_recon_build_asset_and_application_map | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW18 | Domain-to-IP Resolution Does Not Transfer Authorization | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_discovery_resolution_does_not_transfer_authorization | discovery.py static resolution; authorization_transfers=false |
| RW19 | Shared Infrastructure Must Be Classified Conservatively | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py shared-domain candidates |
| RW20 | Non-Standard Port Discovery Is Conditional | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py nonstandard-port policy |
| RW21 | Takeover Indicators Are Intelligence Until a Permitted Action Is Established | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_discovery_resolution_does_not_transfer_authorization | discovery.py intelligence-only indicators; no action |
| RW22 | Crawl All Known Eligible Web Entry Points | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms; test_multi_asset_recon_and_crawling_stay_scope_consistent | crawler.py |
| RW23 | Isolated Browser Context Per Account/Role | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py account sessions |
| RW24 | Public and Authenticated Crawling | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py fixture accounts |
| RW25 | Adaptive Breadth-First Crawling With Priority | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py breadth-first queue |
| RW26 | Single-Page Application Awareness | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_recon_planner_applies_depth_budgets_and_port_policy | recon_planner.py SPA route map |
| RW27 | Follow Navigation Structures Within Policy | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py links |
| RW28 | Form Discovery Is Separate From Form Submission | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py forms catalogued, not submitted |
| RW29 | Read-Only Navigation by Default; State Changes Need Explicit Policy | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py GET-only navigation |
| RW30 | Synthetic Test Data Only for Permitted Data Entry | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_synthetic_form_data_is_generated_but_not_submitted | synthetic_data.py non-submitting plans |
| RW31 | Authentication and Session Handling Without Bypass | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_login_enumeration_and_mfa_boundaries; test_session_rotation_fixation_logout_expiry_and_concurrency | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW32 | Configurable Crawl Bounds and Loop Prevention | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py max_pages/max_depth/visited set |
| RW33 | Capture All Observable Browser Network Event Categories | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture; test_deep_recon_captures_mock_browser_traffic | browser.py; research_store.py |
| RW34 | Preserve Full Request/Response Bodies Where Observable | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture | browser.py; research_store.py |
| RW35 | Preserve Original Representation and Derived Decoded View | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_traffic_analysis_normalizes_endpoint_templates | traffic_analysis.py original-preserving parse |
| RW36 | Preserve Every Occurrence; Deduplicate Only Analytical Views | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture; test_traffic_analysis_normalizes_endpoint_templates | browser.py every-event capture; traffic_analysis.py derived templates |
| RW37 | Capture WebSocket Messages Where Observable | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_structured_events_and_browser_traffic_capture | browser.py; research_store.py browser_stream_events |
| RW38 | Initiator and Causal Context Tracking | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_traffic_analysis_normalizes_endpoint_templates; test_structured_events_and_browser_traffic_capture | browser.py; traffic_analysis.py |
| RW39 | Record Failed, Cancelled, Blocked, and Incomplete Events | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_mock_crawler_records_out_of_scope_as_denied | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW40 | Out-of-Scope Browser Requests Are Recorded as Policy Decisions, Not Sent | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_records_out_of_scope_as_denied | crawler.py egress denial records |
| RW41 | Protected Raw Secrets With Least-Privilege Access | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_sensitive_data_context_redaction_and_isolation | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW42 | Deterministic Baseline Parsing for Every Captured Record | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_traffic_analysis_normalizes_endpoint_templates | traffic_analysis.py parse_exchange |
| RW43 | Endpoint Template Normalization Without Evidence Loss | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_traffic_analysis_normalizes_endpoint_templates | traffic_analysis.py normalize_endpoint; research_store.py endpoint_templates |
| RW44 | Functional Endpoint Classification | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_planner_consumes_persisted_handoff_and_records_provenance | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW45 | Security-Signal Analysis Over Captured Traffic | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_rest_bola_claim_and_token_redaction | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW46 | Tiered Analysis; No LLM Call Per Request by Default | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_tiered_analysis_batches_model_calls | tiered_analysis.py deterministic per-record, batched model summary |
| RW47 | Evidence-Backed Lead Creation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_invalid_lead_evidence_cannot_become_trusted | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW48 | Connected Application Map Graph | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_program_onboarding_and_recon_build_asset_and_application_map | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW49 | Explicit Epistemic Status for Facts and Relationships | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_missing_handoff_information_remains_explicit | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW50 | Multi-Dimensional Coverage Metrics | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW51 | Hybrid Initial-Recon Readiness Criteria | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_recon_readiness_and_dashboard_export | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW52 | Event-Driven Recon Revisit Triggers | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_adaptive_investigation_advisor_recommends_next_actions | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW53 | Background Recon Under the Main Scheduler | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py bounded local execution |
| RW54 | Rich Recon-to-Hunting Handoff Contract | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_recon_handoff_contract_and_views; test_planner_consumes_persisted_handoff_and_records_provenance | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW55 | Recon Recommends; Main Orchestrator/Hunting Scheduler Assigns Investigations | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_task_orchestrator_runs_dependency_chain | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW56 | Hunting Starts at Readiness While Recon Continues | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_planner_consumes_persisted_handoff_and_records_provenance | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW57 | Explicit Failure States, Bounded Retry, and Fallbacks | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_recovery_marks_started_operations_without_replay | recon.py; mock_targets.py; research_store.py; coverage.py |
| RW58 | Controlled Parallel Browser Sessions | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_mock_crawler_respects_bounds_accounts_and_forms | crawler.py per-account sessions |
| RW59 | Recon Dashboard and CLI Visibility | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; test_recon_readiness_and_dashboard_export | recon.py; mock_targets.py; research_store.py; coverage.py |
| RWA01 | Report Writing Trigger and Eligibility | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_report_readiness_blocks_before_qualification; test_critic_objection_and_unverified_report_blocking; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | reporting.py; research_store.py |
| RWA02 | Finding Understanding Before Authoring | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_report_readiness_blocks_before_qualification; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | reporting.py; research_store.py |
| RWA03 | Reference Research for Public Bug Bounty Reports | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_library_ranks_and_feeds_draft_reference_research; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | report_library.py; reporting.py |
| RWA04 | Report Intelligence Library | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_library_ranks_and_feeds_draft_reference_research; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | report_library.py; research_store.py report_library |
| RWA05 | Vulnerability-Specific Report Structure | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_report_library_ranks_and_feeds_draft_reference_research; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | reporting.py; report_library.py |
| RWA06 | Natural Researcher-Authored Voice | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_report_readiness_blocks_before_qualification; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | reporting.py; research_store.py |
| RWA07 | Evidence Integrity and No Fabrication | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_report_readiness_blocks_before_qualification; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | reporting.py; research_store.py |
| RWA08 | Report Quality Review | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_report_readiness_blocks_before_qualification; test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | reporting.py; research_store.py |
| RWA09 | Detailed Design Deferred | DEFERRED | Missing/Deferred | Not integrated | test_report_revision_history_preserves_versions; test_local_report_profiles_validate_and_persist; test_browser_report_readiness_comparison_and_learning_explanation | reporting.py; research_store.py |
| SHE01 | Four-strategy Security Hypothesis Generation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_vulnerability_class_driven_hypotheses_are_contextual; test_hypothesis_split_merge_revision_and_lineage; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_stateful_positive_conclusion_and_exact_subclass_coverage | hunting.py; research_store.py |
| SHE02 | Structured, versioned Hypothesis Records with provenance | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_vulnerability_class_driven_hypotheses_are_contextual; test_hypothesis_split_merge_revision_and_lineage; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_playbook_integrity_lifecycle_and_trusted_selection; test_research_need_and_proposal_are_advisory_and_evidence_free; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_positive_conclusion_and_exact_subclass_coverage | hunting.py; research_store.py |
| SHE03 | Hypothesis validation and multi-factor prioritization with exploration allocation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_vulnerability_class_driven_hypotheses_are_contextual; test_hypothesis_split_merge_revision_and_lineage; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_stateful_negative_conclusion_and_invalid_attempts | hunting.py; research_store.py |
| SHE04 | Hypothesis Graph, deduplication, relationships, and dependencies | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_vulnerability_class_driven_hypotheses_are_contextual; test_hypothesis_split_merge_revision_and_lineage; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_playbook_integrity_lifecycle_and_trusted_selection; test_research_need_and_proposal_are_advisory_and_evidence_free; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_negative_conclusion_and_invalid_attempts | hunting.py; research_store.py |
| SHE05 | Separate operational lifecycle and security conclusion | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_vulnerability_class_driven_hypotheses_are_contextual; test_hypothesis_split_merge_revision_and_lineage; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_hypothesis_conclusion_integrity_scenarios; test_engagement_evidence_freshness_policy_controls_conclusion; test_stateful_negative_conclusion_and_invalid_attempts | hunting.py; research_store.py |
| SHE06 | Test Strategy Planning and baseline-first, information-gain-oriented attempts | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_hypothesis_conclusion_integrity_scenarios; test_engagement_evidence_freshness_policy_controls_conclusion; test_class_specific_test_plans_bind_claim_dimensions; test_compound_hypothesis_decomposition_preserves_parent_and_child_scope; test_playbook_integrity_lifecycle_and_trusted_selection; test_research_need_and_proposal_are_advisory_and_evidence_free; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_negative_conclusion_and_invalid_attempts | hunting.py; research_store.py |
| SHE07 | Evidence-based revision, reopening, splitting, merging, and lineage | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_hypothesis_conclusion_integrity_scenarios; test_engagement_evidence_freshness_policy_controls_conclusion; test_class_specific_test_plans_bind_claim_dimensions; test_compound_hypothesis_decomposition_preserves_parent_and_child_scope; test_playbook_integrity_lifecycle_and_trusted_selection; test_research_need_and_proposal_are_advisory_and_evidence_free; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_file_claim_and_unsupported_subclass_guard | hunting.py; research_store.py |
| SHE08 | Cross-feature/composite hypotheses and independently verified composite impact | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_stateful_file_claim_and_unsupported_subclass_guard | hunting.py; research_store.py |
| SHE09 | Learning integration with D12 safeguards and external policy enforcement | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_hypothesis_and_test_plan_are_persisted_and_versioned; test_feature_review_and_composite_hypotheses; test_disproven_hypothesis_reopens_only_with_new_evidence; test_evidence_gated_hypothesis_revision_split_and_merge; test_evidence_hypothesis_authorization_freshness_and_supported_gate; test_evidence_threshold_proposals_for_split_and_merge; test_hypothesis_evolution_suggestions_include_claim_and_evidence_mapping; test_playbook_integrity_lifecycle_and_trusted_selection; test_research_need_and_proposal_are_advisory_and_evidence_free; test_approved_guidance_and_verified_coverage_are_traceable; test_stateful_file_claim_and_unsupported_subclass_guard | hunting.py; research_store.py |
| STF01 | One Engagement at a Time; Go Deep, Not Wide | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_only_one_engagement_can_be_active; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; policy.py; orchestrator.py |
| STF02 | AWAITING_RESEARCHER State | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_only_one_engagement_can_be_active; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; policy.py; orchestrator.py |
| STF03 | Researcher-Directed Continuation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_only_one_engagement_can_be_active; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; policy.py; orchestrator.py |
| TF01 | Strict Target Focus | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_only_one_engagement_can_be_active; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; policy.py |
| TF02 | Pause, Human Direction, and Engagement Switching | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_only_one_engagement_can_be_active; test_pause_resume_and_awaiting_researcher_states_gate_execution | store.py; policy.py |
| UI01 | Engagement and Investigation Visibility | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_cli_creates_draft_and_requires_explicit_activation_confirmation; test_cli_full_demo_runs_complete_mock_pipeline; test_dashboard_reports_counts_and_command_intake; test_dashboard_json_and_html_expose_workflow_without_raw_evidence; test_approval_center_context_and_identity_bound_decision; test_researcher_intervention_applies_safe_revision_action; test_cli_evidence_view_and_redacted_export; test_durable_researcher_session_dedup_and_resume; test_cli_durable_researcher_session_roundtrip; test_interactive_researcher_console_uses_authenticated_session; test_console_approval_action_uses_session_identity; test_loopback_browser_control_center_login_and_approval_action; test_browser_split_action_uses_evidence_gated_service; test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation; test_browser_security_session_lifecycle_and_concurrent_actions; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_full_lifecycle_store_dashboard_browser_cli_consistency; test_recon_and_orchestrator_rerun_are_idempotent_after_resume; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable; test_stateful_dashboard_cli_and_cross_engagement_isolation; test_researcher_interface_and_cli_phase2_views; test_every_page_is_reachable_with_the_shell_and_one_active_tab; test_unknown_page_returns_a_404_instead_of_the_dashboard; test_overview_surfaces_real_action_items; test_create_draft_then_activate_requires_the_word; test_switching_rebinds_the_session_and_is_audited; test_finding_drafts_a_report_that_appears_in_reports; test_fixture_run_runs_from_the_coverage_page; test_audit_page_paginates_and_escapes_details | cli.py; dashboard.py; web_ui.py; app_pages.py; engagement_console.py |
| UI02 | Approval Center | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_cli_creates_draft_and_requires_explicit_activation_confirmation; test_cli_full_demo_runs_complete_mock_pipeline; test_dashboard_reports_counts_and_command_intake; test_dashboard_json_and_html_expose_workflow_without_raw_evidence; test_approval_center_context_and_identity_bound_decision; test_researcher_intervention_applies_safe_revision_action; test_cli_evidence_view_and_redacted_export; test_durable_researcher_session_dedup_and_resume; test_cli_durable_researcher_session_roundtrip; test_interactive_researcher_console_uses_authenticated_session; test_console_approval_action_uses_session_identity; test_loopback_browser_control_center_login_and_approval_action; test_browser_split_action_uses_evidence_gated_service; test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation; test_browser_security_session_lifecycle_and_concurrent_actions; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_every_page_is_reachable_with_the_shell_and_one_active_tab; test_unknown_page_returns_a_404_instead_of_the_dashboard; test_overview_surfaces_real_action_items; test_create_draft_then_activate_requires_the_word; test_switching_rebinds_the_session_and_is_audited; test_finding_drafts_a_report_that_appears_in_reports; test_fixture_run_runs_from_the_coverage_page; test_audit_page_paginates_and_escapes_details | cli.py; dashboard.py; web_ui.py; app_pages.py; engagement_console.py |
| UI03 | Researcher Command Intake | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_cli_creates_draft_and_requires_explicit_activation_confirmation; test_cli_full_demo_runs_complete_mock_pipeline; test_dashboard_reports_counts_and_command_intake; test_dashboard_json_and_html_expose_workflow_without_raw_evidence; test_approval_center_context_and_identity_bound_decision; test_researcher_intervention_applies_safe_revision_action; test_cli_evidence_view_and_redacted_export; test_durable_researcher_session_dedup_and_resume; test_cli_durable_researcher_session_roundtrip; test_interactive_researcher_console_uses_authenticated_session; test_console_approval_action_uses_session_identity; test_loopback_browser_control_center_login_and_approval_action; test_browser_split_action_uses_evidence_gated_service; test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation; test_browser_security_session_lifecycle_and_concurrent_actions; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable; test_stateful_dashboard_cli_and_cross_engagement_isolation; test_researcher_interface_and_cli_phase2_views; test_every_page_is_reachable_with_the_shell_and_one_active_tab; test_unknown_page_returns_a_404_instead_of_the_dashboard; test_overview_surfaces_real_action_items; test_create_draft_then_activate_requires_the_word; test_switching_rebinds_the_session_and_is_audited; test_finding_drafts_a_report_that_appears_in_reports; test_fixture_run_runs_from_the_coverage_page; test_audit_page_paginates_and_escapes_details | cli.py; dashboard.py; web_ui.py; app_pages.py; engagement_console.py |
| UI04 | Researcher Intervention | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_cli_creates_draft_and_requires_explicit_activation_confirmation; test_cli_full_demo_runs_complete_mock_pipeline; test_dashboard_reports_counts_and_command_intake; test_dashboard_json_and_html_expose_workflow_without_raw_evidence; test_approval_center_context_and_identity_bound_decision; test_researcher_intervention_applies_safe_revision_action; test_cli_evidence_view_and_redacted_export; test_durable_researcher_session_dedup_and_resume; test_cli_durable_researcher_session_roundtrip; test_interactive_researcher_console_uses_authenticated_session; test_console_approval_action_uses_session_identity; test_loopback_browser_control_center_login_and_approval_action; test_browser_split_action_uses_evidence_gated_service; test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation; test_browser_security_session_lifecycle_and_concurrent_actions; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_playbook_integrity_lifecycle_and_trusted_selection; test_overlays_are_engagement_isolated_and_global_immutable; test_stateful_dashboard_cli_and_cross_engagement_isolation; test_researcher_interface_and_cli_phase2_views; test_every_page_is_reachable_with_the_shell_and_one_active_tab; test_unknown_page_returns_a_404_instead_of_the_dashboard; test_overview_surfaces_real_action_items; test_create_draft_then_activate_requires_the_word; test_switching_rebinds_the_session_and_is_audited; test_finding_drafts_a_report_that_appears_in_reports; test_fixture_run_runs_from_the_coverage_page; test_audit_page_paginates_and_escapes_details | cli.py; dashboard.py; web_ui.py; app_pages.py; engagement_console.py |
| UI05 | Decision Explainability | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_cli_creates_draft_and_requires_explicit_activation_confirmation; test_cli_full_demo_runs_complete_mock_pipeline; test_dashboard_reports_counts_and_command_intake; test_dashboard_json_and_html_expose_workflow_without_raw_evidence; test_approval_center_context_and_identity_bound_decision; test_researcher_intervention_applies_safe_revision_action; test_cli_evidence_view_and_redacted_export; test_durable_researcher_session_dedup_and_resume; test_cli_durable_researcher_session_roundtrip; test_interactive_researcher_console_uses_authenticated_session; test_console_approval_action_uses_session_identity; test_loopback_browser_control_center_login_and_approval_action; test_browser_split_action_uses_evidence_gated_service; test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation; test_browser_security_session_lifecycle_and_concurrent_actions; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_every_page_is_reachable_with_the_shell_and_one_active_tab; test_unknown_page_returns_a_404_instead_of_the_dashboard; test_overview_surfaces_real_action_items; test_create_draft_then_activate_requires_the_word; test_switching_rebinds_the_session_and_is_audited; test_finding_drafts_a_report_that_appears_in_reports; test_fixture_run_runs_from_the_coverage_page; test_audit_page_paginates_and_escapes_details | cli.py; dashboard.py; web_ui.py; app_pages.py; engagement_console.py |
| UI06 | Session Continuity | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_cli_creates_draft_and_requires_explicit_activation_confirmation; test_cli_full_demo_runs_complete_mock_pipeline; test_dashboard_reports_counts_and_command_intake; test_dashboard_json_and_html_expose_workflow_without_raw_evidence; test_approval_center_context_and_identity_bound_decision; test_researcher_intervention_applies_safe_revision_action; test_cli_evidence_view_and_redacted_export; test_durable_researcher_session_dedup_and_resume; test_cli_durable_researcher_session_roundtrip; test_interactive_researcher_console_uses_authenticated_session; test_console_approval_action_uses_session_identity; test_loopback_browser_control_center_login_and_approval_action; test_browser_split_action_uses_evidence_gated_service; test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation; test_browser_security_session_lifecycle_and_concurrent_actions; test_browser_report_readiness_comparison_and_learning_explanation; test_contextual_learning_recommendation_uses_investigation_context; test_feature_review_gap_history_is_persisted_and_exposed; test_feature_review_comparison_tracks_gap_resolution; test_every_page_is_reachable_with_the_shell_and_one_active_tab; test_unknown_page_returns_a_404_instead_of_the_dashboard; test_overview_surfaces_real_action_items; test_create_draft_then_activate_requires_the_word; test_switching_rebinds_the_session_and_is_audited; test_finding_drafts_a_report_that_appears_in_reports; test_fixture_run_runs_from_the_coverage_page; test_audit_page_paginates_and_escapes_details | cli.py; dashboard.py; web_ui.py; app_pages.py; engagement_console.py |
| VE01 | Independent Verification Responsibility | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_pipeline_records_independent_review_provenance; test_chain_verification_requires_evidence_for_each_step; test_deep_verification_checks_baseline_and_alternate_evidence; test_hypothesis_conclusion_integrity_scenarios; test_stateful_positive_conclusion_and_exact_subclass_coverage | verification.py; review_agent.py |
| VE02 | Reproducibility Validation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_chain_verification_requires_evidence_for_each_step; test_deep_verification_checks_baseline_and_alternate_evidence; test_stateful_negative_conclusion_and_invalid_attempts | verification.py; research_store.py |
| VE03 | Impact Validation | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_chain_verification_requires_evidence_for_each_step; test_deep_verification_checks_baseline_and_alternate_evidence | verification.py; research_store.py |
| VE04 | Alternative Explanation Analysis | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_chain_verification_requires_evidence_for_each_step; test_deep_verification_checks_baseline_and_alternate_evidence | verification.py; research_store.py |
| VE05 | Vulnerability Chain Verification | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_full_mock_pipeline_reaches_report_and_awaits_researcher; test_chain_verification_requires_evidence_for_each_step; test_deep_verification_checks_baseline_and_alternate_evidence | verification.py; research_store.py |
| VE06 | Verification Outcome Classification | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_pipeline_records_independent_review_provenance; test_chain_verification_requires_evidence_for_each_step | verification.py |

## Implementation ADRs

The nine implementation ADRs in `docs/development/technology-decisions.md` are included as audited decisions.

| ID | Requirement | Status | Functional | Integration | Test evidence | Source evidence |
|---|---|---|---|---|---|---|
| ADR-001 | Python 3.12 modular monolith with SQLite | IMPLEMENTED | Complete | Integrated | test_policy_denies_if_persisted_state_has_multiple_active_engagements; test_in_scope_read_only_operation_reaches_only_mock_runtime; test_program_onboarding_and_recon_build_asset_and_application_map; test_cli_full_demo_runs_complete_mock_pipeline; test_operations.py | technology-decisions.md; pyproject.toml; src/research_core |
| ADR-002 | Mock-only execution boundary | IMPLEMENTED | Complete | Integrated | test_mock_runtime_families_are_deterministic_and_networkless; test_full_mock_pipeline_reaches_report_and_awaits_researcher | execution.py; factory.py |
| ADR-003 | Local SQLite state and separate artifact directory | PARTIALLY_IMPLEMENTED | Partial | Partially integrated | test_evidence_is_hash_checked_and_metadata_is_immutable | store.py; EvidenceStore |
| ADR-004 | Serialize Engagement activation | IMPLEMENTED | Complete | Integrated | test_concurrent_activation_attempts_leave_exactly_one_active | store.py |
| ADR-005 | Reject ambiguous URL representations | IMPLEMENTED | Complete | Integrated | test_ambiguous_urls_fail_closed; test_one_trailing_dot_is_normalized_but_double_dot_is_rejected | domain.py |
| ADR-006 | Validate Evidence ownership and directory confinement | IMPLEMENTED | Complete | Integrated | test_evidence_store_rejects_path_traversal_and_unknown_engagement; test_execution_evidence_must_belong_to_same_engagement | store.py |
| ADR-007 | Fail closed on permissive POSIX data paths | IMPLEMENTED | Complete | Integrated | test_store_rejects_preexisting_permissive_database; test_evidence_store_rejects_preexisting_permissive_directories | store.py |
| ADR-008 | Append-only Execution Operation lifecycle events | IMPLEMENTED | Complete | Integrated | test_write_ahead_state_is_persisted_before_runtime_entry; test_legacy_execution_records_migrate_to_append_only_event_log | store.py; execution.py |
| ADR-009 | Minimize URL details in ordinary operation metadata | IMPLEMENTED | Complete | Integrated | test_persisted_metadata_redacts_url_path_and_query_but_raw_evidence_keeps_them; test_cli_operation_history_is_read_only_and_omits_raw_url | policy.py; store.py; cli.py |


## Phase 10 requirement ledger

> Source: `docs/architecture/phase10-requirement-ledger.md`

# Phase 10 Requirement Ledger

Generated by `scripts/phase10_audit.py` from the architecture
registry plus independent checks against the repository. The
registry is the index; the classification below is derived by the
rules in the generator, not copied from the registry status.

- Entries: **355**
- Named tests verified to exist: **338**
- Entries citing at least one missing test: **0**
- Entries with no test reference: **15**
- Entries with weak/self-referential evidence: **15**

Classification rules:

- `FULLY_IMPLEMENTED`: registry COMPLETE, at least one existing
  test, and evidence resolves to code.
- `IMPLEMENTED_BUT_UNTESTED`: COMPLETE but no existing test or no
  resolvable code evidence.
- `PARTIALLY_IMPLEMENTED`: registry PARTIAL with a local/mock
  runtime.
- `MISSING`: registry MISSING.
- `BLOCKED_OR_DEFERRED`: BLOCKED runtime, DISABLED runtime, or a
  researcher-deferred decision.

## Entries with no test reference

ADR-001, ADR-002, ADR-003, ADR-004, ADR-005, ADR-006, ADR-007, ADR-008, ADR-009, ADR-010, ADR-011, ADR-012, ADR-013, ADR-014, D06

| ID | Requirement | Declared | Runtime | Tests | Evidence | Class |
|---|---|---|---|---|---|---|
| ADP-01 | Target HTTP transport adapter | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 14 | strong | PARTIALLY_IMPLEMENTED |
| ADP-02 | DNS and infrastructure intelligence adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-03 | Browser automation and network-event capture adapter | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 1 | strong | PARTIALLY_IMPLEMENTED |
| ADP-04 | Researcher mailbox and IMAP adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-05 | Test-account and authentication provider adapter | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| ADP-06 | LLM/model provider adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-07 | Methodology research adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-08 | Blind-spot research adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-09 | External research source and public report intelligence adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-10 | MCP and shared-tool adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-11 | External Evidence and artifact storage adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADP-12 | Program onboarding and Rules of Engagement ingestion adapter | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 13 | strong | PARTIALLY_IMPLEMENTED |
| ADP-13 | Report export and submission adapter | PARTIAL | DISABLED | 1 | strong | BLOCKED_OR_DEFERRED |
| ADR-001 | Python 3.12 modular monolith with SQLite | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-002 | Mock-only execution boundary | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-003 | Local SQLite state and separate artifact directory | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-004 | Serialize Engagement activation | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-005 | Reject ambiguous URL representations | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-006 | Validate Evidence ownership and directory confinement in Store API | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-007 | Fail closed on permissive existing POSIX data paths | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-008 | Append-only Execution Operation lifecycle events | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-009 | Minimize URL details in ordinary operation metadata | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-010 | ADR-010 — Phase 0 Taxonomy, Coverage, and Playbook Infrastructure | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-011 | ADR-011 — Guided Test Plans and Evidence-Driven Coverage | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-012 | ADR-012 — Phase 1 Stateful Mock Workflow and File Lifecycle | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-013 | ADR-013 — Phase 2 Authentication, REST, GraphQL, and Sensitive-Data Ca | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| ADR-014 | ADR-014 — Adaptive Research Portfolio and Structured Recon-to-Hunting  | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 0 | weak | IMPLEMENTED_BUT_UNTESTED |
| AM01 | Model Registry | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| AM02 | Task-Based Model Selection | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| AM03 | Agent Context Isolation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| AM04 | Token, Cost, and Performance Observability | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| AM05 | Model Fallback and Recovery | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 1 | strong | PARTIALLY_IMPLEMENTED |
| CE01 | Independent Adversarial Review | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| CE02 | Evidence and Claim Challenge | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| CE03 | Independent Reasoning and Review Provenance | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| CE04 | Critic Authority Boundaries | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| CLS-BRW | Browser and protocol runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-CACHE | Cache and request-smuggling runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-CLOUD | Cloud and infrastructure web-security runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-DESER | Deserialization runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-INJ | Injection class runtime readiness | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-MIS | Security misconfiguration runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-SSRF | SSRF runtime readiness | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| CLS-TRAV | Path traversal runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-XSS | XSS and DOM/client-side runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| CLS-XXE | XXE and parser runtime readiness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| D01 | V1 is focused on Web Bug Bounty; extensible later | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D02 | L3 investigation autonomy | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D02.01 | Bounded autonomous rounds execute without a manual per-round command. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D02.02 | Investigation continues automatically when valid work and budget remai | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D02.03 | Budget, policy, approval, error, and termination stop conditions are e | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D02.04 | Campaign, handoff, attempt, and Evidence state is durable across resta | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D02.05 | Researcher pause, resume, stop, and reprioritization remain authoritat | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D03 | Autonomous-first; Researcher Assistant secondary | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D04 | Autonomous execution within code-enforced boundaries and approval gate | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D05 | Hybrid discovery/hypothesis-driven intelligence | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D06 | Black-box, authenticated, source-assisted, external intelligence sourc | MISSING | BLOCKED | 0 | weak | MISSING |
| D07 | Adaptive, non-linear investigation state machine; confirmed/disproven/ | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| D08 | Parallel/dynamic specialist agents under central orchestrator | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 5 | strong | PARTIALLY_IMPLEMENTED |
| D09 | Evidence-driven dynamic scheduling | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 5 | strong | PARTIALLY_IMPLEMENTED |
| D10 | Provider/model agnostic; start with current setup through OpenCode; To | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| D11 | Shared structured knowledge/events; independent Critic; separate deter | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 17 | strong | FULLY_IMPLEMENTED |
| D12 | Multi-layer memory and Lead Intelligence; preserve verified Leads; pro | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| DA01 | Structured Data Registry | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| DA02 | Evidence Storage and Provenance | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 5 | strong | PARTIALLY_IMPLEMENTED |
| DA03 | Relationship Graph | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| DA04 | Search and Retrieval | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| DA05 | Event and Audit Store | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| DA06 | Engagement Isolation and Data Governance | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| DDR-02 | Taxonomy ownership in a future multi-user deployment. | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 10 | strong | FULLY_IMPLEMENTED |
| DDR-03 | Activation of external research sources. | PARTIAL | DISABLED | 18 | strong | BLOCKED_OR_DEFERRED |
| DDR-05 | Composite-chain aggregate conclusion semantics. | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 8 | strong | FULLY_IMPLEMENTED |
| DDR-07 | Live state-changing execution approval model. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 21 | strong | PARTIALLY_IMPLEMENTED |
| EA01 | Full Raw Evidence retention | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| EA02 | Immutable Evidence Records | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EA03 | Scope & Authorization Policy Engine | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| EA04 | Program Onboarding | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| EA05 | Request-Level Enforcement | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 5 | strong | PARTIALLY_IMPLEMENTED |
| EA06 | Program-mandated Request Requirements | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| EA07 | Sensitive Data Exposure & Flow Analysis capability described in Sectio | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| EE01 | Centralized Execution Control | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE01.01 | Every operation is policy-checked at execution time. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE01.02 | One-use, operation-bound capabilities gate runtime dispatch. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE01.03 | A signed broker permit binds operation identity and classification. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE01.04 | Runtime classification is derived from the actual operation, not label | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE01.05 | Cooperative cancellation and in-flight operation tracking are explicit | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE02 | Specialized Execution Runtimes | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE03 | Capability-Based Execution | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE04 | Test Plan, Test Attempt, and Execution Operation Separation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE05 | Structured Execution Instructions | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| EE06 | Baseline-First Execution | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE07 | Centralized Execution Scheduler | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| EE08 | Controlled Concurrency and Isolation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| EE09 | Account and Session Context Management | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| EE10 | Mandatory Per-Operation Policy Check | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| EE11 | Risk-Based Execution Approval | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| EE11.01 | Approvals are one-use. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| EE11.02 | Approvals are bound to the operation fingerprint and policy version. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| EE11.03 | No campaign or agent can self-approve a prohibited operation. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| EE12 | Execution Limits and Stop Conditions | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 10 | strong | PARTIALLY_IMPLEMENTED |
| EE13 | Mandatory Evidence Capture | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE13.01 | Raw Evidence is captured for every executed operation. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE13.02 | Evidence integrity hashes are recorded. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE13.03 | Partial or failed execution Evidence is preserved. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE13.04 | Evidence encryption and key boundaries are enforced locally. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EE14 | Execution Result Classification | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| EE15 | Safe Retry, Recovery, and Reproducibility | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| EL01 | Unified Lifecycle Model | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| EL02 | Nonlinear and Iterative Lifecycle | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| EL03 | Cross-Component Handoff Contracts | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| EL04 | Event-Driven Lifecycle Reassessment | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| EL05 | Finding Qualification Before Reporting | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| EL06 | Post-Submission Feedback Loop | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| GI01 | Evidence Before Claims | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI02 | Authorization Before Execution | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI03 | Agents Propose; Engines Enforce | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI04 | Operational State Is Separate From Security Conclusion | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI05 | Raw Evidence Is Preserved | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI06 | Independent Verification | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI07 | No Blind Learning | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 13 | strong | PARTIALLY_IMPLEMENTED |
| GI08 | Target Isolation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI09 | Every Important Decision Is Traceable | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 13 | strong | PARTIALLY_IMPLEMENTED |
| GI10 | Autonomy Within Enforced Boundaries | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| GI11 | Deep Investigation Over Superficial Coverage | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 10 | strong | PARTIALLY_IMPLEMENTED |
| GI12 | Reportability Is Separate From Vulnerability Existence | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| HE01 | Hybrid Hunting Engine and Security-Driven Feature Understanding | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| HE02 | Persistent Feature Investigations and Adaptive Investigation Loop | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| HE03 | Retention and evidence-triggered reassessment/reopening of prior hypot | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| HE04 | Independent Feature Review Agent using Independent Reconstruction and  | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| HE05 | Mandatory Feature Review Checkpoint and its three outcomes | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 7 | strong | PARTIALLY_IMPLEMENTED |
| HP01 | Go Deep, Not Wide | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| HP02 | Write for Impact | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| HP03 | Be Consistent, Not Heroic | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| LS01 | Four-Layer Memory Architecture | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| LS02 | Evidence-Based Learning | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| LS03 | Context-Aware Knowledge Retrieval | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 9 | strong | PARTIALLY_IMPLEMENTED |
| LS04 | Knowledge Review, Versioning, and Rollback | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| LS05 | Contradiction and Uncertainty Handling | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| LS06 | Controlled Generalization | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 9 | strong | PARTIALLY_IMPLEMENTED |
| MOCK-01 | Default configuration cannot perform outbound external operations | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 2 | strong | FULLY_IMPLEMENTED |
| MOCK-02 | Disabled adapters fail closed and never silently fall back | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 1 | strong | FULLY_IMPLEMENTED |
| MOCK-03 | No component has a direct unauthorized target egress path | COMPLETE | LOCAL_REAL_IMPLEMENTATION | 4 | strong | FULLY_IMPLEMENTED |
| OR01 | Central Engagement Orchestration | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 13 | strong | PARTIALLY_IMPLEMENTED |
| OR02 | Agent and Task Dispatch | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 5 | strong | PARTIALLY_IMPLEMENTED |
| OR03 | Dependency and Queue Management | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 12 | strong | PARTIALLY_IMPLEMENTED |
| OR04 | Pause, Resume, and Researcher Intervention | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| OR05 | Conflict and Resource Resolution | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 11 | strong | PARTIALLY_IMPLEMENTED |
| OR06 | Coverage and Progress Coordination | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 10 | strong | PARTIALLY_IMPLEMENTED |
| OR07 | Event-Driven Orchestration | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 13 | strong | PARTIALLY_IMPLEMENTED |
| RA01 | Engagement-wide Deep Reconnaissance | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA02 | Scope Validation After Discovery | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA03 | Wildcard Enumeration and Conservative Interpretation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA04 | Web Asset Coverage | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA05 | Asset Prioritization | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA06 | Recon as a Persistent Capability | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA07 | DNS and IP Resolution | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA08 | Ambiguous Scope and Impact-Based Triage | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA09 | Complete Program Rule Extraction | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA10 | Policy Provenance and Change Management | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA11 | Researcher Identity, Aliases, and Test-Account Mailbox Integration | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.01 | Platform-specific researcher identity records are supported. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.02 | Program-specific researcher identifiers are recorded separately. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.03 | Researcher-provided alias rules are explicit and validated. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.04 | Aliases are associated with the owning researcher and Engagement. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.05 | A dedicated mailbox service contract supports authorized verification  | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.06 | A synthetic mailbox adapter exercises the full workflow with no extern | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.07 | The IMAP adapter contract and configuration exist but remain disabled  | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.08 | Message provenance and timestamps are retained. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.09 | Expired and already-used verification tokens are handled explicitly. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.10 | Mailbox operations are limited to the authorized testing workflow. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA11.11 | Mailbox credentials, OTPs, links, and cookies use secret references an | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12 | Test Accounts Created/Controlled by the System | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.01 | Controlled account registration is supported through the local contrac | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.02 | Verification messages are generated by the synthetic mailbox. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.03 | Verification links and OTPs are processed without exposing secrets to  | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.04 | Account activation is recorded through the lifecycle contract. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.05 | Profile and state changes are recorded for controlled accounts. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.06 | Role changes are explicit and audited. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.07 | Session issuance and rotation use the authorized session service. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.08 | Account disablement and cleanup are recorded. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.09 | Multi-account and multi-role contexts are supported. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA12.10 | Only system-created or researcher-designated controlled accounts may b | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA13 | Human Approval Classes | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA14 | Approval Request Content | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA15 | Test-Account Operational Control | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA15.01 | Program rules, scope, volume limits, and approvals remain authoritativ | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA15.02 | Account operations are bound to the Engagement and authorized context. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA15.03 | Account cleanup is explicit and auditable. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA16 | Rate Limits and Emergency Controls | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA17 | Specialist Agent Roster | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| RA18 | Methodology Research Agent | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 10 | strong | PARTIALLY_IMPLEMENTED |
| RA19 | Overlooked-Opportunity / Blind-Spot Research Agent | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 5 | strong | PARTIALLY_IMPLEMENTED |
| RA20 | Agent Independence and Cross-Agent Synthesis | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| RA21 | Shared Tool/MCP Availability | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| RA21.01 | A shared tool/MCP adapter contract exists. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| RA21.02 | MCP calls require central authorization and audit. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| RA21.03 | MCP remains disabled by default and cannot execute externally in this  | PARTIAL | DISABLED | 4 | strong | BLOCKED_OR_DEFERRED |
| RA22 | Conflict Resolution | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA23 | Structured Investigation Plans | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA24 | Hypothesis and Operational States | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA25 | Lead Future-Use Intelligence | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| RA26 | Nonlinear Investigation and Revisit Logic | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| RA27 | Loop Prevention and Investigation Closure | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| RA28 | Verification Required for Discoveries | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA29 | Practical Security Impact and Attacker-Capability Test | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA30 | Critic and Confidence Assessment | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA31 | Evidence and Sensitive Data Controls | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA32 | Vulnerability/Lead Chaining | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| RA33 | Scheduler Prioritization | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA34 | Token Effectiveness, Not Token Minimization | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 1 | strong | PARTIALLY_IMPLEMENTED |
| RA35 | Reliability and Recovery | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA36 | Impact-First Report Structure | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA37 | POC Transparency | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA38 | Report Readiness and Researcher Dashboard | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA39 | Researcher Command Interface | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA40 | Researcher Handoff | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA41 | Local-First Execution | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA42 | OS and Execution Isolation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA43 | Private GitHub Repository | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA44 | Testing and Build Strategy | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RA45 | V1 Success Criteria | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE01 | Balanced Coverage Across Main and Underexplored Assets | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE02 | Multi-Stage, Iterative Reconnaissance | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE03 | Broad Discovery, Web-Focused Mission | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE04 | Asset History and Provenance | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE05 | Dedicated Recon Engine Under the Main Orchestrator | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE06 | Researcher-Selectable Recon Depth | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE07 | Browser-Driven Application Crawling | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE07.01 | A live browser adapter contract exists behind the Request Gateway. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE07.02 | Authenticated browser contexts are isolated per account and role. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE07.03 | JavaScript-rendered and SPA navigation is observable. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE07.04 | No browser request can bypass the gateway or egress controls. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE08 | Capture All Observable Browser Network Traffic Without Content-Based F | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE08.01 | Request and response bodies are captured as Evidence. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE08.02 | WebSocket messages are captured. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE08.03 | Initiator and causal context is retained. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE08.04 | Out-of-scope browser requests are recorded and denied by policy. | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RE09 | Mandatory Scope and Request-Gateway Enforcement for Browser Traffic | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE10 | Raw Traffic Evidence and Analysis Separation | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE11 | Structured Recon Workspace Per Engagement | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE12 | Persistent Recon with Incremental Handoff | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RE13 | Readiness and Completion Are Coverage-Based, Not “Everything Found” | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RE14 | Asset Registry, Application Map, and Leads Stay Connected | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| ROI01 | Report Outcome Intelligence Component | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| ROI02 | Report Lifecycle Tracking | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| ROI03 | Triage Response Analysis | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| ROI04 | Recurring Pattern Detection | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| ROI05 | Evidence-Backed Methodology Improvement | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| ROI06 | Outcome Interpretation Safeguards | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| ROI07 | Learning System Integration | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| RR01 | Persistent Investigation State | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| RR02 | Checkpoint and Resume | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| RR03 | Idempotency and Duplicate-Operation Protection | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 12 | strong | PARTIALLY_IMPLEMENTED |
| RR04 | Partial Result Preservation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| RR05 | Failure Isolation and Recovery | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| RR06 | Recovery Auditability | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 6 | strong | PARTIALLY_IMPLEMENTED |
| RW01 | Automatic Recon Startup After Engagement Authorization | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW02 | Dependency-Aware Stages With Parallel Execution | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW03 | Durable Checkpoints and Resume | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW04 | Researcher Intervention During Recon | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW05 | Readiness Is a Handoff State, Not Exhaustive Completion | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW06 | Six Dimensions Define Recon Depth | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW07 | Engagement Default With Per-Asset Overrides | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW08 | Evidence-Driven Depth Escalation | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW09 | Per-Profile Resource Budgets | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW10 | Scheduler May Adapt Recon Depth Within Bounds | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW11 | Parallel Discovery Groups | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW12 | Provenance and Confidence for Every Discovery Result | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW13 | Tool Diversity With Fallbacks, Not Wasteful Duplication | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW14 | Passive-First Default, Active Discovery When Authorized | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW15 | Evidence-Driven Custom Wordlists | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW16 | Retain Historical Discovery With Explicit Freshness States | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW17 | Register Candidate Assets and Evaluate Scope Immediately | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW18 | Domain-to-IP Resolution Does Not Transfer Authorization | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW19 | Shared Infrastructure Must Be Classified Conservatively | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW20 | Non-Standard Port Discovery Is Conditional | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW21 | Takeover Indicators Are Intelligence Until a Permitted Action Is Estab | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW22 | Crawl All Known Eligible Web Entry Points | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RW23 | Isolated Browser Context Per Account/Role | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW24 | Public and Authenticated Crawling | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW25 | Adaptive Breadth-First Crawling With Priority | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW26 | Single-Page Application Awareness | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW27 | Follow Navigation Structures Within Policy | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW28 | Form Discovery Is Separate From Form Submission | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW29 | Read-Only Navigation by Default; State Changes Need Explicit Policy | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW30 | Synthetic Test Data Only for Permitted Data Entry | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW31 | Authentication and Session Handling Without Bypass | PARTIAL | SYNTHETIC_OR_MOCK | 4 | strong | PARTIALLY_IMPLEMENTED |
| RW32 | Configurable Crawl Bounds and Loop Prevention | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW33 | Capture All Observable Browser Network Event Categories | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RW34 | Preserve Full Request/Response Bodies Where Observable | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW35 | Preserve Original Representation and Derived Decoded View | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW36 | Preserve Every Occurrence; Deduplicate Only Analytical Views | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RW37 | Capture WebSocket Messages Where Observable | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW38 | Initiator and Causal Context Tracking | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RW39 | Record Failed, Cancelled, Blocked, and Incomplete Events | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW40 | Out-of-Scope Browser Requests Are Recorded as Policy Decisions, Not Se | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW41 | Protected Raw Secrets With Least-Privilege Access | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW42 | Deterministic Baseline Parsing for Every Captured Record | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW43 | Endpoint Template Normalization Without Evidence Loss | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW44 | Functional Endpoint Classification | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW45 | Security-Signal Analysis Over Captured Traffic | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW46 | Tiered Analysis; No LLM Call Per Request by Default | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW47 | Evidence-Backed Lead Creation | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW48 | Connected Application Map Graph | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW49 | Explicit Epistemic Status for Facts and Relationships | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW50 | Multi-Dimensional Coverage Metrics | PARTIAL | SYNTHETIC_OR_MOCK | 2 | strong | PARTIALLY_IMPLEMENTED |
| RW51 | Hybrid Initial-Recon Readiness Criteria | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW52 | Event-Driven Recon Revisit Triggers | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW53 | Background Recon Under the Main Scheduler | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW54 | Rich Recon-to-Hunting Handoff Contract | PARTIAL | SYNTHETIC_OR_MOCK | 4 | strong | PARTIALLY_IMPLEMENTED |
| RW55 | Recon Recommends; Main Orchestrator/Hunting Scheduler Assigns Investig | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW56 | Hunting Starts at Readiness While Recon Continues | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW57 | Explicit Failure States, Bounded Retry, and Fallbacks | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RW58 | Controlled Parallel Browser Sessions | PARTIAL | SYNTHETIC_OR_MOCK | 1 | strong | PARTIALLY_IMPLEMENTED |
| RW59 | Recon Dashboard and CLI Visibility | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | PARTIALLY_IMPLEMENTED |
| RWA01 | Report Writing Trigger and Eligibility | PARTIAL | SYNTHETIC_OR_MOCK | 6 | strong | PARTIALLY_IMPLEMENTED |
| RWA02 | Finding Understanding Before Authoring | PARTIAL | SYNTHETIC_OR_MOCK | 5 | strong | PARTIALLY_IMPLEMENTED |
| RWA03 | Reference Research for Public Bug Bounty Reports | PARTIAL | SYNTHETIC_OR_MOCK | 4 | strong | PARTIALLY_IMPLEMENTED |
| RWA04 | Report Intelligence Library | PARTIAL | SYNTHETIC_OR_MOCK | 4 | strong | PARTIALLY_IMPLEMENTED |
| RWA05 | Vulnerability-Specific Report Structure | PARTIAL | SYNTHETIC_OR_MOCK | 4 | strong | PARTIALLY_IMPLEMENTED |
| RWA06 | Natural Researcher-Authored Voice | PARTIAL | SYNTHETIC_OR_MOCK | 5 | strong | PARTIALLY_IMPLEMENTED |
| RWA07 | Evidence Integrity and No Fabrication | PARTIAL | SYNTHETIC_OR_MOCK | 5 | strong | PARTIALLY_IMPLEMENTED |
| RWA08 | Report Quality Review | PARTIAL | SYNTHETIC_OR_MOCK | 5 | strong | PARTIALLY_IMPLEMENTED |
| RWA09 | Detailed Design Deferred | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | BLOCKED_OR_DEFERRED |
| RWA09.01 | Detailed report-writing design remains deferred by researcher decision | PARTIAL | SYNTHETIC_OR_MOCK | 3 | strong | BLOCKED_OR_DEFERRED |
| SHE01 | Four-strategy Security Hypothesis Generation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 10 | strong | PARTIALLY_IMPLEMENTED |
| SHE02 | Structured, versioned Hypothesis Records with provenance | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 13 | strong | PARTIALLY_IMPLEMENTED |
| SHE03 | Hypothesis validation and multi-factor prioritization with exploration | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 10 | strong | PARTIALLY_IMPLEMENTED |
| SHE04 | Hypothesis Graph, deduplication, relationships, and dependencies | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 13 | strong | PARTIALLY_IMPLEMENTED |
| SHE05 | Separate operational lifecycle and security conclusion | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 12 | strong | PARTIALLY_IMPLEMENTED |
| SHE06 | Test Strategy Planning and baseline-first, information-gain-oriented a | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 15 | strong | PARTIALLY_IMPLEMENTED |
| SHE07 | Evidence-based revision, reopening, splitting, merging, and lineage | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 15 | strong | PARTIALLY_IMPLEMENTED |
| SHE08 | Cross-feature/composite hypotheses and independently verified composit | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| SHE08.01 | Composite hypotheses retain parent and child claim scopes. | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| SHE08.02 | Aggregate chain conclusion semantics remain explicitly deferred under  | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 8 | strong | PARTIALLY_IMPLEMENTED |
| SHE09 | Learning integration with D12 safeguards and external policy enforceme | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 11 | strong | PARTIALLY_IMPLEMENTED |
| STF01 | One Engagement at a Time; Go Deep, Not Wide | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| STF02 | AWAITING_RESEARCHER State | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| STF03 | Researcher-Directed Continuation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| TF01 | Strict Target Focus | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| TF02 | Pause, Human Direction, and Engagement Switching | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |
| UI01 | Engagement and Investigation Visibility | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 33 | strong | PARTIALLY_IMPLEMENTED |
| UI02 | Approval Center | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 27 | strong | PARTIALLY_IMPLEMENTED |
| UI03 | Researcher Command Intake | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 31 | strong | PARTIALLY_IMPLEMENTED |
| UI04 | Researcher Intervention | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 31 | strong | PARTIALLY_IMPLEMENTED |
| UI05 | Decision Explainability | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 27 | strong | PARTIALLY_IMPLEMENTED |
| UI06 | Session Continuity | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 27 | strong | PARTIALLY_IMPLEMENTED |
| VE01 | Independent Verification Responsibility | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 5 | strong | PARTIALLY_IMPLEMENTED |
| VE02 | Reproducibility Validation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 4 | strong | PARTIALLY_IMPLEMENTED |
| VE03 | Impact Validation | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| VE04 | Alternative Explanation Analysis | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| VE05 | Vulnerability Chain Verification | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 3 | strong | PARTIALLY_IMPLEMENTED |
| VE06 | Verification Outcome Classification | PARTIAL | LOCAL_REAL_IMPLEMENTATION | 2 | strong | PARTIALLY_IMPLEMENTED |


## Phase 10 component inventory

> Source: `docs/architecture/phase10-component-inventory.md`

# Phase 10 Component Inventory

Generated by `scripts/phase10_audit.py`. `Wired` is a weak signal
(the module name appears in `factory.py`); reachability of a real
entry point is recorded per requirement in the ledger.

- Modules: **165**
- Source lines: **105898**

| Module | Lines | Classes | Functions | Wired | Test files |
|---|---|---|---|---|---|
| __init__.py | 3 | 0 | 0 | no | 20 |
| __main__.py | 3 | 0 | 0 | no | 126 |
| _sandbox_worker.py | 146 | 0 | 8 | no | 0 |
| access_control.py | 91 | 3 | 0 | yes | 8 |
| access_verifiers.py | 1809 | 0 | 49 | no | 0 |
| adapters.py | 1441 | 15 | 9 | yes | 11 |
| adaptive.py | 295 | 1 | 0 | yes | 10 |
| agent_control.py | 293 | 4 | 0 | no | 2 |
| agent_ecosystem.py | 292 | 3 | 1 | no | 1 |
| agent_models.py | 331 | 3 | 0 | yes | 2 |
| agent_pages.py | 756 | 0 | 14 | no | 1 |
| agent_runtime.py | 252 | 3 | 0 | yes | 3 |
| agents.py | 107 | 3 | 0 | yes | 8 |
| anomaly.py | 229 | 0 | 5 | no | 1 |
| app_pages.py | 3197 | 1 | 12 | no | 4 |
| approval_center.py | 71 | 1 | 0 | yes | 1 |
| architecture_registry.py | 2559 | 0 | 17 | no | 1 |
| assessment_phases.py | 309 | 1 | 5 | no | 35 |
| auth_mock.py | 943 | 1 | 5 | yes | 4 |
| authority.py | 134 | 3 | 1 | yes | 44 |
| broker_client.py | 228 | 3 | 3 | no | 2 |
| broker_process.py | 265 | 0 | 6 | no | 2 |
| browser.py | 131 | 2 | 0 | yes | 27 |
| campaign.py | 1140 | 2 | 3 | yes | 15 |
| campaign_loop.py | 403 | 1 | 2 | yes | 4 |
| cancellation.py | 30 | 1 | 2 | no | 7 |
| capabilities.py | 38 | 0 | 2 | yes | 22 |
| capability_matrix.py | 280 | 3 | 0 | yes | 4 |
| case_board.py | 780 | 1 | 3 | no | 1 |
| checkpoint.py | 877 | 3 | 0 | no | 8 |
| claim_integrity.py | 2499 | 1 | 23 | yes | 35 |
| class_coverage.py | 252 | 1 | 1 | yes | 10 |
| class_mock.py | 477 | 2 | 1 | yes | 13 |
| class_readiness.py | 550 | 3 | 1 | yes | 13 |
| class_verifiers.py | 1006 | 1 | 29 | no | 6 |
| cli.py | 5289 | 0 | 78 | yes | 56 |
| cloud_observation.py | 205 | 2 | 3 | yes | 1 |
| console.py | 178 | 1 | 0 | yes | 13 |
| content_decode.py | 232 | 2 | 7 | no | 2 |
| coverage.py | 1018 | 2 | 2 | yes | 62 |
| coverage_evidence.py | 410 | 1 | 1 | yes | 7 |
| crawler.py | 195 | 2 | 2 | yes | 3 |
| critic_evidence.py | 238 | 0 | 2 | yes | 1 |
| cvss.py | 168 | 1 | 4 | no | 3 |
| dashboard.py | 1158 | 1 | 2 | yes | 24 |
| demo_fixture.py | 216 | 0 | 5 | no | 1 |
| discovery.py | 99 | 2 | 0 | yes | 17 |
| dispatch.py | 63 | 1 | 4 | yes | 25 |
| dom_xss_verification.py | 242 | 2 | 5 | no | 2 |
| domain.py | 634 | 12 | 11 | yes | 128 |
| effect_authorisation.py | 674 | 7 | 2 | no | 2 |
| effect_execution.py | 329 | 2 | 2 | no | 1 |
| egress.py | 230 | 3 | 1 | yes | 29 |
| engagement_console.py | 294 | 2 | 0 | yes | 2 |
| entities.py | 275 | 28 | 0 | yes | 64 |
| environment_discovery.py | 466 | 8 | 6 | yes | 2 |
| events.py | 161 | 2 | 0 | yes | 42 |
| evidence_backup.py | 221 | 1 | 1 | yes | 2 |
| evidence_crypto.py | 197 | 3 | 0 | yes | 2 |
| evidence_hypothesis.py | 604 | 1 | 0 | yes | 3 |
| evidence_lifecycle.py | 154 | 1 | 0 | yes | 3 |
| evidence_manifest.py | 42 | 1 | 0 | yes | 2 |
| evidence_viewer.py | 139 | 1 | 1 | yes | 1 |
| execution.py | 1628 | 13 | 10 | yes | 75 |
| factory.py | 674 | 0 | 1 | yes | 100 |
| feature_review.py | 735 | 1 | 1 | yes | 5 |
| graphql_protocol.py | 537 | 5 | 9 | no | 2 |
| handoff.py | 246 | 1 | 2 | yes | 11 |
| health.py | 87 | 1 | 0 | yes | 13 |
| hunting.py | 2425 | 2 | 6 | yes | 44 |
| hypothesis_evolution.py | 606 | 1 | 0 | yes | 2 |
| identity.py | 146 | 4 | 0 | yes | 38 |
| injection_verification.py | 298 | 2 | 7 | no | 1 |
| intervention.py | 207 | 1 | 0 | yes | 2 |
| investigation_board.py | 1314 | 0 | 0 | no | 0 |
| investigation_graph.py | 651 | 3 | 2 | no | 1 |
| investigation_loop.py | 92 | 1 | 0 | no | 1 |
| investigation_planner.py | 183 | 3 | 0 | no | 1 |
| lead_intelligence.py | 354 | 2 | 0 | yes | 1 |
| learning.py | 683 | 4 | 0 | yes | 9 |
| live_class_attempt.py | 887 | 3 | 3 | no | 3 |
| live_client.py | 264 | 0 | 3 | no | 1 |
| live_engine.py | 561 | 3 | 1 | no | 3 |
| live_recon.py | 2431 | 3 | 9 | no | 7 |
| live_recovery.py | 198 | 2 | 0 | no | 1 |
| live_request.py | 247 | 0 | 5 | no | 5 |
| live_resolver.py | 710 | 3 | 7 | yes | 10 |
| live_runtime.py | 371 | 3 | 4 | no | 5 |
| live_sender.py | 457 | 3 | 5 | no | 10 |
| live_stack.py | 390 | 3 | 5 | no | 9 |
| live_transport.py | 1970 | 15 | 30 | no | 19 |
| mailbox.py | 560 | 7 | 5 | yes | 7 |
| mcp_client.py | 334 | 5 | 0 | yes | 3 |
| methodology_research.py | 482 | 3 | 0 | no | 2 |
| mock_targets.py | 389 | 5 | 2 | yes | 3 |
| model_catalogue.py | 446 | 4 | 2 | no | 2 |
| oast.py | 572 | 3 | 5 | no | 4 |
| opencode_bridge.py | 483 | 5 | 2 | yes | 2 |
| orchestrator.py | 2501 | 2 | 1 | yes | 38 |
| origin_policy.py | 109 | 0 | 5 | no | 3 |
| parameter_intel.py | 238 | 0 | 7 | no | 1 |
| playbook_steps.py | 306 | 0 | 5 | no | 2 |
| playbooks.py | 1559 | 1 | 9 | yes | 21 |
| policy.py | 371 | 2 | 1 | yes | 56 |
| policy_enforcement.py | 252 | 3 | 1 | no | 2 |
| prioritization.py | 67 | 1 | 0 | no | 2 |
| program_discovery.py | 488 | 2 | 8 | no | 1 |
| program_policy.py | 787 | 6 | 4 | no | 15 |
| provenance.py | 540 | 3 | 3 | yes | 29 |
| provider_readiness.py | 253 | 8 | 1 | yes | 5 |
| providers.py | 234 | 5 | 0 | yes | 6 |
| readiness.py | 54 | 1 | 0 | yes | 25 |
| reasoning_contract.py | 334 | 5 | 3 | yes | 3 |
| recon.py | 219 | 2 | 0 | yes | 73 |
| recon_planner.py | 208 | 3 | 2 | yes | 1 |
| recovery.py | 43 | 2 | 0 | no | 9 |
| report_library.py | 151 | 1 | 0 | yes | 2 |
| report_profiles.py | 58 | 1 | 2 | no | 1 |
| report_render.py | 100 | 0 | 2 | no | 1 |
| reporting.py | 705 | 1 | 1 | yes | 17 |
| research_agents.py | 134 | 2 | 0 | yes | 0 |
| research_governance.py | 587 | 10 | 1 | no | 2 |
| research_schema.py | 1750 | 0 | 0 | no | 0 |
| research_store.py | 7815 | 1 | 5 | no | 9 |
| research_synthesis.py | 289 | 2 | 0 | yes | 0 |
| research_workflow.py | 425 | 1 | 2 | yes | 2 |
| researcher_handoff.py | 579 | 1 | 0 | yes | 3 |
| researcher_session.py | 208 | 1 | 0 | yes | 6 |
| rest_graphql_mock.py | 879 | 4 | 3 | yes | 3 |
| review_agent.py | 65 | 1 | 0 | yes | 1 |
| review_panel.py | 618 | 9 | 2 | no | 2 |
| risk.py | 186 | 1 | 6 | no | 155 |
| runtime_commands.py | 280 | 3 | 0 | no | 3 |
| sandbox.py | 218 | 3 | 3 | yes | 4 |
| scheduler.py | 148 | 3 | 0 | yes | 6 |
| scheduler_service.py | 283 | 2 | 0 | yes | 0 |
| scope_candidates.py | 1682 | 6 | 31 | no | 1 |
| semantic.py | 96 | 1 | 0 | yes | 14 |
| sensitive_data.py | 414 | 1 | 5 | yes | 4 |
| session_profile.py | 177 | 0 | 4 | no | 1 |
| skill_assessment.py | 291 | 5 | 2 | no | 1 |
| sourced_playbooks.py | 3400 | 2 | 3 | yes | 7 |
| specialists.py | 574 | 2 | 1 | yes | 1 |
| sql_verification.py | 222 | 2 | 4 | no | 1 |
| stateful_mock.py | 1591 | 1 | 6 | yes | 2 |
| store.py | 1827 | 2 | 2 | yes | 138 |
| structured_provider.py | 111 | 2 | 0 | yes | 2 |
| surface_import.py | 2008 | 3 | 47 | no | 1 |
| synthetic_data.py | 71 | 1 | 0 | yes | 1 |
| task_orchestrator.py | 131 | 2 | 0 | yes | 2 |
| taxonomy.py | 505 | 1 | 1 | yes | 21 |
| taxonomy_intelligence.py | 554 | 2 | 1 | no | 1 |
| technique_discovery.py | 513 | 3 | 10 | no | 3 |
| technique_feedback.py | 850 | 5 | 8 | no | 2 |
| technique_hypotheses.py | 730 | 4 | 14 | no | 8 |
| technique_knowledge.py | 505 | 2 | 7 | yes | 9 |
| test_accounts.py | 496 | 3 | 5 | yes | 4 |
| tiered_analysis.py | 67 | 1 | 0 | yes | 1 |
| token_optimizer.py | 76 | 2 | 0 | yes | 1 |
| tool_authority.py | 584 | 6 | 3 | yes | 3 |
| tool_catalog.py | 838 | 8 | 4 | yes | 6 |
| traffic_analysis.py | 195 | 1 | 2 | yes | 2 |
| verification.py | 882 | 3 | 0 | yes | 51 |
| verification_writer.py | 98 | 1 | 3 | no | 15 |
| web_ui.py | 3403 | 2 | 3 | no | 13 |

## Classification summary

| Class | Count |
|---|---|
| FULLY_IMPLEMENTED | 6 |
| PARTIALLY_IMPLEMENTED | 319 |
| IMPLEMENTED_BUT_INEFFECTIVE | 0 |
| IMPLEMENTED_BUT_UNTESTED | 14 |
| MISSING | 1 |
| BLOCKED_OR_DEFERRED | 13 |

Denominator: 355 registry entries. 15 have no test reference; 15 have weak/self-referential evidence.
