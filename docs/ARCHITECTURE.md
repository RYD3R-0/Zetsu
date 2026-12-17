# Zetsu Architecture

This is the single architecture document for Zetsu. It describes the
implemented system, how its engines fit together, the authority and safety
model, the data and evidence architecture, the console, the policy-gated live
engine, and the validation/operations gates.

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
   suite. Scanners, shell tools, exploit automation, OAST callbacks and active
   browser DAST remain outside this boundary.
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
`live_runtime.py`, `live_recovery.py` and `broker_client.py`/`broker_process.py`
provide the socket sender, strict resolver, permit issuance, runtime adapter,
recovery sequence and the isolated broker boundary. `zetsu live request` is the
operator command for one explicit live request; read-only class sweeps remain on
`zetsu live hunt`.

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
Zetsu classes (9 contain live classes); nine are shown as unmapped with a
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
using one coherent monospace/teal design system; `agent_pages.py` and
`case_board.py`/`investigation_board.py` render agent and graph views;
`live_client.py` provides the small script for the SSE-based live bar (CSP
nonce, no `unsafe-inline` script).

Routes include `/overview`, `/phases`, `/engagements`,
`/investigation-map`, `/investigations`, `/features`, `/feature`,
`/hypotheses`, `/hypothesis`, `/findings`, `/finding`, `/evidence`,
`/reports`, `/report`, `/coverage`, `/governance`, `/agents`, `/operations`,
`/settings`, `/audit`, `/login`, `/logout`, and APIs `/api/state`,
`/api/events` (SSE), `/api/graph`, `/api/findings` (authenticated,
engagement-scoped finding metadata with `risk`/`class` filters; unknown risk
returns 400; no Evidence content). `/report?report_id=...&download=markdown`
returns the stored report body as raw Markdown attachment for an authenticated
Engagement member; open downloaded Markdown in a renderer with raw HTML
disabled.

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

### 4.6 Boundaries and non-goals

No external scanners, shell/terminal tool execution, exploit re-execution
against targets, active browser DAST, OOB callbacks, LLM agent tool loops,
provider keys, runtime toolchain installation or external notification webhooks
are enabled. Live execution is policy-gated and enabled in source after the
reviewed safety design; a live request still requires explicit scope, reviewed
program policy, allowlist, activation token and (for writes) exact researcher
approval.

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

`tests/` contains over 2,400 unittest tests covering policy, scope, execution,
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
- `lab/precision_lab.py`: 33 seeded issues and 33 controls across all 22 live
  classes, with root links and a `/sitemap.xml` so bounded discovery reaches
  every endpoint. The seed BRW-07 reflects any query into a cacheable response
  (no probe-token coupling); controls exercise every class. The AZ-04 cases
  declare tenant-a/tenant-b for the two sessions; its dedicated control endpoint
  refuses the second tenant. INJ-01 reuses the unescaped HTML reflection
  endpoint, and INJ-04/06/08 have dedicated boolean-differential, command-output
  and parser-error fixtures.
- `tests/test_precision_matrix.py` runs the real live pipeline and asserts:
  zero false positives over confirmed findings, 33/33 recall (threshold ≥80%),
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
committed registry. Current counts: 353 entries — 20 complete, 332 partial,
1 missing; runtime split includes 209 local real implementations, 131
synthetic/mock, 12 disabled and 1 blocked.

---

## 7. Operations and release gate

### 7.1 Commands

```bash
./scripts/test.sh                                   # full test suite
PYTHONPATH=src python3 scripts/architecture_registry.py --check
PYTHONPATH=src python3 scripts/soak.py --cycles 3   # local-only mock soak
./scripts/release_check.sh --with-soak              # full gate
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
- Exploit automation, scanners, OOB callbacks, active browser DAST and external
  tools remain out of scope pending separate design and safety review.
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
| Execution / live | `execution.py`, `live_stack.py`, `live_transport.py`, `live_runtime.py`, `live_class_attempt.py`, `live_engine.py`, `live_resolver.py`, `live_sender.py`, `live_recovery.py`, `broker_client.py`, `broker_process.py`, `sandbox.py` |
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
critic/review panel; report readiness/drafts/rendering; 22 live read-only
classes; methodology live engine with phase dispositions, budgets, telemetry,
kill switch and resume; console pages (Overview, Phases, Case board, Findings,
Evidence, Reports, Coverage, Governance, Agents, Settings, Audit); risk triage
bands and researcher-assigned CVSS 3.1 triage; precision matrix (33/33, 0 FP),
parser fuzzing, soak harness and release gate.

**Open / gated by design or decision:**

- Automatic state-changing class probes, business-logic class automation,
  exploit automation, OOB callbacks and active browser DAST remain out of
  scope; state-changing testing is explicit per operation with researcher
  approval, recovery plan and Evidence.
- `AUTH-05` still requires a session-lifecycle/state flow outside the current
  read-only session contract. `AZ-04` runs with two labelled sessions, but its
  tenant labels remain researcher assertions rather than target-verified tenant
  identity.
- External adapters remain contracts/disabled pending safety review.
- Higher-impact confirmation on an authorized target needs fresh sessions and an
  observable API surface; the target passes so far produced informational
  header observations only.
- The original `v0.7_architecture.md` / `v0.8_architecture_addendum.md` remain
  the preserved requirement specifications; this document describes how the
  implemented system satisfies and extends them.
