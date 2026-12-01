# Architecture Completion Roadmap

Baseline: audit commit `ed278e8` (254 architecture decisions + 9 ADRs).
This roadmap is dependency-ordered; it does not change approved requirements.

## Work packages

### WP-01 — Structured event contracts and orchestration events
- **Dependencies:** none.
- **Scope:** typed system events, aggregate references, publication/list APIs,
  orchestrator stage events.
- **Acceptance:** events persist per Engagement; ordering/provenance available;
  CLI/tests can inspect them.
- **Tests:** event publication/retrieval and full-pipeline stage events.

### WP-02 — Executing Agent Runtime
- **Dependencies:** WP-01, existing hypothesis/verification/reporting services.
- **Scope:** role-capability-checked task runner, deterministic handlers for
  hypothesis generation, verification, reporting, and recon handoff; task
  lifecycle transitions and context isolation.
- **Acceptance:** ready dependent tasks execute in order; blocked/failed tasks
  are recorded; handlers can use existing engines.
- **Tests:** dependency execution, role denial, task failure, context isolation.

### WP-03 — Mock Browser session and traffic capture
- **Dependencies:** Recon fixtures, Evidence store.
- **Scope:** deterministic browser sessions, page visits, request/response
  events, initiator context, failed/blocked event records; no sockets or real
  browser.
- **Acceptance:** synthetic application session produces traffic events and Raw
  Evidence; no network API is called.
- **Tests:** session capture, event ordering, Evidence linkage, no network.

### WP-04 — Cancellation, idempotency, checkpoint restore semantics
- **Dependencies:** operation lifecycle.
- **Scope:** pre-dispatch cancellation, idempotency key lookup, explicit
  no-replay checkpoint restore validation.
- **Acceptance:** cancelled/idempotent operations do not duplicate effects;
  checkpoint restore remains metadata-only until explicit continuation.
- **Tests:** cancellation, duplicate key, restore refusal/replay guard.

### WP-05 — Local semantic retrieval
- **Dependencies:** knowledge store.
- **Scope:** deterministic TF-IDF/cosine retrieval over Engagement-scoped and
  global knowledge, preserving provenance and target isolation.
- **Acceptance:** ranked results, no cross-Engagement leakage.
- **Tests:** ranking and isolation.

### WP-06 — Scope grammar expansion (wildcards/exclusions)
- **Dependencies:** EA03/EA05.
- **Scope:** researcher-approved semantics needed for wildcard, exclusions,
  path/port rules. This is an open design boundary; do not guess silently.
- **Status:** requires researcher approval before implementation.

### WP-07 — OS isolation, Egress Broker, live runtime
- **Dependencies:** WP-06 and explicit production authorization.
- **Scope:** deny-by-default process/network isolation, broker/authority boundary,
  live runtimes.
- **Status:** BLOCKED for mock-only phase.

### WP-08 — Evidence encryption/key management
- **Dependencies:** researcher approval for key lifecycle.
- **Scope:** authenticated encryption, protected viewer, key rotation, retention.
- **Status:** requires approval; no insecure substitute will be claimed.

### WP-09 — Model provider integration and full Agent orchestration
- **Dependencies:** WP-02, provider contract approval.
- **Scope:** provider adapters, model-selection policies, token/cost telemetry,
  fallback, context isolation.
- **Status:** local deterministic registry exists; external calls blocked.

### WP-10 — Report Intelligence Library and reference research
- **Dependencies:** approved detailed design.
- **Scope:** local library schema, reference ingestion, retrieval, quality
  scoring, writing workflows.
- **Status:** deferred by approved architecture; local draft writer exists.

## Critical path

1. WP-01 → WP-02 → WP-09.
2. WP-03 → Recon/Hunting integration → WP-07.
3. WP-04/WP-05 are independent foundations.
4. WP-06/WP-08/WP-10 require explicit decisions before implementation.

## Completed in this implementation pass

- WP-01, WP-02, WP-03, WP-05 implemented locally.
- WP-03 is integrated into Deep Recon for in-scope fixture applications.
- WP-04 expanded with time-windowed limits, serialized scheduler runs, and
  mock WebSocket/SSE capture; checkpoint restore remains metadata-only.
- WP-08 partially implemented: AES-256-GCM Evidence encryption and local key
  management; rotation/retention/protected viewer remain.
- WP-09 partially implemented: provider contract, local deterministic adapter,
  fallback, token/cost telemetry, and independent-review provenance; external
  providers remain disabled.
- WP-10 partially implemented: local Report Intelligence Library and reference
  research in drafts; public-report ingestion remains.
- Execution Authority now requires a dispatch grant and offers a local process
  boundary; kernel network-namespace isolation is unavailable in this
  environment and is reported as such.
- Approved Program ROE required headers are enforced by the policy engine.
- Recon analysis now parses captured mock traffic deterministically and
  catalogs normalized endpoint templates while retaining original records.
- Final Mock-Only acceptance completed: event receipts, task-output/attempt and
  rate-event restoration, post-checkpoint progress protection, retry
  classification hardening, and Final Acceptance Report
  (`docs/architecture/final-mock-only-acceptance-report.md`).
- Fix & Harden Iteration 4 added consistent snapshot checkpoints, durable task
  retry/repair, a persistent supervised broker, and tested x86_64 seccomp
  restrictions with fail-closed behavior. Remaining: AArch64 seccomp, distinct
  UID/kernel isolation, event receipts, and result/rate-event restoration.
- Fix & Harden Iteration 2 made broker authorization mandatory for every
  ExecutionEngine dispatch, added spawned-process lease/task tests, moved
  `full-demo` onto the task/event control plane, and implemented transactional
  live checkpoint restoration of safe state. Remaining: per-stage task
  granularity, kernel isolation, and full event/dependency restoration.
- Full Mock Integration & Testing pass completed: 19 scenario/adversarial tests
  added; two high-severity local defects found and fixed (egress permit intent
  binding, concurrent event dispatch duplication).
- Mandatory local Egress Broker implemented with single-use permits and audit.
- Dependency-aware and bounded-parallel task orchestration implemented.
- Bounded mock crawler, Recon planner, discovery/resolution intelligence,
  synthetic form plans, and tiered analysis implemented.
- Signed local approver identity; synthetic test-account lifecycle.
- Methodology/blind-spot agents, methodology feedback, and context budgeting.
- Evidence retention lifecycle metadata.
- WP-06 scope grammar: wildcard subdomains, exclusions, and CIDR implemented
  with exclusion-first evaluation and snapshot persistence; DNS/redirect
  resolution remains unimplemented because it requires live resolution.
- WP-07 OS isolation remains blocked for kernel network namespaces in this
  environment; a local process boundary, resource limits, scrubbed environment,
  and origin/method allowlists are implemented.
- WP-08 evidence encryption/key management and principal-gated reads
  implemented; rotation/retention and a dedicated viewer UI remain.
- WP-09 provider contract, local adapter, fallback, telemetry, and review
  provenance implemented; external providers remain disabled.
- WP-10 local Report Intelligence Library implemented; public-report ingestion
  remains.
