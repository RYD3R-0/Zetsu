# Architecture Compliance Audit

## Audit basis and method

- Sources: `docs/architecture/v0.7_architecture.md`,
  `docs/architecture/v0.8_architecture_addendum.md`, and the approved
  implementation ADRs in `docs/development/technology-decisions.md`.
- Baseline reconstruction: decision headings and table-only decisions were
  extracted directly from the architecture documents. The resulting baseline
  contains **254 approved decision IDs**, plus **9 implementation ADRs** from
  `docs/development/technology-decisions.md` — **263 audited decisions**.
- For each ID, the audit inspected source modules, persistence schema, CLI
  wiring, and tests. Functional implementation, integration, and test evidence
  were assessed separately.
- No live HTTP, Browser, socket, or external target activity was used.
- This audit does not begin the formal Full Mock Integration & Testing phase.

## Status summary

| Status | Count |
|---|---:|
| IMPLEMENTED | 9 |
| PARTIALLY_IMPLEMENTED | 251 |
| NOT_IMPLEMENTED | 0 |
| BLOCKED | 0 |
| DEFERRED | 1 |
| BLOCKED_BY_ENVIRONMENT | 2 |
| REQUIRES_RESEARCHER_APPROVAL | 0 (tracked in open-design docs, not as decision status) |

At architecture-requirement granularity, only **D01** is fully satisfied
(Web-focused project scope); the other eight fully implemented decisions are
implementation ADRs. Every higher-level architecture requirement has at least
one functional, integration, or behavioral-test gap. This does **not** mean the
system is empty: 251 decisions have working partial implementations, including
the complete deterministic mock research pipeline, local process-boundary
execution, egress brokering, encrypted Evidence, bounded crawling, and the local
model/report-library adapters.

**Blocked/deferred note:** `D06` (external black-box/source-assisted
intelligence) is `BLOCKED_BY_ENVIRONMENT` because Mock-Only prohibits external
sources; the external-research adapter now refuses explicitly instead of
returning a fabricated success. `RA21` (shared tool/MCP availability) is
`PARTIALLY_IMPLEMENTED`: a shared catalog with central per-Engagement
authorization, audited local executable tools, and a structurally disabled
external MCP tool exists.
Live execution and kernel-level network isolation remain blocked cross-cutting
capabilities. `RWA09` (detailed Report Writing design) is `DEFERRED` by the
approved architecture.

## Dimension findings

1. **Functional implementation:** broad. Engagement, mock Recon, planning,
   bounded crawling, traffic/WebSocket/SSE capture, hypotheses, execution
   controls, egress brokering, encrypted Evidence, principal access,
   verification records, learning, reporting drafts, local model adapters, and
   CLI inspection exist. Remaining functional gaps are live Browser/DNS,
   external intelligence, external model reasoning, kernel-level isolation, and
   full checkpoint restore.
2. **Integration:** `full-demo` executes Recon and every Feature stage
   (investigate, hypothesize, plan, attempt, execute, verify, review, critic,
   qualify, report, learn) as dependency-linked tasks; a finalize task depends on
   each Feature's terminal tasks. Task inputs are resolved from predecessor
   outputs; retry/repair automation remains minimal.
3. **Test evidence:** 260 tests pass, including 94 Full Mock Integration,
   adversarial, multi-process, and hardening tests. Coverage includes the mock pipeline, policy/scope,
   program headers, egress denial, encrypted Evidence, principal access,
   retention lifecycle, crawling, traffic parsing/templates, dependency and
   parallel task orchestration, Recon planning, discovery, synthetic data,
   tiered analysis, sandbox dispatch, scheduling windows, events, model
   telemetry/fallback, review provenance, report library, and CLI. Only the two
   environment-blocked decisions and the deferred design lack behavioral tests.
   Thirty-seven confirmed local defects were found and fixed, including Phase 0
   compatibility issues, Phase 0.1 Playbook/coverage/research authority gaps,
   Phase 1 stateful runtime/coverage/token-ordering defects, Phase 2
   GraphQL protocol/claim-mapping/sensitive-data compatibility defects, and
   Phase 3 factory assembly/handoff/campaign qualification defects;
   details are in `docs/testing/full-mock-integration-test-report.md`,
   `docs/testing/defect-registry.md`, and `docs/security/hardening-report.md`.

## Subsystem findings

### Engagement, onboarding, scope, and Recon

- Engagement lifecycle, activation, pause/resume, completion, and kill switch
  are implemented and tested.
- Program/ROE are local structured records; no external program-page parser.
- Scope supports exact-origin/path, wildcard subdomains, exclusions, and CIDR;
  real DNS resolution, redirects, and transport differential semantics remain
  absent.
- Recon uses deterministic fixtures with planning, budgets, freshness, SPA
  routes, discovery groups, bounded crawling, per-account sessions, traffic and
  stream capture, and deterministic template analysis. Live discovery and
  Browser Gateway mediation are not implemented.
- Asset Registry, Application Map, Leads, coverage, prioritization, and
  relationships are implemented for the mock fixture path.

### Hunting, Feature Investigation, and Hypothesis Engine

- Persistent investigations, feature models, four hypothesis modes, versioning,
  test plans, composite hypotheses, and deterministic Feature Review exist.
- Feature Review remains deterministic Evidence reconstruction, with an
  independent-review provenance event produced through the local model gateway.
- Hypothesis prioritization, exploration allocation, graph relationships,
  split/merge lineage, and full adaptive loop remain partial.
- Cross-feature composite Test Plans use multiple Evidence records but are not
  executed as full multi-feature test workflows.

### Execution, Policy, and security controls

- Policy Engine, snapshots, Gateway path, one-use capabilities, approvals,
  sessions, role capabilities, scheduler limits, stop checks, write-ahead
  operations, Evidence capture, and recovery marking exist.
- Direct runtime invocation now fails without an authority dispatch grant; the
  guard is application-level, not an OS boundary.
- Approval identity supports HMAC-signed local approver tokens with role and
  Engagement binding; external SSO/mailbox identity is absent.
- Idempotency, pre-dispatch cancellation, time-window rate limiting, serialized
  scheduling, and metadata-only checkpoint restore exist; full in-flight
  cancellation and state restoration do not.
- A separate local Egress Broker re-checks scope and local mock destination and
  records permits/denials; kernel-level egress isolation remains unavailable.

### Evidence

- Raw mock Evidence is local, hashed, AES-256-GCM encrypted at rest, key-managed,
  principal-gated, access-audited, lifecycle-tracked, path-checked, and
  permission-checked.
- Key rotation, backup, a dedicated viewer UI, and an independent tamper anchor
  remain absent.
- Sensitive-data analysis is pattern observation producing redacted Leads, not
  a full flow/correlation engine.

### Verification, Critic, and reporting

- Deterministic verification, chain verification, Critic records, readiness
  checks, draft reports, report lifecycle history, and outcome categorization
  exist.
- Verification/Critic remain deterministic decisions with independent-review
  provenance from the local model adapter; they are not external Agents.
- Report writing uses a local Report Intelligence Library for reference research
  and cannot submit reports.

### Orchestrator, learning, and data

- Serial mock orchestration, dependency-aware and bounded-parallel task
  execution, durable event dispatch, coverage, relationship graph, search,
  four-layer knowledge, versioning/rollback, contradictions, and outcome pattern
  counts exist.
- `full-demo` runs through the task/event control plane; internal per-Feature
  stages remain a single handler.
- Full graph querying and calibrated scheduling remain partial.

### Reliability, agents, models, and interface

- Persistent state, append-only operation events, recovery marking, checkpoints,
  registry, task dependencies, synthetic test accounts, local model adapters,
  signed approver identity, and static HTML/CLI dashboard exist.
- Full checkpoint restoration, live dashboard/UI, external providers, and
  external identity remain absent.

## Highest-priority remaining work

1. Provide kernel-level network isolation and mandatory execution under a
   distinct unprivileged OS identity that resists arbitrary same-UID code.
2. Add automated task retry/repair and integrate external model providers without
   weakening deterministic checks.
3. Implement real Browser/DNS/redirect handling, or explicitly re-scope those
   live portions with researcher approval.
4. Complete in-flight cancellation and full checkpoint state restoration.
5. Add Evidence key rotation, backup, retention execution, and a dedicated
   protected viewer.
6. Add the live researcher dashboard/approval center and external identity/SSO.
7. Add remaining behavioral tests for integration contracts and environment-
   blocked paths when those environments exist.

## Readiness conclusion

The system is **not ready for a Production Transition** and remains Mock-Only.
It is substantially closer to formal Full Mock Integration & Testing: all
non-blocked decision IDs now have working local implementations, and the mock
research loop, security controls, crawling/analysis, orchestration, model
adapters, and Evidence protections are tested. Remaining blockers are external
or OS-level capabilities (kernel egress isolation, live DNS/Browser, external
providers/intelligence, full restore/UI) rather than missing mock-local logic.

## Phase 5 resolution update

This audit's prior critical finding — GraphQL mutation execution through a
`READ_ONLY`/`GRAPHQL_QUERY` classification — was fixed in Phase 5. Operation
semantics are now parsed from the GraphQL document and shared by policy, claim,
campaign, broker, and runtime. The original exploit returns `DENY` and the
synthetic role remains `USER`.

The Phase 5 canonical registry supersedes this audit's count-only view for
future tracking: `docs/architecture/architecture-requirement-registry.json`
contains 349 atomic entries derived from the 254 base IDs, 14 ADRs, compound
decomposition, and prose-only subrequirements. The audit's remaining findings
(live Recon/Browser, mailbox/IMAP, external providers/MCP, broad class runtimes,
mid-effect cancellation, continuous scheduling, and human semantic review) are
still open and are listed in `docs/architecture/phase5-implementation-report.md`.
