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
| PARTIALLY_IMPLEMENTED | 210 |
| NOT_IMPLEMENTED | 43 |
| BLOCKED | 0 |
| DEFERRED | 1 |
| BLOCKED_BY_ENVIRONMENT | 0 |
| REQUIRES_RESEARCHER_APPROVAL | 0 (tracked in open-design docs, not as decision status) |

At architecture-requirement granularity, only **D01** is fully satisfied
(Web-focused project scope); the other eight fully implemented decisions are
implementation ADRs. Every higher-level architecture requirement has at least
one functional, integration, or behavioral-test gap. This does **not** mean the
system is empty: 210 decisions have working partial implementations, including
the complete deterministic mock research pipeline, local process-boundary
execution, encrypted Evidence, and the local model/report-library adapters.

**Blocked/deferred note:** no individual decision ID is marked `BLOCKED`,
because their mock/local portions can be partially implemented. Live execution,
OS-level egress isolation, and the separate Authority/Egress Broker are
cross-cutting capabilities that are `BLOCKED` for this phase. `RWA09` (detailed
Report Writing design) is `DEFERRED` by the approved architecture.

## Dimension findings

1. **Functional implementation:** broad but uneven. Engagement, mock Recon,
   hypotheses, execution controls, Evidence, verification records, learning,
   reporting drafts, and CLI inspection exist. Browser crawling, traffic
   capture, model reasoning, OS isolation, authenticated approval identity, and
   production-grade recovery do not.
2. **Integration:** the `full-demo` pipeline integrates onboarding → Recon →
   hunting → hypotheses → Test Plans → mock execution → Evidence → verification
   → critic → report → learning → `AWAITING_RESEARCHER`. Several components are
   not integrated into that path: Agent task queue execution, model reasoning,
   browser/traffic capture, checkpoint restore, and the live dashboard.
3. **Test evidence:** 96 tests pass, covering the mock pipeline, policy/scope,
   program-mandated headers, encrypted Evidence, principal access control,
   traffic parsing and endpoint templates, sandbox dispatch, scheduling windows,
   events, model telemetry/fallback, review provenance, report library, and CLI.
   Forty-four
   requirements still have no behavioral test evidence; many partial
   requirements have only indirect coverage.

## Subsystem findings

### Engagement, onboarding, scope, and Recon

- Engagement lifecycle, activation, pause/resume, completion, and kill switch
  are implemented and tested.
- Program/ROE are local structured records; no external program-page parser.
- Scope is exact-origin/path only. Wildcard, exclusions, IP/CIDR, DNS,
  redirects, and transport differential semantics are absent.
- Recon uses deterministic fixtures. Browser crawling, network capture,
  passive/active source orchestration, wordlists, historical freshness, and
  Browser Gateway mediation are not implemented.
- Asset Registry, Application Map, Leads, coverage, prioritization, and
  relationships are implemented for the mock fixture path.

### Hunting, Feature Investigation, and Hypothesis Engine

- Persistent investigations, feature models, four hypothesis modes, versioning,
  test plans, composite hypotheses, and deterministic Feature Review exist.
- There is no independent model-driven reviewer. Feature Review is deterministic
  Evidence reconstruction.
- Hypothesis prioritization, exploration allocation, graph relationships,
  split/merge lineage, and full adaptive loop remain partial.
- Cross-feature composite Test Plans use multiple Evidence records but are not
  executed as full multi-feature test workflows.

### Execution, Policy, and security controls

- Policy Engine, snapshots, Gateway path, one-use capabilities, approvals,
  sessions, role capabilities, scheduler limits, stop checks, write-ahead
  operations, Evidence capture, and recovery marking exist.
- Direct Python runtime invocation/injection remains possible. The Gateway is
  application-level, not an OS boundary.
- Approval identity is a local string, not authenticated.
- No in-flight cancellation, full concurrency isolation, time-window rate
  limiting, or checkpoint restore.
- No OS-level egress isolation or separate Execution Authority/Egress Broker.

### Evidence

- Raw mock Evidence is local, hashed, access-audited, path-checked, and
  permission-checked.
- It is plaintext; no encryption/key management, protected viewer, retention
  policy, export controls, or independent tamper anchor.
- Sensitive-data analysis is pattern observation producing redacted Leads, not
  a full flow/correlation engine.

### Verification, Critic, and reporting

- Deterministic verification, chain verification, Critic records, readiness
  checks, draft reports, report lifecycle history, and outcome categorization
  exist.
- Verification/Critic are not independent model Agents.
- Report writing has no public reference research or Report Intelligence
  Library and cannot submit reports.

### Orchestrator, learning, and data

- Serial mock orchestration, task dependency queue, coverage, relationship
  graph, search, four-layer knowledge, versioning/rollback, contradiction
  records, and outcome pattern counts exist.
- Task queue execution is not driven by real Agents; orchestration is a direct
  Python pipeline rather than the approved event-driven control plane.
- Semantic retrieval, full graph querying, and calibrated scheduling remain
  absent.

### Reliability, agents, models, and interface

- Persistent state, append-only operation events, recovery marking, checkpoints,
  registry, task dependencies, and static HTML/CLI dashboard exist.
- No checkpoint restoration, idempotency protocol, model calls, context
  isolation for real Agents, token/cost observability, or live dashboard/auth.

## Highest-priority remaining work

1. Resolve direct runtime invocation and policy-to-effect atomicity; design the
   isolated Authority/Egress boundary before any live runtime.
2. Implement independent model-driven Feature Review, Verification, and Critic
   without weakening deterministic checks.
3. Implement real Browser/traffic-capture and Recon workflow requirements, or
   explicitly re-scope them with researcher approval.
4. Complete approval identity, in-flight cancellation, rate windows,
   concurrency isolation, and checkpoint restore.
5. Add Evidence encryption/key management and protected access.
6. Connect the Agent task queue to orchestration and implement model-provider
   adapters with controlled fallback.
7. Complete report reference research and the Report Intelligence Library.
8. Expand behavioral tests for the 61 no-test requirements and for integration
   contracts.

## Readiness conclusion

The system is **not ready for formal Full Mock Integration & Testing** as the
complete approved architecture. It is ready for continued incremental mock
implementation and adversarial testing of implemented controls. The complete
mock research loop is operational, but the architecture remains materially
incomplete in Browser/Recon capture, independent reasoning, OS-level isolation,
model management, Evidence protection, and several reliability/interface
contracts.
