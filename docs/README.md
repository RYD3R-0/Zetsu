# Documentation index

Eighty-six documents accumulated across the build. This index says what each is *for*, so
nothing has to be read in order and nothing gets opened twice.

**Read these first**

| Document | Why |
|---|---|
| [`../README.md`](../README.md) | What Zetsu is, what it does, and its honest status |
| [`architecture/v0.7_architecture.md`](architecture/v0.7_architecture.md) | The original architecture — authoritative |
| [`architecture/v0.8_architecture_addendum.md`](architecture/v0.8_architecture_addendum.md) | Cumulative addendum — authoritative |
| [`architecture/architecture-requirement-registry.json`](architecture/architecture-requirement-registry.json) | Generated status of all 353 requirements |
| [`current-capabilities.md`](current-capabilities.md) | What works today, in plain terms |

---

## Authoritative architecture

These define the system and change only by an approved decision.

| Document | Contents |
|---|---|
| [`architecture/v0.7_architecture.md`](architecture/v0.7_architecture.md) | Core architecture, invariants, state separation |
| [`architecture/v0.8_architecture_addendum.md`](architecture/v0.8_architecture_addendum.md) | Additions; cumulative with v0.7 |
| [`architecture/build-target-and-completion-criteria.md`](architecture/build-target-and-completion-criteria.md) | What "done" means |
| [`architecture/adr/`](architecture/adr/) | Five approved architecture decision records |
| [`architecture/decisions/`](architecture/decisions/) | Deferred decision reviews |
| [`architecture/open-design-decisions.md`](architecture/open-design-decisions.md) | Decisions still open, with the trade-offs |

---

## Subsystem design

| Document | Subsystem |
|---|---|
| [`architecture/browser-capability.md`](architecture/browser-capability.md) | MCP browser adapter, DOM XSS, client-rendered discovery |
| [`architecture/adapter-architecture.md`](architecture/adapter-architecture.md) | The adapter contract, modes and default selection |
| [`architecture/agent-control-centre.md`](architecture/agent-control-centre.md) | Specialists, task states, researcher controls |
| [`architecture/live-capability-design-and-review.md`](architecture/live-capability-design-and-review.md) | **What activating live execution requires** |
| [`architecture/live-engine-design.md`](architecture/live-engine-design.md) | The methodology-driven read-only live engine: phases, budgets, gates, telemetry |
| [`architecture/execution-authority-design-proposal.md`](architecture/execution-authority-design-proposal.md) | Permits, broker, refusal semantics |
| [`architecture/execution-authority-proposal-review.md`](architecture/execution-authority-proposal-review.md) | Review of that proposal |
| [`architecture/integration-surfaces.md`](architecture/integration-surfaces.md) | Where subsystems meet |

---

## Status and audits

Read these as evidence, not as promises. Where a document's claim has been superseded, the
registry is the tiebreaker.

| Document | Contents |
|---|---|
| [`architecture/architecture-compliance-audit.md`](architecture/architecture-compliance-audit.md) | Requirement-by-requirement audit |
| [`architecture/architecture-traceability.md`](architecture/architecture-traceability.md) | Requirement → implementation trace |
| [`architecture/doc-code-coherency-audit.md`](architecture/doc-code-coherency-audit.md) | Where docs and code disagreed |
| [`architecture/feature-implementation-matrix.md`](architecture/feature-implementation-matrix.md) | Feature × status matrix |
| [`architecture/implementation-overview.md`](architecture/implementation-overview.md) | Orientation to the codebase |
| [`architecture/integration-gaps.md`](architecture/integration-gaps.md) | Known gaps between subsystems |
| [`architecture/missing-features.md`](architecture/missing-features.md) | What is not built |
| [`implementation-status.md`](implementation-status.md) | Current status summary |
| [`architecture/final-mock-only-acceptance-report.md`](architecture/final-mock-only-acceptance-report.md) | Acceptance within the mock-only scope |

---

## Phase records (historical)

The `phase*` documents are the build log: what each phase set out to do, what was learned,
and what was left. They are kept because the reasoning is often more useful than the
outcome — several record defects that a passing test did not catch.

- `phase5` through `phase21` — implementation phases
- `phase10-*`, `phase21-*` — architecture audits at those points
- [`architecture/night-session-lifecycle-integrity.md`](architecture/night-session-lifecycle-integrity.md) — a single long session's findings
- [`architecture/architecture-completion-roadmap.md`](architecture/architecture-completion-roadmap.md), [`architecture/full-implementation-roadmap.md`](architecture/full-implementation-roadmap.md) — planned sequences

---

## Operations

| Document | Contents |
|---|---|
| [`operations/`](operations/) | Running, recovering, and shutting down Zetsu |
| [`operations/release-checklist.md`](operations/release-checklist.md) | Release gate and operator runbook: scope, sessions, approvals, stop, export |

## Security

| Document | Contents |
|---|---|
| [`security/`](security/) | Threat model, evidence handling, credential rules, redaction |

## Testing

| Document | Contents |
|---|---|
| [`testing/`](testing/) | Test strategy, revert-testing discipline, fixture rules |

## Development

| Document | Contents |
|---|---|
| [`development/`](development/) | Conventions, module layout, how to add a verifier |

## Reports

| Document | Contents |
|---|---|
| [`reports/`](reports/) | Dated session reports, including the defects each found |

---

## Conventions

**The registry is generated.** `docs/architecture/architecture-requirement-registry.json`
is produced by `scripts/architecture_registry.py`; edit the generator, not the file.

**Status words mean specific things.** `COMPLETE` is implementation completeness, not
operational availability. `ACTIVE` is availability, not verification. A capability that is
implemented and intentionally inactive is `INACTIVE_BY_APPROVED_DESIGN`, never a mock.

**Dates are in filenames** where a document is a point-in-time record, because a report
that cannot be dated cannot be audited.
