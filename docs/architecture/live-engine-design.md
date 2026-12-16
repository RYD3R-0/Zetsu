# Zetsu live engine — design and safety review

**Status:** implemented for the read-only live path; no state-changing or
external-tool capability.

## Purpose

The live engine turns Zetsu's existing read-only pieces into one
methodology-driven run. Before it existed, a live engagement was executed by a
CLI routine that called reconnaissance/planning and then a single flat class
sweep. The engine gives that flow an explicit structure: the 22-phase
methodology, per-phase dispositions, a bounded budget, phase-level telemetry and
resumable sweeps — while leaving every policy, permit, transport and evidence
boundary exactly where it was.

It is Zetsu's own implementation. The public Xalgorix and AgntX-Hunter projects
were used as structural references for the ideas that fit Zetsu (a canonical
phase registry, explicit phase obligations/dispositions, budgets, telemetry and
verification disposition). No code was copied from either project.

**Original methodology is untouched.** Zetsu's original methodology — the
WSTG-sourced playbook library (`playbooks.py`, `sourced_playbooks.py`,
`playbook_steps.py`) and the methodology research service
(`methodology_research.py`) — is not modified, renamed or replaced. The
22-phase overlay lives in `assessment_phases.py`, is additive, and defers to the
playbooks for how each class is tested; the dashboard labels it "Assessment
phases" and states that it does not replace the original methodology.

## What it is not

The engine adds **no** new request path and **no** external-effect capability:

- no external scanners or terminal/tool execution (nmap, nuclei, sqlmap, ffuf,
  etc.);
- no active browser DAST, exploit re-execution or OOB callbacks;
- no state-changing methods: only the existing GET/HEAD read-only transport is
  reachable, through the policy gateway, scope validation, single-use permit and
  `LiveTransport`;
- no live LLM tool loop and no provider keys;
- no bypass of `LIVE_TRANSPORT_ENABLED = False` in the committed tree.

Those remain blocked behind the separate safety review required by `AGENTS.md`.

## Integration with Zetsu's engines

`src/research_core/live_engine.py` — `MethodologyLiveEngine` — composes existing
services; it does not reimplement them:

```
CLI `zetsu live hunt` / caller
        │
        ▼
MethodologyLiveEngine
  ├── planning pass:  MockOrchestrator.run_mock_engagement
  │                     (LiveReconEngine → discovery → features → hypotheses;
  │                      live execution engine, no mock verdicts)
  ├── phase loop:     assessment_phases.PHASES (22 phases)
  │     └── each phase: MockOrchestrator.run_live_class_sweep(phases=(n,))
  │            └── LiveClassAttemptService
  │                  → ExecutionEngine → policy gateway → egress permit
  │                  → LiveTransport (GET/HEAD only) → Evidence
  │                  → deterministic verifier → finding
  │                  → critic + review panel → optional draft report
  └── events:         Store.publish_event → /api/events SSE → Dashboard
```

The orchestrator sweep gained a `phases` filter: candidates are restricted to
the live-class hypotheses whose taxonomy subclass maps to the requested phase(s).
Everything downstream of candidate selection is unchanged.

## Phase execution and dispositions

For every selected phase the engine records one explicit disposition:

| Status | Meaning |
|---|---|
| `COMPLETED` | The phase sweep ran (possibly selecting zero hypotheses because none were eligible); counts are recorded. |
| `SKIPPED` | No Zetsu subclass is mapped to the phase, no live-enabled class exists in it, draft reports were not requested, the budget is exhausted, or the kill switch stopped the run. |
| `DEFERRED` | Phase 21 (novel discovery) is researcher-directed and not automated. |
| `BLOCKED` / `FAILED` | The sweep refused or failed; the engine stops and reports the reason. |
| `STOPPED` | The global kill switch became active mid-run. |

Cross-cutting phases derive their status from what actually ran: phase 20
(exploit verification) is `COMPLETED` only when at least one sweep executed and
Zetsu verified findings inline through its deterministic verifier, critic and
review panel (otherwise `SKIPPED` with that reason); phase 22 (report) is
`COMPLETED` only when reports were actually drafted, because report drafting
runs inline after each verified finding.

## Budgets, pacing, kill switch and resume

- **Budget:** `max_hypotheses` caps the total hypotheses selected across all
  phases of one engine run; `max_per_feature` caps per-feature attempts. The
  orchestrator sweep enforces the grant itself (its selection loop stops at
  `max_hypotheses`), and the engine passes the remaining budget to each
  successive phase and skips later phases when it reaches zero. The result
  reports `used`, `remaining`, `exhausted` and a defensive `overrun` flag; if a
  sweep ever returned more selected hypotheses than granted (a contract
  violation), the engine flags `overrun`, zeroes the remaining budget and runs no
  further sweeps. A truncated run carries the top-level reason
  `BUDGET_EXHAUSTED`.
- **Rate limits and scope:** unchanged from the existing architecture — policy
  rate limits are enforced by the permit issuer, scope by the policy gateway and
  scope validator, and the transport remains single-flight.
- **Kill switch:** checked before the engine starts and before every phase; if
  it becomes active mid-run, remaining unprocessed phases receive `STOPPED` and
  the engine publishes `LIVE_ENGINE_STOPPED`.
- **Resume:** starting a non-ACTIVE Engagement requires explicit
  `resume=True`; after the planning pass the engine explicitly resumes the
  engagement for its sweeps and publishes `LIVE_ENGINE_RESUMED`. Sweeps only
  select hypotheses with no prior attempt, so a second run continues rather than
  repeating completed probes.
- **Validation and failure:** phase selection and budgets are validated before
  any state transition; invalid input leaves the Engagement untouched. A normal
  sweep exception becomes a `FAILED` phase outcome with a terminal
  `LIVE_ENGINE_STOPPED` event; a planning-pass exception publishes a terminal
  event before propagating.
- **Planning:** `plan=True` runs the existing orchestrator planning pipeline
  (live recon + hypothesis generation); `plan=False` runs only phase sweeps over
  the existing plan (used by the CLI after its own planning pass).

## Telemetry

Events published to the existing system-event table (and therefore the dashboard
live stream and audit page):

- `LIVE_ENGINE_STARTED` — phases, budgets, draft-report flag, read-only marker;
- `LIVE_ENGINE_PHASE_STARTED` / `LIVE_ENGINE_PHASE_COMPLETED` — phase, status,
  selected/executed/findings/reports, reason, granted/remaining budget;
- `LIVE_ENGINE_RESUMED` — the engine resumed an engagement after its planning
  pass, with the reason;
- `LIVE_ENGINE_COMPLETED` / `LIVE_ENGINE_STOPPED` — status, reason, totals.

Events carry counts and phase metadata only; no finding text, hypothesis text or
raw Evidence is published to the event stream.

## Fail-closed gates (before any sweep)

| Condition | Result |
|---|---|
| `LIVE_TRANSPORT_ENABLED` is not `True` | `LiveEngineRefused` |
| Global kill switch active | `LiveEngineRefused` |
| Engagement missing, policy not approved, or not ACTIVE without `resume=True` | `LiveEngineRefused` |
| Execution engine missing or mock runtime | `LiveEngineRefused` |
| Invalid phase number or budget | `ValueError` before starting |

A phase sweep can still refuse internally (scope, permit, rate limit, policy);
the engine records `BLOCKED` and stops rather than retrying blindly.

## Enforcement tests

- `tests/test_live_engine.py` — phase selection normalization; refusals for
  disabled transport, missing/mock runtime, inactive engagement, unapproved
  policy; phase scheduling dispositions, budget accounting, budget exhaustion,
  planning-then-resume, mid-run kill switch, event telemetry.
- `tests/test_live_orchestration.py::test_the_methodology_live_engine_runs_phases_with_the_live_stack`
  — the engine against the real loopback live stack: planning, phase 1 sweep
  producing live findings, unmapped phase disposition, verification phase
  disposition, and events.
- The existing live orchestration, policy, transport, evidence and CLI tests
  continue to cover the unchanged boundaries.

## CLI

```sh
zetsu live hunt <engagement-id> --resume --phases 1,4,8 --draft-reports
```

`--phases` is optional; an empty value runs all 22 phases. The CLI keeps its
existing activation, allowlist, session-host and engagement-state checks; the
engine replaces only the flat sweep stage and adds phase dispositions to the
JSON result.

## Residual risk

- The engine inherits the read-only transport's residuals (e.g., a target that
  performs a state change on a GET response path is not fully preventable; the
  link/path filter reduces but does not eliminate that).
- Phase ordering is deterministic methodology order, not an applicability
  scheduler; a phase with no discovered feature is reported as completed with
  zero selected rather than "applicable".
- The two-identity classes still rely on researcher-asserted session labels.
- State-changing, exploit-verification-against-target and external tool
  capabilities remain out of scope pending the separate safety review.
