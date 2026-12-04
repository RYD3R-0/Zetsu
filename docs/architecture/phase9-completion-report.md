# Phase 9 — Researcher Application, Engagement Workspace, and Reliability

This phase turned the existing Mock-Only backend into a coherent researcher
application and fixed defects found by exercising it over HTTP. It did not add
live capability, and it did not mark any requirement complete on the strength of
a screen.

**Readiness remains `NOT_READY_FOR_POST_MOCK_INTEGRATION`.** No live target,
DNS, browser, mailbox, provider, MCP, cloud, or report-submission operation is
enabled.

## 1. Starting state

- Branch `main`, clean tree at `e8171b3`, 29 commits ahead of `origin/main`,
  nothing pushed.
- Last Phase 8 full suite: 413 tests, exit 0 (`3201.853s`).
- The console was one rendered page of roughly 100 KB with no navigation, no
  client-side routing beyond a few detail pages, and no engagement management.

## 2. Problems found and their root causes

These were found by probing the running server, not by reading reports.

| # | Problem | Root cause | Impact |
|---|---|---|---|
| 1 | Any unknown path returned `200` with the dashboard | The GET handler fell through to the dashboard for every unmatched path | A typo or dead link silently showed unrelated state |
| 2 | A view exception dropped the TCP connection | Only three exception types were caught; everything else escaped the handler | A broken page looked like a network failure, with no audit trail |
| 3 | `HEAD` and `OPTIONS` returned `501`; no health endpoint | The handler implemented only `do_GET` / `do_POST` | Monitoring and simple probes could not check the app |
| 4 | A malformed `Content-Length` crashed the request | `int()` was called without validation, and the body size was unbounded | A malformed request could kill the connection; unbounded memory read |
| 5 | Engagement management required Python | Lifecycle existed only as store methods and some CLI commands | A researcher could not create, activate, or manage an Engagement in the app |
| 6 | A durable session could not move between Engagements | The session's `engagement_id` was write-once | Reviewing a second Engagement required starting a new session out-of-band |
| 7 | The finding page reported “No independent verification records” even for a verified finding | It called `system["verification"].list_verifications`, which does not exist; the exception was swallowed | Real verification Evidence was hidden from the researcher |
| 8 | Critic review rows rendered blank | The page read `category`/`status`/`reason`; the table stores `outcome`/`objection` | A review existed but looked empty |
| 9 | Coverage gaps showed a generic reason | The page looked for `summary["class_readiness"]["reasons"]`, which the summary does not include | The honest per-subclass reason was replaced by boilerplate |
| 10 | A bounded campaign round could not proceed from the UI | The loop needs a Recon handoff; nothing surfaced or offered that prerequisite | The button would stop at `HANDOFF_NOT_READY` with no explanation |
| 11 | No report drafting or fixture run from the app | Those services existed but had no console path | The reporting and coverage workflows ended in the CLI |

## 3. What was built

### 3.1 Application shell and navigation

`src/research_core/app_pages.py` adds a shared shell: dark header with the
Engagement name, state pill, policy version, and session; a twelve-item
navigation bar with an active tab; a Mock-Only footer; and consistent tables,
cards, empty states, and error pages. The legacy aggregate view at `/` is kept
(now labelled “All recorded state”) so no previously exposed data disappears.

Pages: Overview, Engagements, Investigations, Features, Hypotheses, Findings,
Evidence, Reports, Coverage, Governance, Operations, Audit.

### 3.2 Overview as a working surface

The overview derives, from persisted state:

- **Action required** — pending execution approvals, open critic objections,
  proposed hypothesis changes, proposed research needs, recovery tasks,
  investigations without a closing review, and reports that are not ready.
- **Workflow funnel** — assets, applications, features, investigations,
  hypotheses, test plans, attempts, evidence, findings, reports, each linked.
- **Coverage cards** — runtime-supported, observation-only, not representable,
  and Lead counts.
- **Lifecycle controls** — pause, resume, await-researcher, complete, shown only
  when valid for the current state.

### 3.3 Engagement workspace

`src/research_core/engagement_console.py` adds a validated console service:

- Scope input is one exact origin per line. Paths, queries, fragments,
  duplicates, exclusions, and empty input are rejected with line numbers.
- Creating as active requires typing `ACTIVATE`; otherwise the Engagement is a
  draft. Activation still enforces the single-active-Engagement invariant.
- Program and Rules of Engagement onboarding validates the ROE as a JSON object,
  refuses to replace an existing Program, and creates the Program in `REVIEW`.
  Approval requires an `APPROVER` identity; a researcher gets a clear refusal.
- Switching a durable session to another Engagement is a separate store
  operation (`rebind_researcher_session`) that re-checks ownership and state
  inside the write transaction and records `RESEARCHER_SESSION_REBOUND`.
  An identity token bound to one Engagement cannot be used to switch to another.

### 3.4 Workflow and traceability pages

- **Feature detail** — description, endpoints from the Feature Evidence,
  security assumptions, linked Evidence, hypotheses, and the investigation
  entry point.
- **Finding detail** — impact, hypothesis, **verification records with
  rationale and Evidence IDs**, critic reviews, report readiness checks,
  linked reports, and linked Leads.
- **Evidence detail** — type, size, capture time, full SHA-256, lifecycle,
  coverage links, and access history. Raw bytes are never rendered.
- **Coverage** — capability cards, per-subclass vectors, observation-only
  records, and the real declared reason for each not-representable subclass.
- **Governance** — pending approvals with approve/reject, Playbook review
  transitions and rejection, critic objection resolution, hypothesis
  split/merge/revise, the shared tool catalog (including the non-callable
  external MCP entry), and the active policy snapshot.
- **Operations** — health checks, Mock-Only boundary, campaign controls, Recon
  handoff preparation, bounded campaign round, scheduler state, notifications,
  recovery tasks, and research needs.
- **Audit** — paginated append-only audit events with escaped JSON detail plus
  recent system events.

### 3.5 Reporting and coverage actions

- A ready finding offers **Draft report** with a profile choice; the draft then
  appears under Reports and on the finding, and the action disappears.
- The Coverage page runs **one selected deterministic class fixture** through
  the Orchestrator/Execution Engine/Evidence/verification path, then redirects
  to Coverage with a notice. It refuses when the Engagement is not active.
- Operations offers **Prepare Recon handoff** and **Run one bounded round**;
  the round uses the Orchestrator's plan executor, not a second runner.

### 3.6 Reliability fixes

- Unknown authenticated paths return a 404 page; unauthenticated requests still
  receive the login page.
- View failures return an audited 500 page (`CONSOLE_VIEW_FAILED`) instead of
  dropping the connection. Non-permitted views return 403 and missing or
  cross-Engagement records return 404.
- `HEAD` works for every GET route, `Content-Length` remains correct, and
  `/health` reports overall status and `mock_only` without Engagement data.
- Malformed `Content-Length` returns 400; bodies over 1 MiB return 413.
- Audit detail parsing is defensive, so one malformed record cannot break the
  audit page.

## 4. Not changed

- No live adapter, provider, mailbox, MCP, cloud, or submission path was enabled.
- Orchestrator/Execution Engine authority, policy, capability, approval, broker,
  and Evidence boundaries are untouched.
- `DDR-02`, `DDR-03`, `DDR-05`, `DDR-07`, and `RWA09` remain researcher-owned.
- Playbook approval remains researcher/Approver-only; the console adds a UI, not
  a bypass.
- `UI01`–`UI06` remain `PARTIALLY_IMPLEMENTED`: the app is real, but multi-user
  deployment, SSO, and live operation do not exist.

## 5. Tests

`tests/test_phase9_app.py` adds 31 tests, all over real HTTP with a durable
session, cookie, CSRF token, and persisted state:

- Navigation and shell on every page, exactly one active tab, unknown-path 404,
  `HEAD`, `/health`, and real overview action items.
- Feature, finding, and evidence pages; cross-Engagement refusal; absence of raw
  Evidence bytes.
- Engagement creation and validation, confirmation-gated activation,
  single-active refusal, session switching with audit, bound-identity refusal,
  Program onboarding (JSON validation, duplicate refusal, approver-gated
  approval), and `complete`.
- Playbook review role gating and approval decisions.
- Audit pagination and HTML escaping; coverage gap reasons.
- Report drafting and its appearance under Reports; foreign finding refusal.
- Bounded campaign round (including the handoff prerequisite), malformed
  `Content-Length`, fixture run from Coverage, inactive-Engagement refusal, and
  an audited 500 on a broken view.

Full-suite result for final tree: see §7.

## 6. Registry and documentation

- `docs/architecture/feature-implementation-matrix.md`: `UI01`–`UI06` now name
  the Phase 9 tests and the `web_ui.py`/`app_pages.py`/`engagement_console.py`
  sources. Statuses stay `PARTIALLY_IMPLEMENTED`.
- Registry regenerated with `scripts/architecture_registry.py --write`;
  `--check` exits 0.
- Registry counts are unchanged because no requirement was reclassified:
  353 entries, 18 COMPLETE, 334 PARTIAL, 1 MISSING (`D06`), 204 local-real,
  132 synthetic/mock, 16 disabled, 1 blocked, 347 approved, 6
  researcher-deferred.

## 7. Verification

### Full suite

- Command: `./scripts/test.sh` (`PYTHONPATH=src`)
- Result: **`Ran 444 tests in 3039.181s`, `OK`, exit 0**
- Previous Phase 8 baseline: 413 tests. The delta is the 31 new Phase 9 tests.
- Log: `/tmp/opencode/full-suite-phase9-final.log`

### Targeted suites before the full run (all exit 0)

| Scope | Tests | Runtime |
|---|---|---|
| Phase 9 application + Phase 5 UI | 35 | 111.159s |
| Operations / phase0 / phase5 UI | 78 | 1304.653s |
| Campaign / Lead Intelligence / Feature Review | 25 | 129.366s |
| Stateful / execution / phase6 / phase7 | 35 | 122.826s |
| Browser report/merge/split/lifecycle integration | 3 | 153.777s |

### Other checks

- `scripts/architecture_registry.py --check` → exit 0, 353 entries.
- `zetsu full-demo` → exit 0; the pipeline still produces its 10 findings and
  10 reports with the new console wired in.
- Live walkthrough over loopback HTTP: every page returned 200 with exactly one
  shell header, one `<main>`, the navigation, and a well-formed document; the
  finding page linked its drafted report.
- Mock-Only boundary: no new module imports a network client; the only external
  MCP entry remains non-callable.

## 8. Remaining limitations and next work

- No live capability of any kind; only fail-closed contracts.
- No genuine semantic reasoning; all review/verification is deterministic.
- The console is single-researcher and loopback-only: no SSO, roles beyond the
  local identity authority, or multi-user isolation.
- SQLite remains the store; no concurrent multi-process console.
- No per-attempt execution control in the UI. Attempts are produced by the
  Orchestrator/class sweep, which is deliberate: the console does not become a
  second execution authority.
- Coverage runs are one subclass at a time; there is no bulk sweep button, again
  to keep each execution an explicit researcher choice.
- Campaign rounds are bounded to one round / three actions per click. A
  researcher may need several clicks to reach hypotheses.
- OS-level isolation, service supervision, and live Evidence custody remain
  open.
- The next highest-value work is a reviewed live-adapter design (with safety
  review), semantic review assistance, and multi-user session/role hardening.

## 9. Final repository state

| Item | Value |
|---|---|
| Tested code commit | `eb5a4fa` |
| Branch | `main` |
| Working tree | clean after the documentation commit |
| Upstream | `origin/main`; ahead, nothing pushed |
| Files changed since `e8171b3` | 13, +3,749/−52 (at `bac331f`); the tested code commit `eb5a4fa` is +3,707/−52 |
| Modules | 101 (added `app_pages.py`, `engagement_console.py`) |
| Source LOC | 50,304 |
| Test LOC | 20,572 |

The documentation commit follows the tested code commit; no code changed after
the full-suite run.
