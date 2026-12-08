# Final Sweep — 2026-12-08

> **Status: in progress.** This file is written incrementally during the sweep so
> that every finding, repair and verification command is recorded as it happens
> rather than reconstructed afterwards. The executive verdict is written last.

## A. Baseline

| Item | Value |
|---|---|
| Branch | `main` |
| HEAD at start | `39c657b` (13 uncommitted files) |
| Baseline commit after landing | `3c6d64d` |
| Registry classification commit | `5134577` |
| Remote | `origin https://github.com/RYD3R-0/Zetsu.git`, `origin/main` synchronised |
| Working tree | clean at each commit boundary |
| Test command | `./scripts/test.sh` (`unittest discover`) |
| Full suite before changes | **1,593 tests, 0 failures, EXIT=0** |
| Tree hash across that run | `2547da42…` before *and* after — the run exercised the committed tree |

The full suite was run once against a frozen tree and its hash was captured before
and after. A green result from a tree that changed mid-run would not have been
evidence, which is why the hash check exists.

## B. Repairs and newly implemented capabilities

### B.1 Two competing model-selection authorities (DUPLICATED / CONFLICTING)

**Problem.** `AgentTaskManager.queue` stamped `selected_model` from `ModelRegistry`
(task-type selection) while the dashboard wrote per-agent assignments through
`AgentModelAssigner`. The two selectors never communicated, so a model a researcher
chose in the Agent Control Centre was recorded on the task as one value and would
have been the other at call time. Nothing failed: the assignment simply had no
effect, which is worse than an error because it looks like it worked.

**Architectural requirement.** AM02 (task-based model selection) and D10
(provider/model agnostic, OpenCode as a starting point), read together with the
required flow *discovery → registry → agent assignment → gateway → invocation*.

**Root cause.** The per-agent layer was added on top of the task-type layer without
either being designated the authority, and no consumer was changed to consult it.

**Implementation.**
- `ModelGateway.resolve(task_type, specialist_id=…)` consults an injected resolver
  first and falls back to `ModelRegistry` only when there is none.
- `ModelGateway.complete` accepts an already-resolved `model_id`/`provider` and does
  not re-decide; a caller's decision cannot be silently overridden.
- `AgentTaskManager` takes the same resolver and uses it for the task payload.
- `build_mock_system` constructs **one** `AgentModelAssigner` and injects it into
  both gateways and the task manager, exported as `system["agent_models"]`.
- `ModelRequest` carries the resolved identity so a provider records what the
  gateway actually selected.

**Latent bug found while fixing this.** `ModelRegistry(models=[])` was silently
replaced by the mock defaults because of `models or [...]`, so a caller could not
express "I have no models". An explicit empty catalogue is now honoured.

**Tests.** `tests/test_model_selection_authority.py` (9 tests): the host default,
an assignment winning over it, an assignment not moving another agent, registry
fallback, empty-resolution, task stamping agreement, and the gateway/task-manager
agreement that was the original defect. Four guards revert-tested.

### B.2 Registry conflated completeness with availability (TRACEABILITY DEFECT)

**Problem.** `implementation_completeness` answered two questions at once. 332
entries read `PARTIAL`, and a capability that was built, verified and deliberately
dormant was indistinguishable from one nobody had written.

**Implementation.** `operational_availability` added as a second dimension:
`ACTIVE`, `INACTIVE_BY_APPROVED_DESIGN`, `DEFERRED_BY_APPROVED_DESIGN`,
`NOT_OPERATIONAL`. Every non-ACTIVE entry carries its reason, the decision that
authorises it, the restriction enforced in code, and evidence. `adapter`
entries with only a registered `DisabledProductionAdapter` behind them, the
`CLS-*` taxonomy entries, and `D06` are `NOT_OPERATIONAL` — **not** "inactive" —
because calling them inactive would imply a finished capability sits behind a
switch. `validate_registry` rejects an unsupported availability claim and rejects
`COMPLETE` paired with `NOT_OPERATIONAL`.

**Tests.** 6 new registry tests; two revert-tested.

### B.3 Section 32 elements that were missing (MISSING)

Three approved elements of v0.7 Section 32 were absent and are now implemented:
origin-relative third-party classification, `POTENTIAL_LEAKAGE` for a cross-context
observation that also leaves the program's own origins, and the port as part of the
origin (dropping it made two services on one host look like one destination).
`VERIFIED_VULNERABILITY` remains deliberately unreachable from this analyzer; a test
asserts it. A latent bug surfaced: `_origin_of` had no port, so `:8443` and the
default port compared equal.

### B.4 Task-state vocabulary duplicated across modules (DUPLICATED)

`agent_ecosystem` restated the store's closed state vocabulary. It now imports
`_AGENT_TASK_STATES` from the store — the writer that enforces it — and asserts at
import that every store state falls in exactly one of active/pending/terminal. An
unclassified state previously fell through to `IDLE`, reporting an unknown in-flight
task as finished. 2 new tests.

## C. Integration pairs exercised (Wave 3)

Depth over breadth: these are the lifecycle paths actually run end to end, with
the observed result. Pairs not listed here were **not** exercised and no claim is
made about them.

| # | Integration pair | Method | Result |
|---|---|---|---|
| 1 | Engagement + policy → Recon → Assets/Features | `full-demo` | 10 investigations, 164 hypotheses, assets/features persisted |
| 2 | Orchestrator → per-stage dependency-linked tasks | `full-demo` | driven by tasks + dependencies + events, not a monolith |
| 3 | Execution → Evidence | `full-demo` | 10 test attempts, Evidence content-addressed |
| 4 | Evidence → Verification → finding qualification | `full-demo` | 10 findings reached `REPORTABLE` |
| 5 | Finding → Review Panel (4 gates) | `ReviewPanel.review` on a real finding | all four PASS on a sound finding |
| 6 | Review Panel refuses a weak finding | impact rewritten to a vague claim | `all_passed=False`, `blocked_by=['IMPACT']` |
| 7 | Panel verdict is bound to finding content | panel run, then finding edited | re-review blocks; a stored PASS cannot outlive its subject |
| 8 | Finding → Reporting will not bypass the gates | weakened finding, then `reporting.draft` | `PermissionError: panel_criterion, panel_impact, all_passed` |
| 9 | Dashboard/UI action → persistent backend state | real HTTP POST to `/action` | task `RUNNING → BLOCKED` persisted, `summary.task_counts` agreed |
| 10 | Program policy → transport boundary | code trace + existing tests | `PolicyEnforcer.authorise` called from `Transport.fetch` |
| 11 | Request headers → the wire | code trace | `intent.request_headers` → validation → `TransportRequest` → emitted |
| 12 | Model authority → task stamping → gateway | new tests + live factory | one resolver; task and gateway agree |

**Pairs deliberately not exercised**, and therefore not claimed:
- any live network path (no target is authorized; the gate is closed)
- browser, IMAP, MCP, external research, report submission, external storage
- multi-process worker failure and lease-expiry races under real load
- the full 13-adapter and 10-class matrix
- long-run scheduler behaviour across restarts at scale

## D. Verified and found correct (no change made)

These were suspected and cleared by reading the code and its tests, not assumed:

- **Required program headers reach the wire.** `PolicyEnforcer.authorise` is invoked
  from `LiveTransport.fetch`; `intent.request_headers` → `_validate_request_headers`
  → `TransportRequest(headers=…)` → `_build_request_head` emits them. The sender owns
  framing and refuses caller-supplied `Host`/`Connection`/`Content-Length`/
  `Transfer-Encoding`, so a request cannot disagree with itself.
- **Scope is not reimplemented in the live path.** `PolicyEnforcer.scope_validator`
  delegates to the program-policy ingestor rather than duplicating `ScopeRule`.
- **No dead dashboard controls.** All 23 emitted action values are handled: 18 in
  `_dispatch`, 5 (`close-session`, `create-engagement`, `onboard-program`,
  `preflight-report`, `switch-engagement`) in the POST handler because they create
  or switch the session's engagement before dispatch.
- **Dashboard actions call real services** with engagement scoping checks
  (`run-class-fixture`, `draft-report`, `revise-report`, `revise-action` inspected).
- **No second rate limiter.** The scheduler's per-window limit is a different
  concept (queue admission), not a duplicate of the program rate window.
