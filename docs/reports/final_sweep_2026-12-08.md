# Final Sweep — 2026-12-08

## A. Executive verdict

**READY WITH DOCUMENTED RESTRICTIONS.**

The approved architecture is satisfied **within the mock-only scope**, and the
restrictions that remain are explicit, authorised, and enforced in code. It is not
`READY` in the absolute sense, and the difference is stated here rather than buried:

- **Live target execution does not exist operationally.** The transport, resolver,
  sender, and permit issuer are implemented and tested; the gate is closed and the
  read-only path is not composed by any module. Activation is a researcher decision.
- **Real reconnaissance does not exist.** `ReconEngine` iterates the fixture
  registry. There is no `LiveReconEngine`. This is a *gap*, not a switch.
- **Ten vulnerability-class verification engines do not exist.** Every `CLS-*` entry
  is taxonomy-only.
- **Twelve adapters have contracts and typed refusals, no implementation.**

Those four items are the reason this is not `READY`. They are recorded as
`NOT_OPERATIONAL` in the registry, not as `INACTIVE`, precisely so that no reader can
mistake "not built" for "switched off".

## B. What this sweep changed

| Class | Count | Detail |
|---|---|---|
| Duplicated / conflicting authority | 2 | model selection (two selectors); task-state vocabulary (two copies) |
| Missing approved element | 3 | Section 32 third-party classification, `POTENTIAL_LEAKAGE`, origin port |
| Traceability defect | 1 | completeness and availability conflated in one field |
| Latent bugs found while repairing | 3 | provider shadowing, `models or [...]`, origin port |
| Stale documentation | 1 | README led with Phase 8 and omitted the last 13 phases |

Nothing in this list was a test failure. Every one was found by reading code against
the architecture, which is the point of the exercise: the suite was green before and
after.

## C. Baseline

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

## D. Repairs and newly implemented capabilities

### D.1 Two competing model-selection authorities (DUPLICATED / CONFLICTING)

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

### D.2 Registry conflated completeness with availability (TRACEABILITY DEFECT)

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

### D.3 Section 32 elements that were missing (MISSING)

Three approved elements of v0.7 Section 32 were absent and are now implemented:
origin-relative third-party classification, `POTENTIAL_LEAKAGE` for a cross-context
observation that also leaves the program's own origins, and the port as part of the
origin (dropping it made two services on one host look like one destination).
`VERIFIED_VULNERABILITY` remains deliberately unreachable from this analyzer; a test
asserts it. A latent bug surfaced: `_origin_of` had no port, so `:8443` and the
default port compared equal.

### D.4 Task-state vocabulary duplicated across modules (DUPLICATED)

`agent_ecosystem` restated the store's closed state vocabulary. It now imports
`_AGENT_TASK_STATES` from the store — the writer that enforces it — and asserts at
import that every store state falls in exactly one of active/pending/terminal. An
unclassified state previously fell through to `IDLE`, reporting an unknown in-flight
task as finished. 2 new tests.

## E. Integration pairs exercised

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

## F. Verified and found correct (no change made)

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

## G. Security and safety verification

| Boundary | Evidence |
|---|---|
| Live transport disabled | `LIVE_TRANSPORT_ENABLED = False`; `LiveTransport.__init__` refuses while false, even with a valid token, resolver, allowlist and sender |
| Read-only live path | `READ_ONLY_METHODS = frozenset({"GET","HEAD"})`; POST/PUT/PATCH/DELETE cannot reach the transport |
| Missing activation fails closed | `LivePermitIssuer.issue` raises before minting while the flag is false |
| Program policy at the boundary | `PolicyEnforcer.authorise` called from `Transport.fetch`, before a permit exists |
| Required headers reach the wire | `intent.request_headers` → `_validate_request_headers` → `TransportRequest` → `_build_request_head`; the sender owns framing and refuses caller `Host`/`Connection`/`Content-Length`/`Transfer-Encoding` |
| Rate limits survive restart | Counted from the store, not an in-memory counter |
| CSRF, session, origin on every action | Verified with a live server: missing CSRF 403, wrong CSRF 403, no session 401, cross-origin 403 |
| Terminal tasks immutable | Forged POST to pause a `COMPLETED` task: refused, state unchanged |
| System block not releasable | Forged resume of an orchestrator-blocked task: refused with the reason, state unchanged |
| A task cannot be controlled across engagements | Refused; state unchanged |
| Unscoped control refused | `apply` fails closed when no engagement is supplied |
| Credentials never stored or rendered | Env-var names only; a pasted secret is refused; rationale redacted at write **and** render; a secret in the environment never appears in the serialised catalogue |
| No script in the console | Rendered page contains zero `<script` under `default-src 'none'` |
| No XSS via query parameters | `?agent=` payloads percent-encoded then HTML-escaped; element counts unchanged |
| `aria-hidden` holds no focusable content | Asserted over the rendered page |

Sixteen guards in this sweep were revert-tested: removed, the specific test observed
to fail, then restored byte-identically.

## H. Dashboard and Agent Control Centre

The Agent Control Centre is **COMPLETE** within the mock-only scope. Verified against
runtime state over real HTTP:

- 12 roster specialists, state derived from the task table (not stored)
- real delegation edges from task dependencies; no edge where no dependency exists
- per-agent model assignment reaching task creation and the gateway
- pause/resume/cancel invoking real transitions, with attribution
- a forged POST refused with the reason as a banner on the agent page
- a 3D constellation computed server-side, plus a table carrying the same facts
- no client script; rotation and refresh are a reload and a meta refresh

Its remaining limitation is real-time push: state updates require a page reload,
because the console policy forbids client script.

## I. Test and quality results

| Suite | Command | Result |
|---|---|---|
| Full suite, before changes | `./scripts/test.sh` | 1,593 tests, 0 failures, `EXIT=0` |
| **Full suite, after changes** | `./scripts/test.sh` | **1,618 tests, 0 failures, `EXIT=0`** |
| Registry | `scripts/architecture_registry.py --check` | `Registry OK`, 353 entries |
| Operations (largest suite) | `-m unittest tests.test_operations` | 64 tests OK |
| Phase 2 web security | `-m unittest tests.test_phase2_web_security` | 19 tests OK |
| New/edited suites | registry, agent, model, sensitive-data | 154 tests OK |

**Final full suite after all changes: 1,618 tests, 0 failures, `EXIT=0`**, run
against `552c45b`. The commit did not change during the run; the only working-tree
difference before and after was this report being written. Source and tests were
byte-identical to the certified commit, verified with `git diff HEAD -- src/ tests/`.

## J. README and documentation updates

- `README.md` rewritten. The previous version led with Phase 8 and omitted thirteen
  phases, the agent control centre, model selection, program policy, and live
  recovery. Two claims in the first draft were wrong and were corrected against the
  code: the dashboard has 13 pages (not 14), and the command is `web serve` (not
  `web`).
- `docs/reports/final_sweep_2026-12-08.md` — this report.
- `docs/architecture/agent-control-centre.md` — the agents page and model layer.

## K. Git delivery

| Commit | Purpose |
|---|---|
| `3c6d64d` | Agent control centre: task controls, host-discovered models, per-agent assignment |
| `5134577` | Separate implementation completeness from operational availability in the registry |
| `f83c6b4` | One model-selection authority, and Section 32 flow classification |
| `552c45b` | Record integration evidence, and rewrite the README for what Zetsu is |
| (this commit) | Final sweep report |

Branch `main`, pushed to `origin/main`. No force-push, no history rewrite, no
destructive checkout. Pre-existing user work was committed, not discarded: the
thirteen files that were uncommitted at the start of the sweep were reviewed and
landed as `3c6d64d` before any audit began.

No secrets, credentials, tokens, cookies, or engagement evidence were committed. Each
commit boundary was checked with a plain-text scan of the staged diff.

## L. Remaining work and readiness restrictions

### True blockers for live operation

1. **A signed-off safety review.** `docs/architecture/live-capability-design-and-review.md`
   asks four questions only the researcher can answer: whose credentials, first
   target, whether the first live send needs human approval, and the rollback story.
2. **An explicit destination allowlist.** `resolve_and_validate` refuses without one,
   and inventing it would defeat the purpose.
3. **A deliberate activation edit.** The flag and the activation token, by the
   researcher, not by an agent.

### Capabilities that do not exist

4. **A composed live stack.** The components exist and are individually tested; no
   module assembles them.
5. **`LiveReconEngine`.** Recon iterates the fixture registry.
6. **Ten vulnerability-class verification engines** (`CLS-*`).
7. **Twelve adapters** with contracts and typed refusals only.
8. **External model invocation.** Catalogue and assignment are real; invocation is not.

### Depth limits of this verification

9. Integration was verified on twelve pairs (section E). That is **not** proof that
   120+ modules are integrated. Pairs not listed were not exercised.
10. Multi-process worker failure and lease-expiry races were not exercised under
    real load.
11. The 332 `PARTIAL` entries were reviewed at the level of their recorded reason and
    cited evidence, not by re-deriving each of them independently.

### Known residual, stated rather than hidden

12. `AgentControl` merges into a task's `output_json`; if a task's output were a
    non-dict (list or scalar), a control write would discard it. Task outputs are
    dicts throughout this codebase, so it is latent rather than live.

## M. Conclusion

**Does the final implementation faithfully satisfy the approved Zetsu architecture?**

Within the mock-only scope, yes. The global invariants — evidence before claims,
authorization before execution, agents propose while engines enforce, operational
state separate from security conclusion, raw Evidence preserved, independent
verification, no blind learning — are enforced in code and covered by tests that
fail when the guard is removed. The three defects this sweep found were all places
where two components had drifted apart while every test stayed green, which is the
failure mode a green suite cannot catch.

**Are its components integrated and working together correctly?**

The twelve lifecycle pairs exercised in section E work end to end against real
persisted state, including the two that matter most: the review panel refuses a weak
finding, and reporting cannot bypass it. Twelve pairs is not the whole system, and
section L.9 says so.

**Is the repository ready for its next intended stage?**

Yes, with one honest qualification. It is ready to begin the live phase — the gate is
complete, hardened, and the only thing standing in front of it is a researcher
decision that the architecture deliberately puts beyond an agent's reach. It is not
ready to hunt a real target today, because real reconnaissance and the class
verification engines do not exist. Those are the next stage's work, not this sweep's
failures: the sweep's job was to establish what is true, and the registry now
distinguishes a capability that is deliberately dormant from one that was never
built.

The most useful thing this sweep produced is that distinction. Before it, 332
requirements read `PARTIAL` and the number told a reader nothing.
