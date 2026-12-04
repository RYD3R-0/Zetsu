# Phase 10 — Architecture Compliance Audit & Gap Closure

This audit establishes what the repository actually implements, reaches, and
verifies. It is not a completion claim. The Mock-Only boundary is unchanged and
no live capability was enabled.

**Readiness remains `NOT_READY_FOR_POST_MOCK_INTEGRATION`.**

## 1. Baseline verification

| Item | Verified value |
|---|---|
| HEAD at phase start | `bac331f` |
| Branch | `main` |
| Working tree | clean |
| Upstream | `origin/main`, ahead 34, nothing pushed |
| Phase 8 baseline | `e8171b3` (ancestor of HEAD) |
| Phase 9 application commit | `118df27` (ancestor) |
| Phase 9 tested code commit | `eb5a4fa` (ancestor) |
| Phase 9 documentation commit | `bac331f` (ancestor) |
| Full suite at `eb5a4fa` | `Ran 444 tests in 3039.181s`, OK, exit 0 |
| Code after that run | none; `bac331f` changes one documentation file |

### Diff-count reconciliation

The reported `+3,707` and `+3,749` were both correct for different ranges:

- `git diff --stat e8171b3..eb5a4fa` → 13 files, **+3,707/−52** (tested code).
- `git diff --stat e8171b3..bac331f` → 13 files, **+3,749/−52** (including the
  Phase 9 report's final verification section).

Per-commit additions: `118df27` +3,386/−33, `0413001` +316/−26, `b93fa8e`
+16/−2, `eb5a4fa` +7/−9, `bac331f` +43/−1. The Phase 9 report previously stated
`+3,707` in a row labelled “since `e8171b3`”; it now states both scopes.

## 2. Architecture sources and precedence

Read in full: the v0.7 approved architecture (1,997 lines) and the v0.8
addendum (`completion file`, 1,057 lines), plus the existing ADRs and decision
records.

Precedence rules applied:

- v0.7 and v0.8 are cumulative; v0.8 refines or supersedes specific v0.7
  sections where it says so.
- `SUPERSEDED BY` markers in v0.7 are honoured (for example the earlier
  Evidence integrity draft is superseded by `EA02`).
- Open design items are not treated as approved requirements.
- `DDR-02`, `DDR-03`, `DDR-05`, `DDR-07`, and `RWA09` remain researcher-owned.
- The registry, previous completion reports, and this audit are indexes and
  evidence summaries, not substitutes for the architecture text.

The v0.8 Approval Register (§51) states that approval covers "responsibilities,
principles, and behaviors" and explicitly **not** every detailed schema,
threshold, API, state transition, or technology. Section 52 keeps integration
contracts, report-writing detail, V1 scoping, and implementation contracts open.

This audit therefore applies that boundary:

- An approved behavior that is absent is a defect (`MISSING`/`PARTIAL`).
- An open design detail that is not implemented is **not** counted as missing;
  it is recorded as open, and the underlying behavior is classified on its own
  evidence.
- No schema, threshold, or contract was invented to make a row look complete.

### Open design areas (not requirements)

These are explicitly open in the approved documents. They are recorded so no
reader mistakes their absence for an omission, and no implementation decision was
invented to fill them.

| Source | Open area | Audit treatment |
|---|---|---|
| v0.7 §4 | Detailed execution controls and thresholds | Behavior classified; thresholds not asserted |
| v0.7 §6 | Investigation state machine details | State model implemented; detailed transition table open |
| v0.7 §7 | Agent system details | Roster and advisory boundaries implemented; dynamic-agent contract open |
| v0.7 §8 | Scheduling policy details | Serial scheduler with limits implemented; priority algorithm open |
| v0.7 §9 | Model/provider and token controls | Registry, local model adapter, token optimizer implemented; provider contract open |
| v0.7 §10 | Shared knowledge/event schemas | Persisted events/knowledge implemented; schema finalization open |
| v0.7 §11 | Memory/learning details | Four layers implemented; retrieval/decay policy open |
| v0.7 §12 | Evidence implementation details | Encrypted local store implemented; custody/rotation design open |
| v0.7 §13 | Reporting flow details | Draft/readiness implemented; submission and platform detail open |
| v0.7 RA11 | Identity/alias/mailbox details | Synthetic identities/mailbox implemented; IMAP detail open |
| v0.7 RA42 | Final OS isolation | Same-UID process boundary only; OS isolation open |
| v0.8 §52.1–52.5 | Integration contracts, report-writing design, V1 scoping, implementation contracts | Behaviors classified; contracts not invented |

## 3. System inventory

The full component inventory is generated at
[`phase10-component-inventory.md`](phase10-component-inventory.md):
**101 modules, 50,393 source lines, 30 test files**.

| Area | Primary modules | Real entry points | Tests |
|---|---|---|---|
| Orchestration | `orchestrator.py`, `campaign.py`, `campaign_loop.py`, `task_orchestrator.py` | `zetsu campaign`, `full-demo`, console Operations | yes |
| Execution | `execution.py`, `egress.py`, `dispatch.py`, `policy.py`, `capabilities.py` | campaigns, `class-coverage`, CLI operations | yes |
| Adapters | `adapters.py`, `tool_catalog.py` | `zetsu adapters`, `zetsu tools` | yes |
| Recon / app map | `recon.py`, `mock_targets.py`, `crawler.py`, `browser.py`, `handoff.py`, `readiness.py` | `zetsu assets/coverage/handoff`, console Features | yes |
| Hunting / hypotheses | `hunting.py`, `claim_integrity.py`, `hypothesis_evolution.py`, `feature_review.py` | campaigns, console Investigations/Hypotheses | yes |
| Verification / critic | `verification.py`, `review_agent.py` | campaigns, class sweep | yes |
| Evidence | `store.py` (`EvidenceStore`), `evidence_crypto.py`, `evidence_viewer.py`, `evidence_lifecycle.py` | Evidence viewer, console Evidence | yes |
| Coverage | `taxonomy.py`, `coverage.py`, `class_mock.py`, `class_coverage.py`, `class_readiness.py`, `cloud_observation.py` | `zetsu coverage/class-coverage`, console Coverage | yes |
| Learning / Leads | `learning.py`, `lead_intelligence.py`, `research_synthesis.py` | `zetsu knowledge`, console learning | yes |
| Reporting | `reporting.py`, `report_library.py`, `report_profiles.py` | `zetsu reports`, console Reports | yes |
| Console | `web_ui.py`, `app_pages.py`, `engagement_console.py`, `dashboard.py`, `console.py` | loopback HTTP, interactive console | yes |
| Reliability | `events.py`, `checkpoint.py`, `recovery.py`, `scheduler.py`, `notifications.py`, `health.py` | `zetsu events/checkpoints/recovery/scheduler/health` | yes |

Disconnected or partially integrated components found:

- `cloud_observation.py` is real but only reachable through its service/API; no
  console page invokes it. Documented as observation-only.
- The external adapters for Evidence storage, accounts, and Program onboarding
  have contracts but no executor; they now fail closed (see §7).
- `tiered_analysis.py`, `traffic_analysis.py`, and `synthetic_data.py` are used
  by services/tests but not surfaced in the console; they are not dead, but they
  have no researcher-facing entry point.

## 4. Requirement ledger

Full ledger: [`phase10-requirement-ledger.md`](phase10-requirement-ledger.md)
and [`phase10-requirement-ledger.csv`](phase10-requirement-ledger.csv),
generated by `scripts/phase10_audit.py` from the registry plus independent
checks of test existence, evidence resolution, and entry-point family.

Denominator: **353 registry entries**, which cover all 226 numbered architecture
headings in v0.7/v0.8 (verified: zero headings missing), the table-only
decisions (`D01`–`D12`, `EA07`, `HE01`–`HE05`, `SHE01`–`SHE09`), 14 ADRs, 13
adapter subrequirements, 10 class-readiness entries, 3 Mock-Only invariants, and
the five deferred decisions.

| Classification | Count | Rule |
|---|---|---|
| `FULLY_IMPLEMENTED` | 18 | COMPLETE, existing test, resolvable code evidence (14 ADRs + `D01` + 3 Mock-Only invariants) |
| `PARTIALLY_IMPLEMENTED` | 315 | PARTIAL with a local/mock runtime |
| `IMPLEMENTED_BUT_INEFFECTIVE` | 0 | reserved; none met the criteria |
| `IMPLEMENTED_BUT_UNTESTED` | 0 | no COMPLETE non-ADR entry lacks a test |
| `MISSING` | 1 | `D06` external intelligence |
| `BLOCKED_OR_DEFERRED` | 19 | 12 disabled adapter contracts, 4 deferred decisions, `RA21.03`, `RWA09`, `RWA09.01` |

Independent checks:

- **334 / 353** entries cite at least one test that actually exists.
- **19** entries cite no test: 14 ADRs (decision records), `D06` (blocked), and
  the four deferred decisions. This is accurate, not an omission.
- **19** entries have weak/self-referential evidence, all of them decision
  records or the blocked `D06`; every behavioural requirement now resolves to a
  real module.
- **0** entries cite a placeholder, wildcard, or module-style “test” token (this
  was 60+ rows before remediation; see §7).

The 315 `PARTIALLY_IMPLEMENTED` entries are the honest state of a large
architecture: they have working local code and tests, but not the full approved
breadth or live capability. No overall completion percentage is asserted;
`18/353 ≈ 5.1%` strict and `(18 + 0.5×315)/353 ≈ 49.7%` are arithmetic only, and both
understate the verified core while overstating nothing.

## 5. Functional validation performed

All validation was local and Mock-Only. New tests:
`tests/test_phase10_audit.py` (27 tests).

| Scenario | Result |
|---|---|
| `OPTIONS` now returns 204 with `Allow` and no CORS headers | PASS (resolves the Phase 9 open item) |
| Direct class runtime call without a dispatch grant | Denied (`DispatchDenied`) |
| Configured real adapter cannot execute | Denied (`AdapterDisabled`) |
| Unapproved state-changing execution | `AWAITING_APPROVAL`, no runtime exchange |
| Session rebind by a different owner | Denied, binding unchanged |
| Closed session rebind | Denied |
| Identity bound to another Engagement switching | Denied |
| Program approval by a researcher (service layer) | Denied; program stays `REVIEW` |
| Program approval by another Engagement's approver | Denied |
| Program approval by an approver | Applied |
| Console campaign round bounds | `max_rounds=1`, `max_actions=3`, Orchestrator's own executor |
| Loop out-of-bounds parameters | Rejected |
| Handoff without Recon | Empty payload; readiness `NOT_READY`, no `INITIAL_RECON_READY` |
| Readiness after real Recon | `INITIAL_RECON_READY` with real counts |
| Unverified finding drafted | Denied; no report created |
| Verified finding drafted | `DRAFT`, evidence/verification checks pass, no `submit` |
| Report submission adapter | Denied (`AdapterDisabled`) |
| External-effect adapters (Evidence storage/accounts/Program ingestion) | Denied |
| Coverage advancement isolated to the tested subclass | PASS; sibling unchanged |
| Unsupported / observation-only subclass claimed | Rejected |
| Foreign Evidence attached to an attempt | Rejected |
| Every rendered console action maps to a dispatcher action | PASS |
| Foreign finding/Evidence page access | Refused |

Reused existing validation: the 444-test suite at `eb5a4fa` plus the Phase 10
targeted runs (see §11).

## 6. Cross-component integration findings

- The console reads persisted state only; it does not construct a second control
  plane. Execution is reached through the Orchestrator, Execution Engine, or the
  class-coverage sweep.
- Campaign planning consumes a persisted handoff and marks it `ACTIVE` only when
  the schema matches and it corresponds to the latest Recon run; readiness is
  computed separately and cannot be fabricated by building a handoff.
- Coverage advancement is one verified step per run and is keyed per subclass;
  there is no sibling or family inheritance.
- Finding pages now show the verification record and critic review that actually
  exist; report drafting enforces readiness and produces `DRAFT` only.

## 7. Defects found, root causes, fixes

| # | Defect | Root cause | Fix | Regression |
|---|---|---|---|---|
| 1 | Registry cited non-existent “tests” (`test_scheduler_*`, `partial tests only`, `test_foundation.py`, `None`) for 60+ rows | Matrix cells mixed module names and placeholders; the generator copied them verbatim | Normalized rows to real test functions; supplemental adapters/classes now map to real tests; generator rejects any non-`test_*` or non-existent reference | `test_every_registry_test_reference_exists`, `test_no_placeholder_or_module_style_test_references` |
| 2 | `OPTIONS` returned 501 | Only GET/POST/HEAD were implemented | `do_OPTIONS` → 204 with `Allow`, no CORS | `test_options_returns_allowed_methods_without_cors` |
| 3 | `REPORT_SUBMISSION` mock adapter returned `MOCK_COMPLETED` | Generic mock fallback for an external effect | Denied with `AdapterDisabled` | `test_report_submission_adapter_fails_closed` |
| 4 | External Evidence-storage, account-provider, and Program-ingestion adapters could report success | Same generic fallback | Denied with `AdapterDisabled`; local equivalents remain | `test_unimplemented_external_effect_adapters_fail_closed` |
| 5 | Phase 9 report mixed `+3,707` and `+3,749` | Two different diff ranges described as one | Report now states both | Git verification in §1 |
| 6 | 91 ledger entries relied on prose evidence | Evidence cells combined prose and filenames; generator only resolved whole strings | Generator recovers file tokens and applies explicit module maps for cross-cutting `D`/`GI` requirements | Ledger now: 19 weak entries, all decision records or `D06` |

No defect was found in policy, approval, capability, broker, Evidence
encryption, scope matching, or coverage isolation during this audit; those
boundaries were re-verified rather than assumed.

## 8. Security and governance validation

- Policy/gateway/approval/capability/broker paths unchanged; adversarial tests
  from earlier phases still pass.
- No new network client, browser egress, provider, mailbox, MCP, cloud, or
  submission path was added.
- Source scan: the only `socket` imports are the local AF_UNIX broker
  (`broker_client.py`, `broker_process.py`); `web_ui.py` binds loopback only.
  No target-facing HTTP/DNS/TLS client exists in the package.
- External-effect adapters fail closed; the shared tool catalog still has no
  external MCP executor.
- Console authorization: session ownership, identity binding, CSRF, same-origin,
  Host checks, and cross-Engagement refusals verified.
- Playbook approval remains researcher/Approver-only.
- Evidence hashes remain integrity checks, not authenticity proofs.

## 9. Registry and traceability reconciliation

- Registry regenerated: 353 entries; 18 COMPLETE, 334 PARTIAL, 1 MISSING; 204
  local-real, 132 synthetic/mock, 16 disabled, 1 blocked; 347 approved, 6
  deferred. `--check` exits 0.
- `UI01`–`UI06` remain `PARTIALLY_IMPLEMENTED` with Phase 9 test evidence; the
  existence of the console does not promote them.
- Ledger and inventory are generated artifacts, reproducible with
  `python scripts/phase10_audit.py`.

## 10. What remains unverified or blocked

- No live target, DNS, browser, provider, mailbox, MCP, cloud, or submission
  behaviour exists; nothing about live behaviour is verified.
- Semantic reasoning is deterministic; HE04 independence remains
  “separate code path, same Evidence basis”.
- Four subclasses are not mock-representable (`INJ-03`, `INJ-10`, `BRW-03`,
  `BRW-05`); two are observation-only (`MIS-01`, `MIS-03`).
- OS-level isolation and production service supervision do not exist.
- 315 requirements remain partial by design of the phase; closing them requires
  either broad feature work or researcher decisions.
- Researcher decisions still required: `DDR-02`, `DDR-03`, `DDR-05`, `DDR-07`,
  `RWA09`, and any decision to enable live adapters.
- The console is a single-researcher loopback application; multi-user and SSO
  remain unverified and unimplemented.

## 11. Test results

### Full suite

- Command: `PYTHONPATH=src ./scripts/test.sh`
- Tested code commit: **`a39b954`**
- Result: **`Ran 472 tests in 3142.214s`, `OK`, exit 0**
- Log: `/tmp/opencode/full-suite-phase10.log`
- Previous baseline: 444 tests at `eb5a4fa`; this phase adds 28 tests
  (`tests/test_phase10_audit.py`).

### Targeted suites (all exit 0)

| Scope | Tests | Runtime |
|---|---|---|
| Registry / adapters / Phase 5 UI / Phase 10 | 47 | 48.545s |
| Phase 6 / Phase 7 / execution / stateful | 35 | 119.550s |
| Phase 10 / adapters (after boundary fix) | 38 | 36.004s |

### Other checks

- `scripts/architecture_registry.py --check` → exit 0, 353 entries.
- Ledger regeneration is deterministic; counts unchanged after the final code
  commit.
- Source scan found no target-facing network client; the only sockets are the
  local AF_UNIX broker and the loopback HTTP server.
- No live operation was attempted during any test.

## 12. Final state

| Item | Value |
|---|---|
| Tested code commit | `a39b954` |
| Branch | `main` |
| Working tree | clean after the documentation commit |
| Upstream | `origin/main`; ahead, nothing pushed (exact count in `git status -sb`) |
| Diff since `bac331f` (tested code) | 12 files, +2,768/−199 |
| Modules / source lines | 101 / 50,411 |
| Test files / test lines | 30 / 21,467 |
| Registry | 353 entries, `--check` exit 0 |

The documentation commit immediately follows the tested code commit and changes
only audit/ledger documents; no code changed after the full-suite run.
