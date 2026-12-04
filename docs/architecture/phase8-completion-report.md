# Phase 8 Completion Report — Mock-Only Architectural Realization

This report records what was actually built and verified in the final Phase 8
increment. It is written to be checkable: every claim names the code path, the
test, or the command output that supports it. Where something is still not real,
it says so.

**Verdict: `NOT_READY_FOR_POST_MOCK_INTEGRATION`.** No live target, DNS,
browser, mailbox, model provider, MCP server, external research source, external
Evidence store, or report submission was enabled. No production-readiness claim
is made.

## 1. Constraints that bound the work

- Strict Mock-Only: no external HTTP/DNS/browser, no external models or
  providers, no IMAP/mailbox, no external accounts, no external Evidence
  storage, no report submission, no live state-changing execution.
- The v0.7 specification and the v0.8 addendum are cumulative; later explicit
  researcher decisions override older wording. Deferred decisions `DDR-02`,
  `DDR-03`, `DDR-05`, `DDR-07`, `RWA09` were preserved, not silently resolved.
- Orchestrator remains the sole control plane; Execution Engine remains the sole
  execution authority; policy, capability, approval, and broker boundaries were
  not weakened.
- Only a researcher/Approver can approve a Playbook. No auto-approval was added.

## 2. Starting point and end state

| | Start of this increment | End of this increment |
|---|---|---|
| HEAD | `5aae84f` | see §9 |
| Modules | 96 | 99 |
| Source LOC | ~46,300 | 47,895 |
| Test LOC | ~17,900 | 19,595 |
| Test files | 27 | 28 |
| Registry entries | 353 (partially stale) | 353, reconciled |
| Full suite | 349 passed | see §12 |

The increment was deliberately organized as six waves so each piece could be
verified before the next depended on it.

## 3. Wave 1 — nine Phase 8 audit defects, fixed

These had previously been recorded as limitations. They are now fixed and
regression-tested, with the defect-encoding assertions inverted so the old
behaviour cannot return.

1. **Review state vs. operational state.** `state` and `review_outcome` shared one
   column. Now separate; `state` is derived through
   `_OPERATIONAL_STATE_BY_REVIEW_OUTCOME`, and gap detection is keyed on a missing
   `review_outcome`.
2. **False independence claim.** The Feature Review reported itself as
   independent while re-reading the same Evidence with a second deterministic
   path. It now reports
   `DETERMINISTIC_SEPARATE_CODE_PATH_SAME_EVIDENCE_BASIS`, and the semantic
   limitation is stated in the report.
3. **Dead gap branch.** An unreachable branch in feature-review gap detection was
   replaced with the intended check.
4. **Attempts collapsed to last-wins.** A hypothesis with two attempts only kept
   the last, so a contradicting attempt could be hidden. Attempts are now grouped
   per hypothesis (`dict[str, list[...]]`).
5. **`DISPROVEN` without a conclusive attempt.** A claim could be dismissed by an
   `INVALID_TEST`/`BLOCKED_BY_POLICY`/`EXECUTION_ERROR` attempt. Such claims are
   now flagged, a `REOPEN` proposal is recorded, and
   `disproven_claims_have_conclusive_attempt` is reported. Blocked/invalid
   attempts are surfaced as unknowns.
6. **Duplicate unconsumed follow-up emitter.** `adaptive.py` emitted a second
   `CONTINUE_FEATURE` that nothing consumed. Removed.
7. **`REOPENED` not declared.** Added to `FeatureState`; persisted states are
   asserted against the declaration.
8. **Advisory proposals had no durable home.** `HYPOTHESIS`/`REOPEN` proposals now
   persist in `proposals_json` (schema + migration) and are never auto-created.
9. **Dispatcher starvation.** The 100-event default batch could strand a tail
   lifecycle event. `DEFAULT_DISPATCH_LIMIT` is now 1000 (still bounded) with a
   150-event regression test.

## 4. Wave 2 — subclass-level class coverage that actually runs

The previous class story was 15 fixtures and hand-maintained lists. It is now
data-driven and end-to-end.

**Single source of truth.** `class_mock.py` holds 32 `ClassFixture` entries with
`evidence` and `secure_control` fields, and `mock_targets.py` generates its
endpoints from the same table. Adding a subclass is a pure-data change.

Fixture spread by class: Injection 8, Misconfiguration 5, Browser security 4,
Authentication 3, Broken access control 2, Business logic 2, Cache poisoning 1,
CSRF 1, Deserialization 1, File handling 1, Open redirect 1, Path traversal 1,
SSRF 1, XXE 1.

**Real coverage path.** `class_coverage.py` (`ClassCoverageSweep`) drives every
fixture through: claim scope → Test Plan → Attempt → `ExecutionEngine` → Evidence
→ `VerificationEngine` → conclusion → coverage update → learning. It:

- refuses to run unless the Engagement is `ACTIVE` and policy-approved;
- is idempotent (`ALREADY_ATTEMPTED`), with no duplicate attempts on re-run;
- reuses only a Hypothesis whose stored claim scope actually matches the
  fixture, so a decoy hypothesis cannot be credited;
- records learning on a verified finding independently of report drafting.

CLI: `class-coverage <engagement_id> [--class-key ...]`, exit 1 when anything is
incomplete.

**Derived, not declared.** `class_readiness.py` builds `_SUPPORTED` from
`FIXTURE_SUBCLASSES`, adds 15 shared-runtime subclasses, and declares 4
genuinely non-representable ones with reasons. `coverage.py` seeds `_IMPLEMENTED`
from the fixture table with `setdefault`, so a seeded vector can never claim
`orchestrator_integrated`/`MOCK_TESTED` from declaration alone; only a real
execute→verify→coverage chain advances it, one step per verified run.

The 53 taxonomy subclasses are partitioned exactly, with no overlap:

| Group | Count | Meaning |
|---|---|---|
| Dedicated fixture | 32 | Runs the class-specific mock runtime |
| Shared runtime | 15 | Exercised via REST/browser/file/GraphQL runtime |
| Observation only | 2 | `MIS-01`, `MIS-03` |
| Not mock-representable | 4 | `INJ-03`, `INJ-10`, `BRW-03`, `BRW-05`, each with a reason |
| **Total** | **53** | |

**Verified live** on a clean Engagement (Recon only, no prior pipeline):

| Measurement | Result |
|---|---|
| Findings / reports before | 0 / 0 |
| Requested / completed / not completed | 32 / 32 / 0 |
| Conclusions | `CONFIRMED` × 32 |
| Statuses | `SUPPORTED` × 32 |
| Verification advance | `MOCK_TESTED` × 17, `INTEGRATION_TESTED` × 15 |
| Findings after | 32 |
| Reports after | 0 (a sweep is not a reporting pass) |
| Second run | exit 0, 32 completed, still 32 attempts |

Negative direction: `test_secure_runtime_blocks_every_fixture` asserts 32/32
`NOT_SUPPORTED` under `secure=True`.

## 5. Wave 3 — RA21 shared tool/MCP catalog under central enforcement

RA21 approved a *shared* catalog, not unrestricted execution. `tool_catalog.py`
implements that distinction.

- Contracts and executors are fixed at construction. A caller cannot supply a
  store, a handler, a permission grant, or a network client through the payload.
- Each call is authorized against: the Engagement must exist, the declared
  permission set must cover the tool, and only declared arguments are accepted.
- Every call and every denial writes one append-only audit event **and** one
  system event, including an attempt to use a name that is not in the catalog
  (`kind: UNKNOWN`, `reason: unknown_tool`). Audit records argument *shape*
  (keys, count), never values. The two intentional exceptions are a malformed
  call context (no Engagement, purpose, or authorization reference) and a
  non-existent Engagement: there is no legitimate record to anchor an audit to,
  so the call is rejected before authorization is attempted.
- Local read-only tools genuinely execute: `feature_lookup`, `coverage_lookup`,
  `evidence_digest`.
- The external MCP tool has no executor *by construction*: `register()` refuses to
  attach a handler to a non-local tool, and a local tool declaring network access
  is rejected.
- The MCP adapter category now denies instead of returning a generic mock
  success, closing the previous route around central authorization.
- Console: `tools list`, `tools call`, `tools boundary`.

Live console evidence:

```
tools boundary
{ "mock_only": true,
  "executable_tools": ["coverage_lookup","evidence_digest","feature_lookup"],
  "external_tools_without_executor": ["mcp:external"] }

tools call <eng> coverage_lookup --permission research:read --argument subclass_id=INJ-04
{ "status": "COMPLETED", "data": {"subclass_id":"INJ-04","mock_runtime_defined":"INTEGRATION_TESTED"},
  "external_effect": false }        # exit 0

tools call <eng> mcp:external --permission mcp:external
{ "status": "DISABLED", "reason": "mcp:external is EXTERNAL_MCP and disabled ...",
  "external_effect": false }        # exit 1
```

## 6. Wave 4 — CLS-CLOUD / MIS-03 observation layer

`MIS-03` was declared "not mock-representable", which was only half true: live
bucket policy needs a provider control plane, but the *observation decision* is
deterministic.

`cloud_observation.py` evaluates a synthetic local storage-policy document:

- detects public principals (`*`, `AllUsers`, `AuthenticatedUsers`);
- distinguishes public read from public write (a write-only grant does not imply
  read, which would overstate impact);
- treats `Deny` statements as non-granting;
- handles wildcard actions;
- stores the observation as verifiable Evidence with
  `network_request_sent = false` and one `CLOUD_OBSERVATION_RECORDED` event.

`MIS-03` is now `OBSERVATION_ONLY` with an explicit reason naming both layers, and
executable claim coverage still refuses to treat an observation as a tested
control decision (the vector stays `NOT_IMPLEMENTED`). `live_inventory` fails
closed because no provider adapter exists.

## 7. Wave 5 — truthful D06 blocked state

The external-research adapter previously returned `MOCK_COMPLETED` for
`search`/`cite`/`ingest`. That was a real loophole: the system could record
research that never happened and treat it as source intelligence.

It now refuses all three operations, emits no completion event, and says why.
The registry prose for `D06` describes the refusal instead of generic matrix
text, and the local methodology agent is explicitly marked as a synthetic
advisory fixture — never external research, never application Evidence.

Registry state was also corrected rather than rounded up:

| Requirement | Before | After | Why |
|---|---|---|---|
| `D06` | BLOCKED | BLOCKED (truthful prose) | No approved external source exists |
| `RA21` | BLOCKED | PARTIAL / `LOCAL_REAL_IMPLEMENTATION` | Shared catalog and local executors are real |
| `RA21.03` | BLOCKED | `DISABLED` | The "MCP stays disabled" child is narrower than its parent |
| `ADP-10` | PARTIAL / DISABLED | PARTIAL / DISABLED | External MCP execution still needs approval |
| `CLS-CLOUD` | MISSING / DISABLED | PARTIAL / `SYNTHETIC_OR_MOCK` | Observation layer is real |

Wave 5 also fixed a CLI defect found during live verification: `class-coverage`
against an inactive Engagement raised an uncaught `PermissionError`. It now
prints `status: DENIED`, `sweep_executed: false`, exits 1, and consumes no
attempts; a test asserts that.

## 8. Architecture registry reconciliation

Generated by `scripts/architecture_registry.py --write`; `--check` exits 0.

| Dimension | Count |
|---|---|
| Entries | 353 |
| Implementation | COMPLETE 18, PARTIAL 334, MISSING 1 |
| Runtime | LOCAL_REAL 204, SYNTHETIC_OR_MOCK 132, DISABLED 16, BLOCKED 1 |
| Governance | APPROVED 347, DEFERRED_BY_RESEARCHER 6 |

The single `MISSING`/`BLOCKED` entry is `D06`, which is genuinely unavailable.
The six deferred entries are the five researcher-deferred decisions plus one
child of `RWA09`.

Registry-weight arithmetic (COMPLETE = 1.0, PARTIAL = 0.5) is
**185 / 353 ≈ 52.4%**; with PARTIAL weighted at 0.65 it is **≈ 66.6%**. This is a
crude completeness indicator, not a readiness measure, and it does not mean the
remaining 48% is uniform work.

## 9. Commits

```
fad98b6 Record final full-suite result and consolidated Phase 8 completion report
642106e Audit attempts to use tools outside the shared catalog
d1318e3 Report class-coverage denial as JSON instead of a traceback
85eaaf6 Reconcile Phase 8 documentation with waves 1-5 and add attempt-retention regression test
4163659 Make D06 external intelligence fail closed and correct its registry state
c5cb85c Add local cloud/storage observation for MIS-03 (CLS-CLOUD)
0b2e5fb Add centrally enforced shared tool/MCP catalog
83290a7 Complete class runtime coverage with a verified subclass sweep
7750a56 Separate review outcome from operational state and make HE04/HE05 findings real
03c3dff Implement HE04/HE05 independent review checkpoint and harden Lead lifecycle
```

Every commit since the Phase 8 start (`5aae84f`) is listed by
`git log --oneline 5aae84f..HEAD`; the range spans 53 files with roughly
+8,400/−330 lines including tests and docs. Nothing was pushed, rebased, or
force-pushed.

## 10. What is genuinely still not done

- **Live capability of any kind.** No HTTP, DNS, browser, mailbox, provider, MCP,
  or report-submission path is enabled. Only fail-closed contracts exist.
- **Genuine semantic reasoning.** All reasoning is deterministic. The Feature
  Review is a separate code path over the same Evidence, not a semantically
  independent agent; Critic/verification criteria are not independently reasoned.
- **Four subclasses** remain not mock-representable and are declared with
  reasons: `INJ-03` (DOM XSS), `INJ-10` (client-side data flow), `BRW-03`
  (clickjacking), `BRW-05` (HTTP request smuggling).
- **Two subclasses** are observation-only: `MIS-01`, `MIS-03`.
- **OS-level isolation** and production service supervision do not exist.
  Same-UID process separation is a documented limitation.
- **Evidence hashes** detect corruption and integrity drift; they are not
  cryptographic authenticity proofs.
- **Registry governance.** Human semantic review of the registry remains open.
- **Deferred decisions** `DDR-02`, `DDR-03`, `DDR-05`, `DDR-07`, `RWA09` remain
  researcher-owned.

## 11. Readiness verdict

`NOT_READY_FOR_POST_MOCK_INTEGRATION`.

The Mock-Only deliverable is substantially complete and verified: the control
plane, execution authority, policy/capability/approval/broker boundaries,
Evidence and independent verification, class coverage, Lead lifecycle, Playbook
governance, specialist roster, Feature Review checkpoint, shared tool catalog,
and cloud observation all execute and are covered by tests.

The full architectural vision is not complete, because its remaining parts are
either prohibited in this phase (live integrations, external intelligence) or
require capabilities the phase cannot provide (semantic reasoning, OS isolation,
live cloud inventory). Those gaps are declared, not hidden.

## 12. Verification evidence

### Full suite

| Run | Tree | Result |
|---|---|---|
| All five waves (`4163659`) | code | `Ran 411 tests in 3007.772s`, `OK`, exit 0 |
| Final tree (`642106e`) | code identical to final `HEAD` (only docs added after) | `Ran 413 tests in 3201.853s`, `OK`, exit 0 |

### Targeted suites (all exit 0)

| Scope | Tests | Runtime |
|---|---|---|
| Phase 8 sweep / coverage / classes / campaign / integration | 76 | 459.867s |
| Operations / feature review / Lead / pipeline / knowledge / phase0 | 107 | 1433.850s |
| RA21 catalog + adapter boundary | 22 | 12.125s |
| Campaign / phase6 / phase7 / class coverage | 30 | 208.319s |
| Classes / stateful / pipeline / knowledge | 35 | 160.746s |
| Registry / adapters / RA21 / CLS-CLOUD / classes / coverage | 55 | 37.914s |
| Feature review / class sweep / RA21 / adapters / registry / CLS-CLOUD | 63 | 130.574s |

### Registry and boundary checks

- `scripts/architecture_registry.py --check` → exit 0, 353 entries.
- `test_committed_registry_matches_generator` passes, so the committed JSON is
  the generator's output, not hand-edited.
- `assert_mock_only()` reports `mock_only: true` with three executable local
  tools and no executor for `mcp:external`.
- New modules contain no network client imports (checked for `socket`,
  `requests`, `urllib`, `http.client`, `aiohttp`, `ssl`, `boto3`,
  `google.cloud`, `azure.`).

### Mutation checks

Two fixes were verified by reintroducing the defect and confirming the test
fails:

- Attempt grouping: restoring last-wins makes
  `test_all_attempts_for_a_hypothesis_are_retained` fail on
  `disproven_claims_have_conclusive_attempt`.
- The earlier class-coverage guard was verified by running the sweep against an
  Engagement left `AWAITING_RESEARCHER`; the CLI now reports `DENIED` and exits 1.

### Reproducing the live sweep proof

```sh
mkdir -m 700 /tmp/sweep-proof
# create + activate an Engagement, approve a Program, run Recon,
# then:
python -m research_core.cli class-coverage <engagement_id> --data-dir /tmp/sweep-proof
```

Expected: 32 requested, 32 completed, all `CONFIRMED`, 32 findings, 0 reports,
and an unchanged attempt count on re-run.
