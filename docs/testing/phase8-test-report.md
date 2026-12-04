# Phase 8 Test Report

## Baseline

- Starting HEAD: `5aae84f`
- Prior verified suite: 340 passed, 1880.322s, exit 0
- Phase 8 targeted tests were run before the final full suite.

## New tests

`tests/test_phase8_playbooks.py` now has 5 tests:

1. Local source snapshot persistence/review and source-quality reporting.
2. Approved Playbook selection and translation into ordered Test Plan steps and
   acceptance criteria; unapproved Playbook exclusion; no execution authority.
3. Invalid source reference and duplicate Playbook content rejection.
4. RA17 specialist roster assignment/lifecycle and no-execution-authority.

`tests/test_phase8_lead_intelligence.py` has 8 tests covering Lead lifecycle
transitions, integrity/ownership rejection, dashboard visibility, Orchestrator
finding linkage, multiple-Hypothesis reuse and reopening, transition
idempotency with Evidence snapshots, decision-time tamper detection, and the
confirm-requires-hypothesis-link guard.

`tests/test_phase8_feature_review.py` adds 5 tests for independent
reconstruction persistence, model/Evidence divergence, invalid checkpoint
downstream effects, follow-up reconstruction plus re-review, and foreign
investigation blocking.

`tests/test_operations.py` adds 1 regression test asserting a single dispatch
drains a 150-event backlog to reach a tail lifecycle event (the previous
100-event batch could starve it).

Final clean run:

- Tests run: 352
- Passed: 349
- Failed: 0
- Errors: 0
- Runtime: 2174.517 seconds
- Exit code: 0
- Command: `./scripts/test.sh`
- Log: `/tmp/zetsu-phase8-lead-final.log`
- Markers: `Ran 349 tests in 2174.517s`, `OK`, `EXIT:0`
- Passed: 345
- Failed: 0
- Errors: 0
- Runtime: 2109.512 seconds
- Exit code: 0
- Command: `./scripts/test.sh`
- Log: `/tmp/zetsu-phase8-followup-final.log`
- Markers: `Ran 345 tests in 2109.512s`, `OK`, `EXIT:0`

## Targeted results

| Area | Result |
|---|---|
| Phase 8 Playbook tests (3) | PASS |
| Phase 7 integration (6) | PASS |
| Phase 6 integration/class fixtures | PASS |
| Phase 5 security/adapters/execution | PASS |
| Registry/class/UI tests | PASS |

## Final full-suite result

Final clean run:

- Tests run: 344
- Passed: 344
- Failed: 0
- Errors: 0
- Runtime: 1979.074 seconds
- Exit code: 0
- Log: `/tmp/zetsu-phase8-specialist-final.log`
- Markers: `Ran 344 tests in 1979.074s`, `OK`, `EXIT:0`

## Test-quality notes

- Playbook approval is exercised through the actual role-gated lifecycle.
- The Test Plan test asserts real translated steps and acceptance data, not only
  selection events.
- Unapproved Playbook exclusion is asserted.
- Source snapshot tests use a clearly local synthetic snapshot, not fabricated
  external source content.
- Specialist tests cover all ten definitions, REST/GraphQL assignment,
  role-specific work products, paused-assignment refusal, and no execution
  authority.
- Playbook execution test asserts durable step-level provenance, including
  approved version hash and source snapshot hash, after the real
  policy/execution path.
- Provenance rejects unknown plan/attempt/operation/Evidence context.
- Orchestrator consumption creates traceable advisory follow-up actions.
- Specialist follow-up actions are applied into real testable hypotheses;
  duplicate/stale/invalid actions are rejected.

## Wave 1 — defect-remediation tests

Wave 1 fixed nine defects that the earlier reports had recorded only as
limitations. Six new tests were added and defect-encoding assertions were
updated, so the old broken behaviour is now asserted *against*.

| Defect | Test evidence |
|---|---|
| `state`/`review_outcome` separation | Gap detection asserts a missing `review_outcome`, not a missing `state` |
| Reconstruction independence | Asserts `DETERMINISTIC_SEPARATE_CODE_PATH_SAME_EVIDENCE_BASIS` |
| Feature-review gap branch | Asserts the intended check now fires |
| Attempt grouping per hypothesis | Asserts both attempts for a hypothesis are retained |
| `DISPROVEN` without conclusive attempt | Asserts the flag, the `REOPEN` proposal, and the unknowns record |
| Duplicate follow-up emitter | Asserts a single consumed `CONTINUE_FEATURE` |
| `REOPENED` state | Asserts persisted states are all declared |
| Durable proposals | Asserts `proposals_json` persistence and no auto-creation |
| Dispatcher starvation | 150-event backlog drained by one dispatch in `test_operations.py` |

Targeted result at `7750a56`: 107 passed (1433.850s) across
`test_operations`, `test_phase8_feature_review`, `test_phase8_lead_intelligence`,
`test_mock_pipeline`, `test_knowledge_workflow`, `test_phase0`.

## Wave 2 — class coverage tests

`tests/test_phase8_class_sweep.py` (10 tests):

1. Full sweep: every fixture ends `CONFIRMED` with vector advancement.
2. A sweep produces findings but drafts no reports.
3. A second sweep is idempotent (`ALREADY_ATTEMPTED`).
4. Subset sweep by class key.
5. Unknown class key is rejected.
6. A decoy Hypothesis scoped to another subclass is not reused.
7. CLI `class-coverage` exit codes.
8. Fail-closed on a non-`ACTIVE` Engagement.
9. A denial is reported as JSON (`status: DENIED`, `sweep_executed: false`, exit
   1) rather than an uncaught traceback, and consumes no attempts.
10. Fail-closed when Recon is missing.

`tests/test_phase8_class_coverage.py` (7 tests): taxonomy/fixture/readiness/
coverage declarations agree; every declared fixture is runtime-supported;
non-representable subclasses have no fixture and do have a reason; secure mode
blocks the live payload.

`tests/test_phase2_web_security.py` guard retargeted from `AUTH-06`/`AZ-03` to
genuinely non-representable `INJ-03`/`BRW-05`, and now also asserts `AZ-03` is
accepted (it is covered via the shared runtime).

Clean live sweep on the final tree (`/tmp/opencode/sweep-proof`, fresh
Engagement, Recon only, no prior pipeline):

| Measurement | Value |
|---|---|
| Findings and reports before the sweep | 0 and 0 |
| Classes requested / completed / not completed | 32 / 32 / 0 |
| Conclusions | `CONFIRMED`: 32 |
| Statuses | `SUPPORTED`: 32 |
| Positive verification advance | `MOCK_TESTED`: 17, `INTEGRATION_TESTED`: 15 |
| Findings after the sweep | 32 |
| Reports after the sweep | 0 |
| Second run | exit 0, 32 completed, still 32 attempts (idempotent) |

Negative direction is covered by `test_secure_runtime_blocks_every_fixture`
(32/32 `NOT_SUPPORTED` under `secure=True`). Fail-closed CLI behaviour was
reproduced live on an `AWAITING_RESEARCHER` Engagement: `status: DENIED`,
`sweep_executed: false`, exit 1, no traceback.

Wave 2 targeted runs:

| Suite | Result |
|---|---|
| `test_phase8_class_sweep` | 9 passed |
| `test_stateful_phase1`, `test_phase2_web_security`, `test_phase3_campaign`, `test_phase8_class_sweep`, `test_phase8_class_coverage`, `test_phase5_classes`, `test_phase6_integration`, `test_phase7_integration` | 76 passed, 459.867s |
| `test_operations`, `test_phase8_feature_review`, `test_phase8_lead_intelligence`, `test_mock_pipeline`, `test_knowledge_workflow`, `test_phase0` | 107 passed, 1433.850s |

## Wave 3 — RA21 shared tool/MCP catalog tests

`tests/test_ra21_tool_catalog.py` (12 tests):

1. A local read-only tool executes, returns real data, and is audited; the audit
   record contains argument keys but not values.
2. Missing permission is denied centrally and audited with
   `reason=missing_permissions`.
3. Unknown tool is denied **and** audited (`kind: UNKNOWN`,
   `reason: unknown_tool`) through both entry points.
4. Undeclared arguments are rejected (a caller cannot inject `_store`).
5. External MCP call through both `call` and `call_mcp` is disabled; denials are
   audited.
6. An external tool cannot be given a handler, and a local tool cannot declare
   network access.
7. Catalog reports Mock-Only and lists contracts.
8. The MCP adapter category cannot fabricate a success while DNS still answers.
9. Cross-Engagement lookup is denied, and a non-existent Engagement is denied.
10. `evidence_digest` matches the store's own `read_verified` digest and length.
11. Every contract is declared before use.
12. CLI `tools list|call|boundary` is reachable and reports denial honestly.

`tests/test_phase5_adapters.py` grew from 7 to 10 tests with a
`FailClosedCategoryTests` class: the external-research adapter refuses all of
`search`/`cite`/`ingest` and emits no completion event; the MCP adapter refuses
both operations; and a category with a real synthetic runtime still answers, so
the refusals are specific.

Wave 3 targeted runs: 18 passed (9.506s) for `test_ra21_tool_catalog` +
`test_phase5_adapters`; 30 passed (208.319s) for
`test_phase3_campaign`/`test_phase6_integration`/`test_phase7_integration`/
`test_phase8_class_coverage`; 35 passed (160.746s) for
`test_phase5_classes`/`test_stateful_phase1`/`test_mock_pipeline`/
`test_knowledge_workflow`.

CLI proof against a live local Engagement:

- `tools list` → 4 contracts, external one `callable: false`.
- `tools call ... mcp:external --permission mcp:external` → `DISABLED`,
  `external_effect: false`, exit 1.
- `tools call ... coverage_lookup --argument subclass_id=INJ-04` →
  `COMPLETED`, exit 0.
- Same call without the permission → `DENIED`, exit 1.
- `tools boundary` → `mock_only: true`, external tool listed as having no
  executor.

## Wave 4 — CLS-CLOUD / MIS-03 tests

`tests/test_cls_cloud.py` (14 tests):

`StoragePolicyObservationTests` — public principal detected as public read; a
scoped IAM principal is not public; a write-only grant does not confer read; a
wildcard action grants both; `Deny` statements do not grant; malformed documents
and blank bucket names are rejected; the digest is deterministic and changes
with the policy.

`CloudObservationServiceTests` — the observation persists as verifiable
Evidence with `network_request_sent=false` and one
`CLOUD_OBSERVATION_RECORDED` event; live inventory raises `AdapterDisabled`; a
missing Engagement is rejected; the returned digest equals the Evidence
`sha256`.

`Mis03ReadinessTests` — `MIS-03` is `OBSERVATION_ONLY` with a reason naming both
the observation layer and the blocked live collection; the coverage vector stays
`NOT_IMPLEMENTED` and executable claim coverage still rejects `MIS-03`; the
readiness summary lists it under `observation_only`, not
`not_mock_representable` or `unsupported`.

Targeted run: 64 passed (53.141s) across `test_phase5_classes`,
`test_phase8_class_coverage`, `test_stateful_phase1`, `test_phase0`,
`test_ra21_tool_catalog`, `test_cls_cloud`.

## Wave 5 — truthful D06 blocked state tests

`tests/test_phase5_registry.py` now asserts:

- `D06` is `BLOCKED`/`APPROVED` and its behavior text states that the adapter
  refuses instead of fabricating a result.
- `RA21` is `PARTIAL`/`LOCAL_REAL_IMPLEMENTATION`, while `RA21.03` (the "MCP
  remains disabled" child) is `DISABLED`, so a narrower child cannot inherit a
  broader parent claim.
- `RWA09` stays `DEFERRED_BY_RESEARCHER` and all four DDR decisions stay listed.

Registry generated with `scripts/architecture_registry.py --write`;
`--check` exits 0 with 353 entries.

## Full-suite results observed during this increment

| Tree | Result |
|---|---|
| All five waves committed (`4163659`) | `Ran 411 tests in 3007.772s`, `OK`, exit 0 |
| Final tree (`HEAD`) | recorded in the consolidated report; run after the CLI denial fix and the two added regression tests |

The `411` run included every wave 1–5 code change. It was superseded only because
two regression tests were added afterwards (attempt retention, CLI denial
output), so the final tree was re-run in full.

## Test-quality notes (waves 1–5)

- Every Wave 3–5 behaviour is proven through the real code path, not by
  inspecting declarations: tools execute and are audited, the MCP tool is
  disabled through both entry points, the policy evaluator returns specific
  public/non-public verdicts, and the D06 adapter emits no event on refusal.
- Negative and adversarial cases are included rather than only happy paths:
  unknown tool, missing permission, undeclared argument injection, cross-
  Engagement lookup, non-existent Engagement, external handler smuggling, a
  local tool declaring network access, malformed policy documents, `Deny`
  statements, write-only grants, and a decoy Hypothesis scoped to another
  subclass.
- Idempotency is asserted at both the sweep level (`ALREADY_ATTEMPTED`) and the
  Lead lifecycle level (deterministic event keys).
- Fail-closed behaviour is asserted for non-`ACTIVE` Engagements, missing Recon,
  and live cloud inventory.
- No test weakens an earlier assertion to accommodate new code; the only
  retarget was the phase2 coverage guard, which now checks genuinely
  non-representable subclasses and additionally asserts a shared-runtime
  subclass is accepted.