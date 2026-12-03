# Mock-Exit Readiness Checklist (Phase 5 baseline)

> **Phase 7 reassessment:** see
> `docs/architecture/phase7-implementation-report.md` §K. Phase 7 expanded
> class fixtures, cross-process cancellation, scheduler cancellation, health,
> and operations. The final state remains
> `NOT_READY_FOR_POST_MOCK_INTEGRATION`.
>
> **Phase 6 reassessment:** see
> `docs/architecture/phase6-implementation-report.md` §12. Phase 6 adds
> adapter-backed target execution, scheduler/notifications, cooperative
> cancellation, class fixtures, and report traceability, but the final state
> remains `NOT_READY_FOR_POST_MOCK_INTEGRATION` for the reasons recorded there.

This is an architectural readiness assessment, not permission to test live
targets. The default environment remains Mock-Only.

## Gate A — Security Integrity

| Check | Result | Evidence |
|---|---|---|
| Critical/high authority bypass fixed | PASS (local) | GraphQL mutation-as-query is denied; parsed-document classification is enforced |
| GraphQL operation classification adversarially tested | PASS | `tests/test_phase5_security.py` (12 adversarial tests) |
| Policy/Gateway/Execution/Broker semantics consistent | PASS | Shared `graphql_protocol.validate_graphql_intent`; broker payload binds class and digest |
| No self-approval or privilege expansion | PASS | Campaign/service paths cannot self-approve; approvals remain one-use |
| Evidence integrity and ownership enforced | PASS | Existing encrypted store/tests plus `restore_missing` no-overwrite tests |

Residual: the historical `OperationIntent.protocol` field remains in the data
model for compatibility, but it is no longer trusted to establish semantics.
The unapproved-deviation note in ADR-013 should be reconciled in governance.

## Gate B — Architecture Traceability

| Check | Result | Evidence |
|---|---|---|
| Every approved requirement represented | PARTIAL | 254 base IDs + 14 ADRs represented programmatically; prose-only atomic entries added |
| Implementation/runtime/governance separated | PASS | Registry dimensions and validator |
| Missing requirements visible | PASS | Registry counts and supplemental entries |
| Deferred decisions distinguished | PASS | `RWA09`, DDR-02/03/05/07 |
| No silent feature drop | PARTIAL | Source coverage is automated for headings/matrix/ADRs; narrative-semantic review remains a manual governance task |

## Gate C — Integrated Research Lifecycle

| Check | Result | Evidence |
|---|---|---|
| Recon Handoff consumed by Hunting | PASS | Planner reads persisted handoff, detects stale/missing/invalid, traces decisions |
| Campaign rounds durable and bounded | PASS | Multi-round loop, persisted state, budgets, stop conditions |
| Automatic continuation and controlled termination | PASS (per invocation) | `CampaignLoopService.run`; cross-process scheduler still absent |
| Pause/resume/recovery | PASS (campaign/task state) | Loop controls, interrupted-round resume, in-flight reconciliation |
| Evidence/Hypotheses/Findings/Learning/Revisit connected | PASS (mock) | Existing lifecycle plus campaign probe/report/learning path |

## Gate D — Integration Readiness

| Check | Result | Evidence |
|---|---|---|
| Production adapter contracts for all required categories | PASS | 13 categories in `adapters.py` |
| Mock implementations use the same contracts | PASS for target/mailbox/model/browser | `AdapterBackedRuntime` routes target mock execution through the selected `TARGET_HTTP` adapter; mailbox/model/browser mocks use their contracts. DNS/evidence/program/report adapters remain disabled or local-only |
| Disabled adapters fail closed | PASS | `AdapterDisabled`/`AdapterDenied` tests |
| Secrets isolated | PASS (local) | Secret references, mailbox handles/audit, provider secret filtering |
| Central authorization path for all target traffic | PASS (mock) | Execution Engine + gateway; no live adapter enabled |
| No unauthorized direct egress route | PASS (source inspection) | Adapter module imports no network client; dispatch grants required |

## Gate E — Operational Reliability

| Check | Result | Evidence |
|---|---|---|
| Campaign recovery restart-safe | PASS (campaign) | Interrupted-round resume and checkpoint verification |
| Partial results retained | PASS | Attempt/operation Evidence and recovery-required states |
| Cancellation behavior explicit | PARTIAL | Pre-dispatch/pre-runtime cancellation and cooperative mid-runtime mock cancellation are tested; mid-effect interruption of a live external operation remains absent |
| Duplicate operations controlled | PASS | Idempotency keys and duplicate suppression |
| Resource/termination limits enforced | PASS (loop/scheduler) | Action budgets, max rounds, scheduler limits |
| Researcher controls operational | PASS | Dashboard/web/CLI pause/resume/stop/status |

## Gate F — Verification

| Check | Result | Evidence |
|---|---|---|
| Required tests pass | PASS | Final suite: 323 passed in 1372.158s, exit 0; log `/tmp/zetsu-phase5-tests.log` |
| Critical adversarial tests exist | PASS | `tests/test_phase5_security.py`, loop/recovery/adapter tests |
| Full regression status verified | PASS | `docs/testing/phase5-test-report.md` |
| No test weakened to hide a defect | PASS | New tests assert fail-closed behavior; existing assertions retained |
| Mock-Only safeguards effective | PASS | Adapter boundary tests, source scan, no external adapters |

## Final state

**`NOT_READY_FOR_POST_MOCK_INTEGRATION`**

Reasons:

1. Gate B still needs human semantic review of narrative requirements beyond
   automated heading/matrix/ADR coverage.
2. Gate D still lacks live adapters and consumers for several integration
   categories (DNS, external research, MCP, external evidence storage, report
   submission).
3. Gate E lacks mid-effect cancellation for a live external operation; the
   local scheduler is lease-based but not a production service supervisor.
4. Gate F passed for the Phase 5 suite; Phase 6 final suite status is recorded
   in `docs/testing/phase6-test-report.md`. The remaining unmet gates are B, D,
   and E.

The highest state that may be claimed after resolving gates B/D/E with
explicit residual-risk acceptance is `READY_FOR_CONTROLLED_POST_MOCK_INTEGRATION`.
It is never permission to test an arbitrary live target.
