# Phase 11: verified checkpoint, not architecture completion

## Baseline reconciliation

Starting HEAD `75c877d` was clean on `main`, 38 commits ahead of
`origin/main`. Its code was identical to the tested `a39b954`; the retained
log `/tmp/opencode/full-suite-phase10.log` records 472 tests, OK, exit 0.

There are 101 top-level `src/research_core/*.py` files. At baseline,
`wc -l` counts 50,411 newline characters; Python `splitlines()` counts 50,414
logical lines because `class_coverage.py`, `tool_catalog.py`, and
`cloud_observation.py` have no final newline. The 50,393 inventory was
generated at `a39b954` before later source edits and regenerated in the later
documentation commit. The audit's 27-test count was stale: source discovery
and the final Phase 10 log both contain 28 `test_phase10_audit` cases.

The 353-entry Phase 10 ledger is retained as a historical, rule-generated
index. Its 19 weak-evidence entries are 14 ADRs, four deferred DDRs and D06.
An ADR's completed decision record is not evidence that its runtime capability
is complete. File existence and named tests are not proof of integration,
semantic effectiveness, or full architecture compliance; its classifications
must not be used as such.

## Dependency-ready work and findings

1. **Claim integrity and Evidence ownership first**: concluded claims must
   not influence Feature closure on the basis of an attempt label alone.
   Feature Review now invokes `ConclusionVerificationService` against the
   persisted claim and attempts, requiring `VERIFIED_POSITIVE` or
   `VERIFIED_NEGATIVE` as appropriate. Unsupported conclusions remain in
   place but create a gap and advisory reopen proposal; the reviewer does not
   itself alter hypothesis conclusions. Foreign finding and Evidence inputs
   are refused. An Evidence-digest catalog call also checks Engagement
   ownership before reading.
2. **Authorization boundary under active development**: the baseline accepted
   caller-supplied `ToolCall.granted_permissions`. Additional uncommitted work
   in the shared tree now uses a signed identity and operation-bound grants;
   the combined-suite run exercised that work. Its security and integration
   still need independent review; it is an application-level boundary, not a
   defense against arbitrary same-process code.
3. **Provider and review independence**: `AgentRuntime` runs local handlers;
   `LocalDeterministicProvider` explicitly makes no reasoning call. Feature
   Review reconstructs via a separate deterministic path over the same
   Evidence. Semantic quality and genuinely independent reasoning remain
   unverified; no external provider was invoked.
4. **Autonomy and broader gaps**: bounded campaign execution, specialists,
   coverage and recovery exist but a complete requirement-by-requirement
   decomposition and multi-round L3 effectiveness proof remain outstanding.
   The Phase 10 registry's 315 PARTIAL entries are not a completed backlog.

## Verification

Focused run before the last added foreign-Evidence test: 52 tests, OK,
65.561 seconds (`tests.test_phase8_feature_review`,
`tests.test_ra21_tool_catalog`, `tests.test_phase10_audit`). Subsequent focused
run: 25 tests, OK, 33.350 seconds (the first two modules). These tests establish
only local behavior. The combined uncommitted working-tree rerun of
`PYTHONPYCACHEPREFIX=/tmp/opencode/pyc ./scripts/test.sh` subsequently ran
518 tests in 5,124.537 seconds, OK, exit 0. Its log is
`/tmp/opencode/zetsu-phase11-suite-final2.log`. It was not run at an identified
commit and concurrent working-tree changes were observed; do not represent it
as an exact-commit or immutable-snapshot verification. The preceding rerun
failed one conclusion-reopening test; the focused regression then passed.

## Decisions and boundaries

No live target, external provider, mailbox, research source, MCP, cloud or
submission operation was enabled. Preserve `DDR-02`, `DDR-03`, `DDR-05`,
`DDR-07`, `RWA09` and `RWA09.01`. Next dependency-ready work includes
independent review of the uncommitted catalog authority and version-bound
conclusion/Evidence changes, then measured multi-round agent/specialist
orchestration using local substitutes.
