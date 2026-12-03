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
