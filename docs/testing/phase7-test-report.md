# Phase 7 Test Report

## Baseline

- Start HEAD: `dc73fd5`
- Command: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`
- Log: `/tmp/zetsu-phase7-baseline.log`
- The baseline process overlapped Phase 7 implementation edits and was stopped
  after 70 passing tests and 0 failures; it is not a valid clean-tree baseline.
  The Phase 6 final clean run (334 passed) is the prior verified baseline.

## New Phase 7 tests

`tests/test_phase7_integration.py` adds 6 tests:

- cross-process cancellation through the shared store;
- two-process single-owner scheduler lease;
- role context changing generated claim dimensions;
- local health CLI and Mock-Only status;
- all class fixtures readiness-supported;
- queued scheduler-job cancellation.

Phase 6 class coverage test now exercises 15 fixtures rather than 8.

## Targeted results

| Area | Result |
|---|---|
| Phase 7 integration (6) | PASS |
| Phase 6 integration (11, including 15 fixtures) | PASS |
| Phase 5 security/adapter/execution | PASS |
| Class/registry tests | PASS |
| Health CLI smoke (`./scripts/zetsu health`) | PASS |

## Final full-suite result

Final clean run:

- Tests run: 340
- Passed: 340
- Failed: 0
- Errors: 0
- Runtime: 1880.322 seconds
- Exit code: 0
- Command: `./scripts/test.sh`
- Log: `/tmp/zetsu-phase7-final-clean.log`
- Markers: `Ran 340 tests in 1880.322s`, `OK`, `EXIT:0`

## Test-quality notes

- Cross-process cancellation uses a real spawned process and the shared
  persisted store, not a process-local context only.
- Scheduler claim test uses two spawned processes and a barrier.
- Class fixture tests cover positive, secure-negative, invalid-marker, claim,
  Evidence, verification, coverage, and readiness paths.
- No existing regression tests were removed or weakened.
