# Phase 6 Test Report

## Baseline

Before Phase 6 code changes:

- Start HEAD: `7be660a`
- Command: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`
- Log: `/tmp/zetsu-phase6-baseline.log`
- Baseline result: 323 tests, 1959.370s, exit 1.
- The single failure was `test_committed_registry_matches_generator`, caused by
  Phase 6 registry-source edits made while the baseline process was running. It
  is a concurrent-edit artifact, not a clean-tree baseline result. Targeted
  rechecks and the final clean suite are authoritative.

## Phase 6 tests

`tests/test_phase6_integration.py` adds 11 tests:

- adapter-backed target execution;
- scheduler leases, dedup, notifications;
- stale lease recovery;
- paused-Engagement scheduling rejection;
- cooperative cancellation during runtime;
- positive class fixture behavior for eight subclasses;
- secure class negative behavior;
- invalid synthetic payload rejection;
- report traceability;
- checkpoint scheduler/notification inclusion;
- scheduler/notification dashboard and CLI exposure.

Existing Phase 5 tests and all prior lifecycle tests are retained.

## Targeted results

| Area | Result |
|---|---|
| Phase 6 integration (11) | PASS |
| Phase 5 security (12) | PASS |
| Phase 5 adapter/execution/handoff (23) | PASS |
| Phase 5 classes/registry (10) | PASS |
| Phase 5 UI | PASS |
| Full demo and report-profile checks | PASS |

## Final full-suite result

Final clean run:

- Tests run: 334
- Passed: 334
- Failed: 0
- Errors: 0
- Runtime: 1723.999 seconds
- Exit code: 0
- Command: `./scripts/test.sh`
- Log: `/tmp/zetsu-phase6-final-clean.log`
- Markers: `Ran 334 tests in 1723.999s`, `OK`, `EXIT:0`

## Test-quality notes

- The adapter-path test checks actual Evidence request provenance, not merely
  registry construction.
- Scheduler tests exercise lease expiry, duplicate dedup, paused Engagement
  rejection, and persisted notifications.
- Cancellation test interrupts a running multi-step mock runtime and verifies
  partial-state Evidence and acknowledgement.
- Class tests exercise positive and secure-negative paths for every implemented
  fixture and verify coverage update for path traversal.
- Existing regression tests were retained; one Phase 5 class test was updated
  because SRF-01 is now implemented (the unsupported assertion moved to
  SRF-06).
