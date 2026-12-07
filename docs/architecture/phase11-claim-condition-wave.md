# Phase 11: claim-condition integrity checkpoint

This is a narrow implementation wave, not an architecture completion report.
The historical Phase 10 ledger and registry are unchanged; no requirement is
promoted to complete on the basis of this work.

## Baseline reconciliation

The session began at `75c877dc2d901a15fdae60ab5868feedb5e925ed` on
`main`, with `origin/main` 38 commits behind and no commits behind upstream.
The working tree already contained modifications to `feature_review.py`,
`tool_catalog.py`, their tests, and an untracked Phase 11 checkpoint. Those
changes are not attributed to this wave and must be preserved.

The retained Phase 10 log `/tmp/opencode/full-suite-phase10.log` records
472 tests in 3142.214 seconds, exit 0. It contains 28 tests from
`test_phase10_audit.py`, which is also the number in the committed source;
the audit's 27 was stale, not a 28th test elsewhere. The code at the tested
commit `a39b954` is an ancestor of the starting HEAD; the intervening diff is
documentation only.

The inventory generator counts `len(text.splitlines())` for each top-level
`src/research_core/*.py` file, not `wc -l`. At `a39b954` there were 101
modules, 50,414 logical lines and 50,411 newline characters; three files had
no trailing newline. The committed inventory in that same commit says 50,393:
it was generated before the final source edits in that commit. The later
documentation commit regenerated the inventory at 50,414; no code change
after `a39b954` is needed to explain the discrepancy. In the working tree at
this checkpoint, including pre-existing changes, the corresponding totals are
50,456 logical lines and 50,454 newline characters. Historical artifacts are
not rewritten to represent the dirty tree.

The 353-entry historical ledger has 315 `PARTIALLY_IMPLEMENTED`, 19
`BLOCKED_OR_DEFERRED`, 18 `FULLY_IMPLEMENTED`, and one `MISSING`. Its 19
weak-evidence entries consist of 14 implementation ADRs, four deferred
researcher decisions and D06. An ADR decision record is not a runtime
capability, and a deferred decision is not an implemented behavior. The
historical rule-generated classifications are not a behavioral completeness
assessment. A full architecture-source-to-atomic-behavior crosswalk and an
independent examination of the 315 partial entries remain outstanding.

## Wave: claim condition semantics and task output failure handling

* **Approved behavior:** v0.7 §§34–35 and SHE05–SHE07 require narrowly scoped,
  Evidence-backed conclusions and preservation of uncertainty; v0.8 §45 and
  RR require usable agent task outcomes and recoverable failures.
* **Existing path:** the Hypothesis Engine invokes
  `ConclusionVerificationService.verify`; it calls
  `evaluate_attempt_adequacy` and compares mapped attempt Evidence against
  declared conditions. The existing `AgentRuntime.run_task` persists handler
  outputs and task attempts. Both are reused; no new control plane is added.
* **Change:** claim condition evaluation distinguishes a missing field from an
  explicit JSON null, and JSON booleans from numbers; empty condition maps do
  not establish a conclusion. Task handlers must return a JSON object that can
  be serialized without non-finite numbers, otherwise the existing failure
  path records `FAILED` rather than leaving the task running on a serialization
  error or treating an unusable output as completed.
* **Acceptance exercised:** `tests/test_claim_condition_integrity.py` checks
  missing/null, numeric/boolean, and empty-condition cases through the public
  condition-classification function. `test_operations.py` checks invalid task
  outputs, persisted failure and attempt history. These do not establish
  semantic reasoning quality, independent verification, or a complete research
  lifecycle. The full suite is required before considering this wave tested.
* **Remaining:** deterministic matching is not independent semantic reasoning;
  a hash verifies integrity against recorded bytes, not authenticity. Feature
  reconstruction, Evidence ownership/association, provider independence,
  verifier provenance, hypothesis versions, adversarial integration, scheduling,
  autonomous continuation, and multi-round behavior need deeper investigation.
  Caller-supplied shared-tool permissions are not a trusted authority boundary.

## Wave: specialist assignment Engagement boundary

* **Approved behavior:** RA17 specialist assignment and v0.8 DA06/GI08
  Engagement isolation. `Orchestrator` calls `assign_for_feature`, runs
  assignments, and consumes advisory work products; specialists do not gain
  Execution Engine authority.
* **Change:** `SpecialistOrchestrationService.assign_for_feature` now checks
  Feature ownership inside the same immediate transaction as assignment
  creation, before writing assignments or the creation audit event. Previously
  a foreign Feature could be persisted in an assignment even though work
  production rejected it later.
* **Verification:** the focused foreign-Feature rejection and existing
  specialist lifecycle tests passed (2 tests, 6.010 seconds). This tests
  local Store/service behavior, not OS isolation or model reasoning.
* **Integration:** work products now carry their verified Feature Evidence ID
  and digest. Follow-up checks the product's original proposals and current
  Feature Evidence and calls an actual Hypothesis Engine entry point. The
  resulting advisory candidate is `NEEDS_CONTEXT`/`UNRESOLVED`, has no
  invented account or HTTP method, and cannot receive a Test Plan until its
  context has been addressed. The original path called a nonexistent method
  and silently blocked work under a blanket exception handler.
* **Remaining:** specialist results are deterministic; reconstructing a
  meaningful test context, confirming method and roles, and validating
  proposals against underlying observations need additional work before
  calling this genuine dynamic specialization. These changes do not promote
  RA17 to complete.

## Wave: context-blocked hypothesis scheduling

* **Approved behavior:** v0.7 §35.4–35.7 requires preserving a hypothesis when
  context is missing rather than guessing, and scheduling only a testable claim;
  §34.4/§35.5 requires evidence-driven, explainable prioritization.
* **Change:** adaptive allocation excludes `NEEDS_CONTEXT` (and other
  non-testable lifecycle states) from testable ranking and reports those
  hypotheses separately in `context_blocked`. The campaign portfolio planner
  emits an advisory `REVIEW_HYPOTHESIS` for a context-blocked hypothesis rather
  than a `CREATE_TEST_PLAN`; it does not create a `REVISE_OR_REOPEN` proposal
  merely because context is absent. Test Plan creation already fails closed.
* **Verification:** campaign tests cover a `NEEDS_CONTEXT` hypothesis that is
  neither planned nor executed and remains unchanged. They are local
  deterministic checks, not proof of adaptive research effectiveness.
* **Gap:** there is no implemented `NEEDS_CONTEXT` resolution workflow that
  establishes roles, operation class, method, or test plan inputs. The system
  preserves the candidate but currently requires external context to make it
  testable.
* **Resolution path:** `HypothesisEngine.resolve_missing_context` is the explicit
  bridge. It accepts only a `NEEDS_CONTEXT` hypothesis, requires a precise
  claim scope that passes the same structural validation used for testability,
  requires Engagement-owned Evidence, applies the revision as a new version,
  and moves the hypothesis to `READY_FOR_TESTING`. It does not infer accounts
  or methods from the specialist proposal. The supplied scope is an input to
  be validated, not an approved automatic inference.
* **Entry point and authorization:** the campaign planner emits a separate
  `RESOLVE_CONTEXT` proposal for these candidates. Only a signed
  RESEARCHER/APPROVER identity bound to the Engagement may apply it, and the
  CLI `intervention revise --claim-scope-file` accepts the validated scope.
  Applying the action re-checks that the action and hypothesis belong to the
  Engagement. The same check now also protects `reopen`, which previously
  authorized the identity but did not re-check hypothesis ownership.
* **Revision Evidence boundary:** `Store.update_hypothesis` now validates
  updated Evidence ownership inside the write transaction. A revision naming
  foreign or missing Evidence leaves the hypothesis unchanged.
* **Verification ordering:** the retained full-suite log showed one failure in
  the knowledge-workflow coverage test. Investigation found that
  `latest_conclusion_verification` tied same-second records by random UUID.
  It now uses insertion order (`rowid`). A focused regression test and the
  previously failing test both pass. The failed run remains contaminated by
  concurrent source edits and is not presented as a clean final result.

## Dependency direction and decisions

The next dependency-ready work is to examine authorization and
claim/Evidence/version binding, then validate how independent reconstruction
and specialist outputs affect Orchestrator-controlled multi-round work.
Recon readiness, execution isolation, recovery and reporting need their own
integration evidence. No capability may bypass the Orchestrator or Execution
Engine. `DDR-02`, `DDR-03`, `DDR-05`, `DDR-07`, `RWA09` and `RWA09.01`
remain researcher-owned. External operations remain disabled and were not
performed in this wave.
