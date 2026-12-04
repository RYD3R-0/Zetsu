# Defect Registry

| ID | Severity | Component | Status |
|---|---|---|---|
| ZETSU-DEF-001 | High | Egress Broker (`egress.py`) | Fixed, regression-tested |
| ZETSU-DEF-002 | High | Event Dispatcher (`events.py`) | Fixed, regression-tested |
| ZETSU-DEF-003 | Medium | Orchestrator control plane (`orchestrator.py`) | Fixed, regression-tested |
| ZETSU-DEF-004 | High | Agent task runtime (`agent_runtime.py`) | Fixed, regression-tested |
| ZETSU-DEF-005 | High | Task repair classification (`agent_runtime.py`) | Fixed, regression-tested |
| ZETSU-DEF-006 | High | Report reference rendering (`reporting.py`) | Fixed, regression-tested |
| ZETSU-DEF-007 | High | Evidence-operation receipts (`evidence_hypothesis.py`) | Fixed, regression-tested |
| ZETSU-DEF-038 | Medium | Feature review state (`research_store.py`) | Fixed, regression-tested |
| ZETSU-DEF-039 | High | Feature review provenance (`feature_review.py`) | Fixed, regression-tested |
| ZETSU-DEF-040 | Low | Feature review gap detection (`feature_review.py`) | Fixed, regression-tested |
| ZETSU-DEF-041 | High | Hypothesis attempt grouping (`research_store.py`) | Fixed, regression-tested |
| ZETSU-DEF-042 | High | Claim integrity (`claim_integrity.py`, `orchestrator.py`) | Fixed, regression-tested |
| ZETSU-DEF-043 | Medium | Adaptive follow-up (`adaptive.py`) | Fixed, regression-tested |
| ZETSU-DEF-044 | Medium | Feature state declaration (`feature_review.py`) | Fixed, regression-tested |
| ZETSU-DEF-045 | Medium | Advisory proposals (`research_schema.py`, `orchestrator.py`) | Fixed, regression-tested |
| ZETSU-DEF-046 | High | Event dispatcher batch (`research_store.py`) | Fixed, regression-tested |
| ZETSU-DEF-047 | High | MCP adapter (`adapters.py`) | Fixed, regression-tested |
| ZETSU-DEF-048 | High | External-research adapter (`adapters.py`) | Fixed, regression-tested |
| ZETSU-DEF-049 | Medium | Class readiness (`class_readiness.py`) | Fixed, regression-tested |
| ZETSU-DEF-050 | Medium | Tool catalog (`tool_catalog.py`) | Fixed, regression-tested |

## ZETSU-DEF-001 — Egress permit not bound to the operation intent

- **Severity:** High
- **Requirement area:** Execution Authority / Egress Broker; operation binding;
  permit integrity (EA05, EE12, RR03).
- **Affected component:** `src/research_core/egress.py`.
- **Discovery:** Full Mock Integration adversarial permit test.
- **Reproduction:** Authorize a permit for one `OperationIntent`, then call
  `LocalEgressBroker.consume` with a different intent from the same Engagement
  and the same operation id. Before the fix, consumption succeeded because the
  broker checked Engagement and operation id but not the intent contents.
- **Expected:** A permit is valid only for the exact authorized operation intent.
- **Actual (before fix):** A permit could be consumed for a different method,
  URL, purpose, or context within the same Engagement.
- **Impact:** An in-process caller with a valid permit reference could redirect
  the authorized effect to a different intent. Application-level control only,
  but a real operation-binding failure.
- **Fix:** Added `fingerprint` to `EgressPermit`, populated from
  `operation_fingerprint(intent)`, and verified during consumption.
- **Regression test:**
  `test_egress_permit_expiry_reuse_and_mismatch` in
  `tests/test_full_mock_integration.py`.
- **Residual risk:** The broker remains in-process; an attacker able to execute
  arbitrary Python can still bypass it. Out-of-process enforcement is required
  before live egress.

## ZETSU-DEF-002 — Concurrent event dispatch duplicated handler execution

- **Severity:** High
- **Requirement area:** Event-driven orchestration; exactly-once consumer
  semantics; duplicate handling (OR07, DA05).
- **Affected component:** `src/research_core/events.py`.
- **Discovery:** Concurrent dispatch test with a slow handler.
- **Reproduction:** Publish events, create one `EventDispatcher`, and call
  `dispatch` concurrently from two threads with the same `consumer_name`. Before
  the fix, both threads read offset `0` and both invoked the handler for the same
  event.
- **Expected:** One logical event is handled once per consumer name; the durable
  offset prevents replay.
- **Actual (before fix):** Two handler invocations occurred and both dispatchers
  reported handling the same event.
- **Impact:** Duplicate side effects for any event-driven consumer under
  concurrent execution.
- **Fix:** Added a per-consumer `threading.RLock` around offset read, event
  processing, and offset persistence.
- **Regression test:**
  `test_concurrent_event_dispatch_does_not_duplicate_handling` in
  `tests/test_full_mock_integration.py`.
- **Residual risk:** Serialization is per process only. Two processes using the
  same durable consumer offset can still duplicate delivery; a database lease or
  single-consumer process is required for multi-process deployment.

## ZETSU-DEF-003 — Duplicate feature tasks from duplicate Recon publication

- **Severity:** Medium
- **Requirement area:** Orchestration control plane; task idempotency; dependency
  integrity (OR07, D08, RW02).
- **Affected component:** `src/research_core/orchestrator.py`.
- **Discovery:** Fix & Harden Iteration 2 control-plane integration probe.
- **Reproduction:** The control-plane Recon handler published
  `RECON_COMPLETED` while the top-level method also ran Recon and published the
  same event. The event consumer created one feature-task set per event, yielding
  duplicate `control_feature` tasks. Extra tasks failed with
  `Feature already has an investigation`.
- **Expected:** Recon executes once; the event consumer creates exactly one
  feature task per Feature.
- **Actual:** Two Recon publications produced six feature tasks for three
  Features, with three failures.
- **Fix:** Moved Recon execution inside the `control_recon` task and publishes
  `RECON_COMPLETED` exactly once from that task.
- **Regression test:**
  `test_full_demo_is_driven_by_tasks_dependencies_and_events` asserts one Recon
  task, one finalize task, one feature task per Feature, and exact dependency
  edges.

## ZETSU-DEF-004 — Worker crashed when another process won a task claim

- **Severity:** High
- **Requirement area:** Multi-process task reliability; lease contention
  (D08, EE08, OR07).
- **Affected component:** `src/research_core/agent_runtime.py`.
- **Discovery:** Multiprocess task stress test with four workers and eight ready
  tasks.
- **Reproduction:** `run_ready` read a ready task, another worker claimed and
  completed it before this worker acquired the lease, and `run_task` raised
  `ValueError` ("leased", "queued/ready", or "dependencies"). The exception
  escaped `run_ready`, crashing the worker process.
- **Expected:** A lost claim is a normal contention outcome; the worker continues
  with other ready work.
- **Actual:** The worker process terminated, leaving remaining tasks unprocessed.
- **Fix:** `run_ready` catches only the known lost-claim/value errors and
  continues; unexpected exceptions still propagate.
- **Regression test:** `test_multiprocess_task_stress_has_no_duplicate_execution`
  with four spawned workers and eight tasks; all tasks complete exactly once.

## ZETSU-DEF-005 — RuntimeError was auto-classified as a transient retryable failure

- **Severity:** High
- **Requirement area:** Safe task retry/repair; no blind retry of unknown effects
  (OR07, D08, RR03).
- **Affected component:** `src/research_core/agent_runtime.py`.
- **Discovery:** Final acceptance review of retry classification.
- **Reproduction:** A task handler raising `RuntimeError` was classified
  `TRANSIENT_FAILURE` and became eligible for automatic retry even though the
  failure could represent an ambiguous/unknown side effect.
- **Expected:** Only errors with an established safe recovery strategy are
  transient; ambiguous runtime errors require researcher review.
- **Actual:** `RuntimeError` was in the transient set and could be retried.
- **Fix:** Removed `RuntimeError` from the transient set. `PermissionError` is
  checked first as `BLOCKED_BY_POLICY`; unknown errors return
  `NEEDS_RESEARCHER` and are not retryable.
- **Regression test:** `test_task_retry_repair_classification_and_budget` now
  asserts `RuntimeError` yields `NEEDS_RESEARCHER` and retry refusal.

## ZETSU-DEF-006 — Untrusted local report-reference Markdown/HTML rendered unescaped

- **Severity:** High
- **Requirement area:** Report Intelligence, Evidence-backed report integrity,
  untrusted content handling (RWA03/RWA04, UI rendering safety).
- **Affected component:** `src/research_core/reporting.py`.
- **Discovery:** Security iteration against the newly added local report-reference
  ingestion.
- **Reproduction:** Add a local reference whose title/lessons contain
  `<script>alert(1)</script>` or an image `onerror` payload, then draft a report
  that includes reference research.
- **Expected:** Untrusted reference text must not be emitted as raw HTML/Markdown.
- **Actual:** Reference title, source, and lessons were interpolated directly into
  the report body.
- **Fix:** HTML-escape reference title, source, and lessons before insertion.
- **Regression test:** `test_report_reference_markdown_is_escaped`.

## ZETSU-DEF-007 — Newly claimed evidence operation was treated as interrupted

- **Severity:** High
- **Requirement area:** Evidence-driven hypothesis mutation; replay prevention
  and durable operation receipts.
- **Affected component:** `src/research_core/evidence_hypothesis.py`,
  `research_store.claim_hypothesis_operation`.
- **Discovery:** Focused test of the new operation-receipt gate.
- **Reproduction:** First `apply_revision` call created a RUNNING receipt and the
  service immediately classified it as an existing interrupted receipt, raising
  before any mutation.
- **Expected:** A newly inserted receipt is owned by the caller; only a
  pre-existing RUNNING receipt is interrupted.
- **Actual:** All first mutations were blocked as interrupted.
- **Fix:** `claim_hypothesis_operation` now distinguishes `newly_claimed` from
  pre-existing receipts; only pre-existing RUNNING receipts are marked
  INTERRUPTED.
- **Regression test:** `test_evidence_gated_hypothesis_revision_split_and_merge`.

## ZETSU-DEF-008 — Recon rerun duplicated Applications and Features

- **Severity:** High
- **Requirement area:** Research lifecycle integrity, restart/recovery, duplicate
  mutations (RR/OR, Engagement restart behavior).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** End-to-end restart test that resumed an Engagement and reran the
  orchestrator.
- **Reproduction:** Run orchestrator or recon, resume the Engagement, run again.
  `add_asset` deduplicated by origin, but `add_application` and `add_feature`
  always inserted new rows, producing duplicate Features and downstream
  investigations.
- **Expected:** A repeated recon pass reuses existing Applications/Features and
  refreshes their provenance rather than creating duplicates.
- **Actual:** Application and Feature counts grew on every rerun.
- **Fix:** `add_application` deduplicates by Engagement/asset/name and refreshes
  technology/Evidence; `add_feature` deduplicates by
  Engagement/application/name and refreshes description/Evidence.
- **Regression test:** `test_recon_and_orchestrator_rerun_are_idempotent_after_resume`.

## ZETSU-DEF-009 — Duplicate report revisions and feedback inflated durable state

- **Severity:** Medium
- **Requirement area:** Reliability, duplicate-submission safety, learning
  calibration correctness (RR, LS).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Concurrent duplicate-submission tests for report revisions and
  knowledge feedback.
- **Reproduction:** Submit the same report revision or feedback more than once,
  including concurrently. Each submission created a new revision/feedback row;
  duplicate ACCEPTED feedback could over-boost calibration.
- **Expected:** Exact duplicate submissions are idempotent and do not create
  additional durable effects.
- **Actual:** Duplicate revisions and feedback rows were persisted.
- **Fix:** Report revision deduplicates identical latest body/reason/profile.
  Knowledge feedback deduplicates identical
  decision/reason/context within one serialized transaction.
- **Regression test:**
  `test_duplicate_report_revision_and_feedback_submissions_are_idempotent`.

## ZETSU-DEF-010 — Retried finalize failed on an already-awaiting Engagement

- **Severity:** High
- **Requirement area:** Interruption/restart recovery and idempotent workflow
  completion (RR/OR).
- **Affected component:** `src/research_core/store.py`.
- **Discovery:** Transient verification failure followed by task repair and
  orchestrator rerun.
- **Reproduction:** Fail verification transiently, repair the task, rerun the
  orchestrator. A reused finalize task attempted
  `AWAITING_RESEARCHER -> AWAITING_RESEARCHER` and failed.
- **Expected:** Finalize retries are idempotent; a repeated wait-state transition
  is a no-op.
- **Actual:** The second finalize task failed and the workflow did not report
  completion.
- **Fix:** `await_researcher` returns the existing Engagement when already in
  `AWAITING_RESEARCHER`.
- **Regression test:**
  `test_transient_workflow_failure_retries_without_duplicate_artifacts`.

## ZETSU-DEF-011 — Test attempts and findings accepted inconsistent cross-references

- **Severity:** High
- **Requirement area:** Lifecycle record integrity, Engagement isolation,
  Evidence/report ownership (EA/RR).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Adversarial cross-reference validation of the research chain.
- **Reproduction:** Create a Test Attempt using a Test Plan for a different
  hypothesis, or create a Finding referencing a foreign-Engagement
  hypothesis/attempt. Attach foreign or missing Evidence to a Verification,
  Critic review, or Verification Chain. The store accepted the inconsistent
  references.
- **Expected:** Test Attempt hypothesis must match its Test Plan; Finding
  hypothesis/attempt must belong to the same Engagement and match each other;
  Verification/Critic/Chain Evidence must belong to the finding Engagement;
  report readiness must reject foreign Evidence.
- **Actual:** Only Engagement ownership was checked for some references, and
  plan/hypothesis agreement and verification/critic/chain Evidence ownership were
  not checked.
- **Fix:** Added plan/hypothesis equality validation, Finding
  hypothesis/attempt Engagement and consistency validation, Verification/Critic
  Evidence ownership validation, Verification Chain step/Evidence validation, and
  Engagement-aware report readiness.
- **Regression test:**
  `test_lifecycle_cross_reference_integrity_rejects_foreign_entities`.

## ZETSU-DEF-012 — Concurrent Recon could duplicate Assets and fail on relationships

- **Severity:** High
- **Requirement area:** Concurrent restart/recon reliability, canonical surface
  records, relationship uniqueness (RR/OR).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Two spawned Recon processes run concurrently against the same
  Engagement.
- **Reproduction:** Start two Recon runs simultaneously. Asset lookup used a
  non-immediate transaction, allowing select/insert races; relationship insertion
  could raise a UNIQUE constraint error when both processes inserted the same
  relationship.
- **Expected:** One canonical Asset/Application/Feature/relationship set is
  produced; concurrent runs do not fail with integrity errors.
- **Actual:** One process failed with
  `UNIQUE constraint failed: entity_relationships...`; Assets were vulnerable to
  the same select/insert race.
- **Fix:** `add_asset` and `add_relationship` use immediate serialized
  transactions; relationship creation re-checks existence under the write lock.
- **Regression test:**
  `test_concurrent_recon_processes_do_not_duplicate_surface_records`.

## ZETSU-DEF-013 — Attempt outcomes were translated into conclusions without adequacy criteria

- **Severity:** High
- **Requirement area:** Separate operational lifecycle and security conclusion
  (SHE05/SHE06/SHE07).
- **Affected component:** `src/research_core/orchestrator.py`,
  `src/research_core/hunting.py`.
- **Discovery:** Audit against approved SHE05/SHE06/SHE07 semantics after the
  earlier lifecycle-propagation change.
- **Reproduction:** Complete a `SUPPORTED` attempt and mark the hypothesis
  `CONFIRMED`, or complete `NOT_SUPPORTED` and mark it `DISPROVEN`, without
  checking claim precision, attempt Evidence adequacy, or verification criteria.
  Broad/compound claims could be marked disproven by a partial-negative test.
- **Expected:** Attempt outcomes and security conclusions remain independent.
  `CONFIRMED` requires a precise claim, adequate attempt Evidence, and an
  independent `VERIFIED` verification. `DISPROVEN` requires a precise claim and
  adequate baseline/alternate Evidence. Invalid, blocked, inconclusive,
  insufficient-evidence, partial-negative, and mixed multi-attempt cases remain
  `UNRESOLVED`.
- **Actual:** Supported/unsupported attempt results were automatically copied
  into `CONFIRMED`/`DISPROVEN` without an adequacy evaluator.
- **Fix:** Added `HypothesisEngine.evaluate_conclusion` with explicit claim,
  Evidence, verification, multi-attempt, and conflict criteria. Attempt recording
  now records only the attempt outcome and Evidence. Orchestrator calls the
  evaluator after verification or an adequate negative comparison.
- **Regression test:** `test_hypothesis_conclusion_integrity_scenarios` covers
  invalid, blocked, inconclusive, insufficient-evidence, partial-negative,
  broad-supported, mixed multi-attempt, replay, confirmed, and disproven cases.

## ZETSU-DEF-014 — Concurrent attempt completion was not idempotent

- **Severity:** Medium
- **Requirement area:** Concurrent attempt completion and duplicate-submission
  safety (RR03, SHE06).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Two spawned processes completed the same Test Attempt with the
  same result and Evidence.
- **Reproduction:** Concurrent `complete_test_attempt` calls; the second observed
  an already-complete attempt and raised rather than returning the durable result.
- **Expected:** Identical concurrent completions are idempotent; conflicting
  result/Evidence is rejected.
- **Fix:** `complete_test_attempt` returns the existing attempt when result and
  Evidence match, and rejects different result/Evidence.
- **Regression test:**
  `test_multiprocess_attempt_and_finding_effects_are_singular`.

## ZETSU-DEF-015 — Concurrent finding creation could duplicate a finding

- **Severity:** High
- **Requirement area:** Finding lifecycle idempotency and concurrent execution
  (RR03).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Two spawned processes created a finding for the same
  attempt/hypothesis/vulnerability class.
- **Reproduction:** Concurrent `create_finding` calls with identical
  Engagement/hypothesis/attempt/class.
- **Expected:** One durable finding and one duplicate result.
- **Fix:** `create_finding` checks for an existing matching finding inside the
  immediate transaction and returns it with `duplicate: true`.
- **Regression test:**
  `test_multiprocess_attempt_and_finding_effects_are_singular`.

## ZETSU-DEF-016 — Concurrent conclusion evaluation double-incremented hypothesis versions

- **Severity:** Medium
- **Requirement area:** Conclusion idempotency and replay protection
  (SHE05, RR03).
- **Affected component:** `src/research_core/hunting.py`,
  `src/research_core/research_store.py`.
- **Discovery:** Two concurrent `evaluate_conclusion` calls for the same verified
  negative conclusion.
- **Reproduction:** Record an independent conclusion verification, then invoke
  conclusion evaluation concurrently. Both callers observed an unconcluded
  hypothesis and each wrote a conclusion version.
- **Expected:** Exactly one conclusion transition and one version increment.
- **Actual:** Version incremented twice for the same conclusion.
- **Fix:** Added atomic `conclude_hypothesis`, which updates only an unconcluded
  hypothesis and returns `applied: false` for a concurrent loser.
- **Regression test:** `test_hypothesis_conclusion_integrity_scenarios`
  (concurrent evaluation section).

## ZETSU-DEF-017 — Class workflow placeholder substitution missed order identifiers

- **Severity:** Medium
- **Requirement area:** Class-specific runtime selection and endpoint coverage
  (EE04, business-logic workflow execution).
- **Affected component:** `src/research_core/orchestrator.py`.
- **Discovery:** End-to-end orchestration test that selected
  `/api/orders/{order_id}` for a business-logic claim.
- **Reproduction:** The adaptive Test Plan selected the real business endpoint,
  but only known placeholders were replaced. `{order_id}` remained in the mock
  URL, so the class Evidence could not satisfy the endpoint conditions.
- **Expected:** Every quoted placeholder in a validated claim endpoint is bound
  to a concrete synthetic resource before execution.
- **Actual:** Unrecognized placeholders survived and produced inconclusive
  Evidence for the correct class runtime.
- **Fix:** Replaced the fixed placeholder list with generic placeholder
  substitution on the validated scope endpoint.
- **Regression test:**
  `test_orchestrator_uses_class_specific_runtimes_end_to_end`.

## ZETSU-DEF-018 — Manual class-runtime engines failed on missing runtime registry

- **Severity:** Medium
- **Requirement area:** Extensible class runtimes and backward-compatible
  execution wiring (EE01–EE04).
- **Affected component:** `src/research_core/execution.py`.
- **Discovery:** Full-suite regression after adding class runtime selection.
- **Reproduction:** A manually assembled `ExecutionEngine` without a class
  runtime registry received a class runtime key; the mismatch branch used an
  incorrect testing-eligibility enum and raised instead of failing closed.
- **Expected:** Engines without a registry retain the default runtime for
  backward compatibility; registered engines reject unknown runtime keys
  cleanly.
- **Actual:** `TestingEligibility.NOT_ELIGIBLE` raised an `AttributeError`
  during class runtime selection.
- **Fix:** Corrected the eligibility enum and added explicit fallback to the
  default runtime when no runtime registry is configured. Registered engines
  still reject unknown keys.
- **Regression test:**
  `test_orchestrator_uses_class_specific_runtimes_end_to_end` and the full
  pipeline regression suite.

## ZETSU-DEF-019 — Phase 0 coverage module initially removed legacy CoverageService

- **Severity:** High
- **Requirement area:** Phase 0 coverage registry and backward compatibility.
- **Affected component:** `src/research_core/coverage.py`.
- **Discovery:** Full-suite import failure after adding subclass coverage.
- **Reproduction:** The new coverage registry replaced the module instead of
  extending it; existing `CoverageService` imports failed.
- **Expected:** New registry and legacy coverage reporting coexist.
- **Actual:** `tests/test_operations.py` could not import `CoverageService`.
- **Fix:** Restored the legacy `CoverageService` alongside `CoverageRegistry`.
- **Regression test:** `tests/test_operations.py` coverage/report tests.

## ZETSU-DEF-020 — Duplicate CLI coverage handler shadowed legacy report command

- **Severity:** Medium
- **Requirement area:** CLI compatibility for Phase 0 registry commands.
- **Affected component:** `src/research_core/cli.py`.
- **Discovery:** Full-suite CLI demo failure.
- **Reproduction:** Adding `coverage-registry list` used the same handler name as
  the existing `coverage <engagement>` report handler.
- **Expected:** Registry commands and legacy coverage report remain separate.
- **Actual:** The second handler shadowed the first and raised
  `AttributeError: coverage_action`.
- **Fix:** Renamed the registry handler and dispatch target.
- **Regression test:** Full CLI regression suite.

## ZETSU-DEF-021 — Playbook selection omitted class-specific execution capabilities

- **Severity:** Medium
- **Requirement area:** Approved Playbook guidance in structured Test Plans.
- **Affected component:** `src/research_core/orchestrator.py`.
- **Discovery:** Phase 0.1 focused integration test; approved Playbooks produced
  no `playbook_guidance`.
- **Reproduction:** Approve `PB-AZ-01-IDOR`, run the Orchestrator, and inspect
  generated Test Plans. Selection excluded the Playbook with
  `missing_capability: two_account_contexts`.
- **Expected:** The Orchestrator supplies the capabilities actually available to
  each class runtime so approved guidance reaches the Test Plan.
- **Actual:** Every selection passed only `read_only_execution`, so approved
  Playbooks requiring class fixtures were excluded.
- **Fix:** Supply class-specific technology/capability context for access
  control, business logic, and file handling.
- **Regression test:**
  `test_approved_guidance_and_verified_coverage_are_traceable`.

## ZETSU-DEF-022 — Manual coverage update could claim tested states without Evidence

- **Severity:** High
- **Requirement area:** Evidence-driven coverage and validated state transitions.
- **Affected component:** `src/research_core/coverage.py`.
- **Discovery:** Phase 0.1 audit of coverage transition authority.
- **Reproduction:** Call `CoverageRegistry.update_capability` (also exposed by
  CLI) to move `positive_verification_supported` from `MOCK_TESTED` to
  `INTEGRATION_TESTED` without Evidence.
- **Expected:** Tested states require an Evidence-linked update with independent
  conclusion verification and integrity-checked Evidence.
- **Actual:** The public update method allowed manual tested-state promotion.
- **Fix:** Public updates reject `MOCK_TESTED`/`INTEGRATION_TESTED`; only the
  internal Evidence-backed path may apply them.
- **Regression test:**
  `test_approved_guidance_and_verified_coverage_are_traceable`.

## ZETSU-DEF-023 — Playbook selection used an OR-match across taxonomy dimensions

- **Severity:** Medium
- **Requirement area:** Trusted Playbook selection and advisory correctness.
- **Affected component:** `src/research_core/playbooks.py`.
- **Discovery:** Phase 0.1 adversarial selection test.
- **Reproduction:** Supply class `AZ-01` with a surface belonging to another
  Playbook. Selection could match the other Playbook on surface alone.
- **Expected:** Supplied vulnerability-class IDs and attack-surface IDs each
  constrain selection independently.
- **Actual:** `class_match or surface_match` allowed wrong-class guidance.
- **Fix:** Require class match when class IDs are supplied and surface match when
  surface IDs are supplied; validate taxonomy dimensions and report unknown IDs.
- **Regression test:**
  `test_selection_respects_taxonomy_dimensions_and_capabilities`.

## ZETSU-DEF-024 — Rejected ResearchProposal completed its ResearchNeed

- **Severity:** Medium
- **Requirement area:** ResearchNeed lifecycle and budget policy.
- **Affected component:** `src/research_core/research_workflow.py`.
- **Discovery:** Phase 0.1 adversarial ResearchProposal test.
- **Reproduction:** Record a proposal with status `REJECTED`; the ResearchNeed
  was set to `COMPLETED`.
- **Expected:** Rejected/superseded proposals leave the need open; proposal
  creation consumes the bounded budget.
- **Actual:** Every proposal marked the need `COMPLETED`, suppressing further
  research.
- **Fix:** Status-aware need transitions and proposal-budget enforcement.
- **Regression test:** `test_research_proposal_source_and_status_guards`.

## ZETSU-DEF-025 — Engagement overlay accepted a tampered Playbook version

- **Severity:** Medium
- **Requirement area:** Playbook integrity and overlay trust.
- **Affected component:** `src/research_core/playbooks.py`.
- **Discovery:** Phase 0.1 integrity audit.
- **Reproduction:** Tamper a Playbook version, then create an Engagement overlay
  against that version.
- **Expected:** Overlays are built only on integrity-valid global versions.
- **Actual:** Overlay creation checked version existence only.
- **Fix:** Reject overlay creation when the base version fails content-hash
  integrity verification.
- **Regression test:**
  `test_playbook_integrity_lifecycle_and_trusted_selection`.

## ZETSU-DEF-026 — State-changing workflow runtime raised a NameError

- **Severity:** Medium
- **Requirement area:** State-changing mock workflow execution through the
  centralized control plane.
- **Affected component:** `src/research_core/execution.py`.
- **Discovery:** Phase 1 stateful smoke test.
- **Reproduction:** Approve a `POST` state-changing workflow operation and run
  the Business Logic runtime. The runtime referenced `OperationClass` without
  importing it and failed with `NameError`.
- **Expected:** The approved operation completes and captures stateful Evidence.
- **Actual:** The operation ended `EXECUTION_ERROR` with `MOCK_EXECUTION_ERROR`
  Evidence despite policy approval.
- **Fix:** Import `OperationClass` and rerun the stateful path.
- **Regression test:**
  `test_state_changing_workflow_requires_real_approval`.

## ZETSU-DEF-027 — Coverage subclass IDs were not constrained to claim family/runtime

- **Severity:** Medium
- **Requirement area:** Accurate subclass-level Evidence-backed coverage.
- **Affected component:** `src/research_core/coverage.py`.
- **Discovery:** Phase 1 coverage adversarial review.
- **Reproduction:** Build a `BUSINESS_LOGIC` claim with
  `subclass_ids=["SRF-04"]` or select an unimplemented subclass such as
  `SRF-06`.
- **Expected:** Coverage credit is limited to the claim's vulnerability family
  and subclasses with an implemented mock runtime.
- **Actual:** Initial Phase 1 resolution accepted the requested taxonomy IDs
  without family or runtime-implementation validation.
- **Fix:** Validate taxonomy dimension, expected family, and
  `mock_runtime_defined` before returning coverage subclasses.
- **Regression test:** `test_stateful_file_claim_and_unsupported_subclass_guard`.

## ZETSU-DEF-028 — Download-token validation consumed a token before ownership denial

- **Severity:** Medium
- **Requirement area:** File retrieval token binding and access ordering.
- **Affected component:** `src/research_core/stateful_mock.py`.
- **Discovery:** Phase 1 adversarial file-retrieval test.
- **Reproduction:** Issue a single-use token to the owner, then use it from an
  unauthorized account in secure mode.
- **Expected:** The request is denied without consuming the owner's token.
- **Actual:** Initial Phase 1 code validated and consumed the token before the
  ownership/tenant denial, allowing an unauthorized request to burn it.
- **Fix:** Check secure ownership/tenant first; validate and consume the token
  only when the actor is eligible (or the file is public).
- **Regression test:**
  `test_file_retrieval_tenant_and_download_token_boundaries`.

## ZETSU-DEF-029 — Read-only GraphQL queries were blocked by the GET/HEAD policy slice

- **Severity:** Medium
- **Requirement area:** GraphQL security capability and read-only protocol
  semantics.
- **Affected component:** `src/research_core/policy.py`,
  `src/research_core/domain.py`.
- **Discovery:** Phase 2 GraphQL execution smoke test.
- **Reproduction:** Execute a semantically read-only GraphQL query using HTTP
  POST; the policy returned `BLOCKED_BY_POLICY` because only GET/HEAD read-only
  operations were allowed.
- **Expected:** A scoped, explicitly read-only GraphQL query at `/graphql` is
  allowed without becoming an arbitrary POST read-only bypass.
- **Actual:** No approved read-only GraphQL transport semantics existed.
- **Fix:** Added `OperationIntent.protocol = "GRAPHQL_QUERY"` and a policy rule
  restricted to POST, `READ_ONLY`, `/graphql`, and that protocol.
- **Regression test:** `test_graphql_query_protocol_policy`.

## ZETSU-DEF-030 — New REST/GraphQL/auth claim scopes omitted owner context

- **Severity:** Medium
- **Requirement area:** Claim-to-Evidence alignment and verification.
- **Affected component:** `src/research_core/claim_integrity.py`.
- **Discovery:** Phase 2 positive-claim verification tests returned `INADEQUATE`.
- **Reproduction:** Create a valid REST BFLA or GraphQL property claim and compare
  its Evidence; the map rejected baseline/alternate Evidence because the claim
  carried `actor_context` but not the generic `owner_context` used by the
  Evidence mapper.
- **Expected:** Valid class-specific claims map their authenticated actor to the
  owner context.
- **Actual:** Baseline Evidence was treated as unmatched for the new builders.
- **Fix:** Add `owner_context` to authentication, REST, and GraphQL claim
  dimensions and required dimensions.
- **Regression test:** `test_authentication_claim_and_coverage`,
  `test_rest_bfla_and_secure_tenant_boundary`,
  `test_graphql_object_property_and_depth`.

## ZETSU-DEF-031 — Failed-login Evidence lacked tenant context

- **Severity:** Medium
- **Requirement area:** Authentication claim/Evidence alignment.
- **Affected component:** `src/research_core/rest_graphql_mock.py`.
- **Discovery:** Phase 2 login-enumeration claim test returned `INADEQUATE`.
- **Reproduction:** Execute the login-enumeration baseline and alternate; failed
  login bodies have no authenticated tenant, so the runtime omitted tenant
  provenance and the Evidence mapper rejected both records.
- **Expected:** The operation request preserves the synthetic account/session
  tenant even when authentication fails.
- **Actual:** Failed-login Evidence had an empty tenant.
- **Fix:** Derive request tenant from the synthetic session when the response
  body does not provide one.
- **Regression test:** `test_login_enumeration_claim_and_coverage`.

## ZETSU-DEF-032 — Contextual sensitive-data work replaced the legacy Lead analyzer

- **Severity:** High
- **Requirement area:** EA07 backward compatibility and redacted Lead creation.
- **Affected component:** `src/research_core/sensitive_data.py`.
- **Discovery:** Full-suite regression during Phase 2.
- **Reproduction:** `test_sensitive_data_analyzer_creates_redacted_lead` called
  `analyze()` and expected redacted Lead records; the new implementation returned
  a summary dictionary instead.
- **Expected:** Existing redacted Lead behavior remains while contextual
  observations are added.
- **Actual:** The legacy analyzer/Lead path was replaced.
- **Fix:** Restore legacy `analyze()` Lead creation and add contextual
  `analyze_context()` as the new observation API.
- **Regression test:** `test_sensitive_data_analyzer_creates_redacted_lead`,
  `test_sensitive_data_context_redaction_and_isolation`.

## ZETSU-DEF-033 — GraphQL property fixture reported unauthorized role changes as authorized

- **Severity:** Medium
- **Requirement area:** Claim-aligned verification and mass-assignment semantics.
- **Affected component:** `src/research_core/auth_mock.py`.
- **Discovery:** Phase 2 GraphQL property claim returned `INADEQUATE`.
- **Reproduction:** Send a vulnerable GraphQL `updateProfile` mutation with
  property `role`; the fixture set `property_authorized=true` even though it also
  recorded `mass_assignment_applied=true`.
- **Expected:** An unauthorized property mutation is not described as authorized.
- **Actual:** The authorization flag contradicted the mass-assignment flag.
- **Fix:** Set `property_authorized` only for the safe property allowlist.
- **Regression test:** `test_graphql_object_property_and_depth`.

## ZETSU-DEF-034 — Broker intent reconstruction omitted GraphQL protocol semantics

- **Severity:** Medium
- **Requirement area:** Broker permit fingerprint/intent binding.
- **Affected component:** `src/research_core/broker_client.py`,
  `src/research_core/broker_process.py`.
- **Discovery:** Phase 2 GraphQL broker execution smoke test.
- **Reproduction:** Execute an approved read-only GraphQL query; policy allowed
  it, but broker authorization failed closed because the broker reconstructed the
  intent without the protocol field and produced a different fingerprint.
- **Expected:** Broker reconstruction and fingerprint match the execution intent.
- **Actual:** GraphQL protocol was absent from broker IPC intent reconstruction.
- **Fix:** Include `protocol` in broker client requests and broker process intent
  construction.
- **Regression test:** `test_graphql_query_protocol_policy`,
  `test_orchestrator_generates_and_executes_rest_graphql_claims`.

## ZETSU-DEF-035 — Factory assembly referenced campaign/handoff services before construction

- **Severity:** High
- **Requirement area:** System assembly and control-plane startup.
- **Affected component:** `src/research_core/factory.py`.
- **Discovery:** Phase 3 campaign test setup.
- **Reproduction:** Build the mock system; dashboard construction referenced
  `campaign`/`handoff` before their assignments, raising `UnboundLocalError`.
- **Expected:** Every assembled subsystem is constructed before dependent
  services receive it.
- **Actual:** The factory's ordering made system construction fail.
- **Fix:** Construct campaign and handoff services before DashboardService.
- **Regression test:** `tests/test_phase3_campaign.py` setup and all full-system
  integration tests.

## ZETSU-DEF-036 — Recon handoff lost normalized endpoint templates

- **Severity:** Medium
- **Requirement area:** Recon-to-Hunting structured handoff contract.
- **Affected component:** `src/research_core/handoff.py`.
- **Discovery:** Phase 3 handoff inspection.
- **Reproduction:** Build a handoff after Recon and inspect
  `endpoint_templates`; the code read a nonexistent `path_template` field from
  the persisted template row.
- **Expected:** The handoff exposes the normalized `template` value.
- **Actual:** Endpoint template values were empty.
- **Fix:** Map the persisted `template` field and retain occurrence count.
- **Regression test:** `test_recon_handoff_contract_and_views`.

## ZETSU-DEF-037 — Campaign findings were drafted without full qualification

- **Severity:** Medium
- **Requirement area:** Finding qualification, Critic review, reporting, and
  learning integration.
- **Affected component:** `src/research_core/orchestrator.py`.
- **Discovery:** Phase 3 campaign review.
- **Reproduction:** Execute a read-only campaign plan that produces a finding;
  the campaign attempted report drafting before setting REPORTABLE qualification
  and before recording a Critic review.
- **Expected:** Campaign findings use the same verification, Critic,
  qualification, report-readiness, and learning path as feature-pipeline findings.
- **Actual:** Report readiness failed and campaign findings could remain
  unreported.
- **Fix:** Run Critic review, set qualification, draft/READY the report, and
  record verified learning after campaign verification.
- **Regression test:** `test_campaign_orchestrator_integration_dashboard_and_cli`.

## Fix & Harden follow-up validation

The two confirmed defects were re-tested in the Fix & Harden phase with the new
cross-process leases and signed-permit broker tests. No regression was found.
Additional hardening changes (event/task leases, persistent rate windows,
versioned checkpoints, key rotation, encrypted backup/restore, confirmed
retention deletion, explicit missing-artifact auditing) are documented in
`docs/security/hardening-report.md`.

## Non-defect limitations observed

These are documented limitations, not confirmed implementation defects:

- Kernel network namespace creation fails with `EPERM` in the test environment;
  the sandbox truthfully reports `network_namespace_isolated: false`.
- Dispatch grants and the Egress Broker remain application-level; the broker is a
  same-UID process boundary, not kernel isolation.
- Checkpoint restore applies safe state but does not recreate missing records,
  restore Evidence payloads, task results, or rate-event history.
- In-flight cancellation is unsupported; started operations cannot be cancelled.
- Event/task coordination is SQLite-lease based and at-least-once; a crash after
  an effect but before offset commit can redeliver.
- Scheduler rate limits are persistent, but time-window history is not restored
  from checkpoints.
- Seccomp is x86_64-only; AArch64 profiles are absent and required-restriction
  profiles fail closed.
- External providers, live DNS/Browser, external intelligence, and MCP are not
  available under Mock-Only.

## Phase 5 defects

### DEF-P5-01 — GraphQL mutation bypassed READ_ONLY classification (critical, fixed)

- **Symptom:** A caller submitted `POST /graphql` as `READ_ONLY` with
  `protocol=GRAPHQL_QUERY` and legacy headers selecting `mutation updateProfile`.
  Policy allowed it and the synthetic account role changed from `USER` to
  `ADMIN` without approval.
- **Root cause:** Policy trusted caller-supplied operation/protocol metadata
  instead of deriving semantics from the GraphQL document.
- **Fix:** `graphql_protocol.py` parses/validates the operation document and
  schema; policy, runtime, claim scope, campaign, orchestrator, and broker all
  use the same validated classification. Mutation-as-query is denied.
- **Regression tests:** `tests/test_phase5_security.py` (12 adversarial tests),
  including forged headers, operation-name mismatch, malformed documents,
  campaign misuse, approval bypass, and direct runtime dispatch.
- **Residual:** the historical `OperationIntent.protocol` field remains but is
  consistency-checked; governance should reconcile ADR-013.

### Phase 5 limitation update

The following prior limitations changed:

- In-flight operations are now reconciled to `RECOVERY_REQUIRED` and audited;
  pre-dispatch/pre-runtime cancellation is explicit. Mid-effect interruption of
  a live external operation remains unsupported.
- Checkpoints now include campaigns, campaign decisions, campaign loops, and
  Recon Handoffs; missing campaign/handoff records are reported, not recreated.
- Evidence payloads can be recovered from encrypted backup with hash verification
  and no overwrite; full checkpoint-only payload reconstruction is not provided.

## Phase 8 Wave 1 — audit defects

These nine defects were found by a code-level audit of Phase 8 behaviour. They
had previously been recorded as limitations; they are now fixed and asserted
against, so the old behaviour cannot silently return.

### ZETSU-DEF-038 — Feature review state and operational state shared one column

- **Severity:** Medium
- **Requirement area:** HE05, RA24 (lifecycle ≠ conclusion).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Phase 8 audit of the Feature Review checkpoint.
- **Reproduction:** Record a review outcome and read back the investigation. Both
  the lifecycle state and the review outcome were stored in `state`.
- **Impact:** A review outcome could be read as a lifecycle state, so gap
  detection and downstream transitions could misfire.
- **Fix:** `review_outcome` is a separate column; `state` is mapped through
  `_OPERATIONAL_STATE_BY_REVIEW_OUTCOME`; gap detection is keyed on a missing
  `review_outcome`.
- **Regression test:** `tests/test_phase8_feature_review.py`.

### ZETSU-DEF-039 — Reconstruction claimed semantic independence it did not have

- **Severity:** High
- **Requirement area:** HE04.
- **Affected component:** `src/research_core/feature_review.py`.
- **Discovery:** Phase 8 audit; the review was described as "independent" while
  reading the same Evidence with a second deterministic code path.
- **Impact:** Overstated the strength of the review. A reviewer could believe the
  reconstruction was semantically independent of the Feature Model.
- **Fix:** `reconstruction_independence` reports
  `DETERMINISTIC_SEPARATE_CODE_PATH_SAME_EVIDENCE_BASIS` and the limitation is
  stated in the report and traceability docs.
- **Regression test:** `tests/test_phase8_feature_review.py`.

### ZETSU-DEF-040 — Unreachable branch in feature-review gap detection

- **Severity:** Low
- **Requirement area:** HE05.
- **Affected component:** `src/research_core/feature_review.py`.
- **Discovery:** Phase 8 audit.
- **Impact:** A gap the code appeared to detect was never actually reported.
- **Fix:** The dead branch was replaced with the intended check.
- **Regression test:** `tests/test_phase8_feature_review.py`.

### ZETSU-DEF-041 — Hypothesis attempts collapsed to last-wins

- **Severity:** High
- **Requirement area:** HE01, EE04 (plan/attempt separation).
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Phase 8 audit of the conclusion path.
- **Reproduction:** Create two attempts for one hypothesis and read them back;
  only the last attempt was visible.
- **Impact:** A `CONFIRMED`/`DISPROVEN` conclusion could be justified by whichever
  attempt happened to be written last, discarding contradicting evidence.
- **Fix:** Attempts are grouped per hypothesis (`dict[str, list[...]]`).
- **Regression test:** `tests/test_phase8_feature_review.py`
  (`test_all_attempts_for_a_hypothesis_are_retained`).

### ZETSU-DEF-042 — DISPROVEN accepted without a conclusive attempt

- **Severity:** High
- **Requirement area:** HE02, RA24.
- **Affected component:** `src/research_core/claim_integrity.py`,
  `src/research_core/orchestrator.py`.
- **Discovery:** Phase 8 audit.
- **Impact:** A hypothesis could be dismissed without any attempt that actually
  disproved it, silently narrowing real coverage.
- **Fix:** Such claims are flagged, a `REOPEN` proposal is recorded, and the flag
  `disproven_claims_have_conclusive_attempt` is reported. Blocked/invalid
  attempts are recorded as unknowns rather than treated as disproof.
- **Regression test:** `tests/test_phase8_feature_review.py`.

### ZETSU-DEF-043 — Duplicate unconsumed follow-up emitter

- **Severity:** Medium
- **Requirement area:** HE03 (reassessment/reopening).
- **Affected component:** `src/research_core/adaptive.py`.
- **Impact:** A second `CONTINUE_FEATURE` action was emitted and never consumed,
  so adaptive follow-up could be silently dropped.
- **Fix:** The duplicate emitter was removed; the single consumed path remains.
- **Regression test:** `tests/test_phase8_feature_review.py`.

### ZETSU-DEF-044 — REOPENED was not a declared feature state

- **Severity:** Medium
- **Requirement area:** HE05.
- **Affected component:** `src/research_core/feature_review.py`.
- **Impact:** A persisted state existed that the declaration did not contain, so
  state validation was incomplete.
- **Fix:** `REOPENED` was added to `FeatureState` and persisted states are asserted
  against the declaration.
- **Regression test:** `tests/test_phase8_feature_review.py`.

### ZETSU-DEF-045 — Advisory proposals had no durable home

- **Severity:** Medium
- **Requirement area:** HE02.
- **Affected component:** `src/research_core/research_schema.py`,
  `src/research_core/orchestrator.py`.
- **Impact:** `HYPOTHESIS`/`REOPEN` proposals were produced and discarded.
- **Fix:** Proposals persist in `proposals_json` (schema + migration) and are never
  auto-created as hypotheses.
- **Regression test:** `tests/test_phase8_feature_review.py`,
  `tests/test_phase8_lead_intelligence.py`.

### ZETSU-DEF-046 — Event dispatcher batch starved tail lifecycle events

- **Severity:** High
- **Requirement area:** OR01, RR.
- **Affected component:** `src/research_core/research_store.py`.
- **Discovery:** Observed while adding per-feature review provenance.
- **Reproduction:** Publish 150 events, then a lifecycle event such as
  `ENGAGEMENT_AWAITING_RESEARCHER`; dispatch once with the previous default batch
  of 100 and the tail event is never delivered.
- **Impact:** The Orchestrator could stall with a healthy backlog, leaving an
  Engagement in the wrong state.
- **Fix:** `DEFAULT_DISPATCH_LIMIT = 1000`, still bounded.
- **Regression test:** `test_operations.py` regression test.

## Phase 8 Wave 3–5 — boundary defects

### ZETSU-DEF-047 — MCP adapter fabricated a successful call

- **Severity:** High
- **Requirement area:** RA21, ADP-10.
- **Affected component:** `src/research_core/adapters.py`.
- **Discovery:** Implementing the shared tool catalog; the mock MCP adapter had no
  handler and therefore returned `MOCK_COMPLETED` for `call_tool`.
- **Impact:** A real route around RA21 central authorization: a caller could claim
  an MCP tool had been called when nothing was authorized or audited.
- **Fix:** The MCP category has a handler that raises `AdapterDisabled`, and the
  external MCP tool in the catalog has no executor by construction.
- **Regression tests:** `tests/test_ra21_tool_catalog.py`,
  `tests/test_phase5_adapters.py`.

### ZETSU-DEF-048 — External-research adapter fabricated intelligence

- **Severity:** High
- **Requirement area:** D06.
- **Affected component:** `src/research_core/adapters.py`.
- **Discovery:** Wave 5 D06 review.
- **Impact:** `search`/`cite`/`ingest` returned a generic mock success, which would
  let the system record external research that never happened and treat it as
  source intelligence.
- **Fix:** The adapter refuses all three operations, emits no completion event, and
  the registry prose states the refusal.
- **Regression tests:** `tests/test_phase5_adapters.py` (`FailClosedCategoryTests`).

### ZETSU-DEF-049 — Readiness claimed cloud capability or hid a representable one

- **Severity:** Medium
- **Requirement area:** MIS-03, CLS-CLOUD.
- **Affected component:** `src/research_core/class_readiness.py`.
- **Discovery:** Wave 4.
- **Impact:** `MIS-03` was declared `NOT_MOCK_REPRESENTABLE`, which was only half
  true. The observation decision is deterministic; only the live collection is
  not. The declaration understated what was testable and left the real boundary
  unexplained.
- **Fix:** `MIS-03` is `OBSERVATION_ONLY` with an explicit reason naming both
  layers; executable claim coverage remains `NOT_IMPLEMENTED` so an observation is
  never counted as a tested control decision.
- **Regression test:** `tests/test_cls_cloud.py`.

### ZETSU-DEF-050 — Unknown tool attempts were denied without an audit record

- **Severity:** Medium
- **Requirement area:** RA21 (central enforcement and audit).
- **Affected component:** `src/research_core/tool_catalog.py`.
- **Discovery:** Writing the completion report; the claim "every call and denial
  is audited" did not hold for a name that is not in the catalog.
- **Reproduction:** Call a tool name that is not registered. The call raised
  `ToolDenied` before any audit write, so an attempt to reach outside the shared
  catalog left no trace.
- **Impact:** A caller probing for unregistered capability would not appear in the
  audit trail, which is the opposite of what central enforcement is for.
- **Fix:** Unknown names are recorded as `TOOL_CALL_DENIED` with
  `kind: UNKNOWN` and `reason: unknown_tool`, through both the local and the
  explicit MCP entry point. A malformed call context or non-existent Engagement is
  still rejected before audit, because there is no legitimate record to anchor to.
- **Regression test:** `test_unknown_tool_is_denied_and_audited` in
  `tests/test_ra21_tool_catalog.py`.
- **Residual:** Audit rows live in the same SQLite database as the rest of the
  system; they are append-only by convention, not tamper-proof.
