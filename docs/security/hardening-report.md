# Security Hardening Report

Scope: Fix & Harden phase after Full Mock Integration & Testing.
Phase boundary: strictly Mock-Only. No live targets, external network clients,
DNS, real accounts, or report submission were added.

## Iteration 2 — mandatory enforcement, real processes, control plane, restore

## Capability-expansion Security Iteration (post-acceptance)

Newly implemented surfaces reviewed:

- Detailed dashboard HTML/JSON: raw Evidence/encryption markers excluded;
  dashboard values are HTML-escaped.
- Hypothesis quality metadata: bounded scores, Engagement-scoped storage,
  dedup groups, expected behavior/preconditions preserved.
- Expanded synthetic fixtures: all remain local in-memory definitions; no
  network, DNS, or browser execution.
- Test Plan depth: baseline-first text, expected secure behavior, preconditions,
  and verification requirements persisted.
- Local report-reference ingestion: local files only; duplicate suppression;
  untrusted title/source/lessons escaped before report insertion.

Confirmed defect: **DEF-006** — unescaped report-reference Markdown/HTML could
inject active content into a drafted report. Fixed and regression-tested.

Additional expansion security checks:

- Protected Evidence viewer enforces principal `EVIDENCE_READ` and Engagement
  access, redacts bearer tokens/URL tokens/cookies/emails, paginates, escapes
  HTML, audits denied reads, and requires `EVIDENCE_EXPORT` for redacted export.
- Redacted export files are `0600`; raw Evidence is never exported.
- Learning Advisor excludes other-Engagement Target Memory; only reviewed global
  `PATTERN` knowledge is eligible globally.
- Vulnerability-class hypotheses are generated from local fixture function
  classes only; no external input or model call.
- Report completeness and reference ingestion remain local-file only.
- Hypothesis lineage operations validate same-Engagement ownership and preserve
  original hypotheses, Evidence, and test history; merges require a shared
  investigation context and explicit rationale.
- Deep verification rejects incomplete Evidence (for example baseline-only) and
  records granular baseline/alternate/account/status/owner checks.
- Structured Critic objections require same-Engagement Evidence, preserve
  OPEN/RESOLVED history, and block report readiness until resolved and re-reviewed.
- Adaptive actions are proposals only: they are deduplicated, do not mutate
  hypotheses, do not authorize execution, and do not close investigations.
- Knowledge feedback is Engagement-bound for target knowledge, preserves full
  history, and only adjusts recommendation confidence rather than rewriting the
  knowledge claim.
- Evidence-driven hypothesis mutations require signed researcher identity and
  Engagement binding, reject stale/unverified/foreign Evidence, block SUPPORTED
  attempts, and use durable operation receipts to suppress duplicate effects and
  mark interrupted operations for review.

No new bypass of Broker, policy, egress, sandbox, Evidence, or recovery controls
was found. At-least-once event semantics, same-UID limits, kernel isolation, and
AArch64 seccomp limitations remain unchanged.

## Iteration 4 — recovery consistency, repair, broker lifecycle, portability

### Consistent checkpoint snapshot

- Checkpoint state is read from a **SQLite backup snapshot** created in a private
  0700 directory with a 0600 database, so task state, dependencies, hypotheses,
  offsets, Evidence manifest, and recovery epoch come from one consistent image.
- Restore dependencies additively, never rolls consumer offsets backward, writes
  a new recovery epoch, and blocks stale in-flight commits.
- Full protocol and failure-window table: `docs/security/recovery-and-repair.md`.

### Task retry and repair

- Every task run records `RUNNING`/`COMPLETED`/`FAILED`/`BLOCKED` attempts in
  `task_attempt_history`.
- `TaskRepairService` classifies `TRANSIENT_FAILURE`, `PERMANENT_FAILURE`,
  `BLOCKED_BY_POLICY`, `NEEDS_RESEARCHER`, `UNKNOWN_EFFECT`, and
  `RECOVERY_REQUIRED`.
- Only transient failures retry, with a bounded budget and optional backoff; every
  retry is a new durable attempt. Permanent, policy, unknown-effect, and
  recovery-required tasks require researcher action.
- Tests cover transient success, permanent refusal, policy refusal, budget
  exhaustion, unknown effect, and stale-worker epoch blocking.

### Persistent Broker lifecycle

- A module-level supervised broker process is reused across all dispatch requests
  and database paths. Requests carry the database path; the broker caches
  per-database Store/PolicyEngine instances.
- The broker keeps its Ed25519 private key in-process, validates the IPC token and
  policy on every request, and restarts on process death. Previously issued
  permits are not reusable after restart because the signing key changes.
- Startup is no longer paid per dispatch. The suite grew from 145 to 260 tests
  while total runtime fell from ~224s to ~193s in this environment.
- Existing broker adversarial tests still pass.

### OS portability

- Seccomp is x86_64-specific; the worker reports `Seccomp: 2` and a spawned
  socket attempt is denied with `EPERM`.
- `LocalProcessBroker` now fails closed (`SandboxUnavailable`) when a required
  seccomp mode is unavailable.
- AArch64 syscall mappings are not implemented; such platforms fail closed for
  the required sandbox profile.
- Distinct-UID execution and network namespaces remain unavailable.

## Iteration 3 — OS restrictions, per-stage tasks, consistent recovery, stress

### OS enforcement directly tested

The sandbox child now applies and the tests directly observe:

- `PR_SET_NO_NEW_PRIVS` (`NoNewPrivs: 1` in `/proc/self/status`).
- `CapEff: 0000000000000000` (no effective capabilities).
- A seccomp BPF filter (`Seccomp: 2`) that denies `socket(2)` with `EPERM`; a
  spawned subprocess attempting `socket.socket()` fails with "Operation not
  permitted".
- Closed inherited descriptors (`open_fds` reported as 4 in the worker).
- Temporary working directory, scrubbed environment, `umask 077`, and resource
  limits.
- Best-effort `unshare(CLONE_NEWNET)` still returns `EPERM`; the worker reports
  `network_namespace_isolated: false`. No kernel network isolation is claimed.

Broker enforcement is mandatory for every `ExecutionEngine` runtime and fails
closed on broker outage. The broker remains same-UID and application-level; a
separate unprivileged OS identity was not available without privilege changes.

### Per-stage Feature workflow

Each Feature now has independently scheduled tasks:

`investigate → hypothesize → plan → attempt → execute → verify → critic →
qualify → report → learn`, with `review` depending on `execute`. Finalize depends
on each Feature's `learn` and `review` terminals. Exact dependency edges and task
states are asserted by tests. A synthetic verification failure leaves critic,
qualify, report, and learn incomplete and finalize queued.

### Consistent checkpoint recovery

Checkpoints now capture task dependencies, consumer offsets, recovery epoch, and
an Evidence manifest. Restore:

- re-inserts missing task dependencies;
- advances consumer offsets to `max(current, checkpoint)` so offsets never roll
  back (avoiding duplicate processing) while not silently discarding newer
  progress;
- verifies available Evidence and reports missing IDs;
- writes a new recovery epoch;
- blocks any in-flight task that finishes after the epoch changed instead of
  committing stale results.

Limitations: Evidence payload restoration still relies on the encrypted backup
service rather than checkpoint-inline payloads; consumer offsets are not rolled
back; task results are not fully rewritten.

### Multi-process stress

Four spawned processes competed for eight tasks; all eight completed exactly
once, with contention handled by the lease/claim retry path. A four-process
event-lease test confirms exclusive ownership, crash timeout transfer, and
at-least-once redelivery semantics.

### Iteration 3 defect

`run_ready` crashed a worker when another process won a task claim. Fixed by
treating only known lost-claim outcomes as contention and continuing. Regression:
`test_multiprocess_task_stress_has_no_duplicate_execution`.

### WP-01 mandatory broker path

- `ExecutionEngine` now requires a broker-signed permit before every dispatch,
  for HTTP, Browser, Tool, Script, and access-control runtimes.
- Broker unavailability or denial fails closed to `BLOCKED_BY_POLICY`; there is
  no in-process fallback.
- Broker re-runs policy, validates approval consumption for state-changing
  operations, checks reserved mock destinations, and binds permits to the full
  intent fingerprint, operation id, Engagement, policy version/snapshot, expiry,
  and one-time permit id.
- Tests cover every mock runtime, broker outage, forged/tampered permits, wrong
  operation/Engagement, non-mock destinations, approval-required operations, and
  IPC socket/token permissions.

### WP-02 genuine multi-process reliability

- Added deterministic `spawn`-based multiprocessing tests for:
  - concurrent event ownership across independent OS processes;
  - dynamic lease ownership and crash/timeout transfer;
  - a worker exiting inside a handler, leaving a lease that expires safely;
  - concurrent Agent task claiming with exactly one completed worker.
- Event/task leases are SQLite-backed and atomic; per-process locks remain only
  as a local fast path.
- Delivery remains **at-least-once**; handlers must be idempotent because a crash
  after a handler effect but before offset commit can redeliver.

### WP-03 control plane is the main workflow

- `MockOrchestrator.run_mock_engagement` now runs through the task/event control
  plane:
  1. A registered `control_recon` task performs Recon and publishes
     `RECON_COMPLETED`.
  2. A durable event consumer creates one `control_feature` task per Feature with
     an explicit dependency on the Recon task.
  3. Each feature task performs investigation → hypothesis → Test Plan →
     broker-mediated execution → Verification → Critic → report → learning.
  4. A `control_finalize` task depends on every feature task, generates composite
     hypotheses, and transitions to `AWAITING_RESEARCHER`.
- `full-demo` exercises this path. A regression test asserts task types, task
  states, dependency edges, and control-plane events.
- A defect was found during integration: Recon originally ran and published twice,
  creating duplicate feature tasks that failed with "Feature already has an
  investigation." Fixed by moving Recon inside the `control_recon` task and
  publishing `RECON_COMPLETED` exactly once.

### WP-04 safe checkpoint restoration

- `restore_live_state` applies locally safe checkpoint state transactionally:
  investigations, hypothesis conclusion/lifecycle, and task states.
- Completed tasks are never regressed; `RUNNING`/`FAILED` tasks become `BLOCKED`
  for review; operation effects are never replayed.
- Checkpoint integrity, version, and Engagement binding are re-validated.
- Restore is idempotent and tested from a fresh spawned process.

### Remaining limitations

- Broker remains an application-level, same-UID process boundary; arbitrary
  same-process Python can bypass it. Kernel isolation is unavailable.
- Control-plane feature handlers still contain the per-feature procedural body;
  every workflow stage is not yet an independently addressable task.
- Checkpoint restoration does not recreate missing records or restore live
  Evidence payloads; event offsets and task dependencies are not restored.
- Multi-process tests cover the shared-SQLite lease paths, not every possible
  crash window or network-filesystem behavior.

## WP-01 — Execution security and process boundaries

### Implemented

- **Local authorization broker process** (`src/research_core/broker_process.py`,
  `broker_client.py`):
  - Separate local process over a Unix domain socket only (`AF_UNIX`), mode
    `0600`, with an owner-only IPC token file.
  - No TCP/network listener.
  - Broker owns the Ed25519 private key; clients receive signed permits and the
    public key only.
  - Broker re-runs the Policy Engine itself, rejects non-ALLOW decisions and
    non-reserved mock destinations, and binds each permit to operation id,
    intent fingerprint, Engagement, policy version/snapshot, expiry, and a
    unique permit id.
  - Client verifies the signature, operation id, Engagement, fingerprint, and
    expiry before use.
- **Egress permit intent binding** (`src/research_core/egress.py`): permits now
  carry the exact operation fingerprint and reject altered/other intents.
- **Dispatch grants** (`src/research_core/dispatch.py`): direct runtime calls
  without a grant are rejected.
- **Sandbox** (`src/research_core/sandbox.py`): resource-limited subprocess,
  scrubbed environment, origin/method allowlists, best-effort network namespace.

### Limitations

- Broker authorization is now mandatory for every `ExecutionEngine` dispatch,
  but direct calls that first forge an in-process dispatch grant remain an
  application-level limitation; arbitrary same-process Python can bypass it.
- Kernel network-namespace creation returns `EPERM` in this environment. The
  sandbox reports `network_namespace_isolated: false`; no kernel isolation is
  claimed.

## WP-02 — Multi-process event and task reliability

### Implemented

- `event_consumer_leases` table plus atomic acquire/release methods.
- `EventDispatcher` now acquires a durable per-consumer lease and rejects
  concurrent ownership with `CONSUMER_LEASE_HELD`; lease expiry enables crash
  recovery.
- `task_leases` table plus atomic task claim/release in `AgentRuntime`.
- Per-consumer in-process lock remains as a fast local guard.
- Regression tests cover cross-instance event/task contention and lease expiry.

### Delivery semantics

Events are **at-least-once** across process crashes: a handler can run and the
process can crash before the offset commits, so handlers must be idempotent.
Within a live lease, concurrent consumers are excluded. Task execution is
at-most-one concurrent worker per lease; a crashed `RUNNING` task requires
recovery review rather than silent replay.

## WP-03 — Orchestration control plane

Completed for the main `full-demo` path in Iteration 2. Recon, per-feature
pipelines, and finalization execute as dependency-linked registered tasks, with
downstream Feature tasks created by a durable `RECON_COMPLETED` consumer. The
per-feature body is still a single handler rather than one task per internal
stage; this is the remaining control-plane granularity limitation.

## WP-04 — Recovery and scheduler hardening

### Implemented

- Versioned checkpoints (`checkpoint_version = 2`) with SHA-256 integrity,
  Engagement binding, task/investigation/hypothesis snapshots, and a validated
  restore plan.
- Checkpoint tamper and legacy/unsupported-version detection.
- Persistent time-window rate limits in SQLite (`scheduler_rate_events`) that
  survive scheduler instances/process restarts.
- Existing idempotency, pre-dispatch cancellation, recovery marking, and
  serialized scheduling retained.

### Limitations

- Checkpoint restore remains metadata-only; it does not write live state.
- In-flight cancellation is still refused.
- Crashed `RUNNING` tasks with an expired lease are not auto-retried.

## WP-05 — Evidence security lifecycle

### Implemented

- Versioned AES-256-GCM artifacts (`ZETSENC2` + key version), with legacy
  `ZETSENC1` read compatibility.
- `rotate_keys()` re-encrypts each artifact atomically via temp-file +
  `os.replace`; interrupted rotation leaves a mixed but readable key-version
  set.
- Owner-only versioned key files (`evidence.key`, `evidence.key.vN`).
- Encrypted passphrase-protected Evidence backup/restore (`ZETSBK1`) with
  PBKDF2-HMAC-SHA256 and per-entry SHA-256 verification.
- Retention enforcement after explicit `RETENTION_ELIGIBLE` marking and
  confirmation; deleted artifacts are audited and reads raise a missing-artifact
  error.
- Missing Evidence artifacts now produce an explicit access-audit outcome and
  `FileNotFoundError` rather than being reported as a decryption failure.

### Limitations

- Key removal after rotation and hardware-backed key storage are not implemented.
- Backups are local files; no remote escrow.
- Retention deletion leaves the Evidence metadata row and hash for audit.

## WP-06 — Remaining hardening

- Cross-Engagement leases, Evidence, sessions, events, and tasks remain scoped.
- Added tests for concurrent approvals, idempotency, cross-instance leases,
  broker IPC permissions, forged permits, key rotation, backup corruption,
  retention deletion, and checkpoint tampering.
- Live UI/SSO, external providers, and external MCP remain out of scope.

## WP-07 — Loopback browser control-center security review

- Binding is restricted to `127.0.0.1`, `localhost`, and `::1`; non-loopback
  binding raises before a listener is created.
- `Host` and `Origin` headers are checked against the loopback listener address.
- Browser login requires a durable researcher session ID plus a valid identity
  token. Login rotates the browser cookie and revokes older cookies for the same
  durable session (fixation prevention). The raw identity token is never rendered
  and request logging is suppressed.
- Browser cookies are `HttpOnly`, `SameSite=Strict`, path-scoped, `Max-Age`
  8 hours, with server-side expiry. Logout revokes the browser session; closing
  the durable session blocks further reads/writes. Responses set a restrictive
  Content-Security-Policy (`default-src 'none'`, `frame-ancestors 'none'`) and
  `Referrer-Policy: no-referrer`.
- Every state-changing POST requires a per-browser-session CSRF token and fails
  with 403 when missing or wrong. Stale browser sessions and closed durable
  sessions fail with 401.
- Report, hypothesis, and investigation pages verify Engagement ownership before
  rendering; report revision verifies Engagement ownership before delegation.
- Duplicate merge submissions return the completed operation result without
  creating another hypothesis. Concurrent approval submissions produce one
  success and one safe rejection. Interrupted mutation receipts are marked
  `INTERRUPTED` and require review.
- Browser proposal views expose Evidence IDs and metadata only; raw Evidence is
  not rendered. Raw proposal metadata excludes Evidence content.

## WP-08 — Lifecycle integrity and adversarial validation

- Recon reruns now reuse Applications/Features instead of duplicating them.
- Exact duplicate report revisions are idempotent; submitted-report immutability
  retained.
- Exact duplicate learning feedback is idempotent and cannot double-count
  calibration.
- Finalize/await-researcher retries are idempotent after interruption.
- Test Attempts must reference a Test Plan for the same hypothesis.
- Findings must reference same-Engagement hypotheses/attempts, and attempt-linked
  findings must match the finding hypothesis.
- Verification, Critic, and Verification Chain Evidence must belong to the
  finding Engagement; report readiness independently rejects foreign Engagement
  Evidence.
- Concurrent Recon processes produce one canonical Asset/Application/Feature/
  relationship set without integrity errors.
- Attempt outcomes remain separate from hypothesis conclusions. The conclusion
  evaluator requires a precise claim, adequate baseline/alternate Evidence for
  negatives, and an independent `VERIFIED` verification for positives. Invalid,
  blocked, inconclusive, insufficient-evidence, partial-negative, broad-supported,
  and mixed multi-attempt cases remain `UNRESOLVED`.
- Concurrent attempt completion is idempotent for identical result/Evidence and
  rejects conflicting replay.
- Concurrent finding creation for the same attempt/hypothesis/class returns one
  durable finding and a duplicate marker.
- Concurrent checkpoint restores report missing records without recreating them.
- Database uniqueness evaluation: existing primary keys and the relationship
  uniqueness constraint are retained. New unique indexes were not added for
  Applications/Features/Findings because historical databases may contain
  legitimate prior duplicates; idempotency is enforced with immediate
  transactions and duplicate-result semantics without rewriting history.
- Cross-Engagement report creation remains rejected.
- End-to-end Store/Dashboard/Browser/CLI counts and lifecycle artifacts were
  checked for consistency.

## WP-09 — Evidence-to-claim integrity and methodology research

- Hypothesis claim scopes are persisted as structured dimensions and coverage
  rather than inferred from claim strings.
- Conclusion verification requires claim-relevant baseline/alternate Evidence,
  operation provenance, endpoint/method/principal/tenant/resource alignment,
  Evidence integrity, and stored independent claim-review provenance.
- Positive conclusions additionally require independent finding verification.
- Concurrent conclusion evaluation is atomic; one version transition wins.
- Report research and methodology research remain distinct: methodology
  findings are advisory, source-attributed, and cannot satisfy application
  Evidence or execution authorization.
- Current methodology provider is a local synthetic fixture with
  `external_access: false`; constructing a provider with external access enabled
  is rejected. No public Internet research is enabled.
- Real Internet research remains blocked by the Mock-Only boundary and requires
  an approved research-provider path before activation.

## WP-10 — Class-specific claims, verification guarantees, and research synthesis

- Added class-specific claim builders for Broken Access Control, Business Logic,
  and File Handling with explicit dimensions, coverage, preconditions,
  positive/negative conditions, limitations, and unresolved cases.
- Endpoint-specific hypothesis generation now emits precise claims from observed
  Feature Model endpoints and skips missing path/method context.
- Verification records persist `verifier_kind`, `provider`, and
  `guarantee`; conclusion verification requires supported provenance and the
  current hypothesis version.
- Conclusion verification now rechecks finding-verification Evidence ownership,
  integrity, provider/guarantee, and subset provenance before using a finding as
  positive support.
- Evidence freshness is configurable per Engagement with an audited policy
  change event. Stale Evidence cannot satisfy a conclusion.
- RA19 blind-spot findings are contextual, synthetic-fixture-attributed, and
  advisory. RA20 synthesis correlates contradictions, duplicates, related leads,
  cross-feature relationships, chains, missing tests, and research references
  without mutating hypotheses or applying majority voting.
- External research remains disabled; external methodology providers are
  rejected.

## WP-11 — Class-executable hunting and adaptive research orchestration

- Added `MockBusinessLogicRuntime` and `MockFileHandlingRuntime`; the Execution
  Engine selects registered class runtimes and rejects unknown runtime keys.
- Orchestrator class probes derive runtime and endpoint from the validated
  claim scope, not an agent-supplied label.
- Class-specific Evidence conditions are evaluated before completing attempts;
  positive Evidence creates class-specific findings through the normal Evidence
  and verification path.
- Added class-specific Test Plan templates and persisted plan coverage.
- Added compound hypothesis decomposition with parent/child scopes and lineage;
  child conclusions do not conclude the parent.
- RA18 is now trigger/budgeted rather than invoked for every investigation:
  business/file or high-endpoint-complexity features, no existing research,
  and an Engagement research budget.
- RA19 and RA20 remain contextual, advisory, synthetic-source-attributed, and
  non-mutating; synthesis cannot resolve contradictions.
- DEF-017 (endpoint placeholder substitution) and DEF-018 (class-runtime
  fallback/eligibility) were fixed with regressions.

## WP-12 — Phase 0 taxonomy, Playbooks, and research governance

- Taxonomy is versioned and multidimensional; API is an attack surface.
- Coverage vectors are subclass-scoped, provenance-bearing, transition-validated,
  and never inherited by families.
- Playbook versions are immutable, content-hashed, schema-validated, and
  lifecycle-guarded. Only human APPROVERs may approve/deprecate.
- Draft/Proposed/Reviewed Playbooks cannot enter trusted selection.
- Overlays are Engagement-scoped and cannot mutate global versions.
- Playbook selection is advisory, records exclusions/missing context, and creates
  no execution operations or Evidence.
- ResearchNeeds require concrete Orchestrator-identified gaps; RA18 cannot be
  promoted to Playbook approval or Evidence.
- Source references are `REFERENCE_RECORDED`; no Mock-Only external content was
  fetched or reviewed.
- DEF-019 and DEF-020 were fixed with full-suite regressions.

## WP-13 — Guided Test Plans, evidence-backed coverage, and research narrowing

- Approved Playbook guidance is embedded in Test Plans as structured
  `playbook_guidance` with exact version/hash provenance and explicit
  `advisory_only: true` / `execution_authorized: false` markers.
- Test Plan creation rejects guidance that claims execution authority, is not
  advisory, or omits a trusted content hash.
- Playbook selection now treats vulnerability class and attack surface as
  independent constraints; wrong-class surface matches are excluded.
- Coverage transitions to `MOCK_TESTED`/`INTEGRATION_TESTED` require an
  Evidence-backed path with independent conclusion verification, matching
  attempt/scope/version provenance, Evidence ownership, and artifact integrity.
- Manual tested-state promotion is rejected. Coverage Evidence links are
  Engagement-scoped and do not expose another Engagement's provenance.
- Conflicting ResearchNeeds require overlapping structured claim scopes rather
  than merely different conclusions on one Feature.
- Rejected/superseded ResearchProposals no longer complete a need; proposal
  budgets are enforced. Reviewed/verified source statuses require recorded
  external access, which remains disabled under Mock-Only.
- Global Playbooks reject Engagement-specific identifier and credential fields;
  overlays reject tampered base versions.
- DEF-021 through DEF-025 were fixed with focused regressions.

## WP-14 — Phase 1 stateful workflow and file lifecycle

- Added an Engagement-scoped SQLite synthetic state domain for carts, orders,
  inventory, coupons, files, file events, processing jobs, and download tokens.
- State-changing workflow/file operations are risk-classified as
  `STATE_CHANGING`, require operation-specific approval, and pass through the
  existing Policy Engine, capability, Egress Broker, execution, and Evidence path.
- The automatic Orchestrator does not self-approve state-changing claims; they
  remain `INCONCLUSIVE` until a researcher-approved execution path is used.
- Business Logic enforces owner/tenant boundaries, server-side price authority,
  coupon reuse constraints, state-transition ordering, inventory
  reservation/release, stale-version detection, and idempotent replay.
- File uploads store inert descriptors and hashes only. No file bytes are
  accepted, written, parsed, decompressed, executed, or externally retrieved.
- File retrieval enforces ownership, tenant, public/private visibility, and
  single-use/expiry/bound token checks before token consumption.
- Processing is a deterministic metadata/thumbnail/convert simulation with job
  ownership, failure injection, retry counts, and result metadata only.
- Stateful claims carry explicit subclass IDs and state/file invariants. Coverage
  rejects wrong-family and unimplemented subclasses, preserves sibling
  distinctions, and never converts Mock testing into live readiness.
- DEF-026 through DEF-028 were fixed with focused regressions.

## WP-15 — Phase 2 authentication, REST, GraphQL, and sensitive data

- Added an Engagement-scoped synthetic authentication/session domain with
  hashed credentials/MFA codes, reset tokens, session tokens, session rotation,
  expiry, logout, revocation, and concurrent sessions. Raw secret values are not
  persisted or exposed in ordinary views.
- Added REST and GraphQL runtimes sharing identity, role, tenant, ownership,
  file, and workflow services. REST BOLA/BFLA and GraphQL object/function/
  property, depth/complexity, batching, and introspection behavior are local and
  deterministic.
- GraphQL read-only POST queries require the explicit `GRAPHQL_QUERY` protocol
  and `/graphql` path in policy and broker intent reconstruction; arbitrary POST
  read-only operations remain denied.
- Added class-specific authentication, REST, and GraphQL Claim Scopes, Test
  Plans, Evidence mapping, deterministic verification, and exact subclass
  coverage.
- The Orchestrator generates and executes read-only REST/GraphQL claims; auth and
  other state-changing operations remain approval-gated with no self-approval.
- Extended sensitive-data analysis with context-aware observations:
  category/hash only, source/destination Evidence, object-owner exposure, and
  conservative OBSERVED_VALUE/OBSERVED_FLOW/OBSERVED_EXPOSURE statuses. Legacy
  redacted Lead creation remains compatible.
- Upload quota, duplicate filename, and overwrite behavior were added without
  executing or parsing content.
- DEF-029 through DEF-034 were fixed with focused regressions.

## WP-16 — Adaptive research portfolio and structured Recon handoff

- Added a persisted Recon-to-Hunting handoff contract containing assets,
  applications, features, normalized endpoint templates, leads, auth contexts,
  coverage gaps, unknowns, and explicit recommendations.
- Added a learning/coverage-aware Research Portfolio Planner with explainable
  scores, budgets, and persisted campaign decisions.
- Added bounded adaptive campaign execution inside the Orchestrator adaptive
  stage. Safe planning actions and read-only plans may execute through the
  existing authorized probe path; state-changing plans are explicitly marked as
  requiring approval.
- Campaign findings use independent verification, Critic review, qualification,
  report readiness, and verified learning, matching the feature pipeline.
- Chain and contradiction opportunities remain advisory review decisions with no
  automatic aggregate conclusion or majority resolution.
- Campaigns are one-shot per round, idempotent, Engagement-scoped, and exposed
  through dashboard, browser control center, and CLI.
- DEF-035 through DEF-037 were fixed with regressions.

## Test evidence

- Full suite: **260 tests, all passing** (94 Full Mock Integration tests, 11
  Phase 0 governance tests, 5 Phase 0.1 knowledge-workflow tests, 14 Phase 1
  stateful workflow/file tests, 19 Phase 2 authentication/REST/GraphQL/
  sensitive-data tests, and 6 Phase 3 adaptive campaign tests, including
  spawned-process lease, task-claim, and checkpoint-restore coverage).
- New hardening tests in `tests/test_full_mock_integration.py`:
  - `test_local_broker_process_signed_permits_and_ipc_hardening`
  - `test_cross_instance_event_and_task_leases`
  - `test_persistent_scheduler_rate_limits_survive_instances`
  - `test_evidence_key_rotation_and_encrypted_backup_restore`
  - `test_retention_deletion_requires_marking_and_confirmation`
  - extended `test_checkpoint_recovery_and_idempotency_limits`
  - `test_loopback_browser_control_center_login_and_approval_action`
  - `test_browser_security_session_lifecycle_and_concurrent_actions`
  - `test_browser_merge_duplicate_interrupted_and_cross_engagement_isolation`
  - `test_browser_report_readiness_comparison_and_learning_explanation`
  - `test_browser_split_action_uses_evidence_gated_service`
  - `test_feature_review_gap_history_is_persisted_and_exposed`
  - `test_feature_review_comparison_tracks_gap_resolution`
  - `test_contextual_learning_recommendation_uses_investigation_context`
  - `test_full_lifecycle_store_dashboard_browser_cli_consistency`
  - `test_recon_and_orchestrator_rerun_are_idempotent_after_resume`
  - `test_transient_workflow_failure_retries_without_duplicate_artifacts`
  - `test_duplicate_report_revision_and_feedback_submissions_are_idempotent`
  - `test_lifecycle_cross_reference_integrity_rejects_foreign_entities`
  - `test_concurrent_recon_processes_do_not_duplicate_surface_records`
  - `test_hypothesis_conclusion_integrity_scenarios`
  - `test_multiprocess_attempt_and_finding_effects_are_singular`
  - `test_multiprocess_approval_consumption_has_one_effect`
  - `test_concurrent_checkpoint_restores_preserve_missing_record_reporting`
  - `test_hypothesis_conclusion_integrity_scenarios`
  - `test_methodology_research_is_contextual_source_attributed_and_advisory`
  - `test_endpoint_specific_hypotheses_are_structured_and_bounded`
  - `test_class_specific_claim_builders_and_evidence_conditions`
  - `test_blind_spot_and_cross_agent_synthesis_are_advisory`
  - `test_engagement_evidence_freshness_policy_controls_conclusion`
  - `test_orchestrator_uses_class_specific_runtimes_end_to_end`
  - `test_class_specific_test_plans_bind_claim_dimensions`
  - `test_compound_hypothesis_decomposition_preserves_parent_and_child_scope`
  - `test_orchestrator_uses_class_specific_runtimes_end_to_end`
  - `test_class_specific_test_plans_bind_claim_dimensions`
- Static Mock-Only check: no external HTTP/DNS/aiohttp clients. The only
  non-loopback network primitive is the local `AF_UNIX` broker IPC in
  `broker_process.py`; the browser control center binds only to loopback and
  rejects non-loopback hosts.

## Phase 5 security stabilization

### Critical defect fixed: GraphQL mutation classified as read-only

The prior audit demonstrated a `POST /graphql` `READ_ONLY` operation with
`protocol="GRAPHQL_QUERY"` could execute the synthetic `updateProfile` mutation
and change `USER` to `ADMIN`. Phase 5 removed the trust in caller-supplied
operation metadata:

- `src/research_core/graphql_protocol.py` parses the GraphQL document in the
  trusted decision/execution path, validates root fields against the synthetic
  schema, rejects ambiguous/multiple operations without a name, rejects
  conflicting legacy headers, and binds a canonical document digest.
- `src/research_core/policy.py` derives GraphQL semantics from the parsed
  document. A mutation cannot enter the `READ_ONLY` path; a mutation requires
  `STATE_CHANGING` and approval.
- `src/research_core/rest_graphql_mock.py` executes only the parsed operation,
  not caller-selected operation/field headers.
- `src/research_core/claim_integrity.py` validates GraphQL claim semantics and
  rejects a mutation described as `READ_ONLY`.
- `src/research_core/campaign.py` and `orchestrator.py` validate the claim's
  authoritative operation before executing a plan.
- `src/research_core/broker_process.py` / `broker_client.py` bind operation
  class and GraphQL document digest into the signed permit.

### Additional Phase 5 hardening

- Durable `CampaignLoopService` with explicit stop conditions, interrupted-round
  resume, in-flight operation reconciliation, and no replay.
- `operation_cancellations` with `REQUESTED`/`ACKNOWLEDGED`/
  `UNABLE_TO_INTERRUPT` states and audit events.
- Encrypted Evidence `restore_missing` never overwrites existing content and
  reports conflicts.
- Central adapter boundary for 13 integration categories: mock enabled, real
  adapters disabled, no network imports, raw credentials rejected.
- Synthetic mailbox secret handles, access audit, expiry/use enforcement, and a
  disabled IMAP contract.
- Provider context minimization, secret filtering, no execution authority,
  disabled external providers, and a bounded specialist roster.
- Planner consumes the persisted Recon Handoff and detects stale/missing/
  invalid handoffs and invalid Lead Evidence.

### Test evidence

- `tests/test_phase5_security.py` — 12 adversarial GraphQL/authority tests.
- `tests/test_phase5_registry.py` — 6 registry reconciliation tests.
- `tests/test_phase5_handoff.py` — 7 handoff consumption tests.
- `tests/test_phase5_loop.py` — 8 durable loop/recovery tests.
- `tests/test_phase5_mailbox.py` — 6 identity/mailbox/account tests.
- `tests/test_phase5_adapters.py` — 7 adapter boundary tests.
- `tests/test_phase5_execution.py` — 4 execution/Evidence tests.
- `tests/test_phase5_classes.py` — 4 class readiness tests.
- `tests/test_phase5_providers.py` — 5 provider/specialist tests.
- `tests/test_phase5_ui.py` — 4 interface/control tests.

### Post-run regression corrections

- Deep verification now checks baseline/alternate Evidence generically instead of
  only the legacy access-control fixture keys, so REST/GraphQL findings verify
  correctly.
- Class readiness accepts legacy claim scopes that omit `subclass_ids` by
  inferring a supported subclass from the vulnerability class and dimensions;
  unsupported or unknown classes still fail closed.
- Campaign planning refuses to create Test Plans for imprecise or unsupported
  class scopes and records an advisory `REVIEW_HYPOTHESIS` instead.
- Hypothesis plan selection includes a deterministic class-specificity priority
  so business-logic and file-handling runtimes are exercised end to end.
