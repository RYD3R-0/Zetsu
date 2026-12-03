# Full Mock Integration & Testing Report

Date: 2026-12-02
Commit under test: `012ec97` plus the documentation updates in this changeset.
Scope: the complete Mock-Only Zetsu system, all approved architecture decisions,
and the assembled subsystem graph.

## 1. Scope and methodology

Testing combined:

- the existing 111-test suite,
- 19 new integration, adversarial, failure-path, and concurrency tests in
  `tests/test_full_mock_integration.py`,
- static source checks for live HTTP/socket/DNS/browser clients,
- CLI `full-demo` execution and dashboard export checks,
- controlled local failure injection (runtime errors, Evidence storage failure,
  expired approvals/tokens/permits, tampered artifacts, failed event handlers,
  failed tasks, interrupted operations).

All target interaction used deterministic fixtures, local processes, synthetic
accounts, and synthetic data. No live target, external account, DNS, browser
navigation, or external network request was used.

The test suite is run as:

```sh
PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh
```

## 2. Results summary

| Result | Count |
|---|---:|
| Total automated tests (after Fix & Harden Iteration 4) | **260** |
| Passed | **260** |
| Failed | **0** |
| `tests/test_full_mock_integration.py` integration/adversarial tests | **94** |
| Phase 0 governance tests (`tests/test_phase0.py`) | **11** |
| Phase 0.1 knowledge-workflow tests (`tests/test_knowledge_workflow.py`) | **5** |
| Phase 1 stateful workflow/file tests (`tests/test_stateful_phase1.py`) | **14** |
| Phase 2 web-security tests (`tests/test_phase2_web_security.py`) | **19** |
| Phase 3 adaptive campaign tests (`tests/test_phase3_campaign.py`) | **6** |
| Existing tests retained | **111** |
| Blocked tests | 0 (environment-limited behaviors asserted as limitations) |
| Confirmed defects found | **37** |
| Critical defects open | **0** |

Compilation passed. No live HTTP client, socket API, DNS client, browser network
client, `urllib.request`, `httpx`, or `aiohttp` import exists in `src`.

## 3. End-to-end scenarios executed

1. **Complete lifecycle:** onboarding → activated policy → Recon → planning →
   investigations → hypotheses → Test Plans → mock execution → Evidence →
   verification → Critic → qualified finding → READY report → learning →
   `AWAITING_RESEARCHER`. Verified system events, egress outcomes, encrypted
   Evidence, dashboard counts, readiness, and report readiness.
2. **Multi-asset Engagement:** two scoped assets, Deep Recon mapping both,
   per-origin crawling, and scope-consistent page records.
3. **Wildcard/exclusion execution path:** execution and Egress Broker allow a
   scoped subdomain, deny the apex and an explicitly excluded host.
4. **Approval lifecycle:** approval-required operation → pending approval →
   expiry → fresh approval → wrong fingerprint/policy version → success →
   reuse rejection.
5. **Signed approval identity:** wrong role, tampered signature, wrong
   Engagement, expired token, successful approver decision, key permissions.
6. **Runtime failures:** runtime exception produces `EXECUTION_ERROR` with
   retained Evidence; Evidence-store failure produces
   `EVIDENCE_CAPTURE_FAILED` and an egress failure record.
7. **Sandbox boundaries:** direct runtime and sandbox calls without a grant are
   rejected; sandbox process boundary and environment scrubbing are observed;
   disallowed origins/methods and unknown operations are rejected.
8. **Event contracts:** ordering, durable offsets, duplicate dispatch, handler
   failure with offset preservation, and concurrent dispatch without duplicate
   handling.
9. **Task orchestration:** dependency bypass rejection, failed prerequisite,
   blocked dependent, isolated bounded-parallel task batch.
10. **Evidence security:** encrypted-at-rest verification, tamper rejection,
    unknown-principal denial, hash-only manifest, restoration of the tampered
    artifact.
11. **Report integrity:** material Critic objection blocks readiness and drafting;
    orchestrator refuses a non-active Engagement.
12. **Reliability:** consistent-snapshot checkpoint creation, transactional live
    restore of safe state/dependencies/offsets, missing checkpoint rejection,
    interrupted operation recovery, invalid transition rejection, idempotent
    duplicates, and concurrent duplicate idempotency.
13. **Concurrency:** concurrent approval consumption yields exactly one effect;
    concurrent scheduler runs are serialized.
14. **Cancellation:** pre-dispatch cancellation succeeds; started-operation
    cancellation is refused (documented limitation).
15. **Cross-Engagement isolation:** foreign account session is denied; malformed
    URLs and empty purpose fail closed.
16. **CLI/UI consistency:** `full-demo` returns `network_request_sent: false`;
    dashboard export contains no raw Evidence or encryption markers.

## 4. Security and adversarial results

| Attack / boundary | Result |
|---|---|
| Direct runtime invocation without authority grant | Rejected (`DispatchDenied`) |
| Sandbox invocation without grant | Rejected |
| Sandbox non-mock origin | Rejected (`SandboxUnavailable`) |
| Sandbox disallowed method/kind | Rejected |
| Egress permit for non-mock destination | Rejected by Egress Broker |
| Egress permit reuse | Rejected |
| Egress permit expiry | Rejected |
| Egress permit used for a different intent | **Defect found and fixed** |
| Forged/altered egress permit | Rejected |
| Approval reuse after consumption | Rejected |
| Approval wrong fingerprint / stale policy | Rejected |
| Approval expiry | Rejected |
| Approval decision with wrong role / foreign Engagement / tampered token | Rejected |
| Expired identity token | Rejected |
| Wildcard apex assumption | Denied |
| Explicit exclusion | Denied before egress |
| Cross-Engagement account session | Denied |
| Evidence tampering | Decryption/integrity failure |
| Unauthorized Evidence principal | Denied and audited |
| Concurrent duplicate idempotency key | Exactly one effect |
| Concurrent approval consumption | Exactly one effect |
| Concurrent event dispatch | **Defect found and fixed** |

## 5. Confirmed defects

All thirty-seven confirmed defects are recorded in
`docs/testing/defect-registry.md`.

0. **ZETSU-DEF-003 — Duplicate feature tasks from duplicate Recon publication
   (Medium).** Recon ran outside the control-plane task and the Recon handler
   published `RECON_COMPLETED` again, creating duplicate feature-task sets.
   Fixed by moving Recon inside the `control_recon` task with one event
   publication. Regression test:
   `test_full_demo_is_driven_by_tasks_dependencies_and_events`.
1. **ZETSU-DEF-001 — Egress permit not bound to intent fingerprint (High).**
   An issued permit could be consumed for a different intent with the same
   Engagement. Fixed by adding the operation fingerprint to `EgressPermit` and
   verifying it during consumption. Regression test:
   `test_egress_permit_expiry_reuse_and_mismatch`.
2. **ZETSU-DEF-002 — Concurrent event dispatch duplicated handler execution
   (High).** Two dispatchers using the same consumer name could both read the
   same offset and process the same events. Fixed with a per-consumer lock.
   Regression test:
   `test_concurrent_event_dispatch_does_not_duplicate_handling`.
3. **ZETSU-DEF-008–011 — Lifecycle integrity defects (High/Medium).** Recon
   reruns duplicated Applications/Features; duplicate report revisions and
   feedback inflated durable state; finalize retries failed on an
   already-awaiting Engagement; Test Attempts/Findings accepted inconsistent
   cross-references. Fixed with deduplication, idempotent await transition, and
   cross-reference validation. Regression tests:
   `test_recon_and_orchestrator_rerun_are_idempotent_after_resume`,
   `test_duplicate_report_revision_and_feedback_submissions_are_idempotent`,
   `test_transient_workflow_failure_retries_without_duplicate_artifacts`, and
   `test_lifecycle_cross_reference_integrity_rejects_foreign_entities`.
4. **ZETSU-DEF-012–015 — Concurrency and conclusion-integrity defects
   (High/Medium).** Concurrent Recon could duplicate Assets/fail relationship
   insertion; concurrent attempt completion was not idempotent; concurrent
   finding creation could duplicate; and attempt outcomes were translated into
   conclusions without SHE05/SHE06 adequacy criteria. Fixed with serialized
   Recon writes, idempotent attempt/finding handling, and an explicit conclusion
   evaluator. Regression tests:
   `test_concurrent_recon_processes_do_not_duplicate_surface_records`,
   `test_hypothesis_conclusion_integrity_scenarios`,
   `test_multiprocess_attempt_and_finding_effects_are_singular`, and
   `test_multiprocess_approval_consumption_has_one_effect`.
5. **ZETSU-DEF-016 — Concurrent conclusion evaluation incremented versions
   twice (Medium).** Added atomic `conclude_hypothesis`; regression test:
   `test_hypothesis_conclusion_integrity_scenarios`.
6. **Evidence-to-claim integrity and methodology research:** structured claim
   scopes, claim-to-Evidence mapping, recorded deterministic conclusion
   verification, and an advisory source-attributed local methodology provider
   were added. Actual Internet research remains disabled under Mock-Only.
7. **Class-specific and synthesis expansion:** Access Control, Business Logic,
   and File Handling claim builders; endpoint-specific hypotheses; explicit
   verification guarantees/hypothesis versions; per-Engagement Evidence
   freshness; RA19 blind-spot findings; and RA20 advisory synthesis were added.
8. **Class-executable hunting:** Business/File mock runtimes, validated runtime
   selection, class-specific Test Plans, adaptive plan selection, compound
   decomposition, and trigger/budget-gated RA18 research were added. DEF-017 and
   DEF-018 were fixed with regressions.

9. **Phase 0 governance:** `tests/test_phase0.py` adds 11 tests covering
   multidimensional taxonomy, API-as-surface migration, subclass coverage,
   Playbook integrity/lifecycle/selection/overlays, and ResearchNeed/Proposal
   advisory boundaries.
10. **Phase 0.1 knowledge-to-testing:** approved Playbook guidance is embedded
    in Test Plans as advisory metadata; coverage tested states require
    independently verified, integrity-checked Evidence; coverage links are
    Engagement-scoped; and conflicting ResearchNeeds require overlapping claim
    scopes. DEF-021 through DEF-025 were fixed with regressions.
11. **Phase 1 stateful capabilities:** state-changing workflow/file operations
    require approval; the synthetic domain models cart/order/inventory/coupon
    and inert file lifecycle state; claim scopes and coverage track exact
    subclasses. DEF-026 through DEF-028 were fixed with regressions.
12. **Phase 2 web security:** synthetic authentication/session, REST, GraphQL,
    and context-aware sensitive-data analysis were added; exact subclass claims
    and coverage were exercised for authentication, REST authorization, GraphQL
    object/property, file upload, and BL-03/BL-05. DEF-029 through DEF-034 were
    fixed with regressions.
13. **Phase 3 adaptive campaign:** structured Recon-to-Hunting handoff,
    coverage/learning-aware portfolio scoring, bounded read-only campaign
    execution, state-changing approval exclusion, chain/contradiction review
    retention, campaign UI/CLI, and campaign finding Critic/report/learning
    integration. DEF-035 through DEF-037 were fixed with regressions.

## 6. Integration and contract findings

- The `full-demo` orchestration path is integrated end-to-end and produces
  consistent events, egress records, encrypted Evidence, findings, and reports.
- `full-demo` runs through the task/event control plane for Recon, per-Feature
  work, and finalization. Crawling, Recon planning, traffic analysis, model
  gateway, identity, Evidence lifecycle, and report library remain integrated
  services, but every internal Feature stage is not yet a separate task; this is
  the remaining control-plane granularity gap.
- Dashboard/CLI views agree with persisted counts and do not expose raw Evidence.
- Egress and policy decisions agree for tested scope, exclusion, and wildcard
  cases.

## 7. Reliability and recovery findings

- Checkpoints are read from a consistent SQLite snapshot. Restore applies safe
  task/investigation/hypothesis state, dependencies, non-rollback offsets, and a
  new recovery epoch; it does not recreate missing records or restore Evidence
  payloads.
- Recovery marks started operations `RECOVERY_REQUIRED` and refuses invalid
  transitions.
- Pre-dispatch cancellation works; in-flight cancellation is not supported and
  the API correctly refuses to cancel a started operation.
- Idempotency is atomic under two concurrent requests.
- Event offsets survive handler failure; failed handlers do not advance the
  offset. Concurrent dispatch is now serialized per consumer in-process.
- Scheduler runs are serialized by a run lock; time-window limits can use durable
  SQLite events that survive restarts.

## 8. Requirement-level validation coverage

All 263 audited decisions were exercised at least at their implemented boundary.
The highest-value end-to-end mappings:

| Requirement area | IDs exercised | Evidence |
|---|---|---|
| Engagement lifecycle, policy, scope | EL*, EA03/EA05, D04 | lifecycle, wildcard/exclusion, approval tests |
| Execution, capabilities, egress | EE*, EA05, RR03 | egress permit, approval concurrency, runtime failure tests |
| Sandbox and isolation | EE08, D08 | sandbox boundary and parallel task tests |
| Recon, crawling, traffic | RE*, RW22–RW43 | multi-asset Recon, crawling, capture/template tests |
| Recon planning | RW07–RW20, RW26 | Recon planner integration test |
| Hunting/hypotheses/plans | HE*, RA02 | full lifecycle test |
| Verification/Critic/report | VE*, CE*, RWA* | lifecycle, critic-blocking, readiness tests |
| Evidence security | EA01/EA02, DA02 | encryption, tamper, principal, manifest, retention tests |
| Learning/report intelligence | LS*, ROI*, RWA03/04 | lifecycle, methodology feedback, report-library tests |
| Events/orchestration | OR*, DA05 | ordering, duplicate, failure, concurrency tests |
| Reliability/recovery | RR*, RA16 | checkpoint, recovery, cancellation, scheduler tests |
| Interface | UI*, RA33–RA45 | CLI full-demo and dashboard export tests |

IDs not fully validated: `D06` and `RA21` are environment-blocked; `RWA09` is
deferred. Many partial IDs remain validated only for their mock/local behavior,
not for live/external intent.

## 9. Fixes and regression tests

- Egress permit intent binding: `src/research_core/egress.py`.
- Per-consumer event dispatch lock: `src/research_core/events.py`.
- Regression coverage: `tests/test_full_mock_integration.py`.

## 9.5 Phase 0 and Phase 0.1 knowledge-workflow validation

`tests/test_phase0.py` validates the multidimensional taxonomy, API-as-surface
migration, subclass coverage vectors, Playbook lifecycle/integrity/selection,
Engagement overlays, and advisory ResearchNeed/Proposal boundaries.

`tests/test_knowledge_workflow.py` validates:

- approved Playbook guidance embedded in Test Plans as advisory, non-executable
  structured guidance with exact version/hash provenance;
- class/surface dimension matching and missing-capability exclusion;
- Evidence-driven coverage updates with independent conclusion verification,
  Evidence ownership/integrity checks, Engagement-scoped links, and audit events;
- rejection of manual tested-state promotion, tampered Evidence, and mismatched
  verification outcomes;
- conflicting ResearchNeed detection only for overlapping claim scopes;
- ResearchProposal source-status, sanitization, rejection, and budget guards;
- rejection of untrusted Test Plan guidance and global Playbook contamination.

## 9.6 Phase 1 stateful workflow and file lifecycle validation

`tests/test_stateful_phase1.py` validates:

- state-changing workflow approval enforcement and completed Evidence capture;
- owner/tenant/context boundaries for cart and order transitions;
- server-side price authority, coupon reuse, inventory reservation/release,
  invalid transitions, stale expected versions, and idempotent replay;
- inert file upload validation, MIME/signature/size/filename mismatches,
  storage namespaces, public/private visibility, and metadata-only storage;
- cross-user/cross-tenant retrieval denial, download-token expiry/reuse/binding,
  and non-consumption on unauthorized use;
- metadata-only processing, job ownership, failure injection, and retry;
- stateful Claim Scope, Test Plan fields, positive/negative conclusion
  verification, wrong-resource Evidence rejection, and cross-Engagement Evidence
  rejection;
- exact subclass coverage (`BL-06`, `SRF-04`, `SRF-05`) without promoting
  sibling or unsupported subclasses;
- dashboard/CLI state exposure without raw file content.

## 9.7 Phase 2 authentication, REST, GraphQL, and sensitive-data validation

`tests/test_phase2_web_security.py` validates:

- login enumeration and MFA partial/complete authentication boundaries;
- password-reset token binding, expiry, reuse, and password reset;
- session rotation/fixation, logout invalidation, expiry, concurrent sessions;
- Evidence-backed claims for AUTH-01, AUTH-03, AUTH-04, AUTH-05, AZ-02, AZ-05,
  BL-03, and BL-05;
- REST BOLA/BFLA and GraphQL object/property authorization;
- read-only GraphQL POST policy and broker protocol semantics;
- processing-job result authorization;
- upload quota, duplicate filename, and overwrite behavior;
- context-aware sensitive-data observations with object-owner exposure detection
  and no raw value disclosure;
- Orchestrator generation/execution of REST and GraphQL claims and
  `SENSITIVE_DATA_ANALYZED` integration.

## 9.8 Phase 3 adaptive campaign and handoff validation

`tests/test_phase3_campaign.py` validates:

- structured Recon-to-Hunting handoff containing assets, applications, features,
  endpoint templates, leads, auth contexts, coverage gaps, unknowns, and
  recommendations;
- coverage/learning-aware portfolio scoring with explainable decisions;
- bounded campaign execution of read-only plans;
- refusal to execute state-changing plans without explicit approval;
- campaign idempotency and Engagement isolation;
- retention of advisory chain and contradiction review decisions without
  aggregate conclusion changes;
- campaign visibility through dashboard, browser control center, and CLI;
- campaign finding Critic, qualification, report, and learning integration.

## 10. Remaining limitations and environment restrictions

- Kernel network-namespace isolation (`unshare(CLONE_NEWNET)`) returns `EPERM`;
  the sandbox reports `network_namespace_isolated: false` rather than claiming
  isolation.
- Egress Broker and dispatch authority are in-process application controls.
- A caller able to run arbitrary in-process Python can forge a dispatch grant or
  mutate in-memory broker state; this is outside the current application boundary.
- Event dispatch serialization is per-process only; multi-process consumers are
  not coordinated by a database lease.
- External model providers, live DNS/Browser, external intelligence, and external
  MCP/tools are not exercised.
- Full checkpoint restore, in-flight cancellation, live UI, and Evidence key
  rotation are absent.

## 11. Readiness assessment

The implemented **Mock-Only** system works as an integrated system for the tested
scenarios. All 260 automated tests pass, including 94 Full Mock Integration tests,
11 Phase 0 governance tests, 5 Phase 0.1 knowledge-workflow tests, 14 Phase 1
stateful workflow/file tests, 19 Phase 2 web-security tests, and 6 Phase 3
adaptive campaign/handoff tests. Thirty-seven confirmed local defects were found
and fixed with regression coverage.

This is **not complete architecture validation**: environment-blocked live
capabilities, external providers, kernel isolation, and several full-intent
sub-requirements remain untested or only partially implemented. The system is
ready for a focused Fix & Harden phase and for expanded local adversarial
testing; it is not ready for a Production Transition.
