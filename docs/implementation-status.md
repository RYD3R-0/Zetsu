# Implementation status

Last updated after the full mock-only implementation milestone.

## Implemented and tested

### Foundation and security controls

- SQLite persistence, migrations, audit events, and append-only execution
  operation lifecycle events.
- Engagement lifecycle: draft, activation, pause/resume,
  `AWAITING_RESEARCHER`, completion, and global kill switch.
- Single-active-Engagement enforcement with serialized activation/resume and a
  policy fail-closed check for inconsistent stored state.
- Strict exact-origin scope evaluation and fail-closed URL normalization for
  the documented ambiguous cases.
- Evidence storage: SHA-256 verification, canonical Engagement IDs, path
  containment, symlink rejection, POSIX owner-only path checks, and
  same-Engagement Evidence link validation.
- Ordinary URL metadata minimization (origin only) in policy audit and
  operation rows; full URL retained only in local Raw Evidence.
- Immutable policy snapshots created at activation; Policy Engine, Recon, and
  execution capabilities are bound to the snapshot ID/version.
- Approval decisions require a non-empty local approver identity, recorded in
  the approval record and audit event.
- Scheduler enforces total-queue and per-origin operation limits plus stop
  conditions.
- Local checkpoint service records state metadata without permitting replay.
- Feature Review reconstruction from Evidence and cross-feature relationship
  hypotheses.
- Composite Test Plans include endpoint context from all linked feature
  Evidence records.
- Report Outcome Intelligence deterministically categorizes triager messages
  (duplicate, insufficient PoC, reproducibility, impact, scope, severity, and
  related categories) while preserving the original message.
- Agent role capability profiles constrain operation methods for operations that
  declare an Agent role; every operation still requires policy, capability,
  and approval checks.
- Sensitive-data observation over captured Evidence creates redacted Leads
  without copying raw values.
- Adaptive-investigation advisor recommends next dependency-aware mock actions.
- Report-readiness checklist gates draft generation on qualification,
  verification, Critic state, and Evidence availability.
- Explainable Asset prioritization scores in-scope/eligible assets using kind,
  mapped applications, and feature coverage.
- Coverage reporting exposes dimensional counts and visible gaps without
  collapsing coverage into a single percentage.
- Engagement-isolated knowledge retrieval returns target-scoped and global
  Pattern Knowledge without mixing other Engagements.
- Static HTML dashboard export produces a local mock-only researcher view
  without a server or raw Evidence.
- Report lifecycle history records guarded `DRAFT → READY → SUBMITTED → …`
  transitions.
- Dependency-aware Agent task queuing with readiness/completion/blocking.
- Knowledge version history, rollback, and unresolved contradiction records.
- Report Outcome Intelligence pattern analysis across local triage outcomes.
- Ordered composite-chain verification requires Evidence for every chain step
  and records both the chain and a verification outcome.
- Structured system-event publication for orchestration stages.
- Executing local Agent task runtime with role checks, dependencies, handlers,
  context copies, and failed-task records.
- Mock Browser session/traffic capture with page visits, request/response
  events, Evidence linkage, and no sockets or real browser; Deep Recon invokes
  the mock capture workflow.
- Coverage-based Recon readiness evaluation and dashboard exposure.
- Evidence manifest export with hashes and metadata only.
- Researcher-reviewed knowledge generalization into global Pattern Knowledge.
- AES-256-GCM Evidence encryption at rest with an owner-only local key file.
- Authority dispatch grants that reject direct runtime invocation.
- Local process-boundary sandbox with resource limits, scrubbed environment,
  origin/method allowlists, and best-effort network-namespace denial.
- Time-windowed scheduler limits and a serialized scheduler run lock.
- Mock WebSocket/SSE stream capture linked to the browser session Evidence.
- Durable event-dispatcher offsets with failure-stop semantics.
- Provider-agnostic model gateway with a local deterministic adapter, context
  allowlisting, fallback, and token/cost telemetry.
- Independent review provenance events for verification and critic stages.
- Local Report Intelligence Library with deterministic reference ranking and
  draft reference-research sections.
- Scope rules now support wildcard subdomains, explicit exclusions, and CIDR
  networks with exclusion-first evaluation and snapshot persistence.
- Protected Evidence reads require a registered principal role and Engagement
  authorization, with denied-access auditing.
- Feature Review records independent-review provenance through the model gateway.
- Deterministic traffic parsing and endpoint-template normalization preserve the
  original captured records while cataloging derived templates.
- Policy enforces program-mandated request headers from an approved Program ROE.
- TF-IDF knowledge retrieval with Engagement isolation.
- Idempotency-key duplicate suppression and pre-dispatch operation cancellation.
- Metadata-only checkpoint restore validation with no replay.
- Recon depth profiles now affect mock feature coverage (Quick limits each
  application to its first fixture feature).
- Account/session context records bound to Engagement, role, tenant, and auth
  state; execution intents with a session ID are denied if the session is
  foreign or unauthenticated.
- Entity relationship graph persistence with Recon asset→application and
  application→feature relationships.
- Basic structured research search across features, hypotheses, findings,
  leads, and knowledge items.
- Evidence access audit records for successful reads and integrity failures.
- One-use mock execution capabilities bound to operation fingerprint, policy
  version, and stop-state generation, with pre-runtime revalidation.
- Operation-bound approval records with expiry, approval/rejection, fingerprint
  matching, policy-version matching, and single consumption.
- Mock HTTP, Browser, Tool, Script, and access-control runtimes. All are
  deterministic and networkless.

### Research workflow

- Program onboarding and approval records.
- Asset Registry, exact-origin scope classification, and testing eligibility.
- Mock Recon Engine: application map, features, endpoint fixtures, coverage,
  discovery Evidence, and Leads.
- Persistent Feature Investigations and Feature Review outcomes.
- Security Hypothesis Engine: Logic, Evidence, Pattern, and Relationship
  generation modes; versioned hypothesis records; Test Plans.
- Test Attempts with result separation.
- Orchestration from Recon through Hypothesis, Test Plan, mock execution,
  Verification, Critic, finding qualification, draft report, learning record,
  and `AWAITING_RESEARCHER`.
- Verification Engine with Evidence ownership/hash validation and
  `VERIFIED`/`NOT_VERIFIED`/`INCONCLUSIVE` outcomes.
- Critic reviews with material-objection blocking.
- Draft-only Report Writer for qualified, verified findings.
- Learning System records for Target Memory and Lessons Learned.
- Report Outcome Intelligence records outcomes and lessons with provenance.
- Execution Scheduler with queue limits and stop-condition checks.
- Recovery Service marks `STARTED` operations as `RECOVERY_REQUIRED` without
  blind replay.
- Agent/model registry and isolated task records (no model/provider calls).
- Researcher dashboard service, command intake, approval listing, report
  listing, and recovery command.
- CLI `full-demo` runs the complete local mock pipeline.

## Validation

- `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh`: **96 tests passed**.
- Python compilation passed.
- Source search found no live HTTP client, socket API, Browser network client,
  or external transport implementation.
- CLI `full-demo` completed through the full mock pipeline with
  `network_request_sent: false`.

Test modules:

- `tests/test_foundation.py`: policy, lifecycle, Evidence, capability,
  migration, and CLI security behavior.
- `tests/test_mock_pipeline.py`: onboarding, Recon, hypotheses, full pipeline,
  approvals, and stale capability.
- `tests/test_operations.py`: scheduler, recovery, agents/models, dashboard,
  outcomes, mock runtime families, hypothesis reopening, and full CLI demo.

## Partially implemented

- **Scope:** exact-origin/path prototype only. Wildcards, exclusions, IP/CIDR,
  DNS, redirect, IDNA/transport differential behavior remain open.
- **Recon:** deterministic fixture discovery only. No live crawling, browser
  capture, traffic ingestion, or external sources.
- **Hunting/Hypotheses:** core lifecycle and four generation modes exist;
  cross-feature composite reasoning and calibrated prioritization are partial.
- **Execution:** capability/approval/stop checks are application-level only.
  Scheduling is serial; account/session registries, rate limits, and in-flight
  cancellation are partial.
- **Approval identity:** approval state and consumption are real, but approver
  authentication and researcher UI workflow are minimal.
- **Feature Review:** checkpoint records exist; there is no independent reviewer
  Agent/model yet.
- **Verification/Critic:** deterministic local implementations exist; they use
  caller-supplied booleans/rationale, not independent model reasoning.
- **Learning:** persistence and provenance exist; contextual/semantic retrieval,
  contradiction workflows, and rollback UI are partial.
- **Report writing:** draft generation works for verified mock findings; public
  reference research and the advanced Report Intelligence Library are deferred.
- **Dashboard:** local service/CLI only; no browser-based UI or authentication.
- **Reliability:** write-ahead operation history and recovery marking exist;
  checkpoint restoration, idempotency keys, and full crash recovery are partial.

## Blocked / deferred

- Live HTTP, Browser, Tool, or Script execution.
- Real target crawling/scanning or external network access.
- OS-level egress isolation and the separate Execution Authority/Egress Broker
  design.

These remain outside the current mock-only development phase.

## Known security limitations

- The application-level capability authority is not an OS sandbox.
- Direct Python callers can still invoke a runtime object directly; the current
  live-network risk is zero only because all runtimes are mock-only.
- Policy decisions are not bound to immutable scope snapshots.
- Caller-provided `READ_ONLY` is not independently proven semantically.
- Raw Evidence is plaintext in local owner-only storage; no encryption or
  key-management system is implemented.
- SQLite triggers are logical protections and can be removed by a database
  writer.
- Cross-Engagement Evidence ownership is enforced in application code, not by
  a composite database constraint.
