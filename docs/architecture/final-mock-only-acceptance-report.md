# Final Mock-Only Architecture Acceptance Report

Baseline: Fix & Harden Iteration 4 (`d3d9fed`) plus this acceptance changeset.
Scope: strictly Mock-Only. No live targets, external HTTP/DNS/Browser, external
providers, accounts, or report submission.

## Post-acceptance capability expansion

The accepted baseline was subsequently extended locally:

- Researcher dashboard now exports detailed HTML and JSON: applications, open
  investigations, hypotheses, Agent task states, findings, reports, Evidence
  metadata, approvals, readiness, and recent events; raw Evidence and encryption
  markers are excluded.
- Hypothesis quality metadata is persisted per hypothesis: quality score,
  priority score, information gain, expected secure behavior, preconditions, and
  dedup group. Priority ordering is tested.
- Event receipts, task outputs/attempts, scheduler rate events, and
  post-checkpoint progress protection were added to recovery.
- Retry classification no longer auto-retries ambiguous `RuntimeError`; policy
  failures are classified first.

Current suite after expansion: **260 tests, all passing** (94 Full Mock
Integration tests plus 11 Phase 0 governance, 5 Phase 0.1 knowledge-workflow,
14 Phase 1 stateful workflow/file, 19 Phase 2 authentication/REST/GraphQL/
sensitive-data, and 6 Phase 3 adaptive campaign/handoff tests covering taxonomy,
Playbooks, coverage, research, stateful claims, file lifecycle, auth/session
boundaries, API authorization, GraphQL resolvers, portfolio planning, structured
Recon handoff, adversarial multiprocessing, recovery, dashboard, quality,
Evidence-viewing, learning-recommendation, and vulnerability-class behavior).

Later expansion added: protected/redacted Evidence viewing and export; explainable
Learning Advisor recommendations with target/global isolation; vulnerability-class
hypotheses derived from endpoint function classes.

## 1. Requirement-level status

The authoritative per-decision matrix remains
`docs/architecture/feature-implementation-matrix.md` with **263 audited
decisions** (254 architecture IDs + 9 ADRs).

| Final classification | Count |
|---|---:|
| FULLY_IMPLEMENTED_AND_VALIDATED | 9 |
| PARTIALLY_IMPLEMENTED | 251 |
| BLOCKED_BY_ENVIRONMENT | 2 |
| DEFERRED_BY_APPROVED_ARCHITECTURE | 1 |
| NOT_IMPLEMENTED | 0 |
| PRODUCTION_ONLY_NOT_ENABLED | live/external portions within partial IDs; no separate IDs |

The 9 fully implemented/validated decisions are `D01` and ADR-001, ADR-002,
ADR-004, ADR-005, ADR-006, ADR-007, ADR-008, ADR-009. ADR-003 is partial.

The 251 partial decisions have working mock-local behavior but retain live,
external, kernel, production, or depth gaps. They are not represented as complete
requirements. The two environment-blocked decisions are `D06` (external
intelligence sources) and `RA21` (shared external MCP/tools). `RWA09` is deferred
by the approved architecture.

No aggregate completion percentage is asserted; the matrix records functional,
integration, and test evidence per ID.

## 2. Locally completed in this acceptance pass

- Event-processing receipts (`event_processing_receipts`) committed atomically
  with consumer offsets. Duplicate delivery with a completed receipt skips the
  handler and advances progress.
- Checkpoint restore now covers task outputs, task attempt history, event
  receipts, task dependencies, consumer offsets, scheduler rate events, recovery
  epoch, and Evidence availability.
- Post-checkpoint progress detection: if any consumer offset is newer than the
  checkpoint, older task/investigation/hypothesis state is **not** restored,
  preventing newer event progress from being combined with older workflow state.
  The restore reports `post_checkpoint_progress=true` for review.
- Retry classification hardened: `PermissionError` is classified as
  `BLOCKED_BY_POLICY` before generic transient handling; `RuntimeError` is no
  longer automatically transient and requires researcher review.
- Persistent supervised broker process reused across dispatch and database paths,
  with per-request authentication and restart-on-death.
- x86_64 sandbox seccomp/no-new-privs/capability/fd restrictions verified with a
  spawned socket-denial test; required seccomp profiles fail closed when
  unavailable.

## 3. Remaining local gaps and disposition

| Gap | Disposition |
|---|---|
| Checkpoint does not inline Evidence payloads | Intentional separation: use encrypted backup/restore; missing Evidence is reported, never fabricated |
| Task retry policies are classification-based, not per-task-type budgets | Locally implemented with a generic bounded policy; per-type tuning is future refinement |
| Event effects are not transactionally atomic with arbitrary handlers | At-least-once documented; receipts prevent duplicate logical handling only after receipt commit |
| Per-task result/event-receipt restoration does not rewind completed tasks | Deliberate safety choice; completed effects are never replayed |
| AArch64 seccomp profile | Environment/architecture gap; required profiles fail closed |
| Distinct UID and kernel network isolation | Environment-blocked; same-UID limitation explicit |
| Live HTTP/Browser/DNS/external providers/MCP | Production-only/not enabled |
| Full live recon discovery and external intelligence | `D06`, `RA21` environment-blocked |
| Detailed report-writing design | `RWA09` deferred |

## 4. Recovery consistency guarantees and crash-window evidence

- Checkpoint creation uses a SQLite backup snapshot for a consistent database
  image.
- Restore is transactional and idempotent for safe state.
- Offsets never roll back.
- If offsets are newer than the checkpoint, state regression is suppressed.
- Stale workers cannot commit after epoch advancement.
- Completed tasks are never regressed.
- Missing Evidence is reported; no fabrication.
- Event receipts prevent duplicate handling after a committed receipt.

Tested windows include: handler effect before offset commit (redelivery),
receipt-present/offset-lost duplicate suppression, checkpoint tampering, missing
Evidence, post-checkpoint progress, stale worker epoch change, and fresh-process
restore. Exactly-once execution is **not** claimed.

## 5. Task retry/repair safety and classification

- Durable attempt history records every run.
- `TRANSIENT_FAILURE`: `OSError`, `TimeoutError`, `ConnectionError`,
  `BlockingIOError`.
- `PERMANENT_FAILURE`: `ValueError`, `KeyError`, `TypeError`.
- `BLOCKED_BY_POLICY`: `PermissionError` (checked first).
- `NEEDS_RESEARCHER`: other errors, including `RuntimeError`.
- `UNKNOWN_EFFECT`: task still `RUNNING`.
- `RECOVERY_REQUIRED`: recovery epoch changed.
- Only transient failures retry, with bounded budget; all others require review.
- Tests cover success-after-transient, permanent refusal, policy refusal,
  RuntimeError refusal, budget exhaustion, unknown effect, and stale epoch.

## 6. Execution Authority, Broker, and sandbox security guarantees

Verified:

- Mandatory broker permit for every `ExecutionEngine` runtime.
- Broker re-runs policy, checks mock destination, binds permit to full intent
  fingerprint, operation, Engagement, policy version/snapshot, expiry, and
  single-use id.
- Broker outage fails closed.
- Broker private Ed25519 key remains in the broker process; clients receive
  signatures/public key only.
- Persistent broker restart invalidates prior permits (new signing key).
- IPC uses local `AF_UNIX`, mode 0600, owner-only token; no network listener.
- Sandbox: `NoNewPrivs: 1`, `CapEff: 0`, seccomp mode 2 denying `socket`,
  closed FDs (observed 4), temp cwd, scrubbed env, umask 077, resource limits.
- Seccomp denial verified by a spawned process actually failing to create a
  socket.

Limitations: same UID; no kernel network namespace; seccomp x86_64 only; denying
socket creation is not equivalent to complete network isolation; inherited
descriptors are closed but same-UID file access remains.

## 7. End-to-end integration results

The `full-demo` lifecycle is task/event driven:

Recon → per-Feature investigate → hypothesize → plan → attempt → execute →
verify → critic → qualify → report → learn, with independent Feature Review;
finalize depends on terminal Feature tasks and transitions to
`AWAITING_RESEARCHER`.

Verified: exact task types, dependency edges, event creation, failure
propagation, no duplicate stage creation, Evidence provenance, report readiness,
cross-Engagement isolation, and dashboard/CLI consistency.

## 8. Security, reliability, and adversarial test outcomes

- 260 tests pass, including 94 integration/adversarial/multiprocess/recovery/
  hardening tests plus stateful workflow/file approval, Evidence, claim, and
  coverage tests.
- State-changing mock workflow/file/auth/API operations require real approval;
  no automatic self-approval path exists.
- File uploads are inert descriptors only; no content is parsed, executed,
  decompressed, or externally retrieved.
- Authentication, REST, and GraphQL remain deterministic local fixtures; no live
  identity provider, target API, GraphQL server, or external transport exists.
- Direct runtime/sandbox bypass attempts rejected.
- Broker forged/tampered/replayed/expired/wrong-intent permits rejected.
- Broker outage and restart behavior tested.
- Concurrent approval/idempotency has one effect.
- Multi-process event/task leases tested with spawned processes, including crash
  timeout transfer and exclusive task claims.
- Checkpoint tamper, missing Evidence, stale epoch, and post-checkpoint progress
  tested.
- No flaky failures observed in the final run.

## 9. Environment-blocked and deferred requirements

- `D06` external black-box/source-assisted intelligence — Mock-Only blocks
  external sources.
- `RA21` shared external MCP/tool infrastructure — unavailable.
- Kernel network isolation — `EPERM`.
- Distinct unprivileged UID — not available without host/privilege changes.
- AArch64 seccomp mapping — not implemented; fail-closed.
- `RWA09` — deferred by approved architecture.
- Live execution, external providers, live UI/SSO, automated submission —
  Production-only, not enabled.

## 10. Test and coverage evidence

- Full suite: `PYTHONDONTWRITEBYTECODE=1 ./scripts/test.sh` → **260 passed**.
- Compilation and `git diff --check` pass.
- Static Mock-Only check: no `AF_INET`, HTTP client, DNS resolver, `httpx`,
  `aiohttp`, or `urllib.request`; only local `AF_UNIX` broker IPC.
- Matrix, test-coverage gaps, defect registry, hardening report, and recovery
  protocol are synchronized.

## 11. Mock-Only compliance

No live targets, external HTTP, DNS, scanning, real browser navigation, external
accounts, external providers, or automated report submission. Broker uses only a
local Unix socket. Sandbox limitations are reported truthfully. No privilege
escalation or host firewall changes.

## 12. Decisions

### A. MOCK_ONLY_ACCEPTANCE

**CONDITIONALLY ACCEPTED.**

The locally implementable Mock-Only architecture is integrated and covered by
behavioral evidence for its implemented scope. Conditional acceptance is limited
to:

- the two environment-blocked decisions (`D06`, `RA21`);
- the approved deferred decision (`RWA09`);
- production-only live/external capabilities, which remain disabled;
- same-UID/kernel isolation limits and AArch64 seccomp absence;
- documented at-least-once event semantics and the stated recovery limitations.

The 251 partial decisions are not declared fully complete. The Mock-Only Fix &
Harden phase can be closed for the implemented Mock-Only scope with those
exceptions, subject to the next phase being a separate production-transition
design.

### B. PRODUCTION_TRANSITION_READINESS

**NOT READY.**

Before any real-target execution, Zetsu would require at minimum:

- kernel/network isolation and a distinct unprivileged execution identity;
- an approved production Egress/Authority architecture and live transport;
- external provider and identity/SSO integration;
- real DNS/Browser handling and scope/redirect enforcement;
- production key management/HSM, backup/retention operations, and live UI;
- independent security review and live-environment testing;
- explicit production-transition approval.

No production transition is approved or initiated.
