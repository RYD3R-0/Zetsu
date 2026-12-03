# Phase 5 — Stabilization, Architecture Integration & Mock-Exit Readiness

> **Phase 6 supersedes the implementation status in this report.** See
> `docs/architecture/phase6-implementation-report.md` for the current adapter
> integration, scheduler, cancellation, class fixtures, and final readiness.

Status: implementation complete for Phase 5 work packages; final suite result is
recorded in §15. This report distinguishes implemented, integrated, tested,
mock-only, disabled, unverified, missing, and deferred work.

## 1. Repository state

| Item | Value |
|---|---|
| Starting branch | `main` |
| Starting HEAD | `b725771` |
| Phase 5 implementation HEAD | `71302c8` |
| Starting working tree | Clean, synchronized with `origin/main` |
| Starting full-suite result | 260 tests passed in 1524.141s, exit 0 |
| Phase 5 implementation commit | `71302c883c0ca2af8aebabf686ae73b768874a2d` |
| Final full-suite result | 323 tests passed in 1372.158s, exit 0 |
| Mock-Only boundary | Preserved; no live target, DNS, browser, mailbox, provider, MCP, research, or submission call |

## 2. Commits and changed files

Phase 5 implementation is committed on `main` as
`71302c883c0ca2af8aebabf686ae73b768874a2d` (starting commit `b725771`).
A documentation-only follow-up records the final test result and report
references. No approved architecture source was changed to match
implementation.

New modules:

- `src/research_core/graphql_protocol.py`
- `src/research_core/architecture_registry.py`
- `src/research_core/campaign_loop.py`
- `src/research_core/mailbox.py`
- `src/research_core/adapters.py`
- `src/research_core/class_readiness.py`
- `src/research_core/provider_readiness.py`
- `scripts/architecture_registry.py`

Modified modules:

- `policy.py`, `rest_graphql_mock.py`, `claim_integrity.py`, `campaign.py`,
  `orchestrator.py`, `broker_process.py`, `broker_client.py`
- `checkpoint.py`, `execution.py`, `evidence_backup.py`, `store.py`,
  `research_store.py`, `research_schema.py`
- `test_accounts.py`, `factory.py`, `dashboard.py`, `web_ui.py`, `cli.py`

Documentation:

- `docs/architecture/architecture-requirement-registry.json`
- `docs/architecture/adapter-architecture.md`
- `docs/operations/recovery-and-reliability.md`
- `docs/operations/mock-exit-readiness.md`
- updated `feature-implementation-matrix.md`, `integration-gaps.md`,
  `missing-features.md`, `open-design-decisions.md`,
  `architecture-traceability.md`, `architecture-compliance-audit.md`,
  `test-coverage-gaps.md`, `docs/security/hardening-report.md`,
  `docs/testing/defect-registry.md`, `docs/testing/phase5-test-report.md`,
  `docs/implementation-status.md`, `docs/current-capabilities.md`, `README.md`

Tests: 63 new test functions across 10 modules (§15).

## 3. Critical security defects found and fixed

### DEF-P5-01 — GraphQL mutation could execute as READ_ONLY

- **Prior behavior:** `POST /graphql` with `READ_ONLY` + `protocol=GRAPHQL_QUERY`
  plus `X-Mock-GraphQL-Operation: mutation` executed `updateProfile` and changed
  `USER` to `ADMIN` without approval.
- **Root cause:** policy trusted caller-supplied protocol/operation metadata
  instead of deriving semantics from the GraphQL document.
- **Fix:**
  - `graphql_protocol.py` parses the operation document, validates the root field
    against the synthetic schema, rejects multiple/ambiguous operations without
    an operation name, rejects conflicting legacy headers, and computes a
    canonical digest.
  - `PolicyEngine` derives query/mutation semantics from the parsed document.
    A mutation declared `READ_ONLY` is denied; a mutation declared
    `STATE_CHANGING` requires one-use approval.
  - `MockGraphQLRuntime` executes the parsed operation only, not
    caller-selected operation/field headers.
  - `graphql_claim_scope` rejects mutation-as-read-only and mechanism/type
    mismatches; persisted inconsistent scopes fail precision validation.
  - Campaign and Orchestrator execution validate the claim's authoritative
    operation before running a plan.
  - The signed broker permit binds operation class and GraphQL document digest.
- **Verification:** `tests/test_phase5_security.py` (12 tests). The original
  exploit now returns `DENY` / `BLOCKED_BY_POLICY`; role remains `USER`.

### Related trust-boundary review

- REST POST `READ_ONLY` remains denied.
- Runtime dispatch requires an authority grant.
- Runtimes cannot grant themselves capabilities.
- Approval fingerprints bind method, URL, class, purpose, headers, account,
  session, and protocol.
- The historical `OperationIntent.protocol` field remains for compatibility but
  is consistency-checked, not trusted.

## 4. Adversarial tests and results

| Test | Result |
|---|---|
| Valid query through read-only path | PASS |
| Mutation attempted through `GRAPHQL_QUERY` | PASS (denied) |
| Forged legacy headers conflicting with document | PASS (denied) |
| Multiple operations / operation-name mismatch | PASS (denied) |
| Missing, malformed, partial metadata | PASS (denied) |
| Claim scope mutation-as-read-only | PASS (rejected) |
| Persisted inconsistent claim scope | PASS (not precise) |
| Campaign malformed mutation plan | PASS (not executed; `PLAN_REQUIRES_APPROVAL`) |
| State-changing mutation without approval | PASS (`AWAITING_APPROVAL`) |
| Approval replay | PASS (blocked) |
| Direct runtime dispatch | PASS (`DispatchDenied`) |
| Runtime mutation with forged grant | PASS (rejected) |
| REST POST read-only regression | PASS (denied) |

## 5. Architecture Requirement Registry and reconciled counts

- Generator/validator: `src/research_core/architecture_registry.py`
- Committed registry: `docs/architecture/architecture-requirement-registry.json`
- CLI: `python3 scripts/architecture_registry.py --write|--check`
- Tests: `tests/test_phase5_registry.py` (6)

Reconciliation:

| Measure | Count |
|---|---:|
| Feature-matrix architecture IDs | 254 |
| Feature-matrix implementation ADRs | 9 |
| Feature-matrix base rows | 263 |
| Requirement headings parsed from v0.7/v0.8 | 226 |
| Table-only requirement rows | 17 |
| Atomic split entries | 55 |
| Supplemental prose-only atomic requirements | 26 |
| Total registry entries | 349 |
| Technology ADRs (ADR-001…009) | 9 |
| Architecture implementation ADRs (ADR-010…014) | 5 |
| Registry entries marked COMPLETE / PARTIAL / MISSING | 18 / 317 / 14 |
| Runtime status counts | 200 local-real, 123 synthetic/mock, 21 disabled, 5 blocked |
| Governance | 347 approved, 2 researcher-deferred |

The 254/263 discrepancy is resolved: 254 architecture IDs plus 9 implementation
ADRs are distinct base rows. The registry has more entries because compound
requirements are atomized and prose-only subrequirements are added; it does not
invent a new base-requirement count.

The validator checks unique IDs, real source documents/lines, matrix/heading/ADR
coverage, parent links, valid dimensions, replacement references for superseded
rows, and distinguishes researcher-deferred decisions from gaps. Stale
`open-design-decisions.md` statements about scheduler, encryption, retention,
and cancellation were corrected.

Limitation: automated coverage proves heading/table/ADR representation, not a
human semantic reading of every narrative sentence. That remains a governance
task and is recorded in the Mock-Exit Gate B.

## 6. Implementation and integration changes

| Work package | Implemented | Integrated | Tested | Notes |
|---|---|---|---|---|
| WP-01 security | Yes | Policy/broker/runtime/claim/campaign | 12 tests | Original exploit closed |
| WP-02 registry | Yes | CLI + validator + matrix/docs | 6 tests | 349 entries |
| WP-03 handoff | Yes | Campaign planner | 7 tests | Persisted handoff is actual input |
| WP-04 autonomy | Yes | Orchestrator adaptive stage + CLI/dashboard | 8 tests | Bounded multi-round loop |
| WP-05 identity/mailbox | Yes | Synthetic lifecycle + adapters | 6 tests | IMAP disabled |
| WP-06 adapters | Yes | Central registry + dashboard/CLI | 7 tests | 13 categories |
| WP-07 execution/Evidence | Yes | Engine, backup, checkpoint | 4 tests | Cancellation + recovery |
| WP-08 classes | Yes | Orchestrator execution guard | 4 tests | Unsupported classes fail closed |
| WP-09 providers | Yes | Provider readiness service | 5 tests | No external calls |
| WP-10 interface | Yes | Dashboard/web/CLI | 4 tests | Controls and state views |

## 7. Recon-to-Hunting contract results

`ResearchPortfolioPlanner` now loads the latest persisted `recon_handoffs` row:

- Uses handoff Features as the planning feature set.
- Adds handoff coverage gaps to feature/hypothesis scores.
- Adds `REVIEW_LEAD` for Leads with Engagement-owned Evidence.
- Rejects Lead Evidence IDs that do not exist or belong to another Engagement.
- Exposes handoff status, ID, creation time, unknowns, coverage gaps, auth
  contexts, endpoint count, Leads, and provenance.
- Adds `REFRESH_HANDOFF` when the handoff is missing/stale/invalid.
- Detects stale handoffs when a newer recon run exists.
- Every campaign decision carries `handoff_id`, `handoff_status`,
  `handoff_created_at`, and `handoff_recon_run_id`.
- Campaign summaries/events include the handoff used.
- Duplicate planning is idempotent; no new handoff record is created.

Tests prove that changing the handoff changes planner decisions, stale handoffs
are not trusted, missing information stays explicit, Engagement isolation holds,
and invalid Lead Evidence cannot become trusted.

## 8. Campaign autonomy, checkpoint, recovery, cancellation

Implemented in `campaign_loop.py` and `campaign.py`:

- Multiple bounded rounds per invocation, default 3, configurable max.
- Total action budget and per-round budget.
- Stop conditions: max rounds, budget, kill switch, pause,
  `AWAITING_RESEARCHER`, completed/missing Engagement, inactive/unauthorized
  state, missing/stale/invalid handoff, pending approvals, approval-required
  plans, blocked rounds, no-progress rounds.
- Persisted loop state (`campaign_loops`), campaign `state_json`, handoff ID,
  stop reason, and updated time.
- Interrupted `RUNNING`/`INTERRUPTED` round resumes in place; no duplicate round.
- Completed decisions are skipped; only `PROPOSED` decisions are retried.
- In-flight operations are marked `RECOVERY_REQUIRED`; no replay.
- Cancellation requests: `PREPARED`→`CANCELLED`, `STARTED`→`CANCELLED` before
  runtime, and `UNABLE_TO_INTERRUPT` after runtime.
- Checkpoints include campaigns, decisions, loops, and handoffs; restore
  verifies them and reports missing records.
- Researcher pause/resume/stop via dashboard command, web control center, and
  CLI.

Not implemented: cross-process continuous scheduling without an Orchestrator/CLI
invocation; mid-effect interruption of a live external operation.

## 9. Mailbox, identity, alias, and synthetic account lifecycle

`src/research_core/mailbox.py`:

- Platform-specific researcher identities and program-specific records.
- Explicit alias rules; no guessing; concrete email and approved purpose.
- Synthetic mailbox with message provenance, secret handles, expiry, single-use
  consumption, access audit, and no raw secret in message listings.
- Verification links, OTPs, password-reset messages, account notifications.
- Disabled `ImapMailboxAdapter` with secret-reference configuration only; `connect()`
  always raises `MailboxDisabled`; health is `DISABLED`.

`src/research_core/test_accounts.py`:

- Registration as `PENDING_VERIFICATION`.
- Verification through the synthetic mailbox.
- Activation, profile changes, role changes, session issuance/rotation, disable,
  cleanup, multi-account/multi-role support.
- Credentials returned once; stored as PBKDF2 hashes; listings omit hashes.
- Only controlled accounts are managed; program/scope/policy remain authoritative.

Not implemented: real registration, IMAP connectivity, external account provider.

## 10. Adapter contracts and disabled real integrations

`src/research_core/adapters.py` registers 13 categories with a mock and a
disabled production adapter:

Target HTTP, DNS, browser, mailbox/IMAP, account provider, model provider,
methodology research, blind-spot research, external research, MCP, Evidence
storage, program onboarding, report submission.

Every contract declares initialization, capabilities, authentication, operation
authorization, policy integration, input validation, limits, timeout/cancel,
error classes, retry/idempotency, Evidence, provenance, audit, health, failure
isolation, context, and shutdown.

Enforced:

- Mock is the default for every category.
- Real adapters cannot be selected for execution.
- `authorize_for_authorized_use` always raises in this phase.
- Raw credential values are rejected; only `secret://` references are accepted.
- `assert_mock_only()` reports no externally ready adapter.
- Source scan shows no network client import in `adapters.py`.
- Target traffic still requires Gateway, capability, broker, and egress permits.

Limitation: existing mock target runtimes still execute through `ExecutionEngine`
rather than the adapter registry; the future live transport will use the adapter
contract.

## 11. Execution/Evidence hardening

- Operation class and GraphQL digest are bound into broker permits.
- Policy checks remain at execution time and immediately before dispatch.
- Capability issue/consume remains one-use and fingerprint-bound.
- Dispatch grants prevent direct runtime invocation.
- Account/session contexts are explicit; cross-Engagement checks remain.
- Execution result classifications remain distinct.
- Deep verification checks baseline/alternate Evidence generically across the
  legacy access-control fixture and REST/GraphQL Evidence shapes.
- Runtime failure produces error Evidence.
- `EvidenceBackup.restore_missing` restores missing payloads only after hash
  verification, never overwrites, and reports `LOCAL_CONTENT_MISMATCH`.
- Checkpoint state now includes campaigns/handoffs/loops; restore verifies them.
- Cancellation and recovery states are explicit and audited.

## 12. Vulnerability-class runtime readiness

`src/research_core/class_readiness.py` records, for every taxonomy subclass,
whether reasoning, claim generation, Test Plan, runtime, Evidence, verification,
coverage, reporting, and learning exist.

- Supported mock classes: AUTH-01/03/04/05; AZ-01/02/04/05/06; BL-01/02/03/05/06;
  SRF-04/05; MIS-01 observation-only.
- Legacy claim scopes without explicit subclass IDs infer a supported subclass
  from their vulnerability class and dimensions; unknown classes still fail
  closed.
- Unsupported classes fail closed: injection, XSS/DOM, SSRF, XXE, path traversal,
  deserialization, most misconfiguration, browser/protocol, cache/smuggling,
  cloud.
- Orchestrator calls `require_scope`; unsupported claims become `INVALID_TEST`
  and do not execute.

Taxonomy registration alone is never counted as runtime support.

## 13. Specialist/provider and research readiness

`src/research_core/provider_readiness.py`:

- Context allowlist, secret-key stripping, secret-value pattern redaction, length
  caps, prompt validation.
- Response authority-material rejection.
- Local deterministic provider remains enabled; external providers are disabled
  and fail closed.
- Provenance/telemetry/fallback remain in `ModelGateway`.
- Bounded specialist roster; methodology, blind-spot, and synthesis are advisory
  only; no execution authority.
- ResearchNeeds/Proposals remain advisory and do not become application Evidence.

Not implemented: genuine independent semantic reasoning or external research.

## 14. Researcher interface changes

- Dashboard exposes campaign loop, in-flight operations, adapter health,
  Mock-Exit boundary, mailbox aliases/messages, controlled accounts, class
  readiness, and provider readiness.
- Web control center renders these sections and campaign pause/resume/stop forms.
- CLI adds `campaign loop-status|loop-run|loop-pause|loop-resume|loop-stop`,
  `adapters health|boundary`, and `mailbox list|aliases|accounts`.
- Dashboard command supports `campaign status|pause|resume|stop` and
  `reprioritize <hypothesis_id>`.
- CSRF, durable session, identity, and loopback protections are unchanged.
- No UI permission bypasses policy/execution.

## 15. Full test results

Baseline (before Phase 5): **260 tests passed**, 1524.141s, exit 0.

Phase 5 new tests: **63 test functions** in:

| Module | Tests |
|---|---:|
| `test_phase5_security.py` | 12 |
| `test_phase5_registry.py` | 6 |
| `test_phase5_handoff.py` | 7 |
| `test_phase5_loop.py` | 8 |
| `test_phase5_mailbox.py` | 6 |
| `test_phase5_adapters.py` | 7 |
| `test_phase5_execution.py` | 4 |
| `test_phase5_classes.py` | 4 |
| `test_phase5_providers.py` | 5 |
| `test_phase5_ui.py` | 4 |

Final full-suite command: `./scripts/test.sh` (equivalent to
`PYTHONPATH=src python3 -m unittest discover -s tests -v`).

Final result: **323 tests passed in 1372.158 seconds**, exit code **0**
(recorded in `docs/testing/phase5-test-report.md` and
`/tmp/zetsu-phase5-tests.log`).

## 16. Security and regression findings still open

1. **Registry semantic review:** automated source coverage passes; narrative
   requirement interpretation still needs human governance review.
2. **Mock target runtimes not behind adapter contract:** future live transport
   must use the central adapter boundary.
3. **Mid-effect cancellation:** pre-dispatch and pre-runtime cancellation are
   explicit; a running external effect cannot yet be interrupted.
4. **Continuous scheduling:** bounded rounds run per invocation; a durable
   cross-process scheduler is not implemented.
5. **Live readiness:** no live target traffic, DNS, browser, mailbox, provider,
   MCP, research, or submission is enabled.
6. **Historical protocol deviation:** `OperationIntent.protocol` remains but is
   no longer trusted; ADR-013 should be reconciled in governance.
7. **Class breadth:** injection, XSS/DOM, SSRF, XXE, traversal, deserialization,
   browser/protocol, cache/smuggling, cloud runtimes remain missing.
8. **Real independent reasoning:** local deterministic provider only.

## 17. Approved deferred decisions and consequences

| Decision | State | Consequence |
|---|---|---|
| DDR-02 | Deferred by researcher | Multi-user taxonomy ownership not settled |
| DDR-03 | Deferred by researcher | External research activation not approved |
| DDR-05 | Deferred by researcher | Composite-chain aggregate conclusion semantics remain explicit |
| DDR-07 | Deferred by researcher | Live state-changing execution approval model remains open |
| RWA09 | Deferred | Detailed report-writing design not finalized |

These are distinguished from implementation gaps in the registry.

## 18. Remaining architectural gaps

- Live Recon/DNS/HTTP/browser and full traffic capture.
- Real mailbox/IMAP and registration.
- Real model/provider, external research, MCP.
- Broad class runtimes.
- Continuous cross-process scheduler and notification delivery.
- Mid-effect cancellation and full live-operation limits.
- External Evidence storage/key custody.
- Full multi-user/SSO researcher deployment.
- Human semantic registry review.
- Public report ingestion/submission.

## 19. Mock-Exit Readiness Gate

Final state: **`NOT_READY_FOR_POST_MOCK_INTEGRATION`**.

Gate summary:

- **A Security Integrity:** PASS locally; exploit closed and adversarial tests
  pass.
- **B Architecture Traceability:** PARTIAL; automated coverage passes, human
  semantic review remains.
- **C Integrated Lifecycle:** PASS for bounded per-invocation loop and handoff
  consumption; cross-process continuity remains.
- **D Integration Readiness:** PARTIAL; adapter contracts exist and fail closed,
  but existing mock target runtimes are not yet routed through the adapter
  contract and live adapters are disabled.
- **E Operational Reliability:** PARTIAL; campaign recovery/cancellation are
  explicit, mid-effect live cancellation and continuous scheduling remain.
- **F Verification:** PASS. The final full suite ran 323 tests in 1372.158
  seconds with exit code 0; adversarial, regression, recovery, and Mock-Only
  tests all passed.

See `docs/operations/mock-exit-readiness.md` for the detailed gate table.

## 20. Recommended next phase, dependency-ordered

1. **Connect mock target runtimes to the adapter contract** while preserving
   `ExecutionEngine`/Gateway authority. (Gate D)
2. **Add continuous cross-process campaign scheduling and notification
   delivery.** (Gate C/E)
3. **Implement mid-effect cooperative cancellation tokens** through the
   execution/adapter boundary. (Gate E)
4. **Complete human semantic registry review and ADR-013 reconciliation.**
   (Gate B)
5. **Extend class runtimes** in this order: path traversal, SSRF, injection,
   XXE, deserialization, XSS/DOM, misconfiguration, browser/protocol,
   cache/smuggling, cloud.
6. **Prepare authorized live adapters one category at a time**, starting with
   target HTTP behind the existing gateway, then DNS/browser, then mailbox and
   provider integrations.
7. **Run a controlled live pilot review** only after Gates A–F pass and a
   specific Engagement, program rules, accounts, and approval model are
   approved.
