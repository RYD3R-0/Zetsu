# Zetsu architecture build plan — progress update

This is an addendum to `/home/ryder/Desktop/Zetsu/Zetsu-build-plan/architecture-review-and-build-plan.md`, not a replacement for the approved v0.7/v0.8 specifications. It records the result of a read-only review after the Phase 12–14 work. The original plan remains unchanged in the workspace. Use this addendum to update it when an implementation agent is selected.

## Assessment and evidence limits

- Zetsu remains mock-only and is not ready for real-target bug-bounty use. External-effect capabilities must remain disabled until separately designed, safety reviewed, tested and approved, in accordance with `Zetsu/AGENTS.md`.
- Phase 14 records `556 tests, exit 0` in 4,378 seconds; the retained `/tmp/opencode/full-suite-run.log` ends with `Ran 556 tests ... OK`. The prior session reported capturing exit status. The log does not itself identify a content hash for every source file. This review did not rerun the suite and cannot establish that the current dirty working tree is byte-identical to the tested snapshot.
- `git diff --check` passed during this review. The branch is `main`, ahead of `origin/main` by 38 commits, with extensive pre-existing modified and untracked files. Preserve all of them; do not reset, overwrite or discard user work.
- The Phase 10 requirement registry is an index, not proof of atomic behavioral completeness. The architecture-to-behavior crosswalk required by original Phase 0 remains outstanding.
- Phase numbers below refer to the original build plan. Documents called Phase 12–14 are implementation checkpoints, not proof that corresponding plan phases passed their gates.

## What was added since the plan

### 1. Shared-tool authorization and local identity — original Phase 1A, partial

`src/research_core/tool_authority.py` and `tool_catalog.py` replace caller-declared `granted_permissions` with role-derived local grants. Grants include an engagement, tool, argument digest, expiry, policy version and snapshot. They are persisted, and consumption uses a conditional database update. The catalog requires an identity token at consumption and checks that its principal matches the issuer. Persisted revocation, kill-switch checks, recursive argument validation and local-inspection versus execution scopes were added. `identity issue`, `tools grant` and `tools call` provide local CLI entry points.

Limits: this is application-level, not an OS security boundary. `ToolAuthority.issue()` publicly accepts a caller-specified `scope`, `tool_name` and `required_permissions`; the catalog derives scope but direct authority calls can bypass that derivation. The catalog does not visibly compare the consumed grant's stored scope with the currently registered contract's scope at consumption. The registered local handlers and mock-only phase limit present exposure; demonstrate concrete exploitability before asserting it. Review mutable contract/authority assumptions and fail-closed behavior before any future effectful tool. Policy/kill checks and consumption are separate operations; neither exactly-once external effects nor a production TOCTOU guarantee is established. Verify role continuity, expiry boundaries, migration handling and persistent revocation under real interleavings.

Token output now defaults to `<data-dir>/identity.token`, with explicit `--print-token`, symlink checks and a `--force` option. However, `cli.py` checks existence before `os.open(... O_CREAT | O_TRUNC ...)`, rather than using atomic `O_EXCL` for no-clobber, and changes an existing file to mode 0600 only after writing. Review race conditions, existing permissive/hard-linked files, parent directories, symlink/TOCTOU behavior and failure cleanup. Do not overwrite user files during tests.

### 2. Conclusion and evidence integrity — original Phase 1B, partial

`research_store.py` records a SHA-256 claim fingerprint, and `claim_integrity.py` supplies expected claim fingerprint and expected attempt IDs when recording a conclusion verification. The store checks those values inside a write transaction. Public-path tests cover blocked attempts, reopening and a changed claim or added attempt. `coverage_evidence.py` and `hunting.py` apply claim/freshness checks.

Limits: the comparison only checks claim fingerprint and the set of attempt IDs. It does not snapshot and compare the content/status/evidence associations of existing attempts or the hypothesis lifecycle/version, finding verification state, and evidence freshness/integrity throughout the evaluation. A same-ID attempt can potentially change while verification runs. The compare inputs are optional at the persistence API, and recorded `hypothesis_version` is not visibly compared with the current version in that write. Existing race tests invoke the store after mutating state; add deterministic interleaving tests through the real verifier and conclusion/coverage consumers before claiming complete race closure. Legacy records without fingerprints receive a version-window fallback; its safety requires review.

### 3. Researcher handoff — original Phases 2 and 10, partial

`researcher_handoff.py`, factory wiring, CLI, dashboard and overview expose persisted investigation summaries, hypotheses, Leads, findings, evidence references, blockers and suggested actions. `await_researcher()` records a structured `stop_basis`, and the CLI/dashboard record researcher requests separately.

Limits: `orchestrator.py` labels a completed mock orchestration pass `SCHEDULER_EXHAUSTION` unconditionally; no independently verified exhaustion decision is visible on that path. The basis event is recorded separately before the lifecycle transition and again on an already-awaiting call; a failed transition or retry can leave misleading/latest stop provenance. Associate an atomic lifecycle transition with the actual bounded-completion/exhaustion decision, preserve failure reasons and prove output accuracy across resumes. Review Lead status and finding qualification against their authoritative services; status labels alone do not prove impact/reportability.

### 4. Structured reasoning contracts — original Phase 3, foundation only

`reasoning_contract.py` validates structured output, epistemic labels, citations from a supplied set and forbidden authority fields. `StructuredReasoningService` checks that supplied evidence records exist and belong to the engagement; local structured/scripted providers support deterministic tests.

Limits: `LocalStructuredProvider` explicitly performs no semantic reasoning. Supplying an evidence ID is not proof of relevance, current integrity, or verification. An output label `VERIFIED` is not a Verification Engine verdict. Injection pattern matching is advisory, not a security boundary. Genuine OpenCode/provider reasoning, privacy reviews, task-specific contexts, meaningful use by the orchestrator and independent Feature Review/Critic remain outstanding.

### 5. Mock scenarios and recovery — original Phases 2 and 10, partial

`tests/test_multi_round_scenarios.py` adds six local checks covering a blocked attempt, Lead representation, reopen behavior and stop labels. Other mock campaign, recon, evidence and recovery fixtures predate or continue the baseline.

Limits: despite the file/document title, several scenarios call the existing scripted `run_mock_engagement`; the cross-tenant test only requires verification records for whatever findings are returned and does not establish that a secure fixture yields no findings. There is no demonstrated held-out application requiring baseline capture, actual evidence-triggered pivot/recon revisit, independent feature reconstruction and justified stopping in a single multi-round run. The Phase 2 exit gate is not met by these six tests.

### 6. Production-transition assessment — original Phase 4, proposal only

`production-transition-readiness-v2.md` summarizes the existing execution-authority proposal and lists distinct runtime identity, broker-only egress, DNS/redirect handling and lab bypass tests. It requests a separate decision on a lab isolation prototype; it is not approval to implement live egress. Browser traffic mediation, DNS connection binding, actual external runtime, effective OS isolation and independent review are not implemented/proven.

## Updated phase status

| Original phase | Current assessment | Main remaining gate |
|---|---|---|
| 0 Baseline and crosswalk | Partial | Stable, hash-identifiable full test baseline; atomic source-to-behavior crosswalk; reconcile stale claims. |
| 1 Trust and authority | Partial | Sound authority/identity boundaries, transactional evidence-and-state binding, event/transition contracts, adversarial tests. |
| 2 Effective mock research | Partial | Genuinely held-out multi-round scenarios proving pivots, valid/invalid controls, review and honest stopping. |
| 3 Real reasoning | Foundation only | Approved provider/privacy contract, task-specific outputs, independent reasoning and held-out evaluation. |
| 4 Production execution design | Proposed; not approved | Explicit design decision, independent review, isolated lab enforcement tests. |
| 5 Evidence governance | Partial | Production key custody, access/redaction, retention/deletion, backup/restore and large-artifact governance verified end to end. |
| 6 Real recon/browser intelligence | Not enabled | Program ingestion, controlled live/lab adapters and mandatory browser traffic mediation. |
| 7 Controlled execution | Mock-only partial | Reviewed runtimes, per-operation policy, live state-change approvals and uncertain-effect recovery. |
| 8 Independent verification/Critic | Deterministic partial | Independent reconstruction and reproducible evidence/impact verification in held-out scenarios. |
| 9 Reporting and learning | Mock-local partial; RWA09 deferred | Approved detailed report design, evidence-grounded authoring, reference privacy and outcome-learning controls. |
| 10 UI and reliability | Mock-local partial | Reliable operational controls, stop semantics, recovery, observability and lab failure drills. |
| 11 Safety review and pilot | Not ready | Independent security review, lab qualification, and separate explicit researcher authorization. |

## Revised next implementation sequence

1. Preserve the dirty tree; capture its precise content fingerprint and a reliable full test result before claiming a baseline. Retain historical documents and correct unsupported statements through explicitly dated updates.
2. Build the missing atomic architecture crosswalk from both cumulative specifications, with actual entry points and behavioral evidence. Do not turn registry entry counts into completion percentages.
3. Harden the local tool/identity boundary: canonical contract-derived scope at issuance and consumption, role/engagement continuity, atomic file creation and safe permissions, complete nested-value validation, revocation and policy/kill-switch race tests. Treat OS and same-process isolation as unsolved.
4. Bind verification to the complete evaluated snapshot, including claim lifecycle/version, attempt content and evidence associations, and add deterministic concurrent interleaving tests through actual services. Require fresh verification after meaningful changes.
5. Repair stop-reason truthfulness: bounded mock pass is not automatically exhaustion; make transition and basis atomic and ensure actual scheduler decision is recorded. Preserve unsupported/unknown outcomes as unknown.
6. Build genuinely new, held-out multi-round mock scenarios, including secure and vulnerable controls, baseline comparison, blocked/invalid result, evidence-triggered pivot, independent Feature Review, Lead retention and truthful stop. Measure effectiveness separately from safety.
7. Harden structured reasoning provenance and context boundaries, then design provider integration and evaluation. No external provider is activated without the separate privacy/authorization decision.
8. Continue event schema/causation and crash/recovery guarantees, evidence custody/redaction/backup, dashboard usability and draft-report grounding according to the original phases.
9. Resolve the researcher-owned design decisions for lab isolation, scope/DNS semantics, external research (DDR-03), chain aggregation (DDR-05), live state changes (DDR-07), report-writing design (RWA09) and related data custody. The organizational ownership aspect of DDR-02 remains a separate future concern.
10. Only after a separately approved isolation design and adversarial lab tests should a controlled pilot be considered. No live target operation is authorized by this update.

## Definition of done for the next increment

- Each fixed defect is demonstrated through its actual entry point with negative and race tests.
- The full suite is run after changes with the real test-process exit status captured, plus registry check and `git diff --check`.
- The final report states exactly what was tested and what was not, and identifies any missing/full-suite failures.
- The cumulative architecture originals and existing working-tree work are preserved; no secrets or real engagement evidence enter Git.
- Mock-only boundaries remain intact and no production-readiness percentage is claimed as an objective measurement.
