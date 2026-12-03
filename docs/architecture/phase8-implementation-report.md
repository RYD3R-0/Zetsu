# Phase 8 — Full System Realization, Architecture Completion & Playbook Integration

This phase remains strictly Mock-Only. No live target, DNS, browser, mailbox,
model provider, MCP, external research, or report submission was enabled.

## 1. Starting state

- Branch: `main`
- Starting HEAD: `5aae84f`
- Working tree: clean, six commits ahead of `origin/main`
- Phase 7 verified suite: 340 passed, exit 0
- Phase 8 implementation commits: `7bba838dbae645dedc35d18d5da3423fadc473fa` (Playbook), `fc7a9f48b6ca199ccc2a12e85b1a217b5efa1be0` (specialist/execution validation), `78056e490196f5902cfcc2679601cd5901f9b1d6` (operational specialist workflows), `e8e00fd83d8a87bf6ba0955452e0f0b9dabf2b48` (trusted provenance/specialist consumption), `f641243c90e5c571503d85a2411a2ee3ae6018ac` (follow-up action consumption), `025ec37e98b4cfe6a970b4fc285dab1387738ad4` (Lead Intelligence lifecycle)
- Phase 8 final suite: 343 passed, 1905.566s, exit 0
- Phase 8 baseline: Phase 7 clean run plus targeted revalidation; no live
  capability was assumed.

## 2. Implemented in Phase 8

### Playbook source and lifecycle foundations

`src/research_core/playbooks.py`:

- Registered the nine approved source identities with explicit external-access
  disabled state.
- Added local source snapshots with SHA-256, version, section, retrieval time,
  review state, and provenance. No external content is fetched or fabricated.
- Source-reference validation now verifies that a referenced source is
  registered and that an optional snapshot hash exists locally.
- Added source-quality reporting, including sources without local snapshots.
- Preserved immutable versions, content hashes, duplicate detection, lifecycle
  transitions, integrity checks, review history, and Approver-only approval.

### Playbook-to-Test-Plan integration

- `playbook_plan_instructions()` translates approved guidance into ordered
  plan steps and acceptance conditions.
- `hunting.create_test_plan` incorporates those steps into variations and
  stores the translation under `coverage.playbook_plan`.
- Every translated step is marked
  `POLICY_AND_EXECUTION_ENGINE_REQUIRED`; Playbook guidance never grants
  execution authority.
- An approved Playbook is selected only through `trusted_versions()`; draft,
  proposed, reviewed-but-unapproved, and deprecated versions do not enter
  trusted selection.

### RA17 specialist roster integration

`src/research_core/specialists.py` implements the ten approved specialist
roles with durable assignments, pause/resume/retire lifecycle, function-class
selection, and explicit no-execution-authority enforcement. During Feature
Investigation the Orchestrator assigns roles and runs their deterministic,
role-specific work-product handlers against the feature Evidence. Products are
persisted with assignment/Engagement/feature ownership and provenance
(`SURFACE_OBSERVATIONS`, `FEATURE_MODEL_OBSERVATIONS`,
`AUTH_FLOW_OBSERVATIONS`, `AUTHORIZATION_HYPOTHESES`,
`API_SURFACE_OBSERVATIONS`, `WORKFLOW_OBSERVATIONS`,
`FILE_LIFECYCLE_OBSERVATIONS`, `INJECTION_SURFACE_OBSERVATIONS`,
`MISCONFIGURATION_OBSERVATIONS`, `VERIFICATION_REQUIREMENTS`). They contain
observations/proposals/unknowns, never fabricated findings. Paused/retired
assignments cannot produce work. Execution authority remains solely with the
Orchestrator/Policy/Execution Engine.

### Additional Phase 8 class and operational work

Phase 8 builds on the Phase 7 15-fixture class set and its cross-process
cancellation, scheduler, health, and reporting work. No regression to those
capabilities is intended.

### HE04/HE05 independent Feature Review and mandatory checkpoint

`src/research_core/feature_review.py` performs an independent, Evidence-backed
reconstruction of the feature instead of trusting or repeating the primary
Feature Model. For each review it records a persisted context
(`feature_review_contexts`) containing: the Evidence reconstruction (endpoints,
methods, function classes, security assumptions, roles, explicit unknowns), a
model/Evidence comparison that surfaces contradictions and unsupported
assumptions, claim references (with subclass IDs and security invariants),
verification references, and the checkpoint effect. Outcomes:

- `REQUIRES_FURTHER_INVESTIGATION` — gaps or missing role/endpoint context; sets
  the investigation state and creates an advisory `FEATURE_REVIEW_FOLLOW_UP`
  action.
- `UNDERSTANDING_INVALID` — model/Evidence cannot support testing; sets the
  investigation state, creates a `FEATURE_UNDERSTANDING_INVALID` action, and
  blocks downstream finding qualification.
- `READY_TO_CLOSE` — Evidence-backed reconstruction is consistent; explicitly
  recorded as a coverage state and never as proof that no vulnerabilities exist.

The Orchestrator now runs `control_review` between execution and qualification
and refuses to qualify a finding when the review outcome is
`UNDERSTANDING_INVALID`. This is deterministic HE04 behavior, **not** genuine
semantic-agent reasoning; that limitation is stated in the review contract
(`independent_semantic_reasoning: false`). Feature Review still records
independent-review provenance through the local deterministic model gateway;
that provenance event is scoped to the investigation (not mislabeled as a
finding).

Follow-up actions are consumed, not orphaned: during adaptive reassessment the
Orchestrator calls `FeatureReviewer.process_follow_up_actions()`, which for each
`FEATURE_REVIEW_FOLLOW_UP` / `FEATURE_UNDERSTANDING_INVALID` action reconstructs
the feature model from the underlying Evidence and reopens the investigation
(`FEATURE_MODEL_RECONSTRUCTED`), optionally performing a fresh independent
review. Foreign/invalid investigations are marked `BLOCKED`. This provides the
reopen-and-reconstruct loop the checkpoint requires; it does not assert safety.

### Event-dispatcher backlog starvation fix

The event dispatcher's default single-pass batch was 100 events. A healthy
engagement pass (now including per-feature independent-review provenance) can
exceed that, so a lifecycle event published last — such as
`ENGAGEMENT_AWAITING_RESEARCHER` — was not observed until a later dispatch. The
default batch is now `DEFAULT_DISPATCH_LIMIT = 1000` (still bounded; consumers
may call repeatedly), with a regression test that publishes a 150-event backlog
followed by a tail lifecycle event and asserts a single dispatch reaches it.

### Lead Intelligence lifecycle

`src/research_core/lead_intelligence.py` implements the approved Lead lifecycle
(observation → verified lead → hypothesis → confirmed vulnerability → reportable
finding) plus explicit `NOT_VULNERABLE`, `NOT_EXPLOITABLE`, `NOT_REPORTABLE`, and
`UNRESOLVED` investigation outcomes. Lifecycle state is kept separate from those
outcomes: a non-reportable outcome is not a claim that the feature is safe.

Key behaviors:

- **Decision-time Evidence integrity/ownership**: `verify`, `link_finding`, and
  `link_report` re-run `read_verified` on the Lead's Evidence and snapshot the
  verified `sha256` digests into the append-only lifecycle event, so the decision
  is reproducible and tamper-evident (integrity detection, not authenticity).
- **Multiple-Hypothesis reuse**: `lead_hypotheses` records every Hypothesis that
  reused a Lead; the linkage survives when the Lead is reopened, so history is
  never overwritten.
- **Non-linear progression and reopening**: closed non-reportable Leads can be
  reopened to `VERIFIED_LEAD`; a `HYPOTHESIS` Lead can be reopened for renewed
  investigation.
- **Confirm guard**: a Lead may only become `CONFIRMED_VULNERABILITY` for a
  finding whose Hypothesis the Lead is already linked to; a Lead alone never
  proves a vulnerability.
- **Idempotent Orchestrator updates**: transition and linkage events carry a
  deterministic idempotency key with a unique index, so replays create no
  duplicate events and never reopen a closed Lead.
- **Dashboard visibility**: lead rows expose lifecycle and linked hypotheses.

### Additional Phase 8 class and operational work


## 3. Registry reconciliation

The Phase 7 report named five researcher-owned deferred decisions while the
registry's governance count was lower. Phase 8 adds explicit registry entries
for DDR-02, DDR-03, DDR-05, DDR-07, and RWA09. The registry now contains:

- 353 entries
- 18 COMPLETE, 329 PARTIAL, 6 MISSING
- 201 local-real, 131 synthetic/mock, 16 disabled, 5 blocked
- 347 approved, 6 researcher-deferred entries (five decisions; RWA09 has a
  deferred child entry)

DDR-02 is recorded as runtime-resolved but organizational ownership deferred.
DDR-03 and DDR-07 remain blocked by policy; DDR-05 remains deferred; RWA09
remains deferred.

## 4. Security and authority

- Playbook approval remains researcher/Approver-only.
- Playbook selection and Test Plan translation are advisory and cannot execute.
- The Execution Engine, Policy Engine, capability, broker, approval, and
  adapter boundaries remain unchanged.
- Source snapshots are local; no external retrieval or hidden network access.
- Target-specific fields are rejected from global Playbooks.

## 5. Remaining gaps

- No external source content was retrieved under Mock-Only; source snapshots
  must be supplied under an authorized source-ingestion workflow.
- No Playbook is auto-approved. The seed candidates remain untrusted until a
  researcher approves them.
- Full approved class coverage, genuine semantic reasoning, live adapters,
  OS-level isolation, and production service supervision remain incomplete.
- Human semantic registry review remains open.
- DDR-02/03/05/07 and RWA09 remain researcher-owned.

## 6. Gate assessment

| Gate | Status |
|---|---|
| A architecture fidelity | PARTIAL |
| B core application | PARTIAL |
| C end-to-end Mock-Only research | PASS |
| D research intelligence | PARTIAL / semantic reasoning blocked |
| E execution authority | PASS for tested local paths |
| F Evidence and verification | PASS for tested local paths |
| G vulnerability-class capability | PARTIAL |
| H autonomy and reliability | PARTIAL |
| I researcher application | PASS for local interface |
| J deployment readiness | PARTIAL |
| K security and quality | PASS for tested local boundaries |
| L real integration readiness | PARTIAL / blocked by policy |

Final full suite: pending clean final run; expected inventory 359.
(`/tmp/zetsu-phase8-final.log`).

Final state: **`NOT_READY_FOR_POST_MOCK_INTEGRATION`**. This report is not
permission for live testing.

## 7. Continuation record

1. Authorized source ingestion and Playbook review workflow.
2. Expand approved Playbooks per subclass with researcher approval.
3. Remaining class fixtures and claim/Evidence semantics.
4. Genuine semantic reasoning/provider integration.
5. Live adapters and production isolation review.
6. Human semantic registry review.

Files: `src/research_core/playbooks.py`,
`src/research_core/hunting.py`,
`src/research_core/claim_integrity.py`,
`tests/test_phase8_playbooks.py`,
`docs/architecture/playbook-system.md`.
