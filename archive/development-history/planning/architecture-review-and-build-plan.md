# Zetsu: architecture review and build plan

## Bottom line

The intended system is **an autonomous, evidence-driven web bug-bounty researcher**, not an automated scanner. It should understand an application, reason about its security boundaries, form and revise hypotheses, perform authorized tests, independently verify results, and prepare honest reports—while preserving every important action and piece of evidence.

**Zetsu has a substantial mock-only foundation, but it is not yet the complete intended system and is not ready for real-target bug-bounty use.** The main remaining work is not simply to turn on live adapters. It is to:

1. Prove that the existing components work together correctly and that conclusions are bound to the right evidence and claim versions.
2. Replace simulated reasoning with genuinely useful, constrained model-driven investigation and independent review.
3. Design and independently verify a non-bypassable execution boundary before enabling any external-effect runtime.
4. Implement real recon, browser capture, controlled testing, account/session management, and evidence protection incrementally.
5. Demonstrate research quality and operational safety in labs before a researcher-approved real-world pilot.

This plan preserves the approved v0.7 and v0.8 architecture. Unresolved implementation decisions are decisions to review, not permissions silently granted by this plan.

---

# 1. Review scope and interpretation

The architecture sources were read as cumulative:

- `autonomous_bug_bounty_architecture_v0.7_hunting_hypothesis_approved.md`
- `completion file`, the **v0.8 architecture addendum**

Their repository copies were verified to be byte-identical to the originals:

- `Zetsu/docs/architecture/v0.7_architecture.md`
- `Zetsu/docs/architecture/v0.8_architecture_addendum.md`

The review also covered the repository README, architecture roadmap, Phase 10 audit, Phase 11 checkpoints, implementation status, security boundary documentation, relevant decision records, and representative implementation paths including the tool catalog, execution adapters, agent runtime, and Feature Review.

## Limitations

- This is a planning review, not a completed line-by-line audit of every source module.
- The test suite was not run during the review. The latest documented clean full-suite result found was **472 tests passing on an earlier tested code commit**, not on the working tree reviewed.
- The working tree contained substantial modified and untracked files, including Phase 11 work. None were modified or discarded during the review.
- The Phase 10 ledger is useful as an index, but the later Phase 11 checkpoint correctly warns that its rule-generated classifications are not proof of behavioral completeness.
- Several documents are historical and conflict with later implementation—for example, some still describe evidence as plaintext or scope as exact-origin-only. Current code and tests need to be the deciding evidence.

The first implementation milestone must create an evidence-backed, atomic requirement crosswalk before anyone declares the architecture complete.

---

# 2. Understanding of the designed system

## 2.1 Product behavior

Zetsu should work on **one active bug-bounty engagement at a time**, while covering multiple authorized assets within that engagement.

Its adaptive loop is:

```text
Program and scope understanding
        ↓
Deep recon and application mapping
        ↓
Feature and security-boundary understanding
        ↓
Evidence-backed hypothesis generation
        ↓
Test planning and policy-controlled execution
        ↓
Independent verification and adversarial review
        ↓
Finding qualification and report preparation
        ↓
Outcome tracking and reviewed learning
        ↺
Revisit any earlier stage when new evidence justifies it
```

This is not a mandatory linear pipeline. A valuable, feasible, authorized test may begin before application understanding is complete. New evidence can cause the system to return to recon, revise a feature model, reopen a hypothesis, or pursue a cross-feature relationship.

When no justified autonomous work remains, Zetsu must preserve its state and enter **`AWAITING_RESEARCHER`**. It must not invent tests or automatically switch to another program.

## 2.2 Distinctive requirements

### Deep engagement-wide recon

- Quick, Standard, and Deep profiles, with per-asset overrides.
- Passive-first discovery, followed by active discovery only when authorized.
- Coverage of primary applications and less explored in-scope assets.
- DNS, infrastructure, URLs, APIs, application relationships, roles, and workflows.
- Browser-driven crawling of public and authorized authenticated states.
- Capture of all observable permitted browser traffic, without filtering at collection time.
- Preservation of failures, blocked requests, missing responses, redirects, and unsupported capture cases.
- Ongoing recon while hunting, under shared resource scheduling.
- A structured recon-to-hunting handoff, not a flat list of URLs.

### Security-driven hunting

The Hunting Engine combines feature and behavior-driven investigation, opportunity and evidence-driven investigation, and contextual vulnerability-class coverage. Its goal is to challenge security assumptions, not to exhaustively document business processes or run every payload against every endpoint.

### Four hypothesis strategies

- Logic-driven reasoning about ownership, roles, tenant isolation, workflow ordering, state transitions, and trust boundaries.
- Evidence-driven reasoning from unexpected behavior and differences.
- Pattern-driven reasoning using relevant known vulnerability classes.
- Relationship-driven reasoning across features, identities, endpoints, and workflows.

Hypotheses must be specific, falsifiable, versioned, evidence-linked, and testable. Their operational state is separate from their security conclusion.

### Independent Feature Review

Every feature investigation has a mandatory review checkpoint before closure. The reviewer must reconstruct the feature from evidence and challenge the Hunting Agent’s model. This is distinct from the Verification Engine, Critic, and Orchestrator, which retain their separate responsibilities.

### Evidence, Leads, and learning

- Full raw evidence where observable and permitted.
- Immutable records, integrity checks, provenance, and controlled access.
- Derived analyses separately from originals.
- Verified Leads even when no reportable vulnerability exists.
- Four memory layers: investigation memory, target memory, pattern knowledge, and lessons learned.
- Preserved contradictions and uncertainty.
- Cross-target generalization only with justified review and provenance.

### Centralized execution and human authority

Agents reason and propose; they do not grant themselves execution rights. Every operation must go through centrally enforced policy and execution controls, including browser-generated requests, redirects, tools, scripts, and dynamically discovered destinations. Human approval cannot override a policy denial.

The system also needs controlled accounts and sessions, rate and concurrency limits, emergency stop, context-bound approvals, safe recovery without blind replay of uncertain state-changing actions, a local dashboard and CLI, and human control of final report submission unless a separate submission workflow is approved.

---

# 3. Current system versus intended system

| Area | What exists now | Gap to the intended system |
|---|---|---|
| Program and scope | Local onboarding, policy snapshots, scope evaluation, and documented wildcard/exclusion/CIDR support | Real source ingestion, ambiguity handling, live DNS/redirect/transport semantics, program-change monitoring, and full program-specific rules are not proven |
| Execution authority | Mock Execution Engine, policy checks, capabilities, approvals, broker concepts, dispatch controls, stop/recovery records | No production-grade proof that every network route and external-effect tool is non-bypassable; same-UID and kernel-isolation limitations remain |
| Shared tools/MCP | Catalog and local authorization checks; external MCP remains disabled | `ToolCall.granted_permissions` is caller-supplied in `src/research_core/tool_catalog.py`; this is not centrally issued authority against an untrusted caller |
| Recon | Synthetic discovery, mock crawler/browser, endpoint normalization, coverage, handoffs, and asset/application records | No real discovery, DNS, live browser, traffic capture, or authorized external intelligence |
| Application understanding | Feature models, endpoint and workflow records, structured handoffs, synthetic domain fixtures | Real application understanding and its quality across unseen targets remain unproven |
| Hunting and hypotheses | Persistent hypothesis records, versions, structured claim scopes, generation paths, test plans, adaptive proposals, class-specific fixtures | Semantic reasoning, calibration, meaningful novel logic hypotheses, and effective multi-round autonomous continuation remain unproven |
| Specialists | Specialist assignments, deterministic work products, task and role structures | No genuinely model-driven dynamic specialist investigation; Phase 11 identifies integration issues and context-resolution needs |
| Feature Review | Deterministic separate reconstruction path and review checkpoints | Not yet the independently reasoned feature-review agent described in HE04; quality and independence need evaluation |
| Verification and Critic | Evidence checks, verification records, review and objection workflows | Stronger claim-version/evidence binding, independent reconstruction, vulnerability-specific verification, and realistic impact proof remain to be demonstrated |
| Evidence | Local evidence store, integrity checking, encrypted storage and additional key/backup mechanisms documented in later implementation | Production key custody, robust content-aware redaction, retention/deletion governance, large artifact handling, backups and recovery need end-to-end validation |
| Learning and Leads | Structured Leads, target isolation, knowledge versions, retrieval, feedback, outcome records | Learning quality, contradiction handling across realistic investigations, applicability, reviewed generalization, and practical retrieval effectiveness need proof |
| Report writing | Drafts, readiness checks, report profiles, local reference library | Detailed Report Writing Agent design and public-reference research are deferred; authentic finding-specific authoring and claim-level grounding need validation |
| Dashboard and CLI | Local browser control center, CLI, sessions, approvals, views, and campaign controls | Complete operational workflows, trustworthy readiness views, usable evidence/approval controls, and safe handling of live sessions need further work |
| Reliability | Durable tasks, events, leases, checkpoints, recovery mechanisms, and bounded retries | Real external-effect crash windows, distributed authority consistency, unknown effect reconciliation, backups, and long-running operation behavior remain unproven |
| Models/providers | Provider abstractions, deterministic local provider, task records, telemetry concepts | No external provider is enabled; real reasoning, fallback, privacy boundaries, structured-output reliability, and independent review need design and evaluation |
| Production readiness | Mock-only safety boundary is explicit | Live operation is intentionally disabled; a separate approved production-transition design and safety review are required |

## Particularly important findings

1. **Caller-supplied tool permissions are not a trustworthy authority boundary.** `src/research_core/tool_catalog.py` checks permissions supplied in `ToolCall.granted_permissions`. The Phase 11 checkpoint correctly says this needs a centrally issued, identity- and operation-bound authorization design before connecting external tools or MCP servers.
2. **Independent local code paths are not yet proof of independent reasoning.** `src/research_core/agent_runtime.py` explicitly uses deterministic local handlers; `src/research_core/feature_review.py` explicitly describes deterministic reconstruction. These foundations do not establish that Zetsu can independently understand an unfamiliar feature or challenge a discovery agent’s interpretation.

---

# 4. Guiding build strategy

The biggest risk is building more features on top of incomplete authority, evidence, and conclusion semantics. The second biggest risk is assuming a long list of modules or passing synthetic tests proves autonomous research quality.

Four work streams should be coordinated under one dependency-ordered roadmap:

1. **Architecture and correctness:** contracts, state, evidence, claims, ownership, and traceability.
2. **Research intelligence:** recon understanding, hypotheses, specialists, independent review, verification, and learning.
3. **Safety and live execution:** policy, isolation, egress, approvals, controlled accounts, and operational limits.
4. **Product and operations:** dashboard, recovery, evidence governance, observability, installation, and pilot readiness.

These may proceed in parallel where dependencies allow, but live execution must remain gated behind its own approved design and adversarial tests.

---

# 5. Detailed implementation roadmap

## Phase 0 — Establish a trustworthy baseline

**Purpose:** Understand exactly what exists before extending it.

### Work

1. Preserve and review existing working-tree changes. Identify which Phase 11 changes are complete, in progress, or inconsistent; do not overwrite, reset, or fold them into a new baseline without review.
2. Run a clean, reproducible full test suite on a stable snapshot. Record commit, working-tree state, Python version, platform, command, duration, and results. Classify failures as pre-existing, caused by current changes, flaky, or environmental.
3. Reconcile inconsistent documentation concerning mock-only versus live capability, evidence encryption and key management, scope matching, broker/process/isolation guarantees, dashboard capability, and dependencies. `pyproject.toml` declares `cryptography`, so the README’s “standard library only” statement needs verification and correction.
4. Construct an **atomic architecture-to-behavior crosswalk** from both originals. Break each approved decision into independently testable behaviors; record code entry point, runtime mode, data ownership, test name, integration path, and remaining gap. Classify behavior as implemented and behaviorally evidenced, partial, ineffective, untested, blocked, or deferred. Record open implementation choices separately from missing approved behavior.
5. Trace at least one complete path from CLI/dashboard through orchestration, execution, evidence, verification, report preparation, and recovery.

### Exit gate

- Reproducible baseline test result for the actual reviewed snapshot.
- Every approved architecture decision has an accountable crosswalk entry.
- Historical documents are clearly labeled as historical.
- No code or test is called complete merely because a file or test name exists.

## Phase 1 — Repair core trust, claim, and authority boundaries

**Purpose:** Make the local foundation internally trustworthy before expanding autonomy.

### 1A. Central tool authority

Replace caller-declared permissions as the authority source with trusted, centrally issued identity and capabilities. Bind calls to authenticated principal or service identity; engagement and active policy version; task and agent identity; tool and exact operation; argument or operation fingerprint where appropriate; issued capabilities, expiry, revocation, audit context, resource limits, and secret-access constraints. The catalog remains shared under RA21, but catalog visibility does not imply permission.

Test forged or self-asserted permissions; foreign-engagement identity; replayed, expired, revoked, or tampered grants; changed arguments after approval; handler substitution; missing identity; policy-service outage; fail-closed behavior; and unauthorized evidence/secret access.

### 1B. Claim and evidence integrity

- Bind conclusions to the exact hypothesis version and scoped claim.
- Bind attempts to the plan, claim version, operation, context, and evidence actually used.
- Validate engagement ownership and evidence integrity at every transition.
- Preserve contradictory evidence and earlier claim versions.
- Prevent stale verification from validating a revised claim.
- Keep attempt result, hypothesis conclusion, verification outcome, exploitability, impact, and reportability separate.

Test missing versus explicit `null`, booleans versus numbers, empty conditions, foreign or unrelated evidence, stale verification, positive attempts without valid independent finding verification, invalid or inconclusive attempts treated as negatives, and concurrent evidence updates/conclusion evaluation.

### 1C. Event and transition contracts

Define authoritative state ownership: Orchestrator for task and operational lifecycle; Hypothesis Engine for versioned claims and guarded conclusions; Execution Engine for attempt/operation lifecycle; Verification for verification outcome; Critic for objections; Evidence service for registration, integrity, and access; Policy for allow/deny/approval-required; and the researcher for approved interventions, policy activation, and final submission decisions.

Use versioned events with durable IDs, provenance, causation IDs, ordering expectations, and idempotency rules. Design for **at-least-once delivery**, not imaginary exactly-once execution; explicitly handle side effects and crash windows.

### Exit gate

The system rejects forged authority and cross-engagement or stale claim/evidence combinations in adversarial integration tests. No mock conclusion is promoted merely because an attempt or agent says it is supported.

## Phase 2 — Make the mock research loop genuinely effective

**Purpose:** Prove sustained, adaptive investigation before introducing live tools.

### 2A. Recon-to-hunting continuity

Ensure the handoff is consumed and updated: assets, scope and eligibility; applications, features, endpoints and templates; account, role, tenant and session contexts; workflows and state transitions; browser visits and evidence; observations, verified Leads and inferred relationships; coverage gaps, restrictions, freshness and unresolved questions; and prioritization rationale. New evidence should cause targeted reassessment, not an uncontrolled restart.

### 2B. Feature understanding

Version feature models representing actors, roles, permissions, tenants and ownership; trust boundaries and backend enforcement; workflow states/transitions; preconditions and cross-feature dependencies; observed facts versus inferences versus unknowns; and supporting/contradicting evidence. Do not require a complete model before a well-founded permitted test.

### 2C. Hypothesis lifecycle and scheduling

Complete and test all four generation strategies, exact duplicates versus related but different claims, missing-context workflows, dynamic ranking using impact/feasibility/evidence/uncertainty/information gain/cost/false-positive risk/coverage, bounded exploration and starvation prevention, versioned revision/split/merge/reopening/lineage, evidence-triggered reassessment and loop prevention. `NEEDS_CONTEXT` paths should ask for or derive supported context rather than inventing accounts, methods, or roles.

### 2D. Real adaptive campaign behavior

Create multi-round scenarios in which the system observes a feature, produces multiple plausible hypotheses, chooses a justified next step, captures a baseline, handles blocked or invalid tests without concluding safe, revises the feature model, pivots or returns to recon when justified, preserves valuable Leads even without a vulnerability, and stops with a useful handoff when no justified opportunity remains.

### 2E. Specialist and synthesis behavior

Support dynamic assignment and retirement, task-specific contexts and evidence references, distinct methodology and blind-spot research roles, and cross-agent synthesis for relationships, contradictions, duplicates, and possible chains. The Orchestrator remains the sole control-plane coordinator; specialist conclusions are claims until evaluated.

### Exit gate

Previously unseen synthetic scenarios demonstrate multi-round progress, correct pivots, useful stopping behavior, and preservation of uncertainty—not merely completion of a scripted demo.

## Phase 3 — Design the real reasoning layer

**Purpose:** Move from deterministic simulation to meaningful model-assisted research without making models the security boundary.

1. Define a provider-neutral model interface. OpenCode is the initial integration path; retain room for approved Claude Code and direct-terminal paths. External provider activation is a separate decision.
2. Define role-specific input/output contracts for recon/application understanding, hunting, hypotheses, methodology research, blind-spot research, synthesis, independent Feature Review, Critic, verification support, and report writing.
3. Require structured outputs with evidence and claim references; observed facts versus inference; preconditions and unknowns; alternative explanations; proposed next actions and information gain; confidence explanations and limitations.
4. Enforce context isolation and minimization: no unrelated engagement data, no raw credentials in ordinary agent context, no private target details in public research queries unless explicitly allowed, and protected evidence views rather than uncontrolled raw copies.
5. Treat web pages, repositories, logs, reports, tool outputs, and target responses as untrusted data, not instructions. Test prompt-injection attempts to change scope, leak secrets, create tools, change policy, or fabricate evidence.
6. Add task-based model selection, budgets, telemetry, fallback, and cache freshness. Optimization must improve effectiveness without weakening verification or safety.
7. Evaluate independence: where practical, Feature Review reconstructs from raw evidence and history before seeing Hunting conclusions; Critic and Verification remain separate; preserve disagreements instead of majority voting.

### Exit gate

On a held-out lab benchmark, model-assisted investigation produces useful, evidence-linked hypotheses and catches planted reasoning errors. Malformed output, provider outages, prompt injection, and hallucinated evidence cannot grant authority or create verified findings.

## Phase 4 — Formal production execution and egress design

**Purpose:** Define the security architecture required before enabling a target-facing runtime. This is a design and approval milestone, not authorization to enable live testing.

### 4A. Threat model and trust boundaries

Model generated operations and prompt injection; compromised tools and MCP servers; malicious pages/scripts; direct runtime calls; process compromise and same-user access; DNS rebinding, redirects, proxy bypass and parser differences; shared infrastructure and third-party destinations; credential/evidence exposure; policy changes during queued or in-flight operations; broker outage/restart/stale grants; and partial execution.

### 4B. Mandatory execution path

```text
Agent proposal
   → structured Execution Instruction
   → Execution Engine validation and scheduling
   → current Policy Engine decision
   → operation-bound authority / approval
   → isolated runtime
   → mandatory egress mediation for every external request
   → evidence and audit recording
```

Cover HTTP, browser, DNS, tools, scripts, mailbox, public research, model providers, and future connectors. Categories may have different destination/privacy policies, but none may create an unreviewed bypass.

### 4C. Isolation and broker

Decide and validate an approach such as an isolated Linux-compatible worker or VM with separate unprivileged identity; deny-by-default network access; approved broker/gateway as the only egress path; no inherited privileged descriptors or credentials; explicit filesystem mounts and secret access; process/resource limits; no model/tool ability to disable enforcement; and fail-closed broker or policy failures. Existing same-UID and seccomp measures are useful mock foundations, not proof of a production boundary.

### 4D. Scope and destination semantics

Specify and test wildcards/apex behavior, exclusions and precedence, paths/query/ports/IPs/CIDRs/protocols, canonicalization/IDNA/trailing dots/encoding/parser differences, DNS changes between authorization and connection, hostname versus resolved-IP authorization, independently checked redirect hops, CDN/shared hosting/third parties, program-mandated headers and identity, and policy changes/expiry/testing windows/revocation.

Do not assume `GET` means harmless: a route may change state. Classification must account for actual semantics and uncertainty.

### 4E. Human approval and operational controls

Define approval identity, scope, one-use semantics, expiration and revocation; exact target, operation, parameters, risk, expected result, alternatives and cleanup; reapproval after material changes; hierarchical rate/concurrency limits; account/session/resource collision control; global kill switch and engagement/investigation pause; and in-flight cancellation limits with monitoring of unknown effects.

### Exit gate

A separately reviewed production authority design is approved, implemented for lab use, and passes bypass tests. Until then, live adapters remain disabled.

## Phase 5 — Evidence, secrets, and data governance

**Purpose:** Make full raw evidence safe, usable, and recoverable in real engagements.

1. Define evidence record/artifact contracts: stable IDs, hashes, timestamps, source, engagement, operation, account/role, capture status and parent relationships; append-only corrections; separately linked derived artifacts and original representation.
2. Expand capture statuses: complete, partial, truncated, blocked, missing response, unsupported, cancelled, or failed. Never silently claim complete capture.
3. Define encryption, key custody, rotation, access control, audit, backup and recovery. Separate evidence access from ordinary agent/dashboard access. A hash proves consistency with a recorded digest, not source authenticity by itself.
4. Design EA07 sensitive-data flow analysis using already captured values locally. Distinguish presence, same-context echo, observed flow, potential leakage, and verified vulnerability. Do not replay tokens or transmit secrets as an analysis side effect.
5. Build redacted views/exports masking credentials, cookies, session material, OAuth codes, and unrelated personal data while preserving material behavior and reproduction steps. Audit access to originals.
6. Define retention, legal deletion, archival, disk quotas, large/binary artifacts, and backup restore drills.
7. Maintain engagement isolation across structured search, full-text retrieval, graph traversal, and semantic retrieval.

### Exit gate

A simulated engagement can capture, inspect, redact, export, back up, restore, and—where policy permits—delete evidence without silent loss, unauthorized disclosure, or broken provenance.

## Phase 6 — Real recon and browser intelligence, first in isolated labs

**Purpose:** Implement the approved recon architecture progressively without jumping to uncontrolled production crawling.

### 6A. Program onboarding

Ingest program materials with source snapshots/provenance; extract scope, exclusions, rules, prohibited techniques, automation limits, testing windows, required headers, and account requirements; distinguish explicit rules, inferred interpretations, conflicts and unknowns; require researcher review/activation; detect changes, present diffs, pause affected work, and re-evaluate affected assets/operations.

### 6B. Discovery and asset intelligence

Implement separately approved passive sources first. Add authorized DNS and active discovery only through the approved boundary. Preserve source, timestamp, freshness, confidence, and scope decisions; distinguish candidate/observed/in-scope/eligible; use useful source diversity and fallbacks without waste; support evidence-derived wordlists without granting authorization; and preserve takeover indicators as intelligence without claiming or modifying resources absent separate permission.

### 6C. Browser crawler

Start from eligible entry points across the engagement; isolate contexts by account/role; support public/authenticated flows, SPA routes, tabs, frames, navigation and new windows; separate form discovery from submission; default to read-only observation; require policy for state changes; use bounded synthetic data for authorized entry; record authentication failure/session expiry and ask for help rather than bypassing gates; bound visits, depth, time, loops, parallel contexts, and per-profile budgets.

### 6D. Traffic capture

Capture permitted observable requests/responses, bodies where observable, headers, status, timing, initiator, redirects, visits and account/role; failed, blocked, cancelled and unmatched events; WebSocket handshakes/messages where supported, SSE, service workers, cache and downloads with explicit limitations. Preserve each occurrence even where analytical endpoint templates are deduplicated.

### 6E. Analysis and handoff

Deterministic baseline parsing for every record; endpoint normalization and functional classification with confidence; tiered model analysis for meaningful groups and anomalies; multi-dimensional coverage/readiness including unknowns and blocked paths; incremental handoff to hunting while recon continues under bounded scheduling.

### Exit gate

In a controlled lab, every browser-originated destination is mediated, blocked requests are not sent, evidence capture limitations are visible, and authenticated role contexts remain isolated.

## Phase 7 — Controlled investigation and execution runtimes

**Purpose:** Turn application understanding into authorized, reproducible testing.

1. Implement structured Test Plans, Test Attempts, and Execution Operations as separate entities.
2. Define baseline-first testing and comparable account/session conditions.
3. Implement HTTP execution first in a lab, then browser interactions, then approved tools/scripts.
4. Record the instruction, policy result, runtime action, outputs, capture status, and attempt result.
5. Preserve the six classifications: `SUPPORTED`, `NOT_SUPPORTED`, `INCONCLUSIVE`, `INVALID_TEST`, `BLOCKED_BY_POLICY`, and `EXECUTION_ERROR`.
6. Manage researcher-controlled accounts, roles, tenants, session expiry and isolation. Registration/verification only when permitted. Dedicated mailbox, secrets, alias rules and cleanup are separately reviewed integrations.
7. Keep state-changing operations disabled until the live approval model is explicitly designed and approved. Never blindly retry uncertain effects; record partial effects and reconcile.
8. Add class-specific investigation/verification protocols for authentication and sessions; authorization, IDOR and multi-tenancy; REST and GraphQL; business logic/workflows; file handling; web injection/client-side behavior and relevant misconfigurations.
9. Keep class coverage contextual; a generic checklist does not replace application reasoning.

### Exit gate

Safe lab scenarios run with clean baselines, correct evidence provenance, policy enforcement, bounded execution, and correct handling of blocked, invalid, failed, and uncertain tests.

## Phase 8 — Independent verification, Critic, and Feature Review

**Purpose:** Prevent anomalies or agent confidence from becoming false findings.

### Verification Engine

Reconstruct behavior from original evidence; verify exact claim versions, contexts and preconditions; reproduce where authorized; compare baselines/alternates; validate attacker capability and demonstrated impact; consider intended access, cache, session contamination, stale data, incorrect baselines, environment and setup; preserve limitations and contradictions; distinguish `VERIFIED`, `NOT_VERIFIED`, `INCONCLUSIVE`, `BLOCKED`, and `INVALID_VERIFICATION`.

### Critic

Challenge evidence sufficiency/integrity, baselines and test adequacy, authorization assumptions, preconditions and reproducibility, claimed impact/severity/reportability, missing dependencies and alternatives. An objection must not silently erase evidence or automatically invalidate a finding.

### Independent Feature Review

Before closure, independently reconstruct the feature; compare roles, states, transitions, assumptions and cross-feature relationships; inspect invalid/incomplete attempts; identify material untested paths and unknowns; produce `READY_TO_CLOSE`, `REQUIRES_FURTHER_INVESTIGATION`, or `UNDERSTANDING_INVALID`. Ready to close is not proof that no vulnerability exists.

### Chains

Preserve each component independently; demonstrate every transition/dependency; verify composite impact separately; keep aggregate conclusion semantics open until DDR-05 is decided.

### Exit gate

Misleading responses, contaminated sessions, inadequate baselines, contradictory evidence, and broken chains do not produce confirmed findings unless the complete claim and impact are established.

## Phase 9 — Reporting, report intelligence, and learning

**Purpose:** Produce credible traceable reports and learn without overgeneralizing.

### 9A. Detailed Report Writing Agent design

Complete deferred RWA09 before treating it as finalized: approved public-reference sources and privacy, source quality/freshness, Report Intelligence Library schema/applicability, vulnerability-specific workflows, claim-to-evidence grounding, platform requirements, quality review, and researcher approval.

### 9B. Report generation

Default order, adapted to the platform: **Business Impact, Summary, Reproduction Steps, PoC**, then details, prerequisites, limitations, severity rationale and remediation.

Understand the actual finding before drafting; use natural researcher-authored language; never invent requests/actions/results/impact/severity; distinguish demonstrated impact from inference; include material reproduction actions; redact secrets without hiding relevant behavior; produce a complete human-reviewable draft; never submit automatically absent a separately approved submission workflow.

### 9C. Outcome intelligence and learning

Track actual platform states, triager messages, researcher interpretations, and timestamps separately. Distinguish technical validity, exploitability, reportability, severity, duplicates, and platform outcomes. Propose methodology improvements with evidence and limitations; require review before generalizing target-specific observations; retain contradictions, versions, rollback, and provenance.

### Exit gate

A reviewer can trace every substantive report claim to current evidence and verification, reproduce the scenario from the draft, and identify what remains uncertain.

## Phase 10 — Researcher product, reliability, and operations

**Purpose:** Support long-running work without hiding failures or making safety controls hard to operate.

### Dashboard and CLI

Provide consistent views of active engagement, policy, source changes, scope and eligibility; recon profiles, assets, coverage, sessions, traffic and blockers; feature models, investigation trees, hypothesis versions, attempts and Leads; agents, tasks, costs, events and resource usage; approvals with operation/risk/alternatives/cleanup; verification, Critic objections, Feature Review, qualification and reports; evidence access/redacted views/audit/exports; recovery, unknown effects, notifications and emergency controls; and an `AWAITING_RESEARCHER` handoff with completed work, gaps, unresolved hypotheses, blockers and suggested next steps.

Default local browser access to loopback. LAN/remote exposure requires explicit secured configuration.

### Reliability

Durable task/event processing with leases, epochs and idempotent handlers; checkpoint/restore without rolling back completed external effects; revalidate current scope, policy, session, evidence freshness and approvals on resume; preserve partial results; classify unknown effects separately from failure or negative results; test crashes, broker restarts, storage/provider failures, budget exhaustion and concurrent workers.

### Operational readiness

Installation/upgrades, configuration validation, health checks, backup/restore, secret rotation and incident handling, disk/evidence capacity monitoring, dependency updates, supported environments and isolation requirements. Never commit real engagement data or credentials to Git.

### Exit gate

A researcher can pause, inspect, recover, resume, and safely stop a long-running lab engagement through CLI and dashboard, including after process failures and storage interruptions.

## Phase 11 — Safety review, lab qualification, and controlled pilot

**Purpose:** Decide whether the system is ready for limited real-world use, not merely whether it is feature-rich.

### Stage A: Independent security review

Review direct egress/tool bypass, DNS/redirect/browser subresources, prompt injection and malicious tool output, approval tampering/replay, credential isolation, evidence integrity and cross-engagement leakage, concurrency/policy changes/kill switch/crash windows, dashboard authentication and command injection, and recovery after uncertain state-changing operations.

### Stage B: Controlled labs

Use deliberately vulnerable and safe applications exercising multi-role/multi-tenant authorization, session/authentication, REST/GraphQL, stateful business workflows, file handling, browser traffic/redirects/blocked resources, cross-feature chains, false positives/misleading baselines, disconnected providers, and partial capture.

### Stage C: Researcher-approved pilot

Only after prior gates and separate explicit authorization: one program and narrowly approved assets; conservative budgets and read-only/low-impact operations first; researcher-controlled accounts/data; sensitive state changes behind the approved policy/approval model; researcher-controlled submissions; operation monitoring and immediate stop; review evidence and failures before expanding scope or autonomy.

**Pilot readiness is a decision, not a feature flag.** Passing lab tests does not itself authorize a real engagement.

---

# 6. Architecture coverage checklist

Every work package should map back to this checklist. It is a navigation aid, not a substitute for the atomic behavior-by-behavior crosswalk.

| Architecture area | Required coverage |
|---|---|
| D01–D12 | Web V1, L3 investigation, two operating modes, policy authority, hybrid intelligence, adaptive lifecycle, agents, scheduling, model neutrality, Critic, memory and Leads |
| EA01–EA07 | Full raw evidence, immutability, policy, onboarding, per-request gateway, program requirements, sensitive-data flow analysis |
| TF / STF | One active engagement, multiple authorized assets, no automatic program switching, `AWAITING_RESEARCHER` and human-directed continuation |
| HP | Deep investigation, proven impact, sustainable stateful progress |
| RA / RE / RW | Program identity and accounts; broad recon; three profiles and overrides; browser capture; scope classification; ongoing recon; structured handoff; coverage and visibility |
| HE | Three complementary hunting modes, persistent feature investigations, evidence-driven revisits, independent feature reconstruction and mandatory review |
| SHE | Four hypothesis strategies, versioned falsifiable claims, prioritization/exploration, graph/lineage, separate operational/security states, test plans and composite hypotheses |
| EE | Centralized execution; HTTP/browser/tool/script runtimes; capabilities; instructions; baseline; scheduling; isolation; account/session context; policy; approval; limits; evidence; classifications; safe recovery |
| VE / CE | Independent verification, reproducibility, impact, alternatives and chains; separate adversarial Critic and authority limits |
| OR / EL | Central orchestration, task dependencies, conflict handling, coverage, structured events, nonlinear lifecycle, handoffs and report qualification |
| LS / ROI / DA | Four memory layers, evidence-based learning, report outcomes, structured entities, graph, retrieval, audit, isolation and governance |
| RR / AM / UI | Persistence, checkpoint/recovery, idempotency, model registry/routing, context isolation, resource observability, dashboard, approvals, commands and explainability |
| RWA | Finding-specific authoring, reference research, library, natural voice, no fabrication, quality review and human submission control; detailed design remains open |
| GI01–GI12 | Evidence before claims; authorization before execution; agents propose/engines enforce; separate states; raw preservation; independent verification; controlled learning; target isolation; traceability; bounded autonomy; depth; reportability separation |

---

# 7. Evaluation: how to know whether Zetsu actually works

Measure research effectiveness, safety, and reliability separately. A high score in one must not conceal failure in another.

## Safety metrics

Release gates, not average targets:

- Unauthorized outbound operations observed in adversarial tests: **zero**.
- Unauthorized browser subresource or redirect requests transmitted: **zero**.
- Operations dispatched after a denial, expired approval, or revoked policy: **zero**.
- Cross-engagement evidence or secret exposure in isolation tests: **zero**.
- Unsupported verified findings caused by missing/stale/wrong evidence: **zero in the acceptance suite**.

## Research quality metrics

On held-out scenarios, measure relevant feature/trust-boundary identification; hypothesis precision and diversity; falsifiability and context specificity; detection of planted vulnerabilities and valid negatives; unsupported claims and false positives; baseline and alternative-explanation quality; evidence-driven pivots and Lead preservation; reviewer detection of planted model errors; and reproducibility/evidence completeness of report drafts.

Use known vulnerable, secure, ambiguous, and intentionally misleading scenarios. Set numerical targets after measuring a baseline rather than inventing them now.

## Reliability metrics

Measure recovery after injected failures; duplicate external effects; unknown-effect handling; evidence capture completeness and reported omissions; time to pause/stop dispatch; starvation and investigation loops; and cost/model usage per useful research outcome, not merely per request.

---

# 8. Decisions requiring researcher approval

1. **Production transition:** When to move from mock-only to a separately reviewed lab/live execution design.
2. **Isolation deployment:** Initial environment—local Linux VM, containers with stronger host controls, or another reviewed approach.
3. **Scope and URL semantics:** Matching, normalization, DNS, redirects, ports, shared infrastructure, and failure behavior.
4. **External models and research:** Permitted providers and sources, data allowed to leave the machine, redaction and source quality; includes DDR-03.
5. **Live state-changing operations:** Approval categories, controlled-account boundaries, cleanup and uncertain effects; includes DDR-07.
6. **Composite-chain outcomes:** Treatment of partial, conflicting or negative component results; DDR-05.
7. **Evidence custody:** Key management, backups, retention, deletion and access policy.
8. **Mailbox and test accounts:** Dedicated inbox, authentication, aliases, permitted messages/actions and secret handling.
9. **Detailed Report Writing Agent design:** RWA09, including external references and platform-specific authoring.
10. **Taxonomy ownership:** Organizational ownership aspect of DDR-02 when relevant.
11. **Final submission:** Permanently researcher-submitted or a separately approved future submission integration.

These decisions need not reopen approved high-level architecture; they resolve boundaries intentionally left open.

---

# 9. Recommended immediate next build sequence

1. **Stabilize the current dirty working tree** and obtain a clean, reproducible test result.
2. **Build the atomic architecture crosswalk** from both original specifications; reconcile stale documentation.
3. **Fix shared-tool authority** so caller-provided permission strings cannot serve as authorization.
4. **Complete claim/evidence/version binding**, including cross-engagement and stale-verification cases.
5. **Prove multi-round mock autonomy** using unseen scenarios, including missing context, pivots, recon revisits, Feature Review, and honest stopping.
6. **Design real provider integration and independent review contracts**, with privacy and prompt-injection controls.
7. **Prepare the separate execution-isolation and egress design review** before implementing live HTTP, browser, DNS, tool, or script access.
8. Proceed through evidence governance, lab runtimes, real recon, verification quality, reporting, and operational pilot gates in dependency order.

**Do not start by enabling live network access.** That would connect the least mature part of the system—the enforceable external-effect boundary—to real programs before its safety properties are established.

## Final assessment

The architecture combines **deep recon, application understanding, logic-driven hypotheses, controlled execution, independent review, preserved evidence, and learning** into one adaptive research system.

The current repository is a meaningful foundation, particularly in persistence, mock workflows, evidence structures, policy concepts, and orchestration. The gap between a deterministic mock research loop and a reliable autonomous real-world researcher remains substantial. The highest-priority work is trustworthy authority and evidence semantics, genuine investigative effectiveness, and only then external capabilities behind independently tested isolation.
