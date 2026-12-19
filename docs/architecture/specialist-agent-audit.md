# Zetsu Specialist Sub-Agent Architecture & Implementation Audit

**Date:** 2026-12-19  
**Baseline audited before remediation:** `main` at `79503e6` (`Complete native OpenCode Primary Agent research workflow integration`)  
**Machine-readable results:** [`reports/specialist-agent-audit-results.json`](../../reports/specialist-agent-audit-results.json)  
**Reproduction:**

```bash
PYTHONPATH=src python3 scripts/run_specialist_agent_audit.py
# Optional real OpenCode Primary Agent read-only probe (contacts configured host model):
PYTHONPATH=src python3 scripts/run_specialist_agent_audit.py \
  --with-opencode --output-json reports/specialist-agent-audit-results.json
```

All default audit assertions use only the controlled local deterministic runtime and synthetic fixture target; no external target is contacted.

---

## 1. Executive verdict

Zetsu has **two distinct, intentionally layered agent vocabularies** that were previously presented too similarly:

1. **RA17 approved specialist roster — 10 configured roles** (`SPECIALISTS` in `specialists.py`): advisory, feature-scoped specialist lenses assigned by observed endpoint function classes. They produce durable work products consumed by the Orchestrator and never hold execution authority.
2. **Pipeline/control contracts — 12 `SPECIALIST_ROSTER` entries** (`provider_readiness.py`): nine task/runtime contracts (RECON, HUNTING, HYPOTHESIS, EXECUTION, VERIFICATION, CRITIC, LEARNING, REPORTING, ORCHESTRATOR) plus three event-driven advisory research/synthesis services (METHODOLOGY_RESEARCH, BLIND_SPOT_RESEARCH, CROSS_AGENT_SYNTHESIS).

In addition, two approved agent-shaped capabilities are audited explicitly:

- **HE04 Independent Feature Review** (`FeatureReviewer` + `IndependentReviewAgent`) — deterministic separate-code-path reconstruction; semantic independent reasoning is explicitly `False`.
- **Report Writing Agent requirements RWA01–RWA09** — deterministic `ReportWriter`/readiness/profiles/library path; detailed agent design remains deferred under RWA09 and external reference research is disabled.

The audit covers **24 agent/role entries** (10 RA17 + 12 contracts + HE04 + Report Writing Agent; TABLE below marks overlapping names by ID so counts are transparent). After remediation:

- **10 RA17 roles**: `PARTIALLY_IMPLEMENTED` against the full autonomous-agent design, **RUNTIME_VERIFIED** for their bounded advisory work-product contracts.
- **9 pipeline/control contracts**: `FULLY_IMPLEMENTED` for their deterministic/local runtime contract, **RUNTIME_VERIFIED**; Orchestrator dynamic parallel spawning remains bounded under D08.
- **3 advisory research/synthesis services**: `PARTIALLY_IMPLEMENTED` (local deterministic/synthetic providers by default; the reviewed generic public-web provider in `external_research.py` is now available to the OpenCode Primary Agent and RA18/RA19 under DDR-03 generic-query sanitisation, while engagement-specific external research remains disabled), **RUNTIME_VERIFIED** in their advisory contracts.
- **HE04 Independent Feature Review**: `PARTIALLY_IMPLEMENTED` (deterministic reconstruction/adversarial comparison remains authority; a contract-validated structured advisory reviewer is now consumed/persisted with rejection handling; external model-backed semantic review remains gated by ADP-06/A12), **RUNTIME_VERIFIED**.
- **Report Writing Agent**: `PARTIALLY_IMPLEMENTED` (deterministic drafting and gates plus governed RWA03 generic public reference research; RWA09 detailed autonomous design remains researcher-deferred), **RUNTIME_VERIFIED** for draft generation.
- **No designed specialist is silently dropped**: every named role has an explicit disposition, runtime path or documented external/governance blocker.

**Boundary preserved:** Orchestrator is the control plane; Execution Engine remains the sole execution authority; specialists are advisory and have no execution authority (`execution_authority=False` for all 12 contracts, including the corrected control-plane designation for ORCHESTRATOR). Policy/scope/ROE, approvals, Evidence encryption/integrity, reviewer authority and draft-only reporting are unchanged.

---

## 2. Complete agent inventory

### 2.1 RA17 approved specialist roster (10 roles)

These are the approved baseline roles from v1.0 architecture RA17/DDR-06. They are assigned to a Feature by the Orchestrator inside the investigation stage, produce one work product per assignment, and are consumed through `review_and_consume` / `apply_follow_up_actions`. They never execute operations directly.

| ID | Official name | Responsibility | Inputs | Outputs / deliverables | Depends on / collaborates with | Lifecycle position |
|---|---|---|---|---|---|---|
| `RECON_SURFACE` | Recon & Surface Mapping | Map observed feature endpoints and surface assumptions; identify unclassified endpoint context | Feature Evidence (verified), observed endpoints, function classes, security assumptions | `SURFACE_OBSERVATIONS`: observed endpoints/methods/classes, assumptions, unknowns | Recon/live/import recon produces Feature; Orchestrator runs assignment; AUTHZ/API/etc. share Feature Evidence | Investigation start, every Feature baseline assignment |
| `APP_UNDERSTANDING` | Application Understanding | Reconstruct feature model observations and record boundary-validation unknowns | Feature Evidence endpoints/assumptions | `FEATURE_MODEL_OBSERVATIONS`: model facts, observed endpoints, tenant/owner validation unknown | HUNTING starts investigation; FeatureReviewer/HE04 independently reconstructs model; AUTHZ_IDOR proposes concrete object-boundary candidates | Investigation start, assigned for account/workflow/search/realtime/generic features |
| `AUTH_SESSION` | Authentication & Session | Observe authentication endpoints and record MFA/session lifecycle unknowns | Feature Evidence with `AUTHENTICATION` endpoints | `AUTH_FLOW_OBSERVATIONS`: auth endpoint paths, missing MFA/session lifecycle context | RECON/live recon surface; Execution/Verification engines test auth flows; researcher identity/session services supply contexts | Investigation start, assigned for authentication features |
| `AUTHZ_IDOR` | Authorization & IDOR | Identify object/function authorization boundaries and propose contextual owner-vs-alternate candidates | Feature Evidence endpoints containing path placeholders, assumptions | `AUTHORIZATION_HYPOTHESES` with `endpoint` probes, `claim_scope_required`; becomes `NEEDS_CONTEXT` hypotheses after Orchestrator consumption | HUNTING investigation; HypothesisEngine creates candidate; researcher supplies missing context; Verification/Critic gate execution outcomes | Investigation start → adaptive follow-up on context resolution |
| `API_SECURITY` | API Security (REST/GraphQL) | Surface REST/GraphQL/API-key observations for API-focused features | Feature Evidence endpoints/classes | `API_SURFACE_OBSERVATIONS`: observed API endpoints/methods/classes | API intelligence/protocol analyzers feed Evidence; HypothesisEngine creates class claims; ExecutionEngine probes | Investigation start, assigned for REST/GraphQL/API-key features |
| `BUSINESS_LOGIC` | Business Logic & Workflow | Observe workflow endpoints and flag workflow state invariants needing Test Plan | Feature Evidence workflow/endpoint observations | `WORKFLOW_OBSERVATIONS` plus workflow-invariant unknown | HypothesisEngine/workflow claims; stateful mock or live Execution; FeatureReviewer checks model/Evidence gaps | Investigation start, assigned for business-logic/workflow features |
| `FILE_HANDLING` | File Handling | Observe file/data-export lifecycle surfaces | Feature Evidence endpoints with file/export classes | `FILE_LIFECYCLE_OBSERVATIONS`: observed file paths/classes | Surface import/live recon; class verifiers and ExecutionEngine test file paths; Verification requires baseline/alternate Evidence | Investigation start, assigned for file-handling/data-export features |
| `INJECTION_CLIENT` | Injection & Client-side | Observe class-fixture/search surfaces and record precise-claim unknowns; class assertions stay with HypothesisEngine generators | Feature Evidence endpoint `class_key` facts | `INJECTION_SURFACE_OBSERVATIONS`: observed class fixtures, unresolved precise-scope unknown | HypothesisEngine generates class-specific scopes; ExecutionEngine/class verifiers; Critic/Review Panel gate findings | Investigation start, assigned for class-fixture/search features |
| `MISCONFIGURATION` | Misconfiguration | Observe header/realtime surfaces for misconfiguration leads | Feature Evidence endpoint headers/class keys/realtime classes | `MISCONFIGURATION_OBSERVATIONS`: observed header/realtime paths | Live recon/header probes supply Evidence; deterministic MIS verifiers | Investigation start, assigned for configuration/realtime features |
| `VERIFICATION_SUPPORT` | Verification Support | Carry advisory evidence requirements for every Feature; never replace Verification Engine | Feature Evidence model | `VERIFICATION_REQUIREMENTS`: baseline/alternate Evidence, ownership/integrity, independent verification, critic review requirements | Orchestrator assigns to every Feature; VerificationEngine/Critic/ReviewPanel own actual confirmation | Investigation start baseline assignment on every Feature |

### 2.2 Advisory research, synthesis and review roles (4 roles)

| ID | Official name | Responsibility | Inputs | Outputs / deliverables | Depends on / collaborates with | Lifecycle position |
|---|---|---|---|---|---|---|
| `METHODOLOGY_RESEARCH` | Methodology Research Agent (RA18) | Produce contextual methodology guidance when the Orchestrator detects a concrete ResearchNeed; never treat research as target Evidence | `ResearchNeed` (trigger/gap/context), Feature Evidence summary/endpoints, investigation/hypothesis ids, optional test plan for refinement | `METHODOLOGY_RESEARCH_FINDING` records, `RESEARCH_PROPOSAL` with source quality/limitations, advisory hypotheses; provenance events | `ResearchWorkflowService.detect_concrete_needs`; Orchestrator adaptive task; HypothesisEngine; Test Plan refinement; campaign planner; reviewed generic public-web provider available via OpenCode integration; engagement-specific external research disabled | Event-driven during adaptive research reassessment; CLI `methodology`; OpenCode `intelligence_manage methodology_*` |
| `BLIND_SPOT_RESEARCH` | Overlooked-Opportunity / Blind-Spot Research Agent (RA19) | Review persisted features/investigations/hypotheses/attempts for coverage gaps, unresolved claims and uninvestigated surfaces | Feature, investigation, hypothesis and attempt state; no external sources in current provider | `BLIND_SPOT_FINDING` records and `NEEDS_CONTEXT` candidate hypotheses with provenance, quality records and completion event | Orchestrator finalize pass; HypothesisEngine creates advisory candidates; CrossAgentSynthesis references them; researcher resolves context; campaign planner consumes | Event-driven finalize pass and CLI `blindspot` |
| `CROSS_AGENT_SYNTHESIS` | Cross-Agent Synthesis & Correlation (RA20) | Correlate persisted work: contradictions, duplicate claims, unresolved leads, cross-feature lineage/chains, missing tests; preserve disagreement rather than majority vote | Hypotheses, findings, lineage, methodology findings, blind-spot findings, test plans | `CROSS_AGENT_SYNTHESIS_COMPLETED` event + `synthesis_report` with advisory correlations; campaign `REVIEW_CHAIN`/`REVIEW_CONTRADICTION` inputs | Orchestrator finalize pass; campaign planner reads latest report; dashboard/CLI; never mutates conclusions or evidence | Event-driven finalize/advisory; campaign planner |
| `INDEPENDENT_FEATURE_REVIEW` | Independent Feature Review Agent (HE04) | Independently reconstruct feature model from Raw Evidence and adversarially compare model/claims/gaps; propose advisory reopen/hypothesis actions | Feature Evidence, persisted Feature Investigation model, hypotheses/claims, attempts, verification refs, optional finding/Evidence ids | Feature review checkpoint outcome (`READY_TO_CLOSE` / `REQUIRES_FURTHER_INVESTIGATION` / `UNDERSTANDING_INVALID`), rationale/checks/gaps, reconstruction/comparison/claim refs, advisory proposals, follow-up actions, review context/provenance | Orchestrator review task; FeatureReviewer; IndependentReviewAgent provenance call; HypothesisEngine follow-up context resolution; Critic/Verification remain separate | Inline during feature stage (`control_review`) and adaptive follow-up |

### 2.3 Pipeline/control contracts (9 contracts in `SPECIALIST_ROSTER`)

These are not RA17 feature specialists; they are durable task/control roles in the Orchestrator/AgentRuntime. The audit includes them because the dashboard/models API presents them as the twelve "specialist contracts" and because some overlap RA17 names or engine stages.

| ID | Official name | Responsibility | Inputs | Outputs / deliverables | Depends on / collaborates with | Lifecycle position |
|---|---|---|---|---|---|---|
| `RECON` | Recon contract | Execute orchestrated reconnaissance and surface feature handoff | Engagement scope/policy, recon engine and target registry/live recon stack | Recon run, assets, applications, features, handoff id, `control_recon` task output | Orchestrator queues; HUNTING consumes features via RECON_COMPLETED | Control-plane start → feature fan-out |
| `HUNTING` | Hunting contract | Start per-Feature investigation and provide opportunity/test direction context | Feature id, Feature Evidence, roles/assumptions/endpoints | Feature Investigation record/model, `control_investigate` output | RECON produces features; HYPOTHESIS consumes investigation; AUTHZ/HE04 collaborate | Per-feature investigation start |
| `HYPOTHESIS` | Hypothesis contract | Generate and version hypotheses; build Test Plans and route review-stage outputs | Feature Investigation, Evidence, playbooks/technique knowledge, research findings; execution results for review task | Persisted hypotheses/versions/quality, plans, generated-hypothesis counts; review task output | HUNTING investigation; ExecutionEngine plans; Methodology candidates; Critic/Verification consume candidates | Per-feature hypothesize/plan/review stages |
| `EXECUTION` | Execution contract | Create attempts and submit execution work to the Execution Engine; never bypass policy/permit/approval/Evidence | Test Plan, hypothesis, account/session contexts, scope/policy | Test Attempt records, execution operations, encrypted Evidence, raw execution output; role capability profile attached to operation intents | HYPOTHESIS plan; Policy/Effect/Approval/Permit; EvidenceStore; VERIFICATION receives results | Per-feature attempt/execute stages |
| `VERIFICATION` | Verification contract | Determine claim verification and qualification from stored Evidence and registered verifiers; record independent provenance | Execution Evidence, finding, claim scope, verification engine/class verifiers | Verification records (`VERIFIED`/`NOT_VERIFIED`/`INCONCLUSIVE`), qualification transitions, `control_verify`/`control_qualify` outputs, independent-review provenance | EXECUTION evidence; Critic/Review Panel; Learning/report gates; Orchestrator qualification | Per-feature verify/qualify stages |
| `CRITIC` | Critic contract | Challenge finding from stored Evidence state; record material objections and block unsupported report promotion | Finding, cited Evidence ids, latest verification, open objections, critic engine | Critic review record/outcome, structured objection path, independent-review provenance, `control_critic` output | VERIFICATION/finding; Review Panel; ReportWriter readiness gate; researcher objection resolution | Per-feature critic stage and report readiness |
| `LEARNING` | Learning contract | Record verified-finding knowledge and derive next-step recommendation for investigation | Verified finding id, Evidence ids, impact, investigation context | Knowledge item/layers, investigation next-step decision output, `control_learn` output | EXECUTION/REPORTING results; LearningAdvisor/campaign scoring; researcher feedback | Per-feature learn stage and adaptive loop |
| `REPORTING` | Reporting contract | Draft a report only after verification, critic and four-role panel gates pass; never submit | Finding/qualification, Verification/Critic/Review Panel records, report writer/profiles/library | READY draft report, report-ready event/notification, lead-report linkage, `control_report` output | VERIFICATION, CRITIC, Review Panel; ReportWriter; researcher handoff; Report Writing Agent requirements | Per-feature report stage → researcher handoff |
| `ORCHESTRATOR` | Orchestrator control plane | Schedule tasks, dependencies, resource/loop bounds, adaptive reassessment, final synthesis and researcher awaited handoff; never an execution authority | Engagement state, recon/hunting/hypothesis/execution/verification/critic/learning/reporting outputs, adaptive actions, campaign/reentry events | Durable task graph and delegation edges, adaptive/reassessment/finalization outputs, control events, engagement awaiting-researcher state | All engine services and roles; campaign loop/scheduler; researcher controls; Execution Authority remains separate | Control-plane start, adaptive reassessment, finalization |

### 2.4 Adjacent roles explicitly not counted as sub-agents

The following are distinct architecture components/roles but are **not** separate LLM specialist sub-agents in the audited implementation; they are listed here so no named role in the architecture is omitted:

- **Generic "Discovery Agent" concept (v0.7 §10):** implemented through the RECON, HUNTING, HYPOTHESIS and deterministic discovery/hypothesis engines, not a separate spawnable persona. No independent discovery-agent registration exists or is claimed.
- **Review Panel roles (REPRODUCE, NOVELTY, CRITERION, IMPACT):** implemented as four deterministic stored-state checks in `review_panel.py`, executed as a gate before report readiness; they are not model-driven sub-agents. Runtime audit verified 40 panel reviews (4 roles × 10 findings).
- **Verification/Critic engines:** deterministic engines with contract roles in `SPECIALIST_ROSTER`; they are not independent autonomous agents and cannot bypass the Orchestrator/Evidence boundaries.
- **OpenCode host Shepherd/Sheep development agents:** environment harness definitions outside this Zetsu repository/product roster; the native Zetsu plugin exposes no subagent-spawn tool and these were not counted as Zetsu specialists.

### 2.5 Report Writing Agent (RWA01–RWA09)

| ID | Official name | Responsibility | Inputs | Outputs / deliverables | Depends on / collaborates with | Lifecycle position |
|---|---|---|---|---|---|
| `REPORT_WRITING_AGENT` | Report Writing Agent requirements | Produce complete researcher-reviewable report drafts from qualified findings, with evidence consistency, impact clarity, platform/profile adaptation and explicit limitations; never fabricate or auto-submit | Qualified finding context, Evidence, verification/critic/panel records, test plan/attempts, report profiles/library | Draft report body/revisions, readiness checks, readiness/failed-check explanations, profiles/validation, exportable formats | REPORTING contract, ReportWriter, ReportLibrary/Intelligence, Critic/Review Panel, researcher final submission authority | Report stage and researcher handoff; RWA09 detailed design remains deferred |

---

## 3. Detailed implementation status table

The requested classification is reported alongside explicit runtime verification. `PARTIALLY_IMPLEMENTED` means the local operational slice works but a defined part of the approved design remains unimplemented/bounded or explicitly deferred; it does not mean the code is absent.

| Agent ID | Implementation classification | Runtime verified | Operational status / why |
|---|---|---|---|
| `RECON_SURFACE` | PARTIALLY_IMPLEMENTED | YES | Assigned to every Feature, produces/consumes surface observations; deterministic local lens, no autonomous model reasoning |
| `APP_UNDERSTANDING` | PARTIALLY_IMPLEMENTED | YES | Produces model observations and unresolved context; no autonomous reasoning; non-actionable pseudo-proposal removed |
| `AUTH_SESSION` | PARTIALLY_IMPLEMENTED | YES | Auth-flow observations/unknowns consumed; no autonomous session exploration |
| `AUTHZ_IDOR` | PARTIALLY_IMPLEMENTED | YES | Produces contextual candidates; 3 actions applied → 4 `NEEDS_CONTEXT` hypotheses in audit; deterministic local |
| `API_SECURITY` | PARTIALLY_IMPLEMENTED | YES | API surface observations consumed; deeper protocol analysis by API/protocol engines |
| `BUSINESS_LOGIC` | PARTIALLY_IMPLEMENTED | YES | Workflow observations and invariant unknown archived; testing by Hypothesis/Execution engines |
| `FILE_HANDLING` | PARTIALLY_IMPLEMENTED | YES | File lifecycle observations consumed; class verification by deterministic verifiers |
| `INJECTION_CLIENT` | PARTIALLY_IMPLEMENTED | YES | Fixture observations and precise-scope unknown recorded; class-specific claims owned by Hypothesis Engine |
| `MISCONFIGURATION` | PARTIALLY_IMPLEMENTED | YES | Misconfiguration observations consumed; deterministic MIS verifiers own testing |
| `VERIFICATION_SUPPORT` | PARTIALLY_IMPLEMENTED | YES | Always-assigned advisory requirements; Verification Engine owns verification |
| `METHODOLOGY_RESEARCH` | PARTIALLY_IMPLEMENTED | YES | Local synthetic default plus approved generic public-web provider (`public-web-research-v1`) under DDR-03 sanitisation when enabled; engagement-specific external research remains blocked; need-triggered research/proposal/hypothesis path verified |
| `BLIND_SPOT_RESEARCH` | PARTIALLY_IMPLEMENTED | YES | Local synthetic coverage review; external blocked; findings now create `NEEDS_CONTEXT` candidates and reruns deduplicate |
| `CROSS_AGENT_SYNTHESIS` | PARTIALLY_IMPLEMENTED | YES | Deterministic advisory correlation persisted/consumed by campaign planner; now triggered event-driven during adaptive reassessment on significant events plus finalize/CLI/campaign, with correlation-fingerprint dedupe/replay safety |
| `INDEPENDENT_FEATURE_REVIEW` | PARTIALLY_IMPLEMENTED | YES | Separate deterministic reconstruction path remains authoritative; contract-validated structured advisory review (claims/unknowns/proposals/grounding/injection flags) is persisted in review context, unsafe output rejected; `independent_semantic_reasoning=False` for shipped local fixture; external model semantic reviewer gated |
| `RECON` | FULLY_IMPLEMENTED (local deterministic contract) | YES | Real task executed; assets/features produced; role boundary clean |
| `HUNTING` | FULLY_IMPLEMENTED (local deterministic contract) | YES | Owns `control_investigate` tasks and Feature Investigations; model flag/provider path verified |
| `HYPOTHESIS` | FULLY_IMPLEMENTED (local deterministic contract) | YES | Hypotheses/plans/quality generated and reviewed per Feature |
| `EXECUTION` | FULLY_IMPLEMENTED (local deterministic contract) | YES | Attempts/operations/Evidence produced through Execution Authority; method capabilities enforced |
| `VERIFICATION` | FULLY_IMPLEMENTED (local deterministic contract) | YES | Deterministic verification results and independent review provenance recorded |
| `CRITIC` | FULLY_IMPLEMENTED (local deterministic contract) | YES | Stored-state critic reviews and panel gates recorded; report readiness consumes objections |
| `LEARNING` | FULLY_IMPLEMENTED (local deterministic contract) | YES | Verified-finding learning and next-step recommendation path recorded |
| `REPORTING` | FULLY_IMPLEMENTED (local deterministic contract) | YES | READY draft reports only after gates; no auto-submission |
| `ORCHESTRATOR` | FULLY_IMPLEMENTED (bounded control plane) | YES | Task graph/dependencies/finalization/re-entry verified; dynamic parallel specialist creation remains D08 partial; execution authority corrected to false (control-plane flag true) |
| `REPORT_WRITING_AGENT` | PARTIALLY_IMPLEMENTED | YES | Deterministic writer/readiness/profile/library operational; governed RWA03 generic public reference research operational as advisory-only provenance (never Evidence); RWA09 detailed design deferred and engagement-specific external research disabled |

---

## 4. Design & architecture assessment

### 4.1 Consistent authority and trust boundaries

- The architecture already requires **agents propose; engines enforce** (GI03), **Orchestrator controls; Execution Engine executes**, **one Request Policy Gateway**, operation permits/approvals, encrypted Evidence, critic and role-separated Review Panel, and researcher submission authority.
- The audit confirmed all 10 RA17 role definitions and work-product payloads set `execution_authority=False` / `execution_authorized=False`; no specialist holds a sender, tool-execution path, or policy override.
- **Remediated inconsistency:** `SPECIALIST_ROSTER["ORCHESTRATOR"]` previously advertised `execution_authority=True`, and the dashboard displayed "holds execution authority". That contradicted the approved architecture. It is now `execution_authority=False` with explicit `control_plane=True`; the dashboard displays control-plane status.
- The approved models/assignments path (`AgentModelAssigner` + `ModelGateway`) reaches task selection for task-using contracts. The three advisory local research/synthesis services previously claimed `uses_model_provider=True` while never invoking a gateway; the dashboard offered model selectors that could not affect execution. They are now truthfully `uses_model_provider=False` (deterministic local services).

### 4.2 Responsibility definition and duplication

- **Two overlapping vocabularies were previously conflated:** RA17's approved 10 specialist roles and the 12 pipeline/research contracts. They are now explicitly separated in the Agent Control Centre and in `research_state(agents)`, with the 10-role RA17 roster shown alongside the pipeline/advisory contracts rather than hidden behind a "Twelve specialists" label.
- **HUNTING contract was dormant:** the actual Feature Investigation work was queued under the `HYPOTHESIS` task role, so the Agent Control Centre showed HUNTING DORMANT forever while "Hypothesis" owned investigation tasks. `control_investigate` now runs as `AgentRole.HUNTING`; the real dependency graph is `RECON → HUNTING → HYPOTHESIS → EXECUTION → VERIFICATION/CRITIC → …, → ORCHESTRATOR`.
- **Event-driven advisory roles were falsely aliased:** `METHODOLOGY_RESEARCH` and `BLIND_SPOT_RESEARCH` were mapped to the `LEARNING` task queue and `CROSS_AGENT_SYNTHESIS` to `ORCHESTRATOR`, so the dashboard reported 10/10/2 completed tasks for services that had not run (and never run task rows at all). They now project state/activity strictly from their real completion events and report `EVENT_DRIVEN` task role; a real methodology probe moves only `METHODOLOGY_RESEARCH` to IDLE after its event.
- **RA17 RECON_SURFACE was never selected:** its class vocabulary (`RECON/DISCOVERY/CRAWL`) did not intersect observed endpoint `function_class` values, so it was never assigned. It is now an always-on baseline assignment (like VERIFICATION_SUPPORT) and produced/consumed work products for all 10 Features in the audit.
- **RA17 work product collision lost proposals:** `create_adaptive_action` keys on `(engagement_id, action_type, reference_id)`. All specialist products for one Feature used the Feature id as `reference_id`, so a second specialist product (for example AUTHZ_IDOR when APP_UNDERSTANDING had already created the action) was attached to the first product's action and its proposals were dropped. Actions are now keyed per `product_id`; audit confirms unique action/product mappings and 4 AUTHZ candidates persisted instead of 3.
- **Non-actionable pseudo-proposals became blocked actions:** APP_UNDERSTANDING and INJECTION_CLIENT emitted `hypothesis_proposals` without `endpoint`, which `apply_follow_up_actions` could never convert and marked `BLOCKED`. APP_UNDERSTANDING now records its model-boundary uncertainty as unknowns; INJECTION_CLIENT records observed fixtures and precise-scope unknowns. Defensive consumption only creates a follow-up action for proposals with a concrete endpoint/proposal and otherwise records unresolved context. Audit shows 0 blocked specialist actions.
- **Report Writing Agent and RA17 specialist roles are not separate approval/execution roles:** they remain advisory outputs consumed by the Orchestrator and reporting gates; this preserves DDR-06 (no new permanent roster entries/authority).

### 4.3 Communication and output consumption

- RA17 roles are assigned per Feature from observed function classes; every product is consumed exactly once and linked to a `SPECIALIST_FOLLOW_UP` or `SPECIALIST_UNKNOWN` adaptive action where applicable. AUTHZ_IDOR proposals are converted into persisted `NEEDS_CONTEXT` candidates with provenance; APP_UNDERSTANDING/INJECTION_CLIENT/AUTH_SESSION/BUSINESS_LOGIC unknowns are retained as unresolved context rather than silently discarded.
- Methodology research is invoked by the Orchestrator's adaptive task only when concrete state signals produce a ResearchNeed; its findings produce `ResearchProposal` plus advisory hypotheses (without mutating Evidence). Re-entry also consumes prior methodology findings during the hypothesize stage.
- Blind-spot findings are stored, used by synthesis, and converted into advisory `NEEDS_CONTEXT` candidates without duplicating candidates on rerun. They remain separate from target Evidence.
- Cross-agent synthesis output is persisted and consumed by the campaign planner as `REVIEW_CHAIN` / `REVIEW_CONTRADICTION` advisory decisions; it never overwrites conclusions or votes on disagreements.
- HE04 review outcomes block qualification on `UNDERSTANDING_INVALID`, persist revisions/gaps, and create follow-up actions. The `IndependentReviewAgent` now records both the existing prose-provider provenance event and a contract-validated structured advisory review (grounded claims, unknowns, limitations, proposals, injection flags) persisted in `feature_review_contexts.independent_review_json`; unsafe/ungrounded/authority-bearing output is rejected without altering the deterministic outcome. The shipped structured provider is a local deterministic fixture, so it is not claimed as semantic model reasoning; this is an honest partial boundary, not hidden reasoning.

### 4.4 Remaining design flaws / unimplemented design portions

1. **HE04 semantic independence is partial:** independent reconstruction is a separate deterministic code path over the same Evidence basis. The structured advisory review is contract-validated, consumed and persisted, but the shipped provider is a deterministic local fixture and does not alter the deterministic checkpoint outcome. A genuinely independent model-driven adversarial review remains future work requiring external model-provider activation/governance (ADP-06/A12).
2. **Methodology/Blind-spot external research boundary:** the default test factory remains synthetic, while the reviewed `PublicWebResearchProvider` supplies generic sanitised public sources to the OpenCode Primary Agent and RA18/RA19 under DDR-03 controls (`external_research.py`; see the updated live safety review). Engagement-specific external research remains disabled; public sources are advisory provenance, never Evidence or auto-promoted methodology.
3. **Cross-agent synthesis trigger timing (updated):** synthesis now triggers during adaptive reassessment on significant discoveries/conflicts as well as at finalize/CLI/campaign, with correlation-fingerprint replay dedupe. It remains deterministic advisory correlation rather than model-backed synthesis and is consumed on subsequent planning/rounds.
4. **Dynamic agent lifecycle/parallelism is bounded:** task orchestration supports dependencies, bounded batches and durable controls, but the main product pipeline executes a deterministic per-Feature stage graph rather than dynamically spawning/merging/retiring autonomous specialist agents based on workload; D08 remains partially implemented.
5. **RA17 roles are deterministic lenses:** they do not call model providers and do not autonomously investigate beyond bounded observations/context proposals. This is consistent with current strict boundaries, but is not equivalent to fully autonomous LLM specialist agents.
6. **OpenCode Primary Agent does not spawn Zetsu subagents:** Zetsu specialists run inside the Zetsu runtime services/task graph, not as OpenCode child agents. The native plugin exposes governed Zetsu tools and now a read-only `research_state(agents)` view; it does not and should not create a second execution path. Host OpenCode Shepherd/Sheep agents are development-harness configuration outside the Zetsu product roster and were not treated as Zetsu specialists.
7. **Report Writing Agent detailed design deferred:** RWA09 remains deferred by researcher decision; current report path is deterministic drafting/readiness/profile/library support plus explicit governed RWA03 generic public reference research, not an autonomous authoring agent.

---

## 5. Runtime verification methodology and results

The controlled audit builds a fresh local engagement, approves a mock-only program, runs the real `MockOrchestrator.run_mock_engagement` pipeline, then inspects persisted tasks, events, work products, hypotheses, findings, reports, verification/critic/panel records, Evidence integrity and model telemetry. It also performs a second bounded runtime probe after seeding two consecutive `INCONCLUSIVE` attempts on an unresolved planned hypothesis to trigger a real `ResearchNeed` and methodology-research invocation.

Key verified results (exact machine-readable values are in `reports/specialist-agent-audit-results.json`):

- **Task roles:** `RECON=1`, `HUNTING=10`, `HYPOTHESIS=30`, `EXECUTION=20`, `VERIFICATION=20`, `CRITIC=10`, `LEARNING=10`, `REPORTING=10`, `ORCHESTRATOR=2`; every task terminal `COMPLETED`.
- **RA17 assignments:** 35 active assignments across all 10 roles (`RECON_SURFACE=10`, `VERIFICATION_SUPPORT=10`, `APP_UNDERSTANDING=3`, `AUTHZ_IDOR=3`, `API_SECURITY=2`, `INJECTION_CLIENT=2`, `MISCONFIGURATION=2`, `AUTH_SESSION=1`, `BUSINESS_LOGIC=1`, `FILE_HANDLING=1`); all 35 products produced and consumed; all carry valid Evidence sha256 references and `execution_authorized=False`.
- **Specialist consumption:** `SPECIALIST_FOLLOW_UP APPLIED=3` (AUTHZ_IDOR), `SPECIALIST_UNKNOWN PROPOSED=9`, zero `BLOCKED` specialist actions; unique follow-up action ids per product; 4 specialist-candidate `NEEDS_CONTEXT` hypotheses persisted.
- **Research/synthesis:** default pipeline runs blind-spot review (10 findings, 10 `NEEDS_CONTEXT` hypotheses) and event-driven cross-agent synthesis during adaptive reassessment plus a finalize snapshot (2 `CROSS_AGENT_SYNTHESIS_COMPLETED` events in the refreshed audit); replay dedupe prevents duplicate reports/events for identical correlation state. Finalize rerun does not duplicate blind-spot findings. Methodology need probe completes a `ResearchNeed`, records 1 finding and 1 proposal, creates 1 methodology hypothesis, and emits `METHODOLOGY_RESEARCH_COMPLETED` with event-driven snapshot transitioning to IDLE. No external access.
- **Review/verification:** every Feature Investigation gets a deterministic HE04 review checkpoint plus a persisted structured advisory review; 10/10 Feature Reviews, verification and critic review provenance events; findings are `VERIFIED` and gated by critic + four-role panel; all 10 reports are READY, draft-only, never SUBMITTED. Refreshed local model telemetry counts 40 invocations (`critic=10`, `hypothesis=20` including 10 HE04 structured advisory calls, `verification=10`), 0 failures/fallbacks/cost.
- **Evidence:** all **33/33** Evidence records passed verified encrypted read integrity checks; 21 governed execution operations and 158 persisted hypotheses (158 quality records; invariant holds).
- **Local provider:** `external_providers_enabled=False`, 40 local model invocations (`critic=10`, `hypothesis=20`, `verification=10`), zero failures/fallbacks/cost; deterministic contracts display `NO_MODEL_PROVIDER`, not a phantom model; reasoning-contract events distinguish `local_deterministic_fixture` and `reasoning_performed=false` from external reasoning.
- **OpenCode probe (`--with-opencode`):** a real isolated OpenCode 2.4.4 primary `zetsu` session bound to the controlled engagement and called the native plugin's `bind_session` and `research_state(agents)` tools (5 tool events; session agent `zetsu`; 70.974s), reporting 12 specialist contracts, 10 RA17 specialists including `RECON_SURFACE`, event-driven advisory roles, and no specialist execution authority. That probe run passed **25/25 checks/agents, 0 failures in 80.764s**. The only external service was the configured OpenCode host model; no external target was contacted. A later repeat after the host free-provider quota was exhausted received `provider.free-limit` (HTTP 429); the script records that as `EXTERNAL_PROVIDER_UNAVAILABLE` rather than a Zetsu failure. The committed deterministic result is **PASS — 24/24 agents, 0 failures** and needs no external provider.

---

## 6. Defects found and remediation performed

| ID | Defect / gap | Evidence | Remediation | Verification |
|---|---|---|---|---|
| SA-01 | Advisory research/synthesis contracts inherited LEARNING/ORCHESTRATOR task queues in Agent Control Centre projection | Static alias table + default pipeline showed 10/10/2 "completed" despite 0 methodology runs; audit probe | Replaced aliases with event-driven completion-event projection; updated activity timeline and tests | `tests/test_agent_ecosystem.py`; audit shows methodology DORMANT then IDLE after 1 real event; blind-spot/synthesis completed=1 |
| SA-02 | Task state transitions were not actually merged into agent activity timeline despite docstring claim | `agent_ecosystem.activity` filtered `system_events` by payload role, but task transitions live in `audit_events` without role | Map `AGENT_TASK_STATE_CHANGED` audit events by task_id/role and include them; event-driven completion events summarized | New timeline regression test passes |
| SA-03 | Multiple specialist products per Feature collided on one adaptive action reference (`feature_id`) | Audit showed AUTHZ product shared `follow_up_action_id` with APP_UNDERSTANDING product; proposals lost | Key specialist adaptive actions by `product_id`; compare actionable proposals in `apply_follow_up_actions` | New test in `tests/test_phase8_playbooks.py`; audit: unique product/action ids, 4 candidates persisted |
| SA-04 | APP_UNDERSTANDING and INJECTION_CLIENT emitted endpoint-less pseudo-proposals that always became `BLOCKED` adaptive actions | Default pipeline had 4 blocked `SPECIALIST_FOLLOW_UP` actions | Convert to explicit unknowns/observations; defensively only create follow-up actions for actionable proposals, otherwise record `SPECIALIST_UNKNOWN` | Audit zero blocked specialist actions; role tests pass |
| SA-05 | RECON_SURFACE specialist was never assigned because stage vocab did not intersect endpoint function classes | Default pipeline assignments had 0 RECON_SURFACE | Make RECON_SURFACE an always-on baseline assignment like VERIFICATION_SUPPORT | Audit 10 RECON_SURFACE products produced/consumed |
| SA-06 | HUNTING contract was dormant; actual investigation tasks ran under HYPOTHESIS | Default task role counts had HUNTING=0, HYPOTHESIS=40 | Assign `control_investigate` to `AgentRole.HUNTING`; dependencies still RECON→HUNTING→HYPOTHESIS | Audit HUNTING=10 tasks and correct delegation edges |
| SA-07 | ORCHESTRATOR contract claimed execution authority, contradicting control-plane/Execution Authority boundary | `test_phase5_providers` pinned true; dashboard displayed "holds execution authority" | Add `control_plane` contract field; set Orchestrator `execution_authority=False, control_plane=True`; dashboard label corrected | Updated provider test; audit assertion passes |
| SA-08 | Advisory deterministic services advertised model-provider capability with no model call path | Contract flags true, dashboard model selector offered, but services never invoke gateway | Set `uses_model_provider=False` for METHODOLOGY_RESEARCH/BLIND_SPOT_RESEARCH/CROSS_AGENT_SYNTHESIS | Provider test + audit snapshot flags |
| SA-09 | Methodology research outputs were not automatically integrated into hypotheses during need-triggered runtime | `adaptive_handler` recorded proposals only; `hypothesize_handler` had empty `research_hypotheses=[]` | Wire re-entry consumption of existing methodology findings and adaptive proposal→hypothesis creation; candidate scopes go `NEEDS_CONTEXT` when not precise | Audit second-run methodology probe: 1 finding/1 proposal/1 hypothesis; regression test updated |
| SA-10 | Blind-spot candidates were not automatically persisted; `propose_hypotheses` created imprecise READY_FOR_TESTING hypotheses without quality records; review duplicated findings on rerun | Finalize called `review` only; blindspot propose lacked lifecycle/quality; rerun duplicated findings | Finalize now invokes `propose_hypotheses`; candidates are `NEEDS_CONTEXT` with quality record; review deduplicates identical feature/opportunity findings | Audit 10 findings stable after rerun; 10 blind-spot hypotheses; quality count equals hypothesis count |
| SA-11 | Approved RA17 specialist roster and pipeline contracts were visually conflated; OpenCode Primary Agent had no read-only view of agent/specialist state | `/agents` showed 12 contracts only; plugin `research_state` lacked agents view | Add RA17 roster panel with assignment/work-product counts; add `research_state(kind="agents")` returning contracts/delegation/RA17/assignments/work-products/methodology/blind-spot/synthesis; document command/tool | `test_agent_pages.py`, `test_opencode_workflow.py`, real OpenCode probe |

### Deferred / not silently fixed (requires design or governance decision)

- Generic public-web methodology/blind-spot research is implemented and reviewed in `external_research.py` and `docs/architecture/live-capability-design-and-review.md`; engagement-specific external research still requires explicit DDR-03 activation/provider/privacy review.
- Adding a semantic independent feature-review model leg requires explicit model-provider execution/privacy approval; current deterministic path is fully documented and blocks unsafe conclusions rather than pretending semantic independence.
- Adding RA17 autonomous LLM reasoning/dynamic agent spawning/parallel lifecycle (D08 full) is an architectural expansion beyond the current deterministic bounded pipeline; must preserve central policy/Evidence controls and should be separately approved with explicit agent contract, tool authority, context-isolation and budget tests.
- RWA09 report-writing detailed design remains researcher-deferred.
- New permanent specialist roles are disallowed by DDR-06; any extension must remain a task annotation/lens unless a new governance decision changes the roster.

---

## 7. Prioritized remediation plan

### P0 — Completed in this audit

1. Corrected authority/control-plane and model-provider metadata; prevented false capability claims (SA-07, SA-08).
2. Fixed specialist action provenance collision and dropped proposals; eliminated blocked pseudo-proposals (SA-03, SA-04).
3. Restored real HUNTING and RECON_SURFACE runtime assignment paths (SA-05, SA-06).
4. Made advisory research/synthesis dashboard state event-derived rather than aliased; merged real task transition events (SA-01, SA-02).
5. Wired methodology/blind-spot outputs into persisted hypotheses and quality records; deduplicated blind-spot reruns (SA-09, SA-10).
6. Exposed read-only agent/specialist observability through the OpenCode Primary Agent `research_state(agents)` tool and clarified `/agents` UI (SA-11).

### P1 — Next controlled engineering work (requires explicit design decisions where noted)

1. **Engagement-specific external research activation:** generic sanitised public methodology/blind-spot research is implemented with source-quality/limitations, bounds, no target secrets and fail-closed public-HTTPS policy; engagement-specific external research remains disabled pending explicit DDR-03 activation review.
2. **HE04 semantic independent review leg:** add an approved model-backed adversarial review contract with separate context/Evidence reconstruction, preserving deterministic checkpoint outcome as the safety floor and recording reviewer disagreement without majority vote.
3. **Synthesis event triggers:** evaluate event-driven synthesis invocation on significant discoveries/conflicts/cross-feature Links within a round, keeping advisory-only behavior and bounded cost; add a replay/idempotency test.
4. **RA17 role depth:** define which of the 10 specialist lenses should receive model-assisted reasoning versus remain deterministic observation lenses; add role-specific input/output contracts and tests without creating new permanent roster entries (DDR-06).

### P2 — Scale/operational hardening

1. Add bounded parallel execution of independent feature-stage tasks in the main pipeline (D08) with explicit scheduler/resource ceilings, collision prevention, lease/cancellation tests, and deterministic ordering of Evidence/events.
2. Add operator metrics for per-specialist latency, proposals consumed/blocked, review-override rates and research-provider budget usage; keep local telemetry default and no external egress.
3. Expand practical qualification to more unfamiliar loopback applications per specialist lens and record coverage per RA17 role; preserve all current no-FP/no-FN/control checks.

---

## 8. Acceptance statement

Every designed specialist agent or approved agent-shaped role now has a named role contract, an explicit implementation classification, a documented authority boundary, and a verified runtime integration path or an explicit governance/dependency disposition. The 10 RA17 specialist roles are operational as bounded advisory lenses; the 9 pipeline/control contracts are operational in the deterministic local runtime; the 3 research/synthesis services are operational with local fixtures, event-driven synthesis triggers with replay dedupe, and governed generic public-web integration; HE04 now consumes and persists a contract-validated structured advisory review while preserving deterministic outcome authority, and Report Writing includes governed generic public reference research; remaining model-backed semantic reasoning, engagement-specific external research and RWA09 design are explicitly identified and not overstated. No unsafe authority was added, no planned agent was silently removed, and remaining gaps retain explicit researcher/governance decisions.

---

## 9. Final verification and release gate (post-remediation)

- Controlled specialist audit: `PYTHONPATH=src python3 scripts/run_specialist_agent_audit.py --output-json reports/specialist-agent-audit-results.json` → **PASS — 24/24 agents/contracts runtime verified, 0 failures**. The optional real OpenCode Primary Agent probe also passed **25/25** on its execution (including `bind_session` + `research_state(agents)` tool calls); a later repeat hit the host free-provider quota (`provider.free-limit`, HTTP 429), which the runner records as `EXTERNAL_PROVIDER_UNAVAILABLE` without masking a Zetsu defect.
- Focused regression suite across agent ecosystem/pages, provider readiness, OpenCode workflow/integration/stabilization, playbooks/feature review, full mock integration, autonomous lifecycle, campaign, operations, mock pipeline, lifecycle honesty, documentation, controls, role enforcement and reasoning wiring: **381 tests OK (skipped=1)** in 539.920s.
- `PYTHONPATH=src python3 scripts/verify_engines.py` → **18/18 checks pass**.
- `python3 scripts/architecture_registry.py --check` → **Registry OK** (355 entries; counts unchanged).
- `./scripts/release_check.sh --with-soak` → **release check: OK** on the final tree:
  - full suite **2781 tests OK (skipped=1)** in **1172.028s** (318 jobs, 4 workers);
  - architecture registry OK;
  - live transport enabled with activation-token gate still required;
  - two-cycle mock soak OK with growth checks evaluated.
- One earlier full-gate attempt hit a transient `sqlite3.OperationalError: database is locked` in the multiprocess task-stress job; the failing test passed immediately standalone (`1 test ... OK in 1.107s`) and the complete final gate above passed with zero failures/errors.

**Final state:** all tested changes are committed on `main`; no external target was tested; scope/ROE, authority, approvals, Evidence, Critic/Panel, researcher submission authority and governance boundaries remain intact.

---

## 10. Final-completion mission addendum (2026-12-19)

Post-remediation re-verification for the final completion mission (`mission/final-completion`, baseline `276d36e`) confirmed and extended the audit conclusions:

- **HE04:** added `IndependentReviewAgent.structured_review` over the structured reasoning contract; `FeatureReviewer` persists the consumed advisory result in `feature_review_contexts.independent_review_json` (schema + migration) and records `INDEPENDENT_STRUCTURED_REVIEW_COMPLETED` / `REJECTED`; unsafe or invented-Evidence output cannot alter the deterministic checkpoint outcome. New tests: `test_structured_independent_review_is_contract_validated_and_advisory`, `test_unsafe_structured_review_is_rejected_without_changing_outcome`.
- **RA20:** synthesis now runs on significant adaptive reassessment events in addition to finalize/CLI, with canonical correlation-fingerprint dedupe and explicit `force`; replay of identical state returns the existing report without duplicate event/report, still advisory-only.
- **RWA03 / Report Writing:** governed generic public reference research is wired through `ReportIntelligence.research_public` and `ReportWriter.draft(..., reference_research=True)` plus `report_manage`; references are untrusted presentation provenance with source/trust/quality metadata, never Evidence, and failures produce no invented facts.
- **Refresh results:** controlled `run_specialist_agent_audit.py` → **PASS — 24/24, 0 failures** (`reports/specialist-agent-audit-results.json`; 40 local invocations: critic 10, hypothesis 20, verification 10; 0 failures/fallbacks/cost; 2 synthesis events: adaptive + finalize); OpenCode plugin qualification → **57/57 PASS**; full release/qualification results are recorded in `docs/architecture/final-completion-verification.md`.
