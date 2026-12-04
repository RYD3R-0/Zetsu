# Architecture traceability

Statuses are evidence-based: a design note or class name alone is not
implementation. `TESTED` means the listed behavior has an automated test.

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| D01, STF01 | Web Bug Bounty focus; one active engagement | v0.7 §§2, 6, 8; v0.8 §48 | `src/research_core/domain.py`, `store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | Store activation is serialized; policy denies inconsistent multiple-active state; direct DB mutation remains outside this enforcement |
| EA03, EA04, RA09–RA10 | Explicit scope and researcher-reviewed policy activation | v0.7 §§EA03–EA04, RA09–RA10 | `domain.py`, `store.py` | PARTIALLY_IMPLEMENTED | Known ambiguous URL cases now reject (`test_ambiguous_urls_fail_closed`); exact-origin only; no transport differential test or immutable policy snapshot (SR-14) |
| EA05, EE01–EE03, EE10, GI02–GI03 | Mandatory, fail-closed request enforcement | v0.7 §EA05; v0.8 §§37, 50 | `policy.py`, `execution.py` | PARTIALLY_IMPLEMENTED | CLI path uses app-level mock gate; runtime can be called/injected directly (SR-01); dispatch race (SR-02); caller-asserted read-only classification (SR-13); no network sandbox |
| RA13–RA16, EE11–EE12 | Approval and operational controls | v0.7 §§RA13–RA16; v0.8 §37 | `store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | State changes held safely; no approval entity/workflow (SR-11); basic kill switch does not cancel in-flight work (SR-12) |
| EA01–EA02, EA07, GI05 | Raw evidence, integrity, provenance, sensitive-data safety | v0.7 §§12, 32, EA02; v0.8 §50 | `store.py`, `execution.py`, `cli.py` | PARTIALLY_IMPLEMENTED | API rejects invalid/path-traversing Evidence IDs, symlinked dirs, cross-Engagement links; POSIX modes and ordinary URL metadata are minimized; Raw Evidence encryption/access controls and tamper-proof storage remain |
| DA01, DA05, DA06 | Structured records, audit history, engagement isolation | v0.8 §43 | `store.py` | PARTIALLY_IMPLEMENTED | Store API checks Evidence/operation Engagement ownership; no composite DB constraint, broader registry/search, or local-DB-writer protection |
| EE01–EE06, EE10, EE13–EE15 | Central execution, structured intent, result separation, evidence | v0.8 §37 | `execution.py`, `domain.py`, `store.py` | PARTIALLY_IMPLEMENTED | Append-only PREPARED/STARTED/final operation history and operation-ID policy audit link are tested; only mock runtime; policy-to-dispatch race (SR-02), no browser/tools/retries |
| RR01–RR06, STF02 | Persistence, lifecycle pause/resume, recovery, researcher waiting | v0.8 §§44, 48 | `store.py`, `policy.py` | PARTIALLY_IMPLEMENTED | Operation write-ahead state persists; checkpoint/recovery/idempotency and in-flight cancellation remain absent |
| GI01, GI04, GI06–GI12 | Evidence-first, state separation, verification, isolation, traceability | v0.8 §50 | Domain/store/policy modules | PARTIALLY_IMPLEMENTED | Verification, learning, reportability, and orchestration deferred |
| UI01–UI06 | Researcher visibility, approval center, command intake and continuity | v0.8 §46 | `src/research_core/cli.py`, `store.py` | PARTIALLY_IMPLEMENTED | CLI exposes Engagement controls and minimized operation/audit-event history; no dashboard, approval UI, notifications, or authentication |
| All other approved IDs | Recon, Hunting, Hypotheses, Verification, Critic, Learning, Reporting | v0.7 §§14–36; v0.8 §§38–49 | None yet | NOT_STARTED | See implementation status and open design register |

## Initial security tests

The current test suite covers the original foundation behaviors plus adversarial
cases for concurrent activation/resume, persisted multiple-active states, URL
canonicalization ambiguities, Evidence path traversal/symlinks, and
cross-Engagement Evidence linkage. The latest result is recorded in
`docs/implementation-status.md`.

Passing these tests does not establish that a future live gateway is
bypass-resistant. No external runtime is included.

## Security review overlay

See [`../security/implementation-security-review.md`](../security/implementation-security-review.md)
for the code-level review, local-only reproduction cases, findings, and
recommended fixes. The review did not change application code.
See [`execution-authority-proposal-review.md`](execution-authority-proposal-review.md)
for the separate EA03/EA05/EE01–EE13 proposal review. The Execution Authority/
Egress Broker direction remains proposed and unapproved.

| Review ID | Requirement area | Finding IDs | Review disposition |
|---|---|---|---|
| SR-T01 | Scope and policy evaluation | SR-03 (known cases hardened), SR-06 (Store API hardened), SR-13, SR-14 | Partial; unsafe to treat current `ALLOW` as live authorization |
| SR-T02 | Gateway and execution authority | SR-01, SR-02, SR-04 | Write-ahead operation states mitigate SR-04; isolated Authority/Egress design is proposed but not approved or implemented; SR-01/SR-02 block external-effect runtimes |
| SR-T03 | Approval and stop controls | SR-11, SR-12 | Approval remains fail-closed; cancellation design remains open |
| SR-T04 | Evidence integrity and confidentiality | SR-05/SR-07 (Store API hardened), SR-08 (metadata redacted), SR-09 (POSIX paths hardened), SR-10 | Partial; Raw Evidence access/encryption, DB-level ownership, non-POSIX path semantics, and tamper-evidence gaps |
| SR-T05 | Validation claims | All | Initial review: 18 tests; foundation-hardening: 39 tests passed. Only behaviors in the current test suite are established. |

## Full mock-only implementation overlay

This section reflects the subsequent full mock-only implementation. It does not
upgrade the security assumptions in the review above; application-level
controls are not an OS boundary.

| Decision IDs | Status | Implementation evidence | Tests / limitations |
|---|---|---|---|
| EA04, RA09 — Program onboarding | PARTIALLY_IMPLEMENTED | `src/research_core/research_store.py` (`create_program`, `approve_program`); schema in `research_schema.py` | `test_program_onboarding_and_recon_build_asset_and_application_map`; no external program-page parser |
| RA01–RA08, RE01–RE14, RW01–RW59 — Recon, assets, application map, coverage | PARTIALLY_IMPLEMENTED | `src/research_core/recon.py`, `mock_targets.py`, `research_store.py` asset/application/feature/recon-run methods | Recon tests; deterministic fixtures only, no live crawling/traffic capture |
| RA05 — Asset prioritization | PARTIALLY_IMPLEMENTED | `prioritization.py`, CLI `assets rank` | `test_asset_prioritization_is_explainable_and_scope_aware`; heuristic score, not calibrated/learned |
| HE01–HE05, SHE01–SHE09 — Hunting, Feature Investigations, hypotheses, test plans | PARTIALLY_IMPLEMENTED | `src/research_core/hunting.py`, `feature_review.py`, `research_store.py` investigation/hypothesis/version/test-plan methods | `test_hypothesis_and_test_plan_are_persisted_and_versioned`, `test_feature_review_and_composite_hypotheses`, `test_disproven_hypothesis_reopens_only_with_new_evidence`; reviewer is deterministic, not an independent model Agent |
| RE06 — Recon depth profiles | PARTIALLY_IMPLEMENTED | `recon.py` Quick/Standard/Deep behavior | `test_quick_recon_limits_feature_coverage`; Standard/Deep currently differ less in fixture coverage |
| SHE08 — Composite hypotheses/Test Plans | PARTIALLY_IMPLEMENTED | `hunting.py` `generate_composite_hypotheses`, multi-evidence Test Plan construction | Composite feature-review test; no full cross-feature execution workflow |
| ROI03 — Triage response analysis | PARTIALLY_IMPLEMENTED | `learning.py` deterministic triager-message categories | Report outcome test; no local NLP/model categorization |
| EE01–EE15 — Execution, capabilities, approvals, scheduling, limits, recovery | PARTIALLY_IMPLEMENTED | `src/research_core/execution.py`, `authority.py`, `scheduler.py`, `recovery.py`, `research_store.py` approval methods | Existing execution tests + `test_state_changing_operation_requires_approved_consumed_approval`, `test_stale_capability_stop_generation_blocks_dispatch`, scheduler/recovery tests; in-process only, no OS isolation |
| EE09 — Account/session contexts | PARTIALLY_IMPLEMENTED | `research_schema.py` account_sessions; `research_store.py` create/get/list methods; `policy.py` session validation; orchestrator session use | `test_account_session_must_belong_to_engagement_and_be_authenticated`; no credential vault or browser-context isolation |
| EE03 — Agent capability profiles | PARTIALLY_IMPLEMENTED | `capabilities.py` role→method profiles; `policy.py` role capability check; `domain.py` `agent_role` | `test_agent_role_capabilities_constrain_methods`; no runtime Agent exists |
| EA03/EA10 — Immutable policy snapshots | PARTIALLY_IMPLEMENTED | `policy_snapshots` table; `store.py` snapshot creation/read; `policy.py` snapshot-bound decisions; `authority.py` snapshot-bound capabilities | `test_policy_snapshot_insulates_active_scope_from_later_rule_edits`; no external ROE parser/snapshot review UI |
| EE11 — Approval identity/consumption | PARTIALLY_IMPLEMENTED | `research_store.py` `decide_approval` with approver; CLI `--approver`; one-use consume | `test_approval_records_approver_and_rejects_empty_identity`, approval-flow test; no authenticated identity provider |
| EE12 — Execution limits | PARTIALLY_IMPLEMENTED | `scheduler.py` total-queue and per-origin limits; kill-switch/Engagement stop checks | `test_scheduler_enforces_queue_limit_and_stop_conditions`, `test_scheduler_per_origin_limit_stops_remaining_operations`; no time-window/rate counters or concurrency |
| RR02 — Checkpoints | PARTIALLY_IMPLEMENTED | `checkpoints` table; `checkpoint.py` create/inspect; no replay | `test_checkpoint_records_state_without_replay`; restore/replay remains blocked |
| DA03 — Relationship graph | PARTIALLY_IMPLEMENTED | `research_schema.py` entity_relationships; `research_store.py` add/get/list; Recon asset→application and application→feature links | Relationship/search test; no graph query language/full traversal UI |
| DA04 — Search and retrieval | PARTIALLY_IMPLEMENTED | `research_store.py` `search_research` (basic SQL text search over features/hypotheses/findings/leads/knowledge) | Relationship/search test; no semantic retrieval or ranking |
| EA02 — Evidence access audit | PARTIALLY_IMPLEMENTED | `research_schema.py` evidence_access_events; `store.py` `read_verified` audit; list access records | Relationship/search test; no protected secret viewer or key management |
| EA07 — Sensitive-data observation | PARTIALLY_IMPLEMENTED | `sensitive_data.py` pattern analysis over captured Evidence; redacted Leads | Sensitive-data test; no flow/correlation engine |
| SHE03/RA26 — Adaptive investigation advisor | PARTIALLY_IMPLEMENTED | `investigation_loop.py` deterministic next-action recommendations | Advisor test; no autonomous model loop |
| RWA08/EL05 — Report readiness | PARTIALLY_IMPLEMENTED | `reporting.py` readiness checklist and draft gating | Readiness/pipeline tests; no authenticated submission |
| OR06/RW50 — Coverage reporting | PARTIALLY_IMPLEMENTED | `coverage.py` dimensional counts/gaps; CLI `coverage` | Coverage test; no calibrated readiness thresholds |
| LS03 — Context-aware retrieval | PARTIALLY_IMPLEMENTED | `learning.py` `retrieve`; Engagement isolation + global patterns | Knowledge-isolation test; no semantic retrieval |
| LS04/LS05 — Knowledge versioning/rollback/contradictions | PARTIALLY_IMPLEMENTED | `research_store.py` knowledge_versions/contradictions; `learning.py` update/rollback/record_contradiction | Knowledge versioning/contradiction test; no review UI/automatic resolution |
| ROI04 — Recurring outcome patterns | PARTIALLY_IMPLEMENTED | `learning.py` `analyze_patterns` deterministic category counts | Pattern-analysis test; no statistical/model inference |
| OR03 — Task dependencies/queues | PARTIALLY_IMPLEMENTED | `task_dependencies` table; `research_store.py` ready/complete/block; `agents.py` dependency queue | Task dependency test; no concurrent scheduler |
| UI01/UI06 — Researcher visibility | PARTIALLY_IMPLEMENTED | `dashboard.py` static HTML export; CLI dashboard/search/coverage | Dashboard export test; no server/auth |
| VE01–VE06, CE01–CE04 — Verification and Critic | PARTIALLY_IMPLEMENTED | `verification.py` includes deterministic verification and chain verification; critic methods in `research_store.py` | Full-pipeline and chain-verification tests; deterministic caller-provided criteria, no independent model review |
| OR01–OR07 — Main Orchestrator | PARTIALLY_IMPLEMENTED | `src/research_core/orchestrator.py` | Full-pipeline test; serial mock workflow, limited dependency/event coordination |
| LS01–LS06, ROI01–ROI07 — Learning and report outcomes | PARTIALLY_IMPLEMENTED | `src/research_core/learning.py`, knowledge/outcome methods | `test_report_outcome_intelligence_records_lessons_learned`; no semantic retrieval/rollback UI |
| RWA01–RWA08 — Initial report writing | PARTIALLY_IMPLEMENTED | `src/research_core/reporting.py`, report methods | Full-pipeline draft generation; public reference research/library deferred by design |
| DA01–DA06 — Unified data and audit | PARTIALLY_IMPLEMENTED | `research_schema.py`, `research_store.py`, `store.py` | Persistence for all core entities; basic FK ownership; no full relationship graph/search |
| AM01–AM05 — Agent/model management | PARTIALLY_IMPLEMENTED | `src/research_core/agents.py`, agent-task table/methods | Model selection/task isolation test; no real model calls or Agent execution |
| UI01–UI06 — Researcher dashboard/command interface | PARTIALLY_IMPLEMENTED | `src/research_core/dashboard.py`, CLI commands | Dashboard test; local service/CLI only, no browser UI/auth |
| RR01–RR06 — Reliability/recovery | PARTIALLY_IMPLEMENTED | `recovery.py`, operation event log, `research_store.py` | Recovery test; no checkpoint replay/full crash recovery |
| All live HTTP/Browser/tool execution | BLOCKED | Mock runtimes only | No live tests; future OS-isolation review required |

## Evidence-to-claim and methodology traceability correction

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| RA18 | Methodology Research Agent | v0.7 §v0.3 RA18 | `methodology_research.py`, `research_agents.py` | PARTIALLY_IMPLEMENTED | `test_methodology_research_is_contextual_source_attributed_and_advisory`; contextual findings are source-attributed and advisory; only a local synthetic provider is enabled, so actual Internet research remains blocked by the Mock-Only boundary |
| RA19 | Overlooked-Opportunity / Blind-Spot Research Agent | v0.7 §v0.3 RA19 | `research_agents.py` (`BlindSpotResearchAgent`) | PARTIALLY_IMPLEMENTED | `test_methodology_and_blind_spot_agents_record_provenance`; local deterministic review, no external public discussion research |
| RA20 | Agent Independence and Cross-Agent Synthesis | v0.7 §v0.3 RA20 | Hypothesis/evolution services, local review adapters | PARTIALLY_IMPLEMENTED | Agent contexts are task-isolated; no full cross-agent synthesis/correlation service |
| SHE05–SHE07 | Separate lifecycle/conclusion, baseline-first test strategy, evidence-based evolution | v0.7 §35.7–35.9 | `claim_integrity.py`, `hunting.py`, `research_store.py` | PARTIALLY_IMPLEMENTED | `test_hypothesis_conclusion_integrity_scenarios`; structured scopes and claim-relevant Evidence are enforced, but independent review is deterministic/local and negative adequacy conditions are limited to implemented vulnerability fixtures |
| RWA03–RWA04 | Public report reference research and report intelligence library | v0.8 §49 | `report_library.py`, `reporting.py` | PARTIALLY_IMPLEMENTED | Local supplied references only; no public report research or external source-quality acquisition |

## Class-specific claim, verification, and synthesis traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| RA19 | Blind-Spot / Overlooked-Opportunity Research | v0.7 §v0.3 RA19 | `research_synthesis.py` (`BlindSpotResearchService`), `research_agents.py` | PARTIALLY_IMPLEMENTED | `test_blind_spot_and_cross_agent_synthesis_are_advisory`; contextual local synthetic opportunities, no external community research |
| RA20 | Cross-Agent Synthesis and Correlation | v0.7 §v0.3 RA20 | `research_synthesis.py` (`CrossAgentSynthesisService`) | PARTIALLY_IMPLEMENTED | `test_blind_spot_and_cross_agent_synthesis_are_advisory`; advisory correlation of contradictions/duplicates/lineage/missing tests, no majority resolution or lifecycle mutation |
| SHE05–SHE07 | Lifecycle/conclusion separation, baseline-first strategy, evidence-based evolution | v0.7 §35.7–35.9 | `claim_integrity.py`, `hunting.py` | PARTIALLY_IMPLEMENTED | `test_hypothesis_conclusion_integrity_scenarios`, `test_class_specific_claim_builders_and_evidence_conditions`; deterministic class-specific conditions only |
| VE01/VE06 | Independent verification and outcome classification | v0.8 §38 | `verification.py`, `claim_integrity.py` | PARTIALLY_IMPLEMENTED | `test_hypothesis_conclusion_integrity_scenarios`; deterministic local guarantee, no genuine independent reasoning |
| RR/Research freshness | Stale Evidence handling | v0.8 §44 and SHE06 | `store.py`, `claim_integrity.py` | PARTIALLY_IMPLEMENTED | `test_engagement_evidence_freshness_policy_controls_conclusion`; per-Engagement days and audit event, no retention automation |

## Class-executable hunting traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| EE02/EE04/EE06/EE13 | Specialized runtimes, plan/attempt/operation separation, baseline-first, Evidence capture | v0.8 §37 | `execution.py` class runtimes; `orchestrator.py` claim probe | PARTIALLY_IMPLEMENTED | `test_orchestrator_uses_class_specific_runtimes_end_to_end`; GET/read-only mock simulations, no live state changes |
| SHE06 | Class-specific Test Strategy Planning | v0.7 §35.8 | `hunting.py` plan templates, `test_plans.coverage_json` | PARTIALLY_IMPLEMENTED | `test_class_specific_test_plans_bind_claim_dimensions`; deterministic mock plans only |
| SHE07 | Evidence-based decomposition/lineage | v0.7 §35.9 | `HypothesisEngine.decompose_compound_hypothesis` | PARTIALLY_IMPLEMENTED | `test_compound_hypothesis_decomposition_preserves_parent_and_child_scope`; aggregate parent conclusion policy remains open |
| RA18 | Contextual methodology research | v0.7 RA18 | `methodology_research.py`, Orchestrator triggers | PARTIALLY_IMPLEMENTED | `test_orchestrator_uses_class_specific_runtimes_end_to_end`; local synthetic provider, external research disabled |
| RA19/RA20 | Blind-spot and cross-agent synthesis | v0.7 RA19–RA20 | `research_synthesis.py` | PARTIALLY_IMPLEMENTED | `test_blind_spot_and_cross_agent_synthesis_are_advisory`; contextual local fixtures, advisory only |

## Phase 0 taxonomy, coverage, and Playbook traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| RA17/RA18/RA20 | Taxonomy, research needs, Playbook guidance | v0.7 RA17–RA20 | `taxonomy.py`, `playbooks.py`, `research_workflow.py` | PARTIALLY_IMPLEMENTED | `tests/test_phase0.py`; local synthetic knowledge only, external research disabled |
| HE/SHE | Structured hypothesis/testing knowledge | v0.7 §§34–35 | `playbooks.py` claim/applicability fields | PARTIALLY_IMPLEMENTED | Playbooks are advisory, not Evidence or execution authority |
| DA/OR/UI | Shared data/registry/control-center integration | v0.8 §§40,43,46 | taxonomy/coverage/playbook/research services, dashboard | PARTIALLY_IMPLEMENTED | `test_control_center_exposes_phase0_human_workflows`; initial candidates remain DRAFT |
| GI07/GI09 | No blind learning; traceable decisions | v0.8 §50 | immutable versions, review records, content hashes | PARTIALLY_IMPLEMENTED | `test_playbook_integrity_lifecycle_and_trusted_selection`; hashes are integrity, not truth |

## Phase 0.1 knowledge-to-testing traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| RA17/RA18/RA20, HE/SHE | Approved Playbook guidance in Test Plans | v0.7 §§34–35; v0.8 OR/DA | `playbooks.py`, `hunting.py`, `orchestrator.py` | PARTIALLY_IMPLEMENTED | `test_approved_guidance_and_verified_coverage_are_traceable`; guidance is advisory only and does not execute |
| GI07/GI09/GI11 | Traceable, non-blind coverage transitions | v0.8 §50–51 | `coverage.py`, `coverage_evidence.py` | PARTIALLY_IMPLEMENTED | `test_approved_guidance_and_verified_coverage_are_traceable`; aggregate completion scoring deferred |
| OR05/OR06 | Concrete, bounded research escalation | v0.8 OR/§52 | `research_workflow.py` | PARTIALLY_IMPLEMENTED | `test_conflicting_conclusions_require_overlapping_claim_scopes`, `test_research_proposal_source_and_status_guards`; external research disabled |
| DA06/GI08 | Engagement isolation for overlays/Evidence links | v0.8 DA/GI | `playbooks.py`, `coverage.py`, `dashboard.py` | PARTIALLY_IMPLEMENTED | `test_overlays_are_engagement_isolated_and_global_immutable`, `test_approved_guidance_and_verified_coverage_are_traceable` |
| EE11/EE12 | No execution authority from knowledge artifacts | v0.8 EE/§52 | `hunting.py`, `playbooks.py` | IMPLEMENTED (Mock-Only) | `test_test_plan_rejects_untrusted_playbook_guidance`; live state-changing execution remains blocked |

## Phase 1 stateful workflow and file-lifecycle traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| HE01–HE05, SHE01–SHE09 | Structured hypotheses, attempts, stateful claim scope | v0.7 HE/SHE | `claim_integrity.py`, `hunting.py`, `test_stateful_phase1.py` | PARTIALLY_IMPLEMENTED | Stateful BL/SRF claims and Test Plan fields tested; deterministic rules, no semantic agent reasoning |
| EE01–EE15 | Centralized execution, policy, approval, capability, idempotency | v0.7 EE; v0.8 EE | `execution.py`, `stateful_mock.py` | PARTIALLY_IMPLEMENTED | State-changing workflow/file operations require approval and preserve Evidence; live execution remains blocked |
| VE01–VE06, CE01–CE04 | Claim-aligned verification and adversarial review | v0.7 VE/CE | `claim_integrity.py`, `verification.py` | PARTIALLY_IMPLEMENTED | Positive/negative stateful conclusions, wrong-scope and foreign-Evidence rejection tested; deterministic verifier only |
| OR01–OR07 | Orchestrator authority and adaptive handling | v0.7 OR; v0.8 OR | `orchestrator.py` | PARTIALLY_IMPLEMENTED | Automatic state-changing claims remain INCONCLUSIVE without researcher approval; no self-approval |
| GI01–GI12 | Coverage and state provenance | v0.8 GI | `coverage.py`, `coverage_evidence.py` | PARTIALLY_IMPLEMENTED | Exact `BL-06`/`SRF-04`/`SRF-05` updates, sibling isolation, unsupported subclass rejection; aggregate scoring deferred |
| DA01–DA06, UI01–UI06 | Dashboard/UI state exposure and isolation | v0.8 DA/UI | `dashboard.py`, `web_ui.py`, `cli.py` | PARTIALLY_IMPLEMENTED | Workflow/file/processing state exposed without raw content; local static UI only |
| RR01–RR06 | Recovery/idempotency/invariants | v0.8 RR | `execution.py`, `stateful_mock.py` | PARTIALLY_IMPLEMENTED | Deterministic stale-version/idempotency/failure-retry tests; no real concurrency or live race coverage |
| AM01–AM05 | Application/feature model integration | v0.8 AM | `mock_targets.py`, `recon.py`, `hunting.py` | PARTIALLY_IMPLEMENTED | Stateful fixtures integrate with existing checkout/file features; no live discovery |

## Phase 2 authentication, REST, GraphQL, and sensitive-data traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| RA17, RW31, EE09 | Authentication and session investigation without bypass | v0.7 RA17/RW31; v0.8 EE09 | `auth_mock.py`, `rest_graphql_mock.py` | PARTIALLY_IMPLEMENTED | Login, reset, MFA, session lifecycle tested; no live IdP or real credential handling |
| EA07, RA31 | Context-aware sensitive-data exposure/flow analysis | v0.7 §32/RA31 | `sensitive_data.py`, `sensitive_data_observations` | PARTIALLY_IMPLEMENTED | Hash-only observations and object-owner exposure tested; no external destination or live replay |
| AZ-01/AZ-02 | REST object/function authorization | v0.7 HE/SHE; v0.8 GI | `rest_graphql_mock.py`, `claim_integrity.py` | PARTIALLY_IMPLEMENTED | BOLA/BFLA claims and exact coverage tested; deterministic fixture only |
| AZ-01/AZ-02/AZ-05 | GraphQL resolver authorization | v0.7 RA17; v0.8 GI | `rest_graphql_mock.py`, `claim_integrity.py` | PARTIALLY_IMPLEMENTED | Object/function/property claims and depth limits tested; no real GraphQL parser |
| AUTH-01/AUTH-03/AUTH-04/AUTH-05 | Authentication subclass coverage | v0.7 HE/SHE; v0.8 GI | `auth_mock.py`, `claim_integrity.py`, `coverage.py` | PARTIALLY_IMPLEMENTED | Enumeration, reset reuse, MFA bypass, and session invalidation claims update exact subclasses |
| EE01–EE15 | Policy, approval, broker, and Evidence authority | v0.7 EE; v0.8 EE09 | `policy.py`, `execution.py`, `broker_*` | PARTIALLY_IMPLEMENTED | GraphQL read-only protocol gated; state-changing auth/API operations remain approval-gated |
| OR01–OR07 | Orchestrator generation/execution of new read-only claims | v0.7 OR; v0.8 OR | `orchestrator.py`, `hunting.py` | PARTIALLY_IMPLEMENTED | REST and GraphQL claims generated/executed; auth state-changing claims are not auto-executed |
| UI01–UI06, DA06 | Researcher visibility and isolation | v0.8 UI/DA | `dashboard.py`, `web_ui.py`, `cli.py` | PARTIALLY_IMPLEMENTED | Auth/session/REST/GraphQL/sensitive-data views tested; local static interface only |

## Phase 3 adaptive portfolio and Recon-handoff traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| D02, D07, D09 | Adaptive, non-linear investigation autonomy | v0.7/v0.8 D02/D07/D09 | `campaign.py`, `adaptive.py`, `orchestrator.py` | PARTIALLY_IMPLEMENTED | `tests/test_phase3_campaign.py`; deterministic bounded rounds, not unrestricted autonomy |
| OR01–OR07 | Portfolio prioritization, conflict/progress coordination | v0.7 OR; v0.8 OR | `campaign.py`, `orchestrator.py` | PARTIALLY_IMPLEMENTED | Coverage/learning scoring, budgets, persisted decisions, run-only scheduling |
| RW54, RE12–RE14 | Structured Recon-to-Hunting handoff | v0.7 Recon; v0.8 RE | `handoff.py`, `orchestrator.py` | PARTIALLY_IMPLEMENTED | Assets/features/templates/auth/coverage/unknowns/recommendations tested; local records only |
| HE02, HE03, RA25–RA27 | Investigation memory, revisit, and closure | v0.7 HE/RA | `campaign.py`, `adaptive.py`, `research_store.py` | PARTIALLY_IMPLEMENTED | Review decisions, chain/contradiction retention, no automatic conclusion changes |
| LS01–LS06, ROI01–ROI07 | Learning-aware prioritization and outcome memory | v0.7 LS/ROI | `campaign.py`, `learning.py` | PARTIALLY_IMPLEMENTED | Learning boosts planner scores; no external model or public report ingestion |
| RA32 | Vulnerability/Lead chaining | v0.7 RA32 | `research_synthesis.py`, `campaign.py` | PARTIALLY_IMPLEMENTED | Advisory chain review retained; no aggregate chain conclusion |
| GI07, GI09, GI11 | Traceable, non-blind deep investigation | v0.8 GI | `campaign.py`, `handoff.py`, events | PARTIALLY_IMPLEMENTED | Persisted campaign decisions/events; quality/reportability still empirical |

## Phase 5 stabilization and Mock-Exit traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| EA03, EA05, EE01, EE10–EE11, GI02–GI03 | GraphQL/API authority classification | v0.7 EA; v0.8 EE | `graphql_protocol.py`, `policy.py`, `rest_graphql_mock.py`, `claim_integrity.py`, `broker_process.py` | PARTIALLY_IMPLEMENTED | Mutation-as-query closed; 12 adversarial tests; mock schema subset only |
| D02, D07, D09, OR01–OR07, RR01–RR06 | Durable bounded autonomy and recovery | v0.7 D/OR; v0.8 RR | `campaign_loop.py`, `campaign.py`, `checkpoint.py` | PARTIALLY_IMPLEMENTED | Multi-round loop, budgets, stop conditions, resume, in-flight reconciliation; no cross-process scheduler or mid-effect cancellation |
| RW54–RW55, RE12–RE14, HE02 | Recon Handoff as the planner contract | v0.7 Recon; v0.8 RE | `campaign.py`, `handoff.py` | PARTIALLY_IMPLEMENTED | Persisted handoff consumed, stale/missing/invalid detection, provenance and Lead Evidence checks; confidence calibration open |
| RA11–RA12, RA15 | Researcher identity, mailbox, controlled account lifecycle | v0.7 §§2, RA11–RA15 | `mailbox.py`, `test_accounts.py` | PARTIALLY_IMPLEMENTED | Synthetic mailbox and full local lifecycle; real IMAP/provider disabled |
| RA21, D06, EE02, RE07–RE10 | Production adapter boundary and disabled integrations | v0.7 D06/RA21; v0.8 EE02 | `adapters.py`, `tool_catalog.py`, `adapter-architecture.md` | PARTIALLY_IMPLEMENTED | 13 categories with mock + disabled production contracts; RA21 shared catalog is real local code, D06 and MCP refuse rather than fabricate a result |
| EA01–EA02, EE13–EE15 | Evidence recovery and cancellation visibility | v0.7 EA; v0.8 EE | `evidence_backup.py`, `store.py`, `execution.py` | PARTIALLY_IMPLEMENTED | Missing-payload restore with no overwrite; pre-dispatch/pre-runtime cancellation; mid-effect live cancellation open |
| AM01–AM05, CE01–CE04, RA18–RA20 | Provider/specialist reasoning readiness | v0.7 RA18–RA20; v0.8 AM/CE | `provider_readiness.py`, `providers.py`, `research_agents.py` | PARTIALLY_IMPLEMENTED | Context minimization, secret filtering, no authority, disabled external providers, advisory research; local deterministic only |
| UI01–UI06, RA38–RA40 | Researcher operational control | v0.8 UI | `dashboard.py`, `web_ui.py`, `cli.py` | PARTIALLY_IMPLEMENTED | Loop/in-flight/adapter/mailbox/class/provider views and campaign controls; no notifications/SSO |
| WP-02 registry | Canonical requirement traceability | Phase 5 | `architecture_registry.py`, registry JSON, `scripts/architecture_registry.py` | IMPLEMENTED | 254 base IDs + 14 ADRs; 349 entries; automated coverage; human semantic review remains |

## Phase 6 realization traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| EE01–EE03, EE10, RA21 | Central adapter-backed execution authority | v0.8 EE; v0.7 RA21 | `execution.py`, `adapters.py`, `factory.py` | PARTIAL | Target mock execution traverses `AdapterBackedRuntime`; disabled live adapters remain |
| OR01–OR07, RR01–RR06 | Durable scheduler, leases, recovery, notifications | v0.8 OR/RR | `scheduler_service.py`, `research_store.py`, `checkpoint.py` | PARTIAL | Lease/heartbeat/stale reclaim and persistent notifications; no external service supervisor |
| EE15, RR01–RR06 | Cooperative cancellation | v0.8 EE/RR | `cancellation.py`, `execution.py` | PARTIAL | Mid-runtime mock cancellation tested; live external interruption remains blocked |
| INJ-01/04, SRF-01/02/03/07, BRW-07, MIS-04 | Class-specific synthetic behavior | v0.7 taxonomy; v0.8 execution | `class_mock.py`, `claim_integrity.py`, `coverage.py`, `hunting.py`, `orchestrator.py` | PARTIAL | Positive/negative/claim/Evidence/verification/coverage tested; other subclasses remain missing |
| RWA01–RWA08 | Report traceability and honest rendering | v0.8 RWA | `reporting.py` | PARTIAL | `traceability()` links finding→hypothesis→attempt→plan→verification→Evidence→report; RWA09 deferred |
| UI01–UI06 | Scheduler/notification/class visibility | v0.8 UI | `dashboard.py`, `web_ui.py`, `cli.py` | PARTIAL | Real local views and controls; no notifications delivery/SSO |

## Phase 8 Playbook realization traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| RA18/RA19, Playbook governance, taxonomy/coverage | Source-grounded Playbook lifecycle | v0.7 Playbooks; ADR-010; Phase 0 decisions | `playbooks.py`, `hunting.py` | PARTIAL | Source registry and local snapshots, lifecycle, integrity, Approver gate, Test Plan translation tested; no external source ingestion or auto-approved content |
| SHE06, EE01–EE06 | Playbook methodology to Test Plan | v0.7 SHE06; v0.8 EE | `playbooks.py`, `hunting.py` | PARTIAL | Ordered steps and acceptance criteria stored; execution authority remains Policy/Execution Engine |
| DA01–DA05, LS01–LS05 | Source provenance and knowledge separation | v0.8 DA/LS | `playbooks.py` | PARTIAL | Snapshot hash/provenance/review state; external content unavailable under Mock-Only |

## Phase 8 specialist realization traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| RA17, OR01–OR07 | Specialist roster and assignment lifecycle | v0.7 RA17; v0.8 OR | `specialists.py`, `orchestrator.py`, `dashboard.py` | PARTIAL | Ten roles, durable assignments, pause/retire, function-class selection, no execution authority; deterministic role selection, not semantic agents |
| RA18–RA20 | Advisory research and synthesis | v0.7 RA18–RA20 | `research_agents.py`, `research_synthesis.py` | PARTIAL | Existing advisory local fixtures; no external semantic provider |

## Phase 8 HE04/HE05 realization traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| HE04 | Independent Feature Review | v0.7 HE04 | `feature_review.py`, `feature_review_contexts` | PARTIAL | Evidence-backed independent reconstruction, model comparison, claims/verification refs, unknowns; deterministic, not semantic-agent reasoning |
| HE05 | Mandatory Feature Review checkpoint | v0.7 HE05 | `orchestrator.py`, `record_feature_review_checkpoint`, `feature_review_contexts` | PARTIAL | Outcomes set investigation state, create follow-up actions, and block qualification when understanding is invalid; live-target limitations remain |

## Phase 8 Lead Intelligence traceability

| Decision IDs | Requirement | Source | Implementation | Status | Tests / limitations |
|---|---|---|---|---|---|
| LL (Lead Intelligence) | Observation → verified lead → hypothesis → confirmed vulnerability → reportable finding, with non-reportable outcomes | v0.8 Lead/learning model | `lead_intelligence.py`, `research_store.transition_lead_lifecycle`, `lead_hypotheses`, `lead_hypothesis_events`, `lead_lifecycle_events` | PARTIAL | Lifecycle state separate from investigation outcome; multiple-Hypothesis reuse retained on reopen; decision-time Evidence integrity/ownership; append-only history with Evidence digests; deterministic idempotency for Orchestrator replay; a Lead never proves a vulnerability. No external Lead-intelligence source ingestion |

## Phase 8 Wave 1 — defect remediation traceability

Nine defects found by the Phase 8 architecture audit were fixed rather than
documented as limitations.

| Defect | Requirement | Implementation | Status | Tests / limitations |
|---|---|---|---|---|
| Review state conflated with operational state | HE05 / RA24 | `research_store.py` (`_OPERATIONAL_STATE_BY_REVIEW_OUTCOME`) | COMPLETE | `state` and `review_outcome` are separate columns; gap detection is keyed on a missing `review_outcome` |
| Feature model reconstruction claimed false independence | HE04 | `feature_review.py` (`reconstruction_independence`) | COMPLETE | Reports `DETERMINISTIC_SEPARATE_CODE_PATH_SAME_EVIDENCE_BASIS`; semantic independence is explicitly not claimed |
| Dead feature-review gap branch | HE05 | `feature_review.py` | COMPLETE | Branch now performs the intended check instead of being unreachable |
| Attempts collapsed to last-wins | HE01 | `research_store.py` | COMPLETE | Attempts are grouped per hypothesis (`dict[str, list[...]]`) |
| `DISPROVEN` without a conclusive attempt | HE02 / RA24 | `claim_integrity.py`, `orchestrator.py` | COMPLETE | Flagged, `REOPEN` proposed, and `disproven_claims_have_conclusive_attempt` recorded; blocked/invalid attempts become unknowns |
| Unconsumed duplicate follow-up emitter | HE03 | `adaptive.py` | COMPLETE | Duplicate `CONTINUE_FEATURE` emission removed |
| `REOPENED` not a declared feature state | HE05 | `feature_review.py` | COMPLETE | `REOPENED` added and persisted states asserted against the declaration |
| Advisory proposals had no durable home | HE02 | `research_schema.py`, `orchestrator.py` (`proposals_json`) | COMPLETE | Proposals are persisted and never auto-created |
| Dispatcher starvation | OR01 / reliability | `research_store.py` (`DEFAULT_DISPATCH_LIMIT = 1000`) | COMPLETE | Regression test drains a 150-event backlog in one dispatch |

## Phase 8 Wave 2 — subclass-level class coverage

| Decision IDs | Requirement | Implementation | Status | Tests / limitations |
|---|---|---|---|---|
| D01, CLS-* | Exact subclass-level class coverage from valid execution and verification | `class_mock.py` (`CLASS_FIXTURES`, 32 entries), `class_coverage.py` (`ClassCoverageSweep`), `class_readiness.py`, `coverage.py`, `mock_targets.py`, CLI `class-coverage` | PARTIAL | Every fixture runs end to end (claim scope → Test Plan → Attempt → ExecutionEngine → Evidence → VerificationEngine → conclusion → coverage → learning) and is positively and negatively verified. 32 of the taxonomy's subclasses have a fixture; 15 use a shared runtime; 4 are declared `NOT_MOCK_REPRESENTABLE` with a reason (`INJ-03`, `INJ-10`, `BRW-03`, `BRW-05`). Readiness and coverage tables derive from the fixture table so they cannot drift. Static coverage vectors are capability claims, not per-Engagement proof |

## Phase 8 Wave 3 — RA21 shared tool/MCP catalog

| Decision IDs | Requirement | Implementation | Status | Tests / limitations |
|---|---|---|---|---|
| RA21, ADP-10 | Shared tool/MCP availability under central enforcement | `tool_catalog.py` (`SharedToolCatalog`), `adapters.py`, `factory.py`, CLI `tools` | PARTIAL | Contracts and executors are fixed at construction; each call is authorized against the Engagement and declared permissions; undeclared arguments are rejected; every call or denial writes one audit and one system event; audit records argument shape, not values. Local read-only tools (`feature_lookup`, `coverage_lookup`, `evidence_digest`) genuinely execute. The external MCP tool has no executor by construction and the MCP adapter category denies. No central semantic approval workflow, no external MCP execution |

## Phase 8 Wave 4 — CLS-CLOUD / MIS-03 observation layer

| Decision IDs | Requirement | Implementation | Status | Tests / limitations |
|---|---|---|---|---|
| MIS-03, CLS-CLOUD | Over-broad cloud/storage permissions | `cloud_observation.py` (`CloudObservationService`, `observe_storage_policy`), `class_readiness.py` | PARTIAL | A synthetic local storage-policy document is evaluated deterministically (public read/write, anonymous principals, Deny handling) and stored as verifiable Evidence with `network_request_sent=false`. `MIS-03` is `OBSERVATION_ONLY` with an explicit reason; executable claim coverage still refuses to treat an observation as a tested control decision. Live provider inventory fails closed with no adapter registered |

## Phase 8 Wave 5 — truthful D06 blocked state

| Decision IDs | Requirement | Implementation | Status | Tests / limitations |
|---|---|---|---|---|
| D06 | External black-box/authenticated/source-assisted intelligence | `adapters.py` (`_disabled_external_research_handler`), `architecture_registry.py` | BLOCKED (truthful) | The external-research adapter refuses `search`/`cite`/`ingest` instead of returning a fabricated mock success, and emits no completion event. Registry prose states the refusal rather than implying the capability works. The local methodology agent remains a synthetic advisory fixture, never external research or application Evidence |

## Phase 9 researcher-application traceability

| Decision IDs | Requirement | Implementation | Status | Tests / limitations |
|---|---|---|---|---|
| UI01–UI03 | Engagement and investigation visibility, approvals, command intake | `app_pages.py`, `web_ui.py`, `engagement_console.py`, `dashboard.py` | PARTIAL | Navigation shell and focused pages over persisted state; approvals and Playbook review are acted on from Governance; unknown paths 404; view failures audited. No multi-user/SSO |
| UI04–UI05 | Researcher intervention and decision explainability | `app_pages.py`, `web_ui.py` | PARTIAL | Proposals, objections, findings with verification rationale/Evidence IDs, coverage gap reasons, and audit detail; all advisory decisions remain researcher-driven |
| UI06 | Session continuity | `researcher_session.py`, `research_store.py` (`rebind_researcher_session`) | PARTIAL | Durable sessions can move between Engagements under identity binding with an audit event; no cross-process session store |
| RA11/RA12 | Engagement and Program management | `engagement_console.py`, `research_store.py` | PARTIAL | Validated exact-origin scope creation, confirmation-gated activation, Program/ROE onboarding with approver-only approval; wildcard/CIDR/exclusion rules remain CLI/API-only |
| CLS-* | Class coverage visibility and single-fixture execution | `app_pages.py`, `class_coverage.py` | PARTIAL | One selected fixture runs through the real execution/verification path from Coverage; no bulk sweep |
| D02 | Bounded autonomy from the console | `dashboard.py` (`campaign run`), `campaign_loop.py` | PARTIAL | One bounded round per explicit action through the Orchestrator plan executor; not continuous autonomy |
