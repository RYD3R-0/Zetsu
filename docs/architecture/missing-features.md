# Missing and Partially Implemented Features

Generated from `feature-implementation-matrix.md`. Total audited decisions: **263** (254 architecture IDs + 9 implementation ADRs). Every row not marked IMPLEMENTED is listed. Partial implementations are real but do not satisfy the complete approved requirement.

| ID | Requirement | Status | Missing / limitation |
|---|---|---|---|
| AM01 | Model Registry | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=agents.py; providers.py; capabilities.py |
| AM02 | Task-Based Model Selection | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=agents.py; providers.py |
| AM03 | Agent Context Isolation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=agent_runtime.py; providers.py; review_agent.py |
| AM04 | Token, Cost, and Performance Observability | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=providers.py; research_store.py model_invocations |
| AM05 | Model Fallback and Recovery | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=providers.py fallback loop |
| CE01 | Independent Adversarial Review | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; review_agent.py; providers.py |
| CE02 | Evidence and Claim Challenge | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; review_agent.py |
| CE03 | Independent Reasoning and Review Provenance | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=review_agent.py; providers.py; research_store.py |
| CE04 | Critic Authority Boundaries | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; review_agent.py |
| D02 | L3 investigation autonomy | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=task_orchestrator.py; research_agents.py |
| D03 | Autonomous-first; Researcher Assistant secondary | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| D04 | Autonomous execution within code-enforced boundaries and approval gates | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| D05 | Hybrid discovery/hypothesis-driven intelligence | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| D06 | Black-box, authenticated, source-assisted, external intelligence sources | BLOCKED_BY_ENVIRONMENT | Functional=Blocked; integration=Not integrated; evidence=No approved external intelligence source exists; the external-research adapter refuses rather than fabricating a result, and the local methodology agent is an explicitly synthetic advisory fixture |
| D07 | Adaptive, non-linear investigation state machine; confirmed/disproven/unresolved distinct | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| D08 | Parallel/dynamic specialist agents under central orchestrator | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=task_orchestrator.py; agent_runtime.py |
| D09 | Evidence-driven dynamic scheduling | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| D10 | Provider/model agnostic; start with current setup through OpenCode; Token Optimizer with ON/OFF | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| D11 | Shared structured knowledge/events; independent Critic; separate deterministic verification | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| D12 | Multi-layer memory and Lead Intelligence; preserve verified Leads; provenance and target isolation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=docs/architecture + implemented subset |
| DA01 | Structured Data Registry | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=research_schema.py; research_store.py; store.py |
| DA02 | Evidence Storage and Provenance | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=research_schema.py; research_store.py; store.py |
| DA03 | Relationship Graph | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=research_schema.py; research_store.py; store.py |
| DA04 | Search and Retrieval | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=research_schema.py; research_store.py; store.py |
| DA05 | Event and Audit Store | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=research_store.py; events.py; research_schema.py |
| DA06 | Engagement Isolation and Data Governance | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=access_control.py; research_store.py; semantic.py |
| EA01 | Full Raw Evidence retention | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; evidence_lifecycle.py; evidence_manifest.py |
| EA02 | Immutable Evidence Records | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; evidence_crypto.py; access_control.py; evidence_lifecycle.py |
| EA03 | Scope & Authorization Policy Engine | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=policy.py; domain.py scope semantics; store.py; authority.py |
| EA04 | Program Onboarding | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=policy.py; store.py; authority.py; research_store.py |
| EA05 | Request-Level Enforcement | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; egress.py; policy.py |
| EA06 | Program-mandated Request Requirements | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=policy.py; research_store.py program ROE |
| EA07 | Sensitive Data Exposure & Flow Analysis capability described in Section 32 | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=policy.py; store.py; authority.py; research_store.py |
| EE01 | Centralized Execution Control | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE02 | Specialized Execution Runtimes | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE03 | Capability-Based Execution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE04 | Test Plan, Test Attempt, and Execution Operation Separation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE05 | Structured Execution Instructions | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE06 | Baseline-First Execution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE07 | Centralized Execution Scheduler | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE08 | Controlled Concurrency and Isolation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=task_orchestrator.py; scheduler.py |
| EE09 | Account and Session Context Management | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE10 | Mandatory Per-Operation Policy Check | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE11 | Risk-Based Execution Approval | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE12 | Execution Limits and Stop Conditions | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE13 | Mandatory Evidence Capture | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE14 | Execution Result Classification | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EE15 | Safe Retry, Recovery, and Reproducibility | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; authority.py; scheduler.py; checkpoint.py; research_store.py |
| EL01 | Unified Lifecycle Model | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; orchestrator.py; policy.py |
| EL02 | Nonlinear and Iterative Lifecycle | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; orchestrator.py; policy.py |
| EL03 | Cross-Component Handoff Contracts | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; orchestrator.py; policy.py |
| EL04 | Event-Driven Lifecycle Reassessment | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; orchestrator.py; policy.py |
| EL05 | Finding Qualification Before Reporting | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; orchestrator.py; policy.py |
| EL06 | Post-Submission Feedback Loop | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; orchestrator.py; policy.py |
| GI01 | Evidence Before Claims | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI02 | Authorization Before Execution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI03 | Agents Propose; Engines Enforce | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI04 | Operational State Is Separate From Security Conclusion | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI05 | Raw Evidence Is Preserved | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI06 | Independent Verification | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI07 | No Blind Learning | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI08 | Target Isolation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI09 | Every Important Decision Is Traceable | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI10 | Autonomy Within Enforced Boundaries | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI11 | Deep Investigation Over Superficial Coverage | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| GI12 | Reportability Is Separate From Vulnerability Existence | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cross-cutting modules |
| HE01 | Hybrid Hunting Engine and Security-Driven Feature Understanding | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; feature_review.py; research_store.py |
| HE02 | Persistent Feature Investigations and Adaptive Investigation Loop | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; feature_review.py; research_store.py |
| HE03 | Retention and evidence-triggered reassessment/reopening of prior hypotheses | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; feature_review.py; research_store.py |
| HE04 | Independent Feature Review Agent using Independent Reconstruction and Adversarial Comparison | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=feature_review.py; review_agent.py; hunting.py |
| HE05 | Mandatory Feature Review Checkpoint and its three outcomes | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=feature_review.py; hunting.py |
| HP01 | Go Deep, Not Wide | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; hunting.py; reporting.py |
| HP02 | Write for Impact | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; hunting.py; reporting.py |
| HP03 | Be Consistent, Not Heroic | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; hunting.py; reporting.py |
| LS01 | Four-Layer Memory Architecture | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| LS02 | Evidence-Based Learning | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| LS03 | Context-Aware Knowledge Retrieval | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=semantic.py; learning.py |
| LS04 | Knowledge Review, Versioning, and Rollback | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| LS05 | Contradiction and Uncertainty Handling | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| LS06 | Controlled Generalization | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| OR01 | Central Engagement Orchestration | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; agents.py; coverage.py; store.py |
| OR02 | Agent and Task Dispatch | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=agent_runtime.py; agents.py |
| OR03 | Dependency and Queue Management | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; agents.py; coverage.py; store.py |
| OR04 | Pause, Resume, and Researcher Intervention | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; agents.py; coverage.py; store.py |
| OR05 | Conflict and Resource Resolution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; agents.py; coverage.py; store.py |
| OR06 | Coverage and Progress Coordination | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; agents.py; coverage.py; store.py |
| OR07 | Event-Driven Orchestration | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=orchestrator.py; events.py; research_store.py |
| RA01 | Engagement-wide Deep Reconnaissance | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA02 | Scope Validation After Discovery | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; domain.py; prioritization.py |
| RA03 | Wildcard Enumeration and Conservative Interpretation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=domain.py wildcard; policy.py exclusions |
| RA04 | Web Asset Coverage | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA05 | Asset Prioritization | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA06 | Recon as a Persistent Capability | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA07 | DNS and IP Resolution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=discovery.py static fixture resolver; no DNS |
| RA08 | Ambiguous Scope and Impact-Based Triage | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=policy.py; prioritization.py |
| RA09 | Complete Program Rule Extraction | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA10 | Policy Provenance and Change Management | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA11 | Researcher Identity, Aliases, and Test-Account Mailbox Integration | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=identity.py signed local approver; no mailbox/aliases |
| RA12 | Test Accounts Created/Controlled by the System | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=test_accounts.py |
| RA13 | Human Approval Classes | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA14 | Approval Request Content | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA15 | Test-Account Operational Control | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=test_accounts.py rotation/disable |
| RA16 | Rate Limits and Emergency Controls | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=scheduler.py; policy.py; research_store.py; prioritization.py |
| RA17 | Specialist Agent Roster | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA18 | Methodology Research Agent | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=research_agents.py; providers.py |
| RA19 | Overlooked-Opportunity / Blind-Spot Research Agent | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=research_agents.py blind-spot review |
| RA20 | Agent Independence and Cross-Agent Synthesis | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA21 | Shared Tool/MCP Availability | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=tool_catalog.py; adapters.py; shared catalog with central authorization, local executable tools, and a structurally disabled external MCP tool |
| RA22 | Conflict Resolution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA23 | Structured Investigation Plans | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA24 | Hypothesis and Operational States | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA25 | Lead Future-Use Intelligence | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA26 | Nonlinear Investigation and Revisit Logic | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA27 | Loop Prevention and Investigation Closure | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA28 | Verification Required for Discoveries | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA29 | Practical Security Impact and Attacker-Capability Test | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA30 | Critic and Confidence Assessment | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA31 | Evidence and Sensitive Data Controls | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA32 | Vulnerability/Lead Chaining | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA33 | Scheduler Prioritization | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA34 | Token Effectiveness, Not Token Minimization | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=token_optimizer.py; providers.py |
| RA35 | Reliability and Recovery | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA36 | Impact-First Report Structure | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA37 | POC Transparency | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA38 | Report Readiness and Researcher Dashboard | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA39 | Researcher Command Interface | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA40 | Researcher Handoff | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA41 | Local-First Execution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA42 | OS and Execution Isolation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA43 | Private GitHub Repository | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA44 | Testing and Build Strategy | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RA45 | V1 Success Criteria | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; policy.py; research_store.py; prioritization.py |
| RE01 | Balanced Coverage Across Main and Underexplored Assets | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE02 | Multi-Stage, Iterative Reconnaissance | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE03 | Broad Discovery, Web-Focused Mission | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=discovery.py fixture wordlist candidates; no live discovery |
| RE04 | Asset History and Provenance | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE05 | Dedicated Recon Engine Under the Main Orchestrator | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE06 | Researcher-Selectable Recon Depth | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE07 | Browser-Driven Application Crawling | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=browser.py; research_store.py browser sessions/traffic |
| RE08 | Capture All Observable Browser Network Traffic Without Content-Based Filtering | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=browser.py; research_store.py browser traffic/Evidence |
| RE09 | Mandatory Scope and Request-Gateway Enforcement for Browser Traffic | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; browser.py; sandbox.py; research_store.py |
| RE10 | Raw Traffic Evidence and Analysis Separation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; browser.py; research_store.py |
| RE11 | Structured Recon Workspace Per Engagement | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE12 | Persistent Recon with Incremental Handoff | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE13 | Readiness and Completion Are Coverage-Based, Not “Everything Found” | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| RE14 | Asset Registry, Application Map, and Leads Stay Connected | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py |
| ROI01 | Report Outcome Intelligence Component | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| ROI02 | Report Lifecycle Tracking | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| ROI03 | Triage Response Analysis | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| ROI04 | Recurring Pattern Detection | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| ROI05 | Evidence-Backed Methodology Improvement | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py outcome-driven methodology adjustments |
| ROI06 | Outcome Interpretation Safeguards | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| ROI07 | Learning System Integration | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=learning.py; research_store.py |
| RR01 | Persistent Investigation State | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recovery.py; checkpoint.py; store.py |
| RR02 | Checkpoint and Resume | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recovery.py; checkpoint.py; store.py |
| RR03 | Idempotency and Duplicate-Operation Protection | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=execution.py; research_store.py idempotency_keys |
| RR04 | Partial Result Preservation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recovery.py; checkpoint.py; store.py |
| RR05 | Failure Isolation and Recovery | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recovery.py; checkpoint.py; store.py |
| RR06 | Recovery Auditability | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recovery.py; checkpoint.py; store.py |
| RW01 | Automatic Recon Startup After Engagement Authorization | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW02 | Dependency-Aware Stages With Parallel Execution | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=task_orchestrator.py |
| RW03 | Durable Checkpoints and Resume | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW04 | Researcher Intervention During Recon | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW05 | Readiness Is a Handoff State, Not Exhaustive Completion | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW06 | Six Dimensions Define Recon Depth | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW07 | Engagement Default With Per-Asset Overrides | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py per-asset overrides |
| RW08 | Evidence-Driven Depth Escalation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py feature-driven depth |
| RW09 | Per-Profile Resource Budgets | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py profile budgets |
| RW10 | Scheduler May Adapt Recon Depth Within Bounds | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py bounded depth |
| RW11 | Parallel Discovery Groups | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py discovery groups |
| RW12 | Provenance and Confidence for Every Discovery Result | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW13 | Tool Diversity With Fallbacks, Not Wasteful Duplication | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py tool chain/fallback |
| RW14 | Passive-First Default, Active Discovery When Authorized | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py passive-first |
| RW15 | Evidence-Driven Custom Wordlists | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py derived wordlist |
| RW16 | Retain Historical Discovery With Explicit Freshness States | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py freshness states |
| RW17 | Register Candidate Assets and Evaluate Scope Immediately | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW18 | Domain-to-IP Resolution Does Not Transfer Authorization | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=discovery.py static resolution; authorization_transfers=false |
| RW19 | Shared Infrastructure Must Be Classified Conservatively | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py shared-domain candidates |
| RW20 | Non-Standard Port Discovery Is Conditional | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py nonstandard-port policy |
| RW21 | Takeover Indicators Are Intelligence Until a Permitted Action Is Established | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=discovery.py intelligence-only indicators; no action |
| RW22 | Crawl All Known Eligible Web Entry Points | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py |
| RW23 | Isolated Browser Context Per Account/Role | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py account sessions |
| RW24 | Public and Authenticated Crawling | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py fixture accounts |
| RW25 | Adaptive Breadth-First Crawling With Priority | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py breadth-first queue |
| RW26 | Single-Page Application Awareness | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon_planner.py SPA route map |
| RW27 | Follow Navigation Structures Within Policy | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py links |
| RW28 | Form Discovery Is Separate From Form Submission | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py forms catalogued, not submitted |
| RW29 | Read-Only Navigation by Default; State Changes Need Explicit Policy | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py GET-only navigation |
| RW30 | Synthetic Test Data Only for Permitted Data Entry | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=synthetic_data.py non-submitting plans |
| RW31 | Authentication and Session Handling Without Bypass | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW32 | Configurable Crawl Bounds and Loop Prevention | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py max_pages/max_depth/visited set |
| RW33 | Capture All Observable Browser Network Event Categories | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=browser.py; research_store.py |
| RW34 | Preserve Full Request/Response Bodies Where Observable | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=browser.py; research_store.py |
| RW35 | Preserve Original Representation and Derived Decoded View | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=traffic_analysis.py original-preserving parse |
| RW36 | Preserve Every Occurrence; Deduplicate Only Analytical Views | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=browser.py every-event capture; traffic_analysis.py derived templates |
| RW37 | Capture WebSocket Messages Where Observable | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=browser.py; research_store.py browser_stream_events |
| RW38 | Initiator and Causal Context Tracking | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=browser.py; traffic_analysis.py |
| RW39 | Record Failed, Cancelled, Blocked, and Incomplete Events | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW40 | Out-of-Scope Browser Requests Are Recorded as Policy Decisions, Not Sent | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py egress denial records |
| RW41 | Protected Raw Secrets With Least-Privilege Access | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW42 | Deterministic Baseline Parsing for Every Captured Record | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=traffic_analysis.py parse_exchange |
| RW43 | Endpoint Template Normalization Without Evidence Loss | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=traffic_analysis.py normalize_endpoint; research_store.py endpoint_templates |
| RW44 | Functional Endpoint Classification | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW45 | Security-Signal Analysis Over Captured Traffic | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW46 | Tiered Analysis; No LLM Call Per Request by Default | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=tiered_analysis.py deterministic per-record, batched model summary |
| RW47 | Evidence-Backed Lead Creation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW48 | Connected Application Map Graph | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW49 | Explicit Epistemic Status for Facts and Relationships | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW50 | Multi-Dimensional Coverage Metrics | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW51 | Hybrid Initial-Recon Readiness Criteria | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW52 | Event-Driven Recon Revisit Triggers | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW53 | Background Recon Under the Main Scheduler | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py bounded local execution |
| RW54 | Rich Recon-to-Hunting Handoff Contract | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW55 | Recon Recommends; Main Orchestrator/Hunting Scheduler Assigns Investigations | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW56 | Hunting Starts at Readiness While Recon Continues | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW57 | Explicit Failure States, Bounded Retry, and Fallbacks | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RW58 | Controlled Parallel Browser Sessions | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=crawler.py per-account sessions |
| RW59 | Recon Dashboard and CLI Visibility | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=recon.py; mock_targets.py; research_store.py; coverage.py |
| RWA01 | Report Writing Trigger and Eligibility | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=reporting.py; research_store.py |
| RWA02 | Finding Understanding Before Authoring | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=reporting.py; research_store.py |
| RWA03 | Reference Research for Public Bug Bounty Reports | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=report_library.py; reporting.py |
| RWA04 | Report Intelligence Library | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=report_library.py; research_store.py report_library |
| RWA05 | Vulnerability-Specific Report Structure | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=reporting.py; report_library.py |
| RWA06 | Natural Researcher-Authored Voice | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=reporting.py; research_store.py |
| RWA07 | Evidence Integrity and No Fabrication | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=reporting.py; research_store.py |
| RWA08 | Report Quality Review | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=reporting.py; research_store.py |
| RWA09 | Detailed Design Deferred | DEFERRED | Functional=Missing/Deferred; integration=Not integrated; evidence=reporting.py; research_store.py |
| SHE01 | Four-strategy Security Hypothesis Generation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE02 | Structured, versioned Hypothesis Records with provenance | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE03 | Hypothesis validation and multi-factor prioritization with exploration allocation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE04 | Hypothesis Graph, deduplication, relationships, and dependencies | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE05 | Separate operational lifecycle and security conclusion | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE06 | Test Strategy Planning and baseline-first, information-gain-oriented attempts | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE07 | Evidence-based revision, reopening, splitting, merging, and lineage | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE08 | Cross-feature/composite hypotheses and independently verified composite impact | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| SHE09 | Learning integration with D12 safeguards and external policy enforcement | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=hunting.py; research_store.py |
| STF01 | One Engagement at a Time; Go Deep, Not Wide | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; policy.py; orchestrator.py |
| STF02 | AWAITING_RESEARCHER State | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; policy.py; orchestrator.py |
| STF03 | Researcher-Directed Continuation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; policy.py; orchestrator.py |
| TF01 | Strict Target Focus | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; policy.py |
| TF02 | Pause, Human Direction, and Engagement Switching | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; policy.py |
| UI01 | Engagement and Investigation Visibility | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cli.py; dashboard.py |
| UI02 | Approval Center | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cli.py; dashboard.py |
| UI03 | Researcher Command Intake | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cli.py; dashboard.py |
| UI04 | Researcher Intervention | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cli.py; dashboard.py |
| UI05 | Decision Explainability | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cli.py; dashboard.py |
| UI06 | Session Continuity | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=cli.py; dashboard.py |
| VE01 | Independent Verification Responsibility | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; review_agent.py |
| VE02 | Reproducibility Validation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; research_store.py |
| VE03 | Impact Validation | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; research_store.py |
| VE04 | Alternative Explanation Analysis | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; research_store.py |
| VE05 | Vulnerability Chain Verification | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py; research_store.py |
| VE06 | Verification Outcome Classification | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=verification.py |
| ADR-003 | Local SQLite state and separate artifact directory | PARTIALLY_IMPLEMENTED | Functional=Partial; integration=Partially integrated; evidence=store.py; EvidenceStore |

## Phase 5 additions and remaining gaps

Phase 5 did not reclassify the base matrix rows as complete. It added the
following implemented/partial foundations and kept the remaining gaps explicit:

| Area | Phase 5 result | Still missing |
|---|---|---|
| WP-01 GraphQL authority | Operation semantics parsed from the document, mutation-as-query denied, claim/campaign/broker/runtime consistency enforced, adversarial tests added | Additional protocol-language coverage beyond the deterministic mock subset |
| WP-02 requirement registry | 254 base architecture IDs + 14 ADRs represented; compound requirements atomized; prose-only subrequirements added; reproducible validator | Human semantic review of every narrative sentence remains an ongoing governance task |
| WP-03 handoff | Persisted handoff is the planner input; stale/missing/invalid detection; decision provenance; Lead Evidence validation | Calibrated confidence and automatic handoff refresh |
| WP-04 bounded autonomy | Multi-round loop, durable loop/campaign state, interrupted-round resume, stop conditions, in-flight reconciliation, researcher pause/resume/stop | Continuous cross-process scheduling and live mid-effect cancellation |
| WP-05 identity/mailbox/accounts | Synthetic mailbox and full local lifecycle; disabled IMAP contract; secret handles and audit | Real mailbox/provider integrations |
| WP-06 adapters | 13 categories with mock + disabled production contracts; central selection; fail-closed execution; no network imports | Authorized live adapter enablement |
| WP-07 execution/evidence | Classification binding, cancellation/recovery visibility, missing Evidence payload recovery | Full encryption/key custody for external storage and mid-effect cancellation |
| WP-08 classes | Explicit readiness matrix and fail-closed unsupported classes | Injection, XSS/DOM, SSRF, XXE, traversal, deserialization, misconfiguration, browser/protocol, cache/smuggling, cloud runtimes |
| WP-09 providers | Context minimization, secret filtering, no authority, disabled external providers, specialist roster | Real model reasoning and external research |
| WP-10 interface | Loop/in-flight/adapter/mailbox/account/class/provider views and campaign commands | Notifications, external SSO, multi-user deployment |

The researcher-owned deferred decisions DDR-02, DDR-03, DDR-05, and DDR-07
remain deferred. `RWA09` remains `DEFERRED_BY_RESEARCHER` in the registry.
