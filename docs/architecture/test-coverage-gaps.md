# Test Coverage Gaps

The matrix contains **263** audited decisions. **3** have no behavioral test evidence. A passing test suite does not prove the complete requirement.

`tests/test_full_mock_integration.py` now contains **94** integration, adversarial, failure-injection, multiprocessing, control-plane, restore, and hardening tests. `tests/test_phase0.py` adds **11** taxonomy/coverage/Playbook/research governance tests; `tests/test_knowledge_workflow.py` adds **5** guided-Test-Plan, evidence-backed coverage, claim-scope conflict, and research-budget tests; `tests/test_stateful_phase1.py` adds **14** stateful workflow/file tests; and `tests/test_phase2_web_security.py` adds **19** authentication/session, REST, GraphQL, sensitive-data, and cross-domain tests. The full suite is **260 tests, all passing**. Thirty-seven confirmed local defects were fixed with regression coverage; see `docs/testing/full-mock-integration-test-report.md`, `docs/testing/defect-registry.md`, and `docs/security/hardening-report.md`.

## Requirements with no behavioral test evidence

| ID | Requirement | Status | Why it is uncovered |
|---|---|---|---|
| D06 | Black-box, authenticated, source-assisted, external intelligence sources | BLOCKED_BY_ENVIRONMENT | No test reference in matrix; implementation may be absent or only structural |
| RA21 | Shared Tool/MCP Availability | BLOCKED_BY_ENVIRONMENT | No test reference in matrix; implementation may be absent or only structural |
| RWA09 | Detailed Design Deferred | DEFERRED | No test reference in matrix; implementation may be absent or only structural |

## Partial or indirect test evidence

| ID | Requirement | Covered test(s) | Remaining gap |
|---|---|---|---|
| RW01 | Automatic Recon Startup After Engagement Authorization | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW03 | Durable Checkpoints and Resume | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW04 | Researcher Intervention During Recon | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW05 | Readiness Is a Handoff State, Not Exhaustive Completion | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW06 | Six Dimensions Define Recon Depth | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW12 | Provenance and Confidence for Every Discovery Result | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW17 | Register Candidate Assets and Evaluate Scope Immediately | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW31 | Authentication and Session Handling Without Bypass | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW39 | Record Failed, Cancelled, Blocked, and Incomplete Events | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW41 | Protected Raw Secrets With Least-Privilege Access | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW44 | Functional Endpoint Classification | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW45 | Security-Signal Analysis Over Captured Traffic | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW47 | Evidence-Backed Lead Creation | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW48 | Connected Application Map Graph | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW49 | Explicit Epistemic Status for Facts and Relationships | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW50 | Multi-Dimensional Coverage Metrics | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW51 | Hybrid Initial-Recon Readiness Criteria | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW52 | Event-Driven Recon Revisit Triggers | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW54 | Rich Recon-to-Hunting Handoff Contract | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW55 | Recon Recommends; Main Orchestrator/Hunting Scheduler Assigns Investigations | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW56 | Hunting Starts at Readiness While Recon Continues | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW57 | Explicit Failure States, Bounded Retry, and Fallbacks | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |
| RW59 | Recon Dashboard and CLI Visibility | test_relationship_graph_search_and_evidence_access_audit; test_coverage_report_surfaces_visible_gaps; partial tests only | Tests do not establish the full approved behavior |

## Test-suite properties actually demonstrated

- Policy denial, program-mandated headers, egress broker denial for non-mock destinations, wildcard/exclusion/CIDR scope semantics, lifecycle gating, kill switch, approvals, signed approver identity, capabilities, sessions, role capabilities, scheduler limits/windows, and stop controls.
- Evidence hashing, AES-GCM encryption at rest, key permissions, path confinement, principal authorization, access audit, retention lifecycle, and tamper rejection.
- Recon planning with per-asset overrides, derived depth, budgets, freshness, nonstandard-port policy, SPA route maps, passive-first defaults, discovery groups, and derived wordlists.
- Mock discovery and static resolution with no authorization transfer, intelligence-only takeover indicators, non-submitting synthetic form plans, and batched tiered analysis.
- Mock Recon, bounded mock crawling with per-account sessions and form discovery, browser traffic/WebSocket/SSE capture, deterministic traffic parsing, endpoint-template normalization, hypotheses, composite plans, pipeline execution, verification, chain verification, critic gating, feature review, drafts, learning, outcomes, task dependencies, dependency-aware and bounded-parallel task orchestration, event dispatch, readiness, manifest export, coverage, search, dashboard export, CLI, sandbox dispatch, model telemetry/fallback, usefulness-weighted context budgeting, methodology/blind-spot agents, synthetic test-account lifecycle, independent-review provenance, and report-library reference research.
- These are deterministic mock/local properties; they do not establish OS network isolation, live network behavior, external model reasoning, DNS resolution, or full requirement compliance.

## Phase 5 test coverage update

Phase 5 adds **63** test functions across ten modules: 12 GraphQL/authority
adversarial tests, 6 registry reconciliation tests, 7 handoff-consumption tests,
8 durable loop/recovery tests, 6 mailbox/account tests, 7 adapter boundary tests,
4 execution/Evidence tests, 4 class-readiness tests, 5 provider/specialist tests,
and 4 interface/control tests. The expected full-suite total is **323**. The
exact result is recorded in `docs/testing/phase5-test-report.md`.

These tests do not change the base requirement coverage claim: taxonomy
registration is still not runtime support, and the missing class runtimes listed
in the registry remain unsupported and fail closed.
