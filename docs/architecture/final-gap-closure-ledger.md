# Final Comprehensive Gap Closure Ledger

This ledger records the final full-tree reassessment performed after commit
`de87e75`. It is based on the approved architecture and cumulative addenda,
ADRs/DDRs, requirement registry, source/runtime assembly, tests, benchmarks,
prior ledgers, and fresh inspection of the four competitor repositories. It
separates intentional governance restrictions from engineering gaps and records
an explicit disposition for every subsystem and capability.

## Disposition vocabulary

- **COMPLETE_AND_VERIFIED** — implemented in the runtime, integrated into a real
  workflow, and exercised by tests/benchmarks.
- **IMPLEMENTED_BUT_NOT_INTEGRATED** — code exists without a production caller.
- **PARTIALLY_IMPLEMENTED** — some behavior exists but an acceptance criterion is
  unmet.
- **MISSING** — no implementation or genuine adapter exists.
- **MOCK_OR_SIMULATED** — fixture/synthetic behavior only; never counted as live
  operation.
- **DEPENDENCY_GATED** — genuine integration path exists but requires an external
  runtime, credential, service, data feed or optional installed component.
- **GOVERNANCE_RESTRICTED** — intentionally bounded by approved Zetsu safety
  decisions; strongest safe governed workflow is present.
- **OBSOLETE_OR_DUPLICATED** — dead/duplicate code removed or consolidated.

## Capability and subsystem inventory

| Capability / subsystem | Owner / source | Final disposition | Runtime evidence, consequences and restriction |
|---|---|---|---|
| Orchestrator control plane and autonomous lifecycle | `orchestrator.py`, `agent_runtime.py`, `hunting.py`, `campaign.py`, `campaign_loop.py` | COMPLETE_AND_VERIFIED | Per-stage dependency tasks from discovery through investigation, hypotheses, plans, execution, verification, critic/panel, qualification, report, learning, adaptive reassessment and handoff. Unfamiliar imported-schema campaign test exercises the real control plane; bounded work remains queued/visible rather than silently dropped. |
| Single Execution Authority and policy/permits/approvals | `execution.py`, `policy.py`, `live_transport.py`, `live_request.py`, `authority.py`, `effect_authorisation.py`, `live_stack.py` | COMPLETE_AND_VERIFIED / GOVERNANCE_RESTRICTED | No engine/adapter/agent bypasses scope, ROE/program policy, single-use permits, effect authoriser, activation token, kill switch or operation-bound approval. State-changing HTTP requires recovery plan + exact body-bound approval consumed at send; reuse/uncertain effects fail closed. |
| Encrypted Evidence, integrity, provenance, backup and freshness | `evidence_crypto.py`, `evidence_backup.py`, `evidence_lifecycle.py`, `provenance.py`, `research_store.py` | COMPLETE_AND_VERIFIED | Encrypted local evidence with hash chain/access audit/ownership/freshness; new API, protocol, browser, metadata and replay records store bounded names/shapes/hashes only. Raw secrets never enter fixtures or new evidence. |
| Canonical 53-class verification and truthful coverage | `taxonomy.py`, `class_verifiers.py`, `access_verifiers.py`, `claim_integrity.py`, `live_class_attempt.py`, `coverage.py`, `vulnerability_coverage.py` | COMPLETE_AND_VERIFIED | All 53 canonical classes are accepted-with-restrictions; 42 live classes exercise 30 read-only and 12 approval-bound state-changing paths. Verification remains deterministic, Evidence-bound and fail-closed; Coverage counts are not inflated by registration or schema parsing. |
| Critic, Review Panel and draft report lifecycle | `verification.py`, `review_panel.py`, `review_agent.py`, `reporting.py`, `report_library.py`, `report_render.py` | COMPLETE_AND_VERIFIED | Derived critic floor cannot be cleared by payload; role-separated panel; reports remain drafts behind researcher approval. |
| Live recon / attack surface: well-known paths, sitemap, crawl, bundles, wordlist, wildcard DNS, metadata | `live_recon.py`, `recon_metadata.py`, `js_analysis.py`, `technology.py`, `local_resolver.py`, `live_sender.py` | COMPLETE_AND_VERIFIED / GOVERNANCE_RESTRICTED | GET/HEAD bounded; same-origin only; soft-404 calibration; secret values scrubbed; HTML form/input/link/manifest/robots/OpenAPI metadata now analyzed and converted to Leads/Evidence. No automatic fetch of robots-disallowed/manifest paths; wildcard DNS only under wildcard scope. |
| API intelligence: OpenAPI/Swagger, GraphQL SDL/introspection, correlation, hypotheses | `api_intelligence.py`, `surface_import.py`, `hunting.py`, `cli.py` | COMPLETE_AND_VERIFIED / DEPENDENCY_GATED | Native bounded parser models operations, parameters, request/response fields, security, servers/environments/versions, risk indicators, resource relationships and GraphQL types. Correlates with captured traffic, stores scrubbed Evidence, creates API Leads/Features and `NEEDS_CONTEXT` hypotheses with Lead lifecycle linkage. Live introspection requires an approved `live request`; `context import-evidence` analyses the stored `RUNTIME_EXCHANGE` body without new I/O. External `$ref`/schema retrieval is intentionally not performed. |
| Protocol intelligence: gRPC/Protobuf | `protocol_intelligence.py`, `surface_import.py`, `hunting.py`, `tool_catalog.py` | COMPLETE_AND_VERIFIED (offline/captured) / GOVERNANCE_RESTRICTED | Native `.proto` parser extracts packages, services, RPCs, streaming flags, `google.api.http` bindings, input/output message fields, maps/oneofs, message relationships and risk indicators; imports features/leads/correlation/Evidence and generates `NEEDS_CONTEXT` proto hypotheses. No live gRPC method invocation/reflection scanning was added; that would require an approved new transport/probe design. Binary FileDescriptorSet decoding is not implemented. |
| Protocol intelligence: WebSocket / stream flow | `protocol_intelligence.py`, `traffic_analysis.py`, `cli.py`, `tool_catalog.py` | COMPLETE_AND_VERIFIED (transcript/persisted streams) / DEPENDENCY_GATED | Transcript JSON and persisted `browser_stream_events` are analysed into message types, directions, field shapes, transitions, correlation-id presence, handshake auth/query flags and risk indicators; creates Evidence/features/leads/`NEEDS_CONTEXT` hypotheses. Real-time live browser WebSocket frame capture depends on Playwright MCP exposing frames and is unverified/absent; no active WS frame injection or CSWSH probe is enabled. |
| Traffic capture ingestion, replay and differential analysis | `browser.py`, `live_recon.py`, `traffic_analysis.py`, `traffic_replay.py` | COMPLETE_AND_VERIFIED / GOVERNANCE_RESTRICTED | Same-origin capture ingestion redacts credentials, omits body content, stores templates/parameters/anomalies and stream-flow summaries. Replay only through `execute_live_request`; captured auth headers never auto-replayed; redacted URLs require explicit override; state-changing flow is approval-bound and single-use (loopback-proven). Active proxy capture/mitm platform is intentionally absent. |
| Browser research | `adapters.py`, `browser_research.py`, `browser_dom_attempt.py`, `browser_flow_attempt.py`, `live_recon.py` | COMPLETE_AND_VERIFIED (passive/governed) / GOVERNANCE_RESTRICTED | Real Playwright MCP captures rendered pages, links, forms and input metadata without values; passive model covers forms/risks, input surfaces, routes, API calls, workflows and reproducible digest; Evidence/leads/hypotheses integrated. Existing loopback DOM/client-flow probes remain read-only/opt-in; active form submission, active browser DAST and arbitrary browser code remain restricted. Cross-origin authenticated workflows are not automated. |
| Recon metadata: HTML/robots/manifest/observed OpenAPI | `recon_metadata.py`, `live_recon.py` | COMPLETE_AND_VERIFIED | Bounded parser feeds Feature Evidence and deduplicated Leads; declarations are never findings and are not automatically fetched. |
| ToolCatalog and MCP/extensibility | `tool_catalog.py`, `tool_authority.py`, `adapters.py`, `mcp_client.py` | COMPLETE_AND_VERIFIED / GOVERNANCE_RESTRICTED | Ten real local read-only tools execute only with grants, ownership checks, contract arguments and audit events; `api_surface_lookup` supports API/GraphQL/proto/WebSocket/browser models and `traffic_event_lookup` returns safe baselines. External MCP execution remains disabled by explicit source switch; no untrusted tool auto-discovery/execution. Broad external scanner ecosystem (nuclei/ffuf/etc.) is intentionally absent. |
| Specialist agents and collaboration | `specialists.py`, `agent_ecosystem.py`, `research_agents.py`, `agents.py`, `review_agent.py` | COMPLETE_AND_VERIFIED | Specialists remain advisory with durable work products and Evidence links; assignment, conflict/contradiction preservation, review panel and execution-authority separation are tested. |
| Model Gateway and provider assignment | `providers.py`, `model_catalogue.py`, `agent_models.py`, `provider_readiness.py`, `reasoning_contract.py`, `factory.py` | COMPLETE_AND_VERIFIED (local deterministic) / DEPENDENCY_GATED (external) | Model selection authority is shared by agent tasks and gateways; local deterministic provider invocation records telemetry; reasoning contract rejects authority fields/ungrounded claims; external providers are disabled by policy until credentials/privacy approval. No silent external fallback or fake external invocation. |
| Learning, adaptive reassessment, hypothesis evolution and synthesis | `learning.py`, `adaptive.py`, `hypothesis_evolution.py`, `research_synthesis.py`, `investigation_planner.py` | COMPLETE_AND_VERIFIED | Learning changes later prioritization; adaptive reassessment distinguishes inconclusive/refuted/confirmed; safe action application auto-applies only plans; investigation planner consumes finding qualification; contradictions/chains retained. |
| Automatic research re-entry | `research_reentry.py`, `campaign_loop.py`, `factory.py` | COMPLETE_AND_VERIFIED | Bounded snapshot/detect/apply over new Features/Leads/Evidence creates missing investigations and hypotheses through existing engines, audits `RESEARCH_REENTRY_APPLIED`, is idempotent/bounded, grants no execution authority, and is invoked after campaign rounds. |
| Persistence, scheduler, checkpoints, recovery and soak | `store.py`, `research_store.py`, `research_schema.py`, `scheduler.py`, `scheduler_service.py`, `checkpoint.py`, `recovery.py`, `live_recovery.py`, `soak.py` | COMPLETE_AND_VERIFIED (single-node) | Durable SQLite state, leases/fencing, checkpoints, recovery epochs, operation cancellation, in-flight reconciliation without replay, backup/restore and soak harness exist. Distributed multi-worker/multi-tenant service architecture remains a future architecture decision. |
| CLI and loopback dashboard | `cli.py`, `web_ui.py`, `app_pages.py`, `dashboard.py`, `research_workflow.py` | COMPLETE_AND_VERIFIED | CLI and dashboard share service paths for engagements, policy, recon, hunt, live request, approvals, evidence, coverage, campaigns, context import/report, protocol streams and reports. Dashboard is loopback-only and local-first. |
| Installation, configuration and portability | `pyproject.toml`, `scripts/zetsu`, `scripts/test.sh`, `scripts/release_check.sh`, `README.md`, `docs/` | COMPLETE_AND_VERIFIED (local Python) / DEPENDENCY_GATED | Requires Python ≥3.12 and `cryptography`; executable wrapper `scripts/zetsu`; data directory contains SQLite/Evidence/keys; Playwright MCP and OAST receiver are optional explicit dependencies; live transport still needs active policy/scope/approvals. No hosted/multi-user deployment target is claimed. |
| Competitor external tool/sandbox/MCP platforms | — | GOVERNANCE_RESTRICTED | External scanner installation, privileged Kali sandboxes, autonomous shell/LLM loops, background arbitrary MCP execution and unapproved cloud inventory remain intentionally outside Zetsu’s architecture. Strongest safe governed equivalents are implemented where justified. |

## Newly closed gaps in the final closure batch (post-`de87e75`)

1. **gRPC/Protobuf intelligence** — `src/research_core/protocol_intelligence.py`
   adds bounded `.proto` parsing, service/RPC/streaming/HTTP-binding/field/
   relationship analysis, `PROTO_SCHEMA_SUMMARY` Evidence, Features, Leads,
   API correlation, `NEEDS_CONTEXT` hypotheses, CLI import/report exposure and
   `api_surface_lookup` support.
2. **WebSocket / stream message-flow intelligence** — transcript analysis and
   persisted `browser_stream_events` bridge produce bounded message-type,
   direction, field-shape, transition, sensitive-field, state-changing-action
   and handshake/query risk models; Evidence/Features/Leads/hypotheses and
   TrafficAnalysis stream summaries; no values retained.
3. **Automatic research re-entry** — bounded snapshot/detect/apply service in
   `research_reentry.py`, wired into `CampaignLoopService` and the factory,
   creates missing investigations/hypotheses for new surfaces/Evidence during
   campaign rounds without granting execution authority.

## Operational integration map

```
Authorized program / offline or captured artifacts
  ├─ context import (HAR/OpenAPI/GraphQL/proto/WebSocket/Postman/Burp/...)
  └─ live recon (well-known/crawl/sitemap/bundles/metadata/browser)
        ↓ Evidence + Features + Leads + relationships
API/GraphQL/proto/WebSocket/browser intelligence
        ↓ correlation/risk/relationships/Lead-to-Hypothesis lifecycle
HypothesisEngine + technique knowledge + specialists + CapabilityRouter
        ↓ precise claims / NEEDS_CONTEXT preservation
Orchestrator / Campaign planner / CampaignLoop
        ↓ only Execution Engine authority (policy → permit → effect → approval)
Governed read-only / approval-bound execution / governed traffic replay
        ↓ Evidence
Deterministic verifiers → Critic → Review Panel → qualification → draft report
        ↓ learning/adaptive reassessment → bounded ResearchReentry in campaign loop
Researcher handoff / dashboard / CLI / audit trail
```

## Explicit remaining restrictions and genuine blockers

- **Governance-restricted (intentional):** no unrestricted shell/LLM agent
  loops, no external scanner orchestration, no active browser DAST or form
  submission, no unapproved gRPC/WebSocket active injection/CSWSH probing, no
  unrestricted external MCP execution, no auto-submission of reports, and no
  cloud-provider inventory without an authorized adapter/credentials.
- **Dependency-gated:** live GraphQL introspection requires an approved live
  request before `context import-evidence`; live WebSocket frame capture depends
  on Playwright MCP exposing frames; optional Playwright/OAST/external model
  providers and external research sources require explicit runtime dependencies
  and approvals. Direct five-system execution still lacks Xalgorix provider/LLM
  and external tools, RedAmon Docker/Neo4j/Postgres/LangGraph stack, Vigolium
  generated helper assets, and AgntX OpenCode runtime.
- **Partly future/architecture work:** binary Protobuf FileDescriptorSet parsing,
  dedicated gRPC transport/reflection probes, distributed multi-worker/queue
  service and multi-user tenancy, richer PDF/HTML/DOCX exports, and supply-chain
  dependency-manifest/CVE enrichment (requires external advisory data and a
  governed retrieval design). These are explicitly unverified, not claimed.

## Verification snapshot

- Practical benchmark: **17 scenarios / 119 tests, all PASS** (506.343s);
  protocol intelligence/stream scenario 0.948s; research re-entry/campaign
  scenario 0.500s.
- `scripts/verify_engines.py`: **14/14** checks passed.
- Class acceptance artifact regenerated and verified: **53 canonical / 53
  accepted-with-restrictions / 0 not accepted / 17 candidates**.
- Full regression suite `./scripts/test.sh`: **2682 tests OK (skipped=1)** in
  988.587s (307 jobs, 4 workers). The suite includes governance, scope/policy,
  approval/permit, Evidence integrity, live loopback, browser real-MCP,
  protocol intelligence, research re-entry, CLI/dashboard, documentation and
  architecture checks.
