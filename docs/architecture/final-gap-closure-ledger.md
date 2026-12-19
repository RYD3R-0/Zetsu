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
| Canonical 53-class verification and truthful coverage | `taxonomy.py`, `class_verifiers.py`, `access_verifiers.py`, `claim_integrity.py`, `live_class_attempt.py`, `coverage.py`, `vulnerability_coverage.py` | COMPLETE_AND_VERIFIED | All 53 canonical classes are accepted-with-restrictions; 42 live classes exercise 30 read-only and 12 approval-bound state-changing paths. Verification remains deterministic, Evidence-bound and fail-closed; Coverage counts are not inflated by registration or schema parsing. Post-`15c07a5` qualification aligned AZ-06 coverage with its shared live verifier runtime and routed INJ-01/02/04 conclusion adequacy through their specialized verifiers. |
| Critic, Review Panel and draft report lifecycle | `verification.py`, `review_panel.py`, `review_agent.py`, `reporting.py`, `report_library.py`, `report_render.py` | COMPLETE_AND_VERIFIED | Derived critic floor cannot be cleared by payload; role-separated panel; reports remain drafts behind researcher approval. |
| Live recon / attack surface: well-known paths, sitemap, crawl, bundles, wordlist, wildcard DNS, metadata | `live_recon.py`, `recon_metadata.py`, `js_analysis.py`, `technology.py`, `local_resolver.py`, `live_sender.py` | COMPLETE_AND_VERIFIED / GOVERNANCE_RESTRICTED | GET/HEAD bounded; same-origin only; soft-404 calibration; secret values scrubbed; HTML form/input/link/manifest/robots/OpenAPI metadata now analyzed and converted to Leads/Evidence. No automatic fetch of robots-disallowed/manifest paths; wildcard DNS only under wildcard scope. Post-`15c07a5` black-box qualification fixes preserve same-origin redirect requested paths while recording the final served path, deduplicate Features across discovery mechanisms, probe bundle WebSocket paths read-only into Features, and record bounded observed-surface security assumptions so Feature Review can evaluate live surfaces honestly. |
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
| Automatic research re-entry | `research_reentry.py`, `campaign_loop.py`, `factory.py` | COMPLETE_AND_VERIFIED | Bounded snapshot/detect/apply over new Features/Leads/Evidence creates missing investigations and hypotheses through existing engines, audits `RESEARCH_REENTRY_APPLIED`, is idempotent/bounded, grants no execution authority, and is invoked after campaign rounds. The post-`15c07a5` qualification exercised a real `CampaignLoopService`/`ResearchCampaignService` round with a late-discovered lab surface, creating one investigation and four hypotheses with `execution_authorized=false`. |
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

## Operational black-box qualification closure (post-`15c07a5`)

A controlled operational qualification was executed on two previously unseen
loopback applications built in `lab/qualification_apps.py`:
`BorealisFreightHandler` (server-rendered HTML, JS bundle, cookie sessions,
robots/sitemap metadata, REST order resource and WebSocket 405 surface) and
`HeliosChatHandler` (SPA shell, browser-rendered forms/routes, bundle API,
GraphQL/WebSocket 405 surfaces, cookie/bearer sessions and server-rendered
welcome/redirect routes). The runner `scripts/run_operational_qualification.py`
created each Engagement from its origin URL only, activated it, ingested and
reviewed a GET/HEAD/POST program policy, supplied owner-only `0600` session
files, and ran the real `zetsu live hunt --resume --draft-reports` CLI (with
browser opt-in for Helios). No schemas, HAR files, endpoint inventories or
attack-surface records were imported. Runtime state and encrypted Evidence were
inspected after the run, and one real campaign round exercised
`ResearchReentryService` on a late-discovered endpoint (`/shipments/audit`).

Qualification-discovered defects fixed:

| ID | Defect | Fix / regression coverage |
|---|---|---|
| QF-01 | Same-origin redirects replaced the requested path with the final target path, hiding redirect endpoints. | Preserve requested URL alongside final URL; same-origin endpoint keeps requested path (cross-host keeps served path). `tests/test_qualification_defects.py` + existing redirect provenance test. |
| QF-02 | The same endpoint discovered via crawl/sitemap/bundle produced duplicate Features. | Deduplicate Feature creation by `(application_id, requested_path)`. |
| QF-03 | Bundle WebSocket paths were ignored by probing/planning. | Read-only GET probe of safe bundle WebSocket paths; handshake-required statuses become WebSocket Features. |
| QF-04 | Independent injection verification stopped on the first baseline exchange. | Evaluate all mapped exchanges, preferring VULNERABLE over an early baseline NOT_VULNERABLE. |
| QF-05 | INJ-01/02/04 conclusion adequacy ignored their specialized verifier modules. | Route conclusion adequacy through the specialized injection verifier; INJ-01 reaches CONFIRMED conclusion. |
| QF-06 | Novelty review treated distinct subclasses at one endpoint as duplicates. | Compare subclass identity from claim scope when present (INJ-01 vs INJ-09; AZ-01/AZ-04/AZ-06). |
| QF-07 | Live observations omitted security assumptions, forcing Feature Review to `UNDERSTANDING_INVALID` and blocking pipeline reporting. | Record bounded observed-surface assumptions in live recon/browser Evidence; pipelines now qualify/report honestly. |
| QF-08 | AZ-06 had a live verifier/runtime but coverage vector stayed NOT_IMPLEMENTED, aborting report drafting after verification. | Declare AZ-06 integration-tested coverage consistent with readiness/AZ-01/AZ-04 shared runtime. |

Qualification result: **11/11 seeded findings confirmed** (9 Borealis + 2
Helios), **0 false positives, 0 false negatives, 0 safe controls confirmed**,
**11/11 REPORTABLE findings** with independent VERIFIED verification, critic
NO_OBJECTION, all four review-panel roles PASS and READY draft reports; 314
hypotheses, 328 plans, 189 attempts, 31 feature paths, 518/518 Evidence records
decrypted and digest-verified, 0 sweep-skipped items, and 1 real campaign
re-entry event (`execution_authorized=false`). All 523 execution operations were
read-only (479 ALLOW/COMPLETED, 44 policy DENY/BLOCKED_BY_POLICY); no approvals
or effect authorisations were consumed and no report was auto-submitted.
Qualification wall time was 27.7s (child max RSS 198856 KB). Full details are
in `docs/architecture/operational-qualification-report.md` and
`reports/operational-qualification-results.json`.

Verification for this closure batch: `scripts/verify_engines.py` **14/14**,
`scripts/architecture_registry.py --check` OK, targeted regression suite
**284 tests OK**, and full `./scripts/test.sh` **2689 tests OK (skipped=1)** in
723.881s (308 jobs, 4 workers).
The class acceptance matrix remains **53 canonical / 53
accepted-with-restrictions / 0 not accepted / 17 candidates**. Explicit
restrictions remain: controlled loopback labs only (no external-target or
competitor-equivalent benchmark), 17 of 53 classes live-attempted with 10
confirmed and 36 not exercised black-box, read-only live probes (no live
state-changing approvals consumed), one browser identity, and draft reports
only. See the qualification report for the complete 53-class matrix and
pre-bounty checklist.

Delivery commit: `dc1dd3612066cd8c6bf045b5a9d834a0f3dfaad4` (`dc1dd36`) on top of baseline `15c07a5`; no push performed.

## Full 53-class operational qualification closure (post-`255f53d`)

A second controlled qualification layer closes the class-coverage and state-changing
approval gaps left by the unfamiliar-app black-box run:

* **Live 42-class matrix** — the real live pipeline (deep live recon -> hypotheses ->
  methodology live engine -> policy gateway/permit/effect path -> live-class executor
  -> deterministic verifiers) is exercised against the 55-seed / 54-control precision
  lab. `scripts/run_full_class_qualification.py` performs the real researcher loop,
  approving exact operation fingerprints between passes; 12 approval-bound
  state-changing classes execute only after those approvals. Result: **42/42 live
  classes**, **55/55 seeds confirmed**, **54/54 controls tested**, **0 controls
  confirmed**, 95 consumed state-changing approvals, 2,680 operations
  (2,585 READ_ONLY / 95 STATE_CHANGING; 162 policy-denied requests blocked before send),
  and 2,606/2,606 Evidence records verified.
* **Specialized 11-class workflows** — `lab/specialized_lab.py` plus the real services
  exercise AUTH-05 cookie-session lifecycle, INJ-03 real Playwright DOM probe, INJ-10
  real Playwright client-flow probe, SRF-02 approval-bound OAST XXE body, BRW-05 native
  loopback CL.TE parser pair and BL-01..BL-06 governed scenario runner. All **11/11
  workflows** completed with positive `VULNERABLE` and negative non-`VULNERABLE`
  controls; exact approvals were prepared, decided and consumed; the browser adapter
  is the host-declared real Playwright MCP server.
* **Combined coverage** — **53/53 canonical classes** exercised (**66/66 positive
  controls confirmed, 0 confirmed negative controls**); **2,659/2,659 encrypted
  Evidence records** passed integrity read-back (0 failures); **122 exact approvals
  created / 121 consumed** (one approved approval remained unused by any sent request);
  real end-to-end duration **195.864s** (child max RSS 197,624 KB).
* **Multi-identity browser session check** — two authenticated Playwright identity
  sessions (`ops-alpha`, `ops-beta`) each rendered only their own identity marker and
  not the other's; encrypted check Evidence verified 2/2.
* **Reliability soak** — the local mock soak passed with **2/2 cycles OK** (cycle 1:
  9.661s, 9,782,284 DB bytes, 4,412,520 allocated, 10 findings; cycle 2: 9.274s,
  9,831,604 DB bytes, 4,444,080 allocated, 10 findings; RSS 192,012 KB), growth checks
  evaluated and clean.
* **Regression coverage** — added `tests/test_full_class_qualification.py` (specialized
  lab identity routes, scenario body conversion, all non-browser specialized workflows
  positive/negative and approval/evidence checks); the full-class runner and existing
  42-class precision/specialized tests cover the rest.

Artifacts: `lab/specialized_lab.py`, `scripts/run_full_class_qualification.py`,
`tests/test_full_class_qualification.py`, `reports/full-class-qualification-results.json`
and `docs/architecture/full-class-qualification-report.md`. The earlier unfamiliar-app
black-box qualification (`docs/architecture/operational-qualification-report.md`) still
records 11/11 seeds on two previously unseen loopback apps across 10 confirmed
subclasses; all 53 classes now have controlled loopback qualification evidence.

Delivery commit: `77c38e075a2f663d5f68d3d644fac98923c763c8` (`77c38e0`) on top of `255f53d`; no push performed.

Honest remaining scope limits: external-target benchmarking and direct five-system
competitor execution still require an authorized external target and configured
competitor provider/LLM + Docker/graph-stack + generated-asset + runtime dependencies;
unfamiliar-app black-box breadth remains 10 confirmed subclasses; direct report
submission and unrestricted active browser/DAST behavior remain intentional governance
restrictions.

Verification: full suite `./scripts/test.sh` **2692 tests OK (skipped=1)** in
752.633s (308 jobs, 4 workers), `scripts/verify_engines.py` **14/14**, architecture registry OK,
class acceptance matrix OK (53 canonical / 53 accepted-with-restrictions / 17
candidates).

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
- Post-`15c07a5` operational qualification closure: two unfamiliar loopback
  black-box apps, 11/11 seeds confirmed, 0 false positives/false negatives/control
  confirmations, 11/11 REPORTABLE with panel PASS + READY drafts, 518/518
  Evidence integrity checks, 1 real campaign research re-entry; full suite
  **2689 tests OK (skipped=1)** in 723.881s (308 jobs, 4 workers);
  `verify_engines.py` **14/14**; architecture
  registry OK; class acceptance remains 53 accepted-with-restrictions / 17
  candidates. Restrictions are recorded in
  `docs/architecture/operational-qualification-report.md`.
- Post-`255f53d` full 53-class controlled closure: **53/53 classes**, 55/55 live
  seeds, 54/54 live controls with 0 confirmed, 11/11 specialized workflows, 66/66
  positive controls / 0 negative confirmations, 2,659/2,659 Evidence verified,
  122 approvals created / 121 consumed, real two-identity browser check, 2-cycle soak
  OK; full suite **2692 tests OK (skipped=1)** in 752.633s (308 jobs, 4 workers). See
  `docs/architecture/full-class-qualification-report.md`.

## Capability convergence closure (post-`c95233a`, 2026-12-19)

Implementation commits: `26b801b` (six capability batches), `77f63f7` (GraphQL
introspection research re-entry + convergence qualification runner), `87f7b0b`
(runner records repository state). The exhaustive per-capability inventory and
final dispositions are in
`docs/architecture/competitor-capability-convergence-ledger.md`; progress/restart
state is archived at `archive/development-history/development-notes/competitor-capability-convergence-progress.md`.

### Newly implemented and practically verified convergence capabilities

| Area | Implementation / runtime path | Practical qualification | Disposition |
|---|---|---|---|
| Multi-format report exports | `src/research_core/report_formats.py`; `reports export --format markdown/json/html/pdf/sarif/csv/junit`; dashboard `/report?download=` links. Dependency-free ASCII PDF; SARIF 2.1.0; CSV; JUnit; secret-pattern redaction applied consistently across all formats including Markdown/JSON/HTML; HTML escaping preserved. | `tests/test_report_formats.py` (8 tests); convergence qualifier `report_formats` PASS (all 7 formats; SARIF/CSV/JUnit parsed; PDF valid; secret redacted). | **Closed / operational local export** — no auto-submission or outbound notifications. |
| Offline recon inventory import | `src/research_core/recon_inventory.py`; auto-detected by `context import`; supports host/subdomain lists, DNS JSON/JSONL/text records (A/AAAA/CNAME/MX/NS/SRV/CAA/TXT), httpx JSON/JSONL, Nmap XML; scope and reviewed policy filtering; encrypted Evidence + Assets/Applications/Features/Leads/relationships; CLI triggers bounded research re-entry. TXT/query/header/body values withheld. | `tests/test_recon_inventory.py` (7 tests); convergence qualifier `recon_inventory` PASS (4 imports, 4 Evidence records, 7 Features/Leads/Investigations, 28 hypotheses; POST policy refusal/out-of-scope; secret strings absent). | **Closed for offline/operator-supplied recon artifacts** — active external scanner/OSINT orchestration remains rejected/dependency-gated. |
| Binary Protobuf FileDescriptorSet | `src/research_core/protobuf_descriptor.py` pure-Python bounded wire decoder + deterministic proto source -> existing `protocol_intelligence` analysis; `.pb/.desc/.protoset/.pbset` auto-detected in `context import`; protocol Features/Leads/correlation/NEEDS_CONTEXT hypotheses. | `tests/test_protobuf_descriptor.py` (3 tests); convergence qualifier `protobuf_descriptor` PASS (3 Features, 11 Leads, 3 Investigations, 23 hypotheses, malformed descriptor refused). | **Closed** for offline descriptor analysis; live gRPC invocation/reflection remains dependency/governance-gated. |
| Governed GraphQL introspection workflow | `src/research_core/graphql_introspection.py`; `live graphql-introspect` (`--prepare-only`; approval-bound POST; single execution; schema import; research re-entry; replay refusal); `graphql_protocol.py` recognizes exact standard introspection body while preserving STATE_CHANGING POST approval policy and existing read-only/mutation tests. | `tests/test_graphql_introspection.py` (4 tests); convergence qualifier `graphql_introspection` PASS (0 requests pending, 1 after approval, 20 hypotheses after re-entry, approval consumed, replay refused, header secret absent from plan). | **Closed** for standard introspection convenience under existing authority/approval; live gRPC/WS active probing not added. |
| Response differential robustness | `src/research_core/response_differential.py` hash-only introduced-content token multiset + endpoint volatility/stability sampler; integrated into `traffic_replay.replay_traffic_event` diff Evidence (`introduced_content`); `tests/test_traffic_replay.py` asserts no raw values retained. | `tests/test_response_differential.py` (9 tests); convergence qualifier `traffic_replay_and_volatility` PASS (replay through authority/Evidence/lead; introduced tokens/ratio; STABLE vs VOLATILE; raw token absent from diff Evidence). | **Closed** as advisory verification robustness; no raw token/body retention. |
| Origin-scoped cookie session import | `src/research_core/session_import.py`; `live session-import` parses Playwright/Chrome storage JSON and Netscape cookies, dot-boundary host matching, expiry/header-injection/symlink/overwrite refusal, owner-only `0600` Cookie header output; origin must be in scope; values never echoed. | `tests/test_session_import.py` (7 tests); convergence qualifier `session_cookie_import` PASS (matched cookie only, mode 0600, secret absent from stdout, out-of-scope origin refused without file). | **Closed** as credential-conscious equivalent of competitor session/profile import; live automated login/reauth loops remain governance-restricted. |
| Platform dependency doctor | `src/research_core/platform_health.py`; `environment doctor` checks Python/cryptography/SQLite/Evidence/DNS/OAST/browser MCP/report formats/local provider/GraphQL/descriptor; reports missing optional deps, external configuration and disabled-by-policy statuses with guidance; no network/secrets. | `tests/test_platform_health.py` (3 tests); convergence qualifier `platform_health` PASS (`READY_WITH_DISABLED_EXTERNAL_FEATURES`, core ready, browser READY with declared command, external statuses disabled, no network). | **Closed** as operational health/dependency diagnostics; external provider adapter onboarding remains an explicit dependency-governance item. |
| Verification/qualification integration and broker env fix | `scripts/verify_engines.py` extended with 4 convergence checks; `scripts/run_convergence_qualification.py` runs 9 qualified local checks including fresh two-app unfamiliar black-box qualification and committed 53-class reference verification; `broker_client.py` now explicitly propagates the package parent path in child `PYTHONPATH` so script-launched callers without caller `PYTHONPATH` can still start the authorization broker (previously the broker failed closed and mock operations lost Evidence). | `tests/test_broker_lifecycle.py` regression test; `verify_engines.py` **18/18 PASS** directly (without caller `PYTHONPATH`); convergence qualification **9/9 PASS** (0 failures, ~40s, RSS ~198 MB; black-box 11/11 seeds, 0 FP/FN/controls, 11 reportable, 518/518 Evidence); full regression recorded in final report/progress. | **Closed for selected convergence program**; remaining external/governance/candidate-class items listed in convergence ledger. |

### Explicit remaining scope after convergence

- **Still dependency/governance-gated (not claimed operational):** live gRPC
  reflection/unary calls, live WebSocket active-frame/CSWSH probing, real-time
  browser WebSocket frame capture when host MCP lacks frame support, external
  model-provider HTTP adapter/credentials, external OSINT/cloud inventory, and
  non-canonical emerging candidate classes requiring DDR-02 taxonomy approval
  plus dedicated verifier/transport design (JWT validation weakness, TLS posture,
  subdomain takeover, supply-chain/SBOM, CRLF/email header injection,
  rate-limit/brute-force, HTTP parameter pollution, full prototype-pollution
  verification).
- **Intentionally rejected / governance boundary:** unrestricted shell/LLM agent
  loops, external scanner/Kali orchestration, active browser DAST/form
  submission, unapproved active protocol injection, unrestricted external MCP
  execution, automatic report submission/outbound notifications, permissive
  scope/ROE defaults, LLM-only finding promotion, copying competitor
  source/corpora, cloud credential harvesting without approved adapter, and
  multi-tenant/distributed platform as incidental scope.
- **Preserved architectural identity:** Orchestrator control plane, Execution
  Authority sole execution path, mandatory scope/ROE/reviewed policy/allowlist,
  single-use permits, operation-bound approvals consumed at effect boundary,
  recovery requirements and uncertain-write poisoning, encrypted hash-chained
  Evidence, engagement isolation, Critic/Review Panel, researcher report
  authority, and no unrestricted external tool/agent loops.
