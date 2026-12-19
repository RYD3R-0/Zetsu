# Zetsu Native OpenCode Primary Agent — Research Workflow Integration

**Date:** 2026-12-19  
**OpenCode:** 2.4.4 (V2 server plugin API)  
**Native plugin:** `opencode-plugin/` — 27 commands, 30 tools
**Primary Agent:** `zetsu` (`mode: primary`, project `default_agent: "zetsu"`, no model override)  
**Machine-readable workflow qualification:** [`reports/opencode-workflow-qualification-results.json`](../../reports/opencode-workflow-qualification-results.json)  
**Reproduction:**

```bash
PYTHONPATH=src python3 scripts/qualify_opencode_workflow.py \
  --agent-file /path/to/.opencode/agents/zetsu.md
```

## 1. Design and authority boundary

The native plugin is the communication bridge between the OpenCode Primary
Agent and Zetsu's real application services. The Primary Agent is the
researcher-facing conversational orchestration identity. Neither replaces the
Zetsu runtime's execution authority.

- Orchestrator remains the control plane; Execution Engine remains the sole
  execution authority.
- Scope/ROE, reviewed program policy, permits, operation-bound approvals,
  effect authorisation, Evidence integrity, engagement isolation, kill switch,
  Critic, four-role Review Panel and draft-only reporting remain enforced by
  the runtime.
- Plugin tools validate inputs, enforce session-to-engagement binding for
  engagement-scoped operations, use fixed argv (no shell), return structured
  JSON with no silent truncation, and never return credential values.
- The `zetsu` Primary Agent definition denies `shell`, `webfetch`, `websearch`,
  and `browser` tools so research operations cannot bypass Zetsu governance.
  Internet access for program pages and public methodology/writeup research is
  provided through the governed Zetsu tools (`program_manage`,
  `intelligence_manage`) rather than host bypasses.
- Approval and activation remain researcher-controlled: the agent may prepare,
  explain and request explicit confirmation, but cannot fabricate researcher
  approval or activate/approve on its own.

## 2. Capability inventory → integration

| Zetsu capability | Real service/interface | Native OpenCode exposure |
|---|---|---|
| Runtime status/health/diagnostics | `authoritative_health_summary`, `platform_health_report`, `SystemHealthService` | `status`, `diagnostics_manage` |
| Program-page discovery/onboarding from URL | `program_discovery.ProgramDiscovery`, `McpBrowserAdapter`/host Playwright MCP, `ProgramPolicyIngestor` | `program_manage extract/discover`, `/zetsu-program` |
| Engagement create/list/show/config/scope/assets/lifecycle | `Store`, `ProgramPolicyIngestor`, `AssetPrioritizer` | `engagement_manage` |
| Program policy/ROE ingest/analyze/review/reject/check | `ProgramPolicyIngestor`, `parse_policy` | `policy_manage` |
| Governed public-web research (DDR-03 generic path) | `external_research.PublicWebResearchProvider`, `ResearchGovernance` sanitisation/source registry | `intelligence_manage public_research` |
| RA18 methodology research / RA19 blind-spot / RA20 synthesis | `MethodologyResearchAgent`, `BlindSpotResearchAgent`/`BlindSpotResearchService`, `CrossAgentSynthesisService` | `intelligence_manage methodology_*`, `blindspot_*`, `synthesis_*` |
| Research sources/knowledge/novelty/promotion | `ResearchGovernance`, `ResearchStore` research knowledge lifecycle | `intelligence_manage research_*` |
| Learning knowledge search/explain/recommend/feedback | `LearningSystem`, `LearningAdvisor`, `ResearcherInterventionService` | `intelligence_manage knowledge_*`, `researcher_manage knowledge_feedback` |
| Playbooks, techniques, taxonomy governance | `PlaybookRegistry`, `TechniqueKnowledgeService`, `TaxonomyIntelligence` | `intelligence_manage playbooks_*`, `techniques_*`, `taxonomy_*` |
| RA17 specialist assignment/work products/follow-ups | `SpecialistOrchestrationService`, `SpecialistRoster` | `intelligence_manage specialists_*` |
| Events/coverage/handoffs/checkpoints/notifications/scheduler/controls/tools/effect/evidence export | `Store`, `CoverageService`, `CheckpointService`, `NotificationService`, `DurableSchedulerService`, `SharedToolCatalog`, `EffectAuthoriser`, `EvidenceViewer` | `runtime_manage` |
| Researcher-authenticated interventions/sessions/shared tool calls | `ResearcherInterventionService`, `ResearcherSessionService`, `SharedToolCatalog`, `LocalIdentityAuthority` | `researcher_manage` |
| Session binding/identity metadata/owner-only header files | `SessionBinder`, `session_import`, `session_profile`, `Store.create_account_session` | `bind_session`, `current_binding`, `session_identity_manage`, existing `live_request` header-file support |
| Autonomous campaign lifecycle and background start | `ResearchCampaignService`, `CampaignLoopService`, `DurableSchedulerService`, `ResearchReentryService` | `campaign_manage` |
| Live recon/hunt, context import, traffic analysis, browser opt-in | `LiveReconEngine`, `LiveStack`, `SurfaceImportService`, `ApiIntelligenceService`, `TrafficAnalysis` | `recon_manage` |
| Features/Leads/Hypotheses/Investigations/lineage/learning/re-entry and agent projection | `Store` research tables, `AgentEcosystem`, `ResearcherHandoffService`, `ResearchReentryService` | `research_state` (including `agents` projection of contracts/delegation/RA17 products/research outputs) |
| Capabilities/verifiers/execution operations/approval-bound probes | `CapabilityRouter`, `ClassReadinessRegistry`, `ExecutionEngine`, `ScenarioExecutionService`, `ParserPairAttemptService`, `GraphQLIntrospectionService`, `traffic_replay` | `execution_manage` |
| Approval inspection and researcher decision | `ApprovalCenter`, `Store` approvals, effect classification | `approval_manage`, existing `list_approvals`/`decide_approval` |
| Findings, verification, Critic, Review Panel, triage | `Store` findings/verifications/critic/panel, `derive_critic_review`, `ReviewPanel` | `finding_manage`, existing `engagement_summary` |
| Evidence redacted view/export | `EvidenceViewer`, `EvidenceAccessController` | `evidence_view`, existing `engagement_summary` |
| Draft reports and exports | `ReportWriter`, `ReportIntelligence` (local + governed RWA03 public reference research), `report_formats.export_report` | `report_manage` (`draft` optional `reference_research`), existing `report_show`/`report_export` |
| Model catalogue/assignment | `ModelCatalogue`, `AgentModelAssigner` | `models`, `assign_model`, `clear_model` |
| Dashboard start/open/health/stop/recover | `WebControlCenter` / `zetsu web serve` loopback server, shared SQLite/Evidence state | `dashboard_manage`, native `/zetsu-dashboard` command |
| Recovery and diagnostics | `RecoveryService`, `platform_health_report`, adapter boundary | `diagnostics_manage`, `execution_manage recovery` |
| Governed live request / approvals / kill switch | `build_live_stack`, `ExecutionEngine`, `LivePermitIssuer`, approvals/effect services | existing `live_request`, `execution_manage`, `approval_manage` |

## 3. Native commands

Existing commands remain: `zetsu-status`, `zetsu-bind`, `zetsu-summary`,
`zetsu-approvals`, `zetsu-decide-approval`, `zetsu-live-request`,
`zetsu-models`, `zetsu-assign-model`, `zetsu-report-show`,
`zetsu-report-export`, `zetsu-evidence-view`.

The 27 native commands now include (JSON object argument unless noted):

- `/zetsu-program {"action":"extract|discover","url":"https://..."}` — real rendered program-page discovery/onboarding.
- `/zetsu-intelligence {"action":"public_research|methodology_research|blindspot_review|synthesis_run|research_*|knowledge_*|playbooks_*|techniques_*|taxonomy_*|specialists_*", ...}`
- `/zetsu-runtime {"action":"events|coverage|checkpoints_create|control_status|...", ...}`
- `/zetsu-researcher {"action":"intervention_list|session_start|tool_call|...", ...}`
- `/zetsu-engagement {"action":"list|show|config|validate_scope|assets|create|activate|pause|await_researcher|resume|complete", ...}`
- `/zetsu-policy {"action":"ingest|list|analyze|show|review|reject|check", ...}`
- `/zetsu-session {"action":"profile_inspect|header_inspect|import_cookies|list|register", ...}`
- `/zetsu-campaign {"action":"list|show|status|start|run_round|pause|resume|stop|recover|pending|history|decisions", ...}`
- `/zetsu-recon {"action":"live_recon|live_hunt|import_context|context_report|traffic_analyze|browser", ...}`
- `/zetsu-research {"action":"overview|agents|features|leads|hypotheses|investigations|plans|attempts|lineage|relationships|learning|recon|search|handoff|reentry|reentry_trigger", ...}`
- `/zetsu-execution {"action":"capabilities|verifiers|operations_list|operation_show|recovery|scenario_prepare|scenario_execute|dom_probe|flow_probe|parser_pair_probe|graphql_introspect|traffic_replay", ...}`
- `/zetsu-approval {"action":"list|history|detail|decide", ...}`
- `/zetsu-findings {"action":"list|detail|critic|panel|triage_list|triage_get|triage_set", ...}`
- `/zetsu-report {"action":"list|show|profiles|revisions|status|draft|export", ...}`
- `/zetsu-dashboard [status|health|start|open|restart|stop|recover]`
- `/zetsu-diagnostics [doctor|adapters|recovery|environment|runtime_health]`

## 4. Native tools and schemas

Original 14 tools are preserved (`status`, `list_engagements`, `bind_session`,
`current_binding`, `engagement_summary`, `list_approvals`, `decide_approval`,
`live_request`, `models`, `assign_model`, `clear_model`, `report_show`,
`report_export`, `evidence_view`).

The 16 workflow plugin tools (30 total) expose validated action schemas
documented in `opencode-plugin/README.md`: `program_manage`,
`intelligence_manage`, `runtime_manage`, `researcher_manage`,
`engagement_manage`, `policy_manage`, `session_identity_manage`,
`campaign_manage`, `recon_manage`, `research_state`, `execution_manage`,
`approval_manage`, `finding_manage` (including `ask_impact`), `report_manage`,
`dashboard_manage`, `diagnostics_manage`.

Large structured results are emitted as complete compact JSON (never silently
truncated). All plugin handlers use fixed argv through `ZetsuRuntime` with
`shell: false`; no handler directly implements HTTP/browser/shell/scanner
execution. The plugin also exposes `zetsu opencode invoke --action <action>
--payload <JSON> --session-id <session>` for the typed backend adapter.

## 5. Complete researcher workflow

1. **Introduction / Stage 1:** `status` → explain onboarding; ask for the
   program URL or written authorization/policy, scope/ROE and identity needs; no
   invented scope. Given a program URL, call `program_manage discover` directly
   (real rendered browser fetch; static fallback only with honest warning) to
   create the DRAFT Engagement + DRAFT policy; never ask the researcher to
   copy-paste a program page while the governed fetch is available.
2. **Preparation / Stage 2:** `program_manage discover` or
   `engagement_manage create` (DRAFT only), `policy_manage ingest` (text/file)
   when supplied, `policy_manage analyze` (scope, methods, headers, rate
   limits, prohibitions, ambiguities), validate scope and report incomplete
   prerequisites. Use `intelligence_manage public_research` for public
   methodology/writeup context under DDR-03 governance.
3. **Review & activation / Stage 3:** present configuration/restrictions; only
   after explicit researcher review call `policy_manage review`; only with exact
   confirmation call `engagement_manage activate`; inspect resulting state.
4. **Initialization / Stage 4:** `bind_session`, `session_identity_manage`
   (owner-only profile/header validation or cookie export import into new
   owner-only file), prepare/start `campaign_manage` or `recon_manage`.
5. **Autonomous research / Stage 5:** `campaign_manage start` detaches a
   scheduler worker through the existing CampaignLoop/Orchestrator; poll
   `status/pending/show/decisions`, pause/resume/stop/recover, inspect
   `research_state` and trigger bounded re-entry. `recon_manage live_recon` and
   `live_hunt` use the real Execution Authority; `execution_manage` exposes
   governed verification/probe/replay paths. Coordinate RA17 specialists via
   `intelligence_manage specialists_*`, run RA18 `methodology_research`, RA19
   `blindspot_review` and RA20 `synthesis_run`, and use
   `intelligence_manage public_research` for sanitised public intelligence.
6. **Verification / Stage 6:** inspect `finding_manage detail`; record
   deterministic `critic` and four-role `panel`; inspect verification outcomes,
   triage and Evidence; preserve negative/inconclusive results.
7. **Handoff / Stage 7:** `report_manage draft` through `ReportWriter` (set
   `reference_research: true` when governed public writing/PoC-presentation
   references are useful; they are cited as untrusted advisory provenance with
   URL/trust/quality metadata and are never Evidence for the finding),
   `report_manage export` to supported formats (redacted, draft-only),
   `evidence_view`, `diagnostics_manage`, and `dashboard_manage open` to present
   the signed clickable loopback Dashboard URL.

## 6. Dashboard integration

`dashboard_manage` and `/zetsu-dashboard` check for an existing tracked
loopback instance, start `python -m research_core web serve` only when needed,
wait for `/health` and the newly written owner-only signed launch URL, and
return:

- `running`, `healthy`, `pid`, `port`, `base_url`;
- `url` (bounded-use signed clickable loopback launch link);
- health payload, `clickable_url_available`;
- `open_supported_by_opencode: false` plus clear handoff text, because the
  installed OpenCode 2.4.4 server API does not expose a host browser-open call;
  the plugin presents the clickable local URL instead of inventing one.

`restart` stops the tracked process before starting a replacement; `stop` only
signals a PID whose `/proc` command line matches the tracked Zetsu `web serve`
for the same data directory; `recover` handles stale/dead state without
duplicating a live server. Loopback binding and Dashboard authentication are
never weakened. Dashboard state is read from the same SQLite store, Evidence
store, services and DashboardService as the plugin.

## 7. Qualification summary

`scripts/qualify_opencode_plugin.py` verifies clean-profile plugin
discovery/initialization, 27 native commands, existing governed flows,
session binding, model catalogue pagination/credential hygiene, restart and
missing-dependency diagnostics: **57/57 PASS**.

`scripts/qualify_opencode_workflow.py` runs a real isolated OpenCode profile
with the native `zetsu` Primary Agent against the controlled loopback
`BorealisFreightHandler` lab. The agent itself must call the real tools through
OpenCode; no tool response is mocked. It passed **45/45 checks**:

- runtime status, list, draft engagement creation, policy ingest/analyze,
  researcher review/activation, exact binding and identity metadata;
- live recon, background scheduler campaign start, monitoring, pause/resume
  events, pending decisions and recovery inspection;
- read-only governed GET Evidence, pending state-changing POST approval,
  refusal of unapproved placeholder approval, explicit researcher approval
  inspection/decision and exact approved POST delivered once;
- deep bounded live hunt producing 6 findings, 17 features, 27 leads, 148
  hypotheses, 261 Evidence records, 17 investigations and 7 reports;
  deterministic Critic and Review Panel recording; draft report generation and
  SARIF/CSV/JUnit exports;
- redacted Evidence view, Dashboard start/health/clickable URL/stop with no
  duplicate server, and diagnostics doctor;
- real rendered program-page `program_manage extract`/`discover` through the
  host Playwright MCP (static fallback with warning), creating a DRAFT
  engagement + DRAFT policy from the page and leaving it non-activated;
- real governed `intelligence_manage public_research` returning external public
  sources with DDR-03 sanitisation and advisory-only provenance (never Evidence
  or target contact);
- RA17 specialist assignment/production/consumption, RA18 external methodology
  research, RA19 external blind-spot review, RA20 synthesis, knowledge
  recommendation, signed checkpoint creation, runtime events/control status and
  researcher-authenticated intervention listing.

No external target was contacted. The only external services were the configured
OpenCode host model (`opencode/iceman-free`) for the real agent turns and the
public methodology sources retrieved by the governed public-research provider.

## 8. Explicit boundaries and external prerequisites

These are enforced controls or host prerequisites, not missing agent capabilities:

- **Researcher authorization:** policy review, exact `ACTIVATE <engagement_id>`,
  state-changing operation approvals, APPROVER knowledge/Playbook/taxonomy
  promotions and researcher interventions require the researcher's explicit
  instruction. The agent prepares, explains and executes the exact requested
  step; it never fabricates authorization.
- **DDR-03 public-web research:** generic sanitised public queries are active
  through `intelligence_manage public_research`, the RA18/RA19 agents and the
  optional `report_manage draft` `reference_research` path (RWA03). The outbound
  query strips engagement identifiers/hosts/feature names; results are untrusted
  advisory provenance and never Evidence or auto-promoted methodology.
  Engagement-specific external research remains disabled by the DDR-03
  activation gate.
- **Live target execution:** governed GET/HEAD and exact approval-bound
  state-changing requests remain inside the Execution Authority; browser
  DOM/flow probes require the host-declared browser MCP server and explicit
  loopback opt-in, and OAST probes require an explicitly configured controlled
  receiver.
- **Host browser opening:** OpenCode 2.4.4 exposes no host browser-open API;
  `dashboard_manage open` returns the valid signed clickable loopback launch
  URL and presents it for the host browser. Dashboard authentication and
  loopback binding are never weakened.
- **Provider/model configuration:** externally managed and untouched; the
  Primary Agent has no model override. Zetsu's external model-provider execution
  remains `DISABLED_BY_POLICY`; OpenCode host model invocation is separate.
- **Dashboard URLs:** short-lived bounded-use capabilities; `open`/`restart`
  refreshes an expired link without changing auth or loopback rules.
