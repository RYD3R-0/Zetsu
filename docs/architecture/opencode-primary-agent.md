# Zetsu Native OpenCode Primary Agent — Research Workflow Integration

**Date:** 2026-12-19  
**OpenCode:** 2.4.4 (V2 server plugin API)  
**Native plugin:** `opencode-plugin/` — 23 commands, 26 tools  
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
- Approval and activation remain researcher-controlled: the agent may prepare,
  explain and request explicit confirmation, but cannot fabricate researcher
  approval or activate/approve on its own.

## 2. Capability inventory → integration

| Zetsu capability | Real service/interface | Native OpenCode exposure |
|---|---|---|
| Runtime status/health/diagnostics | `authoritative_health_summary`, `platform_health_report`, `SystemHealthService` | `status`, `diagnostics_manage` |
| Engagement create/list/show/config/scope/assets/lifecycle | `Store`, `ProgramPolicyIngestor`, `AssetPrioritizer` | `engagement_manage` |
| Program policy/ROE ingest/analyze/review/reject/check | `ProgramPolicyIngestor`, `parse_policy` | `policy_manage` |
| Session binding/identity metadata/owner-only header files | `SessionBinder`, `session_import`, `session_profile`, `Store.create_account_session` | `bind_session`, `current_binding`, `session_identity_manage`, existing `live_request` header-file support |
| Autonomous campaign lifecycle and background start | `ResearchCampaignService`, `CampaignLoopService`, `DurableSchedulerService`, `ResearchReentryService` | `campaign_manage` |
| Live recon/hunt, context import, traffic analysis, browser opt-in | `LiveReconEngine`, `LiveStack`, `SurfaceImportService`, `ApiIntelligenceService`, `TrafficAnalysis` | `recon_manage` |
| Features/Leads/Hypotheses/Investigations/lineage/learning/re-entry | `Store` research tables, `ResearcherHandoffService`, `ResearchReentryService` | `research_state` |
| Capabilities/verifiers/execution operations/approval-bound probes | `CapabilityRouter`, `ClassReadinessRegistry`, `ExecutionEngine`, `ScenarioExecutionService`, `ParserPairAttemptService`, `GraphQLIntrospectionService`, `traffic_replay` | `execution_manage` |
| Approval inspection and researcher decision | `ApprovalCenter`, `Store` approvals, effect classification | `approval_manage`, existing `list_approvals`/`decide_approval` |
| Findings, verification, Critic, Review Panel, triage | `Store` findings/verifications/critic/panel, `derive_critic_review`, `ReviewPanel` | `finding_manage`, existing `engagement_summary` |
| Evidence redacted view/export | `EvidenceViewer`, `EvidenceAccessController` | `evidence_view`, existing `engagement_summary` |
| Draft reports and exports | `ReportWriter`, `report_formats.export_report` | `report_manage`, existing `report_show`/`report_export` |
| Model catalogue/assignment | `ModelCatalogue`, `AgentModelAssigner` | `models`, `assign_model`, `clear_model` |
| Dashboard start/open/health/stop/recover | `WebControlCenter` / `zetsu web serve` loopback server, shared SQLite/Evidence state | `dashboard_manage`, native `/zetsu-dashboard` command |
| Recovery and diagnostics | `RecoveryService`, `platform_health_report`, adapter boundary | `diagnostics_manage`, `execution_manage recovery` |
| Governed live request / approvals / kill switch | `build_live_stack`, `ExecutionEngine`, `LivePermitIssuer`, approvals/effect services | existing `live_request`, `execution_manage`, `approval_manage` |

## 3. Native commands

Existing commands remain: `zetsu-status`, `zetsu-bind`, `zetsu-summary`,
`zetsu-approvals`, `zetsu-decide-approval`, `zetsu-live-request`,
`zetsu-models`, `zetsu-assign-model`, `zetsu-report-show`,
`zetsu-report-export`, `zetsu-evidence-view`.

New native commands (JSON object argument unless noted):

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

The 12 new plugin tools expose validated action schemas documented in
`opencode-plugin/README.md`: `engagement_manage`, `policy_manage`,
`session_identity_manage`, `campaign_manage`, `recon_manage`, `research_state`,
`execution_manage`, `approval_manage`, `finding_manage`, `report_manage`,
`dashboard_manage`, `diagnostics_manage`.

Large structured results are emitted as complete compact JSON (never silently
truncated). All plugin handlers use fixed argv through `ZetsuRuntime` with
`shell: false`; no handler directly implements HTTP/browser/shell/scanner
execution. The plugin also exposes `zetsu opencode invoke --action <action>
--payload <JSON> --session-id <session>` for the typed backend adapter.

## 5. Complete researcher workflow

1. **Introduction / Stage 1:** `status` → explain onboarding; ask for written
   authorization/program policy, scope/ROE and identity needs; no invented scope.
2. **Preparation / Stage 2:** `engagement_manage create` (DRAFT only),
   `policy_manage ingest` (text or file), `policy_manage analyze` (scope,
   methods, headers, rate limits, prohibitions, ambiguities), validate scope
   and report incomplete prerequisites.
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
   governed verification/probe/replay paths.
6. **Verification / Stage 6:** inspect `finding_manage detail`; record
   deterministic `critic` and four-role `panel`; inspect verification outcomes,
   triage and Evidence; preserve negative/inconclusive results.
7. **Handoff / Stage 7:** `report_manage draft` through `ReportWriter`,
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
discovery/initialization, 23 native commands, existing governed flows,
session binding, model catalogue pagination/credential hygiene, restart and
missing-dependency diagnostics.

`scripts/qualify_opencode_workflow.py` runs a real isolated OpenCode profile
with the native `zetsu` Primary Agent against the controlled loopback
`BorealisFreightHandler` lab. The agent itself must call the real tools through
OpenCode; no tool response is mocked. It qualified 36/36 checks:

- runtime status, list, draft engagement creation, policy ingest/analyze,
  researcher review/activation, exact binding and identity metadata;
- live recon, background scheduler campaign start, monitoring, pause/resume
  events, pending decisions and recovery inspection;
- read-only governed GET Evidence, pending state-changing POST approval,
  refusal of unapproved placeholder approval, explicit researcher approval
  inspection/decision and exact approved POST delivered once;
- deep bounded live hunt producing 6 findings, 17 features, 27 leads, 148
  hypotheses, 261 Evidence records and 7 reports; deterministic Critic and
  Review Panel recording; draft report generation and SARIF/CSV/JUnit exports;
- redacted Evidence view, Dashboard start/health/clickable URL/stop with no
  duplicate server, and diagnostics doctor.

No external target was contacted. The only external service was the configured
OpenCode host model (`opencode/big-pickle`) for the real agent turns.

## 8. Honest limitations

- Automatic host browser opening from `dashboard_manage open` is not exposed by
  the installed OpenCode 2.4.4 API; the tool returns a valid signed clickable
  loopback URL and handoff instructions instead.
- Provider/model configuration and authentication are externally managed and
  untouched; the Primary Agent has no hardcoded model and inherits the session
  model. Zetsu's external model-provider execution remains
  `DISABLED_BY_POLICY`; OpenCode host model invocation is separate.
- Some advanced execution paths (browser DOM/flow probes) require a host
  browser MCP server and explicit opt-in; they fail closed when unavailable.
  OAST-based live probes require an explicitly started controlled receiver.
- Arbitrary engagement metadata editing is not a supported runtime operation;
  lifecycle transitions, policy review and scope validation are exposed rather
  than inventing a metadata-update API.
- Dashboard launch URLs are short-lived bounded-use capabilities; restart/open
  refreshes an expired link without changing authentication or loopback rules.
