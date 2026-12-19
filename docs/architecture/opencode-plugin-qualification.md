# Zetsu OpenCode Plugin Qualification

**Date:** 2026-12-19  
**Installed OpenCode version:** `2.4.4` (official v2 server plugin API, verified
against local official plugin/config documentation and the running service's
`/openapi.json` + `/api/plugin` / `/api/command` routes)  
**Machine-readable result:** [`reports/opencode-plugin-qualification-results.json`](../../reports/opencode-plugin-qualification-results.json)  
**Reproduction:**

```bash
PYTHONPATH=src python3 scripts/qualify_opencode_plugin.py
```

## Verdict

**PASS — 57 / 57 checks passed, 0 failures**, in an isolated clean temporary
OpenCode profile on Zetsu's final release tree. The qualification used the real
installed OpenCode `2.4.4` service, the repository's plugin package, the real
Zetsu CLI/runtime and a controlled loopback HTTP application; no normal user
OpenCode configuration was modified and no external target was contacted.

The only external service contacted was the OpenCode free model provider
(`opencode/iceman-free`) for the explicit real-model tool-call check.

## Integration architecture (mechanisms distinguished)

Zetsu integrates with OpenCode through two mechanisms, both using supported
documented interfaces:

1. **Native OpenCode 2.x server plugin package** — `opencode-plugin/`
   - `package.json`: ESM package `zetsu-opencode-plugin` v1.0.0, `exports: {".":
     "./src/index.js"}`, no runtime npm dependencies, Node built-ins only,
     compatible with OpenCode 2.4.x.
   - `src/index.js`: default export `{ id: "zetsu", async setup(ctx) }` using the
     plugin server lifecycle (`ctx.command.transform`, `ctx.tool.transform`,
     `ctx.session.synthetic`, `ctx.storage.set`, `ctx.options`,
     `ctx.location`, cleanup return from `setup`). It registers 27 native
     OpenCode commands and the `zetsu` tool namespace (30 tools). It has no HTTP
     client, shell runner, scanner or alternate execution path: every action
     invokes the installed Zetsu CLI executable with a fixed argv array
     (`shell: false`).
   - `src/runtime.js`: discovers the Zetsu CLI from plugin option `zetsuBinary`,
     `ZETSU_BIN`, `PATH`, or a sibling `scripts/zetsu` of a source checkout
     (no hardcoded machine paths); probes readiness once at plugin load with
     `zetsu --help`; reports actionable diagnostics when missing; executes
     one-shot Zetsu CLI commands with bounded timeouts and parsed JSON output.
     It spawns no long-lived child and no per-event runtime.
   - **Discovery:** configured in `opencode.jsonc` under `plugins` as a local
     package directory (body optionally accepts `zetsuBinary`/`dataDir`). The
     plugin package can also be specified via OpenCode's supported package
     specifier mechanism; the local directory configuration is the path
     exercised by this qualification.
2. **Dashboard OpenCode session binding** — `src/research_core/opencode_bridge.py`
   reads only documented OpenCode HTTP API metadata (`/api/info`,
   `/api/session`) through `opencode api` service discovery to identify the
   bound session on the local dashboard. It does not read conversation content
   or infer a target from prompts. The new backend `opencode` CLI service
   (`src/research_core/opencode_integration.py`) composes this binder with the
   real Store/ModelCatalogue/AgentModelAssigner for the plugin.

The plugin is a governed control surface, not an executor. Engagement-scoped
plugin actions first verify the invoking OpenCode session is explicitly bound to
the requested engagement in Zetsu's durable `runtime_bindings` table (refusing
unbound, unknown and cross-engagement sessions). The actual request/operation is
then delegated to the established Zetsu runtime path, where scope/ROE, reviewed
policy, permits, effect authorisation, operation-bound approvals, Evidence,
critic/panel/report gates and kill switch remain authoritative.

### Plugin commands

Existing: `zetsu-status`, `zetsu-bind`, `zetsu-summary`, `zetsu-approvals`,
`zetsu-decide-approval`, `zetsu-live-request`, `zetsu-models`,
`zetsu-assign-model`, `zetsu-report-show`, `zetsu-report-export`,
`zetsu-evidence-view`.

Native research operations added: `zetsu-engagement`, `zetsu-policy`,
`zetsu-session`, `zetsu-campaign`, `zetsu-recon`, `zetsu-research`,
`zetsu-execution`, `zetsu-approval`, `zetsu-findings`, `zetsu-report`,
`zetsu-dashboard`, `zetsu-diagnostics`.

### Plugin tools (`zetsu` namespace)

Original 14: `status`, `list_engagements`, `bind_session`, `current_binding`,
`engagement_summary`, `list_approvals`, `decide_approval`, `live_request`,
`models`, `assign_model`, `clear_model`, `report_show`, `report_export`,
`evidence_view`.

Native workflow tools added: `engagement_manage`, `policy_manage`,
`session_identity_manage`, `campaign_manage`, `recon_manage`, `research_state`,
`execution_manage`, `approval_manage`, `finding_manage`, `report_manage`,
`dashboard_manage`, `diagnostics_manage`.

The complete real-agent workflow qualification is documented in
[opencode-primary-agent.md](opencode-primary-agent.md), with machine-readable
results in `reports/opencode-workflow-qualification-results.json`.

## Clean-profile qualification procedure

The runner (`scripts/qualify_opencode_plugin.py`) creates a temporary directory
with owner-only permissions and isolated `HOME`/`XDG_CONFIG_HOME`/
`XDG_DATA_HOME`/`XDG_STATE_HOME`/`XDG_CACHE_HOME`, strips host credential
environment variables, configures the plugin package in that isolated
`opencode.jsonc`, starts an OpenCode background service on an ephemeral port,
and uses OpenCode's own HTTP API (`/api/plugin`, `/api/command`, `/api/session`,
`/api/session/{id}/command`, `/api/session/{id}/inbox`) to drive everything.
The loopback HTTP target is a controlled local application created by the
runner; the Zetsu engagement is created and activated with a reviewed GET/POST
program policy against that loopback origin only.

## Check results (57/57 PASS)

### Discovery, initialization, status health consistency and native commands (7 checks)

- `plugin_discovered_and_active` — `/api/plugin` shows plugin id `zetsu`, source
  local directory, state `active`.
- `native_commands_registered` — `/api/command` lists all 27 expected
  `/zetsu-*` commands in addition to built-ins.
- `status_command_executes` — `/zetsu-status` invoked through OpenCode's
  session command route returns a real Zetsu status document.
- `status_reports_host_service` / `status_reports_runtime_ready` — status reports
  OpenCode service reachable with version `2.4.4`, data directory in the
  isolated Zetsu state path, live transport enabled, and runtime ready.
- `status_health_matches_cli_health` — `/zetsu-status` `runtime.local_health`
  equals the `zetsu health` CLI payload exactly (`PASS`) and reports contract
  `zetsu.local-health.v1`, closing the partial-health false-WARN defect.
- `status_distinguishes_optional_and_disabled_platform_capabilities` — the
  shared health contract exposes platform core failures, optional gaps and
  policy-disabled external capabilities separately; the clean profile has zero
  core failures while `external_model_providers` and `external_mcp_tools`
  remain `DISABLED_BY_POLICY` (never converted into a core failure).

### Session binding and engagement context (5 checks)

- `bind_command_succeeds` and
  `bind_state_confirmed_and_engagement_matches` — `/zetsu-bind <engagement>`
  confirms the session through the running OpenCode service and records
  `state=CONFIRMED` for the exact engagement id.
- `summary_command_executes` and `summary_reports_persisted_context` — the
  bound session reads persisted engagement counts/findings/reports.
- `unbound_session_refused` — a second session without a binding is refused
  before any engagement-scoped action.
- `cross_engagement_operation_refused` — the bound session is refused when it
  names a different engagement.
- `invalid_engagement_bind_refused` — binding a nonexistent engagement is
  refused with an explicit error.

### Model/provider catalogue and assignment (17 checks)

- `models_command_executes`, `models_contract_and_page_metadata_present`,
  `models_providers_include_available_and_unavailable_reasons` — the plugin
  returns contract `zetsu.model-catalogue.v1` with deterministic page metadata,
  total counts, all providers, unavailable reasons (missing credential name)
  and `external_model_execution: DISABLED_BY_POLICY`.
- `models_large_structured_page_is_untruncated_valid_json` — the isolated
  qualification catalogue includes 62 models (60 long-name archive models) so
  the default 25-model page exceeds 14,000 characters (38,093 characters); the
  response through OpenCode's native command channel remains complete, valid
  JSON with no truncation marker.
- `models_provider_filter_executes` and `models_discovered_from_host_config` —
  the plugin reads the isolated OpenCode provider/model configuration through
  Zetsu's catalogue; provider `quallab`, model `quallab/model-one` and its
  credential presence are reported under an exact provider filter.
- `models_page_command_executes`, `models_page_matches_page_metadata`,
  `models_page_has_more_matches_cursor`, `models_pagination_terminates` and
  `models_full_catalogue_retrieved_without_duplicates_or_omissions` — walking
  opaque cursors with page size 17 returns all 62 models in deterministic
  sorted order across 4 pages with no duplicates/omissions and consistent
  offset/returned/next-cursor metadata.
- `model_detail_lookup_returns_complete_metadata` — detail lookup for
  `quallab/model-one` returns its provider credential-presence metadata and
  complete model record.
- `models_invalid_cursor_rejected` — a malformed cursor passed through
  `/zetsu-models` is refused with an explicit `invalid cursor` error (exit 2),
  not silently treated as page one; unit tests also reject tampered cursor
  payloads, non-canonical base64 and filter-mismatched cursors.
- `models_never_expose_credential_values` — a synthetic dummy credential value
  `sk-not-a-real-secret-value` set only as `QUAL_ALPHA_KEY` never appears in
  any page, filtered or detail command output; only environment-variable
  names/presence are reported.
- `valid_model_assignment_applies` and `effective_model_reflects_assignment` —
  `/zetsu-assign-model` assigns a catalogue-known, credential-present model to
  `CRITIC` and the effective model resolves to `AGENT_OVERRIDE` for that
  specialist.
- `unavailable_model_assignment_surfaces_error` — assigning a model whose
  required credential is absent is refused with an explicit error naming the
  missing credential variable; no phantom assignment is stored.
- Zetsu's own external model-provider execution remains
  `DISABLED_BY_POLICY` in the catalogue view and status; provider/model
  configuration is separate from Zetsu's external retrieval governance.

### Real model tool invocation (1 check)

- `real_model_tool_invocation` — in the isolated profile, `opencode run
  --standalone -m opencode/iceman-free --format json` was prompted to call
  `zetsu_status`; the model searched the available tools, called
  `tools.zetsu.status()` through Code Mode, received the real status JSON and
  replied with `true` for the runtime ready value (the tool execution completed
  event was verified, not just the model's final text). The configured free
  OpenCode provider was reachable in this environment; when a provider/credential
  is unavailable, OpenCode/model-call errors are surfaced normally and the
  native plugin command path remains available without a model.

### Governed live execution (approved Execution Authority path) (14 checks)

- `governed_get_executes`, `governed_get_reached_loopback_target_once`,
  `governed_get_produced_evidence` — `/zetsu-live-request` GET against the
  bound loopback engagement returned `COMPLETED`, reached the loopback server
  exactly once (`GET /ok`), and produced an encrypted Evidence id.
- `state_changing_request_creates_pending_approval` and
  `pending_state_change_sends_nothing` — POST created
  `AWAITING_APPROVAL` and delivered zero requests to the target.
- `pending_approval_id_present` and `pending_approval_visible_to_researcher` —
  `/zetsu-approvals` listed the exact pending operation-bound approval.
- `researcher_approval_decision_applies` — `/zetsu-decide-approval` approved the
  pending approval through the plugin.
- `approved_state_change_executes`,
  `approved_post_delivered_exact_body_once`, `approved_post_produced_evidence` —
  re-running the exact request with the approval id completed once, delivered
  the exact approved `{"name":"opencode-probe"}` body to `POST /items`, and
  produced Evidence.
- `approval_replay_refused_without_send` — replaying the same approved request
  was refused (`BLOCKED_BY_POLICY`) and sent nothing more.
- `out_of_scope_request_refused_without_send` — a request to an out-of-scope
  loopback port was refused before any send.
- `kill_switch_blocks_live_request_without_send` — enabling the real Zetsu
  global kill switch blocked a new plugin live request immediately
  (`BLOCKED_BY_POLICY`, kill-switch message, zero target requests); it was
  disabled only with the explicit confirmation phrase afterwards.

### Report review, export and Evidence inspection (4 checks)

- `draft_report_visible_for_research_review` — `/zetsu-report-show` returned the
  synthetic draft report for the bound engagement.
- `report_export_executes_and_writes_file` — `/zetsu-report-export` exported
  SARIF to the requested path.
- `report_export_redacts_secret_pattern` — a planted synthetic secret pattern
  in the draft body did not appear in the exported SARIF, which is valid SARIF
  2.1.0.
- `evidence_view_command_executes` — `/zetsu-evidence-view` returned the
  persisted Evidence metadata/digest for the GET evidence created through the
  governed request.

### Restart, reconnection and recovery (7 checks)

- `plugin_reloads_after_clean_restart` and `commands_registered_after_restart` —
  stopping/restarting the isolated OpenCode service reloads the plugin active
  with native commands registered.
- `new_session_after_restart_is_isolated_until_bound` — a new post-restart
  session is refused for engagement-scoped actions until explicitly bound.
- `session_rebinds_after_restart` — rebinding the new session succeeds.
- `campaign_evidence_and_approval_state_persist_across_restart` — persisted
  Evidence count (2), draft report count, and no pending approvals survive the
  OpenCode restart.
- `original_session_binding_persists_after_restart` — the original session
  binding remains confirmed and usable after restart.

### Missing dependency diagnostics (1 check)

- `missing_dependency_surfaces_actionable_error` — a second isolated profile
  configured with a nonexistent `zetsuBinary` still loads the plugin and
  reports the explicit error `Configured Zetsu binary is not an executable
  file: ...` through the command result instead of claiming success.

### Engine/plugin unit and package checks

`tests/test_opencode_integration.py`, `tests/test_opencode_bridge.py` and
`tests/test_opencode_stabilization.py` additionally cover the backend service,
session binder, host-confirmation refusals, model catalogue/credential hygiene,
CLI `opencode` commands, plugin manifest/entrypoint self-containment, no
hardcoded developer paths, absence of Shell/http/fetch execution in the plugin,
JavaScript syntax (`node --check`), the shared health contract (healthy
CLI/plugin agreement, policy-disabled externals kept separate, genuine core
failure visible, degraded reasons preserved), and a 238-model / >14k-character
fixture exercising pagination, Unicode, empty catalogues, invalid cursors and
detail lookup plus the existing dashboard session-binding degradation tests. The full
regression suite includes these tests; exact final suite totals are in
[final-release-certification.md](final-release-certification.md).

## Runtime lifecycle and security properties verified

- **Initialization/readiness:** plugin setup probes the configured Zetsu binary
  and stores runtime diagnostics in plugin storage; a missing binary is reported
  as an actionable error, never as readiness.
- **Process lifecycle:** no persistent Zetsu daemon or child process is created
  by plugin events; explicit commands/tools run one-shot CLI invocations with
  bounded timeouts, and disposal returns a cleanup callback. OpenCode restart
  preserves campaigns/bindings/Evidence through Zetsu's durable store.
- **No duplicate runtime:** plugin events do not launch runtimes; concurrent
  browser/CLI operations serialize against SQLite state as in the standalone
  CLI, and each command action is independent.
- **Session isolation:** unbound and cross-engagement sessions are refused;
  stale/restarted sessions require explicit rebinding; bindings are durable and
  host-confirmed.
- **No authority bypass:** the plugin only invokes the fixed `zetsu` CLI command
  surface; it never sends HTTP itself, never runs a shell, and never handles
  approval consumption directly. Scope/policy/permits/approvals/Evidence/kill
  switch behavior observed through the plugin is the real Zetsu runtime behavior.
- **Credential safety:** no credential values are accepted by plugin tool JSON;
  header/session data can only be referenced by owner-only file path; model
  catalogue output reports variable names/presence only; receipts were checked
  for accidental synthetic credential leakage.

## Limitations / honest boundaries

- Qualified on **OpenCode 2.4.4** with the v2 server plugin API. Other OpenCode
  major/minor versions are not claimed until re-qualified against their plugin
  API.
- The real-model tool check requires a working OpenCode model provider and
  network/credential availability; it used the free `opencode/iceman-free`
  provider in this environment. When unavailable, the failure is surfaced by
  OpenCode, and the native plugin command path does not depend on a model.
- The qualification exercises a controlled loopback target only; external-target
  behavior still requires an explicitly authorized engagement and approved
  program policy.
- The plugin is a server plugin only (no custom TUI or desktop GUI panels); its
  researcher-visible results are returned through OpenCode session commands,
  synthetic inbox results and tool responses.
