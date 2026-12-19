# Zetsu OpenCode plugin

Native OpenCode 2.x server plugin that exposes the Zetsu research runtime as
governed OpenCode commands and tools. It is a control surface only: every
operation delegates to the installed Zetsu CLI/runtime and the established
Execution Authority, policy gateway, permits, operation-bound approvals,
Encrypted Evidence and kill switch. The plugin does not implement an
alternative execution path.

## Compatibility

- OpenCode `2.4.x` (qualified against OpenCode `2.4.4`).
- Zetsu `1.0` installed via `pip install -e .` so `zetsu` is on `PATH`, or a
  source checkout containing `scripts/zetsu`, or an explicit `ZETSU_BIN` /
  plugin option `zetsuBinary`.
- Python 3.12+ with Zetsu's `cryptography>=42` dependency.

## Install

From the Zetsu repository root, either configure a local plugin directory:

```jsonc
// ~/.config/opencode/opencode.jsonc
{
  "plugins": [
    {
      "package": "/absolute/path/to/Zetsu/opencode-plugin",
      "options": {
        // optional; defaults to `zetsu` on PATH / sibling scripts/zetsu
        "zetsuBinary": "/absolute/path/to/Zetsu/scripts/zetsu",
        // optional; defaults to ZETSU_DATA_DIR or Zetsu CLI default
        "dataDir": "~/.local/share/zetsu"
      }
    }
  ]
}
```

Or install the package from Git through the OpenCode CLI:

```sh
opencode plugin add 'github:RYD3R-0/Zetsu#main::path:opencode-plugin'
```

Confirm discovery and restart the OpenCode service:

```sh
opencode plugin list
opencode service restart
opencode api get /api/plugin
opencode api get /api/command
```

## Commands

- `/zetsu-status` — authoritative runtime health shared with `zetsu health` (including core failures, optional gaps and policy-disabled externals), live gate, engagements and host binding.
- `/zetsu-bind <engagement-id>` — bind this OpenCode session to an engagement.
- `/zetsu-summary <engagement-id>` — engagement findings/evidence/reports/approvals.
- `/zetsu-approvals <engagement-id>` — pending operation-bound approvals.
- `/zetsu-decide-approval {"engagement_id":"...","approval_id":"...","decision":"approve|reject"}`
- `/zetsu-live-request {"engagement_id":"...","method":"GET","url":"...","purpose":"..."}`
- `/zetsu-models [search]` — bounded, deterministic model-catalogue page with providers, models, availability reasons, assignments and effective specialist models. Accepts either a plain search phrase or a JSON object `{"cursor":"...","limit":25,"provider":"...","search":"...","detail_model":"provider/model"}`. Follow `page.next_cursor` to retrieve the complete catalogue; invalid cursors, filters and unknown detail keys are rejected. A detail lookup returns capabilities, provider availability and matching specialist assignments. Credential values are never returned and `external_model_execution` remains `DISABLED_BY_POLICY`.
- `/zetsu-assign-model {"specialist_id":"CRITIC","model_id":"provider/model","rationale":"..."}`
- `/zetsu-report-show {"engagement_id":"...","report_id":"..."}`
- `/zetsu-report-export {"engagement_id":"...","report_id":"...","format":"pdf","output":"/tmp/report.pdf"}`
- `/zetsu-evidence-view {"engagement_id":"...","evidence_id":"...","purpose":"..."}`
- `/zetsu-engagement {"action":"list|show|config|validate_scope|assets|create|activate|pause|await_researcher|resume|complete", ...}` — engagement lifecycle/configuration/scope validation (activation still requires exact `ACTIVATE <id>` confirmation).
- `/zetsu-policy {"action":"ingest|list|analyze|show|review|reject|check", ...}` — policy import, analysis and researcher-controlled review.
- `/zetsu-session {"action":"profile_inspect|header_inspect|import_cookies|list|register", ...}` — owner-only identity/session file validation and metadata without returning credential values.
- `/zetsu-campaign {"action":"start|status|list|show|pause|resume|stop|run_round|recover|pending|history|decisions", ...}` — autonomous campaign lifecycle (detached background starts through the durable scheduler).
- `/zetsu-recon {"action":"live_recon|live_hunt|import_context|context_report|traffic_analyze|browser", ...}` — governed recon/hunt, offline context import and browser opt-in.
- `/zetsu-research {"action":"overview|agents|features|leads|hypotheses|investigations|plans|attempts|lineage|relationships|learning|recon|search|handoff|reentry|reentry_trigger", ...}`
- `/zetsu-execution {"action":"capabilities|verifiers|operations_list|operation_show|recovery|scenario_prepare|scenario_execute|dom_probe|flow_probe|parser_pair_probe|graphql_introspect|traffic_replay", ...}`
- `/zetsu-approval {"action":"list|history|detail|decide", ...}` — approval context/fingerprint/risk inspection and explicit researcher decisions.
- `/zetsu-findings {"action":"list|detail|critic|panel|triage_list|triage_get|triage_set", ...}` — findings, Critic, four-role Review Panel and triage.
- `/zetsu-report {"action":"list|show|profiles|revisions|status|draft|export", ...}` — draft generation, review and redacted exports.
- `/zetsu-dashboard [status|health|start|open|restart|stop|recover]` — check/start/open the existing loopback Dashboard and return its signed clickable URL; automatic host browser opening is not exposed by OpenCode 2.4.4 so the URL is presented for browser handoff.
- `/zetsu-diagnostics [doctor|adapters|recovery|environment|runtime_health]` — diagnostics.

## Tools

The plugin registers 26 tools in the `zetsu` namespace. The original 14 remain:
`status`, `list_engagements`, `bind_session`, `current_binding`,
`engagement_summary`, `list_approvals`, `decide_approval`, `live_request`,
`models`, `assign_model`, `clear_model`, `report_show`, `report_export`,
`evidence_view`. The 12 native workflow tools added for the Primary Agent are:

- `engagement_manage` — `config`, `validate_scope`, `assets`, `list`, `show`, `create`, `activate`, `pause`, `await_researcher`, `resume`, `complete`.
- `policy_manage` — `ingest` (`text` or `file`), `list`, `analyze`, `show`, `review` (researcher role/rationale and ambiguity resolutions), `reject`, `check`.
- `session_identity_manage` — `profile_inspect`, `header_inspect`, `import_cookies`, `list`, `register`; never returns header/cookie values.
- `campaign_manage` — `list`, `show`, `status`, `start` (detached background scheduler worker), `run_round`, `pause`, `resume`, `stop`, `recover`, `pending`, `history`, `decisions`.
- `recon_manage` — `live_recon`, `live_hunt`, `import_context`, `context_report`, `traffic_analyze`, `browser`.
- `research_state` — `overview`, `agents`, `features`, `leads`, `hypotheses`, `investigations`, `plans`, `attempts`, `lineage`, `relationships`, `learning`, `recon`, `search`, `handoff`, `reentry`, `reentry_trigger`. `agents` returns the orchestrator task/contract projection, delegation edges, RA17 specialist assignments/work products, and advisory methodology/blind-spot/synthesis outputs.
- `execution_manage` — `capabilities`, `verifiers`, `operations_list`, `operation_show`, `recovery`, `scenario_prepare`, `scenario_execute`, `dom_probe`, `flow_probe`, `parser_pair_probe`, `graphql_introspect`, `traffic_replay`.
- `approval_manage` — `list`, `history`, `detail`, `decide` (explicit researcher instruction only).
- `finding_manage` — `list`, `detail`, `critic`, `panel`, `triage_list`, `triage_get`, `triage_set`.
- `report_manage` — `list`, `show`, `profiles`, `revisions`, `status`, `draft`, `export`.
- `dashboard_manage` — `status`, `health`, `start`, `restart`, `stop`, `url`, `open`, `recover` (loopback-only authenticated launch URL; no duplicate server).
- `diagnostics_manage` — `doctor`, `adapters`, `recovery`, `environment`, `runtime_health`.

Structured results are always emitted as complete valid JSON (never silently
truncated; large results are compact JSON). Engagement-scoped actions require
the invoking OpenCode session to be bound to the requested engagement;
cross-engagement calls are refused. Read-only state-changing actions preserve
scope, policy, permit, approval, Evidence, Critic, Review Panel and kill-switch
controls in the runtime; plugin tools never execute HTTP/browser/shell/scanner
operations directly.

## Security notes

- No raw shell, arbitrary HTTP client, scanner or credential store is exposed. The Primary Agent permissions also deny shell, direct web fetch/search and browser tools so research operations remain inside Zetsu governance.
- Header files must be owner-only (`chmod 600`) paths outside Git; raw header
  values are never accepted through the plugin.
- Model assignments validate the catalogue and credential presence and store
  only environment-variable names, never credential values. External model
  execution inside Zetsu remains disabled by policy.
- Run `opencode service restart` after changing plugin files. No long-lived
  Zetsu child process is spawned per event; state lives in Zetsu's SQLite and
  encrypted Evidence store and survives OpenCode restarts.
