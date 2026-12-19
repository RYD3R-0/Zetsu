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

## Tools

The plugin registers the `zetsu` tool namespace (`zetsu_status`,
`zetsu_list_engagements`, `zetsu_bind_session`, `zetsu_current_binding`,
`zetsu_engagement_summary`, `zetsu_list_approvals`, `zetsu_decide_approval`,
`zetsu_live_request`, `zetsu_models`, `zetsu_assign_model`,
`zetsu_clear_model`, `zetsu_report_show`, `zetsu_report_export`,
`zetsu_evidence_view`). `zetsu_models` accepts optional `cursor`, `limit`
(1–100), `provider`, `search` and `detail_model` arguments; structured results
are always emitted as complete valid JSON (never silently truncated). Engagement-scoped actions require the invoking
OpenCode session to be bound to the requested engagement; cross-engagement
calls are refused.

## Security notes

- No raw shell, arbitrary HTTP client, scanner or credential store is exposed.
- Header files must be owner-only (`chmod 600`) paths outside Git; raw header
  values are never accepted through the plugin.
- Model assignments validate the catalogue and credential presence and store
  only environment-variable names, never credential values. External model
  execution inside Zetsu remains disabled by policy.
- Run `opencode service restart` after changing plugin files. No long-lived
  Zetsu child process is spawned per event; state lives in Zetsu's SQLite and
  encrypted Evidence store and survives OpenCode restarts.
