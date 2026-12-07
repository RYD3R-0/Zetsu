# Integration surfaces: CLI, OpenCode plugin, local dashboard

## Recorded direction

Zetsu is used two ways:

1. **Standalone CLI** — `zetsu <command>`.
2. **As an OpenCode plugin** — invoked from an agent session.

In both, Zetsu serves its **researcher dashboard through a local browser**, on
loopback only.

Nothing here authorizes building the dashboard UI now. This note records the
contract so future work does not conflict with it.

## What already exists

| Surface | Location | State |
|---|---|---|
| CLI entry point | `pyproject.toml` `[project.scripts] zetsu = research_core.cli:main` | Working |
| Loopback HTTP server | `web_ui.WebControlCenter.create_server(host="127.0.0.1", port=0)` | Working; **refuses any non-loopback host** with `ValueError` |
| Serve command | `cli._run_web_command` → `zetsu web serve` | Working; prints the bound loopback URL and serves until Ctrl-C. `web` requires the `serve` subcommand — bare `zetsu web` exits 2. Default port is 8765; pass `--port 0` for an ephemeral one. |
| Static export | `dashboard.DashboardService.export_html` | Working |
| Server-rendered console | `web_ui.WebControlCenter._render` | Working, HTML only; no external assets |
| Shared tool catalog | `tool_catalog.SharedToolCatalog` | Working; external MCP denied by contract |

The server binds `127.0.0.1`. The `create_server` API defaults to an ephemeral port (`port=0`), while the `web serve` CLI defaults to **8765**; pass `--port 0` explicitly for an ephemeral port from the command line. It prints the
actual bound port. `_LOOPBACK_HOSTS` is the allow-list; anything else is a hard
error rather than a warning.

## Constraints that follow from this direction

These are load-bearing, not stylistic:

1. **Loopback only.** The dashboard must never bind `0.0.0.0`, a LAN address, or
   a container bridge. A reverse proxy in front of it would defeat the
   loopback-only guarantee, so the design must not require one.
2. **No external assets.** No CDN scripts, fonts, or analytics. The dashboard
   must render offline, because Zetsu is a security tool and the local browser is
   the only client.
3. **No secrets in the dashboard.** Evidence is redacted before rendering; the
   existing export path already omits raw Evidence. Any new panel must follow
   that rule.
4. **Identity-bound actions.** Mutating actions in the dashboard already require a
   signed local identity and a CSRF token. Any new action keeps that requirement.
5. **The CLI remains authoritative.** Everything the plugin or dashboard can do
   must be reachable through a CLI command with the same authorization checks, so
   the plugin is a convenience layer rather than a second, weaker control plane.
6. **Plugin invocation must not bypass policy.** An OpenCode plugin call is an
   untrusted caller from Zetsu's perspective: it supplies arguments, not
   authority. The existing tool-authority and dispatch-grant model governs what
   actually executes.

## Implications for the live phase

A live engagement started from the plugin or the dashboard must go through the
same path as the CLI: policy decision, egress permit, dispatch grant, evidence
capture. The dashboard is a **view and a control surface**, never an execution
shortcut. If a panel needs to start a live operation, it must compose the same
calls the CLI composes, with the same identity requirements.

## What is deliberately not decided here

- The dashboard's page structure, styling, and information architecture.
- Whether the plugin exposes tools, a session hook, or both.
- Packaging for plugin distribution.

Those are UI and packaging decisions. They should follow the contract above
rather than this note dictating them.
