# Browser Capability — MCP Integration

Zetsu can drive a real browser. This document records how, what it enables, and what
it deliberately cannot do.

## Why a browser at all

Three approved requirements were unreachable without one. `INJ-03` (DOM XSS) and
`INJ-10` (client-side data flow) were declared **unrepresentable**, and `BRW-03`
(clickjacking) cannot be demonstrated without a page that frames another. The reason
is the same in each case: the behaviour happens *after* the server's response, in a
script the server never sees. No amount of response-body analysis can substitute.

## How it is integrated

```
discovery → MCP server (stdio) → McpBrowserAdapter → browser
                                        │
                              snapshot + console + canary
                                        │
                          dom_xss_verification → claim verification
```

`mcp_client.McpStdioClient` speaks the Model Context Protocol: `initialize`,
`tools/list`, `tools/call`. It is a small, documented JSON-RPC surface, hand-written
so the bytes are auditable and the dependency budget stays at zero.

**Nothing is hardcoded.** The command to run comes from environment discovery, which
identifies a server by its declared tool surface first and its name second. A server
named "browser" with no browser tools is not a browser server. `zetsu live browser
--server <name>` reports the proposal; it does not read any particular machine's
configuration.

## Discovery is not permission

`discover_browser_server` returns a proposal: which server, how it was identified,
what its limitations are, and `registered: false, executable: false`. Registration
requires an explicit `SharedToolCatalog.register_external_mcp` call and execution
requires approval, exactly as for any other external tool.

The adapter itself is never the default selection. `AdapterRegistry` gates default
selection to mock adapters, so a live browser is reachable only by explicit id.

## What the adapter will and will not do

Allowed, read-only:

`browser_navigate`, `browser_snapshot`, `browser_console_messages`,
`browser_network_requests`, `browser_take_screenshot`, `browser_evaluate`

Refused: `browser_run_code_unsafe`, `browser_fill_form`, form submission, and any
tool not on the list. A read-only capability that can execute arbitrary code in the
page is not read-only.

A navigation returns the rendered accessibility snapshot and the console messages,
not merely an acknowledgement that a page loaded. That is what makes the output
Evidence a verifier can read.

## DOM XSS verification

`dom_xss_verification` decides the class from the rendered page:

1. **Did the payload survive as markup?** An injected element is a node of its own.
   Its *source text* appearing inside a node's value means the sink escaped it, which
   is the safe outcome.
2. **Did anything execute?** A canary sets a property the verifier reads back. No
   dialog is used: an alert blocks the page and may be auto-dismissed headlessly, so
   "blocked" and "not vulnerable" would be indistinguishable.
3. **Is the sink reachable without the payload?** The same page is loaded with a
   benign value. If the canary fires *without* the payload, the observation is not
   attributable to the probe and the verdict is INCONCLUSIVE.

Question 3 is what stops the most common false positive. Question 1 is what stops the
second: a verifier that only checks "did my marker appear" reports every
`textContent` sink as vulnerable, because the payload's text appears in both.

Verified against a real browser:

| Page | Sink | Verdict |
|---|---|---|
| `/vuln` | `innerHTML = query` | **VULNERABLE** |
| `/safe` | `textContent = query` | NOT_VULNERABLE |

## Limitations, stated

- **A browser executes page JavaScript and a page can reach the network itself.** The
  transport gate covers Zetsu's own requests; it does not cover what a page's script
  does. Pointing a browser at a destination is a stronger act than fetching it, and
  the adapter's limitations list says so rather than leaving it implied.
- **`INJ-10` (client-side data flow) remains unrepresentable.** It needs a
  source-to-sink model this verifier does not build. One class was unblocked, not the
  whole family.
- **No authenticated discovery.** The browser and recon both visit anonymously, so a
  surface behind a login is not reached. Live credential handling is a separate
  capability that does not exist yet.
- **No authentication.** The browser visits anonymously; surfaces behind a login are
  not reached.
- **The capability is inactive in the shipped configuration.** The live gate is
  closed and external tool execution requires approval.

## Integration, not just navigation

The adapter is registered in the `AdapterRegistry`, reachable by the execution engine,
and its observations reach the research lifecycle: `LiveReconEngine` records a
rendered observation as `LIVE_RECON_BROWSER` Evidence and a "Client-rendered
observation" feature, so a client-rendered surface is available to hypothesis planning.
A capture failure is not a recon failure -- the HTTP observations stand alone.

Verified against a local application whose content is produced by `fetch` and assigned
with `textContent`: the captured snapshot contains the fetched items, which a
server-side response cannot show.

## Tests

`tests/test_mcp_browser.py`, `tests/test_dom_xss_verification.py`,
`tests/test_class_verifiers.py` and `tests/test_verifier_integration.py`; browser tests
skip with a stated reason when no MCP server is installed. Guards revert-tested: the
baseline canary, the markup-versus-text distinction, the evaluate result parser, the
claim dispatch, notification handling, and the recon browser observation.
