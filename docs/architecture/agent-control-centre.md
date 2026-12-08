# Agent Control Centre

The dashboard page at `/agents`, and the model layer behind it.

## What it is for

The console already reported what the system *had found*. It did not report what
the system was *doing*. This page does: the twelve roster specialists, their
derived state, who delegated what to whom, and what each one is configured with.

Three questions, three answers:

| Question | Source |
|---|---|
| Who exists? | `SPECIALIST_ROSTER` — a fixed contract, not a discovery |
| What are they doing? | `agent_tasks`, derived per role |
| What are they configured with? | the host's provider catalogue plus per-agent overrides |

## Why state is derived, not stored

An agent has no lifecycle row. Its state is a function of the tasks queued for its
role:

```
RUNNING   a task is in RUNNING
QUEUED    a task is in QUEUED or READY
BLOCKED   the most recent task is blocked
FAILED    the most recent task failed and none is active
IDLE      tasks exist and all are terminal
DORMANT   no task has ever been queued
```

A stored agent state would be a second source of truth that can disagree with the
task table, and the disagreement would be invisible until an operator acted on it.
Deriving it makes disagreement impossible rather than unlikely.

## Model discovery is general, not machine-specific

`ModelCatalogue` reads a **host provider configuration through an injected
loader**. The shape is what is supported, not this development machine's file:

```
providers.<id>.{
    name, env: [...], settings.baseURL,
    models.<model-id>.{ name, capabilities, cost, limit }
}
```

OpenCode's `opencode.jsonc` is parsed as one such source. The parser is JSONC-aware
— comments and trailing commas are tolerated — and its comment scanner tracks
string state, because a naive regex would treat the `//` in `https://api.example/v1`
as the start of a comment and silently truncate the configuration.

**OpenCode is the default, not a requirement.** An agent with no override resolves
to the host's configured `model` key. If there is no such key, resolution falls
back to the first model whose credential is present, then to `UNRESOLVED`. The page
reports which of those happened, because "no model" and "the configured model" are
very different states and an operator needs to tell them apart.

### Researcher-added providers

A researcher can register a provider from the dashboard. It is stored in
`researcher_providers` and **layered on top of** the host catalogue rather than
replacing it, so "standard is the host configuration" remains true after an
addition. Removal returns the catalogue to the host's set.

### Credentials are variable names, never values

A provider declares the environment variable it needs:

```
"env": ["OPENKODO_API_KEY"]
```

Zetsu reports whether that variable is **present** and never reads its contents. A
provider registration whose credential field contains a secret value is refused,
because storing it would put a secret in the database, the dashboard, and every
backup. `tests/test_model_catalogue.py` sets a secret in the environment and asserts
it never appears in the serialised catalogue.

**Consequence, stated plainly:** Zetsu can tell you a model is unusable and name the
missing variable. It cannot use the model on your behalf, because it never holds the
key. That is the intended boundary for this phase.

## Per-agent assignment

`AgentModelAssigner` resolves in this order:

```
AGENT_OVERRIDE      a researcher assigned this model to this specialist
OPENCODE_DEFAULT    the host's configured default model
CATALOGUE_FIRST     first model whose credential is present
UNRESOLVED          nothing usable
```

An assignment is **provider-qualified** (`openkodo/deepseek-v4.1-flash-1017`), so
two providers offering the same model id stay distinguishable in the history table.
An unknown model, or one whose credential is absent, is **refused rather than
stored** — a stored identifier that can never take effect is worse than an error.
A specialist the roster declares deterministic is refused too, so a forged POST
cannot assign a model to an agent that has no model provider. Every change records
who made it and why, and `clear` restores the default.

`OPENCODE_DEFAULT` is adopted only when that model's credential is actually present.
A default that cannot be called must not pin the agent while a credentialed model
sits in the catalogue; resolution falls through to `CATALOGUE_FIRST` instead. The
substitution is visible: the page reports the source that actually decided.

### A rationale is free text, and researchers paste secrets into free text

"why this model" is a text field, and pasting a key into it is a realistic mistake.
Rationale is passed through `redact_secrets` — the same pattern set the provider
context sanitizer uses — at the **write** boundary, so the value never reaches the
database or a backup, and again at the **render** boundary so rows written before
this change cannot leak either. The shared pattern was widened to include hyphens,
because `sk-ant-…` and `sk-proj-…` are real prefixes that the original class let
through.

## Controls, and why they are guarded here

`update_agent_task` accepts any state in the closed vocabulary. That is right for
the orchestrator, which legitimately drives `FAILED -> READY` on retry and anything
to `BLOCKED` on reconciliation. It is wrong for a dashboard, where a mis-click must
not resurrect a completed task.

So `AgentControl` puts the human rules at the boundary that serves a human and
leaves the store as a mechanism:

```
RUNNING   -> PAUSE = BLOCKED, CANCEL = CANCELLED
QUEUED    ->                    CANCEL = CANCELLED
READY     ->                    CANCEL = CANCELLED
BLOCKED   -> RESUME = READY,    CANCEL = CANCELLED
FAILED    -> RETRY = READY,     CANCEL = CANCELLED
COMPLETED -> (nothing)
CANCELLED -> (nothing)
```

`READY` deliberately has no `PAUSE`: ready work has not started, so pausing would
be indistinguishable from leaving it queued, and a control that does nothing is
worse than one that is absent.

### BLOCKED is shared, so RESUME needs the pause marker

`BLOCKED` is used by two parties: the orchestrator, for a real blocking condition,
and a researcher, to pause. Only the researcher's own pause may be lifted.
`_paused_by_human` reads the task's recorded `control == "PAUSE"` marker, and both
`allowed_actions` and `apply` consult it — so a forged POST cannot release a system
block, and the page does not offer a button the backend would refuse. Resuming a
system block would silently discard the reason the orchestrator recorded.

### The pause marker is namespaced, not derived from result data

`output_json` is written by task handlers as well as by this module. A marker of
`{"control": "PAUSE"}` could therefore be forged by a payload that happens to contain
that key, and an orchestrator rewrite could silently erase a real pause. The record
lives under `__human_control__` instead, a key outside every handler's vocabulary,
so trust in the marker does not depend on handler output being well-behaved.

### Scoping fails closed

`apply` refuses when no engagement is supplied rather than treating it as "any
engagement". An unscoped control would make every task mutable from every session.

### Control writes merge, they do not replace

`update_agent_task` replaces `output_json` wholesale. A control action that passed a
fresh dict would erase the task's own result — destroying the very work an operator
paused in order to inspect. `apply` loads the existing output, adds the control
record, and writes the merged object back.

### Refusals are reported, not swallowed

A refusal is a normal outcome of a stale page: someone else may have moved the task a
moment ago. `apply` raises `ControlRefused`, `_dispatch` converts it into
`ControlTaskRefused`, and the handler redirects to the agent page with the reason in
an error banner. The operator keeps their context and learns why. A forged POST
naming a task in another engagement is refused the same way, and a task id from
another engagement cannot be mutated at all.

The page asks `AgentControl.allowed_actions` what to render, so a button and the
backend rule cannot disagree.

## No client script, and what that costs

The console sends:

```
Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline';
    form-action 'self'; frame-ancestors 'none'; base-uri 'none'
```

There is no `script-src`, so **every** inline and external script is blocked. This
is a property of the application, and a dashboard page may not weaken it for
decoration.

An earlier version of this page shipped a `<canvas>` renderer with a
`requestAnimationFrame` loop. It passed review, was screenshotted from a `file://`
URL where CSP does not apply — and was entirely dead in the real server. That is the
defect this design removes.

The 3D view is therefore **computed in Python and expressed in CSS**:

```
s   = d / (d + z)              perspective scale for depth z
px  = cx + x * s * scale       screen position
```

Nodes are absolutely positioned `div`s with real computed coordinates, and edges are
single rotated spans whose length and angle come from the same projection as their
endpoints. Depth ordering is a sort on projected scale.

Two consequences, accepted rather than hidden:

- **Rotation is a reload** (`?rot=N`), not a drag. Given the CSP, the alternatives
  were a script the browser refuses to run or weakening the policy. A round-trip
  that works beats an animation that does not.
- **Live updates are a `<meta http-equiv="refresh">`** (`?refresh=5`), the same
  trade: a real server-driven refresh that survives `default-src 'none'`, where
  polling would not.

The page contains zero `<script` tags, asserted by test.

### Projection robustness

A perspective divide can place a node arbitrarily far from the centre depending on
its depth. Before fitting, a near node landed outside the scene box and was clipped.
`_fit` now maps the whole projected set into the view with **one uniform factor** on
both axes (independent scaling would change the ellipse of the tilted ring as the
data changed), centred, with padding reserved for node radius and labels.
`test_no_node_is_clipped_at_any_rotation` walks all 72 rotations.

Layout is a deterministic two-ring arrangement with long names on the outer ring,
which has more arc length per label. A force layout was rejected: it would move on
every reload, and an operator cannot build spatial memory of a scene that rearranges
itself. Labels fan outward from the centre so a left-hand node's label grows
leftwards and a right-hand one's grows rightwards.

## Accessibility

- The scene is a labelled `role="group"`, **not** `aria-hidden`. Its nodes are real
  links; an `aria-hidden` subtree containing focusable content is a violation, and
  it would make agent selection unreachable and unannounced for a screen-reader
  user. Only the decorative parts — the edges and the duplicate visual label spans —
  are hidden.
- Every node is a real `<a>` to `/agents?agent=…` with an `aria-label` of
  "NAME, STATE", so keyboard and mouse reach the same destinations and the state is
  announced.
- The agents table carries every fact the scene encodes, and the delegation table
  carries the edges. Both are plain HTML and always rendered.
- `prefers-reduced-motion` disables all animation.
- State pills use a separate `_STATE_TEXT` table, because the near-black node colours
  for IDLE and DORMANT are unreadable as text on a dark panel — the table carried a
  state that looked unlabelled until this was split.

## Files

| File | Role |
|---|---|
| `agent_ecosystem.py` | roster + tasks + events → snapshots, edges, timeline |
| `agent_pages.py` | projection, rendering, panels |
| `agent_control.py` | pause/resume/cancel/retry preconditions and attribution |
| `agent_models.py` | per-agent assignment, resolution order, history |
| `model_catalogue.py` | host config discovery, JSONC parsing, researcher providers |
| `app_pages.py` | shared shell, nav entry, scene CSS |

## Tests

`tests/test_agent_pages.py` (26), `tests/test_agent_control.py` (16),
`tests/test_model_catalogue.py` (20). Every guard was revert-tested: removed, the
specific test observed to fail, then restored byte-identically.

## Boundary

Nothing here changes the execution boundary. `LIVE_TRANSPORT_ENABLED` remains
`False`, the page is read-only apart from posting to the existing `/action`
endpoint, and no control grants a capability the backend did not already enforce.
