"""The agent control centre: one page over the real agent ecosystem.

Why there is no client-side script
----------------------------------

The console sends `Content-Security-Policy: default-src 'none'` with no
`script-src`, so **any** inline or external script is blocked by the browser. That
is a deliberate property of this application and is not something a dashboard
page may weaken for decoration. An earlier version of this page shipped a canvas
renderer with a `requestAnimationFrame` loop; it passed review, was screenshotted
from a `file://` URL where CSP does not apply, and was entirely dead in the real
server. That is the exact failure this rewrite removes: the 3D view is computed
in **Python** and expressed in **CSS**, so what renders is what the tests exercise.

What the 3D view is, and is not
-------------------------------

It is a real perspective projection, not a decorative arrangement:

    s   = d / (d + z)                     perspective scale for depth z
    px  = cx + x * s * scale
    py  = cy + y * s * scale
    size, opacity, z-index derived from s

Rotation is applied to the coordinates *server-side*, so the geometry is exact
and reproducible, and `?rot=N` rotates by real degrees with a genuine page load.
Depth ordering is a sort, not a guess. Edges are drawn as single rotated
`div`s whose width and angle come from the same projection as their endpoints,
so an edge cannot be drawn to the wrong place.

The trade is that rotation is a round-trip rather than a drag. Given the CSP, the
alternatives were a script the browser refuses to run or weakening the policy; a
round-trip that works beats an animation that does not.

Accessibility
-------------

The scene is a **figure, not a control surface**. Its nodes are real links, so they
must not sit inside `aria-hidden`: an aria-hidden element containing focusable
content is an accessibility violation, and it would make agent selection
unreachable and unannounced for a screen-reader user.

So the scene is a labelled `role="group"`, each node is a link with an explicit
`aria-label` of "NAME, STATE", and only the purely decorative parts -- the edges and
the duplicate visual label spans -- are hidden. The table underneath carries every
fact the scene encodes and is always rendered; the delegation table carries the
edges. `prefers-reduced-motion` disables all animation.
"""
from __future__ import annotations

import html
import math
from typing import Any
from urllib.parse import quote

from research_core.agent_ecosystem import AgentEcosystem, AgentState
from research_core.provider_readiness import redact_secrets

_ESC = html.escape

# Colours per state, in one table because the projection, the legend and the table
# pills all read it. Two sources of colour would drift visibly.
_STATE_COLOURS: dict[str, str] = {
    AgentState.RUNNING.value: "#38e1c6",
    AgentState.QUEUED.value: "#6fd6ff",
    AgentState.IDLE.value: "#4a5b6b",
    AgentState.DORMANT.value: "#2c3742",
    AgentState.BLOCKED.value: "#e0b050",
    AgentState.FAILED.value: "#e05c6e",
}

# Text colour per state, separate from the dot colour. IDLE and DORMANT are dark
# by design for the *node*, but the same value as pill text on a dark panel is
# unreadable -- a legend you cannot read is worse than none.
_STATE_TEXT: dict[str, str] = {
    AgentState.RUNNING.value: "#38e1c6",
    AgentState.QUEUED.value: "#6fd6ff",
    AgentState.IDLE.value: "#9fb0bf",
    AgentState.DORMANT.value: "#8b9aa8",
    AgentState.BLOCKED.value: "#e0b050",
    AgentState.FAILED.value: "#e05c6e",
}

_SUCCESS_STATES = frozenset(
    {AgentState.RUNNING.value, AgentState.QUEUED.value}
)
_FAILURE_STATES = frozenset(
    {AgentState.FAILED.value, AgentState.BLOCKED.value}
)

# Geometry. Two concentric rings rather than one, because eleven nodes around a
# single circle leave each label roughly 60px of arc while names like
# METHODOLOGY_RESEARCH need far more -- they collided visibly. Splitting into an
# outer and an inner ring doubles the angular separation per label.
_VIEW_WIDTH = 940
_VIEW_HEIGHT = 470
_PERSPECTIVE = 3.4
_TILT_DEGREES = -46.0
_OUTER_RADIUS = 1.0
_INNER_RADIUS = 0.52
# Room reserved for labels, which fan outward and are wider than a node. Includes
# half the largest node so a node's own circle cannot cross the border either.
_PAD_X = 150
_PAD_Y = 42


def _pill(state: str) -> str:
    colour = _STATE_COLOURS.get(state, "#4a5b6b")
    text = _STATE_TEXT.get(state, "#9fb0bf")
    # `!important` is not needed: the inline style beats the class rule, and the
    # generated `.pill.ACTIVE`-style rules only match the engagement vocabulary.
    return (
        f'<span class="pill" style="background:{colour}22;color:{text};'
        f'border-color:{colour}66">{_ESC(state)}</span>'
    )


def _table(headers: tuple[str, ...], rows: list[str], empty: str) -> str:
    if not rows:
        return f'<div class="empty">{_ESC(empty)}</div>'
    head = "".join(f"<th>{_ESC(name)}</th>" for name in headers)
    return (
        f"<table><thead><tr>{head}</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def _view_href(
    *, rot: int, agent: str = "", refresh: int = 0
) -> str:
    """Build a `/agents` link preserving every piece of the current view state.

    One builder for all three controls, because each was independently dropping the
    others: rotating turned off auto-refresh, and toggling refresh reset the
    rotation, which makes the controls feel like they navigate away.

    `agent` comes straight from the query string, so it is percent-encoded for the
    URL and the whole query is then HTML-escaped for the attribute. Skipping either
    is an injection: an unescaped value closes the href and writes markup.
    """
    parts = [f"rot={int(rot)}"]
    if agent:
        parts.append("agent=" + quote(str(agent), safe=""))
    if refresh:
        parts.append(f"refresh={int(refresh)}")
    return _ESC("/agents?" + "&".join(parts))


# -- projection -------------------------------------------------------------
def _rotate(point: tuple[float, float, float], degrees: float) -> tuple[float, float, float]:
    """Rotate about the vertical axis, then tilt.

    Two rotations rather than one because a ring seen only from the side collapses
    to a line; the tilt is what gives it depth on a flat screen.
    """
    x, y, z = point
    angle = math.radians(degrees)
    cos_a, sin_a = math.cos(angle), math.sin(angle)
    x, z = x * cos_a - z * sin_a, x * sin_a + z * cos_a
    tilt = math.radians(_TILT_DEGREES)
    cos_t, sin_t = math.cos(tilt), math.sin(tilt)
    y, z = y * cos_t - z * sin_t, y * sin_t + z * cos_t
    return x, y, z


def _project(point: tuple[float, float, float]) -> tuple[float, float, float]:
    """Perspective-project to unscaled screen space. Returns (x, y, scale).

    Coordinates are *not* normalized here. A node nearer the viewer has a larger
    scale and therefore lands further from the centre -- which, before fitting,
    placed `CROSS_AGENT_SYNTHESIS` outside the box and clipped it. The caller fits
    the whole set into the view, so containment does not depend on the projection
    happening to stay in range.
    """
    x, y, z = point
    depth = _PERSPECTIVE + z
    # A point behind the eye would invert; clamping keeps the projection
    # monotonic rather than mirroring a node across the canvas.
    depth = max(depth, 0.35)
    scale = _PERSPECTIVE / depth
    return (x * scale, y * scale, scale)


def _fit(
    raw: dict[str, tuple[float, float, float]],
) -> dict[str, tuple[float, float, float]]:
    """Fit projected points into the view, preserving aspect and depth order.

    One uniform factor for both axes: independent scaling would change the ellipse
    of the tilted ring into a different shape on different data. The result is
    centred, and `_PAD_X`/`_PAD_Y` keep node labels inside the border.
    """
    if not raw:
        return {}
    xs = [point[0] for point in raw.values()]
    ys = [point[1] for point in raw.values()]
    span_x = max(max(xs) - min(xs), 1e-6)
    span_y = max(max(ys) - min(ys), 1e-6)
    available_x = max(_VIEW_WIDTH - 2 * _PAD_X, 80)
    available_y = max(_VIEW_HEIGHT - 2 * _PAD_Y, 80)
    factor = min(available_x / span_x, available_y / span_y)
    offset_x = (_VIEW_WIDTH - span_x * factor) / 2
    offset_y = (_VIEW_HEIGHT - span_y * factor) / 2
    return {
        name: (
            offset_x + (point[0] - min(xs)) * factor,
            offset_y + (point[1] - min(ys)) * factor,
            point[2],
        )
        for name, point in raw.items()
    }


def _layout(identifiers: list[str]) -> dict[str, tuple[float, float, float]]:
    """Place agents on a tilted ring, the orchestrator at the centre.

    A ring is used rather than a force layout because a force layout is
    non-deterministic: the same system would look different on every reload, and an
    operator cannot build a spatial memory of a scene that moves on its own.
    """
    positions: dict[str, tuple[float, float, float]] = {}
    ring = [name for name in identifiers if name != "ORCHESTRATOR"]
    # Longest names go to the outer ring, which has the most arc length per node.
    # Assigning rings by roster order put `BLIND_SPOT_RESEARCH` on the inner ring
    # next to `VERIFICATION`, and the two labels overlapped.
    ring.sort(key=lambda name: (-len(name), name))
    outer = [name for index, name in enumerate(ring) if index % 2 == 0]
    inner = [name for index, name in enumerate(ring) if index % 2 == 1]
    for members, radius, offset in (
        (outer, _OUTER_RADIUS, 0.0),
        (inner, _INNER_RADIUS, math.pi),
    ):
        count = max(len(members), 1)
        for index, name in enumerate(members):
            angle = (index / count) * math.tau + offset
            positions[name] = (
                math.cos(angle) * radius,
                0.0,
                math.sin(angle) * radius,
            )
    if "ORCHESTRATOR" in identifiers:
        positions["ORCHESTRATOR"] = (0.0, 0.0, 0.0)
    return positions


def _constellation(
    snapshots: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    *,
    rotation: int,
    selected: str = "",
    refresh_seconds: int = 0,
) -> str:
    """The 3D scene as server-computed CSS geometry."""
    if not snapshots:
        return '<div class="empty">No agents to plot.</div>'

    positions = _layout([item["specialist_id"] for item in snapshots])
    placed = _fit(
        {
            name: _project(_rotate(point, rotation))
            for name, point in positions.items()
        }
    )

    # Draw far things first. z-index is derived from the projected scale, which is
    # a monotonic function of depth, so nearer nodes paint over farther ones.
    order = sorted(placed.items(), key=lambda item: item[1][2])

    edge_html: list[str] = []
    for edge in edges:
        source = placed.get(edge["from"])
        target = placed.get(edge["to"])
        if source is None or target is None:
            continue
        dx, dy = target[0] - source[0], target[1] - source[1]
        length = math.hypot(dx, dy)
        if length < 0.5:
            continue
        angle = math.degrees(math.atan2(dy, dx))
        active = edge["state"] in _SUCCESS_STATES
        colour = (
            "rgba(56,225,198,.45)" if active else "rgba(74,91,107,.22)"
        )
        width = 1.5 if active else 0.9
        edge_html.append(
            f'<span class="edge{" edge-active" if active else ""}" '
            f'data-from="{_ESC(edge["from"])}" data-to="{_ESC(edge["to"])}" '
            f'data-x1="{source[0]:.2f}" data-y1="{source[1]:.2f}" '
            f'data-x2="{target[0]:.2f}" data-y2="{target[1]:.2f}" '
            f'data-length="{length:.2f}" style="'
            f"left:{source[0]:.1f}px;top:{source[1]:.1f}px;"
            f"width:{length:.1f}px;"
            f"transform:rotate({angle:.2f}deg);"
            f"background:{colour};height:{width}px;"
            f'z-index:{int(min(source[2], target[2]) * 100)}"></span>'
        )

    node_html: list[str] = []
    for name, (px, py, scale) in order:
        snapshot = next(
            item for item in snapshots if item["specialist_id"] == name
        )
        state = snapshot["state"]
        colour = _STATE_COLOURS.get(state, "#4a5b6b")
        central = name == "ORCHESTRATOR"
        # Depth still sizes the node, so near/far is legible even after fitting.
        size = (26 if central else 15) * (0.72 + scale * 0.5)
        classes = ["node", f"node-{state.lower()}", f"node-{name.lower()}"]
        if state in _SUCCESS_STATES:
            classes.append("node-live")
        if state in _FAILURE_STATES:
            classes.append("node-alert")
        # Labels fan *outward* from the centre, so a left-hand node's label grows
        # leftwards and a right-hand one's grows rightwards. Placing every label
        # beneath its node made long names collide across the middle of the ring;
        # fanning in the direction the node already sits gives each label its own
        # corridor of space.
        centre_x = px + size / 2
        if centre_x >= _VIEW_WIDTH / 2:
            label_style = (
                f"left:50%;margin-left:{size / 2 + 5:.0f}px;text-align:left"
            )
        else:
            label_style = (
                f"left:50%;margin-left:-{size / 2 + 5:.0f}px;"
                "transform:translateX(-100%);text-align:right"
            )
        label = (
            f'<span class="node-label" aria-hidden="true" style="font-size:'
            f'{max(9.0, 9.5 * scale):.1f}px;{label_style}">{_ESC(name)}</span>'
        )
        node_html.append(
            f'<a class="{" ".join(classes)}" '
            f'href="/agents?agent={_ESC(quote(name, safe=""))}&rot={rotation}" '
            f'title="{_ESC(name)} — {_ESC(state)}" '
            f'aria-label="{_ESC(name)}, {_ESC(state)}" '
            f'data-agent="{_ESC(name)}" data-state="{_ESC(state)}" '
            f'data-x="{px:.2f}" data-y="{py:.2f}" data-size="{size:.2f}" '
            f'data-depth="{scale:.3f}" '
            f'style="left:{px - size / 2:.1f}px;top:{py - size / 2:.1f}px;'
            f"width:{size:.1f}px;height:{size:.1f}px;"
            f"background:{colour};box-shadow:0 0 {size * 0.7:.0f}px {colour}"
            f'{"" if state in _SUCCESS_STATES else "44"};'
            f'z-index:{int(scale * 100) + 50}">{label}</a>'
        )

    previous_rotation = (rotation - 15) % 360
    next_rotation = (rotation + 15) % 360

    def rotate_href(target: int) -> str:
        return _view_href(
            rot=target,
            agent=selected,
            refresh=refresh_seconds,
        )

    # The scene is a figure, not a control surface. Its nodes are links, so those
    # links must NOT be inside `aria-hidden` -- an aria-hidden element that contains
    # focusable content is a violation, and it would make agent selection
    # unannounced for a screen-reader user. The edges are purely decorative and are
    # hidden individually; the nodes carry an accessible label and sit in a labelled
    # group, so the graph is navigable by keyboard and by assistive technology.
    return f"""
<div class="scene-wrap">
  <div class="scene" style="width:{_VIEW_WIDTH}px;height:{_VIEW_HEIGHT}px"
       role="group" aria-label="Agent constellation: {len(node_html)} agents. Each
       node links to that agent's detail view.">
    <span aria-hidden="true">{''.join(edge_html)}</span>
    {''.join(node_html)}
  </div>
  <p class="scene-controls">
    <a class="btn-ghost" href="{rotate_href(previous_rotation)}" rel="nofollow"
       aria-label="Rotate the constellation 15 degrees left">&larr; rotate</a>
    <span class="muted">{rotation}&deg;</span>
    <a class="btn-ghost" href="{rotate_href(next_rotation)}" rel="nofollow"
       aria-label="Rotate the constellation 15 degrees right">rotate &rarr;</a>
    <span class="muted">&middot; depth is real perspective; rotation is a reload,
    because the console policy forbids client script</span>
  </p>
</div>
"""


# -- panels -----------------------------------------------------------------
def _agent_row(snapshot: dict[str, Any]) -> str:
    if not snapshot["uses_model_provider"]:
        model = "deterministic"
    else:
        model = snapshot["model_id"] or "unresolved"
    unavailable = (
        ""
        if snapshot["model_available"] or not snapshot["uses_model_provider"]
        else ' <span class="bad">unavailable</span>'
    )
    advisory = (
        ' <span class="muted">advisory</span>' if snapshot["advisory_only"] else ""
    )
    return (
        f'<tr><td><a href="/agents?agent={_ESC(snapshot["specialist_id"])}">'
        f'{_ESC(snapshot["specialist_id"])}</a>{advisory}</td>'
        f"<td>{_pill(snapshot['state'])}</td>"
        f"<td>{_ESC(model)}{unavailable}"
        f'<br><span class="muted">{_ESC(snapshot["model_source"])}</span></td>'
        f"<td>{snapshot['queued']}</td>"
        f"<td>{snapshot['completed']}</td>"
        f"<td class=\"{'bad' if snapshot['failed'] else 'muted'}\">"
        f"{snapshot['failed']}</td>"
        f'<td class="muted">{_ESC(snapshot["last_activity"][:19])}</td></tr>'
    )


def _controls_panel(
    snapshot: dict[str, Any],
    tasks: list[dict[str, Any]],
    csrf: str,
    control: Any,
) -> str:
    """Buttons for the actions the backend would actually allow.

    The allowed set comes from `AgentControl.allowed_actions` -- the same function
    the backend enforces with -- so a rendered button and a permitted operation
    cannot disagree. A task with no available action renders no controls rather
    than disabled ones: a button that could never become enabled is noise, and a
    disabled control implies the capability exists.
    """
    rows: list[str] = []
    for task in tasks:
        allowed = control.allowed_actions(task)
        if not allowed:
            continue
        buttons = "".join(
            f'<button name="control" value="{_ESC(action)}" '
            f'style="margin-right:.3rem">{_ESC(action.lower())}</button>'
            for action in allowed
        )
        rows.append(
            f'<tr><td>{_ESC(str(task["task_type"]))}</td>'
            f"<td>{_pill(str(task['state']))}</td>"
            f'<td><form method="post" action="/action" class="inline-form">'
            f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
            f'<input type="hidden" name="action" value="control-task">'
            f'<input type="hidden" name="task_id" value="{_ESC(str(task["task_id"]))}">'
            f'<input type="hidden" name="specialist_id" '
            f'value="{_ESC(snapshot["specialist_id"])}">'
            f'<input name="rationale" placeholder="why" size="14" required>'
            f"{buttons}</form></td></tr>"
        )
    if not rows:
        return (
            '<div class="empty">No control is available for this agent in its '
            "current state. A terminal task cannot be paused, resumed or cancelled, "
            "and a task that has not started cannot be paused.</div>"
        )
    return (
        '<p class="muted">Every control invokes the real task transition, with '
        "preconditions enforced server-side, and records who acted and why.</p>"
        + _table(("Task", "State", "Control"), rows, "")
    )


def _model_panel(
    snapshot: dict[str, Any],
    catalogue: list[dict[str, Any]],
    history: list[dict[str, Any]],
    csrf: str,
) -> str:
    if not snapshot["uses_model_provider"]:
        return (
            '<div class="empty">This agent does not use a model provider, so it has '
            "no model to select. It is deterministic by design, and the roster "
            "declares that rather than leaving it implied.</div>"
        )

    # Grouped by provider: a flat list of a few hundred models is unusable.
    by_provider: dict[str, list[dict[str, Any]]] = {}
    for item in catalogue:
        by_provider.setdefault(item["provider"], []).append(item)
    groups: list[str] = []
    for provider_id in sorted(by_provider):
        models = by_provider[provider_id]
        options = "".join(
            f'<option value="{_ESC(model["model_key"])}"'
            + (" selected" if model["model_key"] == snapshot["model_id"] else "")
            + ("" if model["available"] else " disabled")
            + f'>{_ESC(model["display_name"])}'
            + ("" if model["available"] else " (credential missing)")
            + "</option>"
            for model in sorted(models, key=lambda item: item["display_name"])
        )
        groups.append(
            f'<optgroup label="{_ESC(models[0]["provider_name"])}">{options}</optgroup>'
        )

    current = next(
        (item for item in catalogue if item["model_key"] == snapshot["model_id"]),
        None,
    )
    detail = ""
    if current is not None:
        facts = [
            f'Provider <strong>{_ESC(current["provider_name"])}</strong>',
            f'tools {"yes" if current["tools"] else "no"}',
            f'reasoning {"yes" if current["reasoning"] else "no"}',
        ]
        if current["context_limit"]:
            facts.append(f'context {current["context_limit"]}')
        if current["cost_input"] or current["cost_output"]:
            facts.append(
                f'cost in/out {current["cost_input"]}/{current["cost_output"]}'
            )
        else:
            facts.append("free")
        facts.append(f'source {_ESC(current["source"])}')
        detail = f'<p class="muted">{" &middot; ".join(facts)}</p>'
        if not current["available"]:
            needs = " or ".join(current["credential_env"]) or "a credential"
            detail += (
                f'<p class="bad">This provider needs {_ESC(needs)}, which is not '
                "present in the environment. Set it before this model can be used; "
                "Zetsu reports whether the variable exists and never reads its "
                "value.</p>"
            )

    history_rows = "".join(
        f'<tr><td class="muted">{_ESC(str(item["created_at"])[:19])}</td>'
        f'<td>{_ESC(str(item["from_model"]) or "—")}</td>'
        f'<td>{_ESC(str(item["to_model"]) or "cleared")}</td>'
        f'<td>{_ESC(str(item["assigned_by"]))}</td>'
        f'<td class="muted">{_ESC(redact_secrets(str(item["rationale"]))[:80])}</td></tr>'
        for item in reversed(history[-10:])
    )
    return f"""
{detail}
<div class="toolbar">
<form method="post" action="/action" class="inline-form">
  <input type="hidden" name="csrf" value="{_ESC(csrf)}">
  <input type="hidden" name="action" value="assign-agent-model">
  <input type="hidden" name="specialist_id" value="{_ESC(snapshot["specialist_id"])}">
  <select name="model_id" style="min-width:280px">{''.join(groups)}</select>
  <input name="rationale" placeholder="why this model" size="24" required>
  <button>Assign model</button>
</form>
<form method="post" action="/action" class="inline-form">
  <input type="hidden" name="csrf" value="{_ESC(csrf)}">
  <input type="hidden" name="action" value="clear-agent-model">
  <input type="hidden" name="specialist_id" value="{_ESC(snapshot["specialist_id"])}">
  <input name="rationale" placeholder="why clear" size="20" required>
  <button class="secondary">Clear override</button>
</form>
</div>
<p class="muted">Effective: <strong>{_ESC(snapshot["model_id"])}</strong>
 via {_ESC(snapshot["model_source"])}. The default is the host's configured model;
 an assignment here overrides it for this agent alone, is validated against the
 catalogue, and takes effect on the next task.</p>
{_table(("When", "From", "To", "By", "Why"), [history_rows], "No model changes recorded.") if history_rows else '<div class="empty">No model changes recorded.</div>'}
"""


def _providers_panel(providers: list[dict[str, Any]], csrf: str) -> str:
    """Researcher-registered providers. Host-configured ones are read-only."""
    rows = "".join(
        f"<tr><td>{_ESC(item['provider_id'])}</td><td>{_ESC(item['name'])}</td>"
        f'<td class="muted">{_ESC(item["base_url"])}</td>'
        f"<td>{_ESC(', '.join(item['credential_env']))}</td>"
        f'<td><form method="post" action="/action" class="inline-form">'
        f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
        f'<input type="hidden" name="action" value="remove-provider">'
        f'<input type="hidden" name="provider_id" value="{_ESC(item["provider_id"])}">'
        f'<input name="rationale" placeholder="why" size="14" required>'
        f'<button class="danger">Remove</button></form></td></tr>'
        for item in providers
    )
    return f"""
<p class="muted">Models come from the host's configured providers by default.
Registering a provider here adds to that catalogue; it does not replace it, so
"standard is the host configuration" stays true after an addition. The credential
is an <strong>environment variable name</strong>, never a value: Zetsu reports
whether the variable is set and never reads it.</p>
{_table(("Provider", "Name", "Base URL", "Credential env", ""),
        [rows] if rows else [],
        "No researcher-registered providers; the host catalogue is in use.")}
<h3>Add a provider</h3>
<form method="post" action="/action" class="toolbar">
  <input type="hidden" name="csrf" value="{_ESC(csrf)}">
  <input type="hidden" name="action" value="register-provider">
  <input name="provider_id" placeholder="provider id" size="14" required>
  <input name="name" placeholder="display name" size="18" required>
  <input name="base_url" placeholder="https://api.example/v1" size="26">
  <input name="credential_env" placeholder="MY_API_KEY" size="18" required>
  <input name="models" placeholder="model-a, model-b" size="26" required>
  <input name="rationale" placeholder="why" size="16" required>
  <button>Register</button>
</form>
"""


def _delegation_table(edges: list[dict[str, Any]]) -> str:
    rows = "".join(
        f'<tr><td>{_ESC(edge["from"])}</td><td>{_ESC(edge["to"])}</td>'
        f'<td>{_ESC(edge["task_type"])}</td>'
        f"<td>{_pill(edge['state'])}</td></tr>"
        for edge in edges
    )
    return _table(
        ("From", "To", "Task", "State"),
        [rows] if rows else [],
        "No delegation has been recorded. An edge appears only where a real task "
        "dependency exists, so this is a record of delegation rather than an "
        "inferred organisation chart.",
    )


def agents_page(
    store,
    engagement_id: str,
    *,
    session_id: str,
    csrf: str,
    selected: str = "",
    rotation: int = 40,
    refresh_seconds: int = 0,
) -> str:
    """Render the control centre. Reads only; every control posts elsewhere."""
    from research_core.agent_control import AgentControl
    from research_core.agent_ecosystem import AgentEcosystem
    from research_core.agent_models import AgentModelAssigner
    from research_core.model_catalogue import ModelCatalogue

    rotation = int(rotation) % 360
    ecosystem = AgentEcosystem(store)
    snapshots = [item.to_dict() for item in ecosystem.snapshots(engagement_id)]
    assigner = AgentModelAssigner(store)
    catalogue = assigner.catalogue()
    control = AgentControl(store)

    by_id = {item["specialist_id"]: item for item in snapshots}
    chosen = by_id.get(selected) if selected else None

    edges = ecosystem.delegation_edges(engagement_id)
    # Edges the projection can draw: both ends must be a real agent.
    scenegraph = [
        edge
        for edge in edges
        if edge["from"] in by_id and edge["to"] in by_id
    ]

    counts: dict[str, int] = {}
    for item in snapshots:
        counts[item["state"]] = counts.get(item["state"], 0) + 1
    cards = "".join(
        f'<div class="card"><div class="n">{counts.get(state, 0)}</div>'
        f'<div class="k">{_ESC(state)}</div></div>'
        for state in (
            AgentState.RUNNING.value,
            AgentState.QUEUED.value,
            AgentState.IDLE.value,
            AgentState.BLOCKED.value,
            AgentState.FAILED.value,
            AgentState.DORMANT.value,
        )
    )

    legend = "".join(
        f'<span style="display:inline-flex;align-items:center;gap:.35rem;'
        f'margin-right:.9rem;font-size:.7rem;color:var(--fg-dim)">'
        f'<span style="width:8px;height:8px;border-radius:50%;background:{colour};'
        f'display:inline-block;box-shadow:0 0 6px {colour}"></span>{_ESC(state)}</span>'
        for state, colour in _STATE_COLOURS.items()
    )

    detail = ""
    if chosen is not None:
        timeline = ecosystem.activity(engagement_id, chosen["specialist_id"])
        agent_tasks = [
            task
            for task in store.list_agent_tasks(engagement_id)
            if str(task["role"]) == chosen["task_role"]
        ]
        timeline_rows = "".join(
            f'<tr><td class="muted">{_ESC(item["at"][:19])}</td>'
            f"<td>{_ESC(item['kind'])}</td>"
            f"<td>{_ESC(item['task_type'])}</td>"
            f"<td>{_pill(item['state']) if item['state'] in _STATE_COLOURS else _ESC(item['state'])}</td>"
            f'<td class="muted">{_ESC(item["detail"][:160])}</td></tr>'
            for item in reversed(timeline[-40:])
        )
        active = chosen["active_task"]
        active_html = (
            f"<p><strong>{_ESC(str(active['task_type']))}</strong> &middot; "
            f"{_pill(str(active['state']))} &middot; "
            f'<span class="muted">task {_ESC(str(active["task_id"])[:8])}</span></p>'
            if active
            else '<p class="muted">No task is currently assigned to this agent.</p>'
        )
        detail = f"""
<h2 id="agent-detail">Agent &mdash; {_ESC(chosen["specialist_id"])}</h2>
<div class="cards">
  <div class="card"><div class="n">{chosen["queued"]}</div><div class="k">queued</div></div>
  <div class="card"><div class="n">{chosen["completed"]}</div><div class="k">completed</div></div>
  <div class="card"><div class="n">{chosen["failed"]}</div><div class="k">failed</div></div>
  <div class="card"><div class="n">{_ESC(chosen["state"])}</div><div class="k">state</div></div>
</div>
<p class="muted">Task role {_ESC(chosen["task_role"])} &middot;
{"advisory only" if chosen["advisory_only"] else "operational"} &middot;
{"control plane" if chosen.get("control_plane") else ("holds execution authority" if chosen["execution_authority"] else "no execution authority")}
 &middot; {"uses a model provider" if chosen["uses_model_provider"] else "deterministic, no model provider"}</p>
{active_html}
<h2>Controls</h2>
{_controls_panel(chosen, agent_tasks, csrf, control)}
<h2>Model configuration</h2>
{_model_panel(chosen, catalogue, assigner.history(chosen["specialist_id"]), csrf)}
<h2>Activity timeline</h2>
<p class="muted">Merged task rows and system events, oldest first. Task rows carry
state and the assigned model; events carry the transitions and their reasons, so
neither source alone tells the whole story.</p>
{_table(("When", "Kind", "Task", "State", "Detail"), [timeline_rows] if timeline_rows else [], "No recorded activity for this agent.")}
"""

    # RA17 is the approved specialist roster (roles/lenses assigned to Features).
    # It is a different vocabulary from the pipeline task contracts above, so show
    # it explicitly rather than leaving the ten assigned specialist roles hidden
    # behind the dashboard summary API.
    from collections import Counter

    from research_core.specialists import SpecialistOrchestrationService

    specialist_service = SpecialistOrchestrationService(store)
    specialist_assignments = specialist_service.list_assignments(engagement_id)
    specialist_products = specialist_service.list_work_products(engagement_id)
    active_by_specialist = Counter(
        str(item["specialist_id"])
        for item in specialist_assignments
        if str(item.get("state")) == "ACTIVE"
    )
    product_counts = Counter(
        (str(item["specialist_id"]), str(item.get("state")))
        for item in specialist_products
    )
    latest_product: dict[str, str] = {}
    for item in specialist_products:
        latest_product[str(item["specialist_id"])] = str(item["product_type"])
    ra17_rows = "".join(
        f'<tr><td>{_ESC(item["specialist_id"])}</td>'
        f'<td>{_ESC(item["name"])}</td>'
        f'<td>{_ESC(", ".join(str(value) for value in item["function_classes"]))}</td>'
        f'<td>{active_by_specialist.get(str(item["specialist_id"]), 0)}</td>'
        f'<td>{product_counts.get((str(item["specialist_id"]), "PRODUCED"), 0)}</td>'
        f'<td>{product_counts.get((str(item["specialist_id"]), "CONSUMED"), 0)}</td>'
        f'<td class="muted">{_ESC(latest_product.get(str(item["specialist_id"]), "—"))}</td>'
        f'<td class="muted">advisory &middot; no execution authority</td></tr>'
        for item in specialist_service.definitions()
    )

    provider_rows = [
        item.to_dict() for item in ModelCatalogue(store).researcher_providers()
    ]

    # A meta refresh is a real server-driven update and needs no script, so it
    # survives `default-src 'none'` where polling would not.
    refresh = (
        f'<meta http-equiv="refresh" content="{int(refresh_seconds)}">'
        if refresh_seconds > 0
        else ""
    )
    def refresh_href(interval: int, label: str) -> str:
        link = _view_href(rot=rotation, agent=selected, refresh=interval)
        return f'<a class="btn-ghost" href="{link}" rel="nofollow">{label}</a>'

    # When auto-refresh is ON the control offers to stop it (0); when it is OFF the
    # control offers to start it (5). The earlier condition was inverted, so the
    # "stop" link restarted the timer it claimed to stop.
    refresh_control = (
        refresh_href(0, "stop auto-refresh")
        if refresh_seconds > 0
        else refresh_href(5, "auto-refresh every 5s")
    )

    return f"""{refresh}
<h1>Agent control centre</h1>
<p class="muted">Twelve pipeline and advisory specialist contracts, with state derived from the
orchestrator task queue or the advisory service completion events that actually ran
(advisory research roles are event-driven, not task-role aliases). Select a node or a
row to inspect. {refresh_control}</p>
<div class="cards">{cards}</div>
{_constellation(snapshots, scenegraph, rotation=rotation,
                    selected=selected, refresh_seconds=refresh_seconds)}
<div style="margin:.5rem 0 1rem">{legend}</div>
<h2>Agents</h2>
<p class="muted">Twelve pipeline and advisory specialist contracts. Advisory research roles are event-driven.</p>
{_table(("Agent", "State", "Model", "Queued", "Done", "Failed", "Last activity"),
        [_agent_row(item) for item in snapshots],
        "No agents in the roster.")}
<h2>RA17 specialist roster</h2>
<p class="muted">Ten configured specialist roles assigned to Features by observed
function class. They produce advisory work products consumed by the Orchestrator
and never hold execution authority. Assignments: {len(specialist_assignments)}
({sum(active_by_specialist.values())} active); work products:
{len(specialist_products)}.</p>
{_table(("Specialist", "Name", "Function classes", "Active assignments", "Produced", "Consumed", "Latest product", "Boundary"),
        [ra17_rows] if ra17_rows else [], "No RA17 specialists in the roster.")}
<h2>Delegation</h2>
{_delegation_table(scenegraph)}
{detail}
<h2>Providers</h2>
{_providers_panel(provider_rows, csrf)}
"""
