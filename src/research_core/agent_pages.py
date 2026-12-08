"""The agent control centre: one page over the real agent ecosystem.

Two views of the same data, deliberately
----------------------------------------

A **3D constellation** shows the shape of the system at a glance: which agents are
running, who is delegating to whom, and where activity is concentrated. It answers
"what is happening right now" faster than any table.

A **detail panel and timeline** answer "why", "since when", and "what exactly" --
questions a spatial view is bad at. Both read the same `AgentEcosystem` snapshots,
so they cannot disagree, and the timeline is always available even where the 3D
canvas cannot render.

The accessibility fallback is not a courtesy. A canvas-only interface excludes
anyone using a screen reader or a browser without WebGL, and the list carries the
same information.

Rendering is server-side HTML; the only client JavaScript is the canvas projection
and the model-assignment form. No state lives in the browser: a control posts to a
real endpoint that calls a real service method.
"""
from __future__ import annotations

import json
from typing import Any

from research_core.agent_ecosystem import AgentEcosystem, AgentState

_ESC = __import__("html").escape

# Colours per state, kept here rather than in the stylesheet because the canvas
# reads them and the legend is generated from the same table.
_STATE_COLOURS: dict[str, str] = {
    AgentState.RUNNING.value: "#38e1c6",
    AgentState.QUEUED.value: "#6fd6ff",
    AgentState.IDLE.value: "#4a5b6b",
    AgentState.DORMANT.value: "#2c3742",
    AgentState.BLOCKED.value: "#e0b050",
    AgentState.FAILED.value: "#e05c6e",
}


def _pill(state: str) -> str:
    colour = _STATE_COLOURS.get(state, "#4a5b6b")
    return (
        f'<span class="pill" style="background:{colour}22;color:{colour};'
        f'border-color:{colour}66">{_ESC(state)}</span>'
    )


def _agent_row(snapshot: dict[str, Any]) -> str:
    model = snapshot["model_id"] or "unresolved"
    source = snapshot["model_source"]
    unavailable = "" if snapshot["model_available"] else ' <span class="bad">unavailable</span>'
    advisory = " <span class=\"muted\">advisory</span>" if snapshot["advisory_only"] else ""
    return (
        f"<tr><td><a href=\"/agents?agent={_ESC(snapshot['specialist_id'])}\">"
        f"{_ESC(snapshot['specialist_id'])}</a>{advisory}</td>"
        f"<td>{_pill(snapshot['state'])}</td>"
        f"<td>{_ESC(model)}{unavailable}<br><span class=\"muted\">{_ESC(source)}</span></td>"
        f"<td>{snapshot['queued']}</td>"
        f"<td>{snapshot['completed']}</td>"
        f"<td class=\"{'bad' if snapshot['failed'] else 'muted'}\">{snapshot['failed']}</td>"
        f"<td class=\"muted\">{_ESC(snapshot['last_activity'][:19])}</td></tr>"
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
            "no model to select. It is deterministic by design.</div>"
        )
    # Grouped by provider so 237 models stay navigable.
    by_provider: dict[str, list[dict[str, Any]]] = {}
    for item in catalogue:
        by_provider.setdefault(item["provider"], []).append(item)
    groups = []
    for provider_id, models in sorted(by_provider.items()):
        options = "".join(
            f'<option value="{_ESC(m["model_key"])}"'
            + (" selected" if m["model_key"] == snapshot["model_id"] else "")
            + ("" if m["available"] else " disabled")
            + f'>{_ESC(m["display_name"])}'
            + ("" if m["available"] else " (credential missing)")
            + "</option>"
            for m in sorted(models, key=lambda x: x["display_name"])
        )
        groups.append(
            f'<optgroup label="{_ESC(models[0]["provider_name"])}">'
            f"{options}</optgroup>"
        )
    rows = "".join(
        f"<tr><td class=\"muted\">{_ESC(str(item['created_at'])[:19])}</td>"
        f"<td>{_ESC(str(item['from_model']) or '—')}</td>"
        f"<td>{_ESC(str(item['to_model']) or 'cleared')}</td>"
        f"<td>{_ESC(str(item['assigned_by']))}</td>"
        f"<td class=\"muted\">{_ESC(str(item['rationale'])[:80])}</td></tr>"
        for item in reversed(history[-8:])
    )
    current = next(
        (m for m in catalogue if m["model_key"] == snapshot["model_id"]), None
    )
    detail = ""
    if current is not None:
        detail = (
            f'<p class="muted">Provider <strong>{_ESC(current["provider_name"])}</strong>'
            f' &middot; tools {"yes" if current["tools"] else "no"}'
            f' &middot; reasoning {"yes" if current["reasoning"] else "no"}'
            + (
                f' &middot; context {current["context_limit"]}'
                if current["context_limit"]
                else ""
            )
            + (
                f' &middot; cost in/out {current["cost_input"]}/{current["cost_output"]}'
                if current["cost_input"] or current["cost_output"]
                else " &middot; free"
            )
            + f' &middot; source {_ESC(current["source"])}</p>'
        )
        if not current["available"]:
            detail += (
                '<p class="bad">This provider needs '
                + _ESC(" or ".join(current["credential_env"]) or "a credential")
                + ", which is not present in the environment. Set it before this "
                "model can be used.</p>"
            )
    return f"""
{detail}
<div class="toolbar">
<form method="post" action="/action" class="inline-form">
  <input type="hidden" name="csrf" value="{_ESC(csrf)}">
  <input type="hidden" name="action" value="assign-agent-model">
  <input type="hidden" name="specialist_id" value="{_ESC(snapshot['specialist_id'])}">
  <select name="model_id" style="min-width:280px">{''.join(groups)}</select>
  <input name="rationale" placeholder="why this model" size="24" required>
  <button>Assign model</button>
</form>
<form method="post" action="/action" class="inline-form">
  <input type="hidden" name="csrf" value="{_ESC(csrf)}">
  <input type="hidden" name="action" value="clear-agent-model">
  <input type="hidden" name="specialist_id" value="{_ESC(snapshot['specialist_id'])}">
  <input name="rationale" placeholder="why clear" size="20" required>
  <button class="secondary">Clear override</button>
</form>
</div>
<p class="muted">Effective: <strong>{_ESC(snapshot['model_id'])}</strong>
 via {_ESC(snapshot['model_source'])}. The default is OpenCode's configured model;
 an assignment here overrides it for this agent only, validated against the
 catalogue and taking effect on the next task.</p>
{_table(("When", "From", "To", "By", "Why"), [rows], "No model changes recorded.") if rows else '<div class="empty">No model changes recorded.</div>'}
"""


def _providers_panel(providers: list[dict[str, Any]], csrf: str) -> str:
    """Researcher-registered providers. OpenCode's own are read-only here."""
    rows = "".join(
        f"<tr><td>{_ESC(p['provider_id'])}</td><td>{_ESC(p['name'])}</td>"
        f"<td class=\"muted\">{_ESC(p['base_url'])}</td>"
        f"<td>{_ESC(', '.join(p['credential_env']))}</td>"
        f"<td>\u2014</td>"
        f"<td><form method=\"post\" action=\"/action\" class=\"inline-form\">"
        f"<input type=\"hidden\" name=\"csrf\" value=\"{_ESC(csrf)}\">"
        f"<input type=\"hidden\" name=\"action\" value=\"remove-provider\">"
        f"<input type=\"hidden\" name=\"provider_id\" value=\"{_ESC(p['provider_id'])}\">"
        f"<input name=\"rationale\" placeholder=\"why\" size=\"14\" required>"
        f"<button class=\"danger\">Remove</button></form></td></tr>"
        for p in providers
    )
    return f"""
<p class="muted">Models come from OpenCode's configured providers by default.
Registering a provider here adds to that catalogue; it does not replace it.
The credential is an <strong>environment variable name</strong>, never a value:
Zetsu reports whether the variable is set, and never reads it.</p>
{_table(("Provider", "Name", "Base URL", "Credential env", "Models", ""),
        [rows] if rows else [],
        "No researcher-registered providers. OpenCode's configured providers are in use.")}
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


def _table(headers: tuple[str, ...], rows: list[str], empty: str) -> str:
    if not rows:
        return f'<div class="empty">{_ESC(empty)}</div>'
    head = "".join(f"<th>{_ESC(name)}</th>" for name in headers)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(rows)}</tbody></table>"


def _constellation(payload: dict[str, Any]) -> str:
    """Server-rendered 3D constellation with a canvas renderer.

    The node and edge data is embedded as JSON so the client does no data fetching
    and cannot disagree with the list below it. If WebGL or scripting is
    unavailable the container is hidden and the list carries the same facts.
    """
    blob = json.dumps(payload).replace("</", "<\\/")
    return f"""
<div id="constellation" style="position:relative;height:440px;margin:.8rem 0;
  border:1px solid var(--line);border-radius:4px;overflow:hidden;
  background:radial-gradient(700px 340px at 50% 45%,rgba(56,225,198,.05),transparent 70%),#070b10">
  <canvas id="c3d" style="display:block;width:100%;height:100%"></canvas>
  <div style="position:absolute;left:.8rem;bottom:.7rem;font-size:.66rem;
    color:var(--fg-faint);letter-spacing:.08em">
    drag to rotate &middot; click a node to inspect
  </div>
</div>
<script>
(() => {{
  const DATA = {blob};
  const canvas = document.getElementById('c3d');
  const wrap = document.getElementById('constellation');
  if (!canvas || !canvas.getContext) {{ wrap.style.display = 'none'; return; }}
  const ctx = canvas.getContext('2d');
  if (!ctx) {{ wrap.style.display = 'none'; return; }}

  const nodes = DATA.nodes, edges = DATA.edges;
  const N = nodes.length || 1;
  // Deterministic ring layout: stable across reloads so a returning operator
  // recognises positions, and no physics loop to burn CPU.
  nodes.forEach((n, i) => {{
    const a = (i / N) * Math.PI * 2;
    const r = n.central ? 0 : 1;
    n.x = Math.cos(a) * r; n.y = Math.sin(a) * r * 0.42;
    n.z = Math.sin(a) * r * 0.75;
  }});

  let rotY = 0.5, rotX = -0.35, dragging = false, lastX = 0, lastY = 0;
  let hover = null, selected = DATA.selected || null;

  const project = (p) => {{
    const cy = Math.cos(rotY), sy = Math.sin(rotY);
    let x = p.x * cy - p.z * sy;
    let z = p.x * sy + p.z * cy;
    const cx = Math.cos(rotX), sx = Math.sin(rotX);
    let y = p.y * cx - z * sx;
    z = p.y * sx + z * cx;
    const d = 2.6;
    const s = d / (d + z);
    const w = canvas.width, h = canvas.height;
    return {{ sx: w / 2 + x * s * w * 0.33, sy: h / 2 + y * s * h * 0.62, s, z }};
  }};

  const resize = () => {{
    const rect = wrap.getBoundingClientRect();
    canvas.width = Math.max(300, rect.width);
    canvas.height = Math.max(220, rect.height);
  }};

  const draw = (t) => {{
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    const proj = nodes.map(project);

    // edges first, dimmer when either end is idle
    edges.forEach((e) => {{
      const a = proj[e.a], b = proj[e.b];
      if (!a || !b) return;
      const active = e.state === 'RUNNING' || e.state === 'QUEUED';
      ctx.beginPath();
      ctx.moveTo(a.sx, a.sy);
      ctx.lineTo(b.sx, b.sy);
      ctx.strokeStyle = active ? 'rgba(56,225,198,.42)' : 'rgba(74,91,107,.22)';
      ctx.lineWidth = active ? 1.4 : 0.8;
      ctx.stroke();
      if (active) {{
        // a single travelling pulse, phase-offset per edge so they do not march
        const p = ((t / 1400) + e.a * 0.37) % 1;
        ctx.beginPath();
        ctx.arc(a.sx + (b.sx - a.sx) * p, a.sy + (b.sy - a.sy) * p, 2.1, 0, 7);
        ctx.fillStyle = '#38e1c6';
        ctx.fill();
      }}
    }});

    nodes.forEach((n, i) => {{
      const p = proj[i];
      const isSel = selected === n.id;
      const isHover = hover === n.id;
      const base = n.colour || '#4a5b6b';
      const r = (n.central ? 13 : 8) * p.s;

      if (n.state === 'RUNNING') {{
        const pulse = 1 + Math.sin(t / 420 + i) * 0.16;
        ctx.beginPath();
        ctx.arc(p.sx, p.sy, r * 2.1 * pulse, 0, 7);
        ctx.fillStyle = base + '22';
        ctx.fill();
      }}
      ctx.beginPath();
      ctx.arc(p.sx, p.sy, r, 0, 7);
      ctx.fillStyle = base;
      ctx.fill();
      if (isSel || isHover) {{
        ctx.strokeStyle = '#eaf6f2';
        ctx.lineWidth = 1.6;
        ctx.stroke();
      }}
      ctx.fillStyle = p.s > 0.9 ? '#c9d6e2' : '#7d8c9b';
      ctx.font = '10px ui-monospace,monospace';
      ctx.textAlign = 'center';
      ctx.fillText(n.id, p.sx, p.sy + r + 12);
    }});
    requestAnimationFrame(draw);
  }};

  const pick = (ev) => {{
    const rect = canvas.getBoundingClientRect();
    const mx = (ev.clientX - rect.left) * (canvas.width / rect.width);
    const my = (ev.clientY - rect.top) * (canvas.height / rect.height);
    let best = null, bestD = 18;
    nodes.forEach((n, i) => {{
      const p = project(n);
      const d = Math.hypot(p.sx - mx, p.sy - my);
      if (d < bestD) {{ bestD = d; best = n.id; }}
    }});
    return best;
  }};

  canvas.addEventListener('mousedown', (e) => {{ dragging = true; lastX = e.clientX; lastY = e.clientY; }});
  window.addEventListener('mouseup', () => {{ dragging = false; }});
  canvas.addEventListener('mousemove', (e) => {{
    if (dragging) {{
      rotY += (e.clientX - lastX) * 0.008;
      rotX += (e.clientY - lastY) * 0.005;
      rotX = Math.max(-1.2, Math.min(1.2, rotX));
      lastX = e.clientX; lastY = e.clientY;
    }} else {{
      hover = pick(e);
      canvas.style.cursor = hover ? 'pointer' : 'grab';
    }}
  }});
  canvas.addEventListener('click', (e) => {{
    const hit = pick(e);
    if (hit) window.location = '/agents?agent=' + encodeURIComponent(hit);
  }});

  window.addEventListener('resize', resize);
  resize();
  requestAnimationFrame(draw);
}})();
</script>
"""


def agents_page(
    store,
    engagement_id: str,
    *,
    session_id: str,
    csrf: str,
    selected: str = "",
) -> str:
    """Render the control centre. Reads only; every control posts elsewhere."""
    from research_core.agent_models import AgentModelAssigner
    from research_core.agent_ecosystem import AgentEcosystem

    ecosystem = AgentEcosystem(store)
    snapshots = [item.to_dict() for item in ecosystem.snapshots(engagement_id)]
    assigner = AgentModelAssigner(store)
    catalogue = assigner.catalogue()
    from research_core.model_catalogue import ModelCatalogue

    provider_rows = [
        item.to_dict() for item in ModelCatalogue(store).researcher_providers()
    ]

    by_id = {item["specialist_id"]: item for item in snapshots}
    chosen = by_id.get(selected) if selected else None

    # Constellation payload: node index edges, because the canvas only needs
    # positions and colours, never the agent records themselves.
    index = {item["specialist_id"]: position for position, item in enumerate(snapshots)}
    edges = []
    for edge in ecosystem.delegation_edges(engagement_id):
        if edge["from"] in index and edge["to"] in index:
            edges.append(
                {
                    "a": index[edge["from"]],
                    "b": index[edge["to"]],
                    "state": edge["state"],
                }
            )
    nodes = [
        {
            "id": item["specialist_id"],
            "state": item["state"],
            "colour": _STATE_COLOURS.get(item["state"], "#4a5b6b"),
            "central": item["specialist_id"] == "ORCHESTRATOR",
        }
        for item in snapshots
    ]

    legend = "".join(
        f'<span style="display:inline-flex;align-items:center;gap:.35rem;'
        f'margin-right:.9rem;font-size:.7rem;color:var(--fg-dim)">'
        f'<span style="width:8px;height:8px;border-radius:50%;background:{colour};'
        f'display:inline-block;box-shadow:0 0 6px {colour}"></span>{_ESC(state)}</span>'
        for state, colour in _STATE_COLOURS.items()
    )

    rows = [_agent_row(item) for item in snapshots]
    counts = {}
    for item in snapshots:
        counts[item["state"]] = counts.get(item["state"], 0) + 1
    cards = "".join(
        f'<div class="card"><div class="n">{counts.get(state, 0)}</div>'
        f'<div class="k">{_ESC(state)}</div></div>'
        for state in (
            AgentState.RUNNING.value,
            AgentState.QUEUED.value,
            AgentState.IDLE.value,
            AgentState.FAILED.value,
            AgentState.DORMANT.value,
        )
    )

    detail = ""
    if chosen is not None:
        timeline = ecosystem.activity(engagement_id, chosen["specialist_id"])
        tl_rows = "".join(
            f"<tr><td class=\"muted\">{_ESC(item['at'][:19])}</td>"
            f"<td>{_ESC(item['kind'])}</td>"
            f"<td>{_ESC(item['task_type'])}</td>"
            f"<td>{_pill(item['state']) if item['state'] in _STATE_COLOURS else _ESC(item['state'])}</td>"
            f"<td class=\"muted\">{_ESC(item['detail'][:160])}</td></tr>"
            for item in reversed(timeline[-40:])
        )
        active = chosen["active_task"]
        active_html = (
            f"<p><strong>{_ESC(str(active['task_type']))}</strong> &middot; "
            f"{_pill(str(active['state']))} &middot; "
            f"<span class=\"muted\">task {_ESC(str(active['task_id'])[:8])}</span></p>"
            if active
            else '<p class="muted">No task is currently assigned to this agent.</p>'
        )
        detail = f"""
<h2>Agent &mdash; {_ESC(chosen['specialist_id'])}</h2>
<div class="cards">
  <div class="card"><div class="n">{chosen['queued']}</div><div class="k">queued</div></div>
  <div class="card"><div class="n">{chosen['completed']}</div><div class="k">completed</div></div>
  <div class="card"><div class="n">{chosen['failed']}</div><div class="k">failed</div></div>
  <div class="card"><div class="n">{_ESC(chosen['state'])}</div><div class="k">state</div></div>
</div>
<p class="muted">Task role {_ESC(chosen['task_role'])} &middot;
{'advisory only' if chosen['advisory_only'] else 'operational'} &middot;
{'holds execution authority' if chosen['execution_authority'] else 'no execution authority'}</p>
{active_html}
<h2>Model configuration</h2>
{_model_panel(chosen, catalogue, assigner.history(chosen['specialist_id']), csrf)}
<h2>Activity timeline</h2>
{_table(("When", "Kind", "Task", "State", "Detail"), [tl_rows], "No recorded activity for this agent.")}
"""

    return f"""
<h1>Agent control centre</h1>
<p class="muted">Twelve specialists from the roster, with state derived from the
tasks the orchestrator actually queued. Select a node or a row to inspect.</p>
<div class="cards">{cards}</div>
{_constellation({"nodes": nodes, "edges": edges, "selected": selected})}
<div style="margin:.5rem 0 1rem">{legend}</div>
{_table(("Agent", "State", "Model", "Queued", "Done", "Failed", "Last activity"), rows, "No agents in the roster.")}
{detail}
<h2>Providers</h2>
{_providers_panel(provider_rows, csrf)}
"""
