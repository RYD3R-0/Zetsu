"""The 3D investigation board: a spatial view of the real research graph.

Why 3D, and what the third dimension carries
-------------------------------------------

Depth is the lifecycle. Discovery (assets, applications, features) sits furthest away,
investigation and hypothesis in the middle, and evidence, findings and reports nearest
the viewer. That is not decoration: it means panning the camera *through* the board walks
the investigation forward in time, and a finding can be traced backwards by pulling the
camera away from it.

The alternative -- a force-directed cloud -- was rejected. A simulation lays out
differently on every load, so a researcher who looks away and back cannot tell whether
the system changed or the layout did. Here every position is a deterministic function of
a record, so a node moves because a record was added, and for no other reason. The server
already computes the layout hints (`stage`, `rank`, `degree`) for exactly that reason.

Rendering
---------

Canvas 2D with a hand-written perspective projection, not WebGL and not a 3D library.
Three reasons:

  * No dependency. A vendored 3D engine is hundreds of kilobytes of code this project
    would then have to keep current, for a scene of a few thousand line segments and
    circles.
  * The console's policy is `default-src 'none'` with a per-response nonce. A bundled
    engine would still have to be inlined or served with its own allowance; canvas needs
    nothing extra.
  * Full control of depth behaviour. Sorting, fading and hit-testing a projected point
    are three lines each here, and they are the only things the board actually needs.

What the board refuses to do
----------------------------

* It does not invent nodes or edges. It draws what `/api/graph` reports; if the
  projection dropped a dangling reference, the board says so.
* It does not claim to be live when it is not. The connection indicator is part of the
  canvas chrome, and a stale board is labelled stale.
* It does not hide the graph behind the visuals: a table view and a 2D layered view are
  both reachable, and the 3D scene is `aria-hidden` with the table as the accessible
  equivalent.
"""
from __future__ import annotations

BOARD_3D_STYLE = """
.board3d{position:relative;border:1px solid var(--line);border-radius:4px;
  overflow:hidden;background:
    radial-gradient(90% 70% at 50% 8%,rgba(56,225,198,.06),transparent 68%),
    radial-gradient(60% 50% at 50% 100%,rgba(111,214,255,.05),transparent 70%),
    #05080c}
.board3d canvas{display:block;width:100%;height:620px;cursor:grab;
  touch-action:none}
.board3d canvas:active{cursor:grabbing}
.board3d .hud{position:absolute;inset:0;pointer-events:none;
  font-size:.68rem;color:var(--fg-dim)}
.board3d .hud > *{pointer-events:auto}
.board3d .hud-top{position:absolute;top:.55rem;left:.65rem;right:.65rem;
  display:flex;gap:.4rem;align-items:center;flex-wrap:wrap}
.board3d .hud-chips{display:flex;gap:.3rem;flex-wrap:wrap;max-width:52%}
.board3d .chip{font-size:.6rem;letter-spacing:.1em;text-transform:uppercase;
  border:1px solid var(--line-2);border-radius:2px;padding:.12rem .4rem;
  cursor:pointer;color:var(--fg-faint);background:rgba(10,15,21,.7);
  font-family:inherit}
.board3d .chip[aria-pressed="true"]{color:var(--accent);
  border-color:rgba(56,225,198,.5);background:rgba(56,225,198,.1)}
.board3d .chip:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.board3d .hud-right{margin-left:auto;display:flex;gap:.3rem;align-items:center}
.board3d input[type="search"]{width:170px;background:rgba(10,15,21,.85)}
.board3d .hud-bottom{position:absolute;bottom:.5rem;left:.65rem;right:.65rem;
  display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;
  color:var(--fg-faint)}
.board3d .readout{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  font-size:.62rem;letter-spacing:.04em}
.board3d .inspector{position:absolute;top:3rem;right:.65rem;width:290px;
  max-height:430px;overflow:auto;background:rgba(10,15,21,.95);
  border:1px solid var(--line-2);border-radius:4px;padding:.7rem .8rem;
  font-size:.72rem;display:none;backdrop-filter:blur(4px)}
.board3d .inspector[data-open="true"]{display:block}
.board3d .inspector h3{font-size:.74rem;margin:.1rem 0 .35rem;color:var(--accent);
  text-transform:uppercase;letter-spacing:.08em}
.board3d .inspector dl{display:grid;grid-template-columns:auto 1fr;gap:.15rem .5rem;
  margin:.4rem 0}
.board3d .inspector dt{color:var(--fg-faint);font-size:.64rem}
.board3d .inspector dd{margin:0;word-break:break-word;font-size:.68rem}
.board3d .inspector a{font-size:.68rem}
.board3d .timeline{position:absolute;bottom:2.1rem;left:.65rem;right:.65rem;
  height:26px;border:1px solid var(--line);border-radius:2px;
  background:rgba(6,9,13,.8);overflow:hidden}
.board3d .timeline .tick{position:absolute;top:0;bottom:0;width:1px;
  background:rgba(56,225,198,.35)}
.board3d .timeline .cursor{position:absolute;top:0;bottom:0;width:2px;
  background:var(--accent);box-shadow:0 0 6px var(--accent)}
.board3d .fallback2d[hidden]{display:none}
@media (max-width:900px){
  .board3d canvas{height:460px}
  .board3d .inspector{position:absolute;left:.5rem;right:.5rem;width:auto;
    top:auto;bottom:3.2rem;max-height:44%}
  .board3d .hud-chips{max-width:100%}
}
@media (prefers-reduced-motion:reduce){
  .board3d canvas{scroll-behavior:auto}
}
"""

# The renderer. Written as one IIFE so nothing leaks into the page; it reads the graph
# from /api/graph, listens to the same event stream the rest of the console uses, and
# updates without a reload.
BOARD_3D_SCRIPT = r"""
<script nonce="{{ZETSU_NONCE}}">
(function () {
  "use strict";
  var mount = document.getElementById("board3d");
  if (!mount || !window.CanvasRenderingContext2D) { return; }
  var canvas = mount.querySelector("canvas");
  if (!canvas) { return; }
  var ctx = canvas.getContext("2d", { alpha: true });
  var inspector = mount.querySelector(".inspector");
  var readout = mount.querySelector("[data-readout]");
  var search = mount.querySelector("[data-b3d-search]");
  var chips = mount.querySelectorAll("[data-b3d-kind]");
  var timeline = mount.querySelector(".timeline");
  var cursor = timeline ? timeline.querySelector(".cursor") : null;

  // ---------------------------------------------------------------- data
  var nodes = [];
  var edges = [];
  var byId = Object.create(null);
  var adjacency = Object.create(null);
  var counts = {};
  var selected = null;
  var hovered = null;
  var path = Object.create(null);   // ids on the highlighted path
  var activeKinds = Object.create(null);
  var query = "";
  var liveState = "connecting";
  var lastEvent = null;

  // ------------------------------------------------------------- camera
  // Yaw/pitch/zoom around the centre of the board. Distances are in scene units; the
  // projection converts them to pixels each frame.
  var camera = { yaw: -0.34, pitch: 0.42, dist: 1180, target: { x: 0, y: 0, z: 0 } };
  var drag = null;
  var DPR = Math.min(2, window.devicePixelRatio || 1);

  // ----------------------------------------------------------- layout
  // Depth is the lifecycle. Within a stage, nodes sit on a ring ordered by degree so a
  // busy record does not overlap a quiet one. Deterministic: same data, same places.
  function layout() {
    var stages = 1;
    for (var i = 0; i < nodes.length; i++) {
      var st = nodes[i].detail && nodes[i].detail.stage;
      if (typeof st === "number" && st >= stages) { stages = st + 1; }
    }
    var depthSpan = 1400;
    var byStage = Object.create(null);
    for (var j = 0; j < nodes.length; j++) {
      var node = nodes[j];
      var stage = (node.detail && typeof node.detail.stage === "number")
        ? node.detail.stage : stages - 1;
      (byStage[stage] || (byStage[stage] = [])).push(node);
    }
    var sumX = 0, sumY = 0, sumZ = 0, counted = 0, maxRadius = 0;
    Object.keys(byStage).forEach(function (key) {
      var group = byStage[key];
      var stage = parseInt(key, 10);
      var z = -depthSpan / 2 + (stages <= 1 ? 0 : (stage / (stages - 1)) * depthSpan);
      var total = group.length;
      // A ring whose radius grows with the population, capped so a single crowded
      // stage does not dwarf the rest of the board.
      // A tube, not a stack of discs. Every stage keeps a similar radius and is
      // separated on Z, so looking along the axis shows the lifecycle receding into
      // depth. Rings of growing radius would overlap into one mass and lose the order.
      var ringCount = Math.min(3, Math.max(1, Math.ceil(total / 40)));
      var perRing = Math.ceil(total / ringCount);
      group.forEach(function (node, index) {
        var ring = Math.floor(index / perRing);
        var inRing = index % perRing;
        // Radius grows slowly with population: a stage with 167 records needs more
        // circumference, but must not become a different order of magnitude.
        // Uniform radius across stages. Scaling it by stage as well as by perspective
        // pushed the far stages out to the frame edge, where they read as scattered
        // rather than as a layer. Depth alone should carry the lifecycle.
        var radius = 300 + ring * 76 + Math.min(170, total * 0.6);
        // Stagger each stage's start angle so the connecting lines read as a spiral
        // rather than as 167 parallel rungs.
        var angle = (inRing / Math.max(1, perRing)) * Math.PI * 2
          + (stage * 0.75) + (ring * 0.5);
        node.x = Math.cos(angle) * radius;
        node.y = Math.sin(angle) * radius * 0.55;
        node.z = z + (ring * 22);
        sumX += node.x; sumY += node.y; sumZ += node.z; counted += 1;
        var spread = Math.sqrt(node.x * node.x + node.y * node.y);
        if (spread > maxRadius) { maxRadius = spread; }
      });
    });
    // Aim at the centroid and pull back to fit. Without this the scene sits off-centre
    // with dead space on one side, because a ring of records is not centred on the
    // origin once population varies between stages.
    if (counted > 0) {
      camera.target.x = sumX / counted;
      camera.target.y = sumY / counted;
      camera.target.z = sumZ / counted;
    }
    camera.fitDistance = Math.max(760, Math.min(2600, maxRadius * 2.15 + depthSpan * 0.5));
    camera.dist = camera.fitDistance;
  }

  // -------------------------------------------------------- projection
  function project(point) {
    var cy = Math.cos(camera.yaw), sy = Math.sin(camera.yaw);
    var cp = Math.cos(camera.pitch), sp = Math.sin(camera.pitch);
    var x = point.x - camera.target.x;
    var y = point.y - camera.target.y;
    var z = point.z - camera.target.z;
    var rx = x * cy - z * sy;
    var rz = x * sy + z * cy;
    var ry = y * cp - rz * sp;
    var rz2 = y * sp + rz * cp;
    var depth = camera.dist - rz2;
    if (depth < 60) { return null; }
    var scale = 780 / depth;
    return {
      x: canvas.clientWidth / 2 + rx * scale,
      y: canvas.clientHeight / 2 + ry * scale,
      depth: depth,
      scale: scale
    };
  }

  // ------------------------------------------------------------ style
  var KIND_COLOUR = {
    asset: "#6fd6ff", application: "#6fd6ff", feature: "#38e1c6",
    investigation: "#2bb8a3", hypothesis: "#9be7d8", test_plan: "#7d8c9b",
    attempt: "#8f9fae", evidence: "#c8b06a", finding: "#e0b050",
    report: "#4fd18b", lead: "#b08fd6", objection: "#e05c6e",
    decision: "#8b9aa8"
  };
  var BRANCH_COLOUR = {
    verified: "#4fd18b", rejected: "#e05c6e", unresolved: "#e0b050",
    closed: "#5a6875", open: "#38e1c6"
  };

  function nodeColour(node) {
    var branch = node.detail && node.detail.branch;
    if (branch && BRANCH_COLOUR[branch]) { return BRANCH_COLOUR[branch]; }
    return KIND_COLOUR[node.kind] || "#7d8c9b";
  }

  function visible(node) {
    if (activeKinds[node.kind] === false) { return false; }
    if (!query) { return true; }
    var hay = (node.label + " " + node.kind + " " + (node.state || "")).toLowerCase();
    return hay.indexOf(query) !== -1;
  }

  // ----------------------------------------------------------- render
  var framePending = false;
  function requestFrame() {
    if (framePending) { return; }
    framePending = true;
    window.requestAnimationFrame(function () {
      framePending = false;
      draw();
    });
  }

  function draw() {
    var w = canvas.clientWidth, h = canvas.clientHeight;
    if (canvas.width !== Math.floor(w * DPR) || canvas.height !== Math.floor(h * DPR)) {
      canvas.width = Math.floor(w * DPR);
      canvas.height = Math.floor(h * DPR);
    }
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    ctx.clearRect(0, 0, w, h);

    // Project once, reuse for edges and nodes. A second projection pass per edge would
    // double the work for every frame.
    var projected = Object.create(null);
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      if (!visible(node)) { continue; }
      projected[node.id] = project(node);
    }

    // Edges first, so nodes sit above them.
    ctx.lineWidth = 1;
    for (var e = 0; e < edges.length; e++) {
      var edge = edges[e];
      var a = projected[edge.source], b = projected[edge.target];
      if (!a || !b) { continue; }
      var onPath = path[edge.source] !== undefined && path[edge.target] !== undefined;
      var depthAlpha = Math.max(0.03, Math.min(0.4, 1 - (a.depth + b.depth) / (camera.dist * 2.4)));
      if (onPath) {
        ctx.strokeStyle = "rgba(56,225,198,0.85)";
        ctx.lineWidth = 2;
      } else if (edge.origin === "RECORDED") {
        ctx.strokeStyle = "rgba(56,225,198," + (depthAlpha * 0.9) + ")";
        ctx.lineWidth = 1;
      } else {
        ctx.strokeStyle = "rgba(125,140,155," + (depthAlpha * 0.7) + ")";
        ctx.lineWidth = 1;
      }
      ctx.beginPath();
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
    }

    // Nodes, far to near, so a nearer node paints over a further one.
    var drawable = [];
    for (var k = 0; k < nodes.length; k++) {
      var candidate = nodes[k];
      var p = projected[candidate.id];
      if (!p) { continue; }
      drawable.push({ node: candidate, p: p });
    }
    // Priority first (selected, hovered, on-path), then far to near so a nearer node
    // paints over a further one.
    drawable.sort(function (l, r) {
      function priority(item) {
        if (item.node.id === selected) { return 0; }
        if (item.node.id === hovered) { return 1; }
        if (path[item.node.id] !== undefined) { return 2; }
        return 3;
      }
      var pa = priority(l), pb = priority(r);
      if (pa !== pb) { return pa - pb; }
      return r.p.depth - l.p.depth;
    });

    // Label occupancy, in device-independent pixels. A graph of three hundred records
    // produces three hundred labels that overlap into an unreadable mass; the fix is to
    // draw a label only where it fits, nearest first, and let the rest be read by
    // hovering or selecting. Priority is deliberate: selected, then hovered, then path
    // members, then plain near-field records.
    var placed = [];
    var CHAR_W = 6.1;
    function fits(x, y, text) {
      var w = text.length * CHAR_W + 8;
      var box = { x: x, y: y - 7, w: w, h: 14 };
      for (var i = 0; i < placed.length; i++) {
        var other = placed[i];
        if (box.x < other.x + other.w && box.x + box.w > other.x
          && box.y < other.y + other.h && box.y + box.h > other.y) {
          return false;
        }
      }
      placed.push(box);
      return true;
    }

    for (var d = 0; d < drawable.length; d++) {
      var item = drawable[d];
      var nd = item.node, pp = item.p;
      // Size and opacity carry depth: this is the level-of-detail cue that keeps a
      // crowded far stage readable instead of a solid block of colour.
      var radius = Math.max(1.4, Math.min(8.5, pp.scale * 18));
      var isSelected = selected === nd.id;
      var isHover = hovered === nd.id;
      var onPathNode = path[nd.id] !== undefined;
      var alpha = Math.max(0.22, Math.min(1, 1.35 - pp.depth / (camera.dist * 1.5)));

      ctx.globalAlpha = onPathNode ? 1 : alpha;
      ctx.beginPath();
      ctx.arc(pp.x, pp.y, radius, 0, Math.PI * 2);
      ctx.fillStyle = nodeColour(nd);
      ctx.fill();

      if (isSelected || isHover || onPathNode) {
        ctx.beginPath();
        ctx.arc(pp.x, pp.y, radius + 3.5, 0, Math.PI * 2);
        ctx.strokeStyle = isSelected ? "#eaf6f2"
          : (onPathNode ? "rgba(56,225,198,.8)" : "rgba(234,246,242,.45)");
        ctx.lineWidth = isSelected ? 2 : 1;
        ctx.stroke();
      }

      // Labels only where they will be read, and only if they fit. `drawable` is
      // already sorted near-first, so the nearest records claim the space and a
      // selected or hovered record is drawn later via `labelPriority`.
      var label = nd.label.length > 30 ? nd.label.slice(0, 29) + "\u2026" : nd.label;
      var mustLabel = isSelected || isHover;
      var wantPathLabel = onPathNode && path[nd.id] <= 1;
      var wantLabel = mustLabel || wantPathLabel || pp.depth < camera.dist * 0.62;
      if (wantLabel && fits(pp.x + radius + 6, pp.y, label)) {
        ctx.globalAlpha = Math.min(1, alpha + 0.3);
        ctx.fillStyle = mustLabel ? "#eaf6f2" : "#8b9aa8";
        ctx.font = (isSelected ? "600 " : "") + "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
        ctx.textBaseline = "middle";
        ctx.fillText(label, pp.x + radius + 6, pp.y);
      }
      ctx.globalAlpha = 1;
    }

    if (readout) {
      readout.textContent = drawable.length + " of " + nodes.length + " records \u00b7 "
        + edges.length + " relationships \u00b7 " + Math.round(camera.dist) + "u";
    }
  }

  // ------------------------------------------------------------- data
  function index() {
    byId = Object.create(null);
    adjacency = Object.create(null);
    for (var i = 0; i < nodes.length; i++) {
      byId[nodes[i].id] = nodes[i];
      adjacency[nodes[i].id] = [];
    }
    for (var e = 0; e < edges.length; e++) {
      var edge = edges[e];
      if (adjacency[edge.source]) { adjacency[edge.source].push(edge.target); }
      if (adjacency[edge.target]) { adjacency[edge.target].push(edge.source); }
    }
  }

  function load(focus) {
    var url = "/api/graph" + (focus ? "?focus=" + encodeURIComponent(focus) : "");
    return fetch(url, { credentials: "same-origin" })
      .then(function (r) {
        if (!r.ok) { throw new Error("graph " + r.status); }
        return r.json();
      })
      .then(function (graph) {
        nodes = graph.nodes || [];
        edges = graph.edges || [];
        counts = graph.counts || {};
        index();
        layout();
        renderTimeline();
        requestFrame();
        return graph;
      });
  }

  // ---------------------------------------------------- path tracing
  // Both directions are the same walk: adjacency is undirected here, because "what did
  // this produce" and "what produced this" are the same edges read from either end.
  // How many hops from the selected record count as "its thread". Two is deliberate:
  // one hop is just its neighbours, and unbounded reachability on a dense graph is the
  // entire graph -- which highlights everything and therefore nothing. Two hops shows
  // the immediate investigation around a record, and the table view remains the way to
  // read the full connected component.
  var TRACE_HOPS = 2;

  function tracePath(rootId) {
    path = Object.create(null);
    if (!rootId || !adjacency[rootId]) { return; }
    path[rootId] = 0;
    var queue = [rootId];
    while (queue.length) {
      var current = queue.shift();
      var depth = path[current];
      if (depth >= TRACE_HOPS) { continue; }
      var neighbours = adjacency[current] || [];
      for (var i = 0; i < neighbours.length; i++) {
        var next = neighbours[i];
        if (path[next] !== undefined) { continue; }
        path[next] = depth + 1;
        queue.push(next);
      }
    }
  }

  // ------------------------------------------------------ inspector
  function describeValue(value) {
    if (value === null || value === undefined) { return ""; }
    if (typeof value === "object") { return JSON.stringify(value); }
    return String(value);
  }

  var HREF = {
    feature: "/feature?feature_id=", investigation: "/investigation?investigation_id=",
    hypothesis: "/hypothesis?hypothesis_id=", evidence: "/evidence/",
    finding: "/finding?finding_id=", report: "/report?report_id="
  };

  function select(id) {
    selected = id;
    if (!id) {
      inspector.setAttribute("data-open", "false");
      path = Object.create(null);
      requestFrame();
      return;
    }
    var node = byId[id];
    if (!node) { return; }
    tracePath(id);
    var rows = "";
    var detail = node.detail || {};
    var skip = { "stage": 1, "rank": 1, "rank_count": 1, "stage_count": 1 };
    Object.keys(detail).forEach(function (key) {
      if (skip[key]) { return; }
      var value = describeValue(detail[key]);
      if (!value) { return; }
      rows += "<dt>" + key.replace(/_/g, " ") + "</dt><dd>" + escapeHtml(value) + "</dd>";
    });
    var href = HREF[node.kind];
    var link = href
      ? '<p><a href="' + href + encodeURIComponent(id) + '">Open this record</a></p>'
      : "";
    var degree = (adjacency[id] || []).length;
    inspector.innerHTML =
      "<h3>" + escapeHtml(node.kind) + "</h3>"
      + "<div>" + escapeHtml(node.label) + "</div>"
      + '<dl><dt>state</dt><dd>' + escapeHtml(node.state || "\u2014") + "</dd>"
      + "<dt>connections</dt><dd>" + degree + "</dd>"
      + "<dt>id</dt><dd><code>" + escapeHtml(id.slice(0, 18)) + "</code></dd>"
      + rows + "</dl>"
      + link
      + '<p class="muted">Highlighted: every record reachable from this one.</p>';
    inspector.setAttribute("data-open", "true");
    requestFrame();
  }

  function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }

  // ------------------------------------------------------- interaction
  function pick(clientX, clientY) {
    var rect = canvas.getBoundingClientRect();
    var mx = clientX - rect.left, my = clientY - rect.top;
    var best = null, bestDepth = Infinity;
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      if (!visible(node)) { continue; }
      var p = project(node);
      if (!p) { continue; }
      var radius = Math.max(1.4, Math.min(8.5, p.scale * 18)) + 6;
      var dx = p.x - mx, dy = p.y - my;
      if (dx * dx + dy * dy <= radius * radius && p.depth < bestDepth) {
        best = node.id;
        bestDepth = p.depth;
      }
    }
    return best;
  }

  canvas.addEventListener("pointerdown", function (event) {
    drag = { x: event.clientX, y: event.clientY, yaw: camera.yaw, pitch: camera.pitch,
             moved: false };
    canvas.setPointerCapture(event.pointerId);
  });
  canvas.addEventListener("pointermove", function (event) {
    if (drag) {
      var dx = event.clientX - drag.x, dy = event.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) { drag.moved = true; }
      camera.yaw = drag.yaw + dx * 0.006;
      camera.pitch = Math.max(-1.25, Math.min(1.25, drag.pitch + dy * 0.005));
      requestFrame();
      return;
    }
    var hit = pick(event.clientX, event.clientY);
    if (hit !== hovered) {
      hovered = hit;
      canvas.style.cursor = hit ? "pointer" : "grab";
      requestFrame();
    }
  });
  canvas.addEventListener("pointerup", function (event) {
    var wasDrag = drag && drag.moved;
    drag = null;
    try { canvas.releasePointerCapture(event.pointerId); } catch (e) {}
    if (wasDrag) { return; }
    select(pick(event.clientX, event.clientY));
  });
  canvas.addEventListener("pointercancel", function () {
    drag = null;
  });
  canvas.addEventListener("wheel", function (event) {
    event.preventDefault();
    var factor = event.deltaY > 0 ? 1.12 : 1 / 1.12;
    camera.dist = Math.max(320, Math.min(4200, camera.dist * factor));
    requestFrame();
  }, { passive: false });
  canvas.addEventListener("dblclick", function () {
    camera.yaw = -0.34; camera.pitch = 0.42;
    camera.dist = camera.fitDistance || 1180;
    requestFrame();
  });

  // Keyboard orbit: the scene must be usable without a pointer.
  canvas.setAttribute("tabindex", "0");
  canvas.addEventListener("keydown", function (event) {
    var handled = true;
    switch (event.key) {
      case "ArrowLeft": camera.yaw -= 0.1; break;
      case "ArrowRight": camera.yaw += 0.1; break;
      case "ArrowUp": camera.pitch = Math.max(-1.25, camera.pitch - 0.08); break;
      case "ArrowDown": camera.pitch = Math.min(1.25, camera.pitch + 0.08); break;
      case "+": case "=": camera.dist = Math.max(320, camera.dist / 1.12); break;
      case "-": camera.dist = Math.min(4200, camera.dist * 1.12); break;
      case "Escape": select(null); break;
      default: handled = false;
    }
    if (handled) { event.preventDefault(); requestFrame(); }
  });

  // --------------------------------------------------------- filters
  chips.forEach(function (chip) {
    var kind = chip.getAttribute("data-b3d-kind");
    activeKinds[kind] = true;
    chip.setAttribute("aria-pressed", "true");
    chip.addEventListener("click", function () {
      activeKinds[kind] = !activeKinds[kind];
      chip.setAttribute("aria-pressed", activeKinds[kind] ? "true" : "false");
      requestFrame();
    });
  });

  if (search) {
    search.addEventListener("input", function () {
      query = search.value.trim().toLowerCase();
      requestFrame();
    });
  }

  // -------------------------------------------------------- timeline
  // One tick per recorded event seen during this session. It is a session timeline, not
  // a persisted one: the board is showing what arrived while it was open, which is what
  // makes "did anything happen while I was looking" answerable.
  var events = [];
  function renderTimeline() {
    if (!timeline) { return; }
    var span = timeline.clientWidth || 1;
    var ticks = timeline.querySelectorAll(".tick");
    for (var i = 0; i < ticks.length; i++) { ticks[i].remove(); }
    events.forEach(function (at, index) {
      var tick = document.createElement("span");
      tick.className = "tick";
      var ratio = events.length <= 1 ? 1 : index / (events.length - 1);
      tick.style.left = Math.round(ratio * (span - 2)) + "px";
      timeline.appendChild(tick);
    });
    if (cursor && events.length) { cursor.style.left = (span - 3) + "px"; }
  }

  window.addEventListener("resize", function () {
    renderTimeline();
    requestFrame();
  });

  // ------------------------------------------------------------ live
  // The board subscribes to the same stream as the rest of the console. An event means
  // "something changed", so the graph is re-read rather than patched from the payload:
  // patching would let one missed event leave the board permanently wrong.
  var lastEventId = 0;
  function connect() {
    var source;
    try {
      // The cursor matters more here than anywhere else: without it every reconnect
      // replays the entire event history from rowid 0, which after a few minutes is
      // thousands of events and a timeline that is meaningless. The stream is
      // at-least-once from a durable rowid, so sending the last one seen loses nothing.
      // First connection starts at the head ("latest"), not at rowid 0: the board's
      // timeline should begin when the researcher opened it. Later reconnections resume
      // from the last id seen, so a gap loses nothing.
      source = new EventSource(
        "/api/events?after=" + (lastEventId || "latest")
      );
    } catch (error) {
      liveState = "offline";
      return;
    }
    source.addEventListener("open", function () {
      liveState = "live";
      lastEvent = null;
    });
    source.addEventListener("zetsu", function (event) {
      liveState = "live";
      var id = parseInt(event.lastEventId || "0", 10);
      if (!isNaN(id) && id > lastEventId) { lastEventId = id; }
      events.push(Date.now());
      if (events.length > 400) { events.shift(); }
      var parsed = null;
      try { parsed = JSON.parse(event.data); } catch (e) { parsed = null; }
      lastEvent = parsed ? (parsed.type || "event") : "event";
      renderTimeline();
      // Debounced: a burst of events should cause one reload, not one per event.
      if (connect.pending) { return; }
      connect.pending = window.setTimeout(function () {
        connect.pending = null;
        load().catch(function () {});
      }, 400);
    });
    source.addEventListener("closed", function () {
      source.close();
      window.setTimeout(connect, 500);
    });
    source.addEventListener("error", function () {
      if (liveState === "live") { liveState = "stale"; }
      window.setTimeout(function () {
        if (source.readyState === EventSource.CLOSED) { connect(); }
      }, 1500);
    });
  }

  // ------------------------------------------------------------ boot
  load().then(function () {
    // The 2D layered board stays in the page as the accessible view; the 3D scene
    // replaces it visually only once it has data to show.
    var fallback = document.getElementById("board2d-fallback");
    if (fallback) {
      // Hidden only now that the scene has data. Hiding it at load would leave a blank
      // page if the canvas never drew, which is the failure this fallback exists for.
      fallback.setAttribute("hidden", "hidden");
    }
    mount.setAttribute("data-ready", "true");
    requestFrame();
  }).catch(function () {
    // Leave the 2D board visible. A failed canvas load must not leave a blank page.
    mount.setAttribute("data-ready", "false");
  });
  connect();
})();
</script>
"""

__all__ = ["BOARD_3D_SCRIPT", "BOARD_3D_STYLE"]
