"""The investigation wall: a 3D crime-board built from real research records.

Design intent
-------------

A detective's investigation wall is not a node graph. It is a *surface*: index cards
pinned in columns, photographs, evidence bags, and string pulled between the pins. You
stand in front of it, step sideways to follow a thread, and lean in to read a card.

This module builds that. The board is a plane in 3D, viewed at an angle, so perspective
does the work that a flat SVG cannot: cards recede, strings lift off the surface, and
orbiting the camera changes what you can see rather than just rotating a picture.

What carries meaning, and where
-------------------------------

* **Lane** = lifecycle stage, left to right: origin, features, investigations,
  hypotheses, plans, attempts, evidence, findings, reports, leads. Reading the board left
  to right *is* reading the investigation forward in time.
* **Card colour and header** = record kind. A hypothesis is not drawn like evidence.
* **State dot** = how the record ended: verified, rejected, unresolved, blocked, open.
* **String** = a real relationship, brighter when it is part of the traced thread.
* **Lift** = selection. The chosen card rises off the board toward the viewer.
* **Depth fog** = distance. Far cards fade; the near ones are what you are working on.

Every card is a persisted record. Every string is a foreign key or a recorded
relationship. Nothing is drawn to fill space, and a reference whose target has no record
is counted and reported rather than invented.

The replay
----------

`RERUN INVESTIGATION` clears the board and rebuilds it in *chronological* order, which is
the order the records were created -- not the order this projection emits them. Nodes
spawn, their strings draw out to whatever already exists, and the board assembles itself
until it reaches the present. Nothing is re-executed: the replay reads persisted records
and animates them. There is no code path from this control to the execution engine.

Rendering approach
------------------

Canvas 2D with a hand-written perspective projection. Not WebGL, not a 3D library:

  * no dependency to keep current, for a scene of a few thousand sprites;
  * the console's policy is `default-src 'none'` with a per-response nonce, so a bundled
    engine would still need its own allowance;
  * each card is pre-rendered once into an offscreen sprite, so a frame is a few hundred
    `drawImage` calls rather than a few hundred text layouts. That is what keeps 300+ cards
    at frame rate.

Cards below a projected size become pins instead of full cards. That is the
level-of-detail rule: at distance you see the shape of the investigation, up close you
read it.
"""
from __future__ import annotations

BOARD_STYLE = """
.iw{position:relative;border:1px solid var(--line);border-radius:5px;overflow:hidden;
  background:#04070a;padding-top:4.3rem;
  box-shadow:inset 0 0 120px rgba(0,0,0,.85), 0 18px 50px rgba(0,0,0,.45)}
/* The bar and the kind chips are chrome above the board, not over it: a card hidden
   behind a control is a card the researcher cannot read. */
.iw canvas{display:block;width:100%;height:620px;cursor:grab;touch-action:none}
.iw canvas:active{cursor:grabbing}
.iw .bar{position:absolute;left:0;right:0;top:0;display:flex;gap:.45rem;
  align-items:center;flex-wrap:wrap;padding:.5rem .65rem;pointer-events:none;
  background:linear-gradient(180deg,rgba(4,7,10,.94),rgba(4,7,10,0) 140%)}
.iw .bar > *{pointer-events:auto}
.iw .brand{font-size:.6rem;letter-spacing:.22em;text-transform:uppercase;
  color:var(--accent);font-weight:600;margin-right:.2rem}
.iw .btn{font:inherit;font-size:.63rem;letter-spacing:.1em;text-transform:uppercase;
  padding:.28rem .55rem;border-radius:3px;cursor:pointer;
  border:1px solid var(--line-2);background:rgba(10,15,21,.85);color:var(--fg-dim)}
.iw .btn:hover{color:var(--fg);border-color:var(--fg-faint)}
.iw .btn:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.iw .btn.primary{border-color:rgba(56,225,198,.55);color:var(--accent);
  background:rgba(56,225,198,.1);font-weight:600}
.iw .btn.primary:hover{background:rgba(56,225,198,.18)}
.iw .btn[aria-pressed="true"]{color:var(--accent);border-color:rgba(56,225,198,.5)}
.iw .spacer{margin-left:auto}
.iw .chips{position:absolute;left:.65rem;top:2.6rem;display:flex;gap:.25rem;
  flex-wrap:wrap;max-width:56%;z-index:2}
.iw .chip{font:inherit;font-size:.56rem;letter-spacing:.09em;text-transform:uppercase;
  border:1px solid var(--line);border-radius:2px;padding:.1rem .34rem;cursor:pointer;
  color:var(--fg-faint);background:rgba(6,10,14,.8)}
.iw .chip[aria-pressed="true"]{color:var(--accent);border-color:rgba(56,225,198,.45);
  background:rgba(56,225,198,.08)}
.iw .chip .n{opacity:.55;margin-left:.2rem}
.iw .panel{position:absolute;right:.65rem;top:2.6rem;width:306px;max-height:470px;
  overflow:auto;background:rgba(6,10,14,.96);border:1px solid var(--line-2);
  border-radius:4px;padding:.7rem .8rem;font-size:.7rem;display:none;
  box-shadow:0 14px 40px rgba(0,0,0,.6)}
.iw .panel[data-open="true"]{display:block}
.iw .panel h3{font-size:.6rem;letter-spacing:.14em;text-transform:uppercase;
  color:var(--accent);margin:0 0 .3rem}
.iw .panel .title{font-size:.8rem;color:#e7f2ef;margin-bottom:.45rem;line-height:1.35}
.iw .panel dl{display:grid;grid-template-columns:auto 1fr;gap:.18rem .5rem;margin:.45rem 0}
.iw .panel dt{color:var(--fg-faint);font-size:.6rem;letter-spacing:.06em;
  text-transform:uppercase}
.iw .panel dd{margin:0;font-size:.66rem;word-break:break-word;color:var(--fg)}
.iw .panel a{font-size:.66rem}
.iw .panel .x{position:absolute;right:.5rem;top:.45rem;cursor:pointer;color:var(--fg-faint);
  font-size:.9rem;line-height:1;background:none;border:0;padding:0}
.iw .panel .x:hover{color:var(--fg)}
.iw .dock{position:absolute;left:0;right:0;bottom:0;padding:.45rem .65rem .5rem;
  display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;
  background:linear-gradient(0deg,rgba(4,7,10,.96),rgba(4,7,10,0));
  font-size:.62rem;color:var(--fg-faint)}
.iw .dock .read{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  letter-spacing:.03em}
.iw .scrub{flex:1;min-width:130px;height:3px;appearance:none;border-radius:2px;
  background:rgba(255,255,255,.1);outline:none;cursor:pointer}
.iw .scrub::-webkit-slider-thumb{appearance:none;width:11px;height:11px;border-radius:50%;
  background:var(--accent);box-shadow:0 0 8px rgba(56,225,198,.8);cursor:pointer}
.iw .scrub::-moz-range-thumb{width:11px;height:11px;border:0;border-radius:50%;
  background:var(--accent);box-shadow:0 0 8px rgba(56,225,198,.8);cursor:pointer}
.iw .mode{font-size:.58rem;letter-spacing:.12em;text-transform:uppercase;
  border:1px solid var(--line-2);border-radius:2px;padding:.1rem .38rem}
.iw .mode[data-mode="live"]{color:var(--accent);border-color:rgba(56,225,198,.45)}
.iw .mode[data-mode="replay"]{color:var(--warn);border-color:rgba(224,176,80,.45)}
.iw .mode[data-mode="stale"]{color:var(--bad);border-color:rgba(224,92,110,.45)}
@media (max-width:980px){
  .iw{padding-top:5.2rem}
  .iw canvas{height:480px}
  .iw .chips{max-width:100%}
  .iw .panel{left:.5rem;right:.5rem;width:auto;top:auto;bottom:3.4rem;max-height:42%}
}
@media (prefers-reduced-motion:reduce){
  .iw canvas{transition:none}
}
"""

BOARD_SCRIPT = r"""
<script nonce="{{ZETSU_NONCE}}">
(function () {
  "use strict";
  var root = document.getElementById("investigation-wall");
  if (!root) { return; }
  var canvas = root.querySelector("canvas");
  if (!canvas || !window.CanvasRenderingContext2D) { return; }
  var ctx = canvas.getContext("2d", { alpha: false });
  var panel = root.querySelector(".panel");
  var readout = root.querySelector("[data-readout]");
  var scrub = root.querySelector("[data-scrub]");
  var modeChip = root.querySelector("[data-mode]");
  var playBtn = root.querySelector("[data-play]");
  var speedBtn = root.querySelector("[data-speed]");
  var chips = root.querySelectorAll("[data-kind-chip]");
  var search = root.querySelector("[data-search]");
  var DPR = Math.min(2, window.devicePixelRatio || 1);

  // ---------------------------------------------------------------- geometry
  // Cards are laid out on a plane. Lanes are lifecycle stages along X; cards stack along
  // Y inside a lane. This is the shape of a real investigation wall: columns of cards,
  // string running between them.
  var CARD_W = 208, CARD_H = 74, CARD_GAP_X = 26, CARD_GAP_Y = 14;
  var LANE_PAD = 34;
  // How many cards a lane shows before it folds the rest into a "+N more" control. A
  // lane holding 167 hypotheses at full size is several screens wide, which pushes the
  // camera so far out that every card becomes unreadable -- the board stays detailed by
  // showing what matters and letting the researcher unfold the rest.
  var LANE_VISIBLE = 14;
  // How much closer than "fit everything" the working view sits. Chosen so a card lands
  // around 110-120 CSS pixels wide, which is the point where the title is readable
  // without leaning in.
  var READABLE_ZOOM = 0.66;
  var clusterRects = [];

  var nodes = [], edges = [];
  var byId = Object.create(null), adj = Object.create(null);
  var counts = {};
  var kinds = [];
  var kindOn = Object.create(null);
  var query = "";

  var selected = null, hovered = null;
  var thread = Object.create(null);      // id -> hop distance from selection
  var THREAD_HOPS = 2;

  // camera
  var cam = { yaw: -0.34, pitch: 0.72, dist: 2600, tx: 0, ty: 0, tz: 0 };
  var fit = { dist: 2400, tx: 0, ty: 0, tz: 0 };
  var drag = null;

  // replay
  var mode = "live";                     // live | replay
  var replay = {
    playing: false, cursor: 0, max: 0, speed: 1, started: 0, from: 0,
    doneAt: 0,
  };
  var spawnedAt = Object.create(null);   // id -> performance timestamp
  var edgeDrawnAt = Object.create(null);

  // live
  var lastEventId = 0;
  var loadPending = null;
  var firstLoad = true;

  // ---------------------------------------------------------------- helpers
  function clamp(v, lo, hi) { return v < lo ? lo : v > hi ? hi : v; }
  function now() { return window.performance && performance.now ? performance.now() : Date.now(); }

  var KIND = {
    asset:        { colour: "#6fd6ff", glyph: "ASSET" },
    application:  { colour: "#6fd6ff", glyph: "APP" },
    feature:      { colour: "#38e1c6", glyph: "FEATURE" },
    investigation:{ colour: "#2bb8a3", glyph: "INVESTIGATION" },
    hypothesis:   { colour: "#9be7d8", glyph: "HYPOTHESIS" },
    test_plan:    { colour: "#7d8c9b", glyph: "PLAN" },
    attempt:      { colour: "#8f9fae", glyph: "ATTEMPT" },
    evidence:     { colour: "#c8b06a", glyph: "EVIDENCE" },
    finding:      { colour: "#e0b050", glyph: "FINDING" },
    report:       { colour: "#4fd18b", glyph: "REPORT" },
    lead:         { colour: "#b08fd6", glyph: "LEAD" },
    objection:    { colour: "#e05c6e", glyph: "OBJECTION" },
    decision:     { colour: "#8b9aa8", glyph: "DECISION" }
  };
  var STATE = {
    verified: "#4fd18b", REPORTABLE: "#4fd18b", CONFIRMED: "#4fd18b",
    rejected: "#e05c6e", REJECTED: "#e05c6e", DISPROVEN: "#e05c6e",
    unresolved: "#e0b050", INCONCLUSIVE: "#e0b050",
    blocked: "#e0b050", BLOCKED: "#e0b050",
    open: "#38e1c6", RUNNING: "#38e1c6", QUEUED: "#6fd6ff",
    closed: "#5a6875", COMPLETED: "#4fd18b", FAILED: "#e05c6e"
  };

  function kindOf(node) { return KIND[node.kind] || { colour: "#7d8c9b", glyph: "RECORD" }; }
  function stateColour(node) {
    var s = String(node.state || "");
    return STATE[s] || STATE[s.toLowerCase()] || "#5a6875";
  }
  function isVisible(node) {
    if (node.folded) { return false; }
    if (kindOn[node.kind] === false) { return false; }
    if (query) {
      var hay = (node.label + " " + node.kind + " " + (node.state || "")).toLowerCase();
      if (hay.indexOf(query) === -1) { return false; }
    }
    if (mode === "replay") {
      return sequenceOf(node) <= replay.cursor;
    }
    return true;
  }
  function sequenceOf(node) {
    var s = node.detail && node.detail.sequence;
    return typeof s === "number" ? s : 0;
  }
  function sequenceOfEdge(edge) {
    var s = edge.sequence;
    return typeof s === "number" ? s : 0;
  }
  function edgeVisible(edge) {
    var a = byId[edge.source], b = byId[edge.target];
    if (!a || !b || !isVisible(a) || !isVisible(b)) { return false; }
    if (mode !== "replay") { return true; }
    return sequenceOfEdge(edge) <= replay.cursor;
  }

  // ---------------------------------------------------------------- layout
  // One pass per graph change, never per frame. Lanes are sized to their content, so a
  // stage holding 167 hypotheses is wider than one holding 2 assets -- which is honest
  // about where the work is.
  var expandedLanes = Object.create(null);
  var density = Object.create(null);

  function layout() {
    var byStage = Object.create(null);
    var stageMax = 0;
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      var stage = node.detail && typeof node.detail.stage === "number" ? node.detail.stage : 0;
      if (stage > stageMax) { stageMax = stage; }
      (byStage[stage] || (byStage[stage] = [])).push(node);
    }
    var laneX = [];
    var x = 0;
    var tallest = 1;
    clusterRects = [];
    density = Object.create(null);
    for (var stage = 0; stage <= stageMax; stage++) {
      var lane = byStage[stage] || [];
      // Within a lane, the busiest records are shown first. Connectivity is the honest
      // proxy for "this is on the critical path", and the folded remainder is one click
      // away rather than invisible.
      lane.sort(function (a, b) {
        var da = (a.detail && a.detail.degree) || 0;
        var db = (b.detail && b.detail.degree) || 0;
        if (db !== da) { return db - da; }
        return sequenceOf(a) - sequenceOf(b);
      });
      var expanded = expandedLanes[stage] === true;
      var shown = expanded ? lane.length : Math.min(lane.length, LANE_VISIBLE);
      var hidden = lane.length - shown;

      laneX[stage] = x;
      density[stage] = lane.length;
      for (var index = 0; index < shown; index++) {
        var item = lane[index];
        item.x = x;
        item.y = index * (CARD_H + CARD_GAP_Y);
        item.z = 0;
      }
      // Folded records are parked off-board rather than drawn: they still exist, they
      // are simply not on the wall until asked for.
      for (var rest = shown; rest < lane.length; rest++) {
        lane[rest].x = x;
        lane[rest].y = shown * (CARD_H + CARD_GAP_Y);
        lane[rest].z = -4000;
        lane[rest].folded = true;
      }
      for (var vis = 0; vis < shown; vis++) { lane[vis].folded = false; }

      var laneHeight = Math.max(1, shown + (hidden > 0 ? 1 : 0)) * (CARD_H + CARD_GAP_Y);
      if (laneHeight > tallest) { tallest = laneHeight; }
      if (hidden > 0) {
        clusterRects.push({
          stage: stage,
          hidden: hidden,
          total: lane.length,
          x: x,
          y: shown * (CARD_H + CARD_GAP_Y)
        });
      }
      x += CARD_W + CARD_GAP_X + LANE_PAD;
    }
    var width = Math.max(1, x - CARD_GAP_X - LANE_PAD);
    var height = tallest;

    for (var j = 0; j < nodes.length; j++) {
      nodes[j].x -= width / 2;
      nodes[j].y -= height / 2;
    }
    for (var c = 0; c < clusterRects.length; c++) {
      clusterRects[c].x -= width / 2;
      clusterRects[c].y -= height / 2;
    }

    fit.tx = 0; fit.ty = 0; fit.tz = 0;
    // Fit so the board's projected extent lands inside the viewport. The projection
    // scales by 900/depth, so a half-extent E appears at E*900/depth pixels: solve that
    // against the viewport instead of guessing at a tangent, which is what put the camera
    // so far out that every card was unreadable.
    var vw = Math.max(320, canvas.clientWidth), vh = Math.max(240, canvas.clientHeight);
    var halfW = width / 2 + CARD_W * 0.6;
    var halfH = (height / 2 + CARD_H) * Math.max(0.45, Math.sin(cam.pitch) + 0.35);
    var distW = (900 * halfW) / (vw * 0.46);
    var distH = (900 * halfH) / (vh * 0.44);
    fit.dist = clamp(Math.max(distW, distH, 620), 620, 14000);
    board = { width: width, height: height, x: laneX, stageMax: stageMax };
  }
  var board = { width: 0, height: 0, x: [], stageMax: 0 };

  // ---------------------------------------------------------------- project
  function project(nx, ny, nz) {
    var cy = Math.cos(cam.yaw), sy = Math.sin(cam.yaw);
    var cp = Math.cos(cam.pitch), sp = Math.sin(cam.pitch);
    var x = nx - cam.tx, y = ny - cam.ty, z = nz - cam.tz;
    var rx = x * cy - z * sy;
    var rz = x * sy + z * cy;
    var ry = y * cp - rz * sp;
    var rz2 = y * sp + rz * cp;
    var depth = cam.dist - rz2;
    if (depth < 80) { return null; }
    var s = 900 / depth;
    return {
      x: canvas.clientWidth / 2 + rx * s,
      y: canvas.clientHeight / 2 + ry * s,
      s: s,
      d: depth
    };
  }

  // ---------------------------------------------------------------- sprites
  // Each card is rendered once per (kind, banner, state colour, selected) combination and
  // reused. Text layout is the expensive part of drawing a card, and a frame can contain
  // three hundred of them.
  var sprites = Object.create(null);
  var spriteCount = 0;

  function wrap(text, maxChars, maxLines) {
    var words = String(text).split(/\s+/);
    var lines = [], line = "";
    for (var i = 0; i < words.length; i++) {
      var candidate = line ? line + " " + words[i] : words[i];
      if (candidate.length > maxChars && line) {
        lines.push(line);
        line = words[i];
        if (lines.length >= maxLines) { break; }
      } else {
        line = candidate;
      }
    }
    if (lines.length < maxLines && line) { lines.push(line); }
    if (lines.length === maxLines) {
      var consumed = lines.join(" ").length;
      if (consumed < String(text).length) {
        lines[maxLines - 1] = lines[maxLines - 1].replace(/.{0,3}$/, "") + "\u2026";
      }
    }
    return lines;
  }

  function spriteFor(node, isSelected) {
    var kind = kindOf(node);
    var state = stateColour(node);
    var key = node.kind + "|" + state + "|" + (isSelected ? "s" : "") + "|"
      + (node.label || "").slice(0, 44);
    if (sprites[key]) { return sprites[key]; }

    var w = CARD_W * DPR, h = CARD_H * DPR;
    var off = document.createElement("canvas");
    off.width = w; off.height = h;
    var g = off.getContext("2d");
    g.scale(DPR, DPR);

    // Body: dark card stock with a lit top edge, like a card under a desk lamp.
    var grad = g.createLinearGradient(0, 0, 0, CARD_H);
    grad.addColorStop(0, isSelected ? "#18242e" : "#111a22");
    grad.addColorStop(1, isSelected ? "#0e161d" : "#0a1015");
    g.fillStyle = grad;
    roundRect(g, 0.5, 0.5, CARD_W - 1, CARD_H - 1, 3);
    g.fill();

    // Header strip in the kind colour: the eye sorts the board by this before reading.
    g.fillStyle = kind.colour;
    g.globalAlpha = isSelected ? 0.95 : 0.7;
    roundRect(g, 0.5, 0.5, CARD_W - 1, 3, 1.5);
    g.fill();
    g.globalAlpha = 1;

    g.strokeStyle = isSelected ? "rgba(56,225,198,.9)" : "rgba(38,51,63,.95)";
    g.lineWidth = isSelected ? 1.6 : 1;
    roundRect(g, 0.5, 0.5, CARD_W - 1, CARD_H - 1, 3);
    g.stroke();

    // Kind label
    g.fillStyle = kind.colour;
    g.globalAlpha = 0.85;
    g.font = "600 7px ui-monospace, SFMono-Regular, Menlo, monospace";
    g.textBaseline = "top";
    g.fillText(kind.glyph, 7, 8);
    g.globalAlpha = 1;

    // Title
    g.fillStyle = isSelected ? "#eaf6f2" : "#cfdae5";
    g.font = "10.5px ui-monospace, SFMono-Regular, Menlo, monospace";
    var lines = wrap(node.label || "", 26, 2);
    for (var i = 0; i < lines.length; i++) {
      g.fillText(lines[i], 7, 19 + i * 12);
    }

    // Footer: state dot, state text, timestamp
    g.beginPath();
    g.arc(9, CARD_H - 10, 2.6, 0, Math.PI * 2);
    g.fillStyle = state;
    g.fill();
    g.fillStyle = "#6b7a89";
    g.font = "7.5px ui-monospace, SFMono-Regular, Menlo, monospace";
    var stateText = String(node.state || "no state");
    g.fillText(stateText.slice(0, 18), 15, CARD_H - 13);
    var stamp = (node.detail && node.detail.created_at) || "";
    if (stamp) {
      g.textAlign = "right";
      g.fillStyle = "#4d5a66";
      g.fillText(stamp.slice(5, 16).replace("T", " "), CARD_W - 7, CARD_H - 13);
      g.textAlign = "left";
    }

    sprites[key] = off;
    spriteCount += 1;
    // Bound the cache: a long session with many state changes must not grow forever.
    if (spriteCount > 900) { sprites = Object.create(null); spriteCount = 1; sprites[key] = off; }
    return off;
  }

  function roundRect(g, x, y, w, h, r) {
    g.beginPath();
    g.moveTo(x + r, y);
    g.arcTo(x + w, y, x + w, y + h, r);
    g.arcTo(x + w, y + h, x, y + h, r);
    g.arcTo(x, y + h, x, y, r);
    g.arcTo(x, y, x + w, y, r);
    g.closePath();
  }

  // ---------------------------------------------------------------- draw
  var rafPending = false;
  function invalidate() {
    if (rafPending) { return; }
    rafPending = true;
    window.requestAnimationFrame(function () { rafPending = false; frame(); });
  }

  function resize() {
    var w = canvas.clientWidth, h = canvas.clientHeight;
    if (canvas.width !== Math.floor(w * DPR) || canvas.height !== Math.floor(h * DPR)) {
      canvas.width = Math.floor(w * DPR);
      canvas.height = Math.floor(h * DPR);
    }
  }

  function frame() {
    resize();
    var t = now();
    advanceReplay(t);
    ctx.setTransform(DPR, 0, 0, DPR, 0, 0);
    var W = canvas.clientWidth, H = canvas.clientHeight;

    // Board surface: a dark desk with a faint grid, drawn in projected space so the grid
    // shares the cards' perspective. Without it the cards float in nothing.
    ctx.fillStyle = "#04070a";
    ctx.fillRect(0, 0, W, H);
    drawSurface();

    // Project everything once.
    var live = [];
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      if (!isVisible(node)) { continue; }
      var p = project(node.x, node.y, node.z + liftOf(node, t));
      if (!p) { continue; }
      if (p.x < -260 || p.x > W + 260 || p.y < -160 || p.y > H + 160) { continue; }
      live.push({ n: node, p: p });
    }
    live.sort(function (a, b) { return b.p.d - a.p.d; });
    var visibleIds = Object.create(null);
    for (var k = 0; k < live.length; k++) { visibleIds[live[k].n.id] = live[k]; }

    drawStrings(visibleIds, t);
    drawCards(live, t);
    drawClusters();
    drawChrome(live, W, H);

    if (readout) {
      var shown = live.length;
      readout.textContent = shown + "/" + nodes.length + " records \u00b7 "
        + edges.length + " threads \u00b7 " + Math.round(100 / (cam.dist / fit.dist)) + "%";
    }
  }

  function liftOf(node, t) {
    if (selected === node.id) { return 150; }
    if (hovered === node.id) { return 55; }
    return 0;
  }

  function drawSurface() {
    // A projected grid on the board plane. Cheap, and it is what makes the cards read as
    // pinned to a surface rather than scattered in space.
    var W = canvas.clientWidth, H = canvas.clientHeight;
    var step = 220;
    var halfW = Math.max(1600, board.width * 0.75);
    var halfH = Math.max(900, board.height * 0.75);
    ctx.save();
    ctx.strokeStyle = "rgba(56,225,198,0.055)";
    ctx.lineWidth = 1;
    for (var gx = -halfW; gx <= halfW; gx += step) {
      var a = project(gx, -halfH, 0), b = project(gx, halfH, 0);
      if (!a || !b) { continue; }
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
    }
    for (var gy = -halfH; gy <= halfH; gy += step) {
      var c = project(-halfW, gy, 0), d = project(halfW, gy, 0);
      if (!c || !d) { continue; }
      ctx.beginPath(); ctx.moveTo(c.x, c.y); ctx.lineTo(d.x, d.y); ctx.stroke();
    }
    // Lane gutters: a subtle vertical band per lifecycle stage.
    for (var s = 0; s <= board.stageMax; s++) {
      var lx = board.x[s];
      if (typeof lx !== "number") { continue; }
      var top = project(lx - 40, -board.height / 2 - 120, 0);
      var bottom = project(lx - 40, board.height / 2 + 120, 0);
      if (!top || !bottom) { continue; }
      ctx.strokeStyle = "rgba(255,255,255,0.035)";
      ctx.beginPath(); ctx.moveTo(top.x, top.y); ctx.lineTo(bottom.x, bottom.y); ctx.stroke();
    }
    ctx.restore();
  }

  function drawStrings(visible, t) {
    ctx.save();
    ctx.lineCap = "round";
    for (var i = 0; i < edges.length; i++) {
      var edge = edges[i];
      if (!edgeVisible(edge)) { continue; }
      var a = visible[edge.source], b = visible[edge.target];
      if (!a || !b) { continue; }

      var onThread = thread[edge.source] !== undefined && thread[edge.target] !== undefined;
      var depthAlpha = clamp(1.05 - (a.p.d + b.p.d) / (cam.dist * 1.9), 0.02, 0.22);

      // A string sags: the control point drops a little below the midpoint, which is what
      // makes a line read as string rather than as a wire diagram.
      var mx = (a.p.x + b.p.x) / 2;
      var my = (a.p.y + b.p.y) / 2;
      var dx = b.p.x - a.p.x, dy = b.p.y - a.p.y;
      var len = Math.sqrt(dx * dx + dy * dy) || 1;
      var sag = Math.min(26, len * 0.055);
      var cx = mx - dy / len * sag * 0.35;
      var cy = my + dx / len * sag * 0.35 + sag * 0.5;

      // Progress: a thread draws out from its source when it is newly created.
      var progress = 1;
      if (mode === "replay") { progress = replayProgress(edge, t); }
      else {
        var at = edgeDrawnAt[edge.source + ">" + edge.target];
        if (at !== undefined) {
          progress = clamp((t - at) / 260, 0, 1);
        }
      }
      if (progress <= 0) { continue; }

      var ex = a.p.x + (b.p.x - a.p.x) * progress;
      var ey = a.p.y + (b.p.y - a.p.y) * progress;

      if (onThread) {
        ctx.strokeStyle = "rgba(56,225,198,0.82)";
        ctx.lineWidth = clamp(1.9 * a.p.s / 0.4, 1.2, 2.4);
        ctx.setLineDash([]);
      } else if (edge.origin === "RECORDED") {
        ctx.strokeStyle = "rgba(56,225,198," + (depthAlpha * 1.15) + ")";
        ctx.lineWidth = 1;
      } else {
        ctx.strokeStyle = "rgba(138,156,172," + (depthAlpha * 0.72) + ")";
        ctx.lineWidth = 1;
      }
      ctx.beginPath();
      ctx.moveTo(a.p.x, a.p.y);
      ctx.quadraticCurveTo(cx, cy, ex, ey);
      ctx.stroke();

      // The pin end of the string: a small bright dot where it meets the card.
      ctx.globalAlpha = 0.7;
      ctx.fillStyle = onThread ? "#38e1c6" : "rgba(180,200,215,.55)";
      ctx.beginPath();
      ctx.arc(a.p.x, a.p.y, 1.5, 0, Math.PI * 2);
      ctx.fill();
      ctx.globalAlpha = 1;
    }
    ctx.restore();
  }

  function replayProgress(edge, t) {
    var seq = sequenceOfEdge(edge);
    if (seq > replay.cursor) { return 0; }
    // The thread draws over a short window after its sequence is reached, so a burst of
    // edges does not appear as one frame of noise.
    var since = (replay.cursor - seq);
    if (replay.cursor >= replay.max) { return 1; }
    return clamp(since / 2.2, 0, 1);
  }

  function drawCards(live, t) {
    ctx.save();
    ctx.textBaseline = "alphabetic";
    for (var i = 0; i < live.length; i++) {
      var item = live[i];
      var node = item.n, p = item.p;
      var isSelected = selected === node.id;
      var isHover = hovered === node.id;
      var onThread = thread[node.id] !== undefined;
      var kind = kindOf(node);

      // Spawn animation: a card scales and fades in when it first appears, so live updates
      // and replay both read as things arriving rather than as a redraw.
      var born = spawnedAt[node.id];
      var grow = 1, alpha = 1;
      if (born !== undefined) {
        var age = (t - born) / 320;
        if (age < 1) {
          grow = 0.82 + 0.18 * age;
          alpha = age;
        } else {
          delete spawnedAt[node.id];
        }
      }

      var w = CARD_W * p.s * grow;
      var h = CARD_H * p.s * grow;

      // Level of detail: below a legible size a card is a pin. Drawing text at 6px is
      // noise, and a pin still shows position, kind and thread membership.
      if (w < 46) {
        var radius = clamp(p.s * 5, 1.6, 4.2);
        ctx.globalAlpha = alpha * clamp(1.4 - p.d / (cam.dist * 1.4), 0.18, 1);
        ctx.beginPath();
        ctx.arc(p.x, p.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = kind.colour;
        ctx.fill();
        if (onThread || isSelected) {
          ctx.strokeStyle = onThread ? "rgba(56,225,198,.8)" : "#eaf6f2";
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.arc(p.x, p.y, radius + 2.5, 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.globalAlpha = 1;
        continue;
      }

      var sprite = spriteFor(node, isSelected);
      var fog = clamp(1.35 - p.d / (cam.dist * 1.25), 0.22, 1);
      ctx.globalAlpha = alpha * (isSelected || isHover || onThread ? 1 : fog);

      // Shadow: a card pinned above a surface casts a small one. This is the cheapest
      // convincing cue that the cards are physical.
      if (isSelected) {
        ctx.save();
        ctx.shadowColor = "rgba(56,225,198,.45)";
        ctx.shadowBlur = 26;
        ctx.drawImage(sprite, p.x - w / 2, p.y - h / 2, w, h);
        ctx.restore();
      } else {
        ctx.save();
        ctx.shadowColor = "rgba(0,0,0,.65)";
        ctx.shadowBlur = 7;
        ctx.shadowOffsetY = 3;
        ctx.drawImage(sprite, p.x - w / 2, p.y - h / 2, w, h);
        ctx.restore();
      }

      // A traced card gets a bracket so the thread is readable without following every
      // string with the eye.
      if (onThread && !isSelected) {
        ctx.strokeStyle = "rgba(56,225,198,.55)";
        ctx.lineWidth = 1;
        ctx.strokeRect(p.x - w / 2 - 2, p.y - h / 2 - 2, w + 4, h + 4);
      }
      ctx.globalAlpha = 1;
    }
    ctx.restore();
  }

  function drawClusters() {
    // A fold is a board control, not a record: it is drawn as an outlined tab that says
    // how many records it is holding, and it is the only element on the wall that is not
    // a persisted row. That distinction is deliberate -- the board must not show a node
    // it cannot justify.
    for (var i = 0; i < clusterRects.length; i++) {
      var rect = clusterRects[i];
      var p = project(rect.x, rect.y, 0);
      if (!p) { continue; }
      var w = CARD_W * p.s, h = CARD_H * p.s * 0.62;
      if (w < 38) { continue; }
      var x = p.x - w / 2, y = p.y - h / 2;
      ctx.save();
      ctx.setLineDash([4, 3]);
      ctx.strokeStyle = "rgba(125,140,155,.55)";
      ctx.lineWidth = 1;
      ctx.strokeRect(x, y, w, h);
      ctx.setLineDash([]);
      ctx.fillStyle = "rgba(125,140,155,.75)";
      ctx.font = Math.max(7, Math.min(11, w / 15)) + "px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("+" + rect.hidden + " more", p.x, p.y - 2);
      ctx.font = Math.max(6, Math.min(9, w / 19)) + "px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillStyle = "rgba(90,104,117,.9)";
      ctx.fillText("click to unfold", p.x, p.y + h / 2 - 8);
      ctx.textAlign = "left";
      ctx.textBaseline = "alphabetic";
      ctx.restore();
    }
  }

  function drawChrome(live, W, H) {
    // Vignette: pulls the eye to the middle of the board instead of the edges.
    var v = ctx.createRadialGradient(W / 2, H / 2, Math.min(W, H) * 0.28,
                                     W / 2, H / 2, Math.max(W, H) * 0.78);
    v.addColorStop(0, "rgba(0,0,0,0)");
    v.addColorStop(1, "rgba(0,0,0,0.55)");
    ctx.fillStyle = v;
    ctx.fillRect(0, 0, W, H);

    if (mode === "replay") {
      var pct = replay.max > 0 ? replay.cursor / replay.max : 1;
      ctx.fillStyle = "rgba(224,176,80,.85)";
      ctx.fillRect(0, H - 3, W * pct, 3);
      // A label so the state is never ambiguous.
      ctx.fillStyle = "rgba(224,176,80,.9)";
      ctx.font = "600 10px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.textAlign = "left";
      ctx.fillText("REPLAY " + Math.round(pct * 100) + "%", 12, H - 12);
      ctx.textAlign = "left";
    }
  }

  // ---------------------------------------------------------------- camera input
  function pickCluster(clientX, clientY) {
    var rect = canvas.getBoundingClientRect();
    var mx = clientX - rect.left, my = clientY - rect.top;
    for (var i = 0; i < clusterRects.length; i++) {
      var c = clusterRects[i];
      var p = project(c.x, c.y, 0);
      if (!p) { continue; }
      var w = CARD_W * p.s, h = CARD_H * p.s * 0.62;
      if (mx >= p.x - w / 2 && mx <= p.x + w / 2
        && my >= p.y - h / 2 && my <= p.y + h / 2) {
        return c;
      }
    }
    return null;
  }

  function pick(clientX, clientY) {
    var rect = canvas.getBoundingClientRect();
    var mx = clientX - rect.left, my = clientY - rect.top;
    var best = null, bestD = Infinity, t = now();
    for (var i = 0; i < nodes.length; i++) {
      var node = nodes[i];
      if (!isVisible(node)) { continue; }
      var p = project(node.x, node.y, node.z + liftOf(node, t));
      if (!p) { continue; }
      var w = CARD_W * p.s, h = CARD_H * p.s;
      if (w < 46) { w = 14; h = 14; }
      if (mx >= p.x - w / 2 - 2 && mx <= p.x + w / 2 + 2
        && my >= p.y - h / 2 - 2 && my <= p.y + h / 2 + 2) {
        if (p.d < bestD) { bestD = p.d; best = node.id; }
      }
    }
    return best;
  }

  canvas.addEventListener("pointerdown", function (event) {
    drag = { x: event.clientX, y: event.clientY, yaw: cam.yaw, pitch: cam.pitch,
             tx: cam.tx, ty: cam.ty, moved: false, button: event.button };
    canvas.setPointerCapture(event.pointerId);
  });
  canvas.addEventListener("pointermove", function (event) {
    if (drag) {
      var dx = event.clientX - drag.x, dy = event.clientY - drag.y;
      if (Math.abs(dx) + Math.abs(dy) > 3) { drag.moved = true; }
      if (event.shiftKey || drag.button === 1) {
        // Pan along the board plane.
        cam.tx = drag.tx - dx * (cam.dist / 900);
        cam.ty = drag.ty + dy * (cam.dist / 900);
      } else {
        cam.yaw = drag.yaw + dx * 0.0055;
        cam.pitch = clamp(drag.pitch + dy * 0.0045, -0.15, 1.25);
      }
      invalidate();
      return;
    }
    if (pickCluster(event.clientX, event.clientY)) {
      if (canvas.style.cursor !== "pointer") { canvas.style.cursor = "pointer"; }
      if (hovered !== null) { hovered = null; invalidate(); }
      return;
    }
    var hit = pick(event.clientX, event.clientY);
    if (hit !== hovered) {
      hovered = hit;
      canvas.style.cursor = hit ? "pointer" : "grab";
      invalidate();
    }
  });
  canvas.addEventListener("pointerup", function (event) {
    var moved = drag && drag.moved;
    drag = null;
    try { canvas.releasePointerCapture(event.pointerId); } catch (e) {}
    if (moved) { return; }
    var fold = pickCluster(event.clientX, event.clientY);
    if (fold) {
      // Unfold, keeping the researcher where they were by refitting rather than
      // re-centring on the expanded lane.
      expandedLanes[fold.stage] = true;
      layout();
      fit.dist = clamp(fit.dist, 620, 14000);
      invalidate();
      return;
    }
    select(pick(event.clientX, event.clientY));
  });
  canvas.addEventListener("pointercancel", function () { drag = null; });
  canvas.addEventListener("wheel", function (event) {
    event.preventDefault();
    cam.dist = clamp(cam.dist * (event.deltaY > 0 ? 1.1 : 1 / 1.1), 320, 14000);
    invalidate();
  }, { passive: false });
  canvas.addEventListener("dblclick", function () { resetCamera(); });

  canvas.setAttribute("tabindex", "0");
  canvas.addEventListener("keydown", function (event) {
    var handled = true;
    switch (event.key) {
      case "ArrowLeft": cam.yaw -= 0.08; break;
      case "ArrowRight": cam.yaw += 0.08; break;
      case "ArrowUp": cam.pitch = clamp(cam.pitch - 0.06, -0.15, 1.25); break;
      case "ArrowDown": cam.pitch = clamp(cam.pitch + 0.06, -0.15, 1.25); break;
      case "+": case "=": cam.dist = clamp(cam.dist / 1.12, 320, 14000); break;
      case "-": cam.dist = clamp(cam.dist * 1.12, 320, 14000); break;
      case "Escape": select(null); break;
      case "r": case "R": startReplay(); break;
      case " ": togglePlay(); break;
      default: handled = false;
    }
    if (handled) { event.preventDefault(); invalidate(); }
  });

  function resetCamera() {
    // "Reset view" means *see the whole board*: that is the overview.
    cam.yaw = -0.34; cam.pitch = 0.72;
    cam.tx = fit.tx; cam.ty = fit.ty; cam.dist = fit.dist;
    invalidate();
  }

  function readableCamera() {
    // The working view: close enough that a card can be read, accepting that the board is
    // wider than the screen. Panning along a wall is a better cost than unreadable text,
    // and the overview is one button away.
    cam.yaw = -0.34; cam.pitch = 0.76;
    cam.dist = clamp(fit.dist * READABLE_ZOOM, 620, 14000);
    // Open on the busiest lane rather than the geometric middle. The middle of a board
    // with two assets on the left and 167 hypotheses beside them is usually empty space;
    // the researcher wants to start where the investigation is.
    var best = null, bestCount = -1;
    for (var stage in density) {
      if (!Object.prototype.hasOwnProperty.call(density, stage)) { continue; }
      if (density[stage] > bestCount) { bestCount = density[stage]; best = Number(stage); }
    }
    cam.tx = fit.tx;
    cam.ty = fit.ty;
    if (best !== null && typeof board.x[best] === "number") {
      // `board.x` holds the lane's left edge before centring; the layout shifted nodes by
      // width/2, so the same shift applies here.
      cam.tx = board.x[best] - board.width / 2 + CARD_W / 2;
      cam.ty = -Math.min(board.height * 0.18, 220);
    }
    invalidate();
  }

  // ---------------------------------------------------------------- inspection
  var HREF = {
    feature: "/feature?feature_id=", investigation: "/investigation?investigation_id=",
    hypothesis: "/hypothesis?hypothesis_id=", evidence: "/evidence/",
    finding: "/finding?finding_id=", report: "/report?report_id="
  };
  var DETAIL_SKIP = { stage: 1, rank: 1, rank_count: 1, stage_count: 1, sequence: 1 };

  function esc(value) {
    return String(value).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function trace(id) {
    thread = Object.create(null);
    if (!id || !adj[id]) { return; }
    thread[id] = 0;
    var queue = [id];
    while (queue.length) {
      var current = queue.shift();
      var d = thread[current];
      if (d >= THREAD_HOPS) { continue; }
      var near = adj[current] || [];
      for (var i = 0; i < near.length; i++) {
        if (thread[near[i]] !== undefined) { continue; }
        thread[near[i]] = d + 1;
        queue.push(near[i]);
      }
    }
  }

  function select(id) {
    selected = id;
    if (!id) {
      panel.setAttribute("data-open", "false");
      thread = Object.create(null);
      invalidate();
      return;
    }
    var node = byId[id];
    if (!node) { return; }
    trace(id);
    var kind = kindOf(node);
    var rows = "";
    var detail = node.detail || {};
    Object.keys(detail).forEach(function (key) {
      if (DETAIL_SKIP[key]) { return; }
      var value = detail[key];
      if (value === null || value === undefined || value === "") { return; }
      var text = typeof value === "object" ? JSON.stringify(value) : String(value);
      if (!text) { return; }
      rows += "<dt>" + esc(key.replace(/_/g, " ")) + "</dt><dd>" + esc(text) + "</dd>";
    });
    var connections = (adj[id] || []).length;
    var link = HREF[node.kind]
      ? '<p><a href="' + HREF[node.kind] + encodeURIComponent(id) + '">Open this record</a></p>'
      : "";
    panel.innerHTML =
      '<button class="x" data-close aria-label="Close">&times;</button>'
      + "<h3>" + esc(kind.glyph) + "</h3>"
      + '<div class="title">' + esc(node.label) + "</div>"
      + '<dl><dt>state</dt><dd>' + esc(node.state || "\u2014") + "</dd>"
      + "<dt>threads</dt><dd>" + connections + "</dd>"
      + rows + "</dl>"
      + link
      + '<p class="muted" style="font-size:.62rem">Highlighted: this record and everything '
      + "within " + THREAD_HOPS + " steps of it.</p>";
    panel.setAttribute("data-open", "true");
    var close = panel.querySelector("[data-close]");
    if (close) { close.addEventListener("click", function () { select(null); }); }
    invalidate();
  }

  // ---------------------------------------------------------------- filters
  for (var c = 0; c < chips.length; c++) {
    (function (chip) {
      var kind = chip.getAttribute("data-kind-chip");
      kindOn[kind] = true;
      chip.setAttribute("aria-pressed", "true");
      chip.addEventListener("click", function () {
        kindOn[kind] = !kindOn[kind];
        chip.setAttribute("aria-pressed", kindOn[kind] ? "true" : "false");
        invalidate();
      });
    })(chips[c]);
  }
  if (search) {
    search.addEventListener("input", function () {
      query = search.value.trim().toLowerCase();
      invalidate();
    });
  }

  // ---------------------------------------------------------------- replay
  // Replay reads persisted sequence numbers. It has no access to the execution engine:
  // this module cannot start an operation, and the only thing it mutates is its own
  // animation cursor.
  function startReplay() {
    if (!nodes.length) { return; }
    mode = "replay";
    replay.max = 0;
    for (var i = 0; i < nodes.length; i++) {
      var s = sequenceOf(nodes[i]);
      if (s > replay.max) { replay.max = s; }
    }
    replay.cursor = 0;
    replay.speed = replay.speed || 1;
    replay.playing = true;
    replay.started = now();
    replay.from = 0;
    spawnedAt = Object.create(null);
    edgeDrawnAt = Object.create(null);
    select(null);
    paintMode();
    if (scrub) { scrub.value = "0"; scrub.max = String(replay.max); }
    invalidate();
    tick();
  }

  function stopReplay() {
    mode = "live";
    replay.playing = false;
    spawnedAt = Object.create(null);
    edgeDrawnAt = Object.create(null);
    paintMode();
    if (scrub) { scrub.value = String(replay.max); }
    invalidate();
  }

  function paintMode() {
    if (modeChip) {
      modeChip.setAttribute("data-mode", mode === "replay" ? "replay" : "live");
      modeChip.textContent = mode === "replay" ? "REPLAY" : "LIVE";
    }
    if (playBtn) {
      playBtn.textContent = replay.playing ? "Pause" : "Play";
      playBtn.setAttribute("aria-pressed", replay.playing ? "true" : "false");
    }
    if (speedBtn) { speedBtn.textContent = replay.speed + "\u00d7"; }
  }

  var REPLAY_BASE_MS = 26000;  // to traverse the whole recorded history at 1x
  function advanceReplay(t) {
    if (mode !== "replay" || !replay.playing) { return; }
    var span = Math.max(1, replay.max);
    var perStep = REPLAY_BASE_MS / (span + 1);
    var target = replay.from + ((t - replay.started) / perStep) * replay.speed;
    var previous = replay.cursor;
    replay.cursor = Math.min(span, target);
    if (replay.cursor > previous) {
      // Spawn the cards that became visible during this step so the arrival animates.
      var from = Math.floor(previous), to = Math.floor(replay.cursor);
      for (var i = 0; i < nodes.length; i++) {
        var s = sequenceOf(nodes[i]);
        if (s > from && s <= to && spawnedAt[nodes[i].id] === undefined) {
          spawnedAt[nodes[i].id] = t;
        }
      }
    }
    if (scrub) { scrub.value = String(Math.round(replay.cursor)); }
    if (replay.cursor >= span) {
      replay.playing = false;
      replay.doneAt = t;
      paintMode();
      // Hold the finished board briefly, then return to live. The board is already fully
      // drawn, so the switch is a label change rather than a redraw.
      window.setTimeout(function () {
        if (mode === "replay" && !replay.playing) { stopReplay(); }
      }, 2200);
    }
  }

  function tick() {
    if (mode === "replay" && replay.playing) {
      invalidate();
      window.requestAnimationFrame(tick);
    }
  }

  function togglePlay() {
    if (mode !== "replay") { startReplay(); return; }
    if (replay.playing) { replay.playing = false; }
    else {
      replay.playing = true;
      replay.started = now();
      replay.from = replay.cursor;
      if (replay.cursor >= replay.max) { replay.cursor = 0; replay.from = 0; }
      tick();
    }
    paintMode();
    invalidate();
  }

  var speeds = [1, 2, 4, 0.5];
  if (playBtn) { playBtn.addEventListener("click", togglePlay); }
  if (speedBtn) {
    speedBtn.addEventListener("click", function () {
      var at = speeds.indexOf(replay.speed);
      replay.speed = speeds[(at + 1) % speeds.length];
      replay.started = now();
      replay.from = replay.cursor;
      paintMode();
    });
  }
  var replayBtn = root.querySelector("[data-replay]");
  if (replayBtn) { replayBtn.addEventListener("click", startReplay); }
  var liveBtn = root.querySelector("[data-live]");
  if (liveBtn) { liveBtn.addEventListener("click", stopReplay); }
  var resetBtn = root.querySelector("[data-reset]");
  if (resetBtn) { resetBtn.addEventListener("click", resetCamera); }
  var overviewBtn = root.querySelector("[data-overview]");
  if (overviewBtn) { overviewBtn.addEventListener("click", resetCamera); }
  var workBtn = root.querySelector("[data-workview]");
  if (workBtn) { workBtn.addEventListener("click", readableCamera); }
  if (scrub) {
    scrub.max = "100";
    scrub.addEventListener("input", function () {
      if (mode !== "replay") { startReplay(); replay.playing = false; paintMode(); }
      replay.playing = false;
      replay.cursor = Number(scrub.value);
      spawnedAt = Object.create(null);
      paintMode();
      invalidate();
    });
  }

  // ---------------------------------------------------------------- data
  function index() {
    byId = Object.create(null);
    adj = Object.create(null);
    for (var i = 0; i < nodes.length; i++) {
      byId[nodes[i].id] = nodes[i];
      adj[nodes[i].id] = [];
    }
    for (var e = 0; e < edges.length; e++) {
      var edge = edges[e];
      if (adj[edge.source]) { adj[edge.source].push(edge.target); }
      if (adj[edge.target]) { adj[edge.target].push(edge.source); }
    }
  }

  function rebuildKindChips() {
    var host = root.querySelector(".chips");
    if (!host) { return; }
    var byKind = (counts.by_kind) || {};
    var existing = Object.create(null);
    for (var i = 0; i < chips.length; i++) {
      existing[chips[i].getAttribute("data-kind-chip")] = chips[i];
    }
    kinds.forEach(function (kind) {
      if (existing[kind]) {
        var n = existing[kind].querySelector(".n");
        if (n) { n.textContent = byKind[kind] || ""; }
        return;
      }
      var chip = document.createElement("button");
      chip.type = "button";
      chip.className = "chip";
      chip.setAttribute("data-kind-chip", kind);
      chip.setAttribute("aria-pressed", "true");
      chip.innerHTML = esc(kind.replace(/_/g, " ")) + '<span class="n">'
        + (byKind[kind] || "") + "</span>";
      kindOn[kind] = true;
      chip.addEventListener("click", function () {
        kindOn[kind] = !kindOn[kind];
        chip.setAttribute("aria-pressed", kindOn[kind] ? "true" : "false");
        invalidate();
      });
      host.appendChild(chip);
      chips = root.querySelectorAll("[data-kind-chip]");
    });
  }

  function load() {
    return fetch("/api/graph", { credentials: "same-origin" })
      .then(function (r) {
        if (!r.ok) { throw new Error("graph " + r.status); }
        return r.json();
      })
      .then(function (graph) {
        var before = Object.create(null);
        for (var i = 0; i < nodes.length; i++) { before[nodes[i].id] = true; }
        nodes = graph.nodes || [];
        edges = graph.edges || [];
        counts = graph.counts || {};
        kinds = [];
        var byKind = counts.by_kind || {};
        Object.keys(byKind).forEach(function (kind) {
          if (kindOn[kind] === undefined) { kindOn[kind] = true; }
          kinds.push(kind);
        });
        index();
        layout();
        rebuildKindChips();
        if (selected && !byId[selected]) { select(null); }
        else if (selected) { trace(selected); }
        if (firstLoad) {
          firstLoad = false;
          readableCamera();
          scrub.max = String(Math.max(1, nodes.length - 1));
        } else if (mode === "live") {
          // Cards that are new animate in, so a live update reads as arrival rather than
          // as a redraw.
          var t = now();
          for (var j = 0; j < nodes.length; j++) {
            if (!before[nodes[j].id]) { spawnedAt[nodes[j].id] = t; }
          }
          for (var k = 0; k < edges.length; k++) {
            var key = edges[k].source + ">" + edges[k].target;
            if (edgeDrawnAt[key] === undefined) { edgeDrawnAt[key] = t; }
          }
        }
        invalidate();
        return graph;
      });
  }

  // ---------------------------------------------------------------- live
  function connect() {
    var source;
    try {
      source = new EventSource("/api/events?after=" + (lastEventId || "latest"));
    } catch (error) {
      setMode("stale");
      return;
    }
    source.addEventListener("open", function () {
      setMode(mode === "replay" ? "replay" : "live");
    });
    source.addEventListener("zetsu", function (event) {
      var id = parseInt(event.lastEventId || "0", 10);
      if (!isNaN(id) && id > lastEventId) { lastEventId = id; }
      if (mode !== "live") { return; }   // replay is a view of the past; leave it alone
      if (loadPending) { return; }
      loadPending = window.setTimeout(function () {
        loadPending = null;
        load().catch(function () {});
      }, 380);
    });
    source.addEventListener("closed", function () {
      source.close();
      window.setTimeout(connect, 480);
    });
    source.addEventListener("error", function () {
      setMode("stale");
      window.setTimeout(function () {
        if (source.readyState === EventSource.CLOSED) { connect(); }
      }, 1500);
    });
  }

  function setMode(value) {
    if (mode === "replay" && value !== "replay") { return; }
    if (modeChip) {
      modeChip.setAttribute("data-mode", value);
      modeChip.textContent = value === "replay" ? "REPLAY"
        : value === "stale" ? "STALE" : "LIVE";
    }
  }

  window.addEventListener("resize", function () { resize(); invalidate(); });

  // ---------------------------------------------------------------- boot
  // The 2D layered board and the relationship table below stay in the page. They are the
  // accessible equivalent, and they are what renders if this script never runs.
  load().then(function () {
    var fallback = document.getElementById("board2d-fallback");
    if (fallback) { fallback.setAttribute("hidden", "hidden"); }
    root.setAttribute("data-ready", "true");
    invalidate();
  }).catch(function () {
    root.setAttribute("data-ready", "false");
  });
  connect();
  window.requestAnimationFrame(function loop() {
    if (mode === "replay" && replay.playing) { invalidate(); }
    window.requestAnimationFrame(loop);
  });
})();
</script>
"""

__all__ = ["BOARD_SCRIPT", "BOARD_STYLE"]
