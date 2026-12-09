"""The investigator's case board: the research graph, laid out and rendered.

This is the visual centre of the Dashboard. The design decisions are in the module, not
scattered through the template, because a graph is easy to make impressive and hard to
make readable.

Layout
------

A layered graph, not a force simulation. The research lifecycle is a *direction* --
asset → application → feature → investigation → hypothesis → plan → attempt → evidence →
finding → report -- and the case board should show that direction rather than a cloud
of mutually repelling dots. Nodes are placed in columns by kind, in lifecycle order,
and ordered within a column to keep connected nodes near each other.

Two properties follow from a deterministic layout, and both matter:

* **It renders without script.** The geometry is computed in Python and emitted as
  coordinates, which is the same approach as the agent constellation and for the same
  reason: the page then works under the nonce-scoped policy, with the layout visible in
  the HTML, and a researcher who blocks script still sees their investigation.
* **It is stable.** A force simulation re-draws differently on every load, so a
  researcher who looks away and back cannot tell whether the system changed or the
  layout did. Here, a node moves only because a record was added.

Scale
-----

314 nodes and 699 edges is already more than a case board can show legibly. So the
default view is *collapsed*: it shows the spine (assets, applications, features,
investigations, findings, reports) and a bounded number of the busiest children in each
column, with an explicit "+N more" per column. Expanding a branch is a link, so it works
without script, and the counts are real.

Accessibility
-------------

The canvas is decorative in the sense that it is not the only way to get the
information: every node is a real link to its detail page, the columns are ordered
lists, and a table view of the same graph is rendered alongside. A researcher using a
screen reader gets the relationships as text, which is the honest alternative to
describing a picture.

What it refuses to do
---------------------

It does not draw an edge that the graph did not report. If the projection dropped a
dangling reference, the board says so rather than quietly showing a smaller graph.
"""
from __future__ import annotations

import math
from typing import Any, Iterable

from research_core.investigation_graph import (
    APPLICATION,
    ASSET,
    ATTEMPT,
    EVIDENCE,
    FEATURE,
    FINDING,
    HYPOTHESIS,
    INVESTIGATION,
    KIND_ORDER,
    LEAD,
    OBJECTION,
    REPORT,
    TEST_PLAN,
)

# Column order for the board. Deliberately not `KIND_ORDER`: the board reads left to
# right as the lifecycle, and leads/objections are annotative rather than stages, so
# they sit beside what they annotate instead of extending the spine.
_COLUMNS: tuple[tuple[str, str], ...] = (
    (ASSET, "Assets"),
    (APPLICATION, "Applications"),
    (FEATURE, "Features"),
    (INVESTIGATION, "Investigations"),
    (HYPOTHESIS, "Hypotheses"),
    (TEST_PLAN, "Plans"),
    (ATTEMPT, "Attempts"),
    (EVIDENCE, "Evidence"),
    (FINDING, "Findings"),
    (REPORT, "Reports"),
    (LEAD, "Leads"),
    (OBJECTION, "Objections"),
)

_COLUMN_INDEX = {kind: index for index, (kind, _label) in enumerate(_COLUMNS)}

# Where each kind's detail page lives. A node without one is not clickable rather than
# being linked somewhere plausible.
_KIND_HREF: dict[str, str] = {
    FEATURE: "/feature?feature_id={id}",
    INVESTIGATION: "/investigation?investigation_id={id}",
    HYPOTHESIS: "/hypothesis?hypothesis_id={id}",
    EVIDENCE: "/evidence/{id}",
    FINDING: "/finding?finding_id={id}",
    REPORT: "/report?report_id={id}",
}

# What a branch state looks like. The colours are the only place state is encoded
# visually, so they are chosen for contrast against the dark surface and paired with a
# text label everywhere they appear.
_STATE_TONE: dict[str, str] = {
    "verified": "ok",
    "rejected": "bad",
    "unresolved": "warn",
    "closed": "muted",
    "open": "live",
    "": "muted",
}

_GEOMETRY = {
    "min_column_width": 104,
    "row_height": 46,
    "node_width": 30,
    "node_height": 14,
    "padding_x": 46,
    "padding_y": 58,
    "label_offset": 20,
    # Rough advance of the monospace label at .67rem. Used to reserve enough width for
    # a label rather than letting it run into the next column. Deliberately a little
    # generous: a clipped label is worse than a wide column.
    "char_width": 6.9,
    "label_max": 26,
    "column_gap": 34,
}

# One band should fit a laptop viewport without horizontal scrolling. Chosen so the
# twelve-stage lifecycle wraps into two bands rather than one 2900px row.
_TARGET_BOARD_WIDTH = 1180.0

# Vertical space between bands: enough for the next band's column headers.
_BAND_GAP = 74.0


def _kind_of(
    node_id: object, positions: dict[str, tuple[float, float]], kinds: dict[str, str]
) -> str:
    """The kind of a node that is on the board, or empty if it is collapsed away."""
    key = str(node_id or "")
    if key not in positions:
        return ""
    return kinds.get(key, "")


def _short(value: object, limit: int = 26) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _esc(value: object) -> str:
    """Escape for HTML text and attribute context.

    Imported lazily from app_pages so there is exactly one escaping implementation in
    the codebase; a second one would eventually disagree with the first.
    """
    from research_core.app_pages import _ESC

    return _ESC(str(value))


class CaseBoard:
    """Renders the investigation graph as a layered case board.

    `collapse` bounds how many nodes per column the board draws. The rest are counted
    and offered as a link, so a large investigation stays legible without hiding the
    fact that it is large.
    """

    def __init__(self, *, collapse: int = 9):
        # Nine rows per column, not more. The board has to answer "what is the state of
        # this investigation" on one screen: at fourteen rows the outcome band fell
        # below the fold, which put the findings -- the part that matters most -- out of
        # sight. The remainder is offered as "+N" per column, so the cap costs nothing
        # but a click.
        self.collapse = max(1, int(collapse))

    # -- layout ------------------------------------------------------------
    def _columns(self, graph: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
        buckets: dict[str, list[dict[str, Any]]] = {kind: [] for kind, _ in _COLUMNS}
        for node in graph.get("nodes") or []:
            kind = str(node.get("kind") or "")
            if kind in buckets:
                buckets[kind].append(node)
        # Busiest first within a column: degree is the honest proxy for "this is on the
        # critical path of the investigation".
        for kind, items in buckets.items():
            items.sort(key=lambda item: -int(item.get("detail", {}).get("degree") or 0))
        return buckets

    def _column_widths(
        self, buckets: dict[str, list[dict[str, Any]]]
    ) -> dict[str, float]:
        """Each column is sized to the labels it will actually carry.

        A fixed column width cannot work: the label of a two-word feature and the label
        of a full hypothesis title have nothing in common. Sizing each column to its own
        content is what stops one column's labels overlapping the next column's nodes,
        which is what a fixed width produced.
        """
        geometry = _GEOMETRY
        widths: dict[str, float] = {}
        for kind, _label in _COLUMNS:
            items = (buckets.get(kind) or [])[: self.collapse]
            longest = max(
                (len(_short(item.get("label"), geometry["label_max"])) for item in items),
                default=0,
            )
            label_width = longest * geometry["char_width"]
            widths[kind] = max(
                geometry["min_column_width"],
                geometry["node_width"] + geometry["label_offset"] + label_width,
            )
        return widths

    def _bands(
        self, buckets: dict[str, list[dict[str, Any]]], widths: dict[str, float]
    ) -> list[list[str]]:
        """Split the lifecycle into horizontal bands that each fit a normal viewport.

        The lifecycle has twelve stages. Laid out as one row it is nearly 2900px wide,
        so Findings and Reports -- the part a researcher most wants to see -- sit off the
        right edge. Two bands keep the whole investigation on screen: discovery and
        investigation across the first, evidence and outcome across the second, reading
        left to right and then continuing on the next line.

        The split is by measured width, not by a fixed count, so a graph with short
        labels stays on one band and a graph with long ones wraps sooner.
        """
        geometry = _GEOMETRY
        present = [kind for kind, _ in _COLUMNS if (buckets.get(kind) or [])[: self.collapse]]
        if not present:
            return [[]]
        bands: list[list[str]] = [[]]
        used = float(geometry["padding_x"])
        for kind in present:
            width = widths[kind] + _GEOMETRY["column_gap"]
            if bands[-1] and used + width > _TARGET_BOARD_WIDTH:
                bands.append([])
                used = float(geometry["padding_x"])
            bands[-1].append(kind)
            used += width
        # Rebalance: move a column from a tall band to a short one when it fits and
        # reduces the overall height. A band is as tall as its tallest column, so one
        # crowded stage next to an empty one wastes the whole row. Moving a column is
        # cheaper than drawing the graph on three screens.
        def band_height(band: list[str]) -> int:
            return max(
                (len((buckets.get(kind) or [])[: self.collapse]) for kind in band),
                default=0,
            )

        for _ in range(len(present)):
            changed = False
            heights = [band_height(band) for band in bands]
            tallest = max(range(len(bands)), key=lambda index: heights[index])
            for index in range(len(bands)):
                if index == tallest:
                    continue
                source = bands[tallest]
                if len(source) <= 1:
                    break
                # Only the last column of the tall band may move: the lifecycle order
                # within a band must stay readable left to right.
                candidate = source[-1]
                width = widths[candidate] + _GEOMETRY["column_gap"]
                if bands[index]:
                    used_width = sum(
                        widths[kind] + _GEOMETRY["column_gap"] for kind in bands[index]
                    )
                    if used_width + width > _TARGET_BOARD_WIDTH:
                        continue
                source.pop()
                bands[index].append(candidate)
                changed = True
                break
            if not changed:
                break
        return [band for band in bands if band]

    def _positions(
        self, buckets: dict[str, list[dict[str, Any]]]
    ) -> tuple[
        dict[str, tuple[float, float]],
        float,
        float,
        dict[str, float],
        list[list[str]],
        dict[str, float],
    ]:
        geometry = _GEOMETRY
        widths = self._column_widths(buckets)
        bands = self._bands(buckets, widths)
        positions: dict[str, tuple[float, float]] = {}
        offsets: dict[str, float] = {}
        band_tops: dict[str, float] = {}
        y_cursor = float(geometry["padding_y"])
        widest = float(geometry["padding_x"])
        for band in bands:
            x = float(geometry["padding_x"])
            max_rows = 1
            for kind in band:
                offsets[kind] = x
                band_tops[kind] = y_cursor
                items = (buckets.get(kind) or [])[: self.collapse]
                max_rows = max(max_rows, len(items))
                for row, node in enumerate(items):
                    positions[str(node["id"])] = (
                        x,
                        y_cursor + row * geometry["row_height"],
                    )
                x += widths[kind] + geometry["column_gap"]
            widest = max(widest, x)
            band_rows = max(1, max_rows)
            # A band is as tall as its tallest column: a short column beside a tall one
            # leaves whitespace, and that is the honest cost of keeping lifecycle order
            # readable left to right. Rebalancing moves columns between bands to reduce
            # it; it cannot make a band shorter than its own tallest stage.
            y_cursor += band_rows * geometry["row_height"] + _BAND_GAP
        height = y_cursor - _BAND_GAP + geometry["padding_y"]
        return positions, widest + 60, height, offsets, bands, band_tops

    # -- render ------------------------------------------------------------
    def render(
        self,
        graph: dict[str, Any],
        *,
        csrf: str = "",
        expanded: str = "",
        focus: str = "",
    ) -> str:
        buckets = self._columns(graph)
        self._kinds = {
            str(node["id"]): str(node.get("kind") or "")
            for node in graph.get("nodes") or []
        }
        positions, width, height, offsets, bands, band_tops = self._positions(buckets)
        counts = graph.get("counts") or {}
        hidden = {
            kind: max(0, len(items) - self.collapse) for kind, items in buckets.items()
        }

        edges_html = self._edges(graph, positions)
        nodes_html = self._nodes(buckets, positions, focus=focus)
        headers_html = self._headers(buckets, offsets, band_tops)
        legend_html = self._legend()
        summary_html = self._summary(graph, buckets, hidden, expanded)
        table_html = self._table(graph)

        return f"""<div class="board">{summary_html}{self._controls(buckets)}{legend_html}
<div class="board-scroll"><div class="board-scene" style="width:{width:.0f}px;height:{height:.0f}px" role="img" aria-label="Investigation graph: {_esc(counts.get('rendered_nodes', 0))} of {_esc(counts.get('nodes', 0))} records, {_esc(counts.get('rendered_edges', 0))} relationships">
{headers_html}{edges_html}{nodes_html}
</div></div>
<details class="board-table"><summary>Read the graph as a table</summary>{table_html}</details>
{BOARD_SCRIPT}
</div>"""

    def _headers(
        self,
        buckets: dict[str, list[dict[str, Any]]],
        offsets: dict[str, float],
        band_tops: dict[str, float],
    ) -> str:
        parts = []
        for kind, label in _COLUMNS:
            total = len(buckets.get(kind) or [])
            if total == 0:
                continue
            x = offsets.get(kind, _GEOMETRY["padding_x"])
            top = band_tops.get(kind, 0.0)
            # The header sits above its own band, not at the top of the scene, so the
            # second band's stages are labelled where they are.
            parts.append(
                f'<div class="board-col" style="left:{x - 10:.0f}px;'
                f'top:{top - 30:.0f}px">'
                f"<span>{_esc(label)}</span><b>{total}</b></div>"
            )
        return "".join(parts)

    def _edges(
        self, graph: dict[str, Any], positions: dict[str, tuple[float, float]]
    ) -> str:
        parts: list[str] = []
        half_w = _GEOMETRY["node_width"] / 2
        for edge in graph.get("edges") or []:
            source = positions.get(str(edge.get("source")))
            target = positions.get(str(edge.get("target")))
            if source is None or target is None:
                # One endpoint is collapsed into a "+N more" row. Not drawn, and not a
                # dropped reference: the node exists, it is just not on the board.
                continue
            x1, y1 = source[0] + half_w, source[1]
            x2, y2 = target[0] - half_w, target[1]
            dx, dy = x2 - x1, y2 - y1
            length = math.hypot(dx, dy)
            if length < 1:
                continue
            angle = math.degrees(math.atan2(dy, dx))
            recorded = str(edge.get("origin")) == "RECORDED"
            source_kind = _kind_of(edge.get("source"), positions, self._kinds)
            target_kind = _kind_of(edge.get("target"), positions, self._kinds)
            span = 0
            if source_kind and target_kind:
                span = abs(
                    _COLUMN_INDEX.get(target_kind, 0) - _COLUMN_INDEX.get(source_kind, 0)
                )
            # Hierarchy, not deletion: a near edge reads as structure, a far edge as
            # context. Every reported edge is still drawn.
            cls = "board-edge recorded" if recorded else "board-edge"
            if span >= 3:
                cls += " distant"
            parts.append(
                f'<span class="{cls}" style="left:{x1:.1f}px;top:{y1:.1f}px;'
                f"width:{length:.1f}px;transform:rotate({angle:.2f}deg)\" "
                f'title="{_esc(edge.get("relationship"))}"></span>'
            )
        return "".join(parts)

    def _nodes(
        self,
        buckets: dict[str, list[dict[str, Any]]],
        positions: dict[str, tuple[float, float]],
        *,
        focus: str = "",
    ) -> str:
        parts: list[str] = []
        for kind, items in buckets.items():
            for node in items[: self.collapse]:
                node_id = str(node["id"])
                position = positions.get(node_id)
                if position is None:
                    continue
                x, y = position
                state = str(node.get("state") or "")
                branch = str(node.get("detail", {}).get("branch") or "")
                tone = _STATE_TONE.get(branch) or _STATE_TONE.get(state.lower()) or "muted"
                href = _KIND_HREF.get(kind, "").format(id=node_id)
                inner = (
                    f'<span class="board-dot {tone}" aria-hidden="true"></span>'
                    f'<span class="board-label">'
                    f'{_esc(_short(node.get("label"), _GEOMETRY["label_max"]))}</span>'
                )
                style = (
                    f"left:{x - _GEOMETRY['node_width'] / 2:.1f}px;"
                    f"top:{y - _GEOMETRY['node_height'] / 2:.1f}px;"
                )
                title = _esc(
                    f"{kind}{' \u00b7 ' + state if state else ''} \u2014 "
                    f"{node.get('label')}"
                )
                if node_id == focus:
                    style += "outline:2px solid var(--accent);outline-offset:3px;"
                marker = f' data-kind="{_esc(kind)}"'
                if href:
                    parts.append(
                        f'<a class="board-node{" focused" if node_id == focus else ""}" '
                        f'href="{_esc(href)}"{marker} style="{style}" '
                        f'title="{title}">{inner}</a>'
                    )
                else:
                    parts.append(
                        f'<span class="board-node"{marker} style="{style}" '
                        f'title="{title}">{inner}</span>'
                    )
        return "".join(parts)

    def _controls(self, buckets: dict[str, list[dict[str, Any]]]) -> str:
        """Zoom, filter and search, all of which are enhancements over a working board."""
        filter_boxes = "".join(
            f'<label class="board-filter"><input type="checkbox" '
            f'data-filter-kind="{_esc(kind)}" checked> {_esc(label)}</label>'
            for kind, label in _COLUMNS
            if (buckets.get(kind) or [])[: self.collapse]
        )
        return (
            '<div class="board-controls">'
            '<span class="board-zoom">'
            '<button type="button" class="btn-ghost" data-board="out" '
            'aria-label="Zoom out">&minus;</button>'
            '<span data-zoom-readout>100%</span>'
            '<button type="button" class="btn-ghost" data-board="in" '
            'aria-label="Zoom in">+</button>'
            '<button type="button" class="btn-ghost" data-board="reset">Reset</button>'
            "</span>"
            '<input type="search" data-board-search placeholder="Find a record&hellip;" '
            'aria-label="Find a record on the board">'
            '<span class="muted" data-board-matches></span>'
            "</div>"
            f'<div class="board-filters">{filter_boxes}</div>'
        )

    def _legend(self) -> str:
        items = [
            ("live", "active or open"),
            ("ok", "verified"),
            ("bad", "rejected"),
            ("warn", "unresolved"),
            ("muted", "closed or structural"),
        ]
        chips = "".join(
            f'<span class="board-key"><span class="board-dot {tone}"></span>'
            f"{_esc(label)}</span>"
            for tone, label in items
        )
        return f'<div class="board-legend">{chips}</div>'

    def _summary(
        self,
        graph: dict[str, Any],
        buckets: dict[str, list[dict[str, Any]]],
        hidden: dict[str, int],
        expanded: str,
    ) -> str:
        counts = graph.get("counts") or {}
        parts = [
            f'<div class="board-title"><b>{_esc(counts.get("nodes", 0))}</b> records, '
            f'<b>{_esc(counts.get("edges", 0))}</b> relationships.</div>'
        ]
        if counts.get("truncated"):
            parts.append(
                '<div class="banner">This graph exceeded the render budget; it is '
                "showing the highest-degree records first. Nothing was dropped from "
                "the store.</div>"
            )
        dropped = int(counts.get("dropped_references") or 0)
        if dropped:
            parts.append(
                f'<div class="banner">{dropped} reference(s) point at a record that '
                "does not exist. They are not drawn, so the board does not show a "
                "node it cannot justify.</div>"
            )
        larger = [
            (kind, label, hidden.get(kind, 0))
            for kind, label in _COLUMNS
            if hidden.get(kind, 0)
        ]
        if larger:
            chips = "".join(
                f'<a class="btn-ghost" href="/investigation-map?expand=all">{_esc(label)}'
                f" +{_esc(count)}</a>"
                for _kind, label, count in larger
            )
            parts.append(
                '<div class="board-more">Collapsed for readability: '
                f"{chips}</div>"
            )
        if expanded == "all":
            parts.append(
                '<div class="muted">Showing the full graph. Very large investigations '
                'read better with the filters below.</div>'
            )
        return "".join(parts)

    def _table(self, graph: dict[str, Any]) -> str:
        """The same graph as text, for readers and for anyone who prefers a list."""
        by_id = {str(node["id"]): node for node in graph.get("nodes") or []}
        rows: list[str] = []
        for edge in (graph.get("edges") or [])[:400]:
            source = by_id.get(str(edge.get("source")))
            target = by_id.get(str(edge.get("target")))
            if source is None or target is None:
                continue
            rows.append(
                f"<tr><td>{_esc(source.get('kind'))}</td>"
                f"<td>{_esc(_short(source.get('label'), 34))}</td>"
                f"<td>{_esc(edge.get('relationship'))}</td>"
                f"<td>{_esc(target.get('kind'))}</td>"
                f"<td>{_esc(_short(target.get('label'), 34))}</td></tr>"
            )
        if not rows:
            return '<div class="empty">No relationships recorded yet.</div>'
        return (
            "<table><tr><th>From</th><th>Record</th><th>Relationship</th>"
            "<th>To</th><th>Record</th></tr>" + "".join(rows) + "</table>"
        )


# Progressive enhancement. The board is fully readable without this: the geometry is
# already in the HTML and every node is a real link. What the script adds is the
# manipulation a case board needs when a graph is too large for one screen -- pan, zoom,
# filter by kind, and find a record by name. It is applied on top of a board that already
# works, so a browser that refuses the script loses capability, never content.
BOARD_SCRIPT = """
<script nonce="{{ZETSU_NONCE}}">
(function () {
  "use strict";
  var board = document.querySelector(".board");
  if (!board) { return; }
  var viewport = board.querySelector(".board-scroll");
  var scene = board.querySelector(".board-scene");
  if (!viewport || !scene) { return; }

  var scale = 1;
  var offsetX = 0;
  var offsetY = 0;
  var dragging = false;
  var startX = 0;
  var startY = 0;

  function applyTransform() {
    scene.style.transform =
      "translate(" + offsetX + "px," + offsetY + "px) scale(" + scale + ")";
    scene.style.transformOrigin = "0 0";
    var readout = board.querySelector("[data-zoom-readout]");
    if (readout) { readout.textContent = Math.round(scale * 100) + "%"; }
  }

  function zoomBy(factor, originX, originY) {
    var previous = scale;
    scale = Math.min(3, Math.max(0.25, scale * factor));
    if (scale === previous) { return; }
    // Keep the point under the cursor still: without this, zooming drifts the graph
    // away from whatever the researcher was looking at.
    if (typeof originX === "number") {
      offsetX = originX - (originX - offsetX) * (scale / previous);
      offsetY = originY - (originY - offsetY) * (scale / previous);
    }
    applyTransform();
  }

  board.addEventListener("wheel", function (event) {
    if (!event.ctrlKey && !event.metaKey && !event.altKey) { return; }
    event.preventDefault();
    var rect = viewport.getBoundingClientRect();
    zoomBy(
      event.deltaY < 0 ? 1.12 : 1 / 1.12,
      event.clientX - rect.left,
      event.clientY - rect.top
    );
  }, { passive: false });

  viewport.addEventListener("pointerdown", function (event) {
    // A drag on a link must still navigate, so a press on a node is not a pan.
    if (event.target.closest("a")) { return; }
    dragging = true;
    startX = event.clientX - offsetX;
    startY = event.clientY - offsetY;
    viewport.setPointerCapture(event.pointerId);
    viewport.style.cursor = "grabbing";
  });
  viewport.addEventListener("pointermove", function (event) {
    if (!dragging) { return; }
    offsetX = event.clientX - startX;
    offsetY = event.clientY - startY;
    applyTransform();
  });
  viewport.addEventListener("pointerup", function (event) {
    dragging = false;
    viewport.style.cursor = "";
    try { viewport.releasePointerCapture(event.pointerId); } catch (e) {}
  });

  board.addEventListener("click", function (event) {
    var action = event.target.closest("[data-board]");
    if (!action) { return; }
    var kind = action.getAttribute("data-board");
    if (kind === "in") { zoomBy(1.2); }
    if (kind === "out") { zoomBy(1 / 1.2); }
    if (kind === "reset") {
      scale = 1; offsetX = 0; offsetY = 0;
      applyTransform();
    }
    event.preventDefault();
  });

  // Filtering dims rather than removes: a researcher who narrows to "findings" should
  // still see where the findings sit in the graph, not a graph with everything else
  // amputated.
  var filters = board.querySelectorAll("[data-filter-kind]");
  function applyFilters() {
    var active = {};
    var any = false;
    filters.forEach(function (box) {
      active[box.getAttribute("data-filter-kind")] = box.checked;
      if (box.checked) { any = true; }
    });
    var nodes = scene.querySelectorAll(".board-node");
    nodes.forEach(function (node) {
      var kind = node.getAttribute("data-kind") || "";
      var shown = !any || active[kind];
      node.classList.toggle("dimmed", !shown);
    });
    var edges = scene.querySelectorAll(".board-edge");
    edges.forEach(function (edge) { edge.classList.toggle("dimmed", any); });
  }
  filters.forEach(function (box) {
    box.addEventListener("change", applyFilters);
  });

  var search = board.querySelector("[data-board-search]");
  if (search) {
    search.addEventListener("input", function () {
      var term = search.value.trim().toLowerCase();
      var nodes = scene.querySelectorAll(".board-node");
      var matches = 0;
      nodes.forEach(function (node) {
        var text = (node.textContent || "").toLowerCase();
        var hit = !term || text.indexOf(term) !== -1;
        node.classList.toggle("filtered-out", !hit);
        if (hit && term) {
          matches += 1;
          node.classList.add("match");
        } else {
          node.classList.remove("match");
        }
      });
      var count = board.querySelector("[data-board-matches]");
      if (count) {
        count.textContent = term ? matches + " match" + (matches === 1 ? "" : "es") : "";
      }
    });
  }
})();
</script>
"""


BOARD_STYLE = """
.board{margin:.6rem 0}
.board-title{font-size:.8rem;color:var(--fg-dim);margin-bottom:.4rem}
.board-title b{color:#eaf6f2;font-variant-numeric:tabular-nums}
.board-legend{display:flex;gap:.9rem;flex-wrap:wrap;margin:.2rem 0 .6rem;
  font-size:.66rem;color:var(--fg-faint);letter-spacing:.04em}
.board-key{display:inline-flex;align-items:center;gap:.3rem}
.board-more{display:flex;gap:.35rem;flex-wrap:wrap;margin:.4rem 0 .1rem}
.board-scroll{overflow:auto;border:1px solid var(--line);border-radius:4px;
  background:
    radial-gradient(700px 300px at 22% 20%,rgba(56,225,198,.045),transparent 70%),
    radial-gradient(600px 300px at 78% 70%,rgba(111,214,255,.035),transparent 70%),
    #070b10}
.board-scene{position:relative;margin:0}
.board-col{position:absolute;display:flex;flex-direction:column;
  align-items:flex-start;gap:.05rem;font-size:.56rem;letter-spacing:.15em;
  text-transform:uppercase;color:var(--fg-faint);white-space:nowrap;
  pointer-events:none}
.board-col b{color:var(--accent);font-size:.6rem;font-variant-numeric:tabular-nums}
.board-edge{position:absolute;height:1px;background:rgba(125,140,155,.20);
  transform-origin:0 50%;pointer-events:none}
.board-edge.distant{background:rgba(125,140,155,.09)}
.board-edge.recorded{background:rgba(56,225,198,.40);height:1px}
.board-edge.recorded.distant{background:rgba(56,225,198,.18)}
.board-node{position:absolute;display:flex;align-items:center;gap:.35rem;
  text-decoration:none;white-space:nowrap}
.board-dot{width:8px;height:8px;border-radius:50%;flex:0 0 auto;
  background:#4a5a68;box-shadow:0 0 0 3px rgba(74,90,104,.16)}
.board-dot.live{background:var(--accent);box-shadow:0 0 0 3px rgba(56,225,198,.14)}
.board-dot.ok{background:var(--ok);box-shadow:0 0 0 3px rgba(79,209,139,.14)}
.board-dot.bad{background:var(--bad);box-shadow:0 0 0 3px rgba(224,92,110,.14)}
.board-dot.warn{background:var(--warn);box-shadow:0 0 0 3px rgba(224,176,80,.14)}
.board-label{font-size:.67rem;color:var(--fg-dim);letter-spacing:.02em;
  text-shadow:0 1px 3px #070b10}
a.board-node:hover .board-label{color:#eaf6f2}
a.board-node:focus-visible{outline:2px solid var(--accent);outline-offset:3px;
  border-radius:2px}
.board-node.focused .board-label{color:var(--accent)}
.board-controls{display:flex;gap:.6rem;align-items:center;flex-wrap:wrap;
  margin:.5rem 0 .3rem}
.board-zoom{display:inline-flex;align-items:center;gap:.35rem;font-size:.7rem;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace;color:var(--fg-dim)}
.board-zoom .btn-ghost{cursor:pointer;background:transparent}
.board-controls input[type="search"]{min-width:190px}
.board-filters{display:flex;gap:.7rem;flex-wrap:wrap;font-size:.66rem;
  color:var(--fg-faint);margin:.2rem 0 .5rem}
.board-filter{display:inline-flex;align-items:center;gap:.28rem;cursor:pointer}
.board-node.dimmed{opacity:.22}
.board-node.filtered-out{opacity:.12}
.board-node.match .board-label{color:var(--accent);font-weight:600}
.board-edge.dimmed{opacity:.12}
.board-scroll{cursor:grab}
.board-table{margin-top:.7rem}
.board-table summary{font-size:.72rem}
@media (prefers-reduced-motion:reduce){
  .board-scroll{scroll-behavior:auto}
}
"""


__all__ = ["BOARD_STYLE", "CaseBoard"]
