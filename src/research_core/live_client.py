"""The browser half of the live connection to a running Zetsu.

The Dashboard is not the system. It is a window onto a system that is already
running somewhere -- under the CLI, under OpenCode, or beside either of them -- and
the only honest way to show that system's state is to subscribe to what it actually
records. This module renders the client that does that.

What it does
------------

* Opens one `EventSource` against `/api/events`, replaying from the last event id it
  saw so a reconnection misses nothing.
* Reconciles the page against the stream rather than trusting either alone: an event
  is a *hint that something changed*, and the authoritative read is `/api/state`.
  Applying event payloads directly to the DOM would let a stale or replayed event
  paint a state the system is not in.
* Shows its own connection state, because a dashboard that has silently stopped
  receiving updates but still looks live is the most dangerous version of this page.
* Marks live regions for assistive technology, so a state change is announced rather
  than only repainted.

What it deliberately does not do
--------------------------------

* It does not invent data. If `/api/state` fails, the page says the read failed; it
  does not fall back to what it last had without saying so.
* It does not optimistically update the UI on a command. A command is a *request*;
  the runtime reports the outcome, and the page reflects that. Claiming success from
  the click would make the page disagree with the system it is a window onto.
* It does not hold a connection forever. The stream closes by design every ~25s and
  the client reconnects; a server restart is therefore a brief gap, not a hang.

The placeholder `{{ZETSU_NONCE}}` is substituted by the HTTP layer, which is the only
place the nonce exists. A page rendered without it simply refuses to execute its
script, which is the failure direction we want.
"""
from __future__ import annotations

# Which DOM ids the client updates. Kept as data rather than inlined so the template
# and the client cannot drift: a page that renames a card keeps working, and a page
# that removes one does not break the client.
LIVE_CLIENT = """
<div class="livebar" id="livebar" data-state="connecting">
  <span class="dot" aria-hidden="true"></span>
  <span id="livetext">Connecting to the running system&hellip;</span>
  <span class="live-meta" id="livemeta"></span>
</div>
<div id="liveannounce" class="sr-only" role="status" aria-live="polite"></div>
<script nonce="{{ZETSU_NONCE}}">
(function () {
  "use strict";

  var STREAM = "/api/events";
  var STATE = "/api/state";
  var lastEventId = 0;
  var source = null;
  var failures = 0;
  var seen = Object.create(null);

  function el(id) { return document.getElementById(id); }

  function announce(message) {
    var node = el("liveannounce");
    if (node) { node.textContent = message; }
  }

  function setState(state, text, meta) {
    var bar = el("livebar");
    if (!bar) { return; }
    bar.setAttribute("data-state", state);
    var label = el("livetext");
    if (label) { label.textContent = text; }
    var extra = el("livemeta");
    if (extra) { extra.textContent = meta || ""; }
    // Only announce meaningful transitions; reconnecting every 25 seconds is not
    // something a screen-reader user needs to hear each time.
    if (state === "live" || state === "offline") {
      announce(text);
    }
  }

  function refresh() {
    // The stream says *that* something changed. This says *what* the state is now.
    // Reading on every event is a few hundred bytes of JSON against a loopback
    // server; the alternative is reconstructing state from events, which would
    // disagree with the server the moment one event is missed.
    return fetch(STATE, {
      credentials: "same-origin",
      headers: { "Accept": "application/json" }
    }).then(function (response) {
      if (!response.ok) { throw new Error("state " + response.status); }
      return response.json();
    }).then(function (summary) {
      apply(summary);
      return summary;
    });
  }

  function apply(summary) {
    // Summary counters, each optional: a page may not carry every card, and a
    // missing element is not an error.
    var counters = summary.counts || {};
    Object.keys(counters).forEach(function (key) {
      var node = document.querySelector('[data-counter="' + key + '"]');
      if (node) { node.textContent = String(counters[key]); }
    });
    var engagement = summary.engagement || null;
    var nameNode = el("live-engagement");
    if (nameNode && engagement) {
      nameNode.textContent = engagement.name || "";
    }
    var stateNode = el("live-engagement-state");
    if (stateNode && engagement) {
      stateNode.textContent = engagement.state || "";
      stateNode.className = "pill " + String(engagement.state || "");
    }
    var stamp = el("livemeta");
    if (stamp) {
      var now = new Date();
      stamp.textContent = "updated " + now.toLocaleTimeString();
    }
  }

  function connect() {
    if (source) { source.close(); }
    setState("connecting", "Connecting to the running system\\u2026", "");
    try {
      source = new EventSource(STREAM + (lastEventId ? "?after=" + lastEventId : ""));
    } catch (error) {
      scheduleReconnect("stream unavailable");
      return;
    }
    source.addEventListener("open", function () {
      failures = 0;
      setState("live", "Live \\u00b7 receiving events from the running system", "");
    });
    source.addEventListener("zetsu", function (event) {
      failures = 0;
      var id = parseInt(event.lastEventId || "0", 10);
      if (!isNaN(id) && id > lastEventId) { lastEventId = id; }
      // Duplicate delivery is possible and expected: the contract is at-least-once.
      // The key ignores the rowid, because a replay of the same event carries the
      // same content and a different id would otherwise double-count.
      var parsed = null;
      try { parsed = JSON.parse(event.data); } catch (error) { parsed = null; }
      if (parsed) {
        var key = (parsed.type || "") + ":" + ((parsed.aggregate || {}).id || "");
        if (seen[key]) { return; }
        seen[key] = true;
        setState(
          "live",
          "Live \\u00b7 " + (parsed.type || "event") + " from the running system",
          ""
        );
      }
      refresh().catch(function () {
        setState("stale", "Connected, but the state read failed \\u2014 page may be stale", "");
      });
    });
    source.addEventListener("closed", function () {
      // The server closes by design to bound an idle connection. Reconnecting is
      // normal and not worth alarming anyone about.
      source.close();
      scheduleReconnect(null);
    });
    source.addEventListener("error", function () {
      // EventSource retries on its own, but it does not tell us when it has given
      // up being useful. Counting failures lets the page admit it is stale.
      failures += 1;
      if (failures >= 3) {
        setState("offline", "Disconnected from the running system \\u2014 showing the last known state", "");
      } else {
        setState("connecting", "Connection interrupted; reconnecting\\u2026", "");
      }
    });
  }

  function scheduleReconnect(reason) {
    window.setTimeout(function () {
      if (source) { source.close(); source = null; }
      connect();
    }, reason === "stream unavailable" ? 3000 : 500);
  }

  // The first read establishes the page, whether or not the stream ever opens: a
  // system that is not running should still show its last persisted state, clearly
  // labelled, rather than an empty page.
  refresh().catch(function () {
    setState("offline", "Cannot read the running system \\u2014 this page may be stale", "");
  });
  connect();

  window.addEventListener("online", function () { connect(); });
  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") { refresh().catch(function () {}); }
  });
  document.addEventListener("keydown", function (event) {
    if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey) { return; }
    var active = document.activeElement;
    if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName || "")) { return; }
    var input = document.querySelector('.searchbox input[name="q"]');
    if (input) {
      event.preventDefault();
      input.focus();
      if (input.select) { input.select(); }
    }
  });
})();
</script>
"""

# Rendered on pages that cannot carry script, so the same honesty applies: the reader
# is told the page is a snapshot rather than a live view.
STATIC_NOTICE = """
<div class="livebar" data-state="static">
  <span class="dot" aria-hidden="true"></span>
  <span>Snapshot &middot; this page does not subscribe to live events</span>
</div>
"""

_LIVE_STYLE = """
.livebar{display:flex;align-items:center;gap:.5rem;font-size:.72rem;
  color:var(--fg-dim);border:1px solid var(--line-2);border-radius:3px;
  padding:.3rem .6rem;margin:0 0 .9rem;background:rgba(10,15,21,.6)}
.livebar .dot{width:7px;height:7px;border-radius:50%;background:#7d8a96;
  flex:0 0 auto}
.livebar[data-state="live"]{border-color:rgba(56,225,198,.35);
  color:var(--accent)}
.livebar[data-state="live"] .dot{background:var(--accent);
  box-shadow:0 0 6px rgba(56,225,198,.7)}
.livebar[data-state="connecting"] .dot{background:#e0b050;
  animation:dot-pulse 1.4s ease-in-out infinite}
.livebar[data-state="offline"]{border-color:rgba(224,120,80,.4);color:#e08050}
.livebar[data-state="offline"] .dot{background:#e08050}
.livebar[data-state="stale"]{border-color:rgba(224,176,80,.4);color:#e0b050}
.livebar[data-state="stale"] .dot{background:#e0b050}
.livebar[data-state="static"]{opacity:.75}
.live-meta{margin-left:auto;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  font-size:.66rem;opacity:.8}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;
  overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
@keyframes dot-pulse{0%,100%{opacity:.4}50%{opacity:1}}
@media (prefers-reduced-motion:reduce){
  .livebar[data-state="connecting"] .dot{animation:none}
}
"""


def live_client() -> str:
    """The script and status bar for a page that subscribes to the runtime."""
    return LIVE_CLIENT


def static_notice() -> str:
    """A labelled snapshot bar for a page rendered without a connection."""
    return STATIC_NOTICE


def live_style() -> str:
    """Styles for the live bar, for a caller that does not share the base sheet."""
    return _LIVE_STYLE


__all__ = ["live_client", "static_notice", "live_style"]
