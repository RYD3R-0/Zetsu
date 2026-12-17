"""Researcher application pages: one coherent console over the real services.

Every page here is a view over persisted state and calls only existing service
methods. Nothing is simulated: a button exists only if the backing operation
exists and is allowed by the active policy, engagement state and approval model.

The module deliberately keeps rendering separate from routing. ``web_ui``
resolves the session and authorization context; this module turns that context
plus persisted state into HTML.
"""
from __future__ import annotations

import html
import json
from typing import Iterable

from research_core.store import Store

_ESC = html.escape

NAV: tuple[tuple[str, str, str], ...] = (
    ("overview", "Overview", "/overview"),
    ("live", "Live", "/live"),
    ("phases", "Phases", "/phases"),
    ("engagements", "Engagements", "/engagements"),
    ("map", "Case board", "/investigation-map"),
    ("investigations", "Investigations", "/investigations"),
    ("features", "Features", "/features"),
    ("hypotheses", "Hypotheses", "/hypotheses"),
    ("findings", "Findings", "/findings"),
    ("evidence", "Evidence", "/evidence"),
    ("reports", "Reports", "/reports"),
    ("coverage", "Coverage", "/coverage"),
    ("governance", "Governance", "/governance"),
    ("agents", "Agents", "/agents"),
    ("operations", "Operations", "/operations"),
    ("settings", "Settings", "/settings"),
    ("audit", "Audit", "/audit"),
)

NAV_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Command", ("overview", "live", "phases", "engagements")),
    (
        "Research",
        (
            "map",
            "investigations",
            "features",
            "hypotheses",
            "findings",
            "evidence",
            "reports",
        ),
    ),
    ("Operations", ("coverage", "governance", "agents")),
    ("System", ("operations", "settings", "audit")),
)

_STYLE = """
:root{
  color-scheme:dark;
  --bg:#030507;
  --bg-2:#06090e;
  --panel:#0a0f16;
  --panel-2:#0e151f;
  --panel-3:#121b27;
  --line:#18222f;
  --line-2:#243244;
  --fg:#e9f2fa;
  --fg-dim:#96a8ba;
  --fg-faint:#637486;
  --accent:#30e6c4;
  --accent-2:#20b8a2;
  --accent-violet:#9a86ff;
  --warn:#f2b65d;
  --bad:#ff667f;
  --ok:#45d695;
  --link:#82d9ff;
  --radius:12px;
  --radius-sm:8px;
  --sidebar-w:244px;
  --shadow:0 18px 48px rgba(0,0,0,.42);
}
*{box-sizing:border-box}
html{background:var(--bg);scrollbar-color:#2a394c var(--bg)}
body{
  font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  margin:0;color:var(--fg);background:var(--bg);
  background-image:
    radial-gradient(1100px 600px at 12% -10%,rgba(48,230,196,.075),transparent 62%),
    radial-gradient(900px 520px at 100% 0%,rgba(154,134,255,.07),transparent 60%),
    linear-gradient(180deg,#06090e 0%,var(--bg) 420px);
  background-attachment:fixed;
  font-size:14px;line-height:1.55;
  -webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;
}
a{color:var(--link);text-decoration:none}
a:hover{text-decoration:underline;text-underline-offset:3px}

/* App shell --------------------------------------------------------------- */
.shell{display:grid;grid-template-columns:var(--sidebar-w) minmax(0,1fr);min-height:100vh}
.sidebar{
  position:sticky;top:0;height:100vh;overflow-y:auto;z-index:20;
  display:flex;flex-direction:column;gap:14px;
  padding:20px 14px 18px;
  background:linear-gradient(180deg,#070b11 0%,#05080c 100%);
  border-right:1px solid var(--line);
  box-shadow:inset -1px 0 0 rgba(255,255,255,.015);
}
.sidebar-brand{display:flex;align-items:center;justify-content:space-between;gap:.5rem;padding:0 4px}
.brand{font-weight:800;font-size:1.12rem;letter-spacing:.18em;text-transform:uppercase;color:#f4fbff}
.brand a{color:#f4fbff}
.brand::before{
  content:"";display:inline-block;width:9px;height:9px;margin-right:.55rem;
  border-radius:50%;background:var(--accent);
  box-shadow:0 0 0 4px rgba(48,230,196,.12),0 0 18px rgba(48,230,196,.7);
  vertical-align:baseline;
}
.tag{
  font-size:.55rem;letter-spacing:.16em;text-transform:uppercase;
  border:1px solid rgba(48,230,196,.28);border-radius:999px;padding:.24rem .55rem;
  color:var(--accent);background:rgba(48,230,196,.07);white-space:nowrap;
}
.sidebar-eng{
  font-size:.72rem;color:var(--fg-dim);background:linear-gradient(180deg,rgba(16,23,33,.95),rgba(10,15,22,.95));
  border:1px solid var(--line);border-radius:10px;padding:.65rem .75rem;line-height:1.6;
}
.sidebar-eng strong{color:var(--fg);font-weight:600}
.sidebar-foot{
  margin-top:auto;padding:.7rem .75rem;border-top:1px solid var(--line);
  font-size:.66rem;line-height:1.55;color:var(--fg-faint);
}
.sidebar-foot code{color:var(--fg-dim)}

/* Navigation -------------------------------------------------------------- */
.tabs{
  display:flex;flex-direction:column;gap:2px;padding:0;margin:0;
  position:static;background:none;border:none;backdrop-filter:none;
}
.nav-group{display:flex;flex-direction:column;gap:2px;margin-bottom:10px}
.nav-label{
  padding:.35rem .65rem .25rem;font-size:.56rem;letter-spacing:.18em;
  text-transform:uppercase;color:var(--fg-faint);font-weight:700;
}
.tabs a{
  display:flex;align-items:center;gap:.6rem;color:var(--fg-dim);
  padding:.52rem .65rem;font-size:.78rem;font-weight:500;
  letter-spacing:.01em;border-radius:9px;border:1px solid transparent;
  transition:background .12s ease,color .12s ease,border-color .12s ease;
}
.tabs a::before{
  display:inline-flex;align-items:center;justify-content:center;
  width:1.2rem;height:1.2rem;font-size:.78rem;line-height:1;
  color:var(--fg-faint);opacity:.9;font-weight:600;
}
.tabs a[href="/overview"]::before{content:"▦"}
.tabs a[href="/live"]::before{content:"◉"}
.tabs a[href="/phases"]::before{content:"▤"}
.tabs a[href="/engagements"]::before{content:"▣"}
.tabs a[href="/investigation-map"]::before{content:"✦"}
.tabs a[href="/investigations"]::before{content:"◧"}
.tabs a[href="/features"]::before{content:"◈"}
.tabs a[href="/hypotheses"]::before{content:"◇"}
.tabs a[href="/findings"]::before{content:"◆"}
.tabs a[href="/evidence"]::before{content:"■"}
.tabs a[href="/reports"]::before{content:"▤"}
.tabs a[href="/coverage"]::before{content:"▥"}
.tabs a[href="/governance"]::before{content:"◎"}
.tabs a[href="/agents"]::before{content:"◌"}
.tabs a[href="/operations"]::before{content:"⚙"}
.tabs a[href="/settings"]::before{content:"◐"}
.tabs a[href="/audit"]::before{content:"□"}
.tabs a:hover{color:var(--fg);background:rgba(255,255,255,.035);text-decoration:none;border-color:rgba(255,255,255,.04)}
.tabs a:hover::before{color:var(--accent)}
.tabs a.active{
  color:#04110f;background:linear-gradient(90deg,var(--accent),#7af0df);
  border-color:transparent;font-weight:700;
  box-shadow:0 6px 18px rgba(48,230,196,.18);
}
.tabs a.active::before{color:#04110f;opacity:1}
.tabs a.active::after{display:none}

.workspace{min-width:0;display:flex;flex-direction:column;min-height:100vh}
.app-header{
  display:flex;gap:1rem;align-items:center;flex-wrap:wrap;
  padding:.8rem 2rem;background:rgba(5,8,12,.86);
  border-bottom:1px solid var(--line);position:sticky;top:0;z-index:10;
  backdrop-filter:blur(16px);
}
.page-title{
  font-size:.7rem;letter-spacing:.14em;text-transform:uppercase;
  color:var(--fg-dim);font-weight:700;
}
.app-header .eng{font-size:.76rem;color:var(--fg-dim)}
.app-header .session{margin-left:0;font-size:.72rem;color:var(--fg-faint);white-space:nowrap}
.app-header .session a{color:var(--link)}
.searchbox{display:flex;align-items:center;gap:.35rem;margin-left:auto;min-width:220px;max-width:420px;flex:1 1 260px}
.searchbox input{width:100%;min-width:0;border-radius:999px;padding:.42rem .8rem;background:rgba(10,15,22,.9)}
.searchbox button{border-radius:999px;padding:.42rem .75rem}

main{width:100%;max-width:1500px;margin:0 auto;padding:28px 2rem 64px;flex:1}
h1{
  font-size:1.62rem;letter-spacing:-.015em;text-transform:none;
  margin:.15rem 0 .55rem;color:#f4faff;font-weight:750;
}
h1::after{content:"";display:block;height:1px;margin-top:.75rem;
  background:linear-gradient(90deg,rgba(48,230,196,.45),rgba(154,134,255,.18) 45%,transparent 85%)}
h2{
  font-size:.72rem;letter-spacing:.14em;text-transform:uppercase;
  margin:1.9rem 0 .7rem;color:var(--accent);font-weight:700;
  display:flex;align-items:center;gap:.5rem;
}
h2::before{content:"";width:6px;height:6px;border-radius:2px;background:var(--accent);
  box-shadow:0 0 10px rgba(48,230,196,.55);flex:0 0 auto}
h3{font-size:.86rem;letter-spacing:.01em;margin:1rem 0 .35rem;color:var(--fg);font-weight:650}

/* Banners & feedback ------------------------------------------------------ */
.banner{
  background:linear-gradient(180deg,rgba(242,182,93,.1),rgba(242,182,93,.055));
  border:1px solid rgba(242,182,93,.34);border-left:3px solid var(--warn);
  border-radius:var(--radius-sm);padding:.7rem .9rem;font-size:.8rem;
  margin-bottom:1rem;color:#f6d9ab;
}
.banner.ok{background:rgba(69,214,149,.08);border-color:rgba(69,214,149,.32);
  border-left-color:var(--ok);color:#c4f4dd}
.error{border-color:rgba(255,102,127,.42);border-left-color:var(--bad);
  background:rgba(255,102,127,.085);color:#ffd0d9}

/* Cards & metrics --------------------------------------------------------- */
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(165px,1fr));
  gap:.85rem;margin:.8rem 0}
.card{
  background:linear-gradient(180deg,rgba(17,24,35,.96),rgba(9,14,21,.97));
  border:1px solid var(--line);border-radius:var(--radius);
  padding:1rem 1.05rem;position:relative;overflow:hidden;
  box-shadow:inset 0 1px 0 rgba(255,255,255,.02);
  transition:border-color .14s ease,transform .14s ease;
}
.card:hover{border-color:var(--line-2);transform:translateY(-1px)}
.card::before{content:"";position:absolute;left:0;right:0;top:0;height:2px;
  background:linear-gradient(90deg,var(--accent),rgba(154,134,255,.55),transparent)}
.card a{display:block;color:inherit;text-decoration:none}
.card a:hover{text-decoration:none}
.card .n{font-size:1.75rem;font-weight:750;line-height:1.12;color:#f4faff;
  font-variant-numeric:tabular-nums;letter-spacing:-.02em}
.card .k{font-size:.62rem;text-transform:uppercase;letter-spacing:.14em;
  color:var(--fg-faint);margin-top:.28rem;font-weight:650}
.card .note{font-size:.71rem;color:var(--fg-dim);margin-top:.35rem;line-height:1.45}

/* Tables ------------------------------------------------------------------ */
.table-wrap{
  overflow-x:auto;border:1px solid var(--line);border-radius:var(--radius);
  background:rgba(8,12,18,.76);box-shadow:inset 0 1px 0 rgba(255,255,255,.015);
}
table{width:100%;border-collapse:collapse;background:transparent;
  font-size:.8rem;border:none;border-radius:0;overflow:visible}
th,td{border-bottom:1px solid rgba(24,34,47,.85);padding:.65rem .78rem;
  text-align:left;vertical-align:top}
th{background:#0c131d;font-size:.6rem;text-transform:uppercase;
  letter-spacing:.12em;color:var(--fg-faint);font-weight:700;position:sticky;top:0;z-index:1}
tr:last-child td{border-bottom:none}
tbody tr:hover,table tr:hover{background:rgba(48,230,196,.035)}
td code{font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;
  font-size:.73rem;color:#a9e9dc}
td form{display:inline;margin:0}

/* Forms ------------------------------------------------------------------- */
input,select,textarea{
  font:inherit;font-size:.78rem;padding:.42rem .58rem;
  border:1px solid var(--line-2);border-radius:var(--radius-sm);
  background:#080d14;color:var(--fg);
  transition:border-color .12s ease,box-shadow .12s ease;
}
textarea{width:100%;resize:vertical}
input:focus,select:focus,textarea:focus{outline:none;
  border-color:var(--accent-2);box-shadow:0 0 0 3px rgba(48,230,196,.13)}
::placeholder{color:var(--fg-faint)}
label{font-size:.74rem;color:var(--fg-dim)}
form .field{display:flex;flex-direction:column;gap:.3rem}
.form-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:.8rem}
.form-grid .full{grid-column:1/-1}
.hint{font-size:.7rem;color:var(--fg-faint);line-height:1.5}

button{
  font:inherit;font-size:.72rem;font-weight:650;letter-spacing:.03em;
  padding:.42rem .78rem;border-radius:var(--radius-sm);cursor:pointer;
  border:1px solid rgba(48,230,196,.42);background:rgba(48,230,196,.1);
  color:#8af3df;transition:background .12s ease,border-color .12s ease,transform .12s ease;
}
button:hover{background:rgba(48,230,196,.18);border-color:var(--accent)}
button:focus-visible,a:focus-visible,select:focus-visible,input:focus-visible,textarea:focus-visible,summary:focus-visible{
  outline:2px solid var(--accent);outline-offset:2px;
}
button.secondary{background:rgba(255,255,255,.025);border-color:var(--line-2);
  color:var(--fg-dim)}
button.secondary:hover{color:var(--fg);border-color:var(--fg-faint)}
button.danger{background:rgba(255,102,127,.1);border-color:rgba(255,102,127,.44);
  color:#ff9aab}
button.danger:hover{background:rgba(255,102,127,.2);border-color:var(--bad)}
button:disabled{opacity:.45;cursor:not-allowed}

pre{
  background:#060a10;border:1px solid var(--line);border-radius:var(--radius-sm);
  padding:.75rem .85rem;overflow:auto;font-size:.72rem;white-space:pre-wrap;
  color:#aebdcc;font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace;
}
details{margin:.45rem 0}
summary{cursor:pointer;color:var(--fg-dim);font-size:.78rem}
summary:hover{color:var(--fg)}

/* Pills ------------------------------------------------------------------- */
.pill{display:inline-flex;align-items:center;gap:.28rem;border-radius:999px;
  padding:.1rem .52rem;font-size:.58rem;letter-spacing:.1em;
  text-transform:uppercase;font-weight:700;border:1px solid transparent;
  white-space:nowrap;line-height:1.55}
.pill.ACTIVE{background:rgba(69,214,149,.12);color:var(--ok);
  border-color:rgba(69,214,149,.4)}
.pill.PAUSED,.pill.AWAITING_RESEARCHER,.pill.PENDING{background:rgba(242,182,93,.12);
  color:var(--warn);border-color:rgba(242,182,93,.4)}
.pill.DRAFT{background:rgba(150,168,186,.1);color:var(--fg-dim);
  border-color:var(--line-2)}
.pill.COMPLETED{background:rgba(130,217,255,.1);color:var(--link);
  border-color:rgba(130,217,255,.35)}
.pill.STOPPED,.pill.INCOMPLETE,.pill.BLOCKED,.pill.DEFERRED{
  background:rgba(242,182,93,.12);color:var(--warn);
  border-color:rgba(242,182,93,.4)}
.pill.FAILED,.pill.REJECTED{background:rgba(255,102,127,.14);color:#ff9aab;
  border-color:rgba(255,102,127,.45)}
.pill.SKIPPED{background:rgba(150,168,186,.08);color:var(--fg-dim);
  border-color:var(--line-2)}
.pill.CONFIRMED,.pill.REPORTABLE,.pill.VERIFIED,.pill.APPROVED{background:rgba(69,214,149,.12);
  color:var(--ok);border-color:rgba(69,214,149,.4)}
.pill.CRITICAL{background:rgba(255,102,127,.16);color:#ff8a9d;
  border-color:rgba(255,102,127,.55)}
.pill.HIGH{background:rgba(242,182,93,.13);color:#f3c671;
  border-color:rgba(242,182,93,.45)}
.pill.MEDIUM{background:rgba(130,217,255,.1);color:var(--link);
  border-color:rgba(130,217,255,.35)}
.pill.LOW{background:rgba(150,168,186,.12);color:var(--fg-dim);
  border-color:var(--line-2)}
.pill.INFO{background:rgba(100,116,133,.12);color:var(--fg-faint);
  border-color:var(--line)}
.pill.live{background:rgba(69,214,149,.12);color:var(--ok);
  border-color:rgba(69,214,149,.4)}
.pill.PREPARED,.pill.STARTED,.pill.READY_FOR_TESTING{background:rgba(130,217,255,.1);
  color:var(--link);border-color:rgba(130,217,255,.35)}
.pill.RECOVERY_REQUIRED,.pill.EXECUTION_ERROR,.pill.BLOCKED_BY_POLICY{
  background:rgba(255,102,127,.14);color:#ff9aab;border-color:rgba(255,102,127,.45)}
.pill.AWAITING_APPROVAL{background:rgba(242,182,93,.12);color:var(--warn);
  border-color:rgba(242,182,93,.4)}
.pill.mock{background:rgba(150,168,186,.1);color:var(--fg-dim);
  border-color:var(--line-2)}
.pill.unmapped{background:transparent;color:var(--fg-faint);
  border-color:var(--line)}

.muted{color:var(--fg-faint);font-size:.74rem}
.ok{color:var(--ok)}.bad{color:var(--bad)}.warn{color:var(--warn)}
.mono{font-family:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,monospace}
.toolbar{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;margin:.65rem 0}
.inline-form{display:inline-flex;gap:.35rem;align-items:center;flex-wrap:wrap}
footer{max-width:1500px;width:100%;margin:0 auto;padding:0 2rem 2.5rem;
  color:var(--fg-faint);font-size:.68rem;letter-spacing:.02em;
  border-top:1px solid var(--line);padding-top:1rem;line-height:1.65}
.empty{background:rgba(8,12,18,.62);border:1px dashed var(--line-2);
  border-radius:var(--radius-sm);padding:1rem 1.1rem;color:var(--fg-faint);font-size:.78rem}

/* Overview / live / search layouts --------------------------------------- */
.hero{
  display:flex;gap:1rem;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;
  background:linear-gradient(135deg,rgba(16,25,36,.96),rgba(8,12,18,.96));
  border:1px solid var(--line);border-radius:14px;padding:1.15rem 1.25rem;
  margin:.25rem 0 1rem;box-shadow:var(--shadow);
}
.hero-copy{max-width:760px}
.hero-copy p{margin:.3rem 0 0;color:var(--fg-dim);font-size:.82rem}
.hero-actions{display:flex;gap:.5rem;flex-wrap:wrap;align-items:center}
.hero-actions a{
  font-size:.72rem;font-weight:650;color:var(--fg);background:rgba(255,255,255,.035);
  border:1px solid var(--line-2);border-radius:999px;padding:.4rem .78rem;
}
.hero-actions a:hover{border-color:var(--accent);color:var(--accent);text-decoration:none}
.grid-2{display:grid;grid-template-columns:minmax(0,1.35fr) minmax(0,1fr);gap:1rem}
.grid-3{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:1rem}
.panel{
  background:linear-gradient(180deg,rgba(14,21,31,.88),rgba(8,12,18,.88));
  border:1px solid var(--line);border-radius:var(--radius);padding:1rem 1.05rem;
}
.panel h2{margin-top:0}
.split{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:1rem}
.status-strip{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:.8rem;margin:.8rem 0}
.status-card{background:linear-gradient(180deg,rgba(16,24,35,.92),rgba(9,13,20,.94));
  border:1px solid var(--line);border-radius:var(--radius);padding:.85rem .95rem}
.status-card .label{font-size:.58rem;text-transform:uppercase;letter-spacing:.14em;color:var(--fg-faint);font-weight:700}
.status-card .value{font-size:1.02rem;font-weight:700;color:#f1f8ff;margin-top:.25rem}
.status-card .sub{font-size:.7rem;color:var(--fg-dim);margin-top:.2rem}
.quick-links{display:flex;gap:.4rem;flex-wrap:wrap;margin:.4rem 0 0}
.quick-links a{font-size:.72rem;padding:.3rem .58rem;border:1px solid var(--line-2);
  border-radius:999px;color:var(--fg-dim);background:rgba(255,255,255,.02)}
.quick-links a:hover{color:var(--accent);border-color:var(--accent);text-decoration:none}
.live-layout{display:grid;grid-template-columns:minmax(0,1.1fr) minmax(0,.9fr);gap:1rem;align-items:start}
.live-form textarea{min-height:74px}
.checkbox-row{display:flex;align-items:flex-start;gap:.55rem;font-size:.76rem;color:var(--fg-dim)}
.checkbox-row input{margin-top:.2rem}
.search-results .table-wrap{margin-top:.8rem}
.result-kind{font-size:.62rem;text-transform:uppercase;letter-spacing:.12em;color:var(--fg-faint)}
.result-excerpt{color:var(--fg-dim);font-size:.76rem}
.page-note{font-size:.78rem;color:var(--fg-dim);max-width:1100px}

/* Agent constellation ----------------------------------------------------- */
.scene-wrap{margin:.8rem 0 0}
.scene{position:relative;margin:0 auto;border:1px solid var(--line);
  border-radius:var(--radius);overflow:hidden;max-width:100%;
  background:
    radial-gradient(620px 300px at 50% 46%,rgba(48,230,196,.065),transparent 72%),
    radial-gradient(360px 180px at 50% 46%,rgba(154,134,255,.055),transparent 70%),
    #04070b;
  box-shadow:inset 0 0 120px rgba(0,0,0,.75)}
.edge{position:absolute;transform-origin:0 50%;border-radius:1px;
  pointer-events:none;opacity:.9}
.edge-active{animation:edge-breathe 3.4s ease-in-out infinite}
@keyframes edge-breathe{0%,100%{opacity:.34}50%{opacity:.8}}
.node{position:absolute;display:block;border-radius:50%;
  text-decoration:none;border:1px solid rgba(244,250,255,.16)}
.node:hover,.node:focus-visible{border-color:#f4faff;
  outline:2px solid rgba(48,230,196,.55);outline-offset:2px}
.node-label{position:absolute;top:50%;transform:translateY(-50%);
  white-space:nowrap;color:#93a7b9;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  letter-spacing:.05em;pointer-events:none;
  text-shadow:0 1px 3px #04070b,0 0 8px #04070b}
.node:hover .node-label{color:#f4fbff}
.node-live{animation:node-pulse 2.6s ease-in-out infinite}
@keyframes node-pulse{
  0%,100%{transform:scale(1);filter:brightness(1)}
  50%{transform:scale(1.09);filter:brightness(1.35)}
}
.node-alert{outline:1px solid rgba(242,182,93,.35);outline-offset:2px}
.scene-controls{display:flex;gap:.7rem;align-items:center;justify-content:center;
  flex-wrap:wrap;margin:.5rem 0 0;font-size:.71rem}
.btn-ghost{color:var(--fg-dim);border:1px solid var(--line-2);
  border-radius:999px;padding:.2rem .58rem;font-size:.7rem;text-decoration:none;background:rgba(255,255,255,.02)}
.btn-ghost:hover{color:var(--accent);border-color:var(--accent);text-decoration:none}
@media (prefers-reduced-motion:reduce){
  .node-live,.edge-active{animation:none}
}

/* Live connection bar ----------------------------------------------------- */
.livebar{display:flex;align-items:center;gap:.55rem;font-size:.72rem;
  color:var(--fg-dim);border:1px solid var(--line);
  border-radius:999px;padding:.38rem .75rem;margin:0 0 1.1rem;
  background:rgba(8,13,20,.72);width:fit-content;max-width:100%}
.livebar .dot{width:7px;height:7px;border-radius:50%;background:#728495;
  flex:0 0 auto}
.livebar[data-state="live"]{border-color:rgba(48,230,196,.34);color:var(--accent);
  background:rgba(48,230,196,.055)}
.livebar[data-state="live"] .dot{background:var(--accent);
  box-shadow:0 0 8px rgba(48,230,196,.8)}
.livebar[data-state="connecting"] .dot{background:var(--warn);
  animation:dot-pulse 1.4s ease-in-out infinite}
.livebar[data-state="offline"]{border-color:rgba(255,102,127,.4);color:#ff9aab}
.livebar[data-state="offline"] .dot{background:var(--bad)}
.livebar[data-state="stale"]{border-color:rgba(242,182,93,.4);color:var(--warn)}
.livebar[data-state="stale"] .dot{background:var(--warn)}
.livebar[data-state="static"]{opacity:.75}
.live-meta{margin-left:auto;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
  font-size:.66rem;opacity:.8}
.sr-only{position:absolute;width:1px;height:1px;padding:0;margin:-1px;
  overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}
@keyframes dot-pulse{0%,100%{opacity:.4}50%{opacity:1}}
@media (prefers-reduced-motion:reduce){
  .livebar[data-state="connecting"] .dot{animation:none}
}

/* Risk, phases, reports --------------------------------------------------- */
.riskbar{display:flex;height:10px;border-radius:999px;overflow:hidden;
  border:1px solid var(--line);background:#060a10;margin:.55rem 0}
.riskbar span{display:block;height:100%}
.riskbar .CRITICAL{background:#ff667f}
.riskbar .HIGH{background:#f2b65d}
.riskbar .MEDIUM{background:#82d9ff}
.riskbar .LOW{background:#8fa2b4}
.riskbar .INFO{background:#3f4f60}
.progress{height:8px;border:1px solid var(--line);border-radius:999px;
  background:#060a10;overflow:hidden}
.progress > span{display:block;height:100%;
  background:linear-gradient(90deg,var(--accent-2),var(--accent),var(--accent-violet))}
.phase-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(265px,1fr));
  gap:.75rem;margin:.8rem 0}
.phase{border:1px solid var(--line);border-radius:var(--radius);padding:.8rem .85rem;
  background:linear-gradient(180deg,rgba(17,24,35,.94),rgba(9,14,21,.95));
  position:relative;transition:border-color .12s ease}
.phase:hover{border-color:var(--line-2)}
.phase.mapped{border-left:3px solid var(--accent)}
.phase.unmapped{border-left:3px solid var(--line-2);opacity:.88}
.phase h3{margin:0 0 .2rem;font-size:.82rem;color:#f1f8ff}
.phase .num{font-size:.58rem;letter-spacing:.14em;color:var(--fg-faint);
  text-transform:uppercase;font-weight:700}
.phase .obj{font-size:.72rem;color:var(--fg-dim);margin:.25rem 0 .4rem}
.phase .tags{display:flex;gap:.25rem;flex-wrap:wrap;margin:.25rem 0}
.phase .counts{font-size:.68rem;color:var(--fg-faint);margin-top:.45rem}
.filterbar{display:flex;gap:.5rem;align-items:center;flex-wrap:wrap;
  margin:.5rem 0 1rem;font-size:.74rem;
  background:rgba(8,12,18,.65);border:1px solid var(--line);
  border-radius:var(--radius-sm);padding:.55rem .7rem}
.filterbar label{color:var(--fg-faint);text-transform:uppercase;
  letter-spacing:.1em;font-size:.6rem;font-weight:700}
.finding-risk{display:inline-flex;gap:.35rem;align-items:center}
.report-body{background:rgba(8,12,18,.72);border:1px solid var(--line);
  border-radius:var(--radius);padding:1.15rem 1.35rem;margin:.8rem 0;
  font-size:.84rem;line-height:1.7}
.report-body h2,.report-body h3,.report-body h4{margin:.9rem 0 .35rem;
  color:var(--accent);text-transform:none;letter-spacing:.01em}
.report-body h2{font-size:1rem}
.report-body h2::before{display:none}
.report-body p{margin:.45rem 0}
.report-body ul,.report-body ol{margin:.35rem 0 .5rem 1.2rem;padding:0}
.report-body code{background:#060a10;border:1px solid var(--line);
  border-radius:4px;padding:.03rem .28rem;font-size:.92em}
.report-body pre{white-space:pre-wrap}

@media (max-width:980px){
  .shell{display:block}
  .sidebar{position:sticky;top:0;height:auto;flex-direction:row;align-items:center;
    flex-wrap:wrap;gap:.6rem;padding:.65rem .8rem;border-right:none;
    border-bottom:1px solid var(--line);overflow:visible}
  .sidebar-brand{width:100%;justify-content:flex-start;gap:.65rem;padding:0}
  .sidebar-eng,.sidebar-foot{display:none}
  .tabs{flex-direction:row;flex-wrap:nowrap;overflow-x:auto;width:100%;
    gap:.25rem;padding-bottom:.15rem;scrollbar-width:thin}
  .nav-group{display:contents}
  .nav-label{display:none}
  .tabs a{padding:.42rem .62rem;white-space:nowrap;font-size:.73rem}
  .tabs a::before{display:none}
  .app-header{position:static;padding:.75rem 1rem;gap:.6rem}
  .searchbox{order:3;max-width:none;flex-basis:100%;margin-left:0}
  main{padding:1.1rem 1rem 3.5rem}
  h1{font-size:1.35rem}
  .cards{grid-template-columns:repeat(auto-fit,minmax(130px,1fr))}
  .grid-2,.split,.live-layout{grid-template-columns:1fr}
  .scene-wrap{overflow-x:auto}
  footer{padding:0 1rem 2rem}
}
@media (max-width:560px){
  .cards{grid-template-columns:1fr 1fr}
  .card .n{font-size:1.4rem}
  table{font-size:.73rem}
  th,td{padding:.5rem .55rem}
}
@media print{
  @page{margin:14mm}
  .sidebar,.app-header,nav.tabs,footer,.livebar,.no-print,button,input,select,
  form{display:none!important}
  .shell{display:block}
  body{background:#fff;color:#111;background-image:none}
  main{max-width:none;margin:0;padding:0}
  a{color:#111;text-decoration:none}
  .table-wrap,table{border-color:#999;font-size:10pt;box-shadow:none}
  th{background:#eee;color:#111}
  td,th{border-color:#bbb}
  pre{background:#f5f5f5;color:#111;border-color:#ccc}
  h1,h2,h3,.muted,.card .n,.card .k,.card .note{color:#111}
  .card,.panel,.hero,.status-card{background:#fff;border-color:#999;box-shadow:none}
  .pill{background:#fff!important;color:#111!important;
    border-color:#666!important}
  .report-body{background:#fff;border:none;padding:0;color:#111}
  .report-body h2,.report-body h3,.report-body h4{color:#111}
  .report-body code{background:#f5f5f5;color:#111;border-color:#ccc}
}

"""






def layout(
    title: str,
    body: str,
    *,
    engagement: dict[str, object] | None,
    active: str,
    session_id: str,
    notice: str = "",
    error: str = "",
    extra_style: str = "",
    live: bool = True,
) -> str:
    by_key = {key: (label, href) for key, label, href in NAV}
    nav_groups = []
    for group_label, keys in NAV_GROUPS:
        group_links = []
        for key in keys:
            if key not in by_key:
                continue
            label, href = by_key[key]
            group_links.append(
                f'<a href="{href}"'
                + (' class="active"' if key == active else "")
                + f'>{_ESC(label)}</a>'
            )
        nav_groups.append(
            f'<div class="nav-group"><div class="nav-label">{_ESC(group_label)}</div>'
            + "".join(group_links)
            + "</div>"
        )
    links = "".join(nav_groups)
    if engagement is not None:
        eng_summary = (
            f'<strong>{_ESC(str(engagement.get("name", "")))}</strong><br>'
            f'<span class="pill {_ESC(str(engagement.get("state", "")))}">'
            f'{_ESC(str(engagement.get("state", "")))}</span> '
            f'&middot; policy v{_ESC(str(engagement.get("policy_version", "")))}'
        )
    else:
        eng_summary = "No Engagement selected"
    # The live client is injected here rather than in every page, so a page cannot
    # forget it and silently render as a snapshot while looking live. The nonce
    # placeholder is substituted by the HTTP layer; a caller that renders this shell
    # without going through the server (tests, exports) keeps the placeholder, and the
    # script simply will not run -- which is the safe direction.
    from research_core.live_client import live_client, static_notice

    live_bar = live_client() if live else static_notice()
    notice_html = (
        f'<div class="banner ok" role="status">{_ESC(notice)}</div>'
        if notice
        else ""
    )
    error_html = (
        f'<div class="banner bad error" role="alert">{_ESC(error)}</div>'
        if error
        else ""
    )
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>{_ESC(title)} — Zetsu</title><style>{_STYLE}{extra_style}</style></head><body>
<div class="shell">
<aside class="sidebar">
<div class="sidebar-brand"><div class="brand"><a href="/overview">Zetsu</a></div><span class="tag">LOCAL &middot; POLICY-GATED LIVE</span></div>
<div class="sidebar-eng">{eng_summary}</div>
<nav class="tabs" aria-label="Primary navigation">{links}</nav>
<div class="sidebar-foot">Evidence-first security research.<br>Every request is policy-gated and recorded locally.</div>
</aside>
<div class="workspace">
<header class="app-header">
<div class="page-title">{_ESC(title)}</div>
<div class="eng" aria-hidden="true"></div>
<form class="searchbox" method="get" action="/search" role="search">
<input type="search" name="q" placeholder="Search findings, evidence, entities&hellip;" aria-label="Search research records">
<button class="secondary" type="submit">Search</button>
</form>
<div class="session">session {_ESC(session_id[:8])} &middot;
<a href="/logout">Log out</a></div>
</header>
<main>{live_bar}{notice_html}{error_html}{body}</main>
<footer>Zetsu loopback research console. Live transport is enabled in source
(<code>LIVE_TRANSPORT_ENABLED = True</code>), but no operation runs without an
explicitly permitted request: active Engagement, reviewed program policy, scope
allowlist, single-use permit, and for state-changing methods an exact researcher
approval consumed at send. Real adapters may be registered; none is a default, and
<code>/health</code> reports <code>execution_enabled</code>. Raw Evidence bytes are
never rendered here; use the protected Evidence viewer.</footer>
</div>
</div>
</body></html>"""


def error_page(
    status: int,
    message: str,
    *,
    engagement: dict[str, object] | None = None,
    session_id: str = "",
) -> str:
    body = f"""<h1>{_ESC('Not found' if status == 404 else 'Request rejected')}</h1>
<div class="empty">{_ESC(message)}</div>
<p><a href="/overview">Return to the overview</a></p>"""
    return layout(
        f"{status}", body, engagement=engagement, active="", session_id=session_id
    )


def message_page(
    title: str,
    message: str,
    *,
    engagement: dict[str, object] | None,
    session_id: str,
    back: str = "/overview",
    back_label: str = "Back",
) -> str:
    body = f"""<h1>{_ESC(title)}</h1>
<div class="empty">{_ESC(message)}</div>
<p><a href="{_ESC(back)}">{_ESC(back_label)}</a></p>"""
    return layout(
        title, body, engagement=engagement, active="", session_id=session_id
    )


def _pill(state: str) -> str:
    value = str(state or "")
    token = (
        "".join(
            character
            for character in value
            if character.isalnum() or character in "_-"
        )
        or "UNKNOWN"
    )
    return f'<span class="pill {token}">{_ESC(value or "UNKNOWN")}</span>'


def _table(headers: Iterable[str], rows: Iterable[str], empty: str) -> str:
    body = "".join(rows)
    if not body:
        return f'<div class="empty">{_ESC(empty)}</div>'
    head = "".join(f"<th>{_ESC(item)}</th>" for item in headers)
    return f'<div class="table-wrap"><table><tr>{head}</tr>{body}</table></div>'


def _count_card(number: object, label: str, note: str = "", href: str = "") -> str:
    inner = (
        f'<div class="n">{_ESC(str(number))}</div>'
        f'<div class="k">{_ESC(label)}</div>'
        + (f'<div class="note">{_ESC(note)}</div>' if note else "")
    )
    if href:
        inner = f'<a href="{_ESC(href)}">{inner}</a>'
    return f'<div class="card">{inner}</div>'


def _short_text(value: object, limit: int = 42) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


def _risk_pill(band: object) -> str:
    value = str(band or "").upper()
    if value not in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
        value = "INFO"
    return f'<span class="pill {value}">{_ESC(value)}</span>'


def _risk_bar(counts: dict[str, int], total: int) -> str:
    if total <= 0:
        return '<div class="riskbar" aria-label="No findings"></div>'
    from research_core.risk import RISK_BANDS

    segments = []
    for band in RISK_BANDS:
        count = int(counts.get(band, 0) or 0)
        if count <= 0:
            continue
        width = max(2.0, round(100.0 * count / total, 1))
        segments.append(
            f'<span class="{band}" style="width:{width}%" '
            f'title="{band}: {count}"></span>'
        )
    return (
        '<div class="riskbar" role="img" aria-label="Findings by risk band">'
        + "".join(segments)
        + "</div>"
    )


def _progress_bar(done: int, total: int) -> str:
    percent = 0.0 if total <= 0 else min(100.0, 100.0 * done / total)
    return (
        '<div class="progress" role="img" '
        f'aria-label="{done} of {total}">'
        f'<span style="width:{percent:.1f}%"></span></div>'
    )


def _hypothesis_by_id(summary: dict[str, object]) -> dict[str, dict[str, object]]:
    return {
        str(item.get("hypothesis_id")): item
        for item in summary.get("hypothesis_details") or []
        if isinstance(item, dict)
    }


def _kv_table(
    mapping: dict[str, object], *, empty: str = "Not reported."
) -> str:
    rows = []
    for key, value in mapping.items():
        if isinstance(value, (dict, list)):
            rendered = json.dumps(value, sort_keys=True, default=str)
        else:
            rendered = str(value)
        rows.append(
            f"<tr><th>{_ESC(str(key))}</th><td>{_ESC(rendered)}</td></tr>"
        )
    return _table(("Setting", "Effective value"), rows, empty)


class AppPages:
    def __init__(self, system: dict[str, object], store: Store):
        self.system = system
        self.store = store

    # -- shared context -----------------------------------------------------
    def _nav_context(
        self, summary: dict[str, object]
    ) -> dict[str, object] | None:
        engagement = summary.get("engagement")
        return engagement if isinstance(engagement, dict) else None

    # -- overview -----------------------------------------------------------
    def overview(
        self,
        summary: dict[str, object],
        *,
        csrf: str,
        session_id: str,
        notice: str = "",
        error: str = "",
    ) -> str:
        engagement = self._nav_context(summary)
        state = str((engagement or {}).get("state", ""))
        counts = summary.get("counts", {})
        hidden = f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'

        pending_approvals = summary.get("pending_approvals") or []
        objections = summary.get("open_objections") or []
        actions = summary.get("adaptive_actions") or []
        needs = [
            item
            for item in summary.get("research_needs") or []
            if item.get("status") == "PROPOSED"
        ]
        recoveries = summary.get("recovery_tasks") or []
        review_attention = [
            item
            for item in summary.get("investigation_details") or []
            if item.get("review_outcome") in
            {None, "REQUIRES_FURTHER_INVESTIGATION", "UNDERSTANDING_INVALID"}
        ]
        readiness_gaps = [
            item
            for item in summary.get("report_details") or []
            if not (item.get("readiness") or {}).get("ready", False)
        ]

        action_rows = []
        if pending_approvals:
            action_rows.append(
                f"<tr><td>Execution approvals</td><td>{len(pending_approvals)} "
                "pending</td><td><a href=\"/governance\">Review approvals</a></td></tr>"
            )
        if objections:
            action_rows.append(
                f"<tr><td>Critic objections</td><td>{len(objections)} open</td>"
                "<td><a href=\"/governance\">Resolve</a></td></tr>"
            )
        if actions:
            # Grouped by kind, not one anonymous count. "953 proposed" tells a
            # researcher nothing about what they are being asked to decide, and a
            # queue that large is not reviewable one row at a time anyway.
            by_kind: dict[str, int] = {}
            for action in actions:
                by_kind[str(action.get("action_type") or "OTHER")] = (
                    by_kind.get(str(action.get("action_type") or "OTHER"), 0) + 1
                )
            # A different name from the `summary` argument. Reusing it made the
            # overview page crash with a 500 as soon as one adaptive action existed:
            # every later `summary.get(...)` was called on this string. Measured against
            # the live engagement's phase run, which produces adaptive actions.
            action_summary = ", ".join(
                f"{count} {kind.replace('_', ' ').lower()}"
                for kind, count in sorted(by_kind.items(), key=lambda kv: -kv[1])[:3]
            )
            action_rows.append(
                f"<tr><td>Hypothesis proposals</td><td>{len(actions)} proposed"
                f' <span class="muted">({_ESC(action_summary)})</span></td>'
                "<td><a href=\"/hypotheses\">Review proposals</a></td></tr>"
            )
        if needs:
            action_rows.append(
                f"<tr><td>Research needs</td><td>{len(needs)} proposed</td>"
                "<td><a href=\"/operations\">View research needs</a></td></tr>"
            )
        if recoveries:
            action_rows.append(
                f"<tr><td>Recovery</td><td>{len(recoveries)} task(s)</td>"
                "<td><a href=\"/operations\">Inspect recovery</a></td></tr>"
            )
        if review_attention:
            action_rows.append(
                "<tr><td>Feature review</td>"
                f"<td>{len(review_attention)} investigation(s) without a "
                "closing review</td>"
                "<td><a href=\"/investigations\">Review investigations</a></td></tr>"
            )
        if readiness_gaps:
            action_rows.append(
                "<tr><td>Report readiness</td>"
                f"<td>{len(readiness_gaps)} report(s) not ready</td>"
                "<td><a href=\"/reports\">Inspect reports</a></td></tr>"
            )
        action_html = _table(
            ("Area", "Needs attention", "Next step"),
            action_rows,
            "No researcher action is pending.",
        )

        funnel = [
            ("Assets", counts.get("assets", 0), "/features"),
            ("Applications", counts.get("applications", 0), "/features"),
            ("Features", counts.get("features", 0), "/features"),
            ("Investigations", counts.get("investigations", 0), "/investigations"),
            ("Hypotheses", counts.get("hypotheses", 0), "/hypotheses"),
            ("Test plans", len(summary.get("test_plan_details") or []), "/hypotheses"),
            ("Attempts", len(summary.get("attempt_details") or []), "/hypotheses"),
            ("Evidence", counts.get("evidence", 0), "/evidence"),
            ("Findings", counts.get("findings", 0), "/findings"),
            ("Reports", counts.get("reports", 0), "/reports"),
        ]
        funnel_rows = "".join(
            f'<tr><td><a href="{href}">{_ESC(label)}</a></td>'
            f"<td>{_ESC(str(value))}</td></tr>"
            for label, value, href in funnel
        )
        funnel_html = _table(("Stage", "Records"), [funnel_rows], "No data yet.")

        readiness = summary.get("class_readiness") or {}
        coverage_cards = "".join(
            [
                _count_card(
                    len(readiness.get("supported") or []),
                    "Class runtimes",
                    "deterministic fixtures and shared runtimes",
                    "/coverage",
                ),
                _count_card(
                    len(readiness.get("observation_only") or []),
                    "Observation only",
                    "no executable control decision",
                    "/coverage",
                ),
                _count_card(
                    len(readiness.get("not_mock_representable") or []),
                    "Not representable",
                    "declared with a reason",
                    "/coverage",
                ),
                _count_card(
                    len(summary.get("lead_lifecycle") or []),
                    "Leads",
                    "observation → verified → hypothesis",
                    "/findings",
                ),
            ]
        )

        controls = []
        if state in {"ACTIVE", "PAUSED", "AWAITING_RESEARCHER"}:
            for label, command, style in (
                ("Pause", "pause", ""),
                ("Resume", "resume", ""),
                ("Await researcher", "await-researcher", "secondary"),
                ("Complete", "complete", "danger"),
            ):
                if (label == "Resume" and state == "ACTIVE") or (
                    label == "Pause" and state != "ACTIVE"
                ):
                    continue
                if label == "Complete" and state == "DRAFT":
                    continue
                controls.append(
                    f'<form method="post" action="/action" class="inline-form">'
                    f'{hidden}<input type="hidden" name="action" value="command">'
                    f'<input type="hidden" name="command" value="{command}">'
                    f'<button class="{style}">{label}</button></form>'
                )
        if state == "DRAFT":
            controls.append(
                '<a href="/engagements">Activate this draft Engagement</a>'
            )
        controls_html = (
            '<div class="toolbar">' + "".join(controls) + "</div>"
            if controls
            else '<p class="muted">No lifecycle action is available in this state.</p>'
        )

        events = summary.get("recent_system_events") or []
        event_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('occurred_at', '')))}</td>"
            f"<td>{_ESC(str(item.get('event_type', '')))}</td>"
            f"<td>{_ESC(str(item.get('aggregate', '')))}</td></tr>"
            for item in reversed(events)
        )
        events_html = _table(
            ("When", "Event", "Aggregate"), [event_rows], "No events recorded."
        )

        review_rows = "".join(
            f"<tr><td><a href=\"/investigation?investigation_id={_ESC(str(item['investigation_id']))}\">"
            f"{_ESC(str(item.get('feature_name') or item.get('feature_id')))}</a></td>"
            f"<td>{_ESC(str(item.get('state', '')))}</td>"
            f"<td>{_ESC(str(item.get('review_outcome') or 'not reviewed'))}</td>"
            f"<td>{_ESC(str(item.get('hypothesis_count', 0)))}</td></tr>"
            for item in summary.get("investigation_details") or []
        )
        review_html = _table(
            ("Feature", "State", "Review", "Hypotheses"),
            [review_rows],
            "No investigations yet.",
        )

        handoff = summary.get("researcher_handoff") or {}
        handoff_html = ""
        if state == "AWAITING_RESEARCHER" and handoff:
            stop_reason = _ESC(str(handoff.get("stop_reason", "")))
            steps = handoff.get("suggested_next_steps") or []
            step_rows = "".join(
                f"<tr><td>{_ESC(str(item.get('basis', '')))}</td>"
                f"<td>{_ESC(str(item.get('action', '')))}</td>"
                f"<td>{_ESC(str(item.get('count', 0)))}</td></tr>"
                for item in steps
            )
            decisions = handoff.get("requires_researcher") or []
            decision_rows = "".join(
                f"<tr><td>{_ESC(str(item.get('decision', '')))}</td>"
                f"<td>{_ESC(str(item.get('why', '')))}</td>"
                f"<td>{_ESC(str(item.get('count', 0)))}</td></tr>"
                for item in decisions
            )
            blockers = handoff.get("blockers") or []
            counts = handoff.get("counts") or {}
            handoff_html = f"""<h2>Awaiting researcher</h2>
<p>{stop_reason}</p>
<p class="muted">Preserved state: {_ESC(str(counts.get('hypotheses', 0)))} hypotheses,
{_ESC(str(counts.get('leads', 0)))} leads,
{_ESC(str(counts.get('evidence', 0)))} Evidence records,
{_ESC(str(len(blockers)))} blockers.</p>
<h3>Decisions required</h3>
{_table(("Decision", "Why", "Count"), [decision_rows], "No decision is required.")}
<h3>Suggested next steps</h3>
{_table(("Basis", "Action", "Count"), [step_rows], "No suggestion recorded.")}"""

        host_html = self._host_session_panel(summary, engagement)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        from research_core.assessment_phases import phase_progress
        from research_core.risk import RISK_BANDS, summarize_risks

        findings = [
            item
            for item in summary.get("finding_details") or []
            if isinstance(item, dict)
        ]
        risk = summarize_risks(findings)
        risk_cards = "".join(
            _count_card(
                risk["counts"].get(band, 0),
                band.title(),
                "triage band, not a CVSS score",
                "/findings?risk=" + band,
            )
            for band in RISK_BANDS
        )
        risk_html = (
            _risk_bar(risk["counts"], int(risk["total"]))
            + f'<div class="cards">{risk_cards}</div>'
        )
        method = (
            phase_progress(self.store, engagement_id)
            if engagement_id
            else {
                "active_phases": 0,
                "mapped_phases": 0,
                "live_phases": 0,
                "total_phases": 22,
            }
        )
        method_html = (
            f'<p class="muted">{_ESC(str(method["active_phases"]))} of '
            f'{_ESC(str(method["mapped_phases"]))} mapped assessment phases '
            f'(of {_ESC(str(method["total_phases"]))}) have hypotheses, attempts '
            "or findings in this Engagement. "
            f'{_ESC(str(method["live_phases"]))} phases include at least one live '
            "class.</p>"
            + _progress_bar(
                int(method["active_phases"]), int(method["mapped_phases"])
            )
            + '<p class="muted"><a href="/phases">Open the 22-phase '
            "assessment map</a></p>"
        )
        body = f"""<div class="hero">
<div class="hero-copy"><h1>Research overview</h1>
<p class="muted">Engagement <strong>{_ESC(str((engagement or {}).get('name', '')))}</strong>
&mdash; {_ESC(state)}. Everything below is derived from persisted local state.</p>
<p class="page-note">Start with the live queue, review pending decisions, then follow findings
into verified reports. Every action is policy-gated and recorded.</p></div>
<div class="hero-actions"><a href="/live">Live operations</a><a href="/findings">Findings</a>
<a href="/evidence">Evidence</a><a href="/reports">Reports</a>
<a href="/governance">Governance</a></div>
</div>
<div class="status-strip">
<div class="status-card"><div class="label">Features</div><div class="value" data-counter="features">{_ESC(str(counts.get("features", 0)))}</div><div class="sub">Observed application map</div></div>
<div class="status-card"><div class="label">Hypotheses</div><div class="value" data-counter="hypotheses">{_ESC(str(counts.get("hypotheses", 0)))}</div><div class="sub">Testable claims in flight</div></div>
<div class="status-card"><div class="label">Findings</div><div class="value" data-counter="findings">{_ESC(str(counts.get("findings", 0)))}</div><div class="sub">Verified and qualified</div></div>
<div class="status-card"><div class="label">Evidence</div><div class="value" data-counter="evidence">{_ESC(str(counts.get("evidence", 0)))}</div><div class="sub">Encrypted integrity records</div></div>
<div class="status-card"><div class="label">Pending approvals</div><div class="value" data-counter="pending_approvals">{_ESC(str(counts.get("pending_approvals", 0)))}</div><div class="sub">Researcher decisions required</div></div>
</div>
<h2>Action required</h2>{action_html}
{handoff_html}
<h2>Risk</h2>{risk_html}
<h2>Workflow</h2>{funnel_html}
<h2>Assessment phases</h2>{method_html}
<h2>Coverage</h2><div class="cards">{coverage_cards}</div>
<h2>Engagement controls</h2>{controls_html}
<h2>Investigations</h2>{review_html}
<h2>Recent activity</h2>{events_html}
{host_html}"""
        return layout(
            "Overview",
            body,
            engagement=engagement,
            active="overview",
            session_id=session_id,
            notice=notice,
            error=error,
        )

    # -- global search ------------------------------------------------------
    def search(
        self,
        summary: dict[str, object],
        *,
        query: str,
        session_id: str,
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        cleaned = str(query or "").strip()
        results: list[dict[str, object]] = []
        if cleaned and engagement_id:
            results = list(self.store.search_research(engagement_id, cleaned))
            needle = cleaned.lower()

            def _matches(*values: object) -> bool:
                return any(needle in str(value or "").lower() for value in values)

            for asset in self.store.list_assets(engagement_id):
                origin = str(asset.get("origin") or asset.get("base_url") or "")
                if _matches(origin, asset.get("kind"), asset.get("asset_id")):
                    results.append(
                        {
                            "kind": "asset",
                            "id": str(asset.get("asset_id") or ""),
                            "title": origin or str(asset.get("asset_id") or ""),
                            "excerpt": f"{asset.get('kind', '')} · {asset.get('scope_status', '')}",
                        }
                    )
            for application in self.store.list_applications(engagement_id):
                if _matches(
                    application.get("name"),
                    application.get("technology"),
                    application.get("application_id"),
                ):
                    results.append(
                        {
                            "kind": "application",
                            "id": str(application.get("application_id") or ""),
                            "title": str(application.get("name") or "Application"),
                            "excerpt": str(application.get("technology") or ""),
                        }
                    )
            for evidence_item in self.store.list_evidence(engagement_id):
                if _matches(
                    evidence_item.get("evidence_id"),
                    evidence_item.get("evidence_type"),
                    evidence_item.get("sha256"),
                ):
                    results.append(
                        {
                            "kind": "evidence",
                            "id": str(evidence_item.get("evidence_id") or ""),
                            "title": str(evidence_item.get("evidence_type") or "Evidence"),
                            "excerpt": f"{evidence_item.get('evidence_id', '')[:16]} · {evidence_item.get('byte_length', '')} bytes",
                        }
                    )
            for report in self.store.list_reports(engagement_id):
                if _matches(report.get("title"), report.get("body_markdown")):
                    results.append(
                        {
                            "kind": "report",
                            "id": str(report.get("report_id") or ""),
                            "title": str(report.get("title") or "Report"),
                            "excerpt": str(report.get("body_markdown") or ""),
                        }
                    )
        href_by_kind = {
            "feature": "/feature?feature_id={id}",
            "hypothesis": "/hypothesis?hypothesis_id={id}",
            "finding": "/finding?finding_id={id}",
            "lead": "/findings",
            "knowledge": "/governance",
            "evidence": "/evidence?evidence_id={id}",
            "report": "/report?report_id={id}",
            "asset": "/features",
            "application": "/features",
        }
        rows = []
        for item in results:
            kind = str(item.get("kind") or "record")
            record_id = str(item.get("id") or "")
            title = str(item.get("title") or "untitled")
            excerpt = str(item.get("excerpt") or "")
            template = href_by_kind.get(kind, "")
            linked = (
                f'<a href="{_ESC(template.format(id=record_id))}">{_ESC(title)}</a>'
                if template
                else _ESC(title)
            )
            rows.append(
                f'<tr><td><span class="result-kind">{_ESC(kind)}</span></td>'
                f"<td>{linked}<div class=\"muted mono\">{_ESC(record_id[:16])}</div></td>"
                f'<td><div class="result-excerpt">{_ESC(_short_text(excerpt, 200))}</div></td></tr>'
            )
        result_html = _table(
            ("Kind", "Record", "Excerpt"),
            rows,
            (
                "No records matched this search."
                if cleaned
                else "Enter a query to search features, hypotheses, findings, leads and knowledge."
            ),
        )
        body = f"""<div class="hero">
<div class="hero-copy"><h1>Search</h1>
<p class="page-note">Search persisted local research records for this Engagement.
Evidence content is never returned here; open a record to inspect its protected details.</p></div>
</div>
<form method="get" action="/search" class="filterbar" role="search">
<label for="search-q">Query</label>
<input id="search-q" type="search" name="q" value="{_ESC(cleaned)}"
 placeholder="feature, hypothesis, finding, lead, knowledge&hellip;" style="min-width:min(520px,70vw)" autofocus>
<button type="submit">Search</button>
{f'<a class="btn-ghost" href="/search">Clear</a>' if cleaned else ''}
</form>
<p class="muted">{len(results)} result(s){f' for &ldquo;{_ESC(cleaned)}&rdquo;' if cleaned else ''}.</p>
<div class="search-results">{result_html}</div>"""
        return layout(
            "Search",
            body,
            engagement=engagement,
            active="search",
            session_id=session_id,
        )

    # -- live operations ----------------------------------------------------
    def live(
        self,
        summary: dict[str, object],
        *,
        csrf: str,
        session_id: str,
        notice: str = "",
        error: str = "",
    ) -> str:
        from research_core import live_transport
        from research_core.program_policy import ProgramPolicyIngestor

        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        state = str((engagement or {}).get("state", ""))
        enabled = bool(getattr(live_transport, "LIVE_TRANSPORT_ENABLED", False))
        ro_methods = sorted(live_transport.READ_ONLY_METHODS)
        sc_methods = sorted(live_transport.STATE_CHANGING_METHODS)
        active_policy = None
        if engagement_id:
            try:
                active_policy = ProgramPolicyIngestor(self.store).active_policy(
                    engagement_id
                )
            except Exception:
                active_policy = None
        permitted_methods = sorted(
            {
                str(entry.get("value") or "").upper()
                for entry in (active_policy or {}).get("entries", [])
                if str(entry.get("kind") or "") == "METHOD_LIMIT"
                and str(entry.get("value") or "").strip()
            }
        )
        pending = summary.get("pending_approvals") or []
        operations = list(
            reversed(self.store.list_execution_operations(engagement_id))
        )[:25] if engagement_id else []
        hidden = f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
        can_submit = enabled and state == "ACTIVE" and active_policy is not None
        blockers = []
        if not enabled:
            blockers.append("live transport is disabled in source")
        if state != "ACTIVE":
            blockers.append(f"Engagement state is {state or 'unknown'}; live requests require ACTIVE")
        if active_policy is None:
            blockers.append("no reviewed program policy is active for this Engagement")
        blocker_html = (
            '<div class="banner">Live requests are currently blocked: '
            + "; ".join(_ESC(item) for item in blockers)
            + ". Review the Engagement, program policy and lifecycle first.</div>"
            if blockers
            else '<p class="hint">Read-only GET/HEAD requests run under scope and program policy. '
            "State-changing POST/PUT/PATCH/DELETE require a recovery plan and an exact researcher "
            "approval consumed at send; the first submission creates the pending approval.</p>"
        )
        approval_rows = []
        for item in pending:
            request = {}
            try:
                request = json.loads(str(item.get("request_json") or "{}"))
            except (TypeError, ValueError):
                request = {}
            if not isinstance(request, dict):
                request = {}
            approval_id = str(item.get("approval_id") or "")
            operation_id = str(item.get("operation_id") or "")
            operation = (
                self.store.get_execution_operation(operation_id)
                if operation_id
                else None
            )
            method = str(request.get("method") or (operation or {}).get("method") or "")
            op_class = str(
                request.get("operation_class")
                or (operation or {}).get("operation_class")
                or ""
            )
            approval_rows.append(
                f"<tr><td><code>{_ESC(approval_id[:10])}</code></td>"
                f"<td><strong>{_ESC(method or '—')}</strong><br>"
                f'<span class="muted">{_ESC(op_class)}</span></td>'
                f"<td>v{_ESC(str(item.get('policy_version', '')))}</td>"
                f"<td>{_ESC(str(item.get('expires_at', '')))}</td>"
                f"<td><code>{_ESC(str(item.get('operation_fingerprint', ''))[:12])}</code></td>"
                f'<td><form method="post" action="/action" class="inline-form">{hidden}'
                '<input type="hidden" name="action" value="approve">'
                '<input type="hidden" name="return_to" value="/live">'
                f'<input type="hidden" name="approval_id" value="{_ESC(approval_id)}">'
                '<button>Approve</button></form>'
                f'<form method="post" action="/action" class="inline-form">{hidden}'
                '<input type="hidden" name="action" value="reject">'
                '<input type="hidden" name="return_to" value="/live">'
                f'<input type="hidden" name="approval_id" value="{_ESC(approval_id)}">'
                '<button class="secondary">Reject</button></form></td></tr>'
            )
        operation_rows = []
        for item in operations:
            op_id = str(item.get("operation_id") or "")
            evidence_id = item.get("evidence_id")
            evidence_cell = (
                f'<a href="/evidence?evidence_id={_ESC(str(evidence_id))}">'
                f"{_ESC(str(evidence_id)[:8])}</a>"
                if evidence_id
                else '<span class="muted">—</span>'
            )
            operation_rows.append(
                f"<tr><td><code>{_ESC(op_id[:10])}</code></td>"
                f"<td><strong>{_ESC(str(item.get('method') or ''))}</strong></td>"
                f"<td>{_ESC(str(item.get('operation_class') or ''))}</td>"
                f"<td>{_pill(str(item.get('execution_status') or ''))}</td>"
                f"<td>{_ESC(str(item.get('policy_outcome') or ''))}</td>"
                f"<td>{evidence_cell}</td>"
                f'<td class="muted">{_ESC(str(item.get("created_at") or ""))}</td></tr>'
            )
        method_options = "".join(
            f'<option value="{method}">{method}'
            + (" (state-changing, approval required)" if method in sc_methods else " (read-only)")
            + "</option>"
            for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
        )
        body = f"""<div class="hero">
<div class="hero-copy"><h1>Live operations</h1>
<p class="page-note">One exact request, one single-use permit, one Evidence record.
The live transport is policy-gated; state-changing operations are approval-gated and
approval is consumed at the effect boundary.</p></div>
<div class="hero-actions"><a href="/governance">Governance</a><a href="/findings">Findings</a><a href="/audit">Audit trail</a></div>
</div>
<div class="status-strip">
  <div class="status-card"><div class="label">Live transport</div>
    <div class="value">{'Enabled' if enabled else 'Disabled'}</div>
    <div class="sub">Activation token, allowlist and permit still required</div></div>
  <div class="status-card"><div class="label">Read-only methods</div>
    <div class="value">{', '.join(ro_methods)}</div>
    <div class="sub">Class sweeps and recon</div></div>
  <div class="status-card"><div class="label">State-changing methods</div>
    <div class="value">{', '.join(sc_methods)}</div>
    <div class="sub">Recovery plan + exact approval required</div></div>
  <div class="status-card"><div class="label">Program policy</div>
    <div class="value">{'Reviewed' if active_policy is not None else 'Missing'}</div>
    <div class="sub">{_ESC(str((active_policy or {}).get('program_name') or 'no active reviewed policy'))}</div></div>
  <div class="status-card"><div class="label">Pending approvals</div>
    <div class="value">{len(pending)}</div>
    <div class="sub">Researcher decisions required</div></div>
</div>
<div class="live-layout">
  <section class="panel">
    <h2>Live request</h2>
    {blocker_html}
    <form method="post" action="/action" class="live-form">
      {hidden}<input type="hidden" name="action" value="live-request">
      <div class="form-grid">
        <div class="field"><label for="live-method">Method</label>
          <select id="live-method" name="method">{method_options}</select></div>
        <div class="field"><label for="live-url">Destination URL</label>
          <input id="live-url" name="url" type="url" placeholder="https://target.example/api/items" required></div>
        <div class="field full"><label for="live-purpose">Purpose (bound into the request fingerprint)</label>
          <input id="live-purpose" name="purpose" placeholder="Verify an endpoint or create a researcher-owned test item" required></div>
        <div class="field full"><label for="live-headers">Request headers (one &ldquo;Name: value&rdquo; per line; values are never saved)</label>
          <textarea id="live-headers" name="headers" placeholder="Content-Type: application/json"></textarea></div>
        <div class="field full"><label for="live-body">Request body (state-changing methods only, max 256 KiB)</label>
          <textarea id="live-body" name="body" placeholder='{{"name":"zetsu-probe"}}'></textarea></div>
        <div class="field"><label for="live-rollback">Recovery plan (required for state-changing methods)</label>
          <input id="live-rollback" name="rollback_plan" placeholder="Delete the created test item after verification"></div>
        <div class="field"><label for="live-approval">Approval ID (after approving the pending request)</label>
          <input id="live-approval" name="approval_id" placeholder="Optional on first submission"></div>
      </div>
      <label class="checkbox-row" style="margin-top:.75rem"><input type="checkbox" name="local_lab" value="yes">
        <span><strong>Local loopback lab mode</strong> &mdash; admit loopback/RFC1918 destinations for local integration only; cloud metadata, link-local and reserved ranges stay refused.</span></label>
      <div class="toolbar"><button type="submit"{' disabled' if not can_submit else ''}>Send live request</button>
      <a class="btn-ghost" href="/governance">Open approval center</a>
      <span class="hint">First state-changing call returns AWAITING_APPROVAL; approve it, then resubmit with the approval ID.</span></div>
    </form>
  </section>
  <section class="panel">
    <h2>Pending approvals</h2>
    {_table(("Approval", "Request", "Policy", "Expires", "Fingerprint", "Decision"), approval_rows, "No pending approvals. State-changing requests appear here for explicit review.")}
    <h2>Method policy</h2>
    <p class="muted">Program policy permits: {', '.join(permitted_methods) if permitted_methods else 'no explicit method limit recorded'}.</p>
    <p class="hint">Effect classification, scope, allowlist, per-request permit and reviewer approvals remain enforced server-side even if a form is altered.</p>
  </section>
</div>
<h2>Recent live operations</h2>
{_table(("Operation", "Method", "Class", "Status", "Policy", "Evidence", "Recorded"), operation_rows, "No execution operations recorded for this Engagement yet.")}"""
        return layout(
            "Live operations",
            body,
            engagement=engagement,
            active="live",
            session_id=session_id,
            notice=notice,
            error=error,
        )

    # -- assessment phases --------------------------------------------------
    def phases(
        self, summary: dict[str, object], *, session_id: str
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        from research_core.assessment_phases import (
            LIVE_SUBCLASSES,
            PHASES,
            latest_engine_run,
            phase_live_subclasses,
            phase_progress,
        )

        progress = (
            phase_progress(self.store, engagement_id)
            if engagement_id
            else {
                "phases": {},
                "total_phases": len(PHASES),
                "mapped_phases": sum(1 for p in PHASES if p.subclasses),
                "live_phases": sum(
                    1 for p in PHASES if phase_live_subclasses(p)
                ),
                "active_phases": 0,
                "active_mapped_phases": 0,
                "total_subclasses": 0,
                "live_subclasses": [],
            }
        )
        last_run = (
            latest_engine_run(self.store, engagement_id)
            if engagement_id
            else None
        )
        run_outcomes = (
            last_run.get("phase_outcomes") if isinstance(last_run, dict) else {}
        )
        if not isinstance(run_outcomes, dict):
            run_outcomes = {}
        phase_cards = []
        for phase in PHASES:
            counts = progress["phases"].get(
                phase.number,
                {"hypotheses": 0, "attempts": 0, "findings": 0, "confirmed": 0},
            )
            run_outcome = run_outcomes.get(phase.number)
            run_badge = (
                f'<br>Last engine run: {_pill(str(run_outcome.get("status", "")))}'
                if isinstance(run_outcome, dict)
                else ""
            )
            mapped = bool(phase.subclasses)
            tags = "".join(
                f'<span class="pill {"live" if sub in LIVE_SUBCLASSES else "mock"}">'
                f"{_ESC(sub)}</span>"
                for sub in phase.subclasses
            ) or '<span class="pill unmapped">no Zetsu subclass yet</span>'
            note = (
                f'<div class="muted">{_ESC(phase.note)}</div>'
                if phase.note
                else ""
            )
            phase_cards.append(
                f'<div class="phase {"mapped" if mapped else "unmapped"}">'
                f'<div class="num">Phase {phase.number:02d}'
                + (
                    f" &middot; {len(phase_live_subclasses(phase))} live"
                    if mapped
                    else ""
                )
                + f"</div><h3>{_ESC(phase.name)}</h3>"
                f'<p class="obj">{_ESC(phase.objective)}</p>'
                f'<div class="tags">{tags}</div>{note}'
                f'<div class="counts">Hypotheses {counts["hypotheses"]} &middot; '
                f'Attempts {counts["attempts"]} &middot; '
                f'Findings {counts["findings"]} '
                f'({counts["confirmed"]} confirmed){run_badge}</div></div>'
            )
        cards = "".join(
            [
                _count_card(progress["total_phases"], "Phases", "the full methodology"),
                _count_card(
                    progress["mapped_phases"],
                    "Mapped phases",
                    "at least one Zetsu subclass",
                    "/coverage",
                ),
                _count_card(
                    progress["live_phases"],
                    "Live phases",
                    "at least one enabled read-only class",
                    "/coverage",
                ),
                _count_card(
                    progress["total_subclasses"],
                    "Mapped subclasses",
                    "each taxonomy subclass appears once",
                ),
                _count_card(
                    progress["active_phases"],
                    "Phases touched here",
                    "hypotheses, attempts or findings",
                ),
            ]
        )
        live_count = len(progress.get("live_subclasses") or [])
        run_html = ""
        if isinstance(last_run, dict):
            run_status = str(last_run.get("status") or "")
            run_reason = str(last_run.get("reason") or "")
            run_parts = []
            for label, key in (
                ("selected", "selected"),
                ("executed", "executed"),
                ("findings", "findings"),
                ("reports", "reports"),
            ):
                value = last_run.get(key)
                if value is not None:
                    run_parts.append(f"{label} {_ESC(str(value))}")
            if not run_parts:
                run_parts.append("counts not recorded")
            run_parts.append(_ESC(str(last_run.get("occurred_at") or "")))
            if run_reason:
                run_parts.append(_ESC(run_reason))
            run_html = (
                '<h2>Last engine run</h2>'
                f'<p class="muted">{_pill(run_status)} '
                + " &middot; ".join(run_parts)
                + "</p>"
            )
        body = f"""<h1>Assessment phases</h1>
<p class="muted">An assessment-phase overlay mapped to Zetsu's own taxonomy. It
does not replace Zetsu's original methodology: the sourced WSTG playbook library
and the methodology research service remain authoritative for how a class is
tested (see the Governance page for playbooks). This view only schedules and
counts the phases themselves. A phase with no Zetsu subclass is shown as
unmapped rather than filled with a neighbouring class. Green tags are enabled
live read-only classes; grey tags are implemented only through the deterministic
mock path.</p>
<div class="cards">{cards}</div>
{run_html}
<p class="muted">Assessment phase progress: {_ESC(str(progress["active_mapped_phases"]))} of
{_ESC(str(progress["mapped_phases"]))} mapped phases have persisted work in
this Engagement ({_ESC(str(progress["total_phases"]))} phases in total; the nine
unmapped phases have no Zetsu subclass yet). {live_count} live read-only
subclasses are enabled across {_ESC(str(progress["live_phases"]))} phases.</p>
{_progress_bar(int(progress["active_mapped_phases"]), int(progress["mapped_phases"]))}
<p class="muted">Risk bands on findings are a deterministic triage rubric, not a
CVSS score. <a href="/coverage">Coverage registry</a> &middot;
<a href="/findings">Findings</a></p>
<h2>Phases</h2>
<div class="phase-grid">{"".join(phase_cards)}</div>"""
        return layout(
            "Assessment phases",
            body,
            engagement=engagement,
            active="phases",
            session_id=session_id,
        )

    # -- settings -----------------------------------------------------------
    def settings(
        self, summary: dict[str, object], *, session_id: str
    ) -> str:
        engagement = self._nav_context(summary)
        from research_core import live_transport

        provider = summary.get("provider_readiness") or {}
        boundary = summary.get("mock_exit_boundary") or {}
        kill_switch = summary.get("kill_switch") or {}
        scheduler = summary.get("scheduler") or {}
        notifications = summary.get("notifications") or {}
        live_flag = bool(getattr(live_transport, "LIVE_TRANSPORT_ENABLED", True))
        provider_html = _kv_table(provider, empty="Provider readiness is unavailable.")
        boundary_html = _kv_table(
            {
                "live_transport_enabled": live_flag,
                **(boundary if isinstance(boundary, dict) else {}),
            },
            empty="No boundary report is available.",
        )
        kill_html = _kv_table(
            kill_switch if isinstance(kill_switch, dict) else {},
            empty="Kill-switch state is unavailable.",
        )
        scheduler_html = _kv_table(
            scheduler if isinstance(scheduler, dict) else {},
            empty="Scheduler status is unavailable.",
        )
        notification_html = _kv_table(
            notifications if isinstance(notifications, dict) else {},
            empty="No notification adapter is configured.",
        )
        adapter_rows = []
        for item in summary.get("adapter_health") or []:
            if not isinstance(item, dict):
                continue
            adapter_rows.append(
                f"<tr><td>{_ESC(str(item.get('name', item.get('adapter', ''))))}</td>"
                f"<td>{_ESC(str(item.get('state', item.get('status', ''))))}</td>"
                f"<td>{_ESC(str(item.get('note', item.get('reason', ''))))}</td></tr>"
            )
        adapter_html = _table(
            ("Adapter", "State", "Note"),
            adapter_rows,
            "No adapters registered.",
        )
        body = f"""<h1>Settings</h1>
<p class="muted">Effective runtime configuration, read-only. This console does
not edit provider keys or execution policy; those are local configuration
decisions with their own review. Live execution is controlled by
<code>LIVE_TRANSPORT_ENABLED</code> in source and the engagement activation
review.</p>
<h2>Runtime boundary</h2>{boundary_html}
<h2>Provider</h2>{provider_html}
<h2>Kill switch</h2>{kill_html}
<h2>Scheduler</h2>{scheduler_html}
<h2>Notifications</h2>{notification_html}
<h2>Adapters</h2>{adapter_html}"""
        return layout(
            "Settings",
            body,
            engagement=engagement,
            active="settings",
            session_id=session_id,
        )

    # -- host session ------------------------------------------------------
    def _host_session_panel(
        self,
        summary: dict[str, object],
        engagement: dict[str, object] | None,
    ) -> str:
        """Which host session is running this engagement, and is it still alive.

        This answers the question a researcher actually asks -- "is the thing I am
        watching still the thing that is running?" -- without making them read logs.
        It is rendered from Zetsu's own binding table and the host's confirmation of
        those session ids; nothing here is inferred from a conversation.

        Three states, deliberately distinct:

          * confirmed   the host knows the session and it is bound to this engagement
          * stale       the host no longer knows it, so it ended
          * unconfirmed the host is unreachable, so we do not know

        Collapsing "unreachable" into "ended" would be a guess, and the researcher
        would act on it.
        """
        activity = (summary.get("host_activity") or {}) if summary else {}
        if not activity:
            return (
                '<div class="hostpanel">'
                "<h2>Running session</h2>"
                '<p class="muted">No host session is bound to this Engagement. '
                "Zetsu is running headless or under a host that did not identify "
                "itself, so there is nothing to follow here.</p></div>"
            )
        bindings = activity.get("bindings") or []
        if not bindings:
            state_note = (
                "the host is not reachable, so no session can be shown"
                if activity.get("host_reachable") is False
                else "no session is bound to this Engagement"
            )
            return (
                '<div class="hostpanel"><h2>Running session</h2>'
                f'<p class="muted">{_ESC(state_note)}.</p></div>'
            )
        rows = []
        for item in bindings:
            identity = item.get("identity") or {}
            state = str(item.get("state", ""))
            label, tone = {
                "CONFIRMED": ("running", "LIVE"),
                "STALE": ("ended", "STALE"),
                "UNCONFIRMED": ("unverified", "UNKNOWN"),
            }.get(state, (state.lower(), "UNKNOWN"))
            session_id = str(item.get("session_id", ""))
            rows.append(
                f"<tr><td><code>{_ESC(session_id)}</code></td>"
                f"<td>{_ESC(str(identity.get('title', '')))}</td>"
                f"<td>{_ESC(str(identity.get('agent', '')))}</td>"
                f"<td>{_ESC(str(identity.get('directory', '') or item.get('directory', '')))}</td>"
                f"<td>{_pill(tone)} {_ESC(label)}</td>"
                f"<td>{_ESC(str(item.get('note', '')))}</td></tr>"
            )
        work = activity.get("active_work") or []
        work_html = ""
        if work:
            # Bounded, and collapsed. This table grows with every subagent a session
            # ever started, and it was pushing the research state -- the actual product
            # of this page -- below the fold. Ten shown, the rest counted.
            shown = work[:10]
            work_rows = "".join(
                f"<tr><td>{_ESC(str(item.get('agent', '')))}</td>"
                f"<td>{_ESC(str(item.get('title', '')))}</td>"
                f"<td><code>{_ESC(str(item.get('session_id', ''))[:16])}</code></td></tr>"
                for item in shown
            )
            remainder = len(work) - len(shown)
            more = (
                f'<p class="muted">{remainder} more subagent '
                f'{"session" if remainder == 1 else "sessions"} in this host session.</p>'
                if remainder > 0
                else ""
            )
            work_html = (
                "<details><summary>Parallel work in this session "
                f"({len(work)})</summary>"
                + _table(("Agent", "Task", "Session"), [work_rows], "")
                + more
                + "</details>"
            )
        directory = str(activity.get("working_directory", ""))
        directory_html = (
            f'<p class="muted">Working directory: <code>{_ESC(directory)}</code></p>'
            if directory
            else ""
        )
        return f"""<div class="hostpanel">
<h2>Running session</h2>
{directory_html}
{_table(("Session", "Title", "Agent", "Directory", "State", "Note"), rows, "")}
{work_html}
</div>"""

    # -- 3D investigation scene ---------------------------------------------
    def _investigation_scene(self, graph: dict[str, object]) -> str:
        """The 3D investigation wall, with the layered board as its accessible equivalent.

        The canvas is `aria-hidden` and the layered board below carries the semantics: a
        picture of a graph is not the graph, and a screen reader cannot orbit a camera.
        Both are the same projection of the same records.
        """
        from research_core.investigation_board import BOARD_SCRIPT, BOARD_STYLE

        counts = graph.get("counts") or {}
        by_kind = counts.get("by_kind") or {}
        order = (
            "asset", "application", "feature", "investigation", "hypothesis",
            "test_plan", "attempt", "evidence", "finding", "report", "lead", "objection",
        )
        kinds = [kind for kind in order if by_kind.get(kind)]
        chips = "".join(
            f'<button type="button" class="chip" data-kind-chip="{_ESC(kind)}" '
            f'aria-pressed="true">{_ESC(kind.replace("_", " "))}'
            f'<span class="n">{_ESC(str(by_kind.get(kind)))}</span></button>'
            for kind in kinds
        )
        return f"""<style>{BOARD_STYLE}</style>
<div class="iw" id="investigation-wall" data-ready="false">
<canvas aria-hidden="true" tabindex="0"
  aria-label="Investigation wall. Arrow keys orbit, plus and minus zoom, R replays, space pauses, Escape clears the selection."></canvas>
<div class="bar">
  <span class="brand">Investigation wall</span>
  <span class="mode" data-mode="live">LIVE</span>
  <button type="button" class="btn primary" data-replay>Rerun investigation</button>
  <button type="button" class="btn" data-play aria-pressed="false">Play</button>
  <button type="button" class="btn" data-speed>1&times;</button>
  <button type="button" class="btn" data-live>Back to live</button>
  <button type="button" class="btn" data-workview>Work view</button>
  <span class="spacer"></span>
  <input type="search" data-search placeholder="Find a record&hellip;"
    aria-label="Find a record on the wall">
  <button type="button" class="btn" data-reset>Whole board</button>
</div>
<div class="chips">{chips}</div>
<aside class="panel" role="region" aria-label="Selected record"></aside>
<div class="dock">
  <span class="read" data-readout></span>
  <input type="range" class="scrub" data-scrub min="0" max="100" value="100"
    aria-label="Replay position">
  <span class="muted">Drag to orbit &middot; shift-drag to pan &middot; scroll to zoom
    &middot; select a card to trace its strings</span>
</div>
</div>
{BOARD_SCRIPT}"""

    # -- engagements --------------------------------------------------------
    def engagements(
        self,
        *,
        csrf: str,
        session_id: str,
        engagement: dict[str, object] | None,
        rows: list[dict[str, object]],
        current_id: str,
        can_switch: bool,
        notice: str = "",
        error: str = "",
    ) -> str:
        hidden = f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
        table_rows = []
        for item in rows:
            scope = "; ".join(
                f"{rule['origin']}{rule['path_prefix']}"
                + (" (excluded)" if rule.get("excluded") else "")
                for rule in item.get("scope_rules", [])
            ) or "no scope"
            current = item["engagement_id"] == current_id
            actions = []
            if current:
                actions.append('<span class="muted">current</span>')
            elif can_switch:
                actions.append(
                    f'<form method="post" action="/action">{hidden}'
                    '<input type="hidden" name="action" value="switch-engagement">'
                    f'<input type="hidden" name="engagement_id" '
                    f'value="{_ESC(str(item["engagement_id"]))}">'
                    "<button class=\"secondary\">Open</button></form>"
                )
            if item["state"] == "DRAFT":
                actions.append(
                    f'<form method="post" action="/action" class="inline-form">'
                    f'{hidden}<input type="hidden" name="action" '
                    'value="activate-engagement">'
                    f'<input type="hidden" name="engagement_id" '
                    f'value="{_ESC(str(item["engagement_id"]))}">'
                    '<input name="confirmation" size="10" '
                    'placeholder="type ACTIVATE"><button>Activate</button></form>'
                )
            table_rows.append(
                f"<tr><td>{_ESC(str(item['name']))}"
                + (' <strong>(current)</strong>' if current else "")
                + f"</td><td>{_pill(str(item['state']))}</td>"
                f"<td>v{_ESC(str(item['policy_version']))}</td>"
                f"<td>{_ESC(scope)}</td>"
                f"<td>{_ESC(str(item.get('created_at', '')))}</td>"
                f"<td>{''.join(actions)}</td></tr>"
            )
        table = _table(
            (
                "Engagement",
                "State",
                "Policy",
                "Scope",
                "Created",
                "Action",
            ),
            table_rows,
            "No Engagements are visible to this identity.",
        )
        program = self.store.get_program_for_engagement(current_id) if current_id else None
        if program is None:
            program_html = f"""<p class="muted">This Engagement has no Program or
Rules of Engagement. Recon can still run, but program-specific requirements are
not enforced.</p>
<form method="post" action="/action">{hidden}
<input type="hidden" name="action" value="onboard-program">
<div class="toolbar"><label>Program name <input name="program_name" size="30" required></label>
<label>Platform <input name="platform" value="local-fixture" size="14" required></label>
<label>Source reference <input name="source_reference" size="24" required></label></div>
<label>Rules of Engagement (JSON object)<br>
<textarea name="roe" rows="3" cols="70">{{}}</textarea></label>
<div class="toolbar"><label><input type="checkbox" name="approve_program" value="yes">
Approve now (approver identity required)</label>
<button>Onboard Program</button></div></form>"""
        else:
            program_html = (
                f"<p>Program <strong>{_ESC(str(program.get('name', '')))}</strong> on "
                f"{_ESC(str(program.get('platform', '')))} — state "
                f"{_pill(str(program.get('state', '')))}. Provenance: "
                f"{_ESC(str(program.get('source_reference', '')))}.</p>"
            )
            if program.get("state") == "REVIEW":
                program_html += (
                    f'<form method="post" action="/action" class="inline-form">'
                    f'{hidden}<input type="hidden" name="action" '
                    'value="approve-program">'
                    f'<input type="hidden" name="program_id" '
                    f'value="{_ESC(str(program["program_id"]))}">'
                    "<button>Approve Program</button></form>"
                )
        body = f"""<h1>Engagements</h1>
<p class="muted">Strict target focus allows one active Engagement at a time.
Scope rules are exact origins; exclusions, wildcards, and CIDR rules are created
through the reviewed CLI/API path, not this form.</p>
<h2>Inventory</h2>{table}
<h2>Program and Rules of Engagement</h2>{program_html}
<h2>Create an Engagement</h2>
<form method="post" action="/action">
{hidden}<input type="hidden" name="action" value="create-engagement">
<div class="toolbar"><label>Name
<input name="name" size="40" required></label></div>
<label>Scope origins (one exact origin per line, e.g.
<code>https://app.example.test</code>)<br>
<textarea name="scope" rows="4" cols="70" required></textarea></label>
<div class="toolbar"><label><input type="checkbox" name="activate" value="yes">
Create as active</label>
<label>Confirmation <input name="confirmation" size="12"
placeholder="type ACTIVATE"></label>
<button>Create Engagement</button></div>
</form>
<p class="muted">Creating as active requires typing ACTIVATE. Activation sets the
policy snapshot from this scope and keeps the single-active-Engagement rule.</p>"""
        return layout(
            "Engagements",
            body,
            engagement=engagement,
            active="engagements",
            session_id=session_id,
            notice=notice,
            error=error,
        )

    # -- investigations -----------------------------------------------------
    # -- case board ---------------------------------------------------------
    def investigation_map(
        self,
        summary: dict[str, object],
        *,
        session_id: str,
        expand: str = "",
        focus: str = "",
        notice: str = "",
        error: str = "",
    ) -> str:
        """The investigator's case board: the real research graph, laid out.

        This is a *view* of persisted records, not a separate model. If a node is not
        on the board it is because no record backs it; if an edge is missing it is
        because the graph did not report one.
        """
        from research_core.case_board import BOARD_STYLE, CaseBoard
        from research_core.investigation_graph import InvestigationGraph

        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        collapse = 10_000 if expand == "all" else 9
        board = CaseBoard(collapse=collapse)
        try:
            graph = InvestigationGraph(self.store).build(engagement_id)
            board_html = board.render(graph, expanded=expand, focus=focus)
        except KeyError as exc:
            board_html = (
                f'<div class="empty">{_ESC(str(exc))}</div>'
            )
            graph = {"counts": {}, "nodes": [], "edges": []}

        counts = graph.get("counts") or {}
        thread_html = self._thread_panel(engagement_id, focus, graph)
        scene_html = self._investigation_scene(graph)
        body = f"""<h1>Investigation case board</h1>
<p class="muted">Engagement <strong>{_ESC(str((engagement or {}).get('name', '')))}</strong>
&middot; {_ESC(str(counts.get('nodes', 0)))} records,
{_ESC(str(counts.get('edges', 0)))} relationships. Every node is a persisted record and
every edge is a foreign key or a recorded relationship; nothing here is inferred.</p>
{thread_html}
{scene_html}
<p class="muted">Selecting a record follows its thread. The 3D scene is drawn from
<code>/api/graph</code> and updates as the runtime records events; the layered board is
the same graph and stays readable without script.</p>
<div id="board2d-fallback">{board_html}</div>"""
        # The board carries its own styles; they are emitted inside the page body so the
        # shared stylesheet stays the single base and the map's geometry rules do not
        # leak into pages that have no graph.
        body = f"<style>{BOARD_STYLE}</style>" + body
        return layout(
            "Case board",
            body,
            engagement=engagement,
            active="map",
            session_id=session_id,
            notice=notice,
            error=error,
        )

    def _thread_panel(
        self, engagement_id: str, focus: str, graph: dict[str, object]
    ) -> str:
        """One selected record's thread, and the shape of its path.

        This is the "why does this exist" view: from a finding back to its evidence, or
        from a discovery forward to everything it produced.
        """
        if not focus:
            return (
                '<div class="empty">Select any record on the board to follow its '
                "thread, or use the table below to find one.</div>"
            )
        from research_core.investigation_graph import InvestigationGraph

        try:
            thread = InvestigationGraph(self.store).thread(engagement_id, focus)
        except KeyError:
            return '<div class="banner">That record is not part of this Engagement.</div>'
        root = thread["root"]
        path_rows = "".join(
            f"<tr><td>{index + 1}</td><td>{_ESC(str(node.get('kind') or ''))}</td>"
            f"<td>{_ESC(_short_text(node.get('label'), 60))}</td>"
            f"<td>{_ESC(str(node.get('state') or ''))}</td></tr>"
            for index, node in enumerate(thread["nodes"][:24])
        )
        return f"""<h2>Thread: {_ESC(str(root.get('kind') or ''))} — {_ESC(_short_text(root.get('label'), 70))}</h2>
<p class="muted">{_ESC(str(thread['reachable']))} reachable record(s), ordered outward from
this one. Each step is a real relationship.</p>
{_table(("Step", "Kind", "Record", "State"), [path_rows], "No connected records.")}"""

    def investigations(
        self,
        summary: dict[str, object],
        *,
        session_id: str,
    ) -> str:
        engagement = self._nav_context(summary)
        rows = "".join(
            f"<tr><td><a href=\"/investigation?investigation_id="
            f"{_ESC(str(item['investigation_id']))}\">"
            f"{_ESC(str(item.get('feature_name') or item.get('feature_id')))}</a></td>"
            f"<td>{_ESC(str(item.get('state', '')))}</td>"
            f"<td>{_ESC(str(item.get('review_outcome') or 'not reviewed'))}</td>"
            f"<td>{_ESC(str(item.get('hypothesis_count', 0)))}</td>"
            f"<td>{_ESC(str(item.get('open_proposals', 0)))}</td>"
            f"<td>"
            f"{len(item.get('review_history') or [])} review(s)"
            f" &middot; <a href=\"/learning?investigation_id="
            f"{_ESC(str(item['investigation_id']))}\">learning</a></td></tr>"
            for item in summary.get("investigation_details") or []
        )
        table = _table(
            (
                "Feature",
                "State",
                "Review outcome",
                "Hypotheses",
                "Open proposals",
                "History",
            ),
            [rows],
            "No Feature Investigations yet. Run Recon, then start an investigation.",
        )
        body = f"""<h1>Investigations</h1>
<p class="muted">Each investigation binds one Feature to its model, hypotheses,
tests, and review checkpoint. The review outcome is separate from the
operational state.</p>
{table}"""
        return layout(
            "Investigations",
            body,
            engagement=engagement,
            active="investigations",
            session_id=session_id,
        )

    # -- features -----------------------------------------------------------
    def features(
        self, summary: dict[str, object], *, session_id: str
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        features = self.store.list_features(engagement_id) if engagement_id else []
        investigations = {
            str(item["feature_id"]): item
            for item in self.store.list_feature_investigations(engagement_id)
        }
        hypotheses = self.store.list_hypotheses(engagement_id)
        rows = []
        for feature in features:
            feature_id = str(feature["feature_id"])
            investigation = investigations.get(feature_id)
            hypothesis_count = sum(
                1
                for item in hypotheses
                if str(item["feature_id"]) == feature_id
            )
            rows.append(
                f"<tr><td><a href=\"/feature?feature_id={_ESC(feature_id)}\">"
                f"{_ESC(str(feature['name']))}</a></td>"
                f"<td>{_ESC(str(feature.get('description', '')))}</td>"
                f"<td>{_ESC(investigation['state'] if investigation else 'not started')}</td>"
                f"<td>{hypothesis_count}</td>"
                f"<td>{_ESC(str(feature.get('created_at', '')))}</td></tr>"
            )
        table = _table(
            ("Feature", "Description", "Investigation", "Hypotheses", "Recorded"),
            rows,
            "No features discovered. Run Recon for this Engagement first.",
        )
        body = f"""<h1>Features</h1>
<p class="muted">Features are the application map produced by Recon. Each one
carries the Evidence record that describes its endpoints and assumptions.</p>
{table}"""
        return layout(
            "Features",
            body,
            engagement=engagement,
            active="features",
            session_id=session_id,
        )

    def feature(
        self,
        summary: dict[str, object],
        *,
        feature_id: str,
        session_id: str,
        csrf: str,
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        feature = self.store.get_feature(feature_id)
        if feature is None or str(feature["engagement_id"]) != engagement_id:
            raise KeyError("Feature is not in this Engagement")
        application = next(
            (
                item
                for item in self.store.list_applications(engagement_id)
                if str(item["application_id"]) == str(feature["application_id"])
            ),
            None,
        )
        evidence = self.store.get_evidence(str(feature["evidence_id"]))
        payload: dict[str, object] = {}
        endpoints: list[dict[str, object]] = []
        assumptions: list[str] = []
        if evidence is not None:
            try:
                record = json.loads(
                    self.system["evidence"].read_verified(str(evidence["evidence_id"]))
                )
                payload = record if isinstance(record, dict) else {}
                endpoints = [
                    item
                    for item in payload.get("endpoints", [])
                    if isinstance(item, dict)
                ]
                assumptions = [
                    str(item) for item in payload.get("security_assumptions", [])
                ]
            except Exception as exc:
                payload = {"error": type(exc).__name__}
        investigation = self.store.get_feature_investigation_by_feature(feature_id)
        hypotheses = [
            item
            for item in self.store.list_hypotheses(engagement_id)
            if str(item["feature_id"]) == feature_id
        ]
        endpoint_rows = "".join(
            f"<tr><td><code>{_ESC(str(item.get('path_template', '')))}</code></td>"
            f"<td>{_ESC(', '.join(str(m) for m in item.get('methods', [])))}</td>"
            f"<td>{_ESC(str(item.get('function_class', '')))}</td>"
            f"<td>{_ESC(str(item.get('security_notes', '')))}</td></tr>"
            for item in endpoints
        )
        assumptions_html = (
            "<ul>"
            + "".join(f"<li>{_ESC(item)}</li>" for item in assumptions)
            + "</ul>"
            if assumptions
            else '<p class="muted">No security assumptions recorded.</p>'
        )
        hypothesis_rows = "".join(
            f"<tr><td><a href=\"/hypothesis?hypothesis_id={_ESC(str(item['hypothesis_id']))}\">"
            f"{_ESC(str(item['title']))}</a></td>"
            f"<td>{_ESC(str(item['lifecycle']))}</td>"
            f"<td>{_ESC(str(item['conclusion']))}</td>"
            f"<td>{_ESC(str(item['confidence']))}</td></tr>"
            for item in hypotheses
        )
        action_html = ""
        if investigation is None:
            # No button here: starting an investigation is an Orchestrator
            # campaign action, and a "refresh" control that only redirected would
            # be a decorative control.
            action_html = (
                '<p class="muted">No investigation has been started for this feature. '
                "The Orchestrator starts investigations during a campaign round. "
                '<a href="/operations">Prepare the Recon handoff and run a bounded '
                "round</a>.</p>"
            )
        else:
            action_html = (
                f'<a href="/investigation?investigation_id='
                f'{_ESC(str(investigation["investigation_id"]))}">'
                "Open investigation</a>"
            )
        body = f"""<h1>{_ESC(str(feature['name']))}</h1>
<p class="muted">Application: {_ESC(str((application or {}).get('name', '')))}.</p>
<p>{_ESC(str(feature.get('description', '')))}</p>
<h2>Endpoints</h2>
{_table(("Path", "Methods", "Function class", "Notes"), [endpoint_rows],
        "No endpoints recorded in this Feature Evidence.")}
<h2>Security assumptions</h2>{assumptions_html}
<h2>Evidence</h2>
{_table(("Evidence", "Type", "SHA-256", "Bytes"), [
    f"<tr><td><a href=\"/evidence?evidence_id={_ESC(str(feature['evidence_id']))}\">"
    f"{_ESC(str(feature['evidence_id'])[:8])}</a></td>"
    f"<td>{_ESC(str((evidence or {}).get('evidence_type', '')))}</td>"
    f"<td><code>{_ESC(str((evidence or {}).get('sha256', ''))[:16])}</code></td>"
    f"<td>{_ESC(str((evidence or {}).get('byte_length', '')))}</td></tr>"
], "No Evidence linked.")}
<h2>Hypotheses</h2>
{_table(("Title", "Lifecycle", "Conclusion", "Confidence"), [hypothesis_rows],
        "No hypotheses for this feature yet.")}
<h2>Investigation</h2><p>{action_html}</p>"""
        return layout(
            "Feature",
            body,
            engagement=engagement,
            active="features",
            session_id=session_id,
        )

    # -- hypotheses ---------------------------------------------------------
    def hypotheses(
        self, summary: dict[str, object], *, session_id: str
    ) -> str:
        engagement = self._nav_context(summary)
        rows = "".join(
            f"<tr><td><a href=\"/hypothesis?hypothesis_id={_ESC(str(item['hypothesis_id']))}\">"
            f"{_ESC(str(item['title']))}</a></td>"
            f"<td>{_ESC(str(item['claim'])[:140])}</td>"
            f"<td>{_ESC(str(item['mode']))}</td>"
            f"<td>{_ESC(str(item['confidence']))}</td>"
            f"<td>{_ESC(str(item['lifecycle']))}</td>"
            f"<td>{_ESC(str(item['conclusion']))}</td></tr>"
            for item in summary.get("hypothesis_details") or []
        )
        proposal_rows = "".join(
            f"<tr><td>{_ESC(str(item['action_type']))}</td>"
            f"<td>{_ESC(str(item.get('status', 'PROPOSED')))}</td>"
            f"<td>{_ESC(str(item.get('rationale', '')))}</td></tr>"
            for item in summary.get("adaptive_actions") or []
        )
        lineage_rows = "".join(
            f"<tr><td>{_ESC(str(item['source'])[:8])}</td>"
            f"<td>{_ESC(str(item['target'])[:8])}</td>"
            f"<td>{_ESC(str(item['relationship']))}</td>"
            f"<td>{_ESC(str(item['rationale']))}</td></tr>"
            for item in summary.get("hypothesis_lineage") or []
        )
        body = f"""<h1>Hypotheses</h1>
<p class="muted">A hypothesis is a testable claim with a lifecycle state and a
conclusion. The two are never the same field.</p>
{_table(("Title", "Claim", "Mode", "Confidence", "Lifecycle", "Conclusion"),
        [rows], "No hypotheses yet.")}
<h2>Proposals</h2>
{_table(("Type", "Status", "Rationale"), [proposal_rows],
        "No split/merge/revise proposals are open.")}
<h2>Lineage</h2>
{_table(("Source", "Target", "Relationship", "Rationale"), [lineage_rows],
        "No derived hypotheses.")}"""
        return layout(
            "Hypotheses",
            body,
            engagement=engagement,
            active="hypotheses",
            session_id=session_id,
        )

    # -- findings -----------------------------------------------------------
    def findings(
        self,
        summary: dict[str, object],
        *,
        session_id: str,
        risk: str = "",
        vulnerability_class: str = "",
    ) -> str:
        engagement = self._nav_context(summary)
        from research_core.risk import RISK_BANDS, risk_band_for_family

        risk_filter = str(risk or "").strip().upper()
        if risk_filter not in RISK_BANDS:
            risk_filter = ""
        class_filter = str(vulnerability_class or "").strip()
        all_findings = [
            item
            for item in summary.get("finding_details") or []
            if isinstance(item, dict)
        ]
        classes = sorted(
            {
                str(item.get("vulnerability_class") or "")
                for item in all_findings
                if item.get("vulnerability_class")
            }
        )
        reports_by_finding: dict[str, list[dict[str, object]]] = {}
        for report in summary.get("report_details") or []:
            reports_by_finding.setdefault(
                str(report.get("finding_id", "")), []
            ).append(report)
        rows = []
        shown = 0
        for item in all_findings:
            band = str(item.get("risk") or "").upper() or risk_band_for_family(
                str(item.get("vulnerability_class") or "")
            )
            if risk_filter and band != risk_filter:
                continue
            if class_filter and str(item.get("vulnerability_class")) != class_filter:
                continue
            shown += 1
            finding_id = str(item["finding_id"])
            linked = reports_by_finding.get(finding_id, [])
            report_cell = (
                "<br>".join(
                    f'<a href="/report?report_id={_ESC(str(r["report_id"]))}">'
                    f"{_ESC(str(r['lifecycle']))}</a>"
                    for r in linked
                )
                or '<span class="muted">no report</span>'
            )
            subclass = str(item.get("subclass_id") or "")
            rows.append(
                f"<tr><td><a href=\"/finding?finding_id={_ESC(finding_id)}\">"
                f"{_ESC(str(item['title']))}</a></td>"
                f"<td>{_ESC(subclass or str(item['vulnerability_class']))}</td>"
                f"<td>{_risk_pill(band)}</td>"
                f"<td>{_ESC(str(item['qualification']))}</td>"
                f"<td>{report_cell}</td></tr>"
            )
        risk_options = '<option value="">All bands</option>' + "".join(
            f'<option value="{band}"'
            + (' selected' if band == risk_filter else "")
            + f">{band.title()}</option>"
            for band in RISK_BANDS
        )
        class_options = '<option value="">All classes</option>' + "".join(
            f'<option value="{_ESC(name)}"'
            + (' selected' if name == class_filter else "")
            + f">{_ESC(name)}</option>"
            for name in classes
        )
        filters = (
            '<form method="get" action="/findings" class="filterbar no-print">'
            '<label for="risk">Risk</label>'
            f'<select id="risk" name="risk">{risk_options}</select>'
            '<label for="class">Class</label>'
            f'<select id="class" name="class">{class_options}</select>'
            "<button>Filter</button>"
            + (
                '<a class="btn-ghost" href="/findings">Reset</a>'
                if (risk_filter or class_filter)
                else ""
            )
            + "</form>"
        )
        summary_line = (
            f'<p class="muted">Showing {shown} of {len(all_findings)} finding(s).</p>'
            if (risk_filter or class_filter)
            else ""
        )
        empty = (
            "No findings match this filter."
            if (risk_filter or class_filter)
            else "No findings yet."
        )
        body = f"""<h1>Findings</h1>
<p class="muted">A finding is a claim that passed deterministic verification. It
is still not a submitted report; report readiness is shown on each finding. The
risk column is a deterministic triage band, not a CVSS score.</p>
{filters}{summary_line}
{_table(("Finding", "Class", "Risk", "Qualification", "Report"), rows, empty)}"""
        return layout(
            "Findings",
            body,
            engagement=engagement,
            active="findings",
            session_id=session_id,
        )

    def finding(
        self,
        summary: dict[str, object],
        *,
        finding_id: str,
        session_id: str,
        csrf: str = "",
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        finding = self.store.get_finding(finding_id)
        if finding is None or str(finding["engagement_id"]) != engagement_id:
            raise KeyError("Finding is not in this Engagement")
        hypothesis = (
            self.store.get_hypothesis(str(finding["hypothesis_id"]))
            if finding.get("hypothesis_id")
            else None
        )
        reports = [
            item
            for item in self.store.list_reports(engagement_id)
            if str(item.get("finding_id", "")) == finding_id
        ]
        verifications = self.store.list_verifications(finding_id)
        objections = self.store.list_critic_reviews(finding_id)
        leads = [
            item
            for item in self.store.list_leads(engagement_id)
            if str(item.get("finding_id") or "") == finding_id
        ]
        readiness = None
        try:
            readiness = self.system["reporting"].readiness(finding_id)
            # The panel is part of readiness and is derived from stored state, so
            # the page records it when absent. Showing "not ready" merely because
            # nobody had run the review yet would display a stale verdict rather
            # than the finding's actual state.
            if readiness and not any(
                readiness["checks"][f"panel_{role}"]
                for role in ("reproduce", "novelty", "criterion", "impact")
            ):
                from research_core.review_panel import ReviewPanel

                ReviewPanel(self.store).record(finding_id)
                readiness = self.system["reporting"].readiness(finding_id)
        except Exception:
            readiness = None

        verification_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('outcome', '')))}</td>"
            f"<td>{_ESC(str(item.get('verifier_kind', '')))}</td>"
            f"<td>{_ESC(str(item.get('guarantee', '')))}</td>"
            f"<td>{_ESC(str(item.get('rationale', ''))[:180])}</td>"
            f"<td>{_ESC(self._evidence_ids(item))}</td>"
            f"<td>{_ESC(str(item.get('created_at', '')))}</td></tr>"
            for item in verifications
        )
        objection_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('outcome', '')))}</td>"
            f"<td>{_ESC(str(item.get('objection', '')))}</td>"
            f"<td>{_ESC(str(item.get('created_at', '')))}</td></tr>"
            for item in objections
        )
        report_rows = "".join(
            f"<tr><td><a href=\"/report?report_id={_ESC(str(item['report_id']))}\">"
            f"{_ESC(str(item['title']))}</a></td>"
            f"<td>{_ESC(str(item['lifecycle']))}</td>"
            f"<td>{_ESC(str(item.get('profile', 'default')))}</td></tr>"
            for item in reports
        )
        lead_rows = "".join(
            f"<tr><td>{_ESC(str(item['title']))}</td>"
            f"<td>{_ESC(str(item['lead_lifecycle']))}</td>"
            f"<td>{_ESC(str(item.get('updated_at', '')))}</td></tr>"
            for item in leads
        )
        checks = (readiness or {}).get("checks") or {}
        check_rows = "".join(
            f"<tr><td>{_ESC(str(name))}</td>"
            f"<td class=\"{'ok' if value else 'bad'}\">{_ESC(str(value))}</td></tr>"
            for name, value in checks.items()
        )
        hypothesis_html = (
            f'<a href="/hypothesis?hypothesis_id={_ESC(str(hypothesis["hypothesis_id"]))}">'
            f"{_ESC(str(hypothesis['title']))}</a>"
            if hypothesis
            else '<span class="muted">no linked hypothesis</span>'
        )
        draft_action = ""
        if not reports and readiness and readiness.get("ready"):
            draft_action = (
                f'<form method="post" action="/action" class="inline-form">'
                f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
                '<input type="hidden" name="action" value="draft-report">'
                f'<input type="hidden" name="finding_id" value="{_ESC(finding_id)}">'
                '<select name="profile"><option>default</option>'
                "<option>concise</option><option>detailed</option></select>"
                "<button>Draft report</button></form>"
            )
        elif not reports:
            draft_action = (
                '<p class="muted">A report cannot be drafted until every readiness '
                "check passes.</p>"
            )
        from research_core.risk import finding_subclass, risk_band_for_finding

        risk_band = risk_band_for_finding(finding, hypothesis)
        subclass_id = finding_subclass(finding, hypothesis)
        triage = self.store.get_finding_triage(finding_id)
        if triage is not None:
            cvss_score = f"{float(triage['cvss_base_score']):.1f}"
            cvss_line = (
                f"CVSS {_ESC(str(triage['cvss_version']))} "
                f"{_ESC(cvss_score)} "
                f"({_ESC(str(triage['cvss_severity']))}) &middot; "
                f"vector <code>{_ESC(str(triage['cvss_vector']))}</code> &middot; "
                f"assessed by {_ESC(str(triage['assessed_by']))}"
            )
        else:
            cvss_line = (
                "CVSS not assigned (risk band only; assign a validated vector "
                "before submission)"
            )
        body = f"""<h1>{_ESC(str(finding['title']))}</h1>
<p class="muted">Class {_ESC(str(finding['vulnerability_class']))}
{f"&middot; subclass {_ESC(subclass_id)}" if subclass_id else ""}
&middot; risk {_risk_pill(risk_band)}
&middot; qualification {_ESC(str(finding['qualification']))} &middot;
recorded {_ESC(str(finding.get('created_at', '')))}</p>
<p class="muted">Risk is a deterministic triage band, not a CVSS score. {cvss_line}.
Validation evidence: {len(verifications)} verification record(s),
{len(objections)} critic review(s), {sum(1 for v in checks.values() if v)} of
{len(checks)} readiness checks passing.</p>
<h2>Impact</h2><p>{_ESC(str(finding.get('impact', '')))}</p>
<h2>Hypothesis</h2><p>{hypothesis_html}</p>
<h2>Verification</h2>
{_table(("Outcome", "Verifier", "Guarantee", "Rationale", "Evidence", "When"),
        [verification_rows], "No independent verification records.")}
<h2>Critic review</h2>
{_table(("Outcome", "Objection", "When"), [objection_rows],
        "No critic review recorded for this finding.")}
<h2>Report readiness</h2>
{_table(("Check", "Passed"), [check_rows], "Readiness unavailable.")}
<h2>Reports</h2>
{_table(("Title", "Lifecycle", "Profile"), [report_rows],
        "No report drafted. Drafting is a reporting action, not automatic.")}
{draft_action}
<h2>Leads</h2>
{_table(("Lead", "Lifecycle", "Updated"), [lead_rows], "No linked Lead.")}"""
        return layout(
            "Finding",
            body,
            engagement=engagement,
            active="findings",
            session_id=session_id,
        )

    # -- evidence -----------------------------------------------------------
    def evidence(
        self, summary: dict[str, object], *, session_id: str
    ) -> str:
        engagement = self._nav_context(summary)
        rows = "".join(
            f"<tr><td><a href=\"/evidence?evidence_id={_ESC(str(item['evidence_id']))}\">"
            f"{_ESC(str(item['evidence_id'])[:8])}</a></td>"
            f"<td>{_ESC(str(item['evidence_type']))}</td>"
            f"<td><code>{_ESC(str(item['sha256'])[:16])}</code></td>"
            f"<td>{_ESC(str(item['byte_length']))}</td>"
            f"<td>{_ESC(str(item.get('captured_at', '')))}</td></tr>"
            for item in summary.get("evidence_details") or []
        )
        body = f"""<h1>Evidence</h1>
<p class="muted">Hashes detect corruption and integrity drift. They are not a
proof of authenticity. Raw bytes are available only through the protected
Evidence viewer, never in this console.</p>
{_table(("Evidence", "Type", "SHA-256", "Bytes", "Captured"), [rows],
        "No Evidence recorded.")}"""
        return layout(
            "Evidence",
            body,
            engagement=engagement,
            active="evidence",
            session_id=session_id,
        )

    def evidence_detail(
        self,
        summary: dict[str, object],
        *,
        evidence_id: str,
        session_id: str,
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        record = self.store.get_evidence(evidence_id)
        if record is None or str(record["engagement_id"]) != engagement_id:
            raise KeyError("Evidence is not in this Engagement")
        access = self.store.list_evidence_access(evidence_id)
        lifecycle = self.store.get_evidence_lifecycle(evidence_id)
        coverage = self.system.get("coverage")
        links = []
        if coverage is not None:
            links = [
                item
                for item in coverage.list_evidence_links(engagement_id=engagement_id)
                if str(item.get("evidence_id", "")) == evidence_id
            ]
        access_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('accessor', '')))}</td>"
            f"<td>{_ESC(str(item.get('purpose', '')))}</td>"
            f"<td>{_ESC(str(item.get('outcome', '')))}</td>"
            f"<td>{_ESC(str(item.get('accessed_at', '')))}</td></tr>"
            for item in access[-20:]
        )
        link_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('subclass_id', '')))}</td>"
            f"<td>{_ESC(str(item.get('capability', '')))}</td>"
            f"<td>{_ESC(str(item.get('linked_at', '')))}</td></tr>"
            for item in links
        )
        lifecycle_html = (
            f"<p>{_ESC(str(lifecycle.get('state', '')))} "
            f"({_ESC(str(lifecycle.get('updated_at', '')))}): "
            f"{_ESC(str(lifecycle.get('reason', '')))}</p>"
            if lifecycle
            else '<p class="muted">No lifecycle record.</p>'
        )
        body = f"""<h1>Evidence {_ESC(str(evidence_id)[:8])}</h1>
<p class="muted">{_ESC(str(record['evidence_type']))} &middot;
{_ESC(str(record['byte_length']))} bytes &middot;
captured {_ESC(str(record.get('captured_at', '')))}</p>
<h2>Integrity</h2><p><code>{_ESC(str(record['sha256']))}</code></p>
<h2>Lifecycle</h2>{lifecycle_html}
<h2>Coverage links</h2>
{_table(("Subclass", "Capability", "Linked"), [link_rows],
        "No coverage links.")}
<h2>Access history</h2>
{_table(("Accessor", "Purpose", "Outcome", "When"), [access_rows],
        "No access recorded.")}"""
        return layout(
            "Evidence",
            body,
            engagement=engagement,
            active="evidence",
            session_id=session_id,
        )

    # -- reports ------------------------------------------------------------
    def reports(
        self, summary: dict[str, object], *, session_id: str
    ) -> str:
        engagement = self._nav_context(summary)
        rows = "".join(
            f"<tr><td><a href=\"/report?report_id={_ESC(str(item['report_id']))}\">"
            f"{_ESC(str(item['title']))}</a></td>"
            f"<td>{_ESC(str(item['lifecycle']))}</td>"
            f"<td>{_ESC(str(item.get('profile', 'default')))}</td>"
            f"<td class=\"{'ok' if (item.get('readiness') or {}).get('ready') else 'warn'}\">"
            f"{_ESC(str((item.get('readiness') or {}).get('ready', 'unknown')))}</td>"
            f"<td>{_ESC(', '.join((item.get('profile_validation') or {}).get('missing', [])) or 'none')}</td>"
            f"<td>{_ESC(str(item.get('revision_count', 1)))}</td></tr>"
            for item in summary.get("report_details") or []
        )
        body = f"""<h1>Reports</h1>
<p class="muted">Drafting, preflight, revision, and readiness are local
operations. Submission remains disabled in the Strict Mock-Only phase and is
never simulated.</p>
{_table(("Report", "Lifecycle", "Profile", "Ready", "Missing sections", "Revisions"),
        [rows], "No reports drafted.")}"""
        return layout(
            "Reports",
            body,
            engagement=engagement,
            active="reports",
            session_id=session_id,
        )

    @staticmethod
    def _evidence_ids(item: dict[str, object]) -> str:
        try:
            values = json.loads(str(item.get("evidence_ids_json") or "[]"))
        except (TypeError, ValueError):
            return ""
        if not isinstance(values, list):
            return ""
        return ", ".join(str(value) for value in values)

    def _coverage_run_control(
        self, summary: dict[str, object], csrf: str
    ) -> str:
        from research_core.class_mock import CLASS_FIXTURES

        engagement = self._nav_context(summary) or {}
        state = str(engagement.get("state", ""))
        if state != "ACTIVE":
            return (
                '<p class="muted">A fixture run requires an ACTIVE Engagement. '
                f"Current state: {_ESC(state or 'unknown')}.</p>"
            )
        options = "".join(
            f'<option value="{_ESC(key)}">{_ESC(key)} '
            f"({_ESC(fixture.subclass_id)})</option>"
            for key, fixture in sorted(CLASS_FIXTURES.items())
        )
        return (
            '<p class="muted">A run executes one deterministic class fixture '
            "through the Orchestrator, Execution Engine, Evidence, and "
            "verification path. It creates a finding; it does not draft a "
            "report.</p>"
            f'<form method="post" action="/action" class="inline-form">'
            f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
            '<input type="hidden" name="action" value="run-class-fixture">'
            f"<select name=\"class_key\">{options}</select>"
            "<button>Run selected fixture</button></form>"
        )

    # -- coverage -----------------------------------------------------------
    def coverage(
        self,
        summary: dict[str, object],
        *,
        session_id: str,
        csrf: str = "",
    ) -> str:
        engagement = self._nav_context(summary)
        readiness = summary.get("class_readiness") or {}
        registry_for_vectors = self.system.get("class_readiness")
        vectors = {
            str(item["subclass_id"]): item
            for item in summary.get("coverage_vectors") or []
        }
        taxonomy = summary.get("taxonomy_summary") or {}
        cards = "".join(
            [
                _count_card(
                    taxonomy.get("VULNERABILITY_CLASS", 0), "Taxonomy subclasses"
                ),
                _count_card(
                    len(readiness.get("supported") or []), "Runtime supported"
                ),
                _count_card(
                    len(readiness.get("observation_only") or []), "Observation only"
                ),
                _count_card(
                    len(readiness.get("not_mock_representable") or []),
                    "Not representable",
                ),
            ]
        )

        # The verifier kind, where the readiness registry knows it. The coverage
        # vector answers "is there a mock runtime"; a verifier-backed class answers
        # "is there a real verifier", and reporting only the first made a class that
        # is implemented and tested read as NOT_IMPLEMENTED on this page.
        verifier_kind: dict[str, str] = {}
        if registry_for_vectors is not None:
            for capability in readiness.get("supported") or []:
                try:
                    status = registry_for_vectors.status(str(capability))
                except Exception:
                    continue
                kind = str(status.get("runtime") or "")
                if kind == "VERIFIER_BACKED":
                    verifier_kind[str(capability)] = kind

        def vector_cell(subclass_id: str) -> str:
            item = vectors.get(subclass_id)
            kind = verifier_kind.get(str(subclass_id))
            if item is None:
                if kind:
                    return f"<strong>{_ESC(kind)}</strong> &middot; verified from recorded exchange"
                return '<span class="muted">no vector</span>'
            vector = item.get("vector") or {}
            positive = str(vector.get("positive_verification_supported", ""))
            mock_runtime = str(vector.get("mock_runtime_defined", ""))
            if kind:
                # The verifier is what decides this class, so the mock fixture's state is
                # no longer information a researcher can act on. Showing both vocabularies
                # in one cell produced "VERIFIER_BACKED · positive IMPLEMENTED_UNTESTED",
                # which invites the reader to conclude the verifier is untested. It is
                # tested; the *fixture* is not, and that is a different statement about a
                # different mechanism.
                return (
                    f"<strong>{_ESC(kind)}</strong> &middot; "
                    "verdict derived from recorded evidence"
                )
            return (
                f"runtime {_ESC(mock_runtime)} &middot; positive {_ESC(positive)}"
            )

        supported_rows = "".join(
            f"<tr><td>{_ESC(subclass_id)}</td><td>{vector_cell(subclass_id)}</td></tr>"
            for subclass_id in readiness.get("supported") or []
        )
        observation_rows = "".join(
            f"<tr><td>{_ESC(subclass_id)}</td><td>{vector_cell(subclass_id)}</td></tr>"
            for subclass_id in readiness.get("observation_only") or []
        )
        gaps = readiness.get("not_mock_representable") or []
        registry = registry_for_vectors
        gap_rows = ""
        for subclass_id in gaps:
            reason = ""
            if registry is not None:
                try:
                    reason = str(registry.status(str(subclass_id)).get("reason") or "")
                except Exception:
                    reason = ""
            gap_rows += (
                f"<tr><td>{_ESC(str(subclass_id))}</td><td>"
                f"{_ESC(reason or 'Declared not representable without a live capability.')}"
                "</td></tr>"
            )
        body = f"""<h1>Coverage</h1>
<p class="muted">Capability claims come from verified executions, not from this
table. A vector that says NOT_IMPLEMENTED is a declared gap, not a failure that
the console can fix by clicking.</p>
<div class="cards">{cards}</div>
<h2>Run a fixture</h2>
{self._coverage_run_control(summary, csrf)}
<h2>Runtime-supported subclasses</h2>
{_table(("Subclass", "Vector"), [supported_rows], "No runtime-supported subclasses.")}
<h2>Observation only</h2>
{_table(("Subclass", "Vector"), [observation_rows], "None.")}
<h2>Not mock-representable</h2>
{_table(("Subclass", "Reason"), [gap_rows], "None.")}"""
        return layout(
            "Coverage",
            body,
            engagement=engagement,
            active="coverage",
            session_id=session_id,
        )

    # -- governance ---------------------------------------------------------
    def governance(
        self,
        summary: dict[str, object],
        *,
        csrf: str,
        session_id: str,
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        hidden = f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
        approvals = "".join(
            f"<tr><td><code>{_ESC(str(item['approval_id'])[:8])}</code></td>"
            f"<td>v{_ESC(str(item['policy_version']))}</td>"
            f"<td>{_ESC(str(item['expires_at']))}</td>"
            f"<td><form method=\"post\" action=\"/action\">{hidden}"
            '<input type="hidden" name="action" value="approve">'
            f'<input type="hidden" name="approval_id" value="{_ESC(str(item["approval_id"]))}">'
            "<button>Approve</button></form>"
            f"<form method=\"post\" action=\"/action\">{hidden}"
            '<input type="hidden" name="action" value="reject">'
            f'<input type="hidden" name="approval_id" value="{_ESC(str(item["approval_id"]))}">'
            '<button class="secondary">Reject</button></form></td></tr>'
            for item in summary.get("pending_approvals") or []
        )
        playbooks = []
        for item in summary.get("playbooks") or []:
            status = str(item.get("status", ""))
            targets = {
                "DRAFT": ("PROPOSED", "Submit for review"),
                "PROPOSED": ("REVIEWED", "Mark reviewed"),
                "REVIEWED": ("APPROVED", "Approve"),
                "DEPRECATED": ("PROPOSED", "Re-propose"),
            }
            transition = ""
            if status in targets:
                target, label = targets[status]
                transition = (
                    f'<form method="post" action="/action" class="inline-form">'
                    f'{hidden}<input type="hidden" name="action" value="playbook-transition">'
                    f'<input type="hidden" name="playbook_id" value="{_ESC(str(item["playbook_id"]))}">'
                    f'<input type="hidden" name="version" value="{_ESC(str(item["version"]))}">'
                    f'<input type="hidden" name="target_status" value="{target}">'
                    '<input name="rationale" placeholder="Rationale" size="16">'
                    f"<button>{label}</button></form>"
                )
            if status not in {"DEPRECATED", "REJECTED"}:
                transition += (
                    f'<form method="post" action="/action" class="inline-form">'
                    f'{hidden}<input type="hidden" name="action" value="playbook-reject">'
                    f'<input type="hidden" name="playbook_id" value="{_ESC(str(item["playbook_id"]))}">'
                    f'<input type="hidden" name="version" value="{_ESC(str(item["version"]))}">'
                    '<input name="rationale" placeholder="Reason" size="12">'
                    '<button class="secondary">Reject</button></form>'
                )
            playbooks.append(
                f"<tr><td>{_ESC(str(item['title']))}<br>"
                f"<span class=\"muted\">{_ESC(str(item['playbook_id']))}</span></td>"
                f"<td>{_pill(status)}</td>"
                f"<td>v{_ESC(str(item['version']))}</td>"
                f"<td><code>{_ESC(str(item.get('content_hash', ''))[:12])}</code></td>"
                f"<td>{transition or '<span class=\"muted\">no action</span>'}</td></tr>"
            )
        objections = "".join(
            f"<tr><td>{_ESC(str(item['category']))}</td>"
            f"<td>{_ESC(str(item['claim']))}</td>"
            f"<td>{_ESC(str(item['reason']))}</td>"
            f"<td><form method=\"post\" action=\"/action\" class=\"inline-form\">{hidden}"
            '<input type="hidden" name="action" value="resolve-objection">'
            f'<input type="hidden" name="objection_id" value="{_ESC(str(item["objection_id"]))}">'
            '<input name="resolution" placeholder="Resolution"><button>Resolve</button>'
            "</form></td></tr>"
            for item in summary.get("open_objections") or []
        )
        actions = []
        for item in summary.get("adaptive_actions") or []:
            common = (
                f'<form method="post" action="/action" class="inline-form">{hidden}'
                f'<input type="hidden" name="action_id" value="{_ESC(str(item["action_id"]))}">'
            )
            if item["action_type"] == "SPLIT_PROPOSAL":
                form = (
                    common
                    + '<input type="hidden" name="action" value="split-action">'
                    '<input name="child1_title" placeholder="Child 1 title" size="12">'
                    '<input name="child1_claim" placeholder="Child 1 claim" size="16">'
                    '<input name="child2_title" placeholder="Child 2 title" size="12">'
                    '<input name="child2_claim" placeholder="Child 2 claim" size="16">'
                    '<input name="rationale" placeholder="Rationale" size="12">'
                    "<button>Split</button></form>"
                )
            elif item["action_type"] == "MERGE_PROPOSAL":
                form = (
                    common
                    + '<input type="hidden" name="action" value="merge-action">'
                    '<input name="merge_title" placeholder="Merged title" size="14">'
                    '<input name="merge_claim" placeholder="Merged claim" size="18">'
                    '<input name="merge_confidence" value="MEDIUM" size="7">'
                    '<input name="rationale" placeholder="Rationale" size="12">'
                    "<button>Merge</button></form>"
                )
            else:
                form = (
                    common
                    + '<input type="hidden" name="action" value="revise-action">'
                    '<input name="claim" placeholder="Narrowed claim" size="18">'
                    '<input name="confidence" value="MEDIUM" size="7">'
                    '<input name="rationale" placeholder="Rationale" size="12">'
                    "<button>Revise</button></form>"
                )
            actions.append(
                f"<tr><td>{_ESC(str(item['action_type']))}</td>"
                f"<td>{_ESC(str(item.get('status', 'PROPOSED')))}</td>"
                f"<td>{_ESC(str(item.get('rationale', '')))}</td>"
                f"<td>{form}</td></tr>"
            )
        tools = []
        catalog = self.system.get("tool_catalog")
        if catalog is not None:
            for tool in catalog.catalog():
                tools.append(
                    f"<tr><td><code>{_ESC(str(tool['tool_name']))}</code></td>"
                    f"<td>{_ESC(str(tool['kind']))}</td>"
                    f"<td>{_ESC(str(tool['risk']))}</td>"
                    f"<td>{'yes' if tool['requires_network'] else 'no'}</td>"
                    f"<td>{'yes' if tool['callable'] else 'no'}</td></tr>"
                )
        snapshot = None
        if engagement_id:
            snapshot = self.store.get_active_policy_snapshot(engagement_id)
        snapshot_html = (
            f"<p>Active policy version {_ESC(str(snapshot.get('policy_version', '')))}, "
            f"snapshot {_ESC(str(snapshot.get('snapshot_id', ''))[:8])}, created "
            f"{_ESC(str(snapshot.get('created_at', '')))}.</p>"
            if snapshot
            else '<p class="muted">No active policy snapshot (draft Engagement).</p>'
        )
        body = f"""<h1>Governance</h1>
<p class="muted">Approvals, Playbook review, critic objections, and hypothesis
proposals are researcher decisions. The console never auto-approves.</p>
<h2>Pending execution approvals</h2>
{_table(("Approval", "Policy", "Expires", "Decision"), [approvals],
        "No pending approvals.")}
<h2>Playbook review</h2>
{_table(("Playbook", "Status", "Version", "Hash", "Action"), playbooks,
        "No Playbooks registered.")}
<h2>Critic objections</h2>
{_table(("Category", "Claim", "Reason", "Resolution"), [objections],
        "No open objections.")}
<h2>Hypothesis proposals</h2>
{_table(("Type", "Status", "Rationale", "Apply"), actions,
        "No open proposals.")}
<h2>Shared tool catalog</h2>
{_table(("Tool", "Kind", "Risk", "Network", "Callable"), tools,
        "No tool catalog.")}
<h2>Policy</h2>{snapshot_html}"""
        return layout(
            "Governance",
            body,
            engagement=engagement,
            active="governance",
            session_id=session_id,
        )

    # -- operations ---------------------------------------------------------
    def operations(
        self,
        summary: dict[str, object],
        *,
        csrf: str,
        session_id: str,
    ) -> str:
        engagement = self._nav_context(summary)
        hidden = f'<input type="hidden" name="csrf" value="{_ESC(csrf)}">'
        health = {}
        try:
            health = self.system["health"].summary()
        except Exception:
            health = {"status": "UNKNOWN", "checks": {}}
        health_rows = "".join(
            f"<tr><td>{_ESC(str(name))}</td>"
            f"<td class=\"{'ok' if item.get('status') == 'PASS' else 'warn' if item.get('status') == 'WARN' else 'bad'}\">"
            f"{_ESC(str(item.get('status', '')))}</td>"
            f"<td>{_ESC(str({k: v for k, v in item.items() if k != 'status'}))}</td></tr>"
            for name, item in (health.get("checks") or {}).items()
        )
        adapters = self.system.get("adapters")
        boundary = adapters.assert_mock_only() if adapters is not None else {}
        scheduler = summary.get("scheduler") or {}
        notifications = summary.get("notifications") or {}
        notification_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('category', '')))}</td>"
            f"<td>{_ESC(str(item.get('message', '')))}</td>"
            f"<td>{_ESC(str(item.get('created_at', '')))}</td>"
            f"<td><form method=\"post\" action=\"/action\">{hidden}"
            '<input type="hidden" name="action" value="command">'
            f'<input type="hidden" name="command" '
            f'value="acknowledge-notification {_ESC(str(item.get("notification_id", "")))}">'
            "<button>Dismiss</button></form></td></tr>"
            for item in notifications.get("recent") or []
        )
        recovery_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('task_type', '')))}</td>"
            f"<td>{_ESC(str(item.get('state', '')))}</td></tr>"
            for item in summary.get("recovery_tasks") or []
        )
        campaign_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('campaign_id', ''))[:8])}</td>"
            f"<td>{_ESC(str(item.get('round_number', '')))}</td>"
            f"<td>{_ESC(str(item.get('status', '')))}</td>"
            f"<td>{_ESC(str(item.get('stop_reason') or ''))}</td></tr>"
            for item in summary.get("campaigns") or []
        )
        in_flight = summary.get("in_flight_operations") or []
        needs_rows = "".join(
            f"<tr><td>{_ESC(str(item['question']))}</td>"
            f"<td>{_ESC(str(item['trigger']))}</td>"
            f"<td>{_ESC(str(item['status']))}</td></tr>"
            for item in summary.get("research_needs") or []
        )
        handoff = summary.get("recon_handoff") or {}
        handoff_state = str(handoff.get("status") or "NOT_READY")
        controls = (
            f'<form method="post" action="/action" class="inline-form">{hidden}'
            '<input type="hidden" name="action" value="command">'
            '<input type="hidden" name="command" value="handoff build">'
            "<button>Prepare Recon handoff</button></form>"
            f'<form method="post" action="/action" class="inline-form">{hidden}'
            '<input type="hidden" name="action" value="command">'
            '<input type="hidden" name="command" value="campaign run">'
            "<button>Run one bounded round</button></form>"
            f'<form method="post" action="/action" class="inline-form">{hidden}'
            '<input type="hidden" name="action" value="command">'
            '<input type="hidden" name="command" value="campaign pause">'
            "<button class=\"secondary\">Pause campaign</button></form>"
            f'<form method="post" action="/action" class="inline-form">{hidden}'
            '<input type="hidden" name="action" value="command">'
            '<input type="hidden" name="command" value="campaign resume">'
            '<button class="secondary">Resume campaign</button></form>'
            f'<form method="post" action="/action" class="inline-form">{hidden}'
            '<input type="hidden" name="action" value="command">'
            '<input type="hidden" name="command" value="campaign stop">'
            '<button class="danger">Stop campaign</button></form>'
        )
        body = f"""<h1>Operations</h1>
<p class="muted">Local services only. No live transport, provider, mailbox, MCP,
or cloud operation is enabled.</p>
<h2>Health</h2>
<p>Overall: <strong class=\"{'ok' if health.get('status') == 'PASS' else 'warn'}\">"
{_ESC(str(health.get('status', 'UNKNOWN')))}</strong></p>
{_table(("Check", "Status", "Detail"), [health_rows], "No health checks.")}
<h2>Mock-Only boundary</h2>
<p>mock_only: <strong>{_ESC(str(boundary.get('mock_only', 'unknown')))}</strong>
&middot; ready adapters: {_ESC(str(boundary.get('ready_adapters', [])))}</p>
<h2>Campaign</h2>
<p class="muted">Recon handoff: <strong>{_ESC(handoff_state)}</strong>.
A bounded round requires an ACTIVE handoff, an ACTIVE Engagement, and no pending
approvals.</p>
<div class="toolbar">{controls}</div>
{_table(("Campaign", "Round", "Status", "Stop reason"), [campaign_rows],
        "No campaigns.")}
<p class="muted">In-flight operations: {len(in_flight)}.</p>
<h2>Scheduler</h2>
<p class="muted">ready {_ESC(str(scheduler.get('ready', 0)))} &middot;
leased {_ESC(str(scheduler.get('leased', 0)))} &middot;
failed {_ESC(str(scheduler.get('failed', 0)))} &middot;
jobs {_ESC(str(len(scheduler.get('jobs') or [])))}</p>
<h2>Notifications</h2>
{_table(("Category", "Message", "Created", "Action"), [notification_rows],
        "No notifications.")}
<h2>Recovery</h2>
{_table(("Task", "State"), [recovery_rows], "No interrupted tasks.")}
<h2>Research needs</h2>
{_table(("Question", "Trigger", "Status"), [needs_rows],
        "No research needs detected.")}"""
        return layout(
            "Operations",
            body,
            engagement=engagement,
            active="operations",
            session_id=session_id,
        )

    # -- audit --------------------------------------------------------------
    def audit(
        self,
        summary: dict[str, object],
        *,
        session_id: str,
        page: int = 1,
        page_size: int = 40,
    ) -> str:
        engagement = self._nav_context(summary)
        engagement_id = str((engagement or {}).get("engagement_id", ""))
        audits = list(reversed(self.store.list_events(engagement_id)))
        systems = list(reversed(self.store.list_system_events(engagement_id)))
        page = max(1, page)
        start = (page - 1) * page_size
        window = audits[start : start + page_size]
        def _details(item: dict[str, object]) -> str:
            try:
                parsed = json.loads(str(item.get("details_json") or "{}"))
            except (TypeError, ValueError):
                parsed = {"unparsed": str(item.get("details_json") or "")}
            return json.dumps(parsed, indent=2, default=str, sort_keys=True)

        audit_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('occurred_at', '')))}</td>"
            f"<td>{_ESC(str(item.get('event_type', '')))}</td>"
            f"<td><details><summary>details</summary><pre>"
            f"{_ESC(_details(item))}"
            "</pre></details></td></tr>"
            for item in window
        )
        pages = max(1, (len(audits) + page_size - 1) // page_size)
        pager = []
        if page > 1:
            pager.append(f'<a href="/audit?page={page - 1}">&larr; newer</a>')
        pager.append(f"Page {page} of {pages} — {len(audits)} audit events")
        if page < pages:
            pager.append(f'<a href="/audit?page={page + 1}">older &rarr;</a>')
        system_rows = "".join(
            f"<tr><td>{_ESC(str(item.get('occurred_at', '')))}</td>"
            f"<td>{_ESC(str(item.get('event_type', '')))}</td>"
            f"<td>{_ESC(str(item.get('aggregate_type', '')))}:"
            f"{_ESC(str(item.get('aggregate_id', ''))[:12])}</td></tr>"
            for item in systems[:page_size]
        )
        body = f"""<h1>Audit</h1>
<p class="muted">Audit events are append-only application records. They are not
cryptographically tamper-proof; they detect drift through ordering and hashes on
the linked Evidence, not through a separate ledger.</p>
<p class="toolbar">{' &middot; '.join(pager)}</p>
{_table(("When", "Event", "Details"), [audit_rows], "No audit events.")}
<h2>Recent system events</h2>
{_table(("When", "Event", "Aggregate"), [system_rows], "No system events.")}"""
        return layout(
            "Audit",
            body,
            engagement=engagement,
            active="audit",
            session_id=session_id,
        )


__all__ = ["AppPages", "NAV", "error_page", "layout", "message_page"]
