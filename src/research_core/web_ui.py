"""Loopback-only interactive researcher control center (mock-only)."""
from __future__ import annotations

import html
import json
import secrets
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from research_core.store import Store

_SESSION_TTL = 8 * 60 * 60


class WebControlCenter:
    def __init__(self, system: dict[str, object], store: Store):
        self.system = system
        self.store = store
        self.sessions: dict[str, dict[str, object]] = {}

    def create_server(self, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
        if host not in {"127.0.0.1", "localhost", "::1"}:
            raise ValueError("The researcher control center is loopback-only")
        center = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, status, body, content_type="text/html; charset=utf-8", extra=None):
                encoded = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(encoded)

            def _browser_session(self):
                header = self.headers.get("Cookie", "")
                jar = cookies.SimpleCookie()
                try:
                    jar.load(header)
                except cookies.CookieError:
                    return None, None
                if "zetsu_browser" not in jar:
                    return None, None
                cookie_value = jar["zetsu_browser"].value
                session = center.sessions.get(cookie_value)
                if session is None:
                    return cookie_value, None
                if time.time() - float(session["issued"]) > _SESSION_TTL:
                    center.sessions.pop(cookie_value, None)
                    return cookie_value, None
                return cookie_value, session

            def _origin_ok(self):
                origin = self.headers.get("Origin")
                if origin is None:
                    return True
                host, port = self.server.server_address
                return origin in {
                    f"http://127.0.0.1:{port}",
                    f"http://localhost:{port}",
                }

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                cookie_value, session = self._browser_session()
                if path == "/logout":
                    if cookie_value:
                        center.sessions.pop(cookie_value, None)
                    self._send(
                        303,
                        "",
                        extra={
                            "Location": "/",
                            "Set-Cookie": "zetsu_browser=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/",
                        },
                    )
                    return
                if path == "/api/state":
                    if session is None:
                        self._send(401, '{"error":"authentication required"}', "application/json")
                        return
                    record = center.store.get_researcher_session(str(session["session_id"]))
                    if record is None:
                        self._send(401, '{"error":"session unavailable"}', "application/json")
                        return
                    summary = center.system["dashboard"].summary(str(record["engagement_id"]))
                    self._send(200, json.dumps(summary, default=str), "application/json")
                    return
                if session is None:
                    self._send(200, center._login_page())
                    return
                record = center.store.get_researcher_session(str(session["session_id"]))
                if record is None:
                    self._send(401, "Session unavailable")
                    return
                summary = center.system["dashboard"].summary(str(record["engagement_id"]))
                self._send(
                    200,
                    center._render(
                        summary,
                        str(session["session_id"]),
                        str(session["csrf"]),
                    ),
                )

            def do_POST(self):
                if not self._origin_ok():
                    self._send(403, "Origin rejected")
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length).decode("utf-8", errors="replace")
                form = {key: values[-1] for key, values in parse_qs(body).items()}
                if self.path == "/login":
                    try:
                        center.system["researcher_sessions"].resume(
                            form.get("session_id", ""), token=form.get("token", "")
                        )
                    except Exception:
                        self._send(403, "Login rejected")
                        return
                    cookie_value = secrets.token_urlsafe(32)
                    center.sessions[cookie_value] = {
                        "session_id": form.get("session_id", ""),
                        "token": form.get("token", ""),
                        "csrf": secrets.token_urlsafe(24),
                        "issued": time.time(),
                    }
                    self._send(
                        303,
                        "",
                        extra={
                            "Location": "/",
                            "Set-Cookie": "zetsu_browser="
                            + cookie_value
                            + "; Max-Age="
                            + str(_SESSION_TTL)
                            + "; HttpOnly; SameSite=Strict; Path=/",
                        },
                    )
                    return
                cookie_value, session = self._browser_session()
                if session is None:
                    self._send(401, "Authentication required")
                    return
                if form.get("csrf") != session["csrf"]:
                    self._send(403, "CSRF validation failed")
                    return
                record = center.store.get_researcher_session(str(session["session_id"]))
                if record is None:
                    self._send(401, "Session unavailable")
                    return
                try:
                    center._dispatch(
                        str(record["engagement_id"]),
                        str(session["session_id"]),
                        str(session["token"]),
                        form,
                    )
                except Exception as exc:
                    self._send(
                        400,
                        html.escape(f"Action rejected: {type(exc).__name__}: {exc}"),
                    )
                    return
                self._send(303, "", extra={"Location": "/"})

        return ThreadingHTTPServer((host, port), Handler)

    @staticmethod
    def _login_page() -> str:
        return """<!doctype html><meta charset="utf-8">
<h1>Zetsu control center — local login</h1>
<p>Loopback-only mock dashboard. Enter a durable researcher session.</p>
<form method="post" action="/login">
<label>Session ID <input name="session_id" size="50"></label><br>
<label>Identity token <input name="token" type="password" size="50"></label><br>
<button>Open session</button></form>"""

    def _dispatch(self, engagement_id, session_id, token, form):
        action = form.get("action", "")
        if action == "command":
            self.system["researcher_sessions"].execute(
                session_id,
                token=token,
                command=form.get("command", "status"),
                dedup_key=form.get("dedup_key"),
            )
            return
        if action in {"approve", "reject"}:
            self.system["approval_center"].decide(
                engagement_id,
                form.get("approval_id", ""),
                token=token,
                approved=action == "approve",
            )
            return
        if action == "resolve-objection":
            self.system["intervention"].resolve_objection(
                engagement_id,
                form.get("objection_id", ""),
                token=token,
                resolution=form.get("resolution", ""),
            )
            return
        if action == "feedback":
            self.system["intervention"].record_learning_feedback(
                engagement_id,
                token=token,
                knowledge_id=form.get("knowledge_id", ""),
                decision=form.get("decision", ""),
                reason=form.get("reason", ""),
            )
            return
        if action == "revise-report":
            self.system["reporting"].revise(
                form.get("report_id", ""),
                body_markdown=form.get("body", ""),
                reason=form.get("reason", ""),
                profile=form.get("profile") or None,
            )
            return
        if action == "revise-action":
            action_id = form.get("action_id", "")
            stored = next(
                (
                    item
                    for item in self.store.list_adaptive_actions(engagement_id)
                    if item["action_id"] == action_id
                ),
                None,
            )
            if stored is None:
                raise KeyError("Adaptive action does not exist")
            payload = json.loads(str(stored["payload_json"]))
            self.system["intervention"].revise_from_action(
                engagement_id,
                action_id,
                token=token,
                claim=form.get("claim", ""),
                confidence=form.get("confidence", "MEDIUM"),
                rationale=form.get("rationale", ""),
                evidence_ids=payload.get("evidence_ids"),
            )
            return
        if action in {"split-action", "merge-action"}:
            action_id = form.get("action_id", "")
            stored = next(
                (
                    item
                    for item in self.store.list_adaptive_actions(engagement_id)
                    if item["action_id"] == action_id
                ),
                None,
            )
            if stored is None:
                raise KeyError("Adaptive action does not exist")
            payload = json.loads(str(stored["payload_json"]))
            if action == "split-action":
                children = [
                    {
                        "title": form.get("child1_title", ""),
                        "claim": form.get("child1_claim", ""),
                    },
                    {
                        "title": form.get("child2_title", ""),
                        "claim": form.get("child2_claim", ""),
                    },
                ]
                self.system["evidence_hypothesis"].apply_split(
                    str(stored["hypothesis_id"]),
                    token=token,
                    evidence_ids=payload.get("evidence_ids", []),
                    children=children,
                    rationale=form.get("rationale", "Browser split."),
                )
            else:
                self.system["evidence_hypothesis"].apply_merge(
                    [str(item) for item in payload.get("hypothesis_ids", [])],
                    token=token,
                    evidence_ids=payload.get("evidence_ids", []),
                    title=form.get("merge_title", ""),
                    claim=form.get("merge_claim", ""),
                    confidence=form.get("merge_confidence", "MEDIUM"),
                    rationale=form.get("rationale", "Browser merge."),
                )
            return
        raise ValueError("Unsupported browser action")

    def _render(self, summary: dict, session_id: str, csrf: str) -> str:
        hidden = f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'
        counts = "".join(
            f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value))}</td></tr>"
            for key, value in summary["counts"].items()
        )
        investigations = "".join(
            "<tr><td>{feature}</td><td>{state}</td><td>{review}</td></tr>".format(
                feature=html.escape(str(item.get("feature_name") or item["feature_id"])),
                state=html.escape(str(item["state"])),
                review=html.escape(str(item.get("review_outcome") or "")),
            )
            for item in summary.get("investigation_details", [])
        )
        hypotheses = "".join(
            "<tr><td>{title}</td><td>{mode}</td><td>{confidence}</td>"
            "<td>{lifecycle}</td><td>{conclusion}</td></tr>".format(
                title=html.escape(str(item["title"])),
                mode=html.escape(str(item["mode"])),
                confidence=html.escape(str(item["confidence"])),
                lifecycle=html.escape(str(item["lifecycle"])),
                conclusion=html.escape(str(item["conclusion"])),
            )
            for item in summary["hypothesis_details"]
        )
        lineage = "".join(
            "<tr><td>{source}</td><td>{target}</td><td>{relationship}</td>"
            "<td>{rationale}</td></tr>".format(
                source=html.escape(str(item["source"])[:8]),
                target=html.escape(str(item["target"])[:8]),
                relationship=html.escape(str(item["relationship"])),
                rationale=html.escape(str(item["rationale"])),
            )
            for item in summary.get("hypothesis_lineage", [])
        )
        evidence = "".join(
            "<tr><td>{id}</td><td>{type}</td><td>{sha}</td><td>{size}</td></tr>".format(
                id=html.escape(str(item["evidence_id"])[:8]),
                type=html.escape(str(item["evidence_type"])),
                sha=html.escape(str(item["sha256"])[:16]),
                size=html.escape(str(item["byte_length"])),
            )
            for item in summary["evidence_details"][-20:]
        )
        approvals = "".join(
            """<tr><td>{id}</td><td>{version}</td><td>{expires}</td><td>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="approve">
<input type="hidden" name="approval_id" value="{id}"><button>Approve</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="reject">
<input type="hidden" name="approval_id" value="{id}"><button>Reject</button></form>
</td></tr>""".format(
                id=html.escape(str(item["approval_id"])),
                version=html.escape(str(item["policy_version"])),
                expires=html.escape(str(item["expires_at"])),
                hidden=hidden,
            )
            for item in summary["approval_details"]
        )
        objections = "".join(
            """<tr><td>{category}</td><td>{claim}</td><td>{reason}</td><td>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="resolve-objection">
<input type="hidden" name="objection_id" value="{id}">
<input name="resolution" placeholder="Resolution"><button>Resolve</button></form>
</td></tr>""".format(
                category=html.escape(str(item["category"])),
                claim=html.escape(str(item["claim"])),
                reason=html.escape(str(item["reason"])),
                id=html.escape(str(item["objection_id"])),
                hidden=hidden,
            )
            for item in summary["open_objections"]
        )
        actions = []
        for item in summary["adaptive_actions"]:
            common = (
                f'<form method="post" action="/action">{hidden}'
                f'<input type="hidden" name="action_id" value="{html.escape(str(item["action_id"]))}">'
            )
            if item["action_type"] == "SPLIT_PROPOSAL":
                form = (
                    common
                    + '<input type="hidden" name="action" value="split-action">'
                    + '<input name="child1_title" placeholder="Child 1 title">'
                    + '<input name="child1_claim" placeholder="Child 1 claim">'
                    + '<input name="child2_title" placeholder="Child 2 title">'
                    + '<input name="child2_claim" placeholder="Child 2 claim">'
                    + '<input name="rationale" placeholder="Rationale"><button>Split</button></form>'
                )
            elif item["action_type"] == "MERGE_PROPOSAL":
                form = (
                    common
                    + '<input type="hidden" name="action" value="merge-action">'
                    + '<input name="merge_title" placeholder="Merged title">'
                    + '<input name="merge_claim" placeholder="Merged claim">'
                    + '<input name="rationale" placeholder="Rationale"><button>Merge</button></form>'
                )
            else:
                form = (
                    common
                    + '<input type="hidden" name="action" value="revise-action">'
                    + '<input name="claim" placeholder="Narrowed claim">'
                    + '<input name="confidence" value="MEDIUM" size="8">'
                    + '<input name="rationale" placeholder="Rationale"><button>Revise</button></form>'
                )
            actions.append(
                "<tr><td>{type}</td><td>{rationale}</td><td>{form}</td></tr>".format(
                    type=html.escape(str(item["action_type"])),
                    rationale=html.escape(str(item["rationale"])),
                    form=form,
                )
            )
        actions_html = "".join(actions)
        reports = "".join(
            """<tr><td>{title}</td><td>{lifecycle}</td><td>{profile}</td><td>{revisions}</td><td>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="revise-report">
<input type="hidden" name="report_id" value="{id}">
<select name="profile"><option>default</option><option>concise</option><option>detailed</option></select>
<textarea name="body" rows="3" cols="35"></textarea>
<input name="reason" placeholder="Revision reason"><button>Revise</button></form>
</td></tr>""".format(
                title=html.escape(str(item["title"])),
                lifecycle=html.escape(str(item["lifecycle"])),
                profile=html.escape(str(item.get("profile", "default"))),
                revisions=html.escape(str(item.get("revision_count", 1))),
                id=html.escape(str(item["report_id"])),
                hidden=hidden,
            )
            for item in summary["report_details"]
        )
        knowledge = "".join(
            """<tr><td>{title}</td><td>{layer}</td><td>{confidence}</td><td>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="feedback">
<input type="hidden" name="knowledge_id" value="{id}">
<select name="decision"><option>ACCEPTED</option><option>REJECTED</option></select>
<input name="reason" placeholder="Reason"><button>Record</button></form>
</td></tr>""".format(
                title=html.escape(str(item["title"])),
                layer=html.escape(str(item["layer"])),
                confidence=html.escape(str(item["confidence"])),
                id=html.escape(str(item["knowledge_id"])),
                hidden=hidden,
            )
            for item in summary["knowledge_details"]
        )
        feedback_rows = "".join(
            "<tr><td>{decision}</td><td>{knowledge}</td><td>{reason}</td></tr>".format(
                decision=html.escape(str(item["decision"])),
                knowledge=html.escape(str(item["knowledge_id"])[:8]),
                reason=html.escape(str(item["reason"])),
            )
            for item in summary["learning_feedback"]
        )
        recovery = "".join(
            "<tr><td>{task}</td><td>{state}</td></tr>".format(
                task=html.escape(str(item["task_type"])),
                state=html.escape(str(item["state"])),
            )
            for item in summary["recovery_tasks"]
        )
        recommendation_html = ""
        try:
            recommendation = self.system["learning_advisor"].recommend(
                str(summary["engagement"]["engagement_id"]),
                "authorization tenant evidence",
                limit=3,
            )
            recommendation_html = "".join(
                "<li><strong>{title}</strong> — {reason}</li>".format(
                    title=html.escape(str(item["title"])),
                    reason=html.escape(str(item["reason"])),
                )
                for item in recommendation["recommendations"]
            ) or "<li>No recommendations.</li>"
        except Exception:
            recommendation_html = "<li>Recommendations unavailable.</li>"
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Zetsu control center</title><style>body{{font-family:system-ui;margin:2rem}}
table{{border-collapse:collapse}}th,td{{border:1px solid #bbb;padding:.3rem .5rem;
text-align:left;vertical-align:top}}</style></head><body>
<h1>Zetsu — loopback Mock-Only control center</h1>
<p>Session {html.escape(session_id)} — authenticated local actions only.
<a href="/logout">Log out</a></p>
<table>{counts}</table>
<h2>Investigations</h2><table><tr><th>Feature</th><th>State</th><th>Review</th></tr>{investigations}</table>
<h2>Hypotheses</h2><table><tr><th>Title</th><th>Mode</th><th>Confidence</th><th>Lifecycle</th><th>Conclusion</th></tr>{hypotheses}</table>
<h2>Hypothesis lineage</h2><table><tr><th>Source</th><th>Target</th><th>Relationship</th><th>Rationale</th></tr>{lineage}</table>
<h2>Evidence references</h2><table><tr><th>ID</th><th>Type</th><th>SHA-256</th><th>Bytes</th></tr>{evidence}</table>
<h2>Approvals</h2><table><tr><th>Approval</th><th>Policy</th><th>Expires</th><th>Action</th></tr>{approvals}</table>
<h2>Critic objections</h2><table><tr><th>Category</th><th>Claim</th><th>Reason</th><th>Action</th></tr>{objections}</table>
<h2>Adaptive actions</h2><table><tr><th>Type</th><th>Rationale</th><th>Action</th></tr>{actions_html}</table>
<h2>Reports</h2><table><tr><th>Title</th><th>Lifecycle</th><th>Profile</th><th>Revisions</th><th>Revise</th></tr>{reports}</table>
<h2>Learning knowledge</h2><table><tr><th>Title</th><th>Layer</th><th>Confidence</th><th>Feedback</th></tr>{knowledge}</table>
<h2>Learning feedback</h2><table><tr><th>Decision</th><th>Knowledge</th><th>Reason</th></tr>{feedback_rows}</table>
<h2>Learning recommendations</h2><ul>{recommendation_html}</ul>
<h2>Recovery</h2><table><tr><th>Task</th><th>State</th></tr>{recovery}</table>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="status"><button>Status</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="pause"><button>Pause</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="resume"><button>Resume</button></form>
</body></html>"""
