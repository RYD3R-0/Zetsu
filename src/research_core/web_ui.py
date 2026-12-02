"""Loopback-only interactive researcher control center (mock-only)."""
from __future__ import annotations

import html
import json
import secrets
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from research_core.store import Store


class WebControlCenter:
    def __init__(self, system: dict[str, object], store: Store):
        self.system = system
        self.store = store
        self.sessions: dict[str, tuple[str, str]] = {}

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
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(encoded)

            def _session(self):
                header = self.headers.get("Cookie", "")
                jar = cookies.SimpleCookie()
                try:
                    jar.load(header)
                except cookies.CookieError:
                    return None
                if "zetsu_browser" not in jar:
                    return None
                return center.sessions.get(jar["zetsu_browser"].value)

            def do_GET(self):
                path = self.path.split("?", 1)[0]
                session = self._session()
                if path == "/api/state":
                    if session is None:
                        self._send(401, '{"error":"authentication required"}', "application/json")
                        return
                    session_id, _ = session
                    record = center.store.get_researcher_session(session_id)
                    if record is None:
                        self._send(401, '{"error":"session unavailable"}', "application/json")
                        return
                    summary = center.system["dashboard"].summary(str(record["engagement_id"]))
                    self._send(200, json.dumps(summary, default=str), "application/json")
                    return
                if session is None:
                    self._send(
                        200,
                        """<!doctype html><meta charset="utf-8">
<h1>Zetsu control center — local login</h1>
<p>Loopback-only mock dashboard. Enter a durable researcher session.</p>
<form method="post" action="/login">
<label>Session ID <input name="session_id" size="50"></label><br>
<label>Identity token <input name="token" type="password" size="50"></label><br>
<button>Open session</button></form>""",
                    )
                    return
                session_id, _token = session
                record = center.store.get_researcher_session(session_id)
                if record is None:
                    self._send(401, "Session unavailable")
                    return
                summary = center.system["dashboard"].summary(str(record["engagement_id"]))
                self._send(200, center._render(summary, session_id))
                return

            def do_POST(self):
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
                    center.sessions[cookie_value] = (
                        form.get("session_id", ""),
                        form.get("token", ""),
                    )
                    self._send(
                        303,
                        "",
                        extra={
                            "Location": "/",
                            "Set-Cookie": "zetsu_browser="
                            + cookie_value
                            + "; HttpOnly; SameSite=Strict; Path=/",
                        },
                    )
                    return
                session = self._session()
                if session is None:
                    self._send(401, "Authentication required")
                    return
                session_id, token = session
                record = center.store.get_researcher_session(session_id)
                if record is None:
                    self._send(401, "Session unavailable")
                    return
                engagement_id = str(record["engagement_id"])
                try:
                    center._dispatch(engagement_id, session_id, token, form)
                except Exception as exc:
                    self._send(
                        400,
                        html.escape(f"Action rejected: {type(exc).__name__}: {exc}"),
                    )
                    return
                self._send(303, "", extra={"Location": "/"})

        return ThreadingHTTPServer((host, port), Handler)

    def _dispatch(self, engagement_id, session_id, token, form):
        action = form.get("action", "")
        if action == "command":
            self.system["researcher_sessions"].execute(
                session_id, token=token, command=form.get("command", "status")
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
        raise ValueError("Unsupported browser action")

    def _render(self, summary: dict, session_id: str) -> str:
        counts = summary["counts"]
        rows = "".join(
            f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value))}</td></tr>"
            for key, value in counts.items()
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
        approvals = "".join(
            """<tr><td>{id}</td><td>{version}</td><td>
<form method="post" action="/action"><input type="hidden" name="action" value="approve">
<input type="hidden" name="approval_id" value="{id}"><button>Approve</button></form>
<form method="post" action="/action"><input type="hidden" name="action" value="reject">
<input type="hidden" name="approval_id" value="{id}"><button>Reject</button></form>
</td></tr>""".format(id=html.escape(str(item["approval_id"])), version=html.escape(str(item["policy_version"])))
            for item in summary["approval_details"]
        )
        objections = "".join(
            """<tr><td>{category}</td><td>{claim}</td><td>{reason}</td><td>
<form method="post" action="/action"><input type="hidden" name="action" value="resolve-objection">
<input type="hidden" name="objection_id" value="{id}">
<input name="resolution" placeholder="Resolution"><button>Resolve</button></form>
</td></tr>""".format(
                category=html.escape(str(item["category"])),
                claim=html.escape(str(item["claim"])),
                reason=html.escape(str(item["reason"])),
                id=html.escape(str(item["objection_id"])),
            )
            for item in summary["open_objections"]
        )
        actions = "".join(
            """<tr><td>{type}</td><td>{rationale}</td><td>
<form method="post" action="/action"><input type="hidden" name="action" value="revise-action">
<input type="hidden" name="action_id" value="{id}">
<input name="claim" placeholder="Narrowed claim">
<input name="confidence" value="MEDIUM" size="8">
<input name="rationale" placeholder="Rationale">
<button>Revise</button></form></td></tr>""".format(
                type=html.escape(str(item["action_type"])),
                rationale=html.escape(str(item["rationale"])),
                id=html.escape(str(item["action_id"])),
            )
            for item in summary["adaptive_actions"]
        )
        feedback = "".join(
            "<tr><td>{decision}</td><td>{knowledge}</td><td>{reason}</td></tr>".format(
                decision=html.escape(str(item["decision"])),
                knowledge=html.escape(str(item["knowledge_id"])),
                reason=html.escape(str(item["reason"])),
            )
            for item in summary["learning_feedback"]
        )
        reports = "".join(
            """<tr><td>{title}</td><td>{lifecycle}</td><td>{profile}</td><td>{revisions}</td><td>
<form method="post" action="/action"><input type="hidden" name="action" value="revise-report">
<input type="hidden" name="report_id" value="{id}">
<textarea name="body" rows="3" cols="40"></textarea>
<input name="reason" placeholder="Revision reason"><button>Revise</button></form>
</td></tr>""".format(
                title=html.escape(str(item["title"])),
                lifecycle=html.escape(str(item["lifecycle"])),
                profile=html.escape(str(item.get("profile", "default"))),
                revisions=html.escape(str(item.get("revision_count", 1))),
                id=html.escape(str(item["report_id"])),
            )
            for item in summary["report_details"]
        )
        knowledge_rows = "".join(
            """<tr><td>{title}</td><td>{layer}</td><td>{confidence}</td><td>
<form method="post" action="/action"><input type="hidden" name="action" value="feedback">
<input type="hidden" name="knowledge_id" value="{id}">
<select name="decision"><option>ACCEPTED</option><option>REJECTED</option></select>
<input name="reason" placeholder="Reason"><button>Record</button></form>
</td></tr>""".format(
                title=html.escape(str(item["title"])),
                layer=html.escape(str(item["layer"])),
                confidence=html.escape(str(item["confidence"])),
                id=html.escape(str(item["knowledge_id"])),
            )
            for item in summary["knowledge_details"]
        )
        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>Zetsu control center</title>
<style>body{{font-family:system-ui;margin:2rem}}table{{border-collapse:collapse}}
th,td{{border:1px solid #bbb;padding:.3rem .5rem;text-align:left}}</style></head><body>
<h1>Zetsu — loopback Mock-Only control center</h1>
<p class="banner">Session {html.escape(session_id)} — authenticated local actions only.
Raw Evidence is not displayed.</p>
<table>{rows}</table>
<h2>Hypotheses</h2><table><tr><th>Title</th><th>Mode</th><th>Confidence</th><th>Lifecycle</th><th>Conclusion</th></tr>{hypotheses}</table>
<h2>Approvals</h2><table><tr><th>Approval</th><th>Policy</th><th>Actions</th></tr>{approvals}</table>
<h2>Open objections</h2><table><tr><th>Category</th><th>Claim</th><th>Reason</th><th>Action</th></tr>{objections}</table>
<h2>Adaptive actions</h2><table><tr><th>Type</th><th>Rationale</th><th>Action</th></tr>{actions}</table>
<h2>Reports</h2><table><tr><th>Title</th><th>Lifecycle</th><th>Profile</th><th>Revisions</th><th>Revision action</th></tr>{reports}</table>
<h2>Learning knowledge</h2><table><tr><th>Title</th><th>Layer</th><th>Confidence</th><th>Feedback action</th></tr>{knowledge_rows}</table>
<h2>Learning feedback</h2><table><tr><th>Decision</th><th>Knowledge</th><th>Reason</th></tr>{feedback}</table>
<form method="post" action="/action"><input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="status"><button>Status</button></form>
<form method="post" action="/action"><input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="pause"><button>Pause</button></form>
<form method="post" action="/action"><input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="resume"><button>Resume</button></form>
</body></html>"""
