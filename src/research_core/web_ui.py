"""Loopback-only interactive researcher control center (mock-only)."""
from __future__ import annotations

import html
import json
import secrets
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlparse

from research_core.app_pages import AppPages, error_page
from research_core.store import Store

_SESSION_TTL = 8 * 60 * 60

# How many times one launch link may be redeemed. Small and deliberate: see
# `_accept_capability` for why single-use was the wrong choice.
_LAUNCH_LINK_USES = 5
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


# Commands a researcher may issue for the running runtime. Deliberately a closed
# set: an open string would let the dashboard ask the runtime to do something no
# component implements, and the failure would surface as a silent no-op.
_RUNTIME_COMMAND_KINDS = frozenset(
    {
        "PAUSE_TASKS",
        "RESUME_TASKS",
        "CANCEL_TASK",
        "RETRY_TASK",
        "REQUEST_RECON",
        "REQUEST_PAUSE_ENGAGEMENT",
        "REQUEST_RESUME_ENGAGEMENT",
    }
)


class ControlTaskRefused(ValueError):
    """A control operation was refused; the handler redirects with the reason.

    Raised from `_dispatch`, which has no response object, and caught where the
    response is written. Distinct from a bare ValueError so the handler can render
    it as a banner on the agent page rather than a generic rejection document.
    """

    def __init__(self, message: str, *, specialist_id: str = "") -> None:
        super().__init__(message)
        self.specialist_id = specialist_id


def _int_param(raw: str, *, default: int) -> int:
    """Parse an integer query parameter, failing closed to the default.

    A malformed value must not raise inside a view: the page is a read path and a
    hand-edited URL should degrade to the default, not produce a 500. Negative and
    out-of-range values are *not* rejected here -- `rotation` wraps modulo 360 in
    the page, so clamping at the route would disagree with the page's own rule.
    """
    try:
        return int(str(raw).strip() or default)
    except (TypeError, ValueError):
        return default


def _refresh_param(raw: str) -> int:
    """Parse the auto-refresh interval.

    `Off` is 0 and must stay 0: an earlier version clamped a zero interval up to
    one second, which turned "no refresh" into a request loop. A positive value is
    capped so a hand-edited URL cannot ask for a sub-second reload.
    """
    value = _int_param(raw, default=0)
    if value <= 0:
        return 0
    return min(value, 60)


def pages_context(center: "WebControlCenter", engagement_id: str) -> dict | None:
    """Minimal engagement view for an error page header."""
    engagement = center.store.get_engagement(engagement_id)
    if engagement is None:
        return None
    return {
        "name": engagement.name,
        "state": engagement.state.value,
        "policy_version": engagement.policy_version,
    }


class WebControlCenter:
    def __init__(self, system: dict[str, object], store: Store):
        self.system = system
        self.store = store
        self.sessions: dict[str, dict[str, object]] = {}
        # One-time launch tokens: token -> {session_id, token, expires_at}.
        # In memory, like the sessions they mint. A capability that outlived the
        # process would be a way in to a console that no longer exists.
        self.capabilities: dict[str, dict[str, object]] = {}

    def launch_url(
        self,
        *,
        session_id: str,
        token: str,
        host: str,
        port: int,
        path: str = "/overview",
        ttl_seconds: int = 900,
    ) -> str:
        """Mint a one-time link that opens the console already signed in.

        This is the whole point of the integration: Zetsu knows which engagement and
        researcher it is running for, so it can hand the researcher a link straight to
        their own live system. Making them copy a token from a terminal into a form
        adds a step without adding a guard.

        The link is a *capability*: unguessable, bounded-use, short-lived, and exchanged
        for a SameSite=Strict cookie on first use. Anyone who can see the terminal it
        was printed in can already drive Zetsu, so the token is not protecting against
        that person; it is protecting against another local process that scanned the
        port, and against a URL leaking through history or a Referer.
        """
        capability = secrets.token_urlsafe(32)
        self.capabilities[capability] = {
            "session_id": session_id,
            "token": token,
            "expires_at": time.time() + max(30, int(ttl_seconds)),
            # Enough for a prefetch, a reload and a second tab; not enough to be worth
            # scanning for.
            "uses_remaining": _LAUNCH_LINK_USES,
        }
        # A single stale link is a minor leak; a growing table of them in a long-lived
        # process is not. Bounded, oldest first.
        if len(self.capabilities) > 32:
            for stale in sorted(
                self.capabilities,
                key=lambda key: float(self.capabilities[key]["expires_at"]),
            )[: len(self.capabilities) - 32]:
                self.capabilities.pop(stale, None)
        return f"http://{host}:{port}{path}?t={capability}"

    def create_server(self, host: str = "127.0.0.1", port: int = 0) -> ThreadingHTTPServer:
        if host not in _LOOPBACK_HOSTS:
            raise ValueError("The researcher control center is loopback-only")
        center = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(
                self,
                status,
                body,
                content_type="text/html; charset=utf-8",
                extra=None,
            ):
                # The nonce exists only here, so this is the only place it is applied.
                # A page that needs script carries `{{ZETSU_NONCE}}`; a page that does
                # not need script carries nothing and never gets `script-src`, so a
                # template mistake cannot quietly widen the policy.
                needs_script = "{{ZETSU_NONCE}}" in body
                nonce = self._script_nonce() if needs_script else ""
                if needs_script:
                    body = body.replace("{{ZETSU_NONCE}}", nonce)
                encoded = body.encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Pragma", "no-cache")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "no-referrer")
                # The console needs a live connection to the running system, which
                # requires script. The policy is tightened rather than loosened:
                #
                #   * no `unsafe-inline` for script -- every script must carry the
                #     per-response nonce, so an injected `<script>` cannot execute;
                #   * `connect-src 'self'` so the event stream can only reach this
                #     origin, never a third party;
                #   * `default-src 'none'` still blocks frames, fonts, images, and
                #     every other subresource.
                #
                # A nonce is generated per response and is unguessable, which is what
                # makes this stronger than the blanket `default-src 'none'` it
                # replaces: that blocked our own script too, so the previous pages
                # could not be live at all. Pages that need no script still receive
                # no `script-src` at all.
                policy = "default-src 'none'; "
                if nonce:
                    policy += f"script-src 'nonce-{nonce}'; connect-src 'self'; "
                policy += (
                    "style-src 'unsafe-inline'; "
                    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
                )
                self.send_header("Content-Security-Policy", policy)
                for key, value in (extra or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                if getattr(self, "_suppress_body", False):
                    return
                try:
                    self.wfile.write(encoded)
                except (BrokenPipeError, ConnectionResetError):
                    # The client closed before the response was written: a cancelled
                    # navigation, a reconnecting tab, or a scripted client that stopped
                    # reading. None of those is a server fault, and a traceback per
                    # cancelled page load makes a real error indistinguishable from a
                    # closed tab in the log.
                    self.close_connection = True

            def _host_ok(self):
                """Whether the Host header names this loopback console.

                Accepts any loopback spelling of the bound port rather than only the
                bind address: `localhost` and `127.0.0.1` are the same machine, and
                requiring the literal one would reject a researcher who typed the
                other. A non-loopback Host is refused, which is the DNS-rebinding
                guard this exists for.
                """
                host_header = self.headers.get("Host")
                if host_header is None:
                    return True
                _host, port = self.server.server_address
                value = host_header.lower().strip()
                return value in {
                    f"127.0.0.1:{port}",
                    f"localhost:{port}",
                    f"[::1]:{port}",
                    f"::1:{port}",
                }

            def _origin_ok(self):
                """Whether a state-changing request's Origin is this console.

                The check exists to stop a page from another site posting to the
                console: such a page carries its own origin, which is not loopback. It
                must *not* depend on the address the server happened to bind to, or a
                researcher who opens `localhost` while the server bound `127.0.0.1`
                is rejected on their own machine -- the same origin reached by another
                of its names.

                So the test is: loopback host, and this port. Not a specific literal.
                Port matching still matters, because another loopback service on a
                different port is a different origin and has no business posting here.
                """
                origin = self.headers.get("Origin")
                if origin is None:
                    # A same-origin form post from an older browser omits Origin; the
                    # session cookie is SameSite=Strict and the Host is pinned, so this
                    # is not a cross-site path.
                    return True
                from urllib.parse import urlparse

                _host, port = self.server.server_address
                parsed = urlparse(origin)
                if parsed.scheme != "http":
                    # The console is plain HTTP on loopback. An https origin is some
                    # other service and is not this page.
                    return False
                if parsed.port != port:
                    return False
                return parsed.hostname in {"127.0.0.1", "localhost", "::1"}

            def _stream_events(self, center, engagement_id, cursor):
                """Stream persisted events as server-sent events.

                Delivery is at-least-once by design: the client sends `Last-Event-ID`
                (or `?after=`) and the server replays from there, so a dropped
                connection loses nothing and a duplicate is the client's to ignore.
                Exactly-once over a browser connection is not achievable, and claiming
                it would be the kind of false guarantee this project avoids.

                The loop is bounded by an idle timeout rather than unbounded: a browser
                tab left open on a dead system must not hold a thread forever.
                """
                import time as _time

                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.close_connection = True

                deadline = _time.monotonic() + 25.0
                last = int(cursor)

                class _ClientGone(Exception):
                    """The browser closed the connection. Normal, not an error."""

                def emit(chunk: str) -> None:
                    # A closed tab, a reconnecting client and a network blip all
                    # raise here. None of them is a server fault, and letting the
                    # exception escape printed a traceback for every page the
                    # researcher navigated away from.
                    try:
                        self.wfile.write(chunk.encode("utf-8"))
                        self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError) as exc:
                        raise _ClientGone from exc

                try:
                    self._stream_events_loop(
                        center, engagement_id, last, deadline, emit
                    )
                except _ClientGone:
                    return

            def _stream_events_loop(
                self, center, engagement_id, last, deadline, emit
            ) -> None:
                """The read loop, separated so the caller owns the disconnect handling."""
                import json as _json
                import time as _time

                emit(": connected\n\n")
                while _time.monotonic() < deadline:
                    try:
                        batch = center.store.events_after(
                            engagement_id, last, limit=100
                        )
                    except Exception:
                        # A store that is briefly unavailable must not kill the
                        # stream silently; report it and let the client reconnect.
                        emit("event: error\ndata: {}\n\n")
                        break
                    if not batch:
                        emit(": keepalive\n\n")
                        _time.sleep(0.4)
                        continue
                    for item in batch:
                        last = int(item["event_rowid"])
                        payload = {
                            "id": last,
                            "type": str(item.get("event_type", "")),
                            "aggregate": {
                                "type": str(item.get("aggregate_type", "")),
                                "id": str(item.get("aggregate_id", "")),
                            },
                            "at": str(item.get("occurred_at", "")),
                            "payload": item.get("payload")
                            if isinstance(item.get("payload"), dict)
                            else _json.loads(str(item.get("payload_json") or "{}")),
                        }
                        emit(
                            f"id: {last}\nevent: zetsu\n"
                            f"data: {_json.dumps(payload, sort_keys=True)}\n\n"
                        )
                emit("event: closed\ndata: {}\n\n")

            def _script_nonce(self) -> str:
                """A fresh, unguessable nonce for this response.

                Per response, not per session: reusing a nonce across responses would
                let a script learned from one page authorise itself on another.
                """
                import secrets

                return secrets.token_urlsafe(18)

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
                record = center.store.get_researcher_session(
                    str(session["session_id"])
                )
                if record is None or record["state"] != "ACTIVE":
                    center.sessions.pop(cookie_value, None)
                    return cookie_value, None
                return cookie_value, session

            @staticmethod
            def _clear_cookie():
                return "zetsu_browser=; Max-Age=0; HttpOnly; SameSite=Strict; Path=/"

            def _accept_capability(self, query) -> bool:
                """Redeem a launch token from the URL, if one is present.

                Zetsu starts this console itself, under the CLI or under OpenCode, and
                it knows which engagement and researcher that process is working for.
                Making the researcher copy a token out of a terminal into a form proves
                nothing -- whoever can read that terminal can already drive Zetsu -- it
                only adds a step between them and their own system.

                The thing that *does* need proving is that the browser is the one the
                researcher opened, rather than some other local process that scanned
                the port. That is what the token is: an unguessable capability in the
                link Zetsu printed. Exchanging it for a SameSite=Strict cookie and
                redirecting to the clean URL keeps it out of history and out of any
                subsequent Referer.

                A token is bounded-use and short-lived; a stale one lands on the
                "link expired" page with the reason, rather than silently failing.
                """
                token = str(query.get("t") or "").strip()
                if not token:
                    return False
                entry = center.capabilities.get(token)
                if entry is None:
                    return False
                if time.time() > float(entry["expires_at"]):
                    center.capabilities.pop(token, None)
                    return False
                # Bounded multi-use, not single-use. A single-use link is broken by
                # ordinary browser behaviour: a prefetch, a double click, or opening the
                # same URL in a second tab consumes it and leaves the researcher on a
                # page telling them to start over. The token's job is to stop *another
                # process that scanned the port*, and that process does not have the
                # token on its first attempt either -- so a small number of uses costs
                # nothing and removes a real failure mode. The count is what keeps it
                # bounded; the TTL is what keeps it short.
                entry["uses_remaining"] = int(entry.get("uses_remaining", 1)) - 1
                if entry["uses_remaining"] <= 0:
                    center.capabilities.pop(token, None)
                cookie_value = secrets.token_urlsafe(32)
                center.sessions[cookie_value] = {
                    "session_id": entry["session_id"],
                    "token": entry["token"],
                    "csrf": secrets.token_urlsafe(24),
                    "issued": time.time(),
                }
                # Redirect to the same path without the token, so a refresh or a
                # bookmark does not replay it and a shared URL does not carry it.
                target = self.path.split("?", 1)[0] or "/"
                self._send(
                    303,
                    "",
                    extra={
                        "Location": target,
                        "Set-Cookie": "zetsu_browser="
                        + cookie_value
                        + "; Max-Age="
                        + str(_SESSION_TTL)
                        + "; HttpOnly; SameSite=Strict; Path=/",
                    },
                )
                return True

            def do_GET(self):
                # HEAD reuses GET routing, but suppression must not leak into a
                # later request on the same connection.
                self._suppress_body = bool(getattr(self, "_head_only", False))
                self._head_only = False
                if not self._host_ok():
                    self._send(403, "Host rejected")
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                query = {
                    key: values[-1] for key, values in parse_qs(parsed.query).items()
                }
                cookie_value, session = self._browser_session()
                if path == "/logout":
                    if cookie_value:
                        center.sessions.pop(cookie_value, None)
                    self._send(
                        303,
                        "",
                        extra={
                            "Location": "/",
                            "Set-Cookie": self._clear_cookie(),
                        },
                    )
                    return
                if path in {"/health", "/healthz"}:
                    try:
                        health = center.system["health"].summary()
                        adapters = center.system.get("adapters")
                        boundary = (
                            adapters.assert_mock_only() if adapters is not None else {}
                        )
                        payload = {
                            "status": health.get("status", "UNKNOWN"),
                            # `mock_only` is "no default selection is a real adapter";
                            # `external_ready` lists capabilities that exist but are not
                            # defaults; `execution_enabled` is the exposure, and must be
                            # empty. Reporting only the first two let a reader mistake a
                            # registered capability for an enabled one.
                            "mock_only": bool(boundary.get("mock_only", False)),
                            "external_ready": boundary.get("ready_adapters", []),
                            "execution_enabled": boundary.get("execution_enabled", []),
                        }
                        self._send(
                            200,
                            json.dumps(payload),
                            "application/json",
                        )
                    except Exception:
                        self._send(
                            503,
                            '{"status":"ERROR"}',
                            "application/json",
                        )
                    return
                if path == "/api/events":
                    # Server-sent events over the persisted event table. The cursor is
                    # the rowid, which is monotonic and survives a restart, so a client
                    # that reconnects with its last id receives exactly what it missed
                    # and nothing twice.
                    if session is None:
                        self._send(
                            401, '{"error":"authentication required"}', "application/json"
                        )
                        return
                    record = center.store.get_researcher_session(
                        str(session["session_id"])
                    )
                    if record is None or record["state"] != "ACTIVE":
                        self._send(
                            401, '{"error":"session unavailable"}', "application/json"
                        )
                        return
                    engagement_id = str(record["engagement_id"])
                    raw_after = str(query.get("after", "0")).strip()
                    if raw_after == "latest":
                        # "From now on": the head of the log, not its beginning. A live
                        # view that replays a multi-day history before showing anything
                        # current is a view of the past.
                        cursor = center.store.latest_event_rowid(engagement_id)
                    else:
                        try:
                            cursor = int(raw_after or 0)
                        except (TypeError, ValueError):
                            cursor = 0
                    return self._stream_events(center, engagement_id, cursor)

                if path == "/api/graph":
                    # The same graph the case board renders, for a client that wants to
                    # lay it out itself. Read-only, scoped to the session's engagement,
                    # and built from the same projection -- a second graph builder would
                    # eventually disagree with the first.
                    if session is None:
                        self._send(
                            401, '{"error":"authentication required"}', "application/json"
                        )
                        return
                    record = center.store.get_researcher_session(
                        str(session["session_id"])
                    )
                    if record is None or record["state"] != "ACTIVE":
                        self._send(
                            401, '{"error":"session unavailable"}', "application/json"
                        )
                        return
                    from research_core.investigation_graph import InvestigationGraph

                    engagement_id = str(record["engagement_id"])
                    focus = (query.get("focus") or "").strip()
                    try:
                        graph_builder = InvestigationGraph(center.store)
                        payload = (
                            graph_builder.thread(engagement_id, focus)
                            if focus
                            else graph_builder.build(engagement_id)
                        )
                    except KeyError as exc:
                        self._send(
                            404,
                            json.dumps({"error": str(exc)}),
                            "application/json",
                        )
                        return
                    self._send(
                        200, json.dumps(payload, default=str), "application/json"
                    )
                    return

                if path == "/api/state":
                    if session is None:
                        self._send(
                            401,
                            '{"error":"authentication required"}',
                            "application/json",
                        )
                        return
                    record = center.store.get_researcher_session(
                        str(session["session_id"])
                    )
                    if record is None or record["state"] != "ACTIVE":
                        self._send(
                            401, '{"error":"session unavailable"}', "application/json"
                        )
                        return
                    summary = center.system["dashboard"].summary(
                        str(record["engagement_id"])
                    )
                    self._send(
                        200, json.dumps(summary, default=str), "application/json"
                    )
                    return
                if path == "/api/live":
                    if session is None:
                        self._send(
                            401, '{"error":"authentication required"}', "application/json"
                        )
                        return
                    record = center.store.get_researcher_session(
                        str(session["session_id"])
                    )
                    if record is None or record["state"] != "ACTIVE":
                        self._send(
                            401, '{"error":"session unavailable"}', "application/json"
                        )
                        return
                    from research_core import live_transport
                    from research_core.program_policy import ProgramPolicyIngestor

                    engagement_id = str(record["engagement_id"])
                    active_policy = ProgramPolicyIngestor(center.store).active_policy(
                        engagement_id
                    )
                    pending = center.system["dashboard"].pending_approvals(
                        engagement_id
                    )
                    operations = list(
                        reversed(
                            center.store.list_execution_operations(engagement_id)
                        )
                    )[:25]
                    self._send(
                        200,
                        json.dumps(
                            {
                                "engagement_id": engagement_id,
                                "live_transport_enabled": bool(
                                    live_transport.LIVE_TRANSPORT_ENABLED
                                ),
                                "read_only_methods": sorted(
                                    live_transport.READ_ONLY_METHODS
                                ),
                                "state_changing_methods": sorted(
                                    live_transport.STATE_CHANGING_METHODS
                                ),
                                "program_policy_active": active_policy is not None,
                                "program_policy_name": str(
                                    (active_policy or {}).get("program_name") or ""
                                ),
                                "pending_approvals": len(pending),
                                "recent_operations": [
                                    {
                                        "operation_id": str(item.get("operation_id") or ""),
                                        "method": str(item.get("method") or ""),
                                        "operation_class": str(
                                            item.get("operation_class") or ""
                                        ),
                                        "execution_status": str(
                                            item.get("execution_status") or ""
                                        ),
                                        "policy_outcome": str(
                                            item.get("policy_outcome") or ""
                                        ),
                                        "evidence_id": item.get("evidence_id"),
                                        "created_at": str(item.get("created_at") or ""),
                                    }
                                    for item in operations
                                ],
                            },
                            default=str,
                            sort_keys=True,
                        ),
                        "application/json",
                    )
                    return
                if path == "/api/findings":
                    # Read-only, engagement-scoped finding metadata for local
                    # automation. Unlike /api/state it is bounded to findings and
                    # carries no Evidence content or credentials.
                    if session is None:
                        self._send(
                            401,
                            '{"error":"authentication required"}',
                            "application/json",
                        )
                        return
                    record = center.store.get_researcher_session(
                        str(session["session_id"])
                    )
                    if record is None or record["state"] != "ACTIVE":
                        self._send(
                            401, '{"error":"session unavailable"}', "application/json"
                        )
                        return
                    from research_core.risk import RISK_BANDS

                    engagement_id = str(record["engagement_id"])
                    summary = center.system["dashboard"].summary(engagement_id)
                    risk_filter = str(query.get("risk", "")).strip().upper()
                    if risk_filter and risk_filter not in RISK_BANDS:
                        self._send(
                            400,
                            json.dumps(
                                {
                                    "error": "unknown risk band",
                                    "allowed": list(RISK_BANDS),
                                },
                                sort_keys=True,
                            ),
                            "application/json",
                        )
                        return
                    class_filter = str(query.get("class", "")).strip()
                    rows = []
                    for item in summary.get("finding_details") or []:
                        if not isinstance(item, dict):
                            continue
                        band = str(item.get("risk") or "").upper()
                        if risk_filter and band != risk_filter:
                            continue
                        if (
                            class_filter
                            and str(item.get("vulnerability_class") or "")
                            != class_filter
                        ):
                            continue
                        rows.append(
                            {
                                "finding_id": str(item.get("finding_id") or ""),
                                "hypothesis_id": str(
                                    item.get("hypothesis_id") or ""
                                ),
                                "title": str(item.get("title") or ""),
                                "vulnerability_class": str(
                                    item.get("vulnerability_class") or ""
                                ),
                                "subclass_id": str(item.get("subclass_id") or ""),
                                "risk": band,
                                "qualification": str(
                                    item.get("qualification") or ""
                                ),
                            }
                        )
                    self._send(
                        200,
                        json.dumps(
                            {
                                "engagement_id": engagement_id,
                                "count": len(rows),
                                "findings": rows,
                            },
                            sort_keys=True,
                        ),
                        "application/json",
                    )
                    return
                if session is None and self._accept_capability(query):
                    # A launch link from Zetsu itself: exchanged for a cookie and
                    # redirected, so the token is not left in the address bar.
                    return
                if session is None:
                    self._send(200, center._login_page())
                    return
                record = center.store.get_researcher_session(
                    str(session["session_id"])
                )
                if record is None or record["state"] != "ACTIVE":
                    self._send(401, "Session unavailable")
                    return
                engagement_id = str(record["engagement_id"])
                csrf = str(session["csrf"])
                if path == "/report":
                    download_value = str(query.get("download", "")).strip().lower()
                    if download_value in {
                        "md",
                        "markdown",
                        "json",
                        "html",
                        "pdf",
                        "sarif",
                        "csv",
                        "junit",
                    }:
                        report_id = str(query.get("report_id", ""))
                        report = center.store.get_report(report_id)
                        if (
                            report is None
                            or str(report.get("engagement_id")) != engagement_id
                        ):
                            self._send(404, "Report unavailable")
                            return
                        from research_core.report_formats import export_report

                        requested = "markdown" if download_value == "md" else download_value
                        finding = center.store.get_finding(
                            str(report.get("finding_id") or "")
                        ) or {}
                        triage = center.store.get_finding_triage(
                            str(report.get("finding_id") or "")
                        )
                        rendered = export_report(report, finding, triage, requested)
                        safe_id = "".join(
                            character
                            for character in report_id
                            if character.isalnum() or character in "-_"
                        ) or "report"
                        self._send(
                            200,
                            rendered.content,
                            rendered.media_type,
                            extra={
                                "Content-Disposition": (
                                    f'attachment; filename="zetsu-report-{safe_id}.'
                                    f'{rendered.extension}"'
                                )
                            },
                        )
                        return
                    try:
                        body = center._report_page(
                            engagement_id,
                            query.get("report_id", ""),
                            query.get("from", ""),
                            query.get("to", ""),
                            csrf,
                            session_id=str(session["session_id"]),
                        )
                    except (KeyError, ValueError, PermissionError) as exc:
                        self._send(404, html.escape(f"Report unavailable: {exc}"))
                        return
                    self._send(200, body)
                    return
                if path == "/hypothesis":
                    try:
                        body = center._hypothesis_page(
                            engagement_id,
                            query.get("hypothesis_id", ""),
                            csrf,
                            session_id=str(session["session_id"]),
                        )
                    except (KeyError, ValueError, PermissionError) as exc:
                        self._send(404, html.escape(f"Hypothesis unavailable: {exc}"))
                        return
                    self._send(200, body)
                    return
                if path == "/investigation":
                    try:
                        body = center._investigation_page(
                            engagement_id,
                            query.get("investigation_id", ""),
                            csrf,
                            session_id=str(session["session_id"]),
                        )
                    except (KeyError, ValueError, PermissionError) as exc:
                        self._send(
                            404, html.escape(f"Investigation unavailable: {exc}")
                        )
                        return
                    self._send(200, body)
                    return
                if path == "/learning":
                    try:
                        body = center._learning_page(
                            engagement_id,
                            query.get("investigation_id", ""),
                            query.get("hypothesis_id", ""),
                            csrf,
                            session_id=str(session["session_id"]),
                        )
                    except (KeyError, ValueError, PermissionError) as exc:
                        self._send(404, html.escape(f"Learning view unavailable: {exc}"))
                        return
                    self._send(200, body)
                    return
                pages = AppPages(center.system, center.store)
                notice = (query.get("notice") or "")[:200]
                error = (query.get("error") or "")[:200]
                session_id = str(session["session_id"])
                summary = None

                def current_summary():
                    nonlocal summary
                    if summary is None:
                        summary = center.system["dashboard"].summary(engagement_id)
                    return summary

                try:
                    if path == "/search":
                        self._send(
                            200,
                            pages.search(
                                current_summary(),
                                query=query.get("q", ""),
                                session_id=session_id,
                            ),
                        )
                        return
                    if path == "/live":
                        self._send(
                            200,
                            pages.live(
                                current_summary(),
                                csrf=csrf,
                                session_id=session_id,
                                notice=notice,
                                error=error,
                            ),
                        )
                        return
                    if path == "/overview":
                        self._send(
                            200,
                            pages.overview(
                                current_summary(),
                                csrf=csrf,
                                session_id=session_id,
                                notice=notice,
                                error=error,
                            ),
                        )
                        return
                    if path == "/phases":
                        self._send(
                            200,
                            pages.phases(
                                current_summary(), session_id=session_id
                            ),
                        )
                        return
                    if path == "/engagements":
                        claims = center.system["identity_authority"].verify(
                            str(session["token"])
                        )
                        rows = center.system["engagement_console"].visible_engagements(
                            str(session["token"])
                        )
                        self._send(
                            200,
                            pages.engagements(
                                csrf=csrf,
                                session_id=session_id,
                                engagement=pages._nav_context(current_summary()),
                                rows=rows,
                                current_id=engagement_id,
                                can_switch=claims.engagement_id is None,
                                notice=notice,
                                error=error,
                            ),
                        )
                        return
                    if path == "/investigation-map":
                        self._send(
                            200,
                            pages.investigation_map(
                                current_summary(),
                                session_id=session_id,
                                expand=(query.get("expand") or "")[:16],
                                focus=(query.get("focus") or "")[:64],
                                notice=notice,
                                error=error,
                            ),
                        )
                        return
                    if path == "/investigations":
                        self._send(
                            200,
                            pages.investigations(
                                current_summary(), session_id=session_id
                            ),
                        )
                        return
                    if path == "/features":
                        self._send(
                            200,
                            pages.features(current_summary(), session_id=session_id),
                        )
                        return
                    if path == "/feature":
                        self._send(
                            200,
                            pages.feature(
                                current_summary(),
                                feature_id=query.get("feature_id", ""),
                                session_id=session_id,
                                csrf=csrf,
                            ),
                        )
                        return
                    if path == "/hypotheses":
                        self._send(
                            200,
                            pages.hypotheses(
                                current_summary(), session_id=session_id
                            ),
                        )
                        return
                    if path == "/findings":
                        self._send(
                            200,
                            pages.findings(
                                current_summary(),
                                session_id=session_id,
                                risk=query.get("risk", ""),
                                vulnerability_class=query.get("class", ""),
                            ),
                        )
                        return
                    if path == "/finding":
                        self._send(
                            200,
                            pages.finding(
                                current_summary(),
                                finding_id=query.get("finding_id", ""),
                                session_id=session_id,
                                csrf=csrf,
                            ),
                        )
                        return
                    if path == "/evidence":
                        evidence_id = query.get("evidence_id", "")
                        self._send(
                            200,
                            pages.evidence_detail(
                                current_summary(),
                                evidence_id=evidence_id,
                                session_id=session_id,
                            )
                            if evidence_id
                            else pages.evidence(
                                current_summary(), session_id=session_id
                            ),
                        )
                        return
                    if path == "/reports":
                        self._send(
                            200,
                            pages.reports(current_summary(), session_id=session_id),
                        )
                        return
                    if path == "/coverage":
                        self._send(
                            200,
                            pages.coverage(
                                current_summary(),
                                session_id=session_id,
                                csrf=csrf,
                            ),
                        )
                        return
                    if path == "/governance":
                        self._send(
                            200,
                            pages.governance(
                                current_summary(), csrf=csrf, session_id=session_id
                            ),
                        )
                        return
                    if path == "/agents":
                        from research_core.agent_pages import agents_page

                        self._send(
                            200,
                            center._layout(
                                "Agents",
                                agents_page(
                                    center.store,
                                    engagement_id,
                                    session_id=session_id,
                                    csrf=csrf,
                                    selected=query.get("agent", ""),
                                    rotation=_int_param(
                                        query.get("rot", ""), default=40
                                    ),
                                    refresh_seconds=_refresh_param(
                                        query.get("refresh", "")
                                    ),
                                ),
                                engagement=(
                                    summary_view.get("engagement")
                                    if isinstance(
                                        (summary_view := current_summary()).get(
                                            "engagement"
                                        ),
                                        dict,
                                    )
                                    else None
                                ),
                                session_id=session_id,
                                active="agents",
                                notice=notice,
                                error=error,
                            ),
                        )
                        return
                    if path == "/operations":
                        self._send(
                            200,
                            pages.operations(
                                current_summary(), csrf=csrf, session_id=session_id
                            ),
                        )
                        return
                    if path == "/settings":
                        self._send(
                            200,
                            pages.settings(
                                current_summary(), session_id=session_id
                            ),
                        )
                        return
                    if path == "/audit":
                        try:
                            page_number = int(query.get("page", "1"))
                        except ValueError:
                            page_number = 1
                        self._send(
                            200,
                            pages.audit(
                                current_summary(),
                                session_id=session_id,
                                page=page_number,
                            ),
                        )
                        return
                except PermissionError as exc:
                    self._send(
                        403,
                        error_page(
                            403,
                            f"Not permitted: {exc}",
                            engagement=pages_context(center, engagement_id),
                            session_id=session_id,
                        ),
                    )
                    return
                except (KeyError, ValueError) as exc:
                    self._send(
                        404,
                        error_page(
                            404,
                            f"View unavailable: {exc}",
                            engagement=pages_context(center, engagement_id),
                            session_id=session_id,
                        ),
                    )
                    return
                except Exception as exc:  # noqa: BLE001 - the console must not drop a connection
                    try:
                        center.store.record_event(
                            engagement_id,
                            "CONSOLE_VIEW_FAILED",
                            {"path": path, "error_class": type(exc).__name__},
                        )
                    except Exception:
                        pass
                    self._send(
                        500,
                        error_page(
                            500,
                            f"The view failed locally: {type(exc).__name__}. "
                            "No operation was executed.",
                            engagement=pages_context(center, engagement_id),
                            session_id=session_id,
                        ),
                    )
                    return
                if path != "/":
                    self._send(
                        404,
                        error_page(
                            404,
                            f"No console page exists at {path}.",
                            engagement=pages_context(center, engagement_id),
                            session_id=session_id,
                        ),
                    )
                    return
                self._send(
                    200,
                    center._render(
                        current_summary(),
                        session_id,
                        csrf,
                    ),
                )

            def do_HEAD(self):
                self._head_only = True
                self.do_GET()

            def do_OPTIONS(self):
                # There is no cross-origin support: answer the local preflight
                # with the allowed methods and deliberately omit CORS headers.
                if not self._host_ok():
                    self._send(403, "Host rejected")
                    return
                self._send(
                    204,
                    "",
                    extra={"Allow": "GET, HEAD, POST, OPTIONS"},
                )

            def do_POST(self):
                if not self._host_ok():
                    self._send(403, "Host rejected")
                    return
                if not self._origin_ok():
                    self._send(403, "Origin rejected")
                    return
                raw_length = self.headers.get("Content-Length", "0")
                try:
                    length = int(raw_length)
                except (TypeError, ValueError):
                    self._send(400, "Malformed Content-Length")
                    return
                if length < 0 or length > 1_048_576:
                    self._send(413, "Request body is too large")
                    return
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
                    durable_session = form.get("session_id", "")
                    # Prevent browser-session fixation by revoking every older
                    # cookie issued for the same durable researcher session.
                    for old_cookie, existing in list(center.sessions.items()):
                        if existing.get("session_id") == durable_session:
                            center.sessions.pop(old_cookie, None)
                    cookie_value = secrets.token_urlsafe(32)
                    center.sessions[cookie_value] = {
                        "session_id": durable_session,
                        "token": form.get("token", ""),
                        "csrf": secrets.token_urlsafe(24),
                        "issued": time.time(),
                    }
                    self._send(
                        303,
                        "",
                        extra={
                            "Location": "/overview",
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
                record = center.store.get_researcher_session(
                    str(session["session_id"])
                )
                if record is None or record["state"] != "ACTIVE":
                    self._send(401, "Session unavailable")
                    return
                engagement_id = str(record["engagement_id"])
                token = str(session["token"])
                console = center.system["engagement_console"]
                if form.get("action") in {
                    "create-engagement",
                    "switch-engagement",
                    "activate-engagement",
                    "onboard-program",
                    "approve-program",
                }:
                    action = form.get("action")
                    try:
                        if action == "create-engagement":
                            created = console.create(
                                token,
                                name=form.get("name", ""),
                                scope_text=form.get("scope", ""),
                                activate=form.get("activate") == "yes",
                                confirmation=form.get("confirmation", ""),
                            )
                            location = (
                                "/engagements?notice=Engagement+created"
                                + ("+and+activated" if created["activated"] else "")
                            )
                        elif action == "switch-engagement":
                            center.system["researcher_sessions"].switch_engagement(
                                str(session["session_id"]),
                                token=token,
                                engagement_id=form.get("engagement_id", ""),
                            )
                            location = "/overview?notice=Switched+Engagement"
                        elif action == "onboard-program":
                            onboarded = console.onboard_program(
                                token,
                                engagement_id=engagement_id,
                                name=form.get("program_name", ""),
                                platform=form.get("platform", ""),
                                source_reference=form.get("source_reference", ""),
                                roe_json=form.get("roe", "{}"),
                                approve=form.get("approve_program") == "yes",
                            )
                            location = (
                                "/engagements?notice=Program+onboarded+as+"
                                + str(onboarded["state"]).lower()
                            )
                        elif action == "approve-program":
                            console.approve_program(
                                token,
                                engagement_id=engagement_id,
                                program_id=form.get("program_id", ""),
                            )
                            location = "/engagements?notice=Program+approved"
                        else:
                            console.activate_draft(
                                token,
                                engagement_id=(
                                    form.get("engagement_id") or engagement_id
                                ),
                                confirmation=form.get("confirmation", ""),
                            )
                            location = "/engagements?notice=Engagement+activated"
                    except Exception as exc:
                        self._send(
                            400,
                            error_page(
                                400,
                                f"{type(exc).__name__}: {exc}",
                                engagement=pages_context(center, engagement_id),
                                session_id=str(session["session_id"]),
                            ),
                        )
                        return
                    self._send(303, "", extra={"Location": location})
                    return
                if form.get("action") == "preflight-report":
                    report_id = form.get("report_id", "")
                    report = center.store.get_report(report_id)
                    if report is None or report["engagement_id"] != engagement_id:
                        self._send(403, "Report is not in this Engagement")
                        return
                    try:
                        preflight = center.system["reporting"].preflight(
                            report_id,
                            body_markdown=form.get("body", ""),
                            profile=form.get("profile") or None,
                        )
                    except Exception as exc:
                        self._send(
                            400,
                            error_page(
                                400,
                                f"Preflight rejected: {type(exc).__name__}: {exc}",
                                engagement=pages_context(center, engagement_id),
                                session_id=str(session["session_id"]),
                            ),
                        )
                        return
                    self._send(
                        200,
                        center._report_page(
                            engagement_id,
                            report_id,
                            "",
                            "",
                            str(session["csrf"]),
                            preflight=preflight,
                        ),
                    )
                    return
                if form.get("action") == "close-session":
                    try:
                        center.system["researcher_sessions"].close(
                            str(session["session_id"]), token=token
                        )
                    except Exception as exc:
                        self._send(
                            400,
                            error_page(
                                400,
                                f"Action rejected: {type(exc).__name__}: {exc}",
                                engagement=pages_context(center, engagement_id),
                                session_id=str(session["session_id"]),
                            ),
                        )
                        return
                    center.sessions.pop(cookie_value, None)
                    self._send(
                        303,
                        "",
                        extra={
                            "Location": "/",
                            "Set-Cookie": self._clear_cookie(),
                        },
                    )
                    return
                try:
                    returned = center._dispatch(
                        engagement_id, str(session["session_id"]), token, form
                    )
                except ControlTaskRefused as exc:
                    location = "/agents?agent=" + quote(exc.specialist_id)
                    location += "&error=" + quote(str(exc))
                    self._send(303, "", extra={"Location": location})
                    return
                except Exception as exc:
                    self._send(
                        400,
                        error_page(
                            400,
                            f"Action rejected: {type(exc).__name__}: {exc}",
                            engagement=pages_context(center, engagement_id),
                            session_id=str(session["session_id"]),
                        ),
                    )
                    return
                chosen_action = str(form.get("action"))
                destination = returned or {
                    "run-class-fixture": "/coverage?notice=Fixture+run+completed",
                    "draft-report": "/reports?notice=Report+drafted+as+a+draft",
                    "assign-agent-model": (
                        "/agents?notice=Model+assigned&agent="
                        + quote(str(form.get("specialist_id", "")))
                    ),
                    "register-provider": "/agents?notice=Provider+registered",
                    "remove-provider": "/agents?notice=Provider+removed",
                    "control-task": (
                        "/agents?notice=Control+applied&agent="
                        + quote(str(form.get("specialist_id", "")))
                    ),
                    "clear-agent-model": (
                        "/agents?notice=Override+cleared&agent="
                        + quote(str(form.get("specialist_id", "")))
                    ),
                }.get(chosen_action, "/")
                self._send(303, "", extra={"Location": destination})

        return ThreadingHTTPServer((host, port), Handler)

    @staticmethod
    def _login_page() -> str:
        """The page shown when a browser arrives without a valid launch link.

        This is not a login form, because there is nothing here to log in with that the
        researcher does not already have: they are sitting at the machine, and the
        process that owns this console can hand them a signed link. The page says where
        to get one instead of asking them to transcribe a token.

        The manual form stays available behind an explicit disclosure, for the case
        where someone is driving the console deliberately from a session id they hold.
        """
        from research_core.live_client import static_notice

        return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Zetsu — open from your session</title>
<style>
*{{box-sizing:border-box}}
html{{background:#030507;color:#e9f2fa;
  font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;
  background-image:radial-gradient(900px 500px at 20% 0%,rgba(48,230,196,.10),transparent 62%),
    radial-gradient(700px 400px at 90% 100%,rgba(154,134,255,.10),transparent 60%)}}
.card{{width:min(560px,calc(100vw - 2rem));padding:2.2rem;border:1px solid #18222f;border-radius:16px;
  background:linear-gradient(180deg,#0e151f,#080c12);box-shadow:0 24px 70px rgba(0,0,0,.55)}}
h1{{font-size:1.15rem;letter-spacing:.01em;color:#f4fbff;margin:0 0 .55rem;font-weight:750}}
p{{font-size:.84rem;line-height:1.65;color:#96a8ba}}
code{{color:#8af3df;background:#070b11;border:1px solid #18222f;padding:.12rem .34rem;border-radius:6px;
  font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9em}}
details{{margin-top:1.5rem;border-top:1px solid #18222f;padding-top:1rem}}
summary{{cursor:pointer;font-size:.72rem;color:#96a8ba;letter-spacing:.08em;text-transform:uppercase;font-weight:650}}
summary:hover{{color:#f4fbff}}
label{{display:block;color:#96a8ba;font-size:.74rem;margin-top:.6rem}}
input{{display:block;width:100%;box-sizing:border-box;margin:.35rem 0;padding:.55rem .65rem;
  font:inherit;font-size:.8rem;background:#060a10;color:#e9f2fa;
  border:1px solid #243244;border-radius:9px}}
input:focus{{outline:none;border-color:#20b8a2;box-shadow:0 0 0 3px rgba(48,230,196,.13)}}
button{{margin-top:.65rem;font:inherit;font-size:.76rem;font-weight:700;letter-spacing:.03em;
  padding:.5rem .9rem;cursor:pointer;border-radius:9px;
  border:1px solid rgba(48,230,196,.45);background:rgba(48,230,196,.12);color:#8af3df}}
button:hover{{background:rgba(48,230,196,.2);border-color:#30e6c4}}
</style></head><body><div class="card">
{static_notice()}
<h1>Open Zetsu from its own session</h1>
<p>This console was started by a Zetsu process, and that process prints a link that
opens it already signed in. Run <code>zetsu web serve</code>, or start Zetsu from
OpenCode, and follow the URL it prints.</p>
<p>If you had a link, it may have expired: launch links are single-use and last fifteen
minutes. Start the console again for a fresh one.</p>
<details><summary>Open a session I already hold</summary>
<form method="post" action="/login">
<label>Session ID <input name="session_id" size="50"></label>
<label>Identity token <input name="token" type="password" size="50"></label>
<button>Open session</button></form>
</details>
</div></body></html>"""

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
            return_to = str(form.get("return_to") or "/governance").strip()
            if return_to not in {"/live", "/governance"}:
                return_to = "/governance"
            return return_to + "?notice=Decision+recorded"
        if action == "live-request":
            from research_core.live_request import (
                execute_live_request,
                parse_header_lines,
            )

            claims = self.system["identity_authority"].verify(token)
            if claims.role not in {"RESEARCHER", "APPROVER"}:
                raise PermissionError("Identity lacks researcher privileges")
            headers = parse_header_lines(form.get("headers", ""))
            body = str(form.get("body", "") or "").encode("utf-8")
            try:
                payload = execute_live_request(
                    store=self.store,
                    evidence_store=self.system["evidence"],
                    engagement_id=engagement_id,
                    method=str(form.get("method", "") or ""),
                    url=str(form.get("url", "") or ""),
                    purpose=str(form.get("purpose", "") or ""),
                    headers=headers,
                    body=body,
                    rollback_plan=str(form.get("rollback_plan", "") or ""),
                    approval_id=str(form.get("approval_id", "") or ""),
                    local_lab=form.get("local_lab") == "yes",
                )
            except Exception as exc:  # noqa: BLE001 - shown as a researcher-facing refusal
                return "/live?error=" + quote(
                    f"{type(exc).__name__}: {str(exc)[:220]}"
                )
            status = str(payload.get("status") or "")
            if status == "AWAITING_APPROVAL":
                notice = (
                    "Request awaiting researcher approval: "
                    + str(payload.get("approval_id") or "")
                )
                return (
                    "/live?notice="
                    + quote(notice)
                    + "&approval_id="
                    + quote(str(payload.get("approval_id") or ""))
                )
            if status == "COMPLETED":
                notice = (
                    "Live request completed; Evidence "
                    + str(payload.get("evidence_id") or "")[:8]
                )
                return (
                    "/live?notice="
                    + quote(notice)
                    + "&operation_id="
                    + quote(str(payload.get("operation_id") or ""))
                )
            return "/live?error=" + quote(
                f"Live request {status}: {payload.get('message')}"
            )
        if action == "runtime-command":
            # A command for the *running* Zetsu process. This records a request; it
            # does not claim to have performed it. The response says PENDING, and only
            # the runtime that claims and completes it can say otherwise -- which is
            # the difference between a dashboard that reports and one that lies.
            kind = str(form.get("kind", "")).strip()
            if kind not in _RUNTIME_COMMAND_KINDS:
                raise ValueError(f"Unknown runtime command {kind!r}")
            claims = self.system["identity_authority"].verify(token)
            command = self.store.issue_runtime_command(
                engagement_id,
                kind=kind,
                payload={
                    str(key): str(form.get(key, ""))
                    for key in ("task_id", "specialist_id", "note")
                    if form.get(key)
                },
                session_id=session_id,
                issued_by=str(getattr(claims, "principal_id", "") or "researcher"),
                rationale=str(form.get("rationale", "")).strip(),
            )
            # `_dispatch` has no response object: it returns a redirect target that the
            # request handler sends. The wording is "queued", never "done", because at
            # this instant nothing has been performed.
            return (
                "/agents?notice="
                + quote(f"Command {kind} queued ({str(command['command_id'])[:8]})")
                + "&agent="
                + quote(str(form.get("specialist_id", "")))
            )
        if action == "control-task":
            from research_core.agent_control import AgentControl, ControlRefused

            claims = self.system["identity_authority"].verify(token)
            # A refusal is a normal outcome of a stale page -- someone else may have
            # moved the task a moment ago -- so it is reported as a banner on the
            # agent page rather than the generic "Action rejected" 400, which loses
            # the operator's context and the reason.
            try:
                AgentControl(self.store).apply(
                    str(form.get("task_id", "")).strip(),
                    action=str(form.get("control", "")).strip(),
                    actor=str(getattr(claims, "principal_id", "") or "researcher"),
                    rationale=str(form.get("rationale", "")).strip(),
                    engagement_id=engagement_id,
                )
            except (ControlRefused, KeyError) as exc:
                # `_dispatch` has no response object; it reports by exception. The
                # handler turns this into a redirect carrying the reason, so the
                # operator stays on the agent page instead of a bare error document.
                raise ControlTaskRefused(
                    str(exc).strip() or type(exc).__name__,
                    specialist_id=str(form.get("specialist_id", "")),
                ) from exc
            return
        if action in {"register-provider", "remove-provider"}:
            from research_core.model_catalogue import (
                CatalogueRefused,
                ModelCatalogue,
            )

            catalogue = ModelCatalogue(self.store)
            claims = self.system["identity_authority"].verify(token)
            actor = str(getattr(claims, "principal_id", "") or "researcher")
            rationale = str(form.get("rationale", "")).strip()
            if action == "register-provider":
                catalogue.register_provider(
                    provider_id=str(form.get("provider_id", "")).strip(),
                    name=str(form.get("name", "")).strip(),
                    base_url=str(form.get("base_url", "")).strip(),
                    credential_env=str(form.get("credential_env", "")).strip(),
                    model_ids=[
                        item.strip()
                        for item in str(form.get("models", "")).split(",")
                        if item.strip()
                    ],
                    registered_by=actor,
                    rationale=rationale,
                )
            else:
                catalogue.remove_provider(
                    str(form.get("provider_id", "")).strip(),
                    actor=actor,
                    rationale=rationale,
                )
            return
        if action in {"assign-agent-model", "clear-agent-model"}:
            from research_core.agent_models import AgentModelAssigner

            assigner = AgentModelAssigner(self.store)
            specialist_id = str(form.get("specialist_id", "")).strip()
            rationale = str(form.get("rationale", "")).strip()
            claims = self.system["identity_authority"].verify(token)
            actor = str(getattr(claims, "principal_id", "") or "researcher")
            if action == "assign-agent-model":
                assigner.assign(
                    specialist_id,
                    model_id=str(form.get("model_id", "")).strip(),
                    assigned_by=actor,
                    rationale=rationale,
                )
            else:
                assigner.clear(
                    specialist_id, cleared_by=actor, rationale=rationale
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
                investigation_id=form.get("investigation_id") or None,
                hypothesis_id=form.get("hypothesis_id") or None,
            )
            return
        if action == "run-class-fixture":
            class_key = form.get("class_key", "")
            if not class_key:
                raise ValueError("No class fixture was selected")
            result = self.system["class_coverage"].run(
                engagement_id, class_keys=[class_key]
            )
            if result["classes_not_completed"]:
                raise ValueError(
                    "Fixture run did not complete: "
                    + ", ".join(result["classes_not_completed"])
                )
            return
        if action == "draft-report":
            finding_id = form.get("finding_id", "")
            finding = self.store.get_finding(finding_id)
            if finding is None or finding["engagement_id"] != engagement_id:
                raise PermissionError("Finding is not in this Engagement")
            self.system["reporting"].draft(
                finding_id, profile=form.get("profile") or "default"
            )
            return
        if action == "revise-report":
            report_id = form.get("report_id", "")
            report = self.store.get_report(report_id)
            if report is None or report["engagement_id"] != engagement_id:
                raise PermissionError("Report is not in this Engagement")
            if report["lifecycle"] == "SUBMITTED":
                raise ValueError("A submitted report cannot be revised")
            self.system["reporting"].revise(
                report_id,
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
        if action in {"playbook-transition", "playbook-reject"}:
            claims = self.system["identity_authority"].verify(token)
            if action == "playbook-transition":
                self.system["playbooks"].transition(
                    form.get("playbook_id", ""),
                    int(form.get("version", "0")),
                    form.get("target_status", ""),
                    actor=claims.principal_id,
                    role=claims.role,
                    rationale=form.get("rationale", ""),
                )
            else:
                self.system["playbooks"].reject(
                    form.get("playbook_id", ""),
                    int(form.get("version", "0")),
                    actor=claims.principal_id,
                    role=claims.role,
                    rationale=form.get("rationale", ""),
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

    # Rendering -----------------------------------------------------------------
    def _engagement_view(self, engagement_id: str) -> dict[str, object] | None:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            return None
        return {
            "name": engagement.name,
            "state": engagement.state.value,
            "policy_version": engagement.policy_version,
        }

    def _layout(
        self,
        title: str,
        body: str,
        *,
        engagement: dict[str, object] | None = None,
        session_id: str = "",
        active: str = "",
        notice: str = "",
        error: str = "",
        live: bool = True,
    ) -> str:
        """Wrap a page body in the shared shell.

        Every authenticated page is live by default. The shell includes the client
        that subscribes to the runtime's event stream and reconciles against
        `/api/state`, so the page reflects the system rather than the moment it was
        rendered. `live=False` is for pages where a connection would be misleading --
        a login page, an error page -- and those are labelled as snapshots rather than
        left looking live.

        The nonce placeholder is substituted by the HTTP layer, which is the only
        place a nonce exists; this method never sees one.
        """
        from research_core.app_pages import layout as app_layout

        return app_layout(
            title,
            body,
            engagement=engagement,
            active=active,
            session_id=session_id,
            notice=notice,
            error=error,
            live=live,
        )

    def _render(self, summary: dict, session_id: str, csrf: str) -> str:
        hidden = f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'
        counts = "".join(
            f"<tr><th>{html.escape(str(key))}</th><td>{html.escape(str(value))}</td></tr>"
            for key, value in summary["counts"].items()
        )
        investigations = "".join(
            "<tr><td><a href=\"/investigation?investigation_id={iid}\">{feature}</a> "
            "(<a href=\"/learning?investigation_id={iid}\">learning</a>)</td>"
            "<td>{state}</td><td>{review}</td>"
            "<td>{hypotheses}</td><td>{proposals}</td><td>{rationale}</td></tr>".format(
                iid=html.escape(str(item["investigation_id"])),
                feature=html.escape(str(item.get("feature_name") or item["feature_id"])),
                state=html.escape(str(item["state"])),
                review=html.escape(str(item.get("review_outcome") or "")),
                hypotheses=html.escape(str(item.get("hypothesis_count", 0))),
                proposals=html.escape(str(item.get("open_proposals", 0))),
                rationale=html.escape(str(item.get("review_rationale") or "")),
            )
            for item in summary.get("investigation_details", [])
        )
        hypotheses = "".join(
            "<tr><td><a href=\"/hypothesis?hypothesis_id={id}\">{title}</a></td>"
            "<td>{claim}</td><td>{mode}</td><td>{confidence}</td>"
            "<td>{lifecycle}</td><td>{conclusion}</td><td>{version}</td></tr>".format(
                id=html.escape(str(item["hypothesis_id"])),
                title=html.escape(str(item["title"])),
                claim=html.escape(str(item["claim"])),
                mode=html.escape(str(item["mode"])),
                confidence=html.escape(str(item["confidence"])),
                lifecycle=html.escape(str(item["lifecycle"])),
                conclusion=html.escape(str(item["conclusion"])),
                version=html.escape(str(item["version"])),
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
                    + '<input name="merge_confidence" value="MEDIUM" size="8">'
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
                "<tr><td>{type}</td><td>{status}</td><td>{rationale}</td>"
                "<td>{details}</td><td>{form}</td></tr>".format(
                    type=html.escape(str(item["action_type"])),
                    status=html.escape(str(item.get("status", "PROPOSED"))),
                    rationale=html.escape(str(item["rationale"])),
                    details=self._proposal_details(item.get("payload") or {}),
                    form=form,
                )
            )
        actions_html = "".join(actions)
        reports = "".join(
            """<tr><td><a href="/report?report_id={id}">{title}</a></td>
<td>{lifecycle}</td><td>{profile}</td><td>{revisions}</td>
<td>{ready}</td><td>{missing}</td><td>{immutable}</td><td>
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
                ready=html.escape(
                    str((item.get("readiness") or {}).get("ready", "unknown"))
                ),
                missing=html.escape(
                    ", ".join(
                        (item.get("profile_validation") or {}).get("missing", [])
                    )
                ),
                immutable=html.escape(str(item.get("immutable", False))),
                id=html.escape(str(item["report_id"])),
                hidden=hidden,
            )
            for item in summary["report_details"]
        )
        knowledge = "".join(
            """<tr><td>{title}</td><td>{layer}</td><td>{confidence}</td>
<td>{calibrated}</td><td>{freshness}</td><td>{feedback_counts}</td>
<td>{reason}<details><summary>Provenance and feedback history</summary>
<pre>{explanation}</pre></details></td><td>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="feedback">
<input type="hidden" name="knowledge_id" value="{id}">
<select name="decision"><option>ACCEPTED</option><option>REJECTED</option></select>
<input name="reason" placeholder="Reason"><button>Record</button></form>
</td></tr>""".format(
                title=html.escape(str(item["title"])),
                layer=html.escape(str(item["layer"])),
                confidence=html.escape(str(item["confidence"])),
                calibrated=html.escape(
                    str(item.get("calibrated_confidence", item["confidence"]))
                ),
                freshness=html.escape(str(item.get("freshness", "UNKNOWN"))),
                feedback_counts=html.escape(
                    f"{item.get('accepted_feedback', 0)} accepted / "
                    f"{item.get('rejected_feedback', 0)} rejected"
                ),
                reason=html.escape(str(item.get("reason", ""))),
                explanation=html.escape(
                    json.dumps(
                        {
                            key: item.get(key)
                            for key in (
                                "provenance",
                                "applicability",
                                "created_at",
                                "calibrated_confidence",
                                "confidence_delta",
                                "freshness",
                                "age_days",
                                "feedback_history",
                                "policy",
                            )
                        },
                        indent=2,
                        default=str,
                    )
                ),
                id=html.escape(str(item["knowledge_id"])),
                hidden=hidden,
            )
            for item in summary["knowledge_details"]
        )
        feedback_rows = "".join(
            "<tr><td>{decision}</td><td>{knowledge}</td><td>{reason}</td>"
            "<td>{created}</td></tr>".format(
                decision=html.escape(str(item["decision"])),
                knowledge=html.escape(str(item["knowledge_id"]),),
                reason=html.escape(str(item["reason"])),
                created=html.escape(str(item.get("created_at", ""))),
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
                limit=5,
            )
            recommendation_html = "".join(
                "<li><strong>{title}</strong> ({scope}/{layer}, calibrated "
                "{calibrated}, {freshness}) — {reason}</li>".format(
                    title=html.escape(str(item["title"])),
                    scope=html.escape(str(item["scope"])),
                    layer=html.escape(str(item["layer"])),
                    calibrated=html.escape(str(item["calibrated_confidence"])),
                    freshness=html.escape(str(item["freshness"])),
                    reason=html.escape(str(item["reason"])),
                )
                for item in recommendation["recommendations"]
            ) or "<li>No recommendations.</li>"
        except Exception:
            recommendation_html = "<li>Recommendations unavailable.</li>"
        finding_readiness_rows = []
        for finding in summary.get("finding_details", []):
            try:
                report_readiness = self.system["reporting"].readiness(
                    str(finding["finding_id"])
                )
            except Exception:
                report_readiness = {
                    "ready": False,
                    "failed_checks": ["readiness-unavailable"],
                }
            finding_readiness_rows.append(
                "<tr><td>{title}</td><td>{qualification}</td><td>{ready}</td>"
                "<td>{failed}</td></tr>".format(
                    title=html.escape(str(finding["title"])),
                    qualification=html.escape(str(finding["qualification"])),
                    ready=html.escape(str(report_readiness["ready"])),
                    failed=html.escape(
                        ", ".join(report_readiness.get("failed_checks", []))
                    ),
                )
            )
        finding_readiness = "".join(finding_readiness_rows)
        blind_spot_rows = "".join(
            "<tr><td>{opportunity}</td><td>{feature}</td><td>{quality}</td>"
            "<td>{external}</td></tr>".format(
                opportunity=html.escape(str(item["opportunity"])),
                feature=html.escape(str(item.get("feature_id") or "")),
                quality=html.escape(str(item["source_quality"])),
                external=html.escape(str(bool(item["external_access"]))),
            )
            for item in summary.get("blind_spot_findings", [])
        )
        synthesis_rows = "".join(
            "<tr><td>{report_id}</td><td>{created}</td></tr>".format(
                report_id=html.escape(str(item["report_id"])),
                created=html.escape(str(item["created_at"])),
            )
            for item in summary.get("synthesis_reports", [])
        )
        taxonomy_summary = summary.get("taxonomy_summary", {})
        coverage_rows = "".join(
            "<tr><td>{id}</td><td>{vector}</td></tr>".format(
                id=html.escape(str(item["subclass_id"])),
                vector=html.escape(
                    ", ".join(
                        f"{key}={value}"
                        for key, value in item["vector"].items()
                    )
                )
                + "<details><summary>Coverage provenance</summary><pre>"
                + html.escape(
                    json.dumps(item.get("provenance", {}), indent=2, default=str)
                )
                + "</pre></details>",
            )
            for item in summary.get("coverage_vectors", [])[:60]
        )
        auth_account_rows = "".join(
            "<tr><td>{label}</td><td>{role}</td><td>{tenant}</td><td>{email}</td>"
            "<td>{state}</td><td>{mfa}</td><td>{failed}</td></tr>".format(
                label=html.escape(str(item["label"])),
                role=html.escape(str(item["role"])),
                tenant=html.escape(str(item["tenant"])),
                email=html.escape(str(item["email"])),
                state=html.escape(str(item["state"])),
                mfa=html.escape("yes" if item["mfa_enabled"] else "no"),
                failed=html.escape(str(item["failed_attempts"])),
            )
            for item in summary.get("auth_accounts", [])
        )
        auth_session_rows = "".join(
            "<tr><td>{ref}</td><td>{account}</td><td>{level}</td><td>{role}</td>"
            "<td>{tenant}</td><td>{state}</td><td>{expires}</td></tr>".format(
                ref=html.escape(str(item["session_ref"])),
                account=html.escape(str(item["account_label"])),
                level=html.escape(str(item["auth_level"])),
                role=html.escape(str(item["role"])),
                tenant=html.escape(str(item["tenant"])),
                state=html.escape(str(item["state"])),
                expires=html.escape(str(item["expires_at"])),
            )
            for item in summary.get("auth_sessions", [])
        )
        auth_attempt_rows = "".join(
            "<tr><td>{account}</td><td>{stage}</td><td>{outcome}</td>"
            "<td>{reason}</td></tr>".format(
                account=html.escape(str(item["account_label"])),
                stage=html.escape(str(item["stage"])),
                outcome=html.escape(str(item["outcome"])),
                reason=html.escape(str(item["reason"])),
            )
            for item in summary.get("auth_attempts", [])
        )
        rest_matrix_rows = "".join(
            "<tr><td>{principal}</td><td>{role}</td><td>{tenant}</td>"
            "<td>{operation}</td><td>{owner}</td><td>{expected}</td></tr>".format(
                principal=html.escape(str(item["principal"])),
                role=html.escape(str(item["role"])),
                tenant=html.escape(str(item["tenant"])),
                operation=html.escape(str(item["operation"])),
                owner=html.escape(str(item["object_owner"])),
                expected=html.escape(str(item["expected_access"])),
            )
            for item in summary.get("rest_authorization_matrix", [])
        )
        graphql_schema = summary.get("graphql_schema", {})
        graphql_query_text = ", ".join(graphql_schema.get("query", []))
        graphql_mutation_text = ", ".join(graphql_schema.get("mutation", []))
        sensitive_rows = "".join(
            "<tr><td>{category}</td><td>{status}</td><td>{confidence}</td>"
            "<td>{location}</td><td>{source}</td><td>{destination}</td>"
            "<td>{impact}</td><td>{hash}</td></tr>".format(
                category=html.escape(str(item["category"])),
                status=html.escape(str(item["exposure_status"])),
                confidence=html.escape(str(item["confidence"])),
                location=html.escape(str(item["location"])),
                source=html.escape(
                    json.dumps(item["source_context"], default=str)
                ),
                destination=html.escape(
                    json.dumps(item["destination_context"], default=str)
                ),
                impact=html.escape(str(item["potential_impact"])),
                hash=html.escape(str(item["value_sha256"])[:16]),
            )
            for item in summary.get("sensitive_data_observations", [])
        )
        handoff = summary.get("recon_handoff") or {}
        handoff_payload = handoff.get("handoff", {}) if isinstance(handoff, dict) else {}
        handoff_summary_text = (
            f"Assets: {len(handoff_payload.get('assets', []))}; "
            f"applications: {len(handoff_payload.get('applications', []))}; "
            f"profiles: {len(handoff_payload.get('features', []))}; "
            f"coverage gaps: {len(handoff_payload.get('coverage_gaps', []))}; "
            f"unknowns: {len(handoff_payload.get('unknowns', []))}; "
            f"recommendations: {len(handoff_payload.get('recommendations', []))}."
        )
        handoff_recommendation_rows = "".join(
            "<tr><td>{action}</td><td>{feature}</td><td>{reason}</td></tr>".format(
                action=html.escape(str(item.get("action", ""))),
                feature=html.escape(str(item.get("feature_id", ""))),
                reason=html.escape(str(item.get("reason", ""))),
            )
            for item in handoff_payload.get("recommendations", [])
        )
        campaign_rows = "".join(
            "<tr><td>{id}</td><td>{round}</td><td>{status}</td>"
            "<td>{planned}</td><td>{executed}</td><td>{applied}</td>"
            "<td>{blocked}</td></tr>".format(
                id=html.escape(str(item["campaign_id"])),
                round=html.escape(str(item["round_number"])),
                status=html.escape(str(item["status"])),
                planned=html.escape(str(item["summary"].get("planned", 0))),
                executed=html.escape(str(item["summary"].get("executed", 0))),
                applied=html.escape(str(item["summary"].get("applied", 0))),
                blocked=html.escape(str(item["summary"].get("blocked", 0))),
            )
            for item in summary.get("campaigns", [])
        )
        campaign_decision_rows = "".join(
            "<tr><td>{action}</td><td>{target}</td><td>{score}</td>"
            "<td>{status}</td><td>{rationale}</td></tr>".format(
                action=html.escape(str(item["action_type"])),
                target=html.escape(str(item["target_id"])),
                score=html.escape(str(item["score"])),
                status=html.escape(str(item["status"])),
                rationale=html.escape(str(item["rationale"])),
            )
            for item in summary.get("campaign_decisions", [])
        )
        campaign_loop = summary.get("campaign_loop") or {}
        campaign_loop_summary = {}
        if isinstance(campaign_loop, dict) and campaign_loop.get("summary_json"):
            try:
                campaign_loop_summary = json.loads(
                    str(campaign_loop["summary_json"])
                )
            except json.JSONDecodeError:
                campaign_loop_summary = {}
        campaign_loop_text = (
            f"Loop: {html.escape(str(campaign_loop.get('loop_id', 'none')))}; "
            f"state: {html.escape(str(campaign_loop.get('state', 'none')))}; "
            f"rounds: {html.escape(str(campaign_loop_summary.get('rounds_run', 0)))}; "
            f"actions: {html.escape(str(campaign_loop_summary.get('actions_used', 0)))}; "
            f"stop: {html.escape(str(campaign_loop.get('stop_reason', 'none')))}."
        )
        in_flight_rows = "".join(
            "<tr><td>{id}</td><td>{method}</td><td>{status}</td></tr>".format(
                id=html.escape(str(item["operation_id"])),
                method=html.escape(str(item.get("method", ""))),
                status=html.escape(str(item.get("execution_status", ""))),
            )
            for item in summary.get("in_flight_operations", [])
        )
        adapter_rows = "".join(
            "<tr><td>{id}</td><td>{category}</td><td>{mode}</td>"
            "<td>{state}</td></tr>".format(
                id=html.escape(str(item["adapter_id"])),
                category=html.escape(str(item["category"])),
                mode=html.escape(str(item["mode"])),
                state=html.escape(str(item["state"])),
            )
            for item in summary.get("adapter_health", [])
        )
        mock_exit = summary.get("mock_exit_boundary") or {}
        alias_rows = "".join(
            "<tr><td>{address}</td><td>{purpose}</td><td>{active}</td></tr>".format(
                address=html.escape(str(item["address"])),
                purpose=html.escape(str(item["purpose"])),
                active=html.escape(str(item["active"])),
            )
            for item in summary.get("mailbox_aliases", [])
        )
        mailbox_rows = "".join(
            "<tr><td>{subject}</td><td>{kind}</td><td>{status}</td>"
            "<td>{handle}</td><td>{issued}</td></tr>".format(
                subject=html.escape(str(item["subject"])),
                kind=html.escape(str(item["message_type"])),
                status=html.escape(str(item["status"])),
                handle=html.escape(str(item["secret_handle"])[:18]),
                issued=html.escape(str(item["issued_at"])),
            )
            for item in summary.get("mailbox_messages", [])
        )
        test_account_rows = "".join(
            "<tr><td>{label}</td><td>{role}</td><td>{state}</td>"
            "<td>{email}</td></tr>".format(
                label=html.escape(str(item["label"])),
                role=html.escape(str(item["role"])),
                state=html.escape(str(item["state"])),
                email=html.escape(str(item.get("email", ""))),
            )
            for item in summary.get("test_accounts", [])
        )
        class_readiness = summary.get("class_readiness") or {}
        provider_readiness = summary.get("provider_readiness") or {}
        notifications = summary.get("notifications") or {}
        scheduler_state = summary.get("scheduler") or {}
        notification_rows = "".join(
            "<tr><td>{severity}</td><td>{type}</td><td>{title}</td>"
            "<td>{state}</td><td>{created}</td></tr>".format(
                severity=html.escape(str(item.get("severity", ""))),
                type=html.escape(str(item.get("event_type", ""))),
                title=html.escape(str(item.get("title", ""))),
                state=html.escape(str(item.get("state", ""))),
                created=html.escape(str(item.get("created_at", ""))),
            )
            for item in notifications.get("recent", [])
        )
        scheduler_rows = "".join(
            "<tr><td>{type}</td><td>{state}</td><td>{owner}</td>"
            "<td>{attempts}</td><td>{lease}</td></tr>".format(
                type=html.escape(str(item.get("job_type", ""))),
                state=html.escape(str(item.get("state", ""))),
                owner=html.escape(str(item.get("owner_id") or "")),
                attempts=html.escape(str(item.get("attempts", 0))),
                lease=html.escape(str(item.get("lease_until") or "")),
            )
            for item in scheduler_state.get("jobs", [])
        )
        workflow_rows = "".join(
            "<tr><td>{id}</td><td>{type}</td><td>{state}</td><td>{owner}</td>"
            "<td>{tenant}</td><td>v{version}</td><td><details><summary>State</summary>"
            "<pre>{data}</pre></details></td></tr>".format(
                id=html.escape(str(item["resource_id"])),
                type=html.escape(str(item["resource_type"])),
                state=html.escape(str(item["state"])),
                owner=html.escape(str(item["owner_context"])),
                tenant=html.escape(str(item["tenant"])),
                version=html.escape(str(item["version"])),
                data=html.escape(
                    json.dumps(item.get("data", {}), indent=2, default=str)
                ),
            )
            for item in summary.get("workflow_resources", [])
        )
        workflow_event_rows = "".join(
            "<tr><td>{resource}</td><td>{action}</td><td>{actor}</td>"
            "<td>{tenant}</td><td>{from}</td><td>{to}</td><td>{decision}</td></tr>".format(
                resource=html.escape(str(item["resource_id"])),
                action=html.escape(str(item["action"])),
                actor=html.escape(str(item["actor_context"])),
                tenant=html.escape(str(item["actor_tenant"])),
                **{
                    "from": html.escape(str(item["from_state"])),
                    "to": html.escape(str(item["to_state"])),
                    "decision": html.escape(str(item["decision"])),
                },
            )
            for item in summary.get("workflow_events", [])
        )
        file_rows = "".join(
            "<tr><td>{id}</td><td>{name}</td><td>{owner}</td><td>{tenant}</td>"
            "<td>{declared}</td><td>{detected}</td><td>{size}</td><td>{status}</td>"
            "<td>{processing}</td><td><details><summary>Storage</summary><pre>{meta}</pre></details></td></tr>".format(
                id=html.escape(str(item["file_id"])),
                name=html.escape(str(item["filename"])),
                owner=html.escape(str(item["owner_context"])),
                tenant=html.escape(str(item["tenant"])),
                declared=html.escape(str(item["declared_mime"])),
                detected=html.escape(str(item["detected_mime"])),
                size=html.escape(str(item["size_bytes"])),
                status=html.escape(str(item["state"])),
                processing=html.escape(str(item["processing_status"])),
                meta=html.escape(
                    json.dumps(
                        {
                            "storage_key": item["storage_key"],
                            "storage_namespace": item["storage_namespace"],
                            "metadata": item.get("metadata", {}),
                        },
                        indent=2,
                        default=str,
                    )
                ),
            )
            for item in summary.get("synthetic_files", [])
        )
        job_rows = "".join(
            "<tr><td>{job}</td><td>{file}</td><td>{processor}</td><td>{status}</td>"
            "<td>{attempt}</td><td><details><summary>Result</summary><pre>{result}</pre>"
            "</details></td></tr>".format(
                job=html.escape(str(item["job_id"])),
                file=html.escape(str(item["file_id"])),
                processor=html.escape(str(item["processor"])),
                status=html.escape(str(item["status"])),
                attempt=html.escape(str(item["attempt"])),
                result=html.escape(
                    json.dumps(item.get("result", {}), indent=2, default=str)
                ),
            )
            for item in summary.get("processing_jobs", [])
        )
        coverage_evidence_rows = "".join(
            "<tr><td>{subclass}</td><td>{capability}</td><td>{result}</td>"
            "<td>{evidence}</td><td>{verification}</td><td>{hash}</td></tr>".format(
                subclass=html.escape(str(item["subclass_id"])),
                capability=html.escape(str(item["capability"])),
                result=html.escape(str(item["result"])),
                evidence=html.escape(str(item["evidence_id"])),
                verification=html.escape(str(item["verification_id"])),
                hash=html.escape(str(item["evidence_sha256"])[:16]),
            )
            for item in summary.get("coverage_evidence_links", [])[-40:]
        )
        playbook_rows = "".join(
            """<tr><td>{id}</td><td>{title}</td><td>{status}</td><td>v{version}</td>
<td>{integrity}</td><td>
<form method="post" action="/action">{hidden}
<input type="hidden" name="action" value="playbook-transition">
<input type="hidden" name="playbook_id" value="{id}">
<input type="hidden" name="version" value="{version}">
<input type="hidden" name="target_status" value="PROPOSED">
<input name="rationale" placeholder="Review rationale"><button>Submit</button></form>
<form method="post" action="/action">{hidden}
<input type="hidden" name="action" value="playbook-transition">
<input type="hidden" name="playbook_id" value="{id}">
<input type="hidden" name="version" value="{version}">
<input type="hidden" name="target_status" value="REVIEWED">
<input name="rationale" placeholder="Review rationale"><button>Review</button></form>
<form method="post" action="/action">{hidden}
<input type="hidden" name="action" value="playbook-transition">
<input type="hidden" name="playbook_id" value="{id}">
<input type="hidden" name="version" value="{version}">
<input type="hidden" name="target_status" value="APPROVED">
<input name="rationale" placeholder="Approval rationale"><button>Approve</button></form>
<form method="post" action="/action">{hidden}
<input type="hidden" name="action" value="playbook-reject">
<input type="hidden" name="playbook_id" value="{id}">
<input type="hidden" name="version" value="{version}">
<input name="rationale" placeholder="Rejection rationale"><button>Reject</button></form>
</td></tr>""".format(
                id=html.escape(str(item["playbook_id"])),
                title=html.escape(str(item["title"])),
                status=html.escape(str(item["status"])),
                version=html.escape(str(item["version"])),
                integrity=html.escape(str(item["integrity_ok"]))
                + "<details><summary>Sources and provenance</summary><pre>"
                + html.escape(
                    json.dumps(
                        {
                            "sources": item.get("sources", []),
                            "provenance": item.get("provenance", {}),
                        },
                        indent=2,
                        default=str,
                    )
                )
                + "</pre></details>",
                hidden=hidden,
            )
            for item in summary.get("playbooks", [])
        )
        selection_rows = "".join(
            "<tr><td>{id}</td><td>{selected}</td><td>{excluded}</td>"
            "<td>{missing}</td></tr>".format(
                id=html.escape(str(item["selection_id"])),
                selected=html.escape(
                    ", ".join(
                        str(option["playbook_id"])
                        for option in item.get("selected", [])
                    ) or "none"
                ),
                excluded=html.escape(
                    ", ".join(
                        f"{option['playbook_id']}:{option['reason']}"
                        for option in item.get("excluded", [])
                    ) or "none"
                ),
                missing=html.escape(
                    ", ".join(item.get("missing_context", [])) or "none"
                ),
            )
            for item in summary.get("playbook_selections", [])[-20:]
        )
        research_need_rows = "".join(
            "<tr><td>{id}</td><td>{question}</td><td>{trigger}</td><td>{status}</td></tr>".format(
                id=html.escape(str(item["need_id"])),
                question=html.escape(str(item["question"])),
                trigger=html.escape(str(item["trigger"])),
                status=html.escape(str(item["status"])),
            )
            for item in summary.get("research_needs", [])
        )
        research_proposal_rows = "".join(
            "<tr><td>{id}</td><td>{status}</td><td>{verification}</td></tr>".format(
                id=html.escape(str(item["proposal_id"])),
                status=html.escape(str(item["status"])),
                verification=html.escape(str(item["source_verification_status"])),
            )
            for item in summary.get("research_proposals", [])
        )
        tree_parts = []
        for investigation in summary.get("investigation_details", []):
            related = [
                item
                for item in summary["hypothesis_details"]
                if item["investigation_id"] == investigation["investigation_id"]
            ]
            nested = "".join(
                "<li><a href=\"/hypothesis?hypothesis_id={id}\">{title}</a> "
                "({lifecycle}, v{version})</li>".format(
                    id=html.escape(str(item["hypothesis_id"])),
                    title=html.escape(str(item["title"])),
                    lifecycle=html.escape(str(item["lifecycle"])),
                    version=html.escape(str(item["version"])),
                )
                for item in related
            )
            tree_parts.append(
                "<details open><summary><a href=\"/investigation?investigation_id={iid}\">"
                "{feature}</a> — {state}, review {review}</summary><ul>{nested}</ul>"
                "</details>".format(
                    iid=html.escape(str(investigation["investigation_id"])),
                    feature=html.escape(
                        str(investigation.get("feature_name") or investigation["feature_id"])
                    ),
                    state=html.escape(str(investigation["state"])),
                    review=html.escape(str(investigation.get("review_outcome") or "none")),
                    nested=nested or "<li>No hypotheses.</li>",
                )
            )
        tree_html = "".join(tree_parts) or "<p>No investigations.</p>"
        body = f"""
<div class="hero"><div class="hero-copy"><p class="page-note">Complete
all-recorded-state fallback. For daily work use the <a href="/overview">Research overview</a>,
<a href="/live">Live operations</a> and the focused pages in the sidebar.</p></div></div>
<h1>All recorded state</h1>
<p class="muted">Aggregate view of every section for this Engagement. Focused
views are in the navigation above; this page remains the single-page fallback.
Session {html.escape(session_id)}.</p>
<table>{counts}</table>
<h2>Investigation tree</h2>{tree_html}
<h2>Investigations</h2><table><tr><th>Feature</th><th>State</th><th>Review</th>
<th>Hypotheses</th><th>Open proposals</th><th>Review rationale</th></tr>{investigations}</table>
<h2>Blind-spot opportunities</h2><table><tr><th>Opportunity</th><th>Feature</th>
<th>Source quality</th><th>External access</th></tr>{blind_spot_rows}</table>
<h2>Synthesis reports</h2><table><tr><th>Report</th><th>Created</th></tr>{synthesis_rows}</table>
<h2>Hypotheses</h2><table><tr><th>Title</th><th>Claim</th><th>Mode</th>
<th>Confidence</th><th>Lifecycle</th><th>Conclusion</th><th>Version</th></tr>{hypotheses}</table>
<h2>Hypothesis lineage</h2><table><tr><th>Source</th><th>Target</th>
<th>Relationship</th><th>Rationale</th></tr>{lineage}</table>
<h2>Evidence references</h2><table><tr><th>ID</th><th>Type</th><th>SHA-256</th>
<th>Bytes</th></tr>{evidence}</table>
<h2>Approvals</h2><table><tr><th>Approval</th><th>Policy</th><th>Expires</th>
<th>Action</th></tr>{approvals}</table>
<h2>Critic objections</h2><table><tr><th>Category</th><th>Claim</th>
<th>Reason</th><th>Action</th></tr>{objections}</table>
<h2>Adaptive actions</h2><table><tr><th>Type</th><th>Status</th><th>Rationale</th>
<th>Proposal detail</th><th>Action</th></tr>{actions_html}</table>
<h2>Finding report readiness</h2><table><tr><th>Finding</th><th>Qualification</th>
<th>Ready</th><th>Failed checks</th></tr>{finding_readiness}</table>
<h2>Reports</h2><table><tr><th>Title</th><th>Lifecycle</th><th>Profile</th>
<th>Revisions</th><th>Ready</th><th>Missing sections</th><th>Immutable</th>
<th>Revise</th></tr>{reports}</table>
<h2>Taxonomy and coverage</h2>
<table><tr><th>Dimension</th><th>Entries</th></tr>{''.join(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>" for k, v in taxonomy_summary.items())}</table>
<table><tr><th>Subclass</th><th>Capability vector</th></tr>{coverage_rows}</table>
<h3>Evidence-driven coverage links</h3>
<table><tr><th>Subclass</th><th>Capability</th><th>Result</th><th>Evidence</th>
<th>Verification</th><th>Evidence hash</th></tr>{coverage_evidence_rows}</table>
<h2>Playbooks</h2><table><tr><th>ID</th><th>Title</th><th>Status</th><th>Version</th><th>Integrity</th><th>Review actions</th></tr>{playbook_rows}</table>
<h2>Authentication and sessions</h2>
<table><tr><th>Account</th><th>Role</th><th>Tenant</th><th>Email</th>
<th>State</th><th>MFA</th><th>Failed attempts</th></tr>{auth_account_rows}</table>
<table><tr><th>Session ref</th><th>Account</th><th>Level</th><th>Role</th>
<th>Tenant</th><th>State</th><th>Expires</th></tr>{auth_session_rows}</table>
<table><tr><th>Account</th><th>Stage</th><th>Outcome</th><th>Reason</th></tr>
{auth_attempt_rows}</table>
<h2>REST authorization matrix</h2>
<table><tr><th>Principal</th><th>Role</th><th>Tenant</th><th>Operation</th>
<th>Object/owner</th><th>Expected access</th></tr>{rest_matrix_rows}</table>
<h2>GraphQL schema</h2>
<p>Queries: {graphql_query_text}</p><p>Mutations: {graphql_mutation_text}</p>
<h2>Sensitive data observations</h2>
<table><tr><th>Category</th><th>Status</th><th>Confidence</th><th>Location</th>
<th>Source context</th><th>Destination context</th><th>Impact</th>
<th>Value hash</th></tr>{sensitive_rows}</table>
<h2>Recon-to-Hunting handoff</h2>
<p>{handoff_summary_text}</p>
<table><tr><th>Action</th><th>Feature</th><th>Reason</th></tr>
{handoff_recommendation_rows}</table>
<h2>Research campaigns</h2>
<table><tr><th>Campaign</th><th>Round</th><th>Status</th><th>Planned</th>
<th>Executed</th><th>Applied</th><th>Blocked</th></tr>{campaign_rows}</table>
<table><tr><th>Action</th><th>Target</th><th>Score</th><th>Status</th>
<th>Rationale</th></tr>{campaign_decision_rows}</table>
<h2>Bounded campaign loop</h2>
<p>{campaign_loop_text}</p>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="campaign pause"><button>Pause campaign</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="campaign resume"><button>Resume campaign</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="campaign stop"><button>Stop campaign</button></form>
<h3>In-flight operations</h3>
<table><tr><th>Operation</th><th>Method</th><th>Status</th></tr>{in_flight_rows}</table>
<h2>Adapters and Mock-Exit boundary</h2>
<p>Mock-only: {html.escape(str(mock_exit.get('mock_only', True)))}; ready adapters:
{html.escape(str(mock_exit.get('ready_adapters', [])))}; configured but disabled:
{html.escape(str(mock_exit.get('configured_but_disabled', [])))}.</p>
<table><tr><th>Adapter</th><th>Category</th><th>Mode</th><th>Health</th></tr>{adapter_rows}</table>
<h2>Researcher identity and controlled mailbox</h2>
<table><tr><th>Alias</th><th>Purpose</th><th>Active</th></tr>{alias_rows}</table>
<table><tr><th>Message</th><th>Type</th><th>Status</th><th>Secret handle</th><th>Issued</th></tr>{mailbox_rows}</table>
<h2>Controlled test accounts</h2>
<table><tr><th>Label</th><th>Role</th><th>State</th><th>Approved alias</th></tr>{test_account_rows}</table>
<h2>Class runtime readiness</h2>
<p>Taxonomy classes: {html.escape(str(class_readiness.get('taxonomy_registered', 0)))}; runtime-supported:
{html.escape(str(class_readiness.get('runtime_supported', 0)))}; unsupported:
{html.escape(str(class_readiness.get('unsupported_count', 0)))}.</p>
<h2>Provider readiness</h2>
<p>Enabled provider: {html.escape(str(provider_readiness.get('enabled_provider', 'none')))}; external providers enabled:
{html.escape(str(provider_readiness.get('external_providers_enabled', False)))}; execution authority:
{html.escape(str(provider_readiness.get('execution_authority', False)))}.</p>
<h2>Researcher notifications</h2>
<p>Total: {html.escape(str(notifications.get('total', 0)))}; unacknowledged:
{html.escape(str(notifications.get('unacknowledged', 0)))}; critical:
{html.escape(str(notifications.get('critical', 0)))}.</p>
<table><tr><th>Severity</th><th>Type</th><th>Title</th><th>State</th><th>Created</th></tr>{notification_rows}</table>
<h2>Durable scheduler</h2>
<p>Owner: {html.escape(str(scheduler_state.get('owner_id', '')))}; ready:
{html.escape(str(scheduler_state.get('ready', 0)))}; leased:
{html.escape(str(scheduler_state.get('leased', 0)))}; failed:
{html.escape(str(scheduler_state.get('failed', 0)))}.</p>
<table><tr><th>Type</th><th>State</th><th>Owner</th><th>Attempts</th><th>Lease until</th></tr>{scheduler_rows}</table>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="scheduler status"><button>Scheduler status</button></form>
<h2>Stateful workflow fixtures</h2>
<table><tr><th>Resource</th><th>Type</th><th>State</th><th>Owner</th>
<th>Tenant</th><th>Version</th><th>State data</th></tr>{workflow_rows}</table>
<table><tr><th>Resource</th><th>Action</th><th>Actor</th><th>Tenant</th>
<th>From</th><th>To</th><th>Decision</th></tr>{workflow_event_rows}</table>
<h2>Synthetic file lifecycle</h2>
<table><tr><th>File</th><th>Name</th><th>Owner</th><th>Tenant</th>
<th>Declared MIME</th><th>Detected MIME</th><th>Size</th><th>State</th>
<th>Processing</th><th>Storage metadata</th></tr>{file_rows}</table>
<table><tr><th>Job</th><th>File</th><th>Processor</th><th>Status</th>
<th>Attempt</th><th>Result metadata</th></tr>{job_rows}</table>
<h2>Playbook selections</h2><table><tr><th>Selection</th><th>Selected</th>
<th>Excluded</th><th>Missing context</th></tr>{selection_rows}</table>
<h2>Research needs</h2><table><tr><th>Need</th><th>Question</th><th>Trigger</th><th>Status</th></tr>{research_need_rows}</table>
<h2>Research proposals</h2><table><tr><th>Proposal</th><th>Status</th><th>Source verification</th></tr>{research_proposal_rows}</table>
<h2>Learning knowledge</h2><table><tr><th>Title</th><th>Layer</th>
<th>Confidence</th><th>Calibrated</th><th>Freshness</th><th>Feedback</th>
<th>Explanation</th><th>Feedback action</th></tr>{knowledge}</table>
<h2>Learning feedback</h2><table><tr><th>Decision</th><th>Knowledge</th>
<th>Reason / researcher trace</th><th>Created</th></tr>{feedback_rows}</table>
<h2>Learning recommendations</h2><ul>{recommendation_html}</ul>
<h2>Recovery</h2><table><tr><th>Task</th><th>State</th></tr>{recovery}</table>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="status"><button>Status</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="pause"><button>Pause</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="command">
<input type="hidden" name="command" value="resume"><button>Resume</button></form>
<form method="post" action="/action">{hidden}<input type="hidden" name="action" value="close-session">
<button>Close durable session</button></form>
"""
        return self._layout(
            "Overview — all recorded state",
            body,
            engagement=summary.get("engagement"),
            session_id=session_id,
            active="overview",
        )

    def _learning_page(
        self,
        engagement_id: str,
        investigation_id: str,
        hypothesis_id: str,
        csrf: str,
        session_id: str = "",
    ) -> str:
        result = self.system["learning_advisor"].contextual_recommend(
            engagement_id,
            investigation_id=investigation_id or None,
            hypothesis_id=hypothesis_id or None,
            limit=10,
        )
        context = result["context"]
        hidden = f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'
        recommendation_rows = "".join(
            """<tr><td>{title}</td><td>{scope}/{layer}</td><td>{confidence}</td>
<td>{calibrated}</td><td>{freshness}</td><td>{matched}</td>
<td>{reason}<details><summary>Feedback history and policy</summary>
<pre>{detail}</pre></details></td><td>{impact}</td><td>
<form method="post" action="/action">{hidden}
<input type="hidden" name="action" value="feedback">
<input type="hidden" name="knowledge_id" value="{id}">
<input type="hidden" name="investigation_id" value="{investigation}">
<input type="hidden" name="hypothesis_id" value="{hypothesis}">
<select name="decision"><option>ACCEPTED</option><option>REJECTED</option></select>
<input name="reason" placeholder="Reason"><button>Record</button></form>
</td></tr>""".format(
                title=html.escape(str(item["title"])),
                scope=html.escape(str(item["scope"])),
                layer=html.escape(str(item["layer"])),
                confidence=html.escape(str(item["confidence"])),
                calibrated=html.escape(str(item["calibrated_confidence"])),
                freshness=html.escape(str(item["freshness"])),
                matched=html.escape(", ".join(item.get("matched_terms", []))),
                reason=html.escape(str(item["reason"])),
                detail=html.escape(
                    json.dumps(
                        {
                            "provenance": item.get("provenance"),
                            "applicability": item.get("applicability"),
                            "accepted_feedback": item.get("accepted_feedback"),
                            "rejected_feedback": item.get("rejected_feedback"),
                            "calibrated_confidence": item.get(
                                "calibrated_confidence"
                            ),
                        },
                        indent=2,
                        default=str,
                    )
                ),
                impact=html.escape(
                    "ACCEPTED -> {a}; REJECTED -> {r}".format(
                        a=self.system["learning_advisor"].feedback_impact(
                            str(item["knowledge_id"]), decision="ACCEPTED"
                        )["projected_calibrated"],
                        r=self.system["learning_advisor"].feedback_impact(
                            str(item["knowledge_id"]), decision="REJECTED"
                        )["projected_calibrated"],
                    )
                ),
                investigation=html.escape(
                    str(context.get("investigation_id") or "")
                ),
                hypothesis=html.escape(str(context.get("hypothesis_id") or "")),
                id=html.escape(str(item["knowledge_id"])),
                hidden=hidden,
            )
            for item in result["recommendations"]
        ) or '<tr><td colspan="9">No matching knowledge.</td></tr>'
        outcome_advice = "".join(
            "<li>{category}: {count} — {reason}</li>".format(
                category=html.escape(str(item["category"])),
                count=html.escape(str(item["count"])),
                reason=html.escape(str(item["reason"])),
            )
            for item in result["outcome_advice"]
        ) or "<li>No outcome advice recorded.</li>"
        body = f"""
<h1>Contextual learning recommendations</h1>
<p><a href="/">Back to control center</a></p>
<table>
<tr><th>Context sources</th><td>{html.escape(", ".join(context["sources"]))}</td></tr>
<tr><th>Investigation</th><td>{html.escape(str(context.get("investigation_id") or "none"))}</td></tr>
<tr><th>Hypothesis</th><td>{html.escape(str(context.get("hypothesis_id") or "none"))}</td></tr>
<tr><th>Feature</th><td>{html.escape(str(context.get("feature_id") or ""))}</td></tr>
<tr><th>Query terms</th><td><pre>{html.escape(str(context.get("query") or ""))}</pre></td></tr>
</table>
<h2>Recommendations</h2>
<table><tr><th>Title</th><th>Scope/layer</th><th>Confidence</th>
<th>Calibrated</th><th>Freshness</th><th>Matched terms</th>
<th>Explanation</th><th>Impact preview</th><th>Feedback</th></tr>{recommendation_rows}</table>
<h2>Outcome advice</h2><ul>{outcome_advice}</ul>
"""
        return self._layout(
            "Contextual learning",
            body,
            engagement=self._engagement_view(engagement_id),
            session_id=session_id,
            active="investigations",
        )

    def _investigation_page(
        self,
        engagement_id: str,
        investigation_id: str,
        csrf: str,
        session_id: str = "",
    ) -> str:
        investigation = self.store.get_feature_investigation(investigation_id)
        if (
            investigation is None
            or investigation["engagement_id"] != engagement_id
        ):
            raise PermissionError("Investigation is not in this Engagement")
        feature = self.store.get_feature(str(investigation["feature_id"]))
        model = json.loads(str(investigation["feature_model_json"]))
        hypotheses = [
            item
            for item in self.store.list_hypotheses(engagement_id)
            if item["investigation_id"] == investigation_id
        ]
        hypothesis_rows = "".join(
            "<tr><td><a href=\"/hypothesis?hypothesis_id={id}\">{title}</a></td>"
            "<td>{claim}</td><td>{lifecycle}</td><td>{confidence}</td></tr>".format(
                id=html.escape(str(item["hypothesis_id"])),
                title=html.escape(str(item["title"])),
                claim=html.escape(str(item["claim"])),
                lifecycle=html.escape(str(item["lifecycle"])),
                confidence=html.escape(str(item["confidence"])),
            )
            for item in hypotheses
        )
        hypothesis_ids = {str(item["hypothesis_id"]) for item in hypotheses}
        proposals = "".join(
            "<tr><td>{type}</td><td>{status}</td><td>{rationale}</td>"
            "<td>{details}</td></tr>".format(
                type=html.escape(str(item["action_type"])),
                status=html.escape(str(item["status"])),
                rationale=html.escape(str(item["rationale"])),
                details=self._proposal_details(
                    json.loads(str(item.get("payload_json") or "{}"))
                ),
            )
            for item in self.store.list_adaptive_actions(engagement_id)
            if str(item["hypothesis_id"]) in hypothesis_ids
            or hypothesis_ids
            & set(
                json.loads(str(item.get("payload_json") or "{}")).get(
                    "hypothesis_ids", []
                )
            )
        )
        lineage = "".join(
            "<tr><td>{source}</td><td>{target}</td><td>{relationship}</td>"
            "<td>{rationale}</td></tr>".format(
                source=html.escape(str(item["source_hypothesis_id"])[:8]),
                target=html.escape(str(item["target_hypothesis_id"])[:8]),
                relationship=html.escape(str(item["relationship"])),
                rationale=html.escape(str(item["rationale"])),
            )
            for item in self.store.list_hypothesis_lineage(engagement_id)
            if str(item["source_hypothesis_id"]) in hypothesis_ids
            or str(item["target_hypothesis_id"]) in hypothesis_ids
        )
        latest_review = self.store.latest_feature_review_record(investigation_id)
        review_checks = ""
        review_gaps = []
        if latest_review is not None:
            checks = json.loads(str(latest_review["checks_json"]))
            review_gaps = json.loads(str(latest_review["gaps_json"]))
            review_checks = "".join(
                "<tr><td>{name}</td><td>{passed}</td></tr>".format(
                    name=html.escape(str(name)),
                    passed=html.escape(str(value)),
                )
                for name, value in checks.items()
            )
        review_gap_rows = "".join(
            "<li>{gap}</li>".format(gap=html.escape(str(gap)))
            for gap in review_gaps
        ) or "<li>No structured gaps recorded.</li>"
        review_history = "".join(
            "<tr><td>{version}</td><td>{outcome}</td><td>{gaps}</td>"
            "<td>{created}</td></tr>".format(
                version=html.escape(str(item["version"])),
                outcome=html.escape(str(item["outcome"])),
                gaps=html.escape(str(len(json.loads(str(item["gaps_json"]))))),
                created=html.escape(str(item["created_at"])),
            )
            for item in self.store.list_feature_review_records(investigation_id)
        )
        methodology_rows = "".join(
            "<tr><td>{methodology}</td><td>{quality}</td><td>{external}</td>"
            "<td><pre>{sources}</pre></td></tr>".format(
                methodology=html.escape(str(item["methodology"])),
                quality=html.escape(str(item["source_quality"])),
                external=html.escape(str(bool(item["external_access"]))),
                sources=html.escape(
                    json.dumps(
                        json.loads(str(item["sources_json"])),
                        indent=2,
                        default=str,
                    )
                ),
            )
            for item in self.store.list_methodology_research_findings(
                engagement_id, investigation_id=investigation_id
            )
        )
        refinement_rows = "".join(
            "<tr><td>{plan}</td><td>{hypothesis}</td><td>{rationale}</td></tr>".format(
                plan=html.escape(str(item["test_plan_id"])),
                hypothesis=html.escape(str(item["hypothesis_id"])),
                rationale=html.escape(str(item["rationale"])),
            )
            for plan in self.store.list_test_plans(engagement_id)
            for item in self.store.list_test_plan_refinements(
                str(plan["test_plan_id"])
            )
            if item["hypothesis_id"] in hypothesis_ids
        )
        comparison = self.system["feature_reviewer"].compare_reviews(
            investigation_id
        )
        comparison_html = ""
        if comparison["available"]:
            check_rows = "".join(
                "<tr><td>{check}</td><td>{before}</td><td>{after}</td></tr>".format(
                    check=html.escape(str(item["check"])),
                    before=html.escape(str(item["from"])),
                    after=html.escape(str(item["to"])),
                )
                for item in comparison["check_changes"]
            ) or '<tr><td colspan="3">No check changes.</td></tr>'
            new_gaps = "".join(
                f"<li>{html.escape(str(gap))}</li>"
                for gap in comparison["new_gaps"]
            ) or "<li>None.</li>"
            resolved_gaps = "".join(
                f"<li>{html.escape(str(gap))}</li>"
                for gap in comparison["resolved_gaps"]
            ) or "<li>None.</li>"
            comparison_html = f"""
<h2>Feature Review comparison</h2>
<p>{html.escape(str(comparison['summary']))}</p>
<table><tr><th>Check</th><th>Before</th><th>After</th></tr>{check_rows}</table>
<h3>New gaps</h3><ul>{new_gaps}</ul>
<h3>Resolved gaps</h3><ul>{resolved_gaps}</ul>"""
        body = f"""
<h1>Investigation detail</h1>
<p><a href="/">Back to control center</a></p>
<table>
<tr><th>Feature</th><td>{html.escape(str((feature or {}).get('name', '')))}</td></tr>
<tr><th>State</th><td>{html.escape(str(investigation['state']))}</td></tr>
<tr><th>Review outcome</th><td>{html.escape(str(investigation.get('review_outcome') or ''))}</td></tr>
<tr><th>Review rationale / gaps</th><td>{html.escape(str(investigation.get('review_rationale') or ''))}</td></tr>
</table>
<h2>Feature model</h2><pre>{html.escape(json.dumps(model, indent=2, default=str))}</pre>
<h2>Feature Review checks</h2>
<table><tr><th>Check</th><th>Passed</th></tr>{review_checks}</table>
<h2>Feature Review gaps</h2><ul>{review_gap_rows}</ul>
<h2>Feature Review history</h2><table><tr><th>Version</th><th>Outcome</th>
<th>Gap count</th><th>Recorded</th></tr>{review_history}</table>
{comparison_html}
<h2>Methodology research</h2>
<table><tr><th>Methodology</th><th>Source quality</th><th>External access</th>
<th>Sources</th></tr>{methodology_rows}</table>
<h2>Test plan refinements</h2><table><tr><th>Plan</th><th>Hypothesis</th>
<th>Rationale</th></tr>{refinement_rows}</table>
<h2>Contextual learning</h2>
<p><a href="/learning?investigation_id={html.escape(investigation_id)}">
Open contextual learning recommendations</a></p>
<h2>Hypotheses</h2><table><tr><th>Title</th><th>Claim</th><th>Lifecycle</th>
<th>Confidence</th></tr>{hypothesis_rows}</table>
<h2>Proposals and actions</h2><table><tr><th>Type</th><th>Status</th>
<th>Rationale</th><th>Proposal detail</th></tr>{proposals}</table>
<h2>Lineage</h2><table><tr><th>Source</th><th>Target</th><th>Relationship</th>
<th>Rationale</th></tr>{lineage}</table>
"""
        return self._layout(
            f"Investigation {(feature or {}).get('name', investigation_id)}",
            body,
            engagement=self._engagement_view(engagement_id),
            session_id=session_id,
            active="investigations",
        )

    def _report_page(
        self,
        engagement_id: str,
        report_id: str,
        from_version: str,
        to_version: str,
        csrf: str,
        preflight: dict | None = None,
        session_id: str = "",
    ) -> str:
        report = self.store.get_report(report_id)
        if report is None or report["engagement_id"] != engagement_id:
            raise PermissionError("Report is not in this Engagement")
        reporting = self.system["reporting"]
        status = reporting.status(report_id)
        comparison = None
        if len(status["revisions"]) >= 2:
            comparison = reporting.compare(
                report_id,
                from_version=int(from_version) if from_version else None,
                to_version=int(to_version) if to_version else None,
            )
        hidden = f'<input type="hidden" name="csrf" value="{html.escape(csrf)}">'
        readiness = "".join(
            "<tr><td>{name}</td><td>{passed}</td><td>{why}</td></tr>".format(
                name=html.escape(name),
                passed=html.escape(str(value)),
                why=html.escape(str(status["readiness"]["explanations"].get(name, ""))),
            )
            for name, value in status["readiness"]["checks"].items()
        )
        validation = "".join(
            "<tr><td>{name}</td><td>{passed}</td></tr>".format(
                name=html.escape(name), passed=html.escape(str(value))
            )
            for name, value in status["profile_validation"]["checks"].items()
        )
        revisions = "".join(
            "<tr><td>{version}</td><td>{reason}</td><td>{created}</td>"
            "<td>{size}</td></tr>".format(
                version=html.escape(str(item["version"])),
                reason=html.escape(str(item["reason"])),
                created=html.escape(str(item["created_at"])),
                size=html.escape(str(item["byte_length"])),
            )
            for item in status["revisions"]
        )
        sections = ""
        diff = ""
        stats_html = ""
        if comparison is not None:
            sections = "".join(
                "<tr><td>{heading}</td><td>{change}</td><td>{delta}</td>"
                "<td><div class=\"word-diff\">{inline}</div></td>"
                "<td><pre>{before}</pre></td><td><pre>{after}</pre></td></tr>".format(
                    heading=html.escape(str(item["heading"])),
                    change=html.escape(str(item["change"])),
                    delta=html.escape(str(item.get("word_delta", 0))),
                    inline=self._inline_diff(item.get("word_segments", [])),
                    before=html.escape(str(item["from"] or "")),
                    after=html.escape(str(item["to"] or "")),
                )
                for item in comparison["sections"]
            )
            diff = html.escape("\n".join(comparison["diff"]))
            stats_html = "".join(
                "<tr><th>{name}</th><td>{value}</td></tr>".format(
                    name=html.escape(str(name)),
                    value=html.escape(str(value)),
                )
                for name, value in comparison["stats"].items()
            )
        preflight_html = ""
        if preflight is not None:
            validation_rows = "".join(
                "<tr><td>{name}</td><td>{passed}</td></tr>".format(
                    name=html.escape(str(name)),
                    passed=html.escape(str(value)),
                )
                for name, value in preflight["profile_validation"]["checks"].items()
            )
            preflight_html = f"""
<h2>Preflight result</h2>
<p class="banner">Valid: {html.escape(str(preflight['valid']))}; persisted: {html.escape(str(preflight['persisted']))}</p>
<p>Missing sections:
{html.escape(", ".join(preflight['profile_validation']['missing'])) or "none"}</p>
<table><tr><th>Section</th><th>Present</th></tr>{validation_rows}</table>
<table><tr><th>Compared with current revision</th><th>Value</th></tr>
{''.join(f'<tr><th>{html.escape(str(k))}</th><td>{html.escape(str(v))}</td></tr>' for k, v in preflight['comparison']['stats'].items())}
</table>"""
        revise_form = ""
        if not status["immutable"]:
            revise_form = f"""
<h2>Preflight or revise report</h2>
<form method="post" action="/action">{hidden}
<input type="hidden" name="report_id" value="{html.escape(report_id)}">
<select name="profile"><option>default</option><option>concise</option>
<option>detailed</option></select><br>
<textarea name="body" rows="12" cols="90"></textarea><br>
<input name="reason" placeholder="Revision reason"><br>
<button name="action" value="preflight-report">Preflight</button>
<button name="action" value="revise-report">Revise</button></form>"""
        else:
            revise_form = (
                "<p class=\"banner\">Submitted reports are immutable; revision is "
                "not available.</p>"
            )
        from research_core.report_render import render_markdown

        rendered_body = render_markdown(str(report.get("body_markdown") or ""))
        body = f"""
<h1>Report review</h1>
<p class="muted no-print">This page is printable: use the browser print dialog
(Ctrl+P / Cmd+P) and choose Save as PDF. It can also be exported as Markdown,
HTML, JSON, PDF, SARIF, CSV or JUnit XML. Navigation, forms and controls are
hidden when printing.</p>
<p><a href="/">Back to control center</a> &middot;
<a href="/report?report_id={html.escape(report_id)}&amp;download=markdown">Download Markdown</a> &middot;
<a href="/report?report_id={html.escape(report_id)}&amp;download=html">HTML</a> &middot;
<a href="/report?report_id={html.escape(report_id)}&amp;download=json">JSON</a> &middot;
<a href="/report?report_id={html.escape(report_id)}&amp;download=pdf">PDF</a> &middot;
<a href="/report?report_id={html.escape(report_id)}&amp;download=sarif">SARIF</a> &middot;
<a href="/report?report_id={html.escape(report_id)}&amp;download=csv">CSV</a> &middot;
<a href="/report?report_id={html.escape(report_id)}&amp;download=junit">JUnit</a> &middot;
<a href="/api/findings">Findings JSON</a></p>
<table>
<tr><th>Title</th><td>{html.escape(str(status['title']))}</td></tr>
<tr><th>Lifecycle</th><td>{html.escape(str(status['lifecycle']))}</td></tr>
<tr><th>Profile</th><td>{html.escape(str(status['profile']))}</td></tr>
<tr><th>Readiness</th><td>{html.escape(str(status['readiness']['ready']))}</td></tr>
</table>
<h2>Report body</h2>
<article class="report-body">{rendered_body or "<p class='muted'>No report body recorded.</p>"}</article>
<h2>Readiness checks</h2>
<table><tr><th>Check</th><th>Passed</th><th>Explanation</th></tr>{readiness}</table>
<h2>Profile validation</h2>
<table><tr><th>Section</th><th>Present</th></tr>{validation}</table>
<p>Missing sections: {html.escape(", ".join(status['profile_validation']['missing'])) or "none"}</p>
<h2>Revisions</h2>
<table><tr><th>Version</th><th>Reason</th><th>Created</th><th>Bytes</th></tr>
{revisions}</table>
<h2>Revision comparison</h2>
<form method="get" action="/report">
<input type="hidden" name="report_id" value="{html.escape(report_id)}">
From <input name="from" size="4"> To <input name="to" size="4">
<button>Compare</button></form>
<table><tr><th>Metric</th><th>Value</th></tr>{stats_html}</table>
<table><tr><th>Section</th><th>Change</th><th>Word delta</th>
<th>Before</th><th>After</th></tr>{sections}</table>
<details><summary>Unified diff</summary><pre>{diff}</pre></details>
{preflight_html}
{revise_form}
"""
        return self._layout(
            f"Report {status['title']}",
            body,
            engagement=self._engagement_view(engagement_id),
            session_id=session_id,
            active="reports",
        )

    def _hypothesis_page(
        self,
        engagement_id: str,
        hypothesis_id: str,
        csrf: str,
        session_id: str = "",
    ) -> str:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
            raise PermissionError("Hypothesis is not in this Engagement")
        investigation = self.store.get_feature_investigation(
            str(hypothesis["investigation_id"])
        )
        feature = self.store.get_feature(str(hypothesis["feature_id"]))
        versions = self.store.list_hypothesis_versions(hypothesis_id)
        version_rows = "".join(
            "<tr><td>{version}</td><td>{claim}</td><td>{lifecycle}</td>"
            "<td>{conclusion}</td><td>{rationale}</td><td>{when}</td></tr>".format(
                version=html.escape(str(item["version"])),
                claim=html.escape(str(item["claim"])),
                lifecycle=html.escape(str(item["lifecycle"])),
                conclusion=html.escape(str(item["conclusion"])),
                rationale=html.escape(str(item["rationale"])),
                when=html.escape(str(item["recorded_at"])),
            )
            for item in versions
        )
        evidence_ids = json.loads(str(hypothesis["evidence_ids_json"]))
        evidence_rows = ""
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            evidence_rows += (
                "<tr><td>{id}</td><td>{type}</td><td>{sha}</td><td>{bytes}</td>"
                "<td>{captured}</td></tr>".format(
                    id=html.escape(evidence_id),
                    type=html.escape(str((record or {}).get("evidence_type", "MISSING"))),
                    sha=html.escape(str((record or {}).get("sha256", ""))[:16]),
                    bytes=html.escape(str((record or {}).get("byte_length", ""))),
                    captured=html.escape(str((record or {}).get("captured_at", ""))),
                )
            )
        actions = "".join(
            "<tr><td>{type}</td><td>{status}</td><td>{rationale}</td>"
            "<td>{details}</td></tr>".format(
                type=html.escape(str(item["action_type"])),
                status=html.escape(str(item["status"])),
                rationale=html.escape(str(item["rationale"])),
                details=self._proposal_details(
                    json.loads(str(item.get("payload_json") or "{}"))
                ),
            )
            for item in self.store.list_adaptive_actions(engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
            or hypothesis_id
            in json.loads(str(item.get("payload_json") or "{}")).get(
                "hypothesis_ids", []
            )
        )
        findings = [
            item
            for item in self.store.list_findings(engagement_id)
            if item["hypothesis_id"] == hypothesis_id
        ]
        objections = "".join(
            "<tr><td>{finding}</td><td>{category}</td><td>{claim}</td>"
            "<td>{reason}</td><td>{status}</td></tr>".format(
                finding=html.escape(str(item["finding_id"])[:8]),
                category=html.escape(str(item["category"])),
                claim=html.escape(str(item["claim"])),
                reason=html.escape(str(item["reason"])),
                status=html.escape(str(item["status"])),
            )
            for finding in findings
            for item in self.store.list_critic_objections(
                str(finding["finding_id"])
            )
        )
        lineage = "".join(
            "<tr><td>{source}</td><td>{target}</td><td>{relationship}</td>"
            "<td>{rationale}</td></tr>".format(
                source=html.escape(str(item["source_hypothesis_id"])[:8]),
                target=html.escape(str(item["target_hypothesis_id"])[:8]),
                relationship=html.escape(str(item["relationship"])),
                rationale=html.escape(str(item["rationale"])),
            )
            for item in self.store.list_hypothesis_lineage(engagement_id)
            if hypothesis_id
            in {
                str(item["source_hypothesis_id"]),
                str(item["target_hypothesis_id"]),
            }
        )
        quality_items = [
            item
            for item in self.store.list_hypothesis_quality(engagement_id)
            if item["hypothesis_id"] == hypothesis_id
        ]
        quality = quality_items[0] if quality_items else {}
        conclusion_rows = "".join(
            "<tr><td>{outcome}</td><td>{kind}</td><td>{provider}</td>"
            "<td>{rationale}</td><td>{created}</td></tr>".format(
                outcome=html.escape(str(item["outcome"])),
                kind=html.escape(str(item["verifier_kind"])),
                provider=html.escape(str(item["provider"])),
                rationale=html.escape(str(item["rationale"])),
                created=html.escape(str(item["created_at"])),
            )
            for item in self.store.list_conclusion_verifications(hypothesis_id)
        ) or '<tr><td colspan="5">No conclusion verification recorded.</td></tr>'
        body = f"""
<h1>Hypothesis detail</h1>
<p><a href="/">Back to control center</a> ·
<a href="/learning?hypothesis_id={html.escape(hypothesis_id)}">Contextual learning</a></p>
<table>
<tr><th>Title</th><td>{html.escape(str(hypothesis['title']))}</td></tr>
<tr><th>Claim</th><td>{html.escape(str(hypothesis['claim']))}</td></tr>
<tr><th>Claim scope</th><td><pre>{html.escape(json.dumps(json.loads(str(hypothesis.get('claim_scope_json') or '{}')), indent=2, default=str))}</pre></td></tr>
<tr><th>Feature</th><td>{html.escape(str((feature or {}).get('name', '')))}</td></tr>
<tr><th>Investigation</th><td>{html.escape(str(hypothesis['investigation_id']))}</td></tr>
<tr><th>Lifecycle</th><td>{html.escape(str(hypothesis['lifecycle']))}</td></tr>
<tr><th>Version</th><td>{html.escape(str(hypothesis['version']))}</td></tr>
<tr><th>Confidence</th><td>{html.escape(str(hypothesis['confidence']))}</td></tr>
<tr><th>Preconditions</th><td>{html.escape(str(quality.get('preconditions', '')))}</td></tr>
<tr><th>Expected secure behavior</th><td>{html.escape(str(quality.get('expected_secure_behavior', '')))}</td></tr>
<tr><th>Feature review outcome</th><td>{html.escape(str((investigation or {}).get('review_outcome', '')))}</td></tr>
<tr><th>Feature review rationale / gaps</th><td>{html.escape(str((investigation or {}).get('review_rationale', '')))}</td></tr>
</table>
<h2>Version history</h2><table><tr><th>Version</th><th>Claim</th><th>Lifecycle</th>
<th>Conclusion</th><th>Rationale</th><th>Recorded</th></tr>{version_rows}</table>
<h2>Evidence mapping</h2><table><tr><th>Evidence ID</th><th>Type</th>
<th>SHA-256</th><th>Bytes</th><th>Captured</th></tr>{evidence_rows}</table>
<h2>Conclusion verification history</h2><table><tr><th>Outcome</th><th>Verifier</th>
<th>Provider</th><th>Rationale</th><th>Recorded</th></tr>{conclusion_rows}</table>
<h2>Adaptive proposals and actions</h2><table><tr><th>Type</th><th>Status</th>
<th>Rationale</th><th>Proposal detail</th></tr>{actions}</table>
<h2>Critic objections for linked findings</h2><table><tr><th>Finding</th>
<th>Category</th><th>Claim</th><th>Reason</th><th>Status</th></tr>{objections}</table>
<h2>Lineage involving this hypothesis</h2><table><tr><th>Source</th><th>Target</th>
<th>Relationship</th><th>Rationale</th></tr>{lineage}</table>
"""
        return self._layout(
            f"Hypothesis {hypothesis['title']}",
            body,
            engagement=self._engagement_view(engagement_id),
            session_id=session_id,
            active="hypotheses",
        )

    @staticmethod
    def _inline_diff(segments: list[dict]) -> str:
        parts = []
        for item in segments:
            text = html.escape(str(item.get("text", "")))
            operation = str(item.get("op", "EQUAL"))
            if operation == "DELETE":
                parts.append(f"<del>{text}</del>")
            elif operation == "INSERT":
                parts.append(f"<ins>{text}</ins>")
            else:
                parts.append(text)
        return "".join(parts)

    @staticmethod
    def _proposal_details(payload: dict) -> str:
        if not payload:
            return ""
        parts = []
        if payload.get("quality_score") is not None:
            parts.append(
                "<div>quality score: {score}; semantic: {semantic}; independence: "
                "{independence}</div>".format(
                    score=html.escape(str(payload.get("quality_score"))),
                    semantic=html.escape(str(payload.get("semantic_compatibility"))),
                    independence=html.escape(
                        str(payload.get("evidence_independence"))
                    ),
                )
            )
        if payload.get("quality_flags"):
            parts.append(
                "<div>quality flags: {flags}</div>".format(
                    flags=html.escape(", ".join(map(str, payload["quality_flags"])))
                )
            )
        if payload.get("contradictions"):
            parts.append(
                "<div>contradictions: {items}</div>".format(
                    items=html.escape(", ".join(map(str, payload["contradictions"])))
                )
            )
        if payload.get("preserved_assumptions"):
            parts.append(
                "<div>preserved assumptions: {items}</div>".format(
                    items=html.escape(
                        "; ".join(map(str, payload["preserved_assumptions"]))
                    )
                )
            )
        children = payload.get("children") or []
        if children:
            rows = "".join(
                "<tr><td>{title}</td><td>{claim}</td><td>{evidence}</td>"
                "<td>{defensible}</td><td>{lineage}</td></tr>".format(
                    title=html.escape(str(child.get("title", ""))),
                    claim=html.escape(str(child.get("claim", ""))),
                    evidence=html.escape(
                        ", ".join(
                            str(item) for item in child.get("evidence_ids", [])
                        )
                    ),
                    defensible=html.escape(str(child.get("defensible", ""))),
                    lineage=html.escape(str(child.get("lineage_expected", ""))),
                )
                for child in children
            )
            parts.append(
                "<table><tr><th>Child title</th><th>Claim</th><th>Evidence IDs</th>"
                "<th>Directly defensible</th><th>Expected lineage</th></tr>"
                + rows
                + "</table>"
            )
        if payload.get("lineage_changes"):
            parts.append(
                "<div>expected lineage: {items}</div>".format(
                    items=html.escape(
                        json.dumps(payload["lineage_changes"], default=str)
                    )
                )
            )
        if payload.get("review_note"):
            parts.append(
                "<div>review note: {note}</div>".format(
                    note=html.escape(str(payload["review_note"]))
                )
            )
        summary_payload = {
            key: value
            for key, value in payload.items()
            if key not in {"children", "contradictions", "preserved_assumptions"}
        }
        parts.append(
            "<details><summary>Raw proposal metadata (Evidence IDs only)</summary>"
            "<pre>{payload}</pre></details>".format(
                payload=html.escape(
                    json.dumps(summary_payload, indent=2, default=str)
                )
            )
        )
        return "".join(parts)
