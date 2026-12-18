"""Unfamiliar controlled applications for operational black-box qualification.

These applications are intentionally not derived from the existing precision lab
routes or schemas. They expose only ordinary HTTP entry points; Zetsu is given an
origin URL and session identity files, never endpoint inventories, OpenAPI/GraphQL
schemas, HAR captures, or prebuilt attack-surface metadata.

Application A ("Borealis Freight Portal") is a server-rendered portal with a small
JS bundle, cookie sessions, sitemap/robots metadata and a REST order resource.
Application B ("Helios Chat") is a different architecture: an SPA shell whose
browser script renders forms/routes, plus bearer/cookie API and GraphQL/WebSocket
surface markers in an external bundle.

Both handlers are loopback-only test labs with inert seeded weaknesses and safe
negative controls; they never contact external hosts and contain no real secrets.
"""
from __future__ import annotations

import html
import json
import socketserver
import threading
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

SECURE_HEADERS = (
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Strict-Transport-Security", "max-age=31536000"),
)


class ThreadedServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _doc_headers(omit: str = "", cache_control: str = "private, no-store"):
    headers = [
        (name, value)
        for name, value in SECURE_HEADERS
        if name.lower() != omit.lower()
    ]
    headers.append(("Cache-Control", cache_control))
    return tuple(headers)


class _BaseHandler(BaseHTTPRequestHandler):
    protocols = ("HTTP/1.1",)

    def log_message(self, *args: object) -> None:
        return

    def _send(
        self,
        status: int,
        body: str | bytes,
        content_type: str = "text/html; charset=utf-8",
        headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def _html(self, body: str, *, omit: str = "", extra: tuple[tuple[str, str], ...] = ()) -> None:
        self._send(
            200,
            body,
            "text/html; charset=utf-8",
            _doc_headers(omit=omit) + extra,
        )

    def _json(self, status: int, value: object) -> None:
        self._send(status, json.dumps(value), "application/json")


class BorealisFreightHandler(_BaseHandler):
    """Unknown server-rendered freight portal with cookie-backed accounts."""

    requests: list[tuple[str, str]] = []
    lock = threading.Lock()

    def _record(self) -> None:
        with self.lock:
            type(self).requests.append((self.command, self.path))

    def _account(self) -> str:
        cookie = self.headers.get("Cookie", "")
        if "session=qual-alpha" in cookie:
            return "account-a"
        if "session=qual-beta" in cookie:
            return "account-b"
        return ""

    def _origin(self) -> str:
        host = self.headers.get("Host", "127.0.0.1")
        return f"http://{host}"

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        split = urlsplit(self.path)
        path = split.path or "/"
        query = parse_qs(split.query, keep_blank_values=True)
        raw_q = query.get("q", [""])[0]
        if path == "/":
            links = (
                ("/portal", "Portal"),
                ("/portal-safe", "Portal Safe"),
                ("/portal/search", "Search"),
                ("/portal/safe-search", "Safe Search"),
                ("/redirect", "Redirect"),
                ("/redirect-safe", "Redirect Safe"),
                ("/cors", "CORS"),
                ("/cors-safe", "CORS Safe"),
                ("/api/orders/7001", "Order 7001"),
                ("/api/orders/7011", "Order 7011"),
                ("/api/orders", "Orders API"),
                ("/ws/stream", "Realtime"),
            )
            body = (
                "<!doctype html><html><head><title>Borealis Freight</title>"
                '<link rel="manifest" href="/manifest.json">'
                '<script src="/static/app.js"></script></head><body>'
                "<h1>Borealis Freight Portal</h1><nav>"
                + "".join(f'<a href="{href}">{label}</a> ' for href, label in links)
                + "</nav></body></html>"
            )
            self._html(body)
            return
        if path == "/portal":
            # Seeded MIS-04: browser security header deliberately omitted.
            body = (
                "<!doctype html><html><head><title>Borealis Portal</title></head>"
                "<body><h1>Customer portal</h1>"
                '<p><a href="/portal/search">Track shipment</a></p></body></html>'
            )
            self._html(body, omit="X-Content-Type-Options")
            return
        if path == "/portal-safe":
            body = (
                "<!doctype html><html><head><title>Borealis Portal Safe</title></head>"
                "<body><h1>Customer portal</h1><p>All headers present.</p></body></html>"
            )
            self._html(body)
            return
        if path in {"/portal/search", "/portal/safe-search"}:
            escaped = html.escape(raw_q, quote=True)
            reflected = escaped if path.endswith("safe-search") else raw_q
            result = f"Results for {reflected}" if reflected else "Enter a tracking code."
            body = (
                "<!doctype html><html><head><title>Shipment Search</title></head>"
                "<body><h1>Track a shipment</h1>"
                '<form action="' + html.escape(path, quote=True) + '" method="get">'
                '<input name="q" value="' + html.escape(raw_q, quote=True) + '">'
                "<button>Search</button></form>"
                f'<div class="result">{result}</div></body></html>'
            )
            self._html(body)
            return
        if path in {"/redirect", "/redirect-safe"}:
            target = "/portal"
            requested = query.get("next", [""])[0]
            if requested and not path.endswith("safe"):
                target = requested
            self._send(302, "", "text/plain", (("Location", target),))
            return
        if path in {"/cors", "/cors-safe"}:
            origin = self.headers.get("Origin", "")
            headers: list[tuple[str, str]] = []
            if path == "/cors" and origin:
                headers = [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                ]
            elif path == "/cors-safe":
                headers = [("Access-Control-Allow-Origin", "https://trusted.example")]
            self._send(200, json.dumps({"ok": True}), "application/json", tuple(headers))
            return
        if path == "/api/orders":
            if not self._account():
                self._json(401, {"error": "authentication required"})
                return
            self._send(200, json.dumps({"orders": [{"id": "7001", "status": "in_transit"}]}), "application/json")
            return
        if path in {"/api/orders/7001", "/api/orders/7011"}:
            account = self._account()
            if not account:
                self._json(401, {"error": "authentication required"})
                return
            order_id = path.rsplit("/", 1)[-1]
            if order_id == "7011" and account != "account-a":
                self._json(403, {"error": "forbidden"})
                return
            # Seeded IDOR/tenant boundary on 7001: account-b also receives it.
            self._send(
                200,
                json.dumps(
                    {
                        "id": order_id,
                        "owner": "account-a",
                        "status": "in_transit",
                        "destination": "Harbor Terminal 4",
                    }
                ),
                "application/json",
            )
            return
        if path == "/debug":
            self._send(
                200,
                json.dumps(
                    {
                        "trace": "Traceback (most recent call last):\n  File \"freight.py\", line 91",
                        "debug": True,
                    }
                ),
                "application/json",
            )
            return
        if path == "/static/app.js":
            bundle = (
                'const routes = ["/api/orders", "/api/orders/7001", '
                '"/api/orders/7011", "/graphql", "/ws/stream"];\n'
                "//# sourceMappingURL=/static/app.js.map\n"
            )
            self._send(200, bundle, "application/javascript; charset=utf-8")
            return
        if path == "/robots.txt":
            self._send(
                200,
                "User-agent: *\nDisallow: /internal/freight\nCrawl-delay: 1\n",
                "text/plain; charset=utf-8",
            )
            return
        if path == "/sitemap.xml":
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<urlset><url><loc>"
                + html.escape(self._origin(), quote=True)
                + "/about</loc></url></urlset>"
            )
            self._send(200, body, "application/xml; charset=utf-8")
            return
        if path == "/about":
            self._html(
                "<!doctype html><html><head><title>About Borealis</title></head>"
                "<body><h1>About Borealis Freight</h1></body></html>"
            )
            return
        if path == "/shipments/audit":
            # Not linked from the initial surface. Used to exercise campaign
            # research re-entry when a new surface appears after the baseline.
            self._send(
                200,
                json.dumps({"audit": "ok", "source": "late-discovered"}),
                "application/json",
            )
            return
        if path == "/ws/stream":
            self._send(
                405,
                json.dumps({"error": "upgrade required", "protocol": "websocket"}),
                "application/json",
                (("Allow", "UPGRADE"),),
            )
            return
        self._send(404, "not found", "text/plain; charset=utf-8")


class HeliosChatHandler(_BaseHandler):
    """Different architecture: SPA shell + bundle routes + cookie/bearer API."""

    requests: list[tuple[str, str]] = []
    lock = threading.Lock()

    def _record(self) -> None:
        with self.lock:
            type(self).requests.append((self.command, self.path))

    def _authenticated(self) -> bool:
        cookie = self.headers.get("Cookie", "")
        bearer = self.headers.get("Authorization", "")
        return "session=helios-alpha" in cookie or bearer == "Bearer helios-alpha"

    def do_GET(self) -> None:  # noqa: N802
        self._record()
        path = (urlsplit(self.path).path or "/")
        query = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        if path == "/":
            body = (
                "<!doctype html><html><head><title>Helios Chat</title>"
                '<script src="/assets/app.js" defer></script></head><body>'
                "<h1>Helios Chat</h1>"
                '<a href="/app">Open App</a> '
                '<a href="/welcome">Welcome</a> '
                '<a href="/welcome-safe">Welcome Safe</a> '
                '<a href="/redirect">Redirect</a> '
                '<a href="/redirect-safe">Redirect Safe</a>'
                '<div id="app">Loading...</div></body></html>'
            )
            self._html(body)
            return
        if path == "/app" or path.startswith("/app/room/"):
            body = (
                "<!doctype html><html><head><title>Helios Chat App</title>"
                '<script src="/assets/app.js" defer></script></head><body>'
                "<h1>Helios Chat App</h1>"
                '<div id="app">Loading workspace...</div></body></html>'
            )
            self._html(body)
            return
        if path in {"/welcome", "/welcome-safe"}:
            # Seeded BRW-06: the seed trusts X-Forwarded-Host in a generated link;
            # the safe control always uses a relative link.
            forwarded = self.headers.get("X-Forwarded-Host", "")
            link = (
                f"http://{forwarded}/home"
                if forwarded and not path.endswith("safe")
                else "/app"
            )
            body = (
                "<!doctype html><html><head><title>Welcome to Helios</title></head>"
                f'<body><h1>Welcome</h1><a href="{html.escape(link, quote=True)}">Home</a></body></html>'
            )
            self._html(body)
            return
        if path in {"/redirect", "/redirect-safe"}:
            target = "/app"
            requested = query.get("next", [""])[0]
            if requested and not path.endswith("safe"):
                target = requested
            self._send(302, "", "text/plain", (("Location", target),))
            return
        if path == "/api/v1/sessions":
            if not self._authenticated():
                self._json(401, {"error": "authentication required"})
                return
            self._send(
                200,
                json.dumps({"sessions": [{"id": "s1", "user": "alpha"}]}),
                "application/json",
            )
            return
        if path == "/graphql":
            self._send(
                405,
                json.dumps({"error": "POST required", "graphql": True}),
                "application/json",
                (("Allow", "POST"),),
            )
            return
        if path == "/ws/chat":
            self._send(
                405,
                json.dumps({"error": "upgrade required", "protocol": "websocket"}),
                "application/json",
                (("Allow", "UPGRADE"),),
            )
            return
        if path == "/assets/app.js":
            bundle = (
                'const apiRoutes = ["/api/v1/sessions", "/graphql", "/ws/chat"];\n'
                "document.addEventListener('DOMContentLoaded', function () {\n"
                "  const root = document.getElementById('app');\n"
                "  if (!root) return;\n"
                "  document.title = 'Helios Chat Workspace';\n"
                "  root.innerHTML = '<h1 id=\"app-title\">Helios Chat Workspace</h1>' +\n"
                "    '<p>Rooms</p><a href=\"/app/room/42\">Room 42</a>' +\n"
                "    '<form action=\"/api/v1/rooms\" method=\"post\">' +\n"
                "    '<input name=\"room\" type=\"text\" required>' +\n"
                "    '<input name=\"topic\" type=\"text\"></form>';\n"
                "});\n"
                "//# sourceMappingURL=/assets/app.js.map\n"
            )
            self._send(200, bundle, "application/javascript; charset=utf-8")
            return
        if path == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /internal/chat\n", "text/plain")
            return
        if path == "/sitemap.xml":
            body = (
                '<?xml version="1.0" encoding="UTF-8"?><urlset><url><loc>'
                + html.escape(f"http://{self.headers.get('Host', '127.0.0.1')}/app", quote=True)
                + "</loc></url></urlset>"
            )
            self._send(200, body, "application/xml")
            return
        self._send(404, "not found", "text/plain; charset=utf-8")


class RunningApp:
    def __init__(self, handler: type[BaseHTTPRequestHandler]):
        self.server = ThreadedServer(("127.0.0.1", 0), handler)
        self.port = int(self.server.server_address[1])
        self.origin = f"http://127.0.0.1:{self.port}"
        self.handler = handler
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def start_apps() -> tuple[RunningApp, RunningApp]:
    return (
        RunningApp(BorealisFreightHandler),
        RunningApp(HeliosChatHandler),
    )


__all__ = [
    "BorealisFreightHandler",
    "HeliosChatHandler",
    "RunningApp",
    "ThreadedServer",
    "start_apps",
]
