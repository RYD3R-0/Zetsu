"""A small, seeded HTTP lab for live-class conformance tests.

This is not a product target and it contains no real data. It exists so a live
runtime can be exercised end to end without pointing tests at a third party: the
secure and insecure variants of each behaviour are explicit, deterministic, and
local.

The lab is deliberately boring: GET/HEAD only, no authentication backend, no
external calls. Endpoints are added as a class is implemented; the first is
`MIS-04` security headers.
"""
from __future__ import annotations

import html
import http.server
import socketserver
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

_SECURE_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Strict-Transport-Security", "max-age=31536000"),
)

_DOCUMENT = (
    "<html><head><title>Zetsu Lab</title></head>"
    "<body><h1>Deterministic lab page</h1>"
    "<a href=\"/insecure\">insecure variant</a>"
    "<a href=\"/private/broken\">broken private variant</a>"
    "<a href=\"/admin/users\">admin function variant</a>"
    "<a href=\"/admin/users/safe\">safe admin function variant</a>"
    "<a href=\"/cors\">cors variant</a>"
    "<a href=\"/debug\">debug variant</a>"
    "<a href=\"/redirect\">redirect variant</a>"
    "<a href=\"/host-header\">host header variant</a>"
    "<a href=\"/reflect\">reflect variant</a>"
    "<a href=\"/file\">file variant</a>"
    "<a href=\"/file/safe\">safe file variant</a>"
    "<a href=\"/ssti\">ssti variant</a>"
    "<a href=\"/ssti/safe\">safe ssti variant</a>"
    "<a href=\"/nosql\">nosql variant</a>"
    "<a href=\"/nosql/safe\">safe nosql variant</a>"
    "<a href=\"/account\">account variant</a>"
    "<a href=\"/account/safe\">safe account variant</a>"
    "<a href=\"/cache\">cache variant</a>"
    "<a href=\"/cache/safe\">safe cache variant</a>"
    "<a href=\"/orders/5512\">order variant</a>"
    "<a href=\"/orders/5512/safe\">safe order variant</a></body></html>"
)


@dataclass
class LabState:
    requests: list[dict[str, object]] = field(default_factory=list)


class LabHandler(http.server.BaseHTTPRequestHandler):
    server_version = "ZetsuLab/1.0"

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parts = urlsplit(self.path)
        path = parts.path
        state: LabState = self.server.lab_state  # type: ignore[attr-defined]
        state.requests.append({"method": "GET", "path": self.path})

        status = 200
        body = _DOCUMENT
        headers = list(_SECURE_HEADERS)
        content_type = "text/html; charset=utf-8"

        if path == "/insecure":
            headers = []
        elif path == "/login":
            status = 200
            body = "<html><title>Sign in</title><body>Sign in</body></html>"
        elif path == "/private":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                body = '{"id":1,"owner":"account-a"}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/private/open":
            body = '{"id":1,"owner":"account-a"}'
            content_type = "application/json"
        elif path == "/private/broken":
            body = '{"id":1,"owner":"account-a"}'
            content_type = "application/json"
        elif path == "/admin/users":
            session = self.headers.get("Cookie", "")
            if (
                "session=lab-admin" in session
                or "session=lab-user-b" in session
            ):
                body = '{"users":[{"id":1}]}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/admin/users/safe":
            session = self.headers.get("Cookie", "")
            if "session=lab-admin" in session:
                body = '{"users":[{"id":1}]}'
            elif "session=lab-user-b" in session:
                status = 403
                body = '{"error":"forbidden"}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path.startswith("/users/"):
            user = path.rsplit("/", 1)[-1]
            session = self.headers.get("Cookie", "")
            if user == "1" and "session=lab-user-a" in session:
                body = '{"id":1,"owner":"account-a"}'
                content_type = "application/json"
            elif user == "2" and "session=lab-user-b" in session:
                body = '{"id":2,"owner":"account-b"}'
                content_type = "application/json"
            else:
                status = 403
                body = '{"error":"forbidden"}'
                content_type = "application/json"
        elif path == "/cors":
            origin = self.headers.get("Origin", "")
            if origin:
                headers.append(("Access-Control-Allow-Origin", origin))
                headers.append(("Access-Control-Allow-Credentials", "true"))
        elif path == "/debug":
            body = (
                "<html><body><pre>Traceback (most recent call last):\n"
                "  File \"/srv/app.py\", line 42, in handler\n"
                "RuntimeError: lab debug detail</pre></body></html>"
            )
        elif path == "/redirect":
            target = parse_qs(parts.query).get("next", [""])[0]
            if target:
                status = 302
                headers = [("Location", target)]
                body = ""
            else:
                body = "<html><body><a href=\"/\">home</a></body></html>"
        elif path == "/host-header":
            forwarded = self.headers.get("X-Forwarded-Host", "")
            if forwarded:
                status = 302
                headers = [("Location", f"https://{forwarded}/reset")]
                body = ""
            else:
                body = "<html><body><a href=\"/\">home</a></body></html>"
        elif path == "/reflect":
            value = parse_qs(parts.query).get("q", [""])[0]
            body = f"<html><body>You searched for: {value}</body></html>"
        elif path == "/file":
            value = parse_qs(parts.query).get("file", [""])[0]
            if ".." in value:
                body = (
                    "root:x:0:0:root:/root:/bin/bash\n"
                    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                )
                content_type = "text/plain; charset=utf-8"
            else:
                body = "<html><body>file viewer</body></html>"
        elif path == "/file/safe":
            value = parse_qs(parts.query).get("file", [""])[0]
            if ".." in value:
                status = 404
                body = "not found"
                content_type = "text/plain; charset=utf-8"
            else:
                body = "<html><body>safe file viewer</body></html>"
        elif path == "/ssti":
            value = parse_qs(parts.query).get("q", [""])[0]
            body = (
                "<html><body>Result: 49</body></html>"
                if "{{7*7}}" in value
                else "<html><body>ssti viewer</body></html>"
            )
        elif path == "/ssti/safe":
            value = parse_qs(parts.query).get("q", [""])[0]
            body = f"<html><body>Result: {html.escape(value)}</body></html>"
        elif path == "/nosql":
            values = parse_qs(parts.query)
            is_true = any("$ne" in key for key in values)
            pad = 120 if is_true else 20
            body = "<html><body>" + ("A" * pad) + "</body></html>"
        elif path == "/nosql/safe":
            body = "<html><body>" + ("A" * 20) + "</body></html>"
        elif path == "/account":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                body = "<html><body>Private account</body></html>"
                headers = list(_SECURE_HEADERS) + [
                    ("Cache-Control", "public, max-age=60")
                ]
            else:
                body = "<html><body>Sign in</body></html>"
                headers = list(_SECURE_HEADERS) + [
                    ("Cache-Control", "no-store")
                ]
        elif path == "/account/safe":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                body = "<html><body>Private account</body></html>"
                headers = list(_SECURE_HEADERS) + [
                    ("Cache-Control", "private, no-store")
                ]
            else:
                body = "<html><body>Sign in</body></html>"
                headers = list(_SECURE_HEADERS) + [
                    ("Cache-Control", "no-store")
                ]
        elif path == "/cache":
            value = parse_qs(parts.query).get("q", [""])[0]
            body = (
                "<html><body>You searched for: "
                f"{html.escape(value)}</body></html>"
            )
            headers = list(_SECURE_HEADERS) + [
                ("Cache-Control", "public, max-age=60")
            ]
        elif path == "/cache/safe":
            value = parse_qs(parts.query).get("q", [""])[0]
            body = (
                "<html><body>You searched for: "
                f"{html.escape(value)}</body></html>"
            )
            headers = list(_SECURE_HEADERS) + [
                ("Cache-Control", "private, no-store")
            ]
        elif path == "/orders/5512":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session or "session=lab-user-b" in session:
                body = '{"id":"5512","owner":"account-a","total":40}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/orders/5512/safe":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                body = '{"id":"5512","owner":"account-a","total":40}'
            elif "session=lab-user-b" in session:
                status = 403
                body = '{"error":"forbidden"}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/backup.zip":
            body = "PK\u0003\u0004 not a real archive"
            content_type = "application/zip"
        elif path == "/api":
            body = '{"version":1,"ok":true}'
            content_type = "application/json"

        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


class LabServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler=LabHandler):
        super().__init__(address, handler)
        self.lab_state = LabState()


def build_lab_server(host: str = "127.0.0.1", port: int = 0) -> LabServer:
    return LabServer((host, port))


def main() -> int:
    server = build_lab_server()
    host, port = server.server_address
    print(f"lab listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
