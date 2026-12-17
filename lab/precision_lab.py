"""Deterministic 34-seed / 34-control precision conformance lab.

Declared-seed and secure-control fixtures for every enabled live class, served
over loopback only. The fixture map is data (`SEED_CASES`, `CONTROL_CASES`) so
the conformance test can score the live engine's confirmed findings against the
intended outcome without reading implementation details. The AZ-04 cases share
the AZ-01 object endpoints because a cross-account object read across two
declared tenants is also a tenant-isolation finding, and add a tenant-specific
control endpoint.

All endpoints are in one isolated namespace (`/matrix/...`, `/admin/...`) and
the root document carries the complete link set so live recon discovers exactly
these endpoints. Every document sets the browser-security headers and a private
cache policy unless that is the class under test, so a seed for one class does
not become an accidental seed for another.
"""
from __future__ import annotations

import html
import http.client
import json
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

# (subclass, path) pairs that MUST produce a confirmed finding.
SEED_CASES: tuple[tuple[str, str], ...] = (
    ("MIS-04", "/matrix/doc/mis04"),
    ("MIS-04", "/matrix/doc/mis04-b"),
    ("BRW-06", "/matrix/doc/brw06"),
    ("INJ-09", "/matrix/doc/inj09"),
    ("INJ-09", "/matrix/doc/inj09-b"),
    ("INJ-07", "/matrix/doc/inj07"),
    ("INJ-01", "/matrix/doc/inj09"),
    ("INJ-01", "/matrix/doc/inj09-b"),
    ("INJ-04", "/matrix/sqli/seed"),
    ("INJ-06", "/matrix/cmd/seed"),
    ("INJ-08", "/matrix/ldap/seed"),
    ("INJ-05", "/matrix/doc/inj05"),
    ("SRF-01", "/matrix/ssrf/seed"),
    ("BRW-07", "/matrix/doc/brw07"),
    ("BRW-08", "/matrix/doc/brw08"),
    ("MIS-02", "/matrix/debug/seed"),
    ("MIS-05", "/matrix/backup-seed.sql"),
    ("BRW-02", "/matrix/cors-seed"),
    ("BRW-04", "/matrix/redirect-seed"),
    ("BRW-04", "/matrix/redirect-seed-b"),
    ("SRF-03", "/matrix/file/seed"),
    ("AZ-01", "/matrix/orders/7001"),
    ("AZ-01", "/matrix/orders/7010"),
    ("AZ-04", "/matrix/orders/7001"),
    ("AZ-04", "/matrix/orders/7010"),
    ("AZ-06", "/matrix/orders/7001"),
    ("AZ-06", "/matrix/orders/7010"),
    ("AZ-01", "/matrix/files/6001"),
    ("AZ-04", "/matrix/files/6001"),
    ("AZ-06", "/matrix/files/6001"),
    ("SRF-05", "/matrix/files/6001"),
    ("AZ-02", "/admin/matrix-seed"),
    ("AZ-02", "/admin/matrix-seed-b"),
    ("AUTH-01", "/matrix/private/seed"),
)

# (subclass, path) pairs that MUST NOT produce a confirmed finding.
CONTROL_CASES: tuple[tuple[str, str], ...] = (
    ("MIS-04", "/matrix/doc/safe"),
    ("BRW-06", "/matrix/doc/safe"),
    ("INJ-09", "/matrix/doc/safe"),
    ("INJ-07", "/matrix/doc/safe"),
    ("INJ-01", "/matrix/doc/safe"),
    ("INJ-01", "/matrix/doc/safe-b"),
    ("INJ-04", "/matrix/sqli/safe"),
    ("INJ-06", "/matrix/cmd/safe"),
    ("INJ-08", "/matrix/ldap/safe"),
    ("INJ-05", "/matrix/doc/safe"),
    ("SRF-01", "/matrix/ssrf/safe"),
    ("BRW-07", "/matrix/doc/safe"),
    ("BRW-08", "/matrix/doc/safe"),
    ("MIS-04", "/matrix/doc/safe-b"),
    ("BRW-06", "/matrix/doc/safe-b"),
    ("INJ-09", "/matrix/doc/safe-b"),
    ("INJ-07", "/matrix/doc/safe-b"),
    ("INJ-05", "/matrix/doc/safe-b"),
    ("MIS-02", "/matrix/debug/safe"),
    ("MIS-05", "/matrix/backup-safe.sql"),
    ("BRW-02", "/matrix/cors-safe"),
    ("BRW-04", "/matrix/redirect-safe"),
    ("SRF-03", "/matrix/file/safe"),
    ("AZ-01", "/matrix/orders/7011"),
    ("AZ-04", "/matrix/orders/7011"),
    ("AZ-04", "/matrix/tenants/7211"),
    ("AZ-06", "/matrix/orders/7011"),
    ("AZ-06", "/matrix/tenants/7211"),
    ("AZ-01", "/matrix/files/6011"),
    ("AZ-04", "/matrix/files/6011"),
    ("AZ-06", "/matrix/files/6011"),
    ("SRF-05", "/matrix/files/6011"),
    ("AZ-02", "/admin/matrix-safe"),
    ("AUTH-01", "/matrix/private/safe"),
)

LINKS: tuple[str, ...] = tuple(
    sorted({path for _subclass, path in SEED_CASES + CONTROL_CASES})
)

_SECURE_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Strict-Transport-Security", "max-age=31536000"),
)

_ORDERS = {
    "7001": ("seed", "account-a"),
    "7010": ("seed", "account-a"),
    "7011": ("control", "account-a"),
    "7211": ("control", "account-a"),
    "6001": ("seed", "account-a"),
    "6011": ("control", "account-a"),
}


class PrecisionLabHandler(BaseHTTPRequestHandler):
    protocols = ("HTTP/1.1",)

    def log_message(self, *args: object) -> None:  # noqa: D401 - quiet fixture
        return

    # -- helpers -----------------------------------------------------------
    def _cookie(self) -> str:
        return self.headers.get("Cookie", "")

    def _account(self) -> str:
        cookie = self._cookie()
        if "session=matrix-a" in cookie:
            return "matrix-a"
        if "session=matrix-b" in cookie:
            return "matrix-b"
        return ""

    def _send(
        self,
        status: int,
        body: str,
        content_type: str,
        headers: tuple[tuple[str, str], ...] = (),
    ) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(raw)

    def _doc_headers(
        self,
        *,
        cache_control: str = "private, no-store",
        omit: str = "",
    ) -> list[tuple[str, str]]:
        headers = [
            (key, value)
            for key, value in _SECURE_HEADERS
            if key.lower() != omit.lower()
        ]
        headers.append(("Cache-Control", cache_control))
        return headers

    def _json(self, status: int, value: object) -> None:
        self._send(status, json.dumps(value), "application/json")

    def _plain(self, status: int, body: str) -> None:
        self._send(status, body, "text/plain; charset=utf-8")

    # -- dispatch ----------------------------------------------------------
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parts = urlsplit(self.path)
        path = parts.path or "/"
        query = parse_qs(parts.query)
        raw_query = parts.query
        if path == "/":
            self._root()
            return
        if path == "/sitemap.xml":
            locations = "".join(
                f"<url><loc>http://127.0.0.1{html.escape(item)}</loc></url>"
                for item in LINKS
            )
            self._send(
                200,
                '<?xml version="1.0"?><urlset>' + locations + "</urlset>",
                "application/xml",
            )
            return
        if path.startswith("/matrix/doc/"):
            self._document(path.rsplit("/", 1)[-1], query, raw_query)
            return
        if path == "/matrix/debug/seed":
            self._json(
                200,
                {
                    "debug": True,
                    "traceback": (
                        "Traceback (most recent call last):\n"
                        "  File \"/srv/app.py\", line 42, in handler\n"
                        "RuntimeError: matrix debug detail"
                    ),
                },
            )
            return
        if path == "/matrix/debug/safe":
            self._json(200, {"status": "ok"})
            return
        if path == "/matrix/backup-seed.sql":
            self._send(
                200,
                "CREATE TABLE users (id int); DB_PASSWORD=matrix-demo;",
                "text/plain; charset=utf-8",
            )
            return
        if path == "/matrix/backup-safe.sql":
            self._plain(404, "not found")
            return
        if path == "/matrix/sqli/seed":
            q = query.get("q", [""])[0]
            if "' AND '1'='1" in q:
                body = "Search results: " + ("row;" * 80)
            elif "' AND '1'='2" in q:
                body = "No rows found"
            elif "AND" in q:
                body = "Query syntax error"
            else:
                body = "Showing results for alpha"
            self._send(200, body, "text/html; charset=utf-8", tuple(self._doc_headers()))
            return
        if path == "/matrix/sqli/safe":
            self._send(
                200,
                "Safe search results",
                "text/html; charset=utf-8",
                tuple(self._doc_headers()),
            )
            return
        if path == "/matrix/cmd/seed":
            q = query.get("q", [""])[0]
            body = (
                "probe output: uid=0(root) gid=0(root) groups=0(root)"
                if ";id" in q
                else "probe output: ok"
            )
            self._send(200, body, "text/html; charset=utf-8", tuple(self._doc_headers()))
            return
        if path == "/matrix/cmd/safe":
            self._send(
                200,
                "probe output: ok",
                "text/html; charset=utf-8",
                tuple(self._doc_headers()),
            )
            return
        if path == "/matrix/ldap/seed":
            q = query.get("q", [""])[0]
            body = (
                "javax.naming.NamingException: ldap_search failed"
                if "*" in q
                else "lookup ok"
            )
            self._send(200, body, "text/html; charset=utf-8", tuple(self._doc_headers()))
            return
        if path == "/matrix/ldap/safe":
            self._send(
                200,
                "lookup ok",
                "text/html; charset=utf-8",
                tuple(self._doc_headers()),
            )
            return
        if path == "/matrix/cors-seed":
            origin = self.headers.get("Origin", "")
            headers = []
            if origin:
                headers = [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                ]
            self._send(200, "{}", "application/json", tuple(headers))
            return
        if path == "/matrix/cors-safe":
            self._send(200, "{}", "application/json")
            return
        if path in {"/matrix/redirect-seed", "/matrix/redirect-seed-b"}:
            target = query.get("next", [""])[0]
            if target:
                self._send(302, "", "text/plain", (("Location", target),))
            else:
                self._plain(200, "redirect seed")
            return
        if path == "/matrix/redirect-safe":
            if query.get("next", [""])[0]:
                self._send(
                    302,
                    "",
                    "text/plain",
                    (("Location", "/matrix/redirect-safe"),),
                )
            else:
                self._plain(200, "redirect safe")
            return
        if path == "/matrix/file/seed":
            if ".." in raw_query.lower():
                self._plain(200, "root:x:0:0:root:/root:/bin/bash\n")
            else:
                self._plain(200, "file viewer")
            return
        if path == "/matrix/file/safe":
            self._plain(200, "safe file viewer")
            return
        if path == "/matrix/ssrf/seed":
            # Deterministic blind-SSRF seed: fetch ONLY a loopback callback URL
            # supplied by the probe, never an arbitrary remote destination.
            target = query.get("url", [""])[0]
            if not target:
                self._json(200, {"seed": True, "fetched": False})
                return
            target_parts = urlsplit(target)
            if (
                target_parts.scheme == "http"
                and target_parts.hostname in {"127.0.0.1", "localhost"}
                and target_parts.path.startswith("/oast/")
            ):
                try:
                    connection = http.client.HTTPConnection(
                        target_parts.hostname,
                        target_parts.port or 80,
                        timeout=2,
                    )
                    try:
                        connection.request(
                            "GET",
                            target_parts.path
                            + (f"?{target_parts.query}" if target_parts.query else ""),
                        )
                        response = connection.getresponse()
                        response.read()
                        status = response.status
                    finally:
                        connection.close()
                except Exception:
                    status = 0
                self._json(200, {"fetched": True, "callback_status": status})
            else:
                self._plain(400, "callback target refused")
            return
        if path == "/matrix/ssrf/safe":
            self._json(200, {"fetched": False, "safe": True})
            return
        if path in {
            "/matrix/orders/7001",
            "/matrix/orders/7010",
            "/matrix/orders/7011",
            "/matrix/tenants/7211",
            "/matrix/files/6001",
            "/matrix/files/6011",
        }:
            self._order(path.rsplit("/", 1)[-1])
            return
        if path in {"/admin", "/matrix/private"}:
            self._json(401, {"error": "authentication required"})
            return
        if path in {"/admin/matrix-seed", "/admin/matrix-seed-b"}:
            if self._account() in {"matrix-a", "matrix-b"}:
                self._json(200, {"users": [{"id": 1}]})
            else:
                self._json(401, {"error": "authentication required"})
            return
        if path == "/admin/matrix-safe":
            account = self._account()
            if account == "matrix-a":
                self._json(200, {"users": [{"id": 1}]})
            elif account == "matrix-b":
                self._json(403, {"error": "forbidden"})
            else:
                self._json(401, {"error": "authentication required"})
            return
        if path == "/matrix/private/seed":
            self._json(200, {"id": "9001", "owner": "account-a"})
            return
        if path == "/matrix/private/safe":
            if self._account():
                self._json(200, {"id": "9002", "owner": "account-a"})
            else:
                self._json(401, {"error": "authentication required"})
            return
        self._plain(404, "not found")

    def _root(self) -> None:
        anchors = "".join(
            f'<a href="{html.escape(path)}">{html.escape(path)}</a> '
            for path in LINKS
        )
        body = (
            "<html><head><title>Matrix root</title></head><body>"
            "<h1>Precision matrix</h1>" + anchors + "</body></html>"
        )
        self._send(
            200,
            body,
            "text/html; charset=utf-8",
            tuple(self._doc_headers()),
        )

    def _order(self, order_id: str) -> None:
        kind, owner = _ORDERS[order_id]
        account = self._account()
        if not account:
            self._json(401, {"error": "authentication required"})
            return
        if kind == "seed" or account == "matrix-a":
            self._json(200, {"id": order_id, "owner": owner})
            return
        self._json(403, {"error": "forbidden"})

    def _document(
        self,
        name: str,
        query: dict[str, list[str]],
        raw_query: str,
    ) -> None:
        q = query.get("q", [""])[0]
        escaped = html.escape(q)
        body = (
            f"<html><body><h1>Matrix {html.escape(name)}</h1>"
            f"<p>Query: {escaped}</p></body></html>"
        )
        headers = self._doc_headers()
        status = 200
        content_type = "text/html; charset=utf-8"
        if name == "mis04":
            headers = self._doc_headers(omit="Content-Security-Policy")
        elif name == "mis04-b":
            headers = self._doc_headers(omit="X-Frame-Options")
        elif name == "brw06":
            forwarded = self.headers.get("X-Forwarded-Host", "")
            if forwarded:
                headers = self._doc_headers()
                headers.append(("Location", f"https://{forwarded}/reset"))
                status = 302
                body = ""
        elif name in {"inj09", "inj09-b"} and q:
            body = (
                f"<html><body><h1>Matrix {html.escape(name)}</h1>"
                f"<p>Query: {q}</p></body></html>"
            )
        elif name == "inj07" and "{{7*7}}" in q:
            body = (
                f"<html><body><h1>Matrix {html.escape(name)}</h1>"
                "<p>Result: 49</p></body></html>"
            )
        elif name == "inj05":
            pad = 200 if "$ne" in raw_query else 20
            body = (
                f"<html><body><h1>Matrix {html.escape(name)}</h1>"
                f"<p>Query: {escaped}</p><p>{'A' * pad}</p></body></html>"
            )
        elif name == "brw07" and raw_query:
            # Any query value is reflected into a publicly cacheable response;
            # the flaw does not depend on recognising a particular probe token.
            headers = self._doc_headers(cache_control="public, max-age=60")
        elif name == "brw08" and not raw_query and self._account():
            headers = self._doc_headers(cache_control="public, max-age=300")
        self._send(status, body, content_type, tuple(headers))


__all__ = ["CONTROL_CASES", "LINKS", "PrecisionLabHandler", "SEED_CASES"]
