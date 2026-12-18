"""Deterministic 55-seed / 54-control precision conformance lab.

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
    ("MIS-01", "/matrix/secrets/seed"),
    ("MIS-03", "/matrix/storage/seed"),
    ("MIS-07", "/matrix/profile/seed"),
    ("BRW-03", "/matrix/settings/seed"),
    # The clickjacking seed page is also genuinely missing X-Frame-Options, so
    # the header-policy class confirms on the same page. Declaring both keeps
    # the false-positive gate exact instead of hiding one true finding.
    ("MIS-04", "/matrix/settings/seed"),
    # Approval-bound state-changing classes: the write is accepted from the
    # under-privileged identity and read back as elevated. The matrix run
    # approves the exact operation fingerprints between the first and second
    # pass, which is the real operator flow.
    ("AZ-03", "/matrix/profile/role"),
    ("AZ-05", "/matrix/profile/role"),
    ("AUTH-06", "/matrix/oauth/seed"),
    ("AUTH-03", "/matrix/recover/seed"),
    ("MIS-06", "/matrix/login/seed"),
    ("AUTH-07", "/matrix/register/seed"),
    ("SRF-04", "/matrix/upload/seed"),
    ("SRF-06", "/matrix/parser/seed"),
    ("SRF-07", "/matrix/deserialize/seed"),
    ("BRW-01", "/matrix/preferences/csrf"),
    ("BRW-09", "/matrix/preferences/origin"),
    ("INJ-02", "/matrix/comments/seed"),
    ("AUTH-02", "/matrix/profile/email"),
    ("AZ-07", "/matrix/orders/9001"),
    ("AZ-07", "/matrix/v2/orders/9001"),
    ("AUTH-04", "/matrix/account/mfa"),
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
    ("MIS-01", "/matrix/secrets/safe"),
    ("MIS-03", "/matrix/storage/safe"),
    ("MIS-07", "/matrix/profile/safe"),
    ("BRW-03", "/matrix/settings/safe"),
    ("AZ-03", "/matrix/profile/role/safe"),
    ("AZ-05", "/matrix/profile/role/safe"),
    ("AUTH-06", "/matrix/oauth/safe"),
    ("AUTH-03", "/matrix/recover/safe"),
    ("MIS-06", "/matrix/login/safe"),
    ("AUTH-07", "/matrix/register/safe"),
    ("SRF-04", "/matrix/upload/safe"),
    ("SRF-06", "/matrix/parser/safe"),
    ("SRF-07", "/matrix/deserialize/safe"),
    ("BRW-01", "/matrix/preferences/csrf/safe"),
    ("BRW-09", "/matrix/preferences/origin/safe"),
    ("INJ-02", "/matrix/comments/safe"),
    ("AUTH-02", "/matrix/profile/email/safe"),
    ("AZ-07", "/matrix/orders/9002"),
    ("AZ-07", "/matrix/v2/orders/9002"),
    ("AUTH-04", "/matrix/account/mfa/safe"),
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

    # Per-identity role state for the approval-bound write endpoints. Values
    # are inert matrix markers; cleared per test.
    role_state: dict[str, str] = {}
    comment_state: dict[str, str] = {}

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
    def _role_account(self) -> str:
        cookie = self._cookie()
        if "session=matrix-a" in cookie:
            return "matrix-a"
        if "session=matrix-b" in cookie:
            return "matrix-b"
        return ""

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        from urllib.parse import urlsplit

        path = urlsplit(self.path).path or "/"
        length = int(self.headers.get("Content-Length", "") or 0)
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        origin = self.headers.get("Origin", "")
        if (
            path != "/matrix/preferences/origin"
            and origin
            and "invalid" in origin
        ):
            # Every non-designated endpoint rejects a foreign Origin; this is
            # the realistic baseline so BRW-09 does not confirm on unrelated
            # state-changing seeds.
            self._json(403, {"error": "forbidden origin"})
            return
        if path in {"/matrix/profile/role", "/matrix/profile/role/safe"}:
            account = self._role_account()
            if not account:
                self._json(401, {"error": "authentication required"})
                return
            value = "user" if "admin" not in body.lower() else "admin"
            if path.endswith("/safe") and account == "matrix-b":
                # The safe control enforces the privilege boundary.
                self._json(403, {"error": "forbidden"})
                return
            type(self).role_state[account] = value
            self._json(200, {"role": value})
            return
        if path in {"/matrix/comments/seed", "/matrix/comments/safe"}:
            if not self._role_account():
                self._json(401, {"error": "authentication required"})
                return
            key = "comments" if path.endswith("/seed") else "comments_safe"
            type(self).comment_state[key] = body
            self._json(200, {"stored": True})
            return
        if path in {"/matrix/profile/email", "/matrix/profile/email/safe"}:
            if path.endswith("/safe"):
                self._json(403, {"error": "forbidden"})
                return
            self._json(200, {"ok": True})
            return
        if path in {"/matrix/register/seed", "/matrix/register/safe"}:
            if path.endswith("/safe"):
                self._json(409, {"error": "email already exists"})
                return
            self._json(200, {"message": "Account created, check your inbox"})
            return
        if path in {"/matrix/upload/seed", "/matrix/upload/safe"}:
            if path.endswith("/safe"):
                self._json(415, {"error": "unsupported file type"})
                return
            self._send(200, body, "text/html; charset=utf-8")
            return
        if path in {"/matrix/parser/seed", "/matrix/parser/safe"}:
            if path.endswith("/safe"):
                self._json(400, {"error": "unsupported file type"})
                return
            self._send(
                500,
                "ImageMagick: Unsupported file format at delegate.c:1024",
                "text/plain; charset=utf-8",
            )
            return
        if path in {"/matrix/deserialize/seed", "/matrix/deserialize/safe"}:
            if path.endswith("/safe"):
                self._json(200, {"accepted": True})
                return
            self._send(
                200,
                "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
                "text/plain; charset=utf-8",
            )
            return
        if path in {"/matrix/preferences/csrf", "/matrix/preferences/csrf/safe"}:
            if path.endswith("/safe"):
                self._json(403, {"error": "invalid csrf token"})
                return
            if self.headers.get("X-CSRF-Token") or "csrf=zetsu-invalid-token" in body:
                self._json(403, {"error": "invalid csrf token"})
                return
            self._json(200, {"ok": True})
            return
        if path in {"/matrix/preferences/origin", "/matrix/preferences/origin/safe"}:
            if origin and "invalid" in origin and path.endswith("/safe"):
                self._json(403, {"error": "forbidden origin"})
                return
            self._json(200, {"ok": True})
            return
        if path in {"/matrix/recover/seed", "/matrix/recover/safe"}:
            # AUTH-03: the seed's recovery response discloses the token (an
            # inert matrix marker); the safe control does not.
            if path.endswith("/seed"):
                self._json(
                    200,
                    {
                        "status": "recovery initiated",
                        "token": "mtrx-lab-tok-0123456789",
                    },
                )
            else:
                self._json(
                    200,
                    {"status": "If the account exists, an email has been sent."},
                )
            return
        if path in {"/matrix/login/seed", "/matrix/login/safe"}:
            # MIS-06: the seed accepts the recognisable default credential; the
            # safe control refuses it. AUTH-02 uses the seed as its login
            # companion interface.
            if path.endswith("/seed") and (
                "admin" in body.lower() or "zetsu-takeover@" in body.lower()
            ):
                self._json(200, {"status": "authenticated"})
                return
            self._json(401, {"error": "invalid credentials"})
            return
        self._plain(404, "not found")

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parts = urlsplit(self.path)
        path = parts.path or "/"
        query = parse_qs(parts.query)
        raw_query = parts.query
        if path in {"/matrix/oauth/seed", "/matrix/oauth/safe"}:
            # AUTH-06: the seed redirects an authorization code to a foreign
            # redirect_uri; the safe control refuses it.
            target = query.get("redirect_uri", [""])[0]
            if path.endswith("/seed") and target and "invalid" in target:
                self._send(
                    302,
                    "",
                    "text/plain",
                    (("Location", f"{target}?code=mtrx-lab-code-0123456789"),),
                )
                return
            if path.endswith("/safe") and target and "invalid" in target:
                self._json(400, {"error": "invalid redirect_uri"})
                return
            self._send(
                200,
                "<html><body>Authorize application</body></html>",
                "text/html; charset=utf-8",
                tuple(self._doc_headers()),
            )
            return
        if path in {"/matrix/login/seed", "/matrix/login/safe"}:
            self._send(
                200,
                "<html><body><form><input name='username'></form></body></html>",
                "text/html; charset=utf-8",
                tuple(self._doc_headers()),
            )
            return
        if path.startswith("/matrix/") and (
            path.startswith("/matrix/register/")
            or path.startswith("/matrix/upload/")
            or path.startswith("/matrix/parser/")
            or path.startswith("/matrix/deserialize/")
            or path.startswith("/matrix/preferences/")
        ):
            self._send(
                200,
                "<html><body>Matrix service endpoint</body></html>",
                "text/html; charset=utf-8",
                tuple(self._doc_headers()),
            )
            return
        if path in {"/matrix/comments/seed", "/matrix/comments/safe"}:
            if not self._role_account():
                self._json(401, {"error": "authentication required"})
                return
            key = "comments" if path.endswith("/seed") else "comments_safe"
            stored = type(self).comment_state.get(key, "")
            if path.endswith("/safe"):
                stored = html.escape(stored)
            self._send(
                200,
                "<html><body>"
                + stored
                + "</body></html>",
                "text/html; charset=utf-8",
                tuple(self._doc_headers()),
            )
            return
        if path in {"/matrix/profile/email", "/matrix/profile/email/safe"}:
            self._json(200, {"email": "matrix-b@zetsu-lab.invalid"})
            return
        if path in {"/matrix/account/mfa", "/matrix/account/mfa/safe"}:
            account = self._role_account()
            if not account:
                self._json(401, {"error": "authentication required"})
                return
            if account == "matrix-a":
                self._json(200, {"id": "mfa", "email": "matrix-a@zetsu-lab.invalid"})
                return
            if path == "/matrix/account/mfa" and query.get("mfa", [""])[0] == "bypass":
                self._json(200, {"id": "mfa", "email": "matrix-b@zetsu-lab.invalid"})
                return
            self._json(403, {"error": "mfa challenge required"})
            return
        if path in {
            "/matrix/orders/9001",
            "/matrix/v2/orders/9001",
            "/matrix/orders/9002",
            "/matrix/v2/orders/9002",
        }:
            account = self._role_account()
            if path in {"/matrix/orders/9001", "/matrix/orders/9002"}:
                self._json(403, {"error": "forbidden"})
                return
            if path == "/matrix/v2/orders/9001" and account == "matrix-b":
                self._json(200, {"id": "9001", "owner": "matrix-b"})
                return
            self._json(403, {"error": "forbidden"})
            return
        if path in {"/matrix/profile/role", "/matrix/profile/role/safe"}:
            account = self._role_account()
            if not account:
                self._json(401, {"error": "authentication required"})
                return
            if path.endswith("/safe"):
                # The safe control keys the role by the enforced boundary: the
                # under-privileged identity never gains the privilege.
                self._json(200, {"role": "user"})
                return
            self._json(200, {"role": type(self).role_state.get(account, "user")})
            return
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
        if path == "/matrix/secrets/seed":
            # MIS-01 seed: credential-shaped values in a configuration file.
            # The values are inert matrix markers, not real credentials.
            self._send(
                200,
                "# matrix deployment configuration\n"
                "API_KEY=AKIAIOSFODNN7EXAMPLE\n"
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBOgIBAAJBAK matrix placeholder material\n"
                "-----END RSA PRIVATE KEY-----\n",
                "text/plain; charset=utf-8",
            )
            return
        if path == "/matrix/secrets/safe":
            self._plain(200, "Configuration is served from a protected store.\n")
            return
        if path == "/matrix/storage/seed":
            # MIS-03 seed: an anonymous storage listing.
            self._send(
                200,
                '<?xml version="1.0" encoding="UTF-8"?>'
                '<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
                "<Name>matrix-bucket</Name><IsTruncated>false</IsTruncated>"
                "<Contents><Key>report.pdf</Key><Size>10</Size></Contents>"
                "</ListBucketResult>",
                "application/xml",
            )
            return
        if path == "/matrix/storage/safe":
            self._send(
                403,
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<Error><Code>AccessDenied</Code>"
                "<Message>Access Denied</Message></Error>",
                "application/xml",
            )
            return
        if path in {"/matrix/profile/seed", "/matrix/profile/safe"}:
            # MIS-07: the cache key ignores the session on the seed, so the
            # second identity is served the first identity's cached content.
            # Cache-Control stays private so BRW-08 (a directives class) is
            # not triggered by the same page.
            account = self._account()
            if not account:
                self._send(
                    401,
                    "<html><body>Sign in to continue</body></html>",
                    "text/html; charset=utf-8",
                    tuple(self._doc_headers()),
                )
                return
            if account == "matrix-a":
                # The baseline identity's own content, fetched cold (MISS).
                body = "<html><body>zetsu-identity-a dashboard</body></html>"
                cache_header = "X-Cache"
                cache_value = "MISS"
            elif path.endswith("/seed"):
                # The seed's flaw: matrix-b is served matrix-a's cached content.
                body = "<html><body>zetsu-identity-a dashboard</body></html>"
                cache_header = "X-Cache"
                cache_value = "HIT"
            else:
                # The safe control keys the cache by session: matrix-b only
                # ever receives its own content.
                body = "<html><body>zetsu-identity-b dashboard</body></html>"
                cache_header = "X-Cache"
                cache_value = "HIT"
            self._send(
                200,
                body,
                "text/html; charset=utf-8",
                tuple(
                    list(self._doc_headers(cache_control="private, max-age=60"))
                    + [(cache_header, cache_value)]
                ),
            )
            return
        if path in {"/matrix/settings/seed", "/matrix/settings/safe"}:
            # BRW-03: a state-changing page. The seed omits X-Frame-Options (and
            # is therefore also a MIS-04 seed); the safe control carries DENY.
            if not self._account():
                self._send(
                    401,
                    "<html><body>Sign in to continue</body></html>",
                    "text/html; charset=utf-8",
                    tuple(self._doc_headers()),
                )
                return
            body = (
                "<html><body><h1>Account settings</h1>"
                "<form action='/matrix/settings' method='POST'>"
                "<input name='email'><button type='submit'>Save</button>"
                "</form></body></html>"
            )
            headers = self._doc_headers()
            if path.endswith("/seed"):
                headers = self._doc_headers(omit="X-Frame-Options")
            self._send(200, body, "text/html; charset=utf-8", tuple(headers))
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
