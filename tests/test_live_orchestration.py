"""The orchestrator driven by live reconnaissance, and the guard that keeps it honest.

Two things are verified here, and the second is the important one:

1. The existing orchestrator can be pointed at a live recon engine, because
   `recon_engine.run(engagement_id)` is a duck-typed seam rather than a fixture call.
   Discovery, hypotheses and the lifecycle run against real responses.

2. A live engagement must never receive a scripted mock class runtime's verdict.
   During this sweep the pipeline produced "Simulated broken_access_control in Robots
   policy" -- REPORTABLE -- from a `200 OK` on `/robots.txt`, because the mock class
   runtime answered a configured boundary failure without observing the target. That
   is a fabricated finding, and it is refused at the dispatch point now.
"""
from __future__ import annotations

import html
import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

import research_core.live_transport as live_transport_module
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.execution import (
    ExecutionEngine,
    MockAccessControlRuntime,
    _is_scripted_mock,
    _runtime_is_mock,
)
from research_core.execution import _intent_record
from research_core.factory import build_mock_system
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_local_live_stack
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_PORT = {"value": 0}


class _DeepRecon:
    """Force one test's recon to Deep so a tail-of-page link is still discovered.

    The bounded Standard crawl follows a fixed number of pages; a test fixture whose
    root page is at that ceiling loses the last links. Only the tests that need the
    tail widen their own run instead of changing the shared helper for every test.
    """

    def __init__(self, engine: object):
        self.engine = engine

    def run(self, engagement_id: str):
        from research_core.entities import ReconDepth

        return self.engine.run(engagement_id, depth=ReconDepth.DEEP)


class _Handler(http.server.BaseHTTPRequestHandler):
    request_log: list[str] = []
    # Per-identity role state for the AZ-03/AZ-05 write endpoints. Cleared per
    # test; values are inert lab markers, never real credentials.
    role_state: dict[str, str] = {}
    comment_state: dict[str, str] = {}

    def _read_body(self) -> str:
        length = int(self.headers.get("Content-Length", "") or 0)
        raw = self.rfile.read(length) if length else b""
        return raw.decode("utf-8", errors="replace")

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        from urllib.parse import parse_qs, urlsplit

        type(self).request_log.append(self.path)
        parts = urlsplit(self.path)
        path = parts.path
        headers: list[tuple[str, str]] = []
        content_type = "text/html; charset=utf-8"
        if path == "/":
            status = 200
            body = (
                "<html><title>Acme</title><body>"
                "<a href='/private/broken'>broken private</a>"
                "<a href='/admin/users'>admin function</a>"
                "<a href='/admin/users/safe'>safe admin function</a>"
                "<a href='/cors'>cors</a>"
                "<a href='/debug'>debug</a>"
                "<a href='/debug/multi'>debug multi</a>"
                "<a href='/redirect'>redirect</a>"
                "<a href='/host-header'>host header</a>"
                "<a href='/reflect'>reflect</a>"
                "<a href='/file'>file</a>"
                "<a href='/file/safe'>safe file</a>"
                "<a href='/ssti'>ssti</a>"
                "<a href='/ssti/safe'>safe ssti</a>"
                "<a href='/nosql'>nosql</a>"
                "<a href='/nosql/safe'>safe nosql</a>"
                "<a href='/account'>account</a>"
                "<a href='/account/safe'>safe account</a>"
                "<a href='/cache'>cache</a>"
                "<a href='/cache/safe'>safe cache</a>"
                "<a href='/orders/5512'>order</a>"
                "<a href='/orders/5512/safe'>safe order</a>"
                "<a href='/secrets'>secrets</a>"
                "<a href='/secrets/safe'>safe secrets</a>"
                "<a href='/storage'>storage</a>"
                "<a href='/storage/safe'>safe storage</a>"
                "<a href='/profile/cache'>cached dashboard</a>"
                "<a href='/profile/cache/safe'>safe cached dashboard</a>"
                "<a href='/settings'>settings</a>"
                "<a href='/settings/safe'>safe settings</a>"
                "<a href='/profile/role'>profile role</a>"
                "<a href='/profile/role/safe'>safe profile role</a>"
                "<a href='/authorize'>authorize</a>"
                "<a href='/authorize/safe'>safe authorize</a>"
                "<a href='/recover'>recover</a>"
                "<a href='/recover/safe'>safe recover</a>"
                "<a href='/login'>login</a>"
                "<a href='/login/safe'>safe login</a>"
                "<a href='/register'>register</a>"
                "<a href='/register/safe'>safe register</a>"
                "<a href='/upload'>upload</a>"
                "<a href='/upload/safe'>safe upload</a>"
                "<a href='/parser'>parser</a>"
                "<a href='/parser/safe'>safe parser</a>"
                "<a href='/deserialize'>deserialize</a>"
                "<a href='/deserialize/safe'>safe deserialize</a>"
                "<a href='/preferences/csrf'>transfer</a>"
                "<a href='/preferences/csrf/safe'>safe transfer</a>"
                "<a href='/preferences/origin'>origin</a>"
                "<a href='/preferences/origin/safe'>safe origin</a>"
                "<a href='/comments'>comments</a>"
                "<a href='/comments/safe'>safe comments</a>"
                "<a href='/profile/email'>profile email</a>"
                "<a href='/profile/email/safe'>safe profile email</a>"
                "<a href='/account/mfa'>mfa account</a>"
                "<a href='/account/mfa/safe'>safe mfa account</a>"
                "<a href='/orders/8001'>order 8001</a>"
                "<a href='/api/orders/8001'>api order 8001</a>"
                "<a href='/orders/8002'>order 8002</a>"
                "<a href='/api/orders/8002'>api order 8002</a>"
                "</body></html>"
            )
        elif path == "/robots.txt":
            status, body = 200, "User-agent: *\n"
        elif path == "/api":
            status, body = 200, "{}"
            content_type = "application/json"
        elif path == "/graphql":
            status, body = 401, "auth"
        elif path == "/cors":
            status, body = 200, "{}"
            content_type = "application/json"
            origin = self.headers.get("Origin", "")
            if origin:
                headers = [
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                ]
        elif path == "/debug":
            status = 200
            content_type = "text/plain; charset=utf-8"
            body = (
                "Traceback (most recent call last):\n"
                "  File \"/srv/app.py\", line 42, in handler\n"
                "RuntimeError: lab debug detail\n"
            )
        elif path == "/debug/multi":
            status = 200
            body = (
                "<html><body><pre>Traceback (most recent call last):\n"
                "  File \"/srv/multi.py\", line 7, in handler\n"
                "RuntimeError: multi-class debug detail</pre></body></html>"
            )
        elif path == "/backup.zip":
            status = 200
            body = "PK\u0003\u0004 not a real archive\nDB_PASSWORD=super-secret\n"
            content_type = "application/zip"
        elif path == "/redirect":
            target = parse_qs(parts.query).get("next", [""])[0]
            if target:
                status, body = 302, ""
                headers = [("Location", target)]
            else:
                status, body = 200, '{"redirect":true}'
                content_type = "application/json"
        elif path == "/host-header":
            forwarded = self.headers.get("X-Forwarded-Host", "")
            if forwarded:
                status, body = 302, ""
                headers = [("Location", f"https://{forwarded}/reset")]
            else:
                status, body = 200, "<html><body><a href='/'>home</a></body></html>"
        elif path == "/reflect":
            value = parse_qs(parts.query).get("q", [""])[0]
            status = 200
            body = f"<html><body>You searched for: {value}</body></html>"
        elif path == "/file":
            value = parse_qs(parts.query).get("file", [""])[0]
            if ".." in value:
                status = 200
                content_type = "text/plain; charset=utf-8"
                body = (
                    "root:x:0:0:root:/root:/bin/bash\n"
                    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                )
            else:
                status = 200
                body = "<html><body>file viewer</body></html>"
        elif path == "/file/safe":
            value = parse_qs(parts.query).get("file", [""])[0]
            if ".." in value:
                status, body = 404, "not found"
                content_type = "text/plain; charset=utf-8"
            else:
                status = 200
                body = "<html><body>safe file viewer</body></html>"
        elif path == "/ssti":
            value = parse_qs(parts.query).get("q", [""])[0]
            status = 200
            body = (
                "<html><body>Result: 49</body></html>"
                if "{{7*7}}" in value
                else "<html><body>ssti viewer</body></html>"
            )
        elif path == "/ssti/safe":
            value = parse_qs(parts.query).get("q", [""])[0]
            status = 200
            body = f"<html><body>Result: {html.escape(value)}</body></html>"
        elif path == "/nosql":
            values = parse_qs(parts.query)
            is_true = any("$ne" in key for key in values)
            pad = 120 if is_true else 20
            status = 200
            body = "<html><body>" + ("A" * pad) + "</body></html>"
        elif path == "/nosql/safe":
            status = 200
            body = "<html><body>" + ("A" * 20) + "</body></html>"
        elif path == "/account":
            session = self.headers.get("Cookie", "")
            status = 200
            if "session=lab-user-a" in session:
                body = "<html><body>Private account</body></html>"
                headers = [("Cache-Control", "public, max-age=60")]
            else:
                body = "<html><body>Sign in</body></html>"
                headers = [("Cache-Control", "no-store")]
        elif path == "/account/safe":
            session = self.headers.get("Cookie", "")
            status = 200
            if "session=lab-user-a" in session:
                body = "<html><body>Private account</body></html>"
                headers = [("Cache-Control", "private, no-store")]
            else:
                body = "<html><body>Sign in</body></html>"
                headers = [("Cache-Control", "no-store")]
        elif path == "/cache":
            value = parse_qs(parts.query).get("q", [""])[0]
            status = 200
            body = (
                "<html><body>You searched for: "
                f"{html.escape(value)}</body></html>"
            )
            headers = [("Cache-Control", "public, max-age=60")]
        elif path == "/cache/safe":
            value = parse_qs(parts.query).get("q", [""])[0]
            status = 200
            body = (
                "<html><body>You searched for: "
                f"{html.escape(value)}</body></html>"
            )
            headers = [("Cache-Control", "private, no-store")]
        elif path == "/orders/5512":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session or "session=lab-user-b" in session:
                status = 200
                body = '{"id":"5512","owner":"account-a","total":40}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/orders/5512/safe":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                status = 200
                body = '{"id":"5512","owner":"account-a","total":40}'
            elif "session=lab-user-b" in session:
                status = 403
                body = '{"error":"forbidden"}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/private":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                status = 200
                body = '{"id":1,"owner":"account-a"}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/private/open":
            status = 200
            body = '{"id":1,"owner":"account-a"}'
            content_type = "application/json"
        elif path == "/private/broken":
            status = 200
            body = '{"id":1,"owner":"account-a"}'
            content_type = "application/json"
        elif path == "/admin/users":
            session = self.headers.get("Cookie", "")
            if (
                "session=lab-admin" in session
                or "session=lab-user-b" in session
            ):
                status = 200
                body = '{"users":[{"id":1}]}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/admin/users/safe":
            session = self.headers.get("Cookie", "")
            if "session=lab-admin" in session:
                status = 200
                body = '{"users":[{"id":1}]}'
            elif "session=lab-user-b" in session:
                status = 403
                body = '{"error":"forbidden"}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path == "/secrets":
            # MIS-01 vulnerable fixture: a configuration path that leaks
            # credential-shaped values. The values are inert test markers,
            # not real credentials.
            status = 200
            content_type = "text/plain; charset=utf-8"
            body = (
                "# deployment configuration\n"
                "API_KEY=AKIAIOSFODNN7EXAMPLE\n"
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIBOgIBAAJBAK placeholder-material\n"
                "-----END RSA PRIVATE KEY-----\n"
            )
        elif path == "/secrets/safe":
            status = 200
            content_type = "text/plain; charset=utf-8"
            body = "Configuration is served from a protected store.\n"
        elif path == "/storage":
            # MIS-03 vulnerable fixture: an anonymous storage listing.
            status = 200
            content_type = "application/xml"
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">"
                "<Name>lab-bucket</Name><IsTruncated>false</IsTruncated>"
                "<Contents><Key>report.pdf</Key><Size>10</Size></Contents>"
                "</ListBucketResult>"
            )
        elif path == "/storage/safe":
            status = 403
            content_type = "application/xml"
            body = (
                '<?xml version="1.0" encoding="UTF-8"?>'
                "<Error><Code>AccessDenied</Code>"
                "<Message>Access Denied</Message></Error>"
            )
        elif path == "/profile/cache":
            # MIS-07 vulnerable fixture: the cache key ignores the session, so
            # the second identity is served the first identity's cached content.
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                status = 200
                body = "<html><body>zetsu-identity-a dashboard</body></html>"
                headers = [
                    ("Cache-Control", "public, max-age=60"),
                    ("X-Cache", "MISS"),
                ]
            elif "session=" in session:
                status = 200
                body = "<html><body>zetsu-identity-a dashboard</body></html>"
                headers = [
                    ("Cache-Control", "public, max-age=60"),
                    ("X-Cache", "HIT"),
                ]
            else:
                status = 401
                body = "<html><body>Sign in to continue</body></html>"
                headers = [("Cache-Control", "no-store")]
        elif path == "/profile/cache/safe":
            # The cache is keyed by session: the second identity only ever
            # receives its own content, so the marker never crosses.
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                status = 200
                body = "<html><body>zetsu-identity-a dashboard</body></html>"
                headers = [
                    ("Cache-Control", "public, max-age=60"),
                    ("X-Cache", "MISS"),
                ]
            elif "session=lab-user-b" in session:
                status = 200
                body = "<html><body>zetsu-identity-b dashboard</body></html>"
                headers = [
                    ("Cache-Control", "public, max-age=60"),
                    ("X-Cache", "HIT"),
                ]
            else:
                status = 401
                body = "<html><body>Sign in to continue</body></html>"
                headers = [("Cache-Control", "no-store")]
        elif path == "/settings":
            # BRW-03 vulnerable fixture: a state-changing page with no
            # X-Frame-Options and no CSP frame-ancestors.
            session = self.headers.get("Cookie", "")
            if not session:
                status = 401
                body = "<html><body>Sign in to continue</body></html>"
            else:
                status = 200
                body = (
                    "<html><body><h1>Account settings</h1>"
                    "<form action='/settings' method='POST'>"
                    "<input name='email'><button type='submit'>Save</button>"
                    "</form></body></html>"
                )
        elif path == "/settings/safe":
            session = self.headers.get("Cookie", "")
            if not session:
                status = 401
                body = "<html><body>Sign in to continue</body></html>"
            else:
                status = 200
                body = (
                    "<html><body><h1>Account settings</h1>"
                    "<form action='/settings' method='POST'>"
                    "<input name='email'><button type='submit'>Save</button>"
                    "</form></body></html>"
                )
                headers = [("X-Frame-Options", "DENY")]
        elif path in {"/profile/role", "/profile/role/safe"}:
            session = self.headers.get("Cookie", "")
            account = (
                "account-a" if "session=lab-user-a" in session else (
                    "account-b" if "session=lab-user-b" in session else ""
                )
            )
            if not account:
                status = 401
                body = '{"error":"authentication required"}'
            elif path.endswith("/safe"):
                status = 200
                body = '{"role":"user"}'
            else:
                status = 200
                body = '{"role":"%s"}' % type(self).role_state.get(account, "user")
            content_type = "application/json"
        elif path == "/authorize":
            # AUTH-06 vulnerable fixture: a foreign redirect_uri is accepted
            # and an authorization code is redirected to it.
            target = parse_qs(parts.query).get("redirect_uri", [""])[0]
            session = self.headers.get("Cookie", "")
            if target and "zetsu.invalid" in target and session:
                status, body = 302, ""
                headers = [
                    (
                        "Location",
                        f"{target}?code=zetsu-lab-code-0123456789",
                    )
                ]
            else:
                status = 200
                body = "<html><body>Authorize application</body></html>"
        elif path == "/authorize/safe":
            target = parse_qs(parts.query).get("redirect_uri", [""])[0]
            if target and "zetsu.invalid" in target:
                status = 400
                body = '{"error":"invalid redirect_uri"}'
                content_type = "application/json"
            else:
                status = 200
                body = "<html><body>Authorize application</body></html>"
        elif path == "/recover":
            # AUTH-03 vulnerable fixture: the recovery response discloses the
            # token. The value is an inert lab marker.
            status = 200
            content_type = "application/json"
            body = (
                '{"status":"recovery initiated",'
                '"token":"ztsu-lab-tok-0123456789"}'
            )
        elif path == "/recover/safe":
            status = 200
            content_type = "application/json"
            body = (
                '{"status":"If the account exists, an email has been sent."}'
            )
        elif path == "/login":
            # MIS-06 vulnerable fixture: the recognisable default credential
            # is accepted. The value is an inert lab marker.
            status = 200
            body = "<html><body><form><input name='username'></form></body></html>"
        elif path == "/login/safe":
            status = 200
            body = "<html><body><form><input name='username'></form></body></html>"
        elif path == "/comments":
            session = self.headers.get("Cookie", "")
            if not session:
                status = 401
                body = '{"error":"authentication required"}'
                content_type = "application/json"
            else:
                status = 200
                body = "<html><body>" + type(self).comment_state.get("comments", "") + "</body></html>"
        elif path == "/comments/safe":
            session = self.headers.get("Cookie", "")
            if not session:
                status = 401
                body = '{"error":"authentication required"}'
                content_type = "application/json"
            else:
                status = 200
                body = "<html><body>" + html.escape(type(self).comment_state.get("comments_safe", "")) + "</body></html>"
        elif path in {"/orders/8001", "/orders/8002"}:
            status = 403
            body = '{"error":"forbidden"}'
            content_type = "application/json"
        elif path == "/api/orders/8001":
            session = self.headers.get("Cookie", "")
            if "session=lab-user-b" in session:
                status = 200
                body = '{"id":"8001","owner":"account-b"}'
            else:
                status = 403
                body = '{"error":"forbidden"}'
            content_type = "application/json"
        elif path == "/api/orders/8002":
            status = 403
            body = '{"error":"forbidden"}'
            content_type = "application/json"
        elif path in {"/account/mfa", "/account/mfa/safe"}:
            session = self.headers.get("Cookie", "")
            if "session=lab-user-a" in session:
                status = 200
                body = '{"id":"mfa","email":"account-a@zetsu-lab.invalid"}'
            elif "session=lab-user-b" in session:
                if path == "/account/mfa" and "mfa=bypass" in parts.query:
                    status = 200
                    body = '{"id":"mfa","email":"account-b@zetsu-lab.invalid"}'
                else:
                    status = 403
                    body = '{"error":"mfa challenge required"}'
            else:
                status = 401
                body = '{"error":"authentication required"}'
            content_type = "application/json"
        elif path in {"/profile/email", "/profile/email/safe"}:
            status = 200
            content_type = "application/json"
            body = '{"email":"account-b@zetsu-lab.invalid"}'
        elif path in {
            "/register",
            "/register/safe",
            "/upload",
            "/upload/safe",
            "/parser",
            "/parser/safe",
            "/deserialize",
            "/deserialize/safe",
            "/preferences/csrf",
            "/preferences/csrf/safe",
            "/preferences/origin",
            "/preferences/origin/safe",
        }:
            status = 200
            body = "<html><body>Service endpoint</body></html>"
        else:
            status, body = 404, "not found"
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        from urllib.parse import urlsplit

        type(self).request_log.append("POST " + self.path)
        path = urlsplit(self.path).path
        body = self._read_body()
        if path == "/login":
            # MIS-06 vulnerable: the default credential is accepted. AUTH-02
            # also uses this login endpoint as the companion interface.
            if "admin" in body.lower() or "zetsu-takeover@" in body.lower():
                self._respond(
                    200,
                    '{"status":"authenticated"}',
                    "application/json",
                )
                return
            self._respond(401, '{"error":"invalid credentials"}', "application/json")
            return
        if path == "/login/safe":
            self._respond(401, '{"error":"invalid credentials"}', "application/json")
            return
        if path in {"/recover", "/recover/safe", "/authorize", "/authorize/safe"}:
            self._respond(405, "method not allowed", "text/plain")
            return
        if path == "/comments":
            type(self).comment_state["comments"] = body
            self._respond(200, '{"stored": true}', "application/json")
            return
        if path == "/comments/safe":
            type(self).comment_state["comments_safe"] = body
            self._respond(200, '{"stored": true}', "application/json")
            return
        if path in {"/profile/email", "/profile/email/safe"}:
            if path.endswith("/safe"):
                self._respond(403, '{"error":"forbidden"}', "application/json")
                return
            self._respond(200, '{"ok": true}', "application/json")
            return
        if path in {"/register", "/register/safe"}:
            if path.endswith("/safe"):
                self._respond(409, '{"error":"email already exists"}', "application/json")
                return
            self._respond(200, '{"message":"Account created, check your inbox"}', "application/json")
            return
        if path in {"/upload", "/upload/safe"}:
            if path.endswith("/safe"):
                self._respond(415, '{"error":"unsupported file type"}', "application/json")
                return
            self._respond(200, body, "text/html; charset=utf-8")
            return
        if path in {"/parser", "/parser/safe"}:
            if path.endswith("/safe"):
                self._respond(400, '{"error":"unsupported file type"}', "application/json")
                return
            self._respond(
                500,
                "ImageMagick: Unsupported file format at delegate.c:1024",
                "text/plain; charset=utf-8",
            )
            return
        if path in {"/deserialize", "/deserialize/safe"}:
            if path.endswith("/safe"):
                self._respond(200, '{"accepted": true}', "application/json")
                return
            self._respond(
                200,
                "uid=33(www-data) gid=33(www-data) groups=33(www-data)",
                "text/plain; charset=utf-8",
            )
            return
        if path in {"/preferences/csrf", "/preferences/csrf/safe"}:
            if path.endswith("/safe"):
                self._respond(403, '{"error":"invalid csrf token"}', "application/json")
                return
            if self.headers.get("X-CSRF-Token") or "csrf=zetsu-invalid-token" in body:
                self._respond(403, '{"error":"invalid csrf token"}', "application/json")
                return
            self._respond(200, '{"ok": true}', "application/json")
            return
        if path in {"/preferences/origin", "/preferences/origin/safe"}:
            origin = self.headers.get("Origin", "")
            if origin and "zetsu.invalid" in origin:
                if path.endswith("/safe"):
                    self._respond(403, '{"error":"forbidden origin"}', "application/json")
                    return
            self._respond(200, '{"ok": true}', "application/json")
            return
        if path in {"/profile/role", "/profile/role/safe"}:
            cookie = self.headers.get("Cookie", "")
            account = "account-a" if "session=lab-user-a" in cookie else (
                "account-b" if "session=lab-user-b" in cookie else ""
            )
            if not account:
                self._respond(401, '{"error":"authentication required"}', "application/json")
                return
            # The submitted role value is echoed back by the vulnerable
            # endpoint and persisted for the next GET read-back.
            value = "user"
            for token in ("admin", "superuser", "staff"):
                if token in body.lower():
                    value = token
                    break
            if path.endswith("/safe") and account == "account-b":
                self._respond(403, '{"error":"forbidden"}', "application/json")
                return
            type(self).role_state[account] = value
            self._respond(200, '{"role":"%s"}' % value, "application/json")
            return
        self._respond(404, "not found", "text/plain")

    def _respond(self, status: int, body: str, content_type: str) -> None:
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        _PORT["value"] = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _Handler.request_log.clear()
        _Handler.role_state.clear()
        _Handler.comment_state.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = f"http://127.0.0.1:{_PORT['value']}"
        engagement = self.store.create_engagement(
            "live-orch",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Local",
            platform="local",
            source_reference="local fixture",
            roe={"mode": "mock-only", "allowed_origin": self.origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local",
            source_reference="local fixture",
            text="# Local\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- Only GET and HEAD requests are permitted\n"
            "- 6000 requests per minute\n",
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="local integration only",
        )
        self.previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
        live_transport_module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore)

        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        self.live_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
        )
        self.live_recon = LiveReconEngine(
            self.store, self.system["evidence"], self.live_engine
        )

    def _restore(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag


class SeamTests(_Base):
    def test_live_recon_satisfies_the_recon_contract(self) -> None:
        """The orchestrator calls `run(engagement_id)`; the live engine does too."""
        result = self.live_recon.run(self.engagement_id)
        self.assertTrue(result.recon_run_id)
        self.assertGreaterEqual(result.features, 1)

    def test_discovered_features_carry_an_endpoint_for_planning(self) -> None:
        """Without an endpoint a hypothesis can never become a bounded claim."""
        import json

        self.live_recon.run(self.engagement_id)
        for record in self.store.list_evidence(self.engagement_id):
            raw = self.system["evidence"].read_verified(
                str(record["evidence_id"]), accessor="test", purpose="shape"
            )
            payload = json.loads(raw)
            if payload.get("source") != "live-recon":
                continue
            self.assertIn("endpoints", payload)
            self.assertTrue(payload["endpoints"])
            self.assertTrue(payload["endpoints"][0]["path_template"].startswith("/"))


class FabricationGuardTests(_Base):
    def test_a_mock_class_runtime_is_recognised(self) -> None:
        self.assertTrue(_is_scripted_mock(MockAccessControlRuntime()))

    def test_a_live_runtime_is_not_mistaken_for_a_mock(self) -> None:
        self.assertFalse(_is_scripted_mock(self.stack.runtime))
        self.assertFalse(_runtime_is_mock(self.stack.runtime))

    def test_a_live_engine_refuses_to_dispatch_a_scripted_mock(self) -> None:
        """The defect this guards produced REPORTABLE findings from a 200 OK."""
        live_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
            runtimes={"access_control": MockAccessControlRuntime()},
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            f"{self.origin}/robots.txt",
            OperationClass.READ_ONLY,
            "fabrication guard",
        )
        self.store.record_execution(
            operation_id="op-fabrication",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        result = live_engine.execute(intent, runtime_key="access_control")
        self.assertIn("BLOCKED_BY_POLICY", str(result.status))
        self.assertIn("mock class runtime", str(result.message).lower())

    def test_a_mock_engine_may_still_dispatch_a_mock_runtime(self) -> None:
        """The guard must not break the mock pipeline it was not aimed at."""
        mock_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            MockAccessControlRuntime(),
            runtimes={"access_control": MockAccessControlRuntime()},
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            "https://app.example.test/x",
            OperationClass.READ_ONLY,
            "mock dispatch",
        )
        result = mock_engine.execute(intent, runtime_key="access_control")
        self.assertNotIn("mock class runtime", str(result.message).lower())


class LifecycleTests(_Base):
    def test_live_recon_drives_the_orchestrator_without_fabricating_findings(self) -> None:
        """The end-to-end property: real discovery, and no invented vulnerabilities.

        The live engine deliberately keeps the mock *runtimes* registered, because
        that is the configuration that produced the defect: the orchestrator asks for
        `runtime_key="access_control"` and the scripted mock answers. Attaching a live
        engine with no runtimes dict would make the test pass for the wrong reason --
        the key would be ignored rather than refused.
        """
        live_with_mocks = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
            runtimes={
                "access_control": MockAccessControlRuntime(),
                "business_logic": MockAccessControlRuntime(),
            },
        )
        orchestrator = self.system["orchestrator"]
        orchestrator.recon_engine = self.live_recon
        orchestrator.execution_engine = live_with_mocks
        summary = orchestrator.run_mock_engagement(self.engagement_id)

        self.assertGreaterEqual(len(self.store.list_assets(self.engagement_id)), 1)
        self.assertGreaterEqual(len(self.store.list_features(self.engagement_id)), 1)
        self.assertGreaterEqual(summary.hypotheses, 1)
        # A 200 on /robots.txt is not a vulnerability. Nothing may be reported.
        self.assertEqual(summary.findings, 0)
        self.assertEqual(len(self.store.list_findings(self.engagement_id)), 0)
        for finding in self.store.list_findings(self.engagement_id):
            self.assertNotIn("Simulated", str(finding.get("title")), finding)


class LiveClassOrchestratorTests(_Base):
    """The full pipeline with a live recon engine and a live class engine."""

    def _live_orchestrator(self):
        from research_core.live_stack import build_live_class_engine

        live_class_engine = build_live_class_engine(
            self.store,
            stack=self.stack,
            evidence_store=self.system["evidence"],
        )
        orchestrator = self.system["orchestrator"]
        orchestrator.recon_engine = self.live_recon
        orchestrator.execution_engine = live_class_engine
        return orchestrator

    def _live_orchestrator_deep(self):
        orchestrator = self._live_orchestrator()
        orchestrator.recon_engine = _DeepRecon(self.live_recon)
        return orchestrator

    def test_a_live_class_run_creates_real_findings(self) -> None:
        orchestrator = self._live_orchestrator()
        summary = orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="live class sweep"
        )
        orchestrator.run_live_class_sweep(
            self.engagement_id, max_per_feature=5, max_hypotheses=80
        )

        findings = self.store.list_findings(self.engagement_id)
        self.assertGreaterEqual(summary.findings, 5)
        titles = [str(item.get("title")) for item in findings]
        for subclass in ("MIS-04", "MIS-02", "MIS-05", "BRW-02", "BRW-04"):
            self.assertTrue(
                any(subclass in title for title in titles), titles
            )
        self.assertFalse(any("Simulated" in title for title in titles))
        finding = next(
            item for item in findings if "MIS-04" in str(item.get("title"))
        )
        impact = str(finding.get("impact") or "")
        self.assertNotIn("Simulated", impact)
        self.assertNotIn("mock", impact.lower())
        attempt = self.store.get_test_attempt(str(finding["test_attempt_id"]))
        self.assertEqual(attempt["result"], "SUPPORTED")
        evidence_ids = json.loads(str(attempt["evidence_ids_json"] or "[]"))
        self.assertEqual(len(evidence_ids), 2)
        self.assertTrue(
            self.store.list_verifications(str(finding["finding_id"]))
        )
        verification = self.store.list_verifications(str(finding["finding_id"]))[0]
        self.assertNotIn("mock Evidence", str(verification.get("rationale")))
        self.assertIn("live", str(verification.get("rationale")).lower())
        hypothesis = self.store.get_hypothesis(str(finding["hypothesis_id"]))
        self.assertEqual(hypothesis["conclusion"], "CONFIRMED")
        redirect = next(
            item for item in findings if "BRW-04" in str(item.get("title"))
        )
        redirect_attempt = self.store.get_test_attempt(
            str(redirect["test_attempt_id"])
        )
        redirect_evidence = json.loads(
            str(redirect_attempt["evidence_ids_json"])
        )
        redirect_payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    str(eid), accessor="test", purpose="redirect evidence"
                )
            )
            for eid in redirect_evidence
        ]
        self.assertTrue(
            any(int(item["response"]["status"]) == 302 for item in redirect_payloads)
        )
        self.assertTrue(
            any(
                str(item["response"]["headers"].get("location", "")).startswith(
                    "https://zetsu.invalid/"
                )
                for item in redirect_payloads
            )
        )
        backup = next(
            item for item in findings if "MIS-05" in str(item.get("title"))
        )
        backup_attempt = self.store.get_test_attempt(
            str(backup["test_attempt_id"])
        )
        backup_ids = json.loads(str(backup_attempt["evidence_ids_json"]))
        backup_payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    str(eid), accessor="test", purpose="backup evidence"
                )
            )
            for eid in backup_ids
        ]
        for payload in backup_payloads:
            body = str(payload["response"].get("body") or "")
            self.assertNotIn("super-secret", body)
            self.assertIn("[backup body omitted:", body)
            self.assertIn("sha256", body)

    def test_the_live_sweep_confirms_host_header_and_html_injection(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P4 read-only class sweep"
        )
        result = orchestrator.run_live_class_sweep(
            self.engagement_id, max_per_feature=5, max_hypotheses=80
        )
        self.assertEqual(result["status"], "COMPLETED")
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        for subclass in ("BRW-06", "INJ-09"):
            self.assertTrue(
                any(subclass in title for title in titles), titles
            )
            finding = next(
                item for item in findings if subclass in str(item.get("title"))
            )
            self.assertEqual(finding["qualification"], "CONFIRMED")
            verifications = self.store.list_verifications(
                str(finding["finding_id"])
            )
            self.assertTrue(verifications)
            self.assertEqual(verifications[0]["outcome"], "VERIFIED")
            attempt = self.store.get_test_attempt(
                str(finding.get("test_attempt_id") or "")
            ) or {}
            evidence_ids = json.loads(
                str(attempt.get("evidence_ids_json") or "[]")
            )
            payloads = [
                json.loads(
                    self.system["evidence"].read_verified(
                        evidence_id,
                        accessor="test",
                        purpose="P4 class evidence",
                    )
                )
                for evidence_id in evidence_ids
            ]
            if subclass == "BRW-06":
                self.assertTrue(
                    any(
                        "zetsu-host-probe.invalid"
                        in str(payload.get("request", {}).get("headers"))
                        for payload in payloads
                    )
                )
                self.assertTrue(
                    any(
                        "zetsu-host-probe.invalid"
                        in str(
                            payload.get("response", {})
                            .get("headers", {})
                            .get("location", "")
                        )
                        for payload in payloads
                    )
                )
            else:
                self.assertTrue(
                    any(
                        "<b>zetsu-inj-probe</b>"
                        in str(payload.get("response", {}).get("body"))
                        for payload in payloads
                    )
                )

    def test_the_live_sweep_confirms_path_traversal(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P4 traversal sweep"
        )
        result = orchestrator.run_live_class_sweep(
            self.engagement_id, max_per_feature=5, max_hypotheses=80
        )
        self.assertEqual(result["status"], "COMPLETED")
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        srf_findings = [
            item for item in findings if "SRF-03" in str(item.get("title"))
        ]
        self.assertEqual(len(srf_findings), 1, titles)
        finding = srf_findings[0]
        self.assertEqual(finding["qualification"], "CONFIRMED")
        verifications = self.store.list_verifications(
            str(finding["finding_id"])
        )
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        attempt = self.store.get_test_attempt(
            str(finding.get("test_attempt_id") or "")
        ) or {}
        evidence_ids = json.loads(
            str(attempt.get("evidence_ids_json") or "[]")
        )
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id,
                    accessor="test",
                    purpose="SRF-03 evidence",
                )
            )
            for evidence_id in evidence_ids
        ]
        self.assertTrue(
            any(
                "[traversal signature: root:x:0:0:]"
                in str(payload.get("response", {}).get("body"))
                for payload in payloads
            )
        )
        self.assertFalse(
            any(
                "daemon" in str(payload.get("response", {}).get("body"))
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                "..%2F" in str(payload.get("request", {}).get("url"))
                or "..%2f" in str(payload.get("request", {}).get("url"))
                for payload in payloads
            )
        )
        self.assertFalse(
            any(
                "/file/safe" in str(payload.get("request", {}).get("url"))
                for payload in payloads
            ),
            payloads,
        )
        self.assertFalse(
            any(
                "SRF-03" in title and "/file/safe" in title
                for title in titles
            ),
            titles,
        )

    def test_the_live_sweep_confirms_ssti(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P4 ssti sweep"
        )
        result = orchestrator.run_live_class_sweep(
            self.engagement_id, max_per_feature=5, max_hypotheses=80
        )
        self.assertEqual(result["status"], "COMPLETED")
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        inj = [
            item for item in findings if "INJ-07" in str(item.get("title"))
        ]
        self.assertEqual(len(inj), 1, titles)
        finding = inj[0]
        self.assertEqual(finding["qualification"], "CONFIRMED")
        verifications = self.store.list_verifications(
            str(finding["finding_id"])
        )
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        attempt = self.store.get_test_attempt(
            str(finding.get("test_attempt_id") or "")
        ) or {}
        evidence_ids = json.loads(
            str(attempt.get("evidence_ids_json") or "[]")
        )
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id,
                    accessor="test",
                    purpose="INJ-07 evidence",
                )
            )
            for evidence_id in evidence_ids
        ]
        self.assertTrue(
            any(
                "49" in str(payload.get("response", {}).get("body"))
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                "%7B%7B" in str(payload.get("request", {}).get("url"))
                or "{{7*7}}" in str(payload.get("request", {}).get("url"))
                for payload in payloads
            )
        )
        self.assertFalse(
            any(
                "/ssti/safe"
                in str(payload.get("request", {}).get("url"))
                for payload in payloads
            ),
            payloads,
        )
        self.assertFalse(
            any(
                ("INJ-07" in title or "INJ-09" in title)
                and "/ssti/safe" in title
                for title in titles
            ),
            titles,
        )

    def test_the_live_sweep_confirms_nosql(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P4 nosql sweep"
        )
        nosql_feature = self._live_hypothesis("/nosql", "INJ-05")[1]
        nosql_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(nosql_feature["feature_id"]),
            max_per_feature=12,
            max_hypotheses=80,
        )
        safe_feature = self._live_hypothesis("/nosql/safe", "INJ-05")[1]
        safe_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(safe_feature["feature_id"]),
            max_per_feature=12,
            max_hypotheses=80,
        )
        self.assertEqual(nosql_sweep["status"], "COMPLETED")
        self.assertEqual(safe_sweep["status"], "COMPLETED")
        for sweep_result in (nosql_sweep, safe_sweep):
            for item in sweep_result["findings"]:
                recorded = self.store.get_finding(str(item["finding_id"]))
                self.assertIn("/nosql", str(recorded["title"]))
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        nosql = [
            item for item in findings if "INJ-05" in str(item.get("title"))
        ]
        self.assertEqual(len(nosql), 1, titles)
        finding = nosql[0]
        self.assertTrue(str(finding.get("title")).startswith("INJ-05"))
        self.assertEqual(finding.get("vulnerability_class"), "INJECTION")
        self.assertEqual(finding["qualification"], "CONFIRMED")
        verifications = self.store.list_verifications(
            str(finding["finding_id"])
        )
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        attempt = self.store.get_test_attempt(
            str(finding.get("test_attempt_id") or "")
        ) or {}
        evidence_ids = json.loads(
            str(attempt.get("evidence_ids_json") or "[]")
        )
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id,
                    accessor="test",
                    purpose="INJ-05 evidence",
                )
            )
            for evidence_id in evidence_ids
        ]
        lengths = [
            payload.get("response", {}).get("body_length")
            for payload in payloads
        ]
        self.assertTrue(any(int(length or 0) > 100 for length in lengths))
        self.assertTrue(any(int(length or 0) < 100 for length in lengths))
        self.assertTrue(
            all(
                str(payload.get("response", {}).get("body") or "") == ""
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                "q[$ne]=1" in str(payload.get("request", {}).get("url"))
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                "q[$eq]=1" in str(payload.get("request", {}).get("url"))
                for payload in payloads
            )
        )
        safe_hypotheses = {
            str(hypothesis["hypothesis_id"]): hypothesis
            for hypothesis in self.store.list_hypotheses(self.engagement_id)
            if "NoSQL injection" in str(hypothesis.get("title") or "")
            and "/nosql/safe" in str(hypothesis.get("title") or "")
        }
        self.assertTrue(safe_hypotheses)
        safe_attempts = [
            attempt
            for attempt in self.store.list_test_attempts(self.engagement_id)
            if str(attempt.get("hypothesis_id")) in safe_hypotheses
        ]
        self.assertTrue(safe_attempts)
        self.assertTrue(
            all(
                str(attempt.get("result")) == "NOT_SUPPORTED"
                for attempt in safe_attempts
            ),
            safe_attempts,
        )
        self.assertFalse(
            any(
                "INJ-05" in title and "/nosql/safe" in title
                for title in titles
            ),
            titles,
        )

    def test_the_live_sweep_confirms_cache_deception(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P4 cache deception sweep"
        )
        account_feature = self._live_hypothesis("/account", "BRW-08")[1]
        account_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(account_feature["feature_id"]),
            draft_reports=True,
            max_per_feature=12,
            max_hypotheses=80,
        )
        safe_feature = self._live_hypothesis("/account/safe", "BRW-08")[1]
        safe_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(safe_feature["feature_id"]),
            max_per_feature=12,
            max_hypotheses=80,
        )
        self.assertEqual(account_sweep["status"], "COMPLETED")
        self.assertEqual(safe_sweep["status"], "COMPLETED")
        for sweep_result in (account_sweep, safe_sweep):
            for item in sweep_result["findings"]:
                recorded = self.store.get_finding(str(item["finding_id"]))
                self.assertIn("/account", str(recorded["title"]))
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        cache = [
            item for item in findings if "BRW-08" in str(item.get("title"))
        ]
        self.assertEqual(len(cache), 1, titles)
        finding = cache[0]
        self.assertTrue(str(finding.get("title")).startswith("BRW-08"))
        self.assertEqual(finding.get("vulnerability_class"), "BROWSER_SECURITY")
        # Drafting a report promotes the finding to REPORTABLE after the critic
        # gate; without a draft it stays CONFIRMED.
        self.assertIn(
            finding["qualification"], {"CONFIRMED", "REPORTABLE"}
        )
        verifications = self.store.list_verifications(
            str(finding["finding_id"])
        )
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        attempt = self.store.get_test_attempt(
            str(finding.get("test_attempt_id") or "")
        ) or {}
        evidence_ids = json.loads(
            str(attempt.get("evidence_ids_json") or "[]")
        )
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id,
                    accessor="test",
                    purpose="BRW-08 evidence",
                )
            )
            for evidence_id in evidence_ids
        ]
        self.assertTrue(
            any(
                "public"
                in str(
                    payload.get("response", {})
                    .get("headers", {})
                    .get("cache-control", "")
                ).lower()
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                payload.get("request", {}).get("authenticated") is True
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                "[response:"
                in str(payload.get("response", {}).get("body"))
                for payload in payloads
            )
        )
        self.assertFalse(
            any(
                "session=lab-user-a" in json.dumps(payload)
                for payload in payloads
            )
        )
        self.assertFalse(
            any(
                "Private account"
                in str(payload.get("response", {}).get("body"))
                for payload in payloads
            )
        )
        self.assertTrue(account_sweep["reports"], account_sweep)
        report_id = str(account_sweep["reports"][0]["report_id"])
        report = self.store.get_report(report_id)
        self.assertIsNotNone(report)
        self.assertEqual(str(report.get("lifecycle")), "READY")
        body = str(report.get("body_markdown") or "")
        self.assertIn("authorized target", body)
        self.assertNotIn("mock target", str(report.get("title")).lower())
        self.assertNotIn("synthetic fixture", body)
        self.assertNotIn("must not be submitted as a live finding", body)
        self.assertNotIn("lab-user-a", body)
        self.assertEqual(
            self.store.get_finding(str(finding["finding_id"]))["qualification"],
            "REPORTABLE",
        )
        safe_hypotheses = {
            str(hypothesis["hypothesis_id"]): hypothesis
            for hypothesis in self.store.list_hypotheses(self.engagement_id)
            if "Cache deception" in str(hypothesis.get("title") or "")
            and "/account/safe" in str(hypothesis.get("title") or "")
        }
        self.assertTrue(safe_hypotheses)
        safe_attempts = [
            attempt
            for attempt in self.store.list_test_attempts(self.engagement_id)
            if str(attempt.get("hypothesis_id")) in safe_hypotheses
        ]
        self.assertTrue(safe_attempts)
        self.assertTrue(
            all(
                str(attempt.get("result")) == "NOT_SUPPORTED"
                for attempt in safe_attempts
            ),
            safe_attempts,
        )
        self.assertFalse(
            any(
                "BRW-08" in title and "/account/safe" in title
                for title in titles
            ),
            titles,
        )

    def _live_hypothesis(self, path: str, subclass: str):
        """The stored live hypothesis for one concrete endpoint and class."""
        for hypothesis in self.store.list_hypotheses(self.engagement_id):
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
            coverage = scope.get("coverage", {})
            endpoints = (
                coverage.get("endpoints", [])
                if isinstance(coverage, dict)
                else []
            )
            dimensions = scope.get("dimensions", {})
            if not isinstance(dimensions, dict) or not endpoints:
                continue
            if (
                str(endpoints[0].get("path_template")) == path
                and dimensions.get("subclass_ids") == [subclass]
            ):
                feature = self.store.get_feature(str(hypothesis["feature_id"]))
                self.assertIsNotNone(feature)
                return hypothesis, feature
        self.fail(f"no {subclass} hypothesis for {path}")

    def test_the_live_run_confirms_cache_poisoning(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.run_mock_engagement(self.engagement_id)

        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        cache = [
            item for item in findings if str(item["title"]).startswith("BRW-07")
        ]
        self.assertEqual(len(cache), 1, titles)
        finding = cache[0]
        self.assertIn("/cache", str(finding["title"]))
        self.assertEqual(finding["vulnerability_class"], "CACHE_POISONING")
        # The standard pipeline now qualifies live findings whose Feature Review
        # is valid, so a drafted-eligible finding may already be REPORTABLE.
        self.assertIn(finding["qualification"], {"CONFIRMED", "REPORTABLE"})
        hypothesis = self.store.get_hypothesis(str(finding["hypothesis_id"]))
        self.assertEqual(hypothesis["conclusion"], "CONFIRMED")
        attempt = self.store.get_test_attempt(str(finding["test_attempt_id"]))
        self.assertEqual(attempt["result"], "SUPPORTED")
        verifications = self.store.list_verifications(str(finding["finding_id"]))
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        evidence_ids = json.loads(str(attempt["evidence_ids_json"] or "[]"))
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id, accessor="test", purpose="BRW-07 evidence"
                )
            )
            for evidence_id in evidence_ids
        ]
        self.assertTrue(
            any(
                "public"
                in str(
                    payload.get("response", {})
                    .get("headers", {})
                    .get("cache-control", "")
                ).lower()
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                payload.get("response", {}).get("body")
                == "[reflected marker: zetsu-cache-probe]"
                for payload in payloads
            )
        )
        self.assertFalse(
            any(
                "You searched for"
                in str(payload.get("response", {}).get("body"))
                for payload in payloads
            )
        )
        self.assertFalse(
            any(
                "lab-user-a" in json.dumps(payload)
                for payload in payloads
            )
        )

        safe_hypothesis, _safe_feature = self._live_hypothesis(
            "/cache/safe", "BRW-07"
        )
        safe_attempts = [
            item
            for item in self.store.list_test_attempts(self.engagement_id)
            if str(item.get("hypothesis_id"))
            == str(safe_hypothesis["hypothesis_id"])
        ]
        self.assertTrue(safe_attempts)
        self.assertTrue(
            all(
                str(item.get("result")) == "NOT_SUPPORTED"
                for item in safe_attempts
            ),
            safe_attempts,
        )
        self.assertFalse(
            any(
                str(item["title"]).startswith("BRW-07")
                and "/cache/safe" in str(item["title"])
                for item in findings
            )
        )

    def test_cache_poisoning_is_refused_off_loopback(self) -> None:
        from unittest.mock import patch

        from research_core.live_class_attempt import LiveClassAttemptService

        orchestrator = self._live_orchestrator()
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P4 cache poisoning interlock"
        )
        hypothesis, _feature = self._live_hypothesis("/cache/safe", "BRW-07")
        plan = orchestrator.hypothesis_engine.create_test_plan(
            self.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="loopback interlock",
        )
        service = LiveClassAttemptService(
            self.store, self.system["evidence"], orchestrator.execution_engine
        )
        before = len(_Handler.request_log)
        with (
            patch.object(
                LiveClassAttemptService,
                "_origin",
                staticmethod(lambda application: "https://example.test"),
            ),
            patch.object(
                orchestrator.execution_engine, "execute"
            ) as execute_spy,
        ):
            outcome = service.execute(
                self.engagement_id,
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                attempt_id=str(attempt["test_attempt_id"]),
            )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertEqual(outcome["evidence_ids"], [])
        self.assertIn("loopback", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()
        self.assertEqual(len(_Handler.request_log), before)

    def test_the_live_run_confirms_idor_with_two_identities(self) -> None:
        from urllib.parse import urlsplit

        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P3 idor sweep"
        )
        feature = self._live_hypothesis("/orders/5512", "AZ-01")[1]
        sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=13,
            max_hypotheses=80,
        )
        self.assertEqual(sweep["status"], "COMPLETED")
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        idor = [
            item
            for item in findings
            if str(item["title"]).startswith("AZ-01")
        ]
        self.assertEqual(len(idor), 1, titles)
        finding = idor[0]
        self.assertIn("/orders/5512", str(finding["title"]))
        self.assertEqual(
            finding["vulnerability_class"], "BROKEN_ACCESS_CONTROL"
        )
        self.assertEqual(finding["qualification"], "CONFIRMED")
        hypothesis = self.store.get_hypothesis(str(finding["hypothesis_id"]))
        self.assertEqual(hypothesis["conclusion"], "CONFIRMED")
        attempt = self.store.get_test_attempt(str(finding["test_attempt_id"]))
        self.assertEqual(attempt["result"], "SUPPORTED")
        verifications = self.store.list_verifications(str(finding["finding_id"]))
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        evidence_ids = json.loads(str(attempt["evidence_ids_json"] or "[]"))
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id, accessor="test", purpose="AZ-01 evidence"
                )
            )
            for evidence_id in evidence_ids
        ]
        self.assertTrue(
            any(
                payload.get("response", {}).get("object_ids") == ["5512"]
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                int(payload.get("response", {}).get("status") or 0) == 401
                for payload in payloads
            )
        )
        self.assertEqual(
            {
                str(payload.get("request", {}).get("account_context"))
                for payload in payloads
            },
            {"account-a", "account-b"},
        )
        serialized = json.dumps(payloads)
        self.assertNotIn("lab-user-a", serialized)
        self.assertNotIn("lab-user-b", serialized)

        from unittest.mock import patch

        with patch.object(
            orchestrator.report_writer,
            "draft",
            side_effect=RuntimeError("draft failed"),
        ):
            failed_report = orchestrator._draft_live_report(
                self.engagement_id,
                str(finding["finding_id"]),
                [str(item) for item in evidence_ids],
                feature,
            )
        self.assertIsNone(failed_report)
        self.assertEqual(
            self.store.get_finding(str(finding["finding_id"]))["qualification"],
            "CONFIRMED",
        )

        safe_hypothesis, safe_feature = self._live_hypothesis(
            "/orders/5512/safe", "AZ-01"
        )
        safe_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(safe_feature["feature_id"]),
            max_per_feature=13,
            max_hypotheses=80,
        )
        self.assertEqual(safe_sweep["status"], "COMPLETED")
        safe_attempts = [
            item
            for item in self.store.list_test_attempts(self.engagement_id)
            if str(item.get("hypothesis_id"))
            == str(safe_hypothesis["hypothesis_id"])
        ]
        self.assertTrue(safe_attempts)
        self.assertTrue(
            all(
                str(item.get("result")) == "NOT_SUPPORTED"
                for item in safe_attempts
            ),
            safe_attempts,
        )
        self.assertFalse(
            any(
                str(item["title"]).startswith("AZ-01")
                and "/orders/5512/safe" in str(item["title"])
                for item in self.store.list_findings(self.engagement_id)
            )
        )

    def test_the_live_run_confirms_auth_bypass_with_a_protected_parent(self) -> None:
        from urllib.parse import urlsplit

        orchestrator = self._live_orchestrator()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_auth_hosts = (host,)
        # B is configured but bound elsewhere; AUTH-01 needs only A and must not
        # be blocked by B's host binding.
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_alternate_auth_hosts = ("example.test",)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P3 auth bypass sweep"
        )
        feature = self._live_hypothesis("/private/broken", "AUTH-01")[1]
        sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=14,
            max_hypotheses=80,
        )
        self.assertEqual(sweep["status"], "COMPLETED")
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        bypass = [
            item
            for item in findings
            if str(item["title"]).startswith("AUTH-01")
        ]
        self.assertEqual(len(bypass), 1, titles)
        finding = bypass[0]
        self.assertIn("/private/broken", str(finding["title"]))
        self.assertEqual(finding["vulnerability_class"], "AUTHENTICATION")
        self.assertIn(finding["qualification"], {"CONFIRMED", "REPORTABLE"})
        attempt = self.store.get_test_attempt(str(finding["test_attempt_id"]))
        self.assertEqual(attempt["result"], "SUPPORTED")
        verifications = self.store.list_verifications(str(finding["finding_id"]))
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        evidence_ids = json.loads(str(attempt["evidence_ids_json"] or "[]"))
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id, accessor="test", purpose="AUTH-01 evidence"
                )
            )
            for evidence_id in evidence_ids
        ]
        self.assertTrue(
            any(
                str(payload.get("request", {}).get("url", "")).endswith(
                    "/private"
                )
                and int(payload.get("response", {}).get("status") or 0) == 401
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                payload.get("response", {}).get("object_ids") == ["1"]
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                payload.get("request", {}).get("authenticated") is False
                for payload in payloads
            )
        )
        self.assertFalse(
            any("lab-user-a" in json.dumps(payload) for payload in payloads)
        )
        self.assertFalse(
            any(
                str(item["title"]).startswith("AUTH-01")
                and "/private/open" in str(item["title"])
                for item in findings
            )
        )
        report_id = orchestrator._draft_live_report(
            self.engagement_id,
            str(finding["finding_id"]),
            [str(item) for item in evidence_ids],
            feature,
        )
        self.assertIsNotNone(report_id)
        report = self.store.get_report(str(report_id))
        self.assertIsNotNone(report)
        self.assertEqual(str(report.get("lifecycle")), "READY")
        body = str(report.get("body_markdown") or "")
        self.assertIn("anonymous", body)
        self.assertIn("parent control", body)
        self.assertNotIn("second session is a distinct", body)
        self.assertNotIn("lab-user-a", body)
        self.assertEqual(
            self.store.get_finding(str(finding["finding_id"]))["qualification"],
            "REPORTABLE",
        )

    def test_the_live_run_confirms_bfla_with_roles(self) -> None:
        from urllib.parse import urlsplit

        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-admin"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P3 BFLA sweep"
        )
        hypothesis, feature = self._live_hypothesis("/admin/users", "AZ-02")
        sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=15,
            max_hypotheses=80,
        )
        self.assertEqual(sweep["status"], "COMPLETED")
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        bfla = [
            item
            for item in findings
            if str(item.get("hypothesis_id"))
            == str(hypothesis["hypothesis_id"])
        ]
        self.assertEqual(len(bfla), 1, titles)
        finding = bfla[0]
        self.assertIn("/admin/users", str(finding["title"]))
        self.assertEqual(
            finding["vulnerability_class"], "BROKEN_ACCESS_CONTROL"
        )
        self.assertEqual(finding["qualification"], "CONFIRMED")
        attempt = self.store.get_test_attempt(str(finding["test_attempt_id"]))
        self.assertEqual(attempt["result"], "SUPPORTED")
        verifications = self.store.list_verifications(str(finding["finding_id"]))
        self.assertTrue(verifications)
        self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        evidence_ids = json.loads(str(attempt["evidence_ids_json"] or "[]"))
        payloads = [
            json.loads(
                self.system["evidence"].read_verified(
                    evidence_id, accessor="test", purpose="AZ-02 evidence"
                )
            )
            for evidence_id in evidence_ids
        ]
        self.assertTrue(
            any(
                payload.get("request", {}).get("authenticated") is False
                and payload.get("request", {}).get("account_context")
                == "anonymous"
                and int(payload.get("response", {}).get("status") or 0) == 401
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                payload.get("request", {}).get("account_context") == "account-a"
                and payload.get("response", {}).get("object_ids") == ["1"]
                for payload in payloads
            )
        )
        self.assertTrue(
            any(
                payload.get("request", {}).get("account_context") == "account-b"
                and payload.get("response", {}).get("object_ids") == ["1"]
                for payload in payloads
            )
        )
        serialized = json.dumps(payloads)
        self.assertNotIn("lab-admin", serialized)
        self.assertNotIn("lab-user-b", serialized)

        safe_hypothesis, safe_feature = self._live_hypothesis(
            "/admin/users/safe", "AZ-02"
        )
        safe_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(safe_feature["feature_id"]),
            max_per_feature=15,
            max_hypotheses=80,
        )
        self.assertEqual(safe_sweep["status"], "COMPLETED")
        safe_attempts = [
            item
            for item in self.store.list_test_attempts(self.engagement_id)
            if str(item.get("hypothesis_id"))
            == str(safe_hypothesis["hypothesis_id"])
        ]
        self.assertTrue(safe_attempts)
        self.assertTrue(
            all(
                str(item.get("result")) == "NOT_SUPPORTED"
                for item in safe_attempts
            ),
            safe_attempts,
        )
        self.assertFalse(
            any(
                str(item.get("hypothesis_id"))
                == str(safe_hypothesis["hypothesis_id"])
                for item in self.store.list_findings(self.engagement_id)
            )
        )

    def test_the_methodology_live_engine_runs_phases_with_the_live_stack(self) -> None:
        from urllib.parse import urlsplit

        from research_core.live_engine import MethodologyLiveEngine

        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-admin"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        result = MethodologyLiveEngine(self.store, orchestrator).run(
            self.engagement_id,
            phases=(1, 13, 20),
            plan=True,
            draft_reports=False,
            max_per_feature=15,
            max_hypotheses=60,
        )
        self.assertEqual(result["status"], "COMPLETED")
        outcomes = {item["phase"]: item for item in result["phases"]}
        self.assertEqual(outcomes[1]["status"], "COMPLETED")
        self.assertGreaterEqual(outcomes[1]["selected"], 1)
        self.assertEqual(outcomes[13]["status"], "SKIPPED")
        self.assertIn("No Zetsu subclass", outcomes[13]["reason"])
        self.assertEqual(outcomes[20]["status"], "COMPLETED")
        self.assertGreaterEqual(len(result["findings"]), 1)
        events = [
            str(item["event_type"])
            for item in self.store.list_system_events(self.engagement_id)
        ]
        self.assertIn("LIVE_ENGINE_STARTED", events)
        self.assertIn("LIVE_ENGINE_PHASE_COMPLETED", events)
        self.assertIn("LIVE_ENGINE_COMPLETED", events)
        # Findings produced by the phase sweep are real live findings.
        findings = self.store.list_findings(self.engagement_id)
        self.assertTrue(
            any(
                subclass in str(item.get("title"))
                for item in findings
                for subclass in ("MIS-02", "MIS-05")
            )
        )

    def test_auth_bypass_requires_a_baseline_session(self) -> None:
        from unittest.mock import patch
        from urllib.parse import urlsplit

        from research_core.live_class_attempt import LiveClassAttemptService

        orchestrator = self._live_orchestrator()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        hypothesis, _feature = self._live_hypothesis(
            "/private/broken", "AUTH-01"
        )
        hypothesis_id = str(hypothesis["hypothesis_id"])
        plans = [
            plan
            for plan in self.store.list_test_plans(self.engagement_id)
            if str(plan["hypothesis_id"]) == hypothesis_id
        ]
        self.assertTrue(plans)
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plans[-1]["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            account_context="account-a",
            notes="no baseline session",
        )
        service = LiveClassAttemptService(
            self.store, self.system["evidence"], orchestrator.execution_engine
        )
        with patch.object(
            orchestrator.execution_engine, "execute"
        ) as execute_spy:
            outcome = service.execute(
                self.engagement_id,
                hypothesis_id=hypothesis_id,
                attempt_id=str(attempt["test_attempt_id"]),
                request_headers=(),
                auth_hosts=(host,),
            )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("baseline session", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()

    def test_idor_requires_distinct_bound_identities(self) -> None:
        from unittest.mock import patch
        from urllib.parse import urlsplit

        from research_core.live_class_attempt import LiveClassAttemptService

        orchestrator = self._live_orchestrator()
        host = urlsplit(self.origin).hostname or ""
        first = (("Cookie", "session=lab-user-a"),)
        second = (("Cookie", "session=lab-user-b"),)
        orchestrator.live_request_headers = first
        orchestrator.live_alternate_request_headers = second
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="P3 idor guards"
        )
        hypothesis, _feature = self._live_hypothesis("/orders/5512", "AZ-01")
        hypothesis_id = str(hypothesis["hypothesis_id"])
        plans = [
            plan
            for plan in self.store.list_test_plans(self.engagement_id)
            if str(plan["hypothesis_id"]) == hypothesis_id
        ]
        self.assertTrue(plans)
        plan_id = str(plans[-1]["test_plan_id"])
        service = LiveClassAttemptService(
            self.store, self.system["evidence"], orchestrator.execution_engine
        )

        def run(alternate, hosts, alternate_hosts):
            attempt = self.store.create_test_attempt(
                self.engagement_id,
                test_plan_id=plan_id,
                hypothesis_id=hypothesis_id,
                account_context="account-a",
                notes="identity guard",
            )
            with patch.object(
                orchestrator.execution_engine, "execute"
            ) as execute_spy:
                outcome = service.execute(
                    self.engagement_id,
                    hypothesis_id=hypothesis_id,
                    attempt_id=str(attempt["test_attempt_id"]),
                    request_headers=first,
                    alternate_request_headers=alternate,
                    auth_hosts=hosts,
                    alternate_auth_hosts=alternate_hosts,
                )
            return outcome, execute_spy

        outcome, execute_spy = run(first, (host,), (host,))
        self.assertIn("same credential value", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()

        outcome, execute_spy = run(second, (), ())
        self.assertIn("host-bound", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()

        outcome, execute_spy = run(
            (("X-Custom-Auth", "value"),), (host,), (host,)
        )
        self.assertIn("recognized auth header", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()

        outcome, execute_spy = run(
            (
                ("Cookie", "session=lab-user-a"),
                ("Authorization", "Bearer extra"),
            ),
            (host,),
            (host,),
        )
        self.assertIn("exactly one", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()

        outcome, execute_spy = run(
            (("Authorization", "Bearer lab-user-a"),), (host,), (host,)
        )
        self.assertIn("same credential value", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()

        outcome, execute_spy = run(second, ("example.test",), ("example.test",))
        self.assertIn("bound", outcome["verdict"]["reason"])
        execute_spy.assert_not_called()

    def test_the_live_class_sweep_tests_a_second_class_on_the_same_feature(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="live class sweep"
        )
        result = orchestrator.run_live_class_sweep(
            self.engagement_id, max_hypotheses=80
        )
        self.assertEqual(result["status"], "COMPLETED")
        self.assertGreaterEqual(int(result["selected"]), 1)
        titles = [
            str(item.get("title"))
            for item in self.store.list_findings(self.engagement_id)
        ]
        multi = [title for title in titles if "/debug/multi" in title]
        self.assertTrue(any("MIS-04" in title for title in multi), multi)
        self.assertTrue(any("MIS-02" in title for title in multi), multi)

    def test_the_live_sweep_confirms_the_mis_and_framing_classes(self) -> None:
        """MIS-01, MIS-03, MIS-07 and BRW-03 confirm on vulnerable fixtures and
        refuse or stay inconclusive on the safe controls.

        The four classes were previously partial, discovery-only or declared
        unrepresentable; each is now a governed read-only probe whose verdict
        comes only from the registered class verifier.
        """
        from urllib.parse import urlsplit

        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="mis and framing sweep"
        )
        for path, subclass in (
            ("/secrets", "MIS-01"),
            ("/storage", "MIS-03"),
            ("/profile/cache", "MIS-07"),
            ("/settings", "BRW-03"),
        ):
            _hypothesis, feature = self._live_hypothesis(path, subclass)
            sweep = orchestrator.run_live_class_sweep(
                self.engagement_id,
                feature_id=str(feature["feature_id"]),
                max_per_feature=27,
                max_hypotheses=80,
            )
            self.assertEqual(sweep["status"], "COMPLETED")
        findings = self.store.list_findings(self.engagement_id)
        titles = [str(item.get("title")) for item in findings]
        for subclass, expected_path in (
            ("MIS-01", "/secrets"),
            ("MIS-03", "/storage"),
            ("MIS-07", "/profile/cache"),
            ("BRW-03", "/settings"),
        ):
            with self.subTest(subclass=subclass):
                matching = [
                    item
                    for item in findings
                    if str(item["title"]).startswith(subclass)
                ]
                self.assertEqual(len(matching), 1, titles)
                self.assertIn(expected_path, str(matching[0]["title"]))
                self.assertIn(
                    matching[0]["qualification"],
                    {"CONFIRMED", "REPORTABLE"},
                )
                verifications = self.store.list_verifications(
                    str(matching[0]["finding_id"])
                )
                self.assertTrue(verifications)
                self.assertEqual(verifications[0]["outcome"], "VERIFIED")
        # The safe controls must not report the class.
        for path, subclass in (
            ("/secrets/safe", "MIS-01"),
            ("/storage/safe", "MIS-03"),
            ("/profile/cache/safe", "MIS-07"),
            ("/settings/safe", "BRW-03"),
        ):
            with self.subTest(safe=subclass):
                hypothesis, feature = self._live_hypothesis(path, subclass)
                sweep = orchestrator.run_live_class_sweep(
                    self.engagement_id,
                    feature_id=str(feature["feature_id"]),
                    max_per_feature=27,
                    max_hypotheses=80,
                )
                self.assertEqual(sweep["status"], "COMPLETED")
                attempts = [
                    item
                    for item in self.store.list_test_attempts(
                        self.engagement_id
                    )
                    if str(item["hypothesis_id"])
                    == str(hypothesis["hypothesis_id"])
                ]
                self.assertTrue(attempts)
                results = {str(item["result"]) for item in attempts}
                self.assertTrue(
                    results <= {"NOT_SUPPORTED", "INCONCLUSIVE"}, results
                )
        titles = [str(item.get("title")) for item in findings]
        self.assertFalse(
            any("/safe" in title for title in titles), titles
        )

    def test_the_mis07_boundary_refuses_two_identical_sessions(self) -> None:
        """MIS-07 must not accept one session twice: a cache hit for the
        requester's own content is normal caching, not a leak."""
        orchestrator = self._live_orchestrator_deep()
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="mis07 boundary"
        )
        _hypothesis, feature = self._live_hypothesis(
            "/profile/cache", "MIS-07"
        )
        result = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=27,
            max_hypotheses=80,
        )
        self.assertEqual(result["status"], "COMPLETED")
        titles = [str(item.get("title")) for item in result["findings"]]
        self.assertFalse(any("MIS-07" in title for title in titles), titles)
        mis07_attempts = []
        for item in self.store.list_test_attempts(self.engagement_id):
            hypothesis = self.store.get_hypothesis(str(item["hypothesis_id"]))
            if hypothesis is None or "Cache infrastructure" not in str(
                hypothesis["title"]
            ):
                continue
            mis07_attempts.append(item)
        self.assertTrue(mis07_attempts)
        self.assertTrue(
            any(str(item["result"]) == "INCONCLUSIVE" for item in mis07_attempts),
            mis07_attempts,
        )

    def test_the_state_changing_probe_is_approval_bound_end_to_end(self) -> None:
        """AZ-03/AZ-05 send nothing without an approved fingerprint-bound
        approval, confirm on the vulnerable write endpoint with one, and stay
        silent on the safe control."""
        from research_core.live_class_attempt import LiveClassAttemptService
        from research_core.program_policy import ProgramPolicyIngestor
        from urllib.parse import urlsplit

        # A second, reviewed program policy that permits POST: the policy
        # gateway turns a state-changing operation into REQUIRE_APPROVAL, which
        # is exactly the boundary this class path exercises.
        ingestor = ProgramPolicyIngestor(self.store)
        write_policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local",
            source_reference="local fixture",
            text="# Local\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- GET, HEAD and POST requests are permitted\n"
            "- 6000 requests per minute\n",
        )
        ingestor.review(
            write_policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="POST permitted for the approval-bound class probes",
        )

        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(self.engagement_id, reason="az sweep")

        _hypothesis, feature = self._live_hypothesis("/profile/role", "AZ-03")
        first = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=29,
            max_hypotheses=80,
        )
        self.assertEqual(first["status"], "COMPLETED")
        titles = [str(item.get("title")) for item in first["findings"]]
        self.assertFalse(
            any(
                token in title
                for token in ("AZ-03", "AZ-05")
                for title in titles
            ),
            titles,
        )
        # The refusal names the exact fingerprint that must be approved. The
        # reason is recorded on the attempt-completion event, so this reads the
        # same surface an operator's dashboard would.
        events = self.store.list_events(self.engagement_id)
        rationales = []
        for event in events:
            if event.get("event_type") != "TEST_ATTEMPT_COMPLETED":
                continue
            try:
                payload = json.loads(str(event.get("details_json") or "{}"))
            except json.JSONDecodeError:
                payload = {}
            rationales.append(str(payload.get("rationale") or ""))
        fingerprints = [
            text.split("fingerprint ", 1)[1].split()[0]
            for text in rationales
            if "fingerprint" in text
        ]
        self.assertTrue(fingerprints, rationales[-6:])
        fingerprint = fingerprints[0]
        self.assertEqual(len(fingerprint), 64, fingerprint)

        # Approve that exact operation, then run the same hypothesis again on a
        # fresh attempt: the write now goes through the policy gateway, permit
        # and effect boundary with the approval consumed on send.
        approval = self.store.create_approval(
            self.engagement_id,
            operation_id=None,
            operation_fingerprint=fingerprint,
            policy_version=int(
                self.store.get_active_policy_snapshot(self.engagement_id)[
                    "policy_version"
                ]
            ),
            request={"method": "POST", "redacted_destination": True},
        )
        self.store.decide_approval(str(approval["approval_id"]), approved=True)
        service = LiveClassAttemptService(
            self.store,
            self.system["evidence"],
            orchestrator.execution_engine,
        )
        plan = orchestrator.hypothesis_engine.create_test_plan(
            self.engagement_id, str(_hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(_hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="approval-bound AZ-03 probe",
        )
        outcome = service.execute(
            self.engagement_id,
            hypothesis_id=str(_hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
            request_headers=orchestrator.live_request_headers,
            alternate_request_headers=orchestrator.live_alternate_request_headers,
            auth_hosts=orchestrator.live_auth_hosts,
            alternate_auth_hosts=orchestrator.live_alternate_auth_hosts,
            approvals_by_fingerprint={fingerprint: str(approval["approval_id"])},
        )
        self.assertIsNotNone(outcome)
        self.assertEqual(
            outcome["verdict"]["verdict"], "VULNERABLE", outcome["verdict"]
        )
        self.assertEqual(outcome["subclass_id"], "AZ-03")
        self.assertTrue(outcome["evidence_ids"])
        self.assertTrue(
            any(
                entry.startswith("POST /profile/role")
                for entry in _Handler.request_log
            ),
            _Handler.request_log[-4:],
        )

        # The safe control: the under-privileged write is refused, so the same
        # verifier must not confirm even with an approval supplied.
        safe_hypothesis, safe_feature = self._live_hypothesis(
            "/profile/role/safe", "AZ-03"
        )
        safe_plan = orchestrator.hypothesis_engine.create_test_plan(
            self.engagement_id, str(safe_hypothesis["hypothesis_id"])
        )
        safe_attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(safe_plan["test_plan_id"]),
            hypothesis_id=str(safe_hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="approval-bound AZ-03 safe control",
        )
        # The safe control has a different URL, so its fingerprint differs and
        # the refusal path must name it; approve it too before the run.
        safe_first = service.execute(
            self.engagement_id,
            hypothesis_id=str(safe_hypothesis["hypothesis_id"]),
            attempt_id=str(safe_attempt["test_attempt_id"]),
            request_headers=orchestrator.live_request_headers,
            alternate_request_headers=orchestrator.live_alternate_request_headers,
            auth_hosts=orchestrator.live_auth_hosts,
            alternate_auth_hosts=orchestrator.live_alternate_auth_hosts,
        )
        self.assertIsNotNone(safe_first)
        self.assertEqual(safe_first["verdict"]["verdict"], "INCONCLUSIVE")
        safe_reason = str(safe_first["verdict"].get("reason"))
        self.assertIn("fingerprint", safe_reason)
        safe_fingerprint = safe_reason.split("fingerprint ", 1)[1].split()[0]
        safe_approval = self.store.create_approval(
            self.engagement_id,
            operation_id=None,
            operation_fingerprint=safe_fingerprint,
            policy_version=int(
                self.store.get_active_policy_snapshot(self.engagement_id)[
                    "policy_version"
                ]
            ),
            request={"method": "POST", "redacted_destination": True},
        )
        self.store.decide_approval(str(safe_approval["approval_id"]), approved=True)
        safe_plan2 = orchestrator.hypothesis_engine.create_test_plan(
            self.engagement_id, str(safe_hypothesis["hypothesis_id"])
        )
        safe_attempt2 = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(safe_plan2["test_plan_id"]),
            hypothesis_id=str(safe_hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="approval-bound AZ-03 safe control (approved)",
        )
        safe_outcome = service.execute(
            self.engagement_id,
            hypothesis_id=str(safe_hypothesis["hypothesis_id"]),
            attempt_id=str(safe_attempt2["test_attempt_id"]),
            request_headers=orchestrator.live_request_headers,
            alternate_request_headers=orchestrator.live_alternate_request_headers,
            auth_hosts=orchestrator.live_auth_hosts,
            alternate_auth_hosts=orchestrator.live_alternate_auth_hosts,
            approvals_by_fingerprint={
                safe_fingerprint: str(safe_approval["approval_id"])
            },
        )
        self.assertIsNotNone(safe_outcome)
        self.assertNotEqual(
            safe_outcome["verdict"]["verdict"], "VULNERABLE",
            safe_outcome["verdict"],
        )

    def test_the_auth_and_credential_classes_confirm_end_to_end(self) -> None:
        """AUTH-06 confirms from the read-only redirect probe; AUTH-03 and
        MIS-06 confirm only after the operator approves their exact writes."""
        from research_core.live_class_attempt import LiveClassAttemptService
        from research_core.program_policy import ProgramPolicyIngestor
        from urllib.parse import urlsplit

        # A second, reviewed program policy that permits POST: the approval-
        # bound recovery and credential probes are state-changing operations.
        ingestor = ProgramPolicyIngestor(self.store)
        write_policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local",
            source_reference="local fixture",
            text="# Local\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- GET, HEAD and POST requests are permitted\n"
            "- 6000 requests per minute\n",
        )
        ingestor.review(
            write_policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="POST permitted for the approval-bound class probes",
        )

        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(self.engagement_id, reason="auth sweep")

        # AUTH-06 is read-only: the sweep confirms it directly.
        _hypothesis, feature = self._live_hypothesis("/authorize", "AUTH-06")
        sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=32,
            max_hypotheses=80,
        )
        self.assertEqual(sweep["status"], "COMPLETED")
        titles = [
            str(item.get("title"))
            for item in self.store.list_findings(self.engagement_id)
        ]
        self.assertTrue(
            any("AUTH-06" in title and "/authorize" in title for title in titles),
            titles,
        )
        safe_hypothesis, safe_feature = self._live_hypothesis(
            "/authorize/safe", "AUTH-06"
        )
        safe_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(safe_feature["feature_id"]),
            max_per_feature=32,
            max_hypotheses=80,
        )
        self.assertFalse(
            any(
                "AUTH-06" in str(item.get("title")) and "/safe" in str(item.get("title"))
                for item in safe_sweep["findings"]
            )
        )

        # AUTH-03 and MIS-06 are approval-bound: blocked first, then confirmed
        # through the exact-fingerprint operator loop.
        service = LiveClassAttemptService(
            self.store,
            self.system["evidence"],
            orchestrator.execution_engine,
        )
        for path, subclass, expect in (
            ("/recover", "AUTH-03", "VULNERABLE"),
            ("/recover/safe", "AUTH-03", "NOT VULNERABLE"),
            ("/login", "MIS-06", "VULNERABLE"),
            ("/login/safe", "MIS-06", "NOT VULNERABLE"),
        ):
            with self.subTest(subclass=subclass, path=path):
                hypothesis, feature = self._live_hypothesis(path, subclass)
                # First attempt: the probe is blocked and nothing is sent.
                plan = orchestrator.hypothesis_engine.create_test_plan(
                    self.engagement_id, str(hypothesis["hypothesis_id"])
                )
                attempt = self.store.create_test_attempt(
                    self.engagement_id,
                    test_plan_id=str(plan["test_plan_id"]),
                    hypothesis_id=str(hypothesis["hypothesis_id"]),
                    account_context="account-a",
                    notes=f"approval-bound {subclass} probe",
                )
                blocked = service.execute(
                    self.engagement_id,
                    hypothesis_id=str(hypothesis["hypothesis_id"]),
                    attempt_id=str(attempt["test_attempt_id"]),
                    request_headers=orchestrator.live_request_headers,
                    alternate_request_headers=(
                        orchestrator.live_alternate_request_headers
                    ),
                    auth_hosts=orchestrator.live_auth_hosts,
                    alternate_auth_hosts=(
                        orchestrator.live_alternate_auth_hosts
                    ),
                )
                self.assertIsNotNone(blocked)
                self.assertIn("fingerprint", str(blocked["verdict"]["reason"]))
                fingerprint = str(
                    blocked["verdict"]["reason"]
                ).split("fingerprint ", 1)[1].split()[0]
                approval = self.store.create_approval(
                    self.engagement_id,
                    operation_id=None,
                    operation_fingerprint=fingerprint,
                    policy_version=int(
                        self.store.get_active_policy_snapshot(
                            self.engagement_id
                        )["policy_version"]
                    ),
                    request={"method": "POST", "redacted_destination": True},
                )
                self.store.decide_approval(
                    str(approval["approval_id"]), approved=True
                )
                plan2 = orchestrator.hypothesis_engine.create_test_plan(
                    self.engagement_id, str(hypothesis["hypothesis_id"])
                )
                attempt2 = self.store.create_test_attempt(
                    self.engagement_id,
                    test_plan_id=str(plan2["test_plan_id"]),
                    hypothesis_id=str(hypothesis["hypothesis_id"]),
                    account_context="account-a",
                    notes=f"approved {subclass} probe",
                )
                outcome = service.execute(
                    self.engagement_id,
                    hypothesis_id=str(hypothesis["hypothesis_id"]),
                    attempt_id=str(attempt2["test_attempt_id"]),
                    request_headers=orchestrator.live_request_headers,
                    alternate_request_headers=(
                        orchestrator.live_alternate_request_headers
                    ),
                    auth_hosts=orchestrator.live_auth_hosts,
                    alternate_auth_hosts=(
                        orchestrator.live_alternate_auth_hosts
                    ),
                    approvals_by_fingerprint={
                        fingerprint: str(approval["approval_id"])
                    },
                )
                self.assertIsNotNone(outcome)
                if expect == "VULNERABLE":
                    self.assertEqual(
                        outcome["verdict"]["verdict"], "VULNERABLE",
                        outcome["verdict"],
                    )
                else:
                    self.assertNotEqual(
                        outcome["verdict"]["verdict"], "VULNERABLE",
                        outcome["verdict"],
                    )

    def test_the_single_write_classes_confirm_end_to_end(self) -> None:
        """AUTH-07, SRF-04, SRF-06, SRF-07, BRW-01 and BRW-09 confirm on the
        vulnerable fixtures only after the operator approves their exact
        writes, and refuse or stay inconclusive on the safe controls."""
        import json as _json
        from urllib.parse import urlsplit

        from research_core.live_class_attempt import LiveClassAttemptService
        from research_core.program_policy import ProgramPolicyIngestor

        ingestor = ProgramPolicyIngestor(self.store)
        write_policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local",
            source_reference="local fixture",
            text="# Local\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- GET, HEAD and POST requests are permitted\n"
            "- 6000 requests per minute\n",
        )
        ingestor.review(
            write_policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="POST permitted for the approval-bound class probes",
        )
        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="single-write sweep"
        )
        service = LiveClassAttemptService(
            self.store,
            self.system["evidence"],
            orchestrator.execution_engine,
        )
        for path, subclass, expect in (
            ("/register", "AUTH-07", "VULNERABLE"),
            ("/register/safe", "AUTH-07", "NOT_VULNERABLE"),
            ("/upload", "SRF-04", "VULNERABLE"),
            ("/upload/safe", "SRF-04", "NOT_VULNERABLE"),
            ("/parser", "SRF-06", "VULNERABLE"),
            ("/parser/safe", "SRF-06", "NOT_VULNERABLE"),
            ("/deserialize", "SRF-07", "VULNERABLE"),
            ("/deserialize/safe", "SRF-07", "NOT_VULNERABLE"),
            ("/preferences/csrf", "BRW-01", "VULNERABLE"),
            ("/preferences/csrf/safe", "BRW-01", "NOT_VULNERABLE"),
            ("/preferences/origin", "BRW-09", "VULNERABLE"),
            ("/preferences/origin/safe", "BRW-09", "NOT_VULNERABLE"),
            ("/comments", "INJ-02", "VULNERABLE"),
            ("/comments/safe", "INJ-02", "NOT_VULNERABLE"),
            ("/profile/email", "AUTH-02", "VULNERABLE"),
            ("/profile/email/safe", "AUTH-02", "NOT_VULNERABLE"),
            ("/orders/8001", "AZ-07", "VULNERABLE"),
            ("/orders/8002", "AZ-07", "NOT_VULNERABLE"),
        ):
            with self.subTest(subclass=subclass, path=path):
                hypothesis, feature = self._live_hypothesis(path, subclass)
                approvals: dict[str, str] = {}
                outcome = None
                for _round in range(6):
                    plan = orchestrator.hypothesis_engine.create_test_plan(
                        self.engagement_id, str(hypothesis["hypothesis_id"])
                    )
                    attempt = self.store.create_test_attempt(
                        self.engagement_id,
                        test_plan_id=str(plan["test_plan_id"]),
                        hypothesis_id=str(hypothesis["hypothesis_id"]),
                        account_context="account-a",
                        notes=f"approval-bound {subclass} probe",
                    )
                    outcome = service.execute(
                        self.engagement_id,
                        hypothesis_id=str(hypothesis["hypothesis_id"]),
                        attempt_id=str(attempt["test_attempt_id"]),
                        request_headers=orchestrator.live_request_headers,
                        alternate_request_headers=(
                            orchestrator.live_alternate_request_headers
                        ),
                        auth_hosts=orchestrator.live_auth_hosts,
                        alternate_auth_hosts=(
                            orchestrator.live_alternate_auth_hosts
                        ),
                        approvals_by_fingerprint=approvals,
                    )
                    self.assertIsNotNone(outcome)
                    if not outcome.get("blocked"):
                        break
                    fingerprint = str(
                        outcome["verdict"]["reason"]
                    ).split("fingerprint ", 1)[1].split()[0]
                    # A previous step's approval may have been consumed on the
                    # earlier partial attempt; each state-changing step needs a
                    # fresh single-use approval bound to the same fingerprint.
                    approval = self.store.create_approval(
                        self.engagement_id,
                        operation_id=None,
                        operation_fingerprint=fingerprint,
                        policy_version=int(
                            self.store.get_active_policy_snapshot(
                                self.engagement_id
                            )["policy_version"]
                        ),
                        request={"method": "POST", "redacted_destination": True},
                    )
                    self.store.decide_approval(
                        str(approval["approval_id"]), approved=True
                    )
                    approvals[fingerprint] = str(approval["approval_id"])
                self.assertIsNotNone(outcome)
                self.assertNotEqual(outcome.get("blocked"), True)
                if expect == "VULNERABLE":
                    self.assertEqual(
                        outcome["verdict"]["verdict"], "VULNERABLE",
                        outcome["verdict"],
                    )
                else:
                    self.assertNotEqual(
                        outcome["verdict"]["verdict"], "VULNERABLE",
                        outcome["verdict"],
                    )

    def test_the_mfa_class_requires_researcher_context_and_confirms_end_to_end(self) -> None:
        """AUTH-04 refuses without researcher MFA context, confirms the
        factor-skip vector on the vulnerable fixture, and stays non-vulnerable
        on the safe control."""
        from urllib.parse import urlsplit

        from research_core.live_class_attempt import LiveClassAttemptService
        from research_core.program_policy import ProgramPolicyIngestor

        orchestrator = self._live_orchestrator_deep()
        host = urlsplit(self.origin).hostname or ""
        orchestrator.live_request_headers = (("Cookie", "session=lab-user-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=lab-user-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(self.engagement_id, reason="mfa sweep")
        hypothesis, feature = self._live_hypothesis("/account/mfa", "AUTH-04")
        service = LiveClassAttemptService(
            self.store,
            self.system["evidence"],
            orchestrator.execution_engine,
        )
        plan = orchestrator.hypothesis_engine.create_test_plan(
            self.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="mfa without context",
        )
        before = len(_Handler.request_log)
        missing = service.execute(
            self.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
            request_headers=orchestrator.live_request_headers,
            alternate_request_headers=orchestrator.live_alternate_request_headers,
            auth_hosts=orchestrator.live_auth_hosts,
            alternate_auth_hosts=orchestrator.live_alternate_auth_hosts,
        )
        self.assertIsNotNone(missing)
        self.assertEqual(missing["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("MFA context", missing["verdict"]["reason"])
        self.assertEqual(len(_Handler.request_log), before)

        # Invalid context (no skip vector) is also refused before sending.
        plan2 = orchestrator.hypothesis_engine.create_test_plan(
            self.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt2 = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan2["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="mfa invalid context",
        )
        invalid = service.execute(
            self.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt2["test_attempt_id"]),
            request_headers=orchestrator.live_request_headers,
            alternate_request_headers=orchestrator.live_alternate_request_headers,
            auth_hosts=orchestrator.live_auth_hosts,
            alternate_auth_hosts=orchestrator.live_alternate_auth_hosts,
            mfa_context={"pending_context": "account-b", "completed_context": "account-a"},
        )
        self.assertEqual(invalid["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertEqual(len(_Handler.request_log), before)

        orchestrator.live_mfa_context = {"skip_query": "mfa=bypass"}
        sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=42,
            max_hypotheses=80,
        )
        self.assertEqual(sweep["status"], "COMPLETED")
        titles = [
            str(item.get("title"))
            for item in self.store.list_findings(self.engagement_id)
        ]
        self.assertTrue(
            any("AUTH-04" in title and "/account/mfa" == title.split()[-1] for title in titles),
            titles,
        )
        safe_hypothesis, safe_feature = self._live_hypothesis(
            "/account/mfa/safe", "AUTH-04"
        )
        safe_sweep = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(safe_feature["feature_id"]),
            max_per_feature=42,
            max_hypotheses=80,
        )
        self.assertFalse(
            any(
                "AUTH-04" in str(item.get("title"))
                and "/account/mfa/safe" in str(item.get("title"))
                for item in safe_sweep["findings"]
            )
        )

    def test_the_live_class_sweep_refuses_a_mock_engine(self) -> None:
        result = self.system["orchestrator"].run_live_class_sweep(
            self.engagement_id
        )
        self.assertEqual(result["status"], "REFUSED")
    def test_the_live_class_sweep_respects_the_per_feature_bound(self) -> None:
        orchestrator = self._live_orchestrator()
        orchestrator.run_mock_engagement(self.engagement_id)
        self.store.resume_engagement(
            self.engagement_id, reason="live class sweep"
        )
        feature = self._live_hypothesis("/cache", "BRW-07")[1]
        result = orchestrator.run_live_class_sweep(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            max_per_feature=1,
        )
        self.assertEqual(result["selected"], 0)


class MockClassificationTests(unittest.TestCase):
    """Every mock runtime must be recognised structurally, not by a stale list.

    The fabrication guard depends on knowing which runtimes are scripted. That was a
    hand-maintained list of class names, so a new `Mock*Runtime` would have escaped
    it silently. These assertions fail the moment the hierarchy and the declaration
    disagree.
    """

    def test_every_mock_runtime_is_classified_as_scripted(self) -> None:
        from research_core import execution

        runtimes = [
            value
            for name, value in vars(execution).items()
            if name.startswith("Mock")
            and "Runtime" in name
            and isinstance(value, type)
        ]
        self.assertGreaterEqual(len(runtimes), 5)
        for runtime in runtimes:
            with self.subTest(runtime=runtime.__name__):
                self.assertTrue(
                    _is_scripted_mock(runtime()),
                    f"{runtime.__name__} is a mock but is not classified as one",
                )

    def test_the_standalone_list_is_exactly_the_non_subclasses(self) -> None:
        """A new subclass must not also need adding to the standalone set."""
        from research_core import execution

        listed = execution._STANDALONE_MOCK_RUNTIMES
        for name in listed:
            runtime = getattr(execution, name, None)
            self.assertIsNotNone(runtime, f"{name} is listed but does not exist")
            self.assertNotIsInstance(
                runtime(),
                execution.MockRuntime,
                f"{name} derives from MockRuntime and need not be listed",
            )
        for name, value in vars(execution).items():
            if not (name.startswith("Mock") and "Runtime" in name):
                continue
            if not isinstance(value, type) or value is execution.MockRuntime:
                continue
            derives = issubclass(value, execution.MockRuntime)
            self.assertEqual(
                derives,
                name not in listed,
                f"{name}: subclass={derives} but listed={name in listed}",
            )

    def test_a_live_runtime_is_never_labelled_as_mock(self) -> None:
        from research_core.execution import RuntimeExchange

        class LiveLike:
            is_mock = False

            def execute(self, intent):  # noqa: ANN001
                return RuntimeExchange(request={}, response={})

        self.assertFalse(_is_scripted_mock(LiveLike()))


class LiveEngineBuilderTests(_Base):
    """The live engine must not be blocked by the mock broker.

    The broker is a separate process that isolates *mock* dispatch at OS level. The
    live path has its own authority in the permit issuer and the transport's
    effect-boundary checks, so the broker is not required there. Leaving the default
    made every live CLI request fail with "Broker authorization unavailable" -- a
    correct refusal for the wrong reason, and one that hid the whole capability.
    """

    def test_the_live_engine_does_not_require_the_mock_broker(self) -> None:
        from research_core.live_stack import build_live_execution_engine

        engine = build_live_execution_engine(
            self.store, stack=self.stack, evidence_store=self.system["evidence"]
        )
        self.assertFalse(engine.broker_required)
        self.assertIs(engine.runtime, self.stack.runtime)

    def test_a_live_engine_cannot_be_built_without_a_stack(self) -> None:
        from research_core.live_stack import build_live_execution_engine

        with self.assertRaises(TypeError):
            build_live_execution_engine(
                self.store, stack=object(), evidence_store=self.system["evidence"]
            )

    def test_a_live_request_completes_through_that_engine(self) -> None:
        from research_core.domain import OperationClass, OperationIntent
        from research_core.live_stack import build_live_execution_engine

        engine = build_live_execution_engine(
            self.store, stack=self.stack, evidence_store=self.system["evidence"]
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            f"{self.origin}/",
            OperationClass.READ_ONLY,
            "engine builder test",
        )
        result = engine.execute(intent)
        self.assertIn("COMPLETED", str(result.status))
        self.assertIsNotNone(result.evidence_id)


class MockAnswerForRealEngagementTests(_Base):
    """A mock verdict must be refused when the Engagement holds real assets.

    The dashboard runs the mock system. If it is pointed at a live engagement -- one whose
    assets came from real reconnaissance -- a fixture action would otherwise write a
    fabricated finding into that engagement. The engine's own runtime is mock in that
    process, so the existing "live engine + mock runtime" guard does not fire; the asset
    list is the signal that a mock cannot answer.
    """

    def test_a_mock_runtime_cannot_answer_for_external_assets(self) -> None:
        self.store.add_asset(
            self.engagement_id,
            origin="https://real.example.com",
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="live recon observation",
        )
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            MockAccessControlRuntime(),
            runtimes={"access_control": MockAccessControlRuntime()},
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            f"{self.origin}/robots.txt",
            OperationClass.READ_ONLY,
            "mock-on-real fixture",
        )
        self.store.record_execution(
            operation_id="op-mock-on-real",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        result = engine.execute(intent, runtime_key="access_control")
        self.assertIn("BLOCKED_BY_POLICY", str(result.status))
        self.assertIn("mock class runtime", str(result.message).lower())

    def test_a_mock_engagement_without_external_assets_still_runs_mocks(self) -> None:
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            MockAccessControlRuntime(),
            runtimes={"access_control": MockAccessControlRuntime()},
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            f"{self.origin}/robots.txt",
            OperationClass.READ_ONLY,
            "mock fixture",
        )
        self.store.record_execution(
            operation_id="op-mock-local",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        result = engine.execute(intent, runtime_key="access_control")
        self.assertNotIn("mock class runtime", str(result.message).lower())


class LiveProbeSessionTests(unittest.TestCase):
    """A researcher-supplied session must reach the class probe, not only recon."""

    def test_the_orchestrator_passes_the_session_to_the_probe_service(self) -> None:
        from unittest.mock import MagicMock, patch

        from research_core.orchestrator import MockOrchestrator

        orchestrator = object.__new__(MockOrchestrator)
        orchestrator.store = MagicMock()
        orchestrator.evidence_store = MagicMock()
        orchestrator.execution_engine = MagicMock()
        orchestrator.hypothesis_engine = MagicMock()
        orchestrator.live_request_headers = (("Cookie", "session=abc"),)
        orchestrator.live_alternate_request_headers = ()
        orchestrator.live_auth_hosts = ()
        orchestrator.live_alternate_auth_hosts = ()

        with patch(
            "research_core.live_class_attempt.LiveClassAttemptService"
        ) as service_cls:
            service_cls.return_value.execute.return_value = None
            outcome = orchestrator._execute_live_class_probe(
                "engagement",
                {"feature_id": "feature"},
                {"test_attempt_id": "attempt", "hypothesis_id": "hypothesis"},
                {},
            )

        self.assertIsNone(outcome)
        kwargs = service_cls.return_value.execute.call_args.kwargs
        self.assertEqual(
            kwargs["request_headers"], (("Cookie", "session=abc"),)
        )
        self.assertEqual(kwargs["alternate_request_headers"], ())
        self.assertEqual(kwargs["auth_hosts"], ())
        self.assertEqual(kwargs["alternate_auth_hosts"], ())


class LiveReportLabelTests(unittest.TestCase):
    def test_target_label_strips_userinfo_path_and_query(self) -> None:
        from research_core.reporting import _safe_target_label

        self.assertEqual(
            _safe_target_label(
                "https://user:pass@example.test:8443/path?token=secret"
            ),
            "https://example.test:8443",
        )
        self.assertEqual(
            _safe_target_label("http://example.test/path"),
            "http://example.test",
        )
        self.assertEqual(_safe_target_label("not a url"), "")


class LiveClassRuleTests(unittest.TestCase):
    def test_az01_is_generated_only_for_json_resource_paths(self) -> None:
        from research_core.hunting import _live_class_rules

        numeric = _live_class_rules(
            "/orders/5512", False, allow_object_authorization=True
        )
        self.assertTrue(any(rule[0] == "AZ-01" for rule in numeric))
        self.assertTrue(any(rule[0] == "AZ-04" for rule in numeric))

        uuid = _live_class_rules(
            "/orders/123e4567-e89b-12d3-a456-426614174000",
            False,
            allow_object_authorization=True,
        )
        self.assertTrue(any(rule[0] == "AZ-01" for rule in uuid))

        year = _live_class_rules(
            "/api/2024/status", False, allow_object_authorization=True
        )
        self.assertFalse(any(rule[0] == "AZ-01" for rule in year))

        not_json = _live_class_rules(
            "/orders/5512", False, allow_object_authorization=False
        )
        self.assertFalse(any(rule[0] == "AZ-01" for rule in not_json))

    def test_az02_is_generated_for_admin_paths(self) -> None:
        from research_core.hunting import _live_class_rules

        admin = _live_class_rules("/admin/users", False)
        self.assertTrue(any(rule[0] == "AZ-02" for rule in admin))

        api_admin = _live_class_rules("/api/admin/users", False)
        self.assertTrue(any(rule[0] == "AZ-02" for rule in api_admin))

        versioned_admin = _live_class_rules("/api/v1/admin/users", False)
        self.assertTrue(any(rule[0] == "AZ-02" for rule in versioned_admin))

        other = _live_class_rules("/private/broken", False)
        self.assertFalse(any(rule[0] == "AZ-02" for rule in other))

        document = _live_class_rules("/admin/users", True)
        self.assertFalse(any(rule[0] == "AZ-02" for rule in document))

        nested = _live_class_rules("/user/admin/settings", False)
        self.assertFalse(any(rule[0] == "AZ-02" for rule in nested))

    def test_state_changing_paths_offer_no_live_class(self) -> None:
        from research_core.hunting import _live_class_rules

        for path in (
            "/admin/logout",
            "/account/signout",
            "/settings/delete",
            "/users/1/reset",
            "/billing/checkout",
            "/newsletter/unsubscribe",
            "/settings/close-account",
            "/admin/delete-user",
            "/admin/users/1/disable-mfa",
            "/admin/revoke-token",
            "/admin/users/1/reset-password",
            "/admin/users?action=delete",
            "/admin/users?action=deleteAccount",
            "/admin/delete%2Fuser",
            "/admin/delete%2fuser",
            "/admin/delete%41ccount",
            "/admin/deleteUser",
            "/admin/users/1/disableMfa",
            "/admin/users/1/resetPassword",
        ):
            with self.subTest(path=path):
                self.assertEqual(_live_class_rules(path, False), ())

        safe = _live_class_rules("/admin/users", False)
        self.assertTrue(safe)
        deletion = _live_class_rules("/admin/deletion-report", False)
        self.assertTrue(any(rule[0] == "AZ-02" for rule in deletion))
        query = _live_class_rules("/search?next=/admin", False)
        self.assertFalse(any(rule[0] == "AZ-02" for rule in query))

    def test_auth01_needs_a_nested_auth_path_and_excludes_public_suffixes(self) -> None:
        from research_core.hunting import _live_class_rules

        nested = _live_class_rules("/private/broken", False)
        self.assertTrue(any(rule[0] == "AUTH-01" for rule in nested))

        public = _live_class_rules("/private/open", False)
        self.assertFalse(any(rule[0] == "AUTH-01" for rule in public))

        root = _live_class_rules("/private", False)
        self.assertFalse(any(rule[0] == "AUTH-01" for rule in root))


class SweepOrderingTests(unittest.TestCase):
    """The bounded sweep must offer every class before repeating one."""

    def test_the_default_budget_covers_every_enabled_class(self) -> None:
        import inspect

        from research_core.live_class_attempt import LiveClassAttemptService
        from research_core.orchestrator import MockOrchestrator

        default = inspect.signature(
            MockOrchestrator.run_live_class_sweep
        ).parameters["max_per_feature"].default
        self.assertEqual(
            default,
            len(LiveClassAttemptService.DEFAULT_ENABLED_SUBCLASSES)
            + len(LiveClassAttemptService.DEFAULT_STATE_CHANGING_SUBCLASSES),
        )

    def test_each_class_is_offered_before_any_class_repeats(self) -> None:
        from research_core.orchestrator import _interleave_candidates

        subclasses = [
            "MIS-04",
            "MIS-02",
            "MIS-05",
            "BRW-02",
            "BRW-04",
            "BRW-06",
            "BRW-07",
            "INJ-09",
            "INJ-07",
            "INJ-05",
            "SRF-03",
            "BRW-08",
            "AZ-01",
            "AZ-04",
            "AUTH-01",
            "AZ-02",
        ]
        candidates = [
            (
                index,
                "t",
                {
                    "hypothesis_id": f"{subclass}-{feature}",
                    "feature_id": feature,
                },
                subclass,
            )
            for index, subclass in enumerate(subclasses)
            for feature in ("f1", "f2")
        ]
        ordered = _interleave_candidates(candidates, {})
        first_round = [
            candidate[3] for candidate in ordered[: len(subclasses)]
        ]
        self.assertEqual(set(first_round), set(subclasses))
        self.assertEqual(len(first_round), len(set(first_round)))

    def test_one_feature_offers_every_class_before_repeating(self) -> None:
        from research_core.orchestrator import _interleave_candidates

        subclasses = [
            "MIS-04",
            "MIS-02",
            "MIS-05",
            "BRW-02",
            "BRW-04",
            "BRW-06",
            "BRW-07",
            "INJ-09",
            "INJ-07",
            "INJ-05",
            "SRF-03",
            "BRW-08",
            "AZ-01",
            "AZ-04",
            "AUTH-01",
            "AZ-02",
        ]
        candidates = [
            (
                index,
                "t",
                {
                    "hypothesis_id": f"{subclass}-one",
                    "feature_id": "one",
                },
                subclass,
            )
            for index, subclass in enumerate(subclasses)
        ]
        ordered = _interleave_candidates(candidates, {})
        first_round = [
            candidate[3] for candidate in ordered[: len(subclasses)]
        ]
        self.assertEqual(set(first_round), set(subclasses))
        self.assertEqual(len(first_round), len(set(first_round)))
