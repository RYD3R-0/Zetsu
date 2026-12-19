"""Loopback lab covering the specialized governed class workflows.

These routes are used by the full-class qualification runner to exercise the
classes that do not travel through the generic live-class sweep:

* AUTH-05 governed cookie-session lifecycle (fixation / secure modes)
* INJ-03 browser DOM XSS observation pages
* INJ-10 browser client-flow observation pages
* SRF-02 approval-bound XML external-entity callback endpoint
* BL-01..BL-06 governed scenario steps (workflow, economic, race, TOCTOU,
  replay and state-transition shapes)

The lab is loopback-only, deterministic, and contains no real data or secrets.
It is intentionally separate from `precision_lab.py` and the unfamiliar
qualification applications so the specialized services can be exercised through
their real entry points.
"""
from __future__ import annotations

import http.client
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

from lab.qualification_apps import ThreadedServer

_DOM_VULN_PAGE = (
    "<!doctype html><html><head><title>DOM Vuln</title></head><body>"
    "<div id='out'></div><script>"
    "const q = new URLSearchParams(location.search).get('q') || '';"
    "document.getElementById('out').innerHTML = q;"
    "</script></body></html>"
)
_DOM_SAFE_PAGE = (
    "<!doctype html><html><head><title>DOM Safe</title></head><body>"
    "<div id='out'></div><script>"
    "const q = new URLSearchParams(location.search).get('q') || '';"
    "document.getElementById('out').textContent = q;"
    "</script></body></html>"
)
_FLOW_VULN_PAGE = (
    "<!doctype html><html><head><title>Flow Vuln</title></head><body>"
    "<div id='out'></div><script>setTimeout(function(){"
    "var q = new URLSearchParams(window.location.search).get('q') || '';"
    "document.getElementById('out').innerHTML = q;"
    "}, 50);</script></body></html>"
)
_FLOW_SAFE_PAGE = (
    "<!doctype html><html><head><title>Flow Safe</title></head><body>"
    "<div id='out'></div><script>setTimeout(function(){"
    "var q = new URLSearchParams(window.location.search).get('q') || '';"
    "document.getElementById('out').textContent = q;"
    "}, 50);</script></body></html>"
)

_ENTITY_URL = re.compile(r'SYSTEM "([^"]+)"')


class SpecializedLabHandler(BaseHTTPRequestHandler):
    """Loopback lab for specialized class workflows."""

    protocols = ("HTTP/1.1",)
    lock = threading.Lock()
    requests: list[tuple[str, str]] = []
    session_mode = "fixation"
    sessions: set[str] = set()
    redeemed = False
    slot = 0

    @classmethod
    def reset_state(cls, *, session_mode: str = "fixation") -> None:
        with cls.lock:
            cls.requests = []
            cls.session_mode = session_mode
            cls.sessions = set()
            cls.redeemed = False
            cls.slot = 0

    def log_message(self, *args: object) -> None:
        return

    def _record(self) -> None:
        with type(self).lock:
            type(self).requests.append(
                (self.command, urlsplit(self.path).path or "/")
            )

    def _send(
        self,
        status: int,
        body: str | bytes,
        content_type: str = "text/html; charset=utf-8",
        headers: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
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

    def _json(
        self,
        status: int,
        value: object,
        headers: list[tuple[str, str]] | tuple[tuple[str, str], ...] = (),
    ) -> None:
        self._send(status, json.dumps(value), "application/json", headers)

    def _cookie_value(self, name: str) -> str:
        header = self.headers.get("Cookie", "")
        for part in header.split(";"):
            key, separator, value = part.strip().partition("=")
            if separator and key.strip() == name:
                return value.strip()
        return ""

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        self._record()
        parts = urlsplit(self.path)
        path = parts.path or "/"
        query = parse_qs(parts.query, keep_blank_values=True)
        if path == "/dom/vuln":
            self._send(200, _DOM_VULN_PAGE)
            return
        if path == "/dom/safe":
            self._send(200, _DOM_SAFE_PAGE)
            return
        if path == "/flow/vuln":
            self._send(200, _FLOW_VULN_PAGE)
            return
        if path == "/flow/safe":
            self._send(200, _FLOW_SAFE_PAGE)
            return
        if path == "/browser/account":
            # The browser adapter scrubs cookie values from captured output, so
            # the rendered identity is a distinct display marker rather than the
            # cookie value itself.
            display = {
                "ops-alpha": "alpha-profile",
                "ops-beta": "beta-profile",
            }.get(self._cookie_value("session"), "")
            if not display:
                self._send(
                    401,
                    "<!doctype html><html><head><title>Signed out</title></head>"
                    "<body><h1 id='identity'>signed-out</h1></body></html>",
                )
                return
            self._send(
                200,
                "<!doctype html><html><head><title>Account "
                + display
                + "</title></head><body><h1 id='identity'>"
                + display
                + "-only</h1></body></html>",
            )
            return
        if path == "/session/pre":
            self._send(
                200,
                json.dumps({"pre": True}),
                "application/json",
                [("Set-Cookie", "preauth=planted; Path=/; HttpOnly")],
            )
            return
        if path == "/session/protected":
            token = self._cookie_value("session")
            with type(self).lock:
                valid = bool(token and token in type(self).sessions)
            if valid:
                self._json(200, {"protected": True, "session": True})
            else:
                self._json(
                    401,
                    {"protected": False},
                    [("Set-Cookie", "preauth=planted; Path=/; HttpOnly")],
                )
            return
        if path == "/ops/auth/check":
            self._json(200, {"ok": True, "checked": True})
            return
        if path == "/ops/auth/use":
            self._json(200, {"data": "used-after-revocation"})
            return
        if path == "/ops/auth/use-safe":
            self._json(403, {"error": "revoked"})
            return
        if path == "/ops/checkout/step/1":
            self._json(200, {"ok": True, "step": 1})
            return
        if path == "/ops/checkout/step/2":
            self._json(200, {"ok": True, "step": 2})
            return
        if path == "/":
            self._send(
                200,
                "<!doctype html><html><head><title>Specialized lab</title></head>"
                "<body><h1>Specialized loopback lab</h1></body></html>",
            )
            return
        self._send(404, "not found", "text/plain; charset=utf-8")

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        self._record()
        parts = urlsplit(self.path)
        path = parts.path or "/"
        length = int(self.headers.get("Content-Length", "") or 0)
        body = self.rfile.read(length) if length else b""
        if path == "/session/login":
            try:
                data = json.loads(body or b"{}")
            except ValueError:
                data = {}
            if data.get("user") != "alice" or data.get("password") != "secret":
                self._json(401, {"authenticated": False})
                return
            with type(self).lock:
                token = "planted" if type(self).session_mode == "fixation" else "session-2"
                type(self).sessions.add(token)
            self._send(
                200,
                json.dumps({"authenticated": True}),
                "application/json",
                [("Set-Cookie", f"session={token}; Path=/; HttpOnly")],
            )
            return
        if path == "/session/logout":
            token = self._cookie_value("session")
            with type(self).lock:
                if type(self).session_mode != "logout":
                    type(self).sessions.discard(token)
            self._json(200, {"logout": True})
            return
        if path in {"/xml/import", "/xml/import-safe"}:
            entity = False
            if path == "/xml/import":
                body_text = body.decode("utf-8", errors="replace")
                match = _ENTITY_URL.search(body_text)
                if match:
                    parsed = urlsplit(match.group(1))
                    try:
                        connection = http.client.HTTPConnection(
                            parsed.hostname or "127.0.0.1",
                            parsed.port or 80,
                            timeout=2,
                        )
                        try:
                            connection.request(
                                "GET",
                                parsed.path
                                + (f"?{parsed.query}" if parsed.query else ""),
                            )
                            response = connection.getresponse()
                            response.read()
                            entity = True
                        finally:
                            connection.close()
                    except OSError:
                        entity = False
            self._json(200, {"parsed": True, "entity": entity})
            return
        if path in {"/ops/checkout/step/1", "/ops/checkout/step/2"}:
            self._json(
                200,
                {"ok": True, "step": 1 if path.endswith("/1") else 2},
            )
            return
        if path == "/ops/checkout/price":
            self._json(200, {"order_id": "order-1", "total": -5})
            return
        if path == "/ops/checkout/price-safe":
            self._json(200, {"order_id": "order-1", "total": 25})
            return
        if path == "/ops/race-vuln":
            with type(self).lock:
                time.sleep(0.05)
                type(self).slot += 1
                slot = type(self).slot
            self._json(200, {"redeemed": True, "slot": slot})
            return
        if path == "/ops/race-safe":
            with type(self).lock:
                time.sleep(0.05)
                if type(self).redeemed:
                    self._json(409, {"redeemed": False, "error": "already redeemed"})
                    return
                type(self).redeemed = True
            self._json(200, {"redeemed": True, "slot": 1})
            return
        if path == "/ops/auth/revoke":
            self._json(200, {"revoked": True})
            return
        if path == "/ops/replay":
            self._json(200, {"redeemed": True})
            return
        if path == "/ops/transition/deny":
            self._json(403, {"error": "approval denied"})
            return
        if path in {"/ops/transition/allow", "/ops/transition/allow-b"}:
            self._json(200, {"approved": True})
            return
        self._json(404, {"error": "not found"})


class SpecializedLabApp:
    """Ephemeral loopback server hosting `SpecializedLabHandler`."""

    def __init__(self, *, handler: type[BaseHTTPRequestHandler] = SpecializedLabHandler):
        self.server = ThreadedServer(("127.0.0.1", 0), handler)
        self.port = int(self.server.server_address[1])
        self.origin = f"http://127.0.0.1:{self.port}"
        self.handler = handler
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def start_specialized_lab() -> SpecializedLabApp:
    return SpecializedLabApp()


__all__ = [
    "SpecializedLabApp",
    "SpecializedLabHandler",
    "start_specialized_lab",
]
