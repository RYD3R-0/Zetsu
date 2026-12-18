"""Governed AUTH-05 session lifecycle over the real loopback live stack."""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.program_policy import ProgramPolicyIngestor
from research_core.session_lifecycle import SessionLifecycleRefused, SessionLifecycleService
from research_core.store import Store

_POLICY = """# Session Lab
## In scope
- 127.0.0.1
## Rules
- GET and POST requests are permitted
- 6000 requests per minute
"""


class _SessionHandler(http.server.BaseHTTPRequestHandler):
    mode = "secure"
    requests: list[tuple[str, str, str]] = []
    sessions: set[str] = set()
    lock = threading.Lock()

    def _send(self, status: int, body: dict, headers: list[tuple[str, str]] | None = None):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in headers or []:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def _cookie_value(self, name: str) -> str:
        header = self.headers.get("Cookie", "")
        for part in header.split(";"):
            key, sep, value = part.strip().partition("=")
            if sep and key.strip() == name:
                return value.strip()
        return ""

    def do_GET(self):  # noqa: N802
        with type(self).lock:
            type(self).requests.append(("GET", self.path, self.headers.get("Cookie", "")))
            if self.path == "/pre":
                self._send(
                    200,
                    {"pre": True},
                    [("Set-Cookie", "preauth=planted; Path=/; HttpOnly")],
                )
                return
            if self.path == "/protected":
                token = self._cookie_value("session")
                if token and token in type(self).sessions:
                    self._send(200, {"protected": True, "session": True})
                else:
                    self._send(
                        401,
                        {"protected": False},
                        [("Set-Cookie", "preauth=planted; Path=/; HttpOnly")],
                    )
                return
        self._send(404, {"error": "not found"})

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with type(self).lock:
            type(self).requests.append(("POST", self.path, self.headers.get("Cookie", "")))
            if self.path == "/login":
                try:
                    data = json.loads(body or b"{}")
                except ValueError:
                    data = {}
                if data.get("user") != "alice" or data.get("password") != "secret":
                    self._send(401, {"authenticated": False})
                    return
                if type(self).mode == "fixation":
                    token = "planted"
                else:
                    token = "session-2"
                type(self).sessions.add(token)
                self._send(
                    200,
                    {"authenticated": True},
                    [("Set-Cookie", f"session={token}; Path=/; HttpOnly")],
                )
                return
            if self.path == "/logout":
                token = self._cookie_value("session")
                if type(self).mode != "logout":
                    type(self).sessions.discard(token)
                self._send(200, {"logout": True})
                return
        self._send(404, {"error": "not found"})

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class SessionLifecycleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingServer(("127.0.0.1", 0), _SessionHandler)
        cls.origin = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _SessionHandler.mode = "secure"
        _SessionHandler.requests = []
        _SessionHandler.sessions = set()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "session-lab",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="session lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="session lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="session-test",
            role="RESEARCHER",
            rationale="loopback session lab",
        )
        self.service = SessionLifecycleService(self.store, self.system["evidence"])

    def _drive(self, mode: str) -> dict:
        _SessionHandler.mode = mode
        _SessionHandler.sessions = set()
        _SessionHandler.requests = []
        start = self.service.start(
            self.engagement_id,
            login_url=self.origin + "/login",
            protected_url=self.origin + "/protected",
            logout_url=self.origin + "/logout",
            login_body=b'{"user":"alice","password":"secret"}',
        )
        self.assertEqual(start["status"], "AWAITING_LOGIN_APPROVAL")
        self.assertTrue(start["approval_id"])
        # The pending login sent no POST.
        self.assertFalse(any(method == "POST" for method, _p, _c in _SessionHandler.requests))
        self.store.decide_approval(
            str(start["approval_id"]), approved=True, approver="researcher-1"
        )
        login = self.service.complete_login(
            self.engagement_id, approval_id=str(start["approval_id"])
        )
        self.assertEqual(login["status"], "AWAITING_LOGOUT_APPROVAL", login)
        posts = [item for item in _SessionHandler.requests if item[0] == "POST"]
        self.assertEqual([item[1] for item in posts], ["/login"])
        # The logout pending approval sent no second POST yet.
        self.assertFalse(any(item[1] == "/logout" for item in posts))
        self.store.decide_approval(
            str(login["approval_id"]), approved=True, approver="researcher-1"
        )
        return self.service.complete_logout(
            self.engagement_id, approval_id=str(login["approval_id"])
        )

    def test_rotated_and_revoked_session_is_not_vulnerable(self) -> None:
        result = self._drive("secure")
        self.assertEqual(result["status"], "COMPLETED", result)
        self.assertEqual(result["verdict"]["verdict"], "NOT_VULNERABLE", result)
        self.assertEqual(len(result["evidence_ids"]), 5)
        # No raw cookie value is in any Evidence payload or metadata.
        for evidence_id in result["evidence_ids"]:
            raw = self.system["evidence"].read_verified(
                evidence_id, accessor="test", purpose="secret check"
            ).decode("utf-8")
            self.assertNotIn("planted", raw)
            self.assertNotIn("session-2", raw)
            record = self.store.get_evidence(evidence_id)
            self.assertNotIn("planted", json.dumps(record))
            self.assertNotIn("session-2", json.dumps(record))

    def test_fixation_is_confirmed_when_preauth_token_is_reused(self) -> None:
        result = self._drive("fixation")
        self.assertEqual(result["verdict"]["verdict"], "VULNERABLE", result)
        self.assertIn("rotate", result["verdict"]["reason"])

    def test_unrevoked_logout_is_confirmed(self) -> None:
        result = self._drive("logout")
        self.assertEqual(result["verdict"]["verdict"], "VULNERABLE", result)
        self.assertIn("signed out", result["verdict"]["reason"])

    def test_reusing_an_approval_is_refused_by_the_transport(self) -> None:
        start = self.service.start(
            self.engagement_id,
            login_url=self.origin + "/login",
            protected_url=self.origin + "/protected",
            logout_url=self.origin + "/logout",
            login_body=b'{"user":"alice","password":"secret"}',
        )
        approval_id = str(start["approval_id"])
        self.store.decide_approval(approval_id, approved=True, approver="researcher-1")
        first = self.service.complete_login(self.engagement_id, approval_id=approval_id)
        self.assertEqual(first["status"], "AWAITING_LOGOUT_APPROVAL")
        posts_after_first = [item for item in _SessionHandler.requests if item[0] == "POST"]
        # Re-invoking complete_login refuses because the state is no longer pending.
        with self.assertRaises(SessionLifecycleRefused):
            self.service.complete_login(self.engagement_id, approval_id=approval_id)
        self.assertEqual(
            [item for item in _SessionHandler.requests if item[0] == "POST"],
            posts_after_first,
        )

    def test_non_loopback_url_is_refused(self) -> None:
        with self.assertRaises(SessionLifecycleRefused):
            self.service.start(
                self.engagement_id,
                login_url="https://app.example.test/login",
                protected_url="https://app.example.test/me",
                logout_url="https://app.example.test/logout",
                login_body=b"{}",
            )

    def test_kill_switch_stops_the_flow(self) -> None:
        self.store.set_global_kill_switch(True, reason="test stop")
        with self.assertRaises(SessionLifecycleRefused):
            self.service.start(
                self.engagement_id,
                login_url=self.origin + "/login",
                protected_url=self.origin + "/protected",
                logout_url=self.origin + "/logout",
                login_body=b'{"user":"alice","password":"secret"}',
            )
        self.assertEqual(_SessionHandler.requests, [])


if __name__ == "__main__":
    unittest.main()
