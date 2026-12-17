"""The redesigned dark console: shell, search, live operations and API.

These tests exercise the real loopback console over HTTP. The live-request tests
also run a real loopback target so the dashboard proves it reaches the same
policy/permit/approval/Evidence path as the CLI rather than faking a result.
"""
from __future__ import annotations

import contextlib
import http.client
import http.server
import io
import json
import re
import socketserver
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from research_core.web_ui import WebControlCenter


class _TargetHandler(http.server.BaseHTTPRequestHandler):
    requests: list[tuple[str, str, bytes]] = []
    lock = threading.Lock()

    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with self.lock:
            type(self).requests.append((self.command, self.path, body))
        raw = json.dumps({"ok": True, "method": self.command}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class DashboardRedesignTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _TargetHandler.requests.clear()
        cls.target = _ThreadingServer(("127.0.0.1", 0), _TargetHandler)
        cls.target_port = cls.target.server_address[1]
        cls.target_origin = f"http://127.0.0.1:{cls.target_port}"
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.target.shutdown()
        cls.target.server_close()

    def setUp(self) -> None:
        _TargetHandler.requests.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "redesign",
            [
                ScopeRule.from_origin(
                    self.target_origin, source_reference="local dashboard fixture"
                )
            ],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Dashboard Program",
            platform="local",
            source_reference="dashboard fixture",
            roe={"mode": "live-lab", "allowed_origin": self.target_origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Dashboard Program",
            source_reference="dashboard fixture",
            text=(
                "# Dashboard Program\n## In scope\n- 127.0.0.1\n"
                "## Rules\n- GET, POST requests are permitted\n"
                "- 600 requests per minute\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="local dashboard test",
        )
        token = self.system["identity_authority"].issue(
            principal_id="researcher-1", role="APPROVER", engagement_id=None
        )
        self.token = token
        session = self.system["researcher_sessions"].start(
            self.engagement_id, token=token
        )
        self.session_id = session["session_id"]
        self.center = WebControlCenter(self.system, self.store)
        self.server = self.center.create_server(port=0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        self.cookie = self._login()

    def _login(self) -> str:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "POST",
                "/login",
                body=urllib.parse.urlencode(
                    {"session_id": self.session_id, "token": self.token}
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            response.read()
            raw = dict(response.getheaders()).get("Set-Cookie") or ""
            return raw.split(";", 1)[0]
        finally:
            connection.close()

    def _request(
        self, method: str, path: str, form: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], str]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            headers = {"Cookie": self.cookie}
            body = None
            if form is not None:
                body = urllib.parse.urlencode(form)
                headers["Content-Type"] = "application/x-www-form-urlencoded"
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read().decode("utf-8", "replace")
            return response.status, dict(response.getheaders()), payload
        finally:
            connection.close()

    def _get(self, path: str) -> tuple[int, str]:
        status, _headers, body = self._request("GET", path)
        return status, body

    def _csrf(self) -> str:
        status, body = self._get("/live")
        self.assertEqual(status, 200)
        return re.search(r'name="csrf" value="([^"]+)"', body).group(1)

    def test_shell_is_dark_sidebar_driven_and_has_global_search(self) -> None:
        status, body = self._get("/overview")
        self.assertEqual(status, 200)
        self.assertIn("--bg:#030507", body)
        self.assertIn('class="shell"', body)
        self.assertIn('class="sidebar"', body)
        self.assertIn('class="app-header"', body)
        self.assertIn('class="tabs"', body)
        self.assertIn("Command", body)
        self.assertIn("Research", body)
        self.assertIn('action="/search"', body)
        self.assertIn('href="/live"', body)
        self.assertIn("POLICY-GATED LIVE", body)
        self.assertIn("Live operations", body)
        self.assertIn("@media (max-width:980px)", body)

    def test_search_page_finds_persisted_records_and_escapes_query(self) -> None:
        finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="AZ-02 admin function exposure",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="A lower role reached an admin function.",
        )
        status, body = self._get("/search?q=admin")
        self.assertEqual(status, 200)
        self.assertIn("<h1>Search</h1>", body)
        self.assertIn("AZ-02 admin function exposure", body)
        self.assertIn(
            f"/finding?finding_id={finding['finding_id']}", body
        )
        status, body = self._get("/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        self.assertEqual(status, 200)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
        status, body = self._get("/search")
        self.assertIn("Enter a query", body)

    def test_live_page_and_api_report_the_enabled_gate(self) -> None:
        status, body = self._get("/live")
        self.assertEqual(status, 200)
        self.assertIn("<h1>Live operations</h1>", body)
        self.assertIn("State-changing methods", body)
        self.assertIn("DELETE, PATCH, POST, PUT", body)
        self.assertIn('value="live-request"', body)
        self.assertIn("Reviewed", body)
        self.assertIn("Local loopback lab mode", body)
        status, headers, payload = self._request("GET", "/api/live")
        self.assertEqual(status, 200)
        data = json.loads(payload)
        self.assertTrue(data["live_transport_enabled"])
        self.assertEqual(data["read_only_methods"], ["GET", "HEAD"])
        self.assertEqual(
            data["state_changing_methods"],
            ["DELETE", "PATCH", "POST", "PUT"],
        )
        self.assertTrue(data["program_policy_active"])
        self.assertEqual(data["program_policy_name"], "Dashboard Program")
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            connection.request("GET", "/api/live")
            response = connection.getresponse()
            response.read()
            self.assertEqual(response.status, 401)
        finally:
            connection.close()

    def test_live_request_form_runs_read_only_get(self) -> None:
        csrf = self._csrf()
        status, headers, _body = self._request(
            "POST",
            "/action",
            {
                "csrf": csrf,
                "action": "live-request",
                "method": "GET",
                "url": self.target_origin + "/dashboard-get",
                "purpose": "dashboard live GET",
                "local_lab": "yes",
            },
        )
        self.assertEqual(status, 303)
        self.assertIn("/live?notice=", headers.get("Location", ""))
        self.assertEqual(len(_TargetHandler.requests), 1)
        self.assertEqual(_TargetHandler.requests[0][:2], ("GET", "/dashboard-get"))
        status, _headers, api_payload = self._request("GET", "/api/live")
        data = json.loads(api_payload)
        self.assertTrue(data["recent_operations"])
        self.assertEqual(data["recent_operations"][0]["method"], "GET")
        self.assertEqual(data["recent_operations"][0]["execution_status"], "COMPLETED")

    def test_live_request_form_creates_and_consumes_state_change_approval(self) -> None:
        csrf = self._csrf()
        form = {
            "csrf": csrf,
            "action": "live-request",
            "method": "POST",
            "url": self.target_origin + "/dashboard-post",
            "purpose": "create dashboard test item",
            "headers": "Content-Type: application/json",
            "body": '{"source":"dashboard"}',
            "rollback_plan": "delete the dashboard-created item",
            "local_lab": "yes",
        }
        status, headers, _body = self._request("POST", "/action", form)
        self.assertEqual(status, 303)
        location = headers.get("Location", "")
        self.assertIn("approval_id=", location)
        approval_id = urllib.parse.parse_qs(
            urllib.parse.urlsplit(location).query
        )["approval_id"][0]
        self.assertEqual(_TargetHandler.requests, [])
        status, body = self._get("/live")
        self.assertIn(approval_id[:10], body)
        self.assertIn("Pending approvals", body)

        status, headers, _body = self._request(
            "POST",
            "/action",
            {
                "csrf": csrf,
                "action": "approve",
                "approval_id": approval_id,
                "return_to": "/live",
            },
        )
        self.assertEqual(status, 303)
        self.assertIn("/live?notice=Decision+recorded", headers.get("Location", ""))
        self.assertEqual(self.store.get_approval(approval_id)["state"], "APPROVED")

        approved_form = {**form, "approval_id": approval_id}
        status, headers, _body = self._request("POST", "/action", approved_form)
        self.assertEqual(status, 303)
        self.assertIn("/live?notice=", headers.get("Location", ""))
        self.assertEqual(len(_TargetHandler.requests), 1)
        self.assertEqual(
            _TargetHandler.requests[0][:3],
            ("POST", "/dashboard-post", b'{"source":"dashboard"}'),
        )
        self.assertEqual(self.store.get_approval(approval_id)["state"], "CONSUMED")
        status, _headers, api_payload = self._request("GET", "/api/live")
        data = json.loads(api_payload)
        self.assertEqual(data["recent_operations"][0]["execution_status"], "COMPLETED")
        self.assertTrue(data["recent_operations"][0]["evidence_id"])

        replay_status, replay_headers, _body = self._request(
            "POST", "/action", approved_form
        )
        self.assertEqual(replay_status, 303)
        self.assertIn("/live?error=", replay_headers.get("Location", ""))
        self.assertEqual(len(_TargetHandler.requests), 1)

    def test_live_request_form_reports_refusal_as_banner(self) -> None:
        csrf = self._csrf()
        status, headers, _body = self._request(
            "POST",
            "/action",
            {
                "csrf": csrf,
                "action": "live-request",
                "method": "POST",
                "url": self.target_origin + "/blocked",
                "purpose": "create item without recovery plan",
                "body": "{}",
                "local_lab": "yes",
            },
        )
        self.assertEqual(status, 303)
        self.assertIn("/live?error=", headers.get("Location", ""))
        self.assertEqual(_TargetHandler.requests, [])


class ToolCatalogExpansionTests(unittest.TestCase):
    def test_finding_lookup_and_research_search_are_local_read_only_tools(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "tools-expanded",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", source_reference="tools"
                    )
                ],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            system = build_mock_system(store, root)
            token = system["identity_authority"].issue(
                principal_id="researcher-1",
                role="RESEARCHER",
                engagement_id=engagement.engagement_id,
            )
            finding = store.create_finding(
                engagement.engagement_id,
                hypothesis_id=None,
                test_attempt_id=None,
                title="INJ-04 boolean SQLi",
                vulnerability_class="INJECTION",
                impact="A boolean predicate changes the result set.",
            )
            catalog = system["tool_catalog"]
            for tool_name, arguments, expected in (
                (
                    "finding_lookup",
                    {"finding_id": finding["finding_id"]},
                    finding["finding_id"],
                ),
                ("research_search", {"query": "boolean SQLi"}, "INJ-04 boolean SQLi"),
            ):
                grant = catalog.issue_grant(
                    identity_token=token,
                    engagement_id=engagement.engagement_id,
                    tool_name=tool_name,
                    arguments=arguments,
                )
                from research_core.tool_catalog import ToolCall

                result = catalog.call(
                    ToolCall(
                        engagement_id=engagement.engagement_id,
                        tool_name=tool_name,
                        purpose="expanded tool test",
                        authorization_reference="local-test",
                        grant_id=grant,
                        identity_token=token,
                        arguments=arguments,
                    )
                )
                self.assertEqual(result.status, "COMPLETED")
                self.assertFalse(result.external_effect)
                if tool_name == "finding_lookup":
                    self.assertEqual(result.data["finding_id"], expected)
                else:
                    self.assertEqual(result.data["results"][0]["title"], expected)


if __name__ == "__main__":
    unittest.main()
