"""Approval-bound OAST-assisted XXE request-body workflow tests."""
from __future__ import annotations

import http.client
import http.server
import json
import re
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlsplit

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.oast import OastService
from research_core.oast_body_probe import XxeOastBodyService, XxeProbeRefused
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_POLICY = """# XXE Lab
## In scope
- 127.0.0.1
## Rules
- GET and POST requests are permitted
- 6000 requests per minute
"""


class _XxeHandler(http.server.BaseHTTPRequestHandler):
    lock = threading.Lock()
    requests: list[tuple[str, str, bytes]] = []

    def _send(self, status: int, body: dict):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with type(self).lock:
            type(self).requests.append(("POST", self.path, body))
        if self.path == "/xxe/vuln":
            match = re.search(rb'SYSTEM "([^"]+)"', body)
            if match:
                parsed = urlsplit(match.group(1).decode())
                connection = http.client.HTTPConnection(
                    parsed.hostname, parsed.port or 80, timeout=2
                )
                try:
                    connection.request(
                        "GET",
                        parsed.path + (f"?{parsed.query}" if parsed.query else ""),
                    )
                    response = connection.getresponse()
                    response.read()
                finally:
                    connection.close()
                self._send(200, {"parsed": True, "entity": True})
                return
        self._send(200, {"parsed": True, "entity": False})

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class XxeOastBodyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.target = _ThreadingServer(("127.0.0.1", 0), _XxeHandler)
        cls.origin = f"http://127.0.0.1:{cls.target.server_address[1]}"
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.target.shutdown()
        cls.target.server_close()

    def setUp(self) -> None:
        _XxeHandler.requests = []
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "xxe-lab",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="xxe lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="xxe lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="xxe-test",
            role="RESEARCHER",
            rationale="loopback XXE OAST lab",
        )
        self.oast = OastService(self.store, evidence_store=self.system["evidence"])
        self.oast_server = self.oast.create_server(host="127.0.0.1", port=0)
        threading.Thread(target=self.oast_server.serve_forever, daemon=True).start()
        self.addCleanup(self.oast_server.server_close)
        self.addCleanup(self.oast_server.shutdown)
        port = int(self.oast_server.server_address[1])
        self.oast.base_url = f"http://127.0.0.1:{port}"
        self.service = XxeOastBodyService(
            self.store,
            self.system["evidence"],
            self.oast,
            oast_callback_timeout=0.4,
        )

    def _run(self, path: str) -> dict:
        prepared = self.service.prepare(
            self.engagement_id,
            url=self.origin + path,
            rollback_plan="no server-side state change expected from XML parse",
        )
        self.assertEqual(prepared["status"], "AWAITING_APPROVAL")
        self.assertEqual(_XxeHandler.requests, [])
        self.store.decide_approval(
            str(prepared["approval_id"]), approved=True, approver="researcher-1"
        )
        return self.service.execute(
            self.engagement_id,
            prepared_id=str(prepared["prepared_id"]),
            approval_id=str(prepared["approval_id"]),
        )

    def test_approved_xxe_post_with_correlated_callback_is_vulnerable(self) -> None:
        result = self._run("/xxe/vuln")
        self.assertEqual(result["status"], "COMPLETED", result)
        self.assertEqual(result["verdict"]["verdict"], "VULNERABLE", result)
        self.assertTrue(result["callback_id"])
        self.assertEqual(len(_XxeHandler.requests), 1)
        self.assertEqual(_XxeHandler.requests[0][0], "POST")
        self.assertEqual(len(result["evidence_ids"]), 2)
        types = {
            self.store.get_evidence(evidence_id)["evidence_type"]
            for evidence_id in result["evidence_ids"]
        }
        self.assertEqual(types, {"RUNTIME_EXCHANGE", "OAST_CALLBACK"})
        execution = json.loads(
            self.system["evidence"].read_verified(
                result["evidence_ids"][0], accessor="test", purpose="xxe check"
            )
        )
        self.assertTrue(execution["request"]["request_body_declares_xml_entity"])
        self.assertEqual(execution["request"]["body"], "")
        self.assertNotIn("<!ENTITY", json.dumps(execution))

    def test_safe_xml_endpoint_without_callback_is_not_vulnerable(self) -> None:
        result = self._run("/xxe/safe")
        self.assertEqual(result["status"], "COMPLETED", result)
        self.assertEqual(result["verdict"]["verdict"], "NOT_VULNERABLE", result)
        self.assertEqual(result["callback_id"], "")
        self.assertEqual(len(result["evidence_ids"]), 1)

    def test_prepare_sends_nothing_and_replay_does_not_resend(self) -> None:
        prepared = self.service.prepare(
            self.engagement_id,
            url=self.origin + "/xxe/safe",
            rollback_plan="no server-side state change expected from XML parse",
        )
        self.assertEqual(_XxeHandler.requests, [])
        self.store.decide_approval(
            str(prepared["approval_id"]), approved=True, approver="researcher-1"
        )
        first = self.service.execute(
            self.engagement_id,
            prepared_id=str(prepared["prepared_id"]),
            approval_id=str(prepared["approval_id"]),
        )
        self.assertEqual(first["status"], "COMPLETED")
        count = len(_XxeHandler.requests)
        with self.assertRaises(XxeProbeRefused):
            self.service.execute(
                self.engagement_id,
                prepared_id=str(prepared["prepared_id"]),
                approval_id=str(prepared["approval_id"]),
            )
        self.assertEqual(len(_XxeHandler.requests), count)

    def test_missing_approval_is_refused_without_sending(self) -> None:
        prepared = self.service.prepare(
            self.engagement_id,
            url=self.origin + "/xxe/vuln",
            rollback_plan="no server-side state change expected from XML parse",
        )
        with self.assertRaises(XxeProbeRefused):
            self.service.execute(
                self.engagement_id,
                prepared_id=str(prepared["prepared_id"]),
                approval_id="",
            )
        self.assertEqual(_XxeHandler.requests, [])

    def test_non_loopback_destination_is_refused(self) -> None:
        with self.assertRaises(XxeProbeRefused):
            self.service.prepare(
                self.engagement_id,
                url="https://app.example.test/xml",
                rollback_plan="no state change",
            )


if __name__ == "__main__":
    unittest.main()
