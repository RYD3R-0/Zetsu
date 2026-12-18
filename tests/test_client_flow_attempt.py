"""Governed client-side flow attempts (INJ-10): scope, Evidence and verification."""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from research_core.adapters import AdapterResult, McpBrowserAdapter
from research_core.browser_flow_attempt import BrowserClientFlowAttemptService
from research_core.claim_integrity import (
    client_flow_claim_scope,
    map_attempt_evidence,
)
from research_core.class_verifiers import verify
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.mcp_client import McpStdioClient
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from tests.test_mcp_browser import _COMMAND

_POLICY = """# Client flow lab
## In scope
- 127.0.0.1
## Rules
- Only GET requests are permitted
- 6000 requests per minute
"""


class _FakeFlowBrowser:
    def __init__(self, *, sink: str = "innerHTML", origin: str = ""):
        self.sink = sink
        self.origin = origin
        self.calls = 0

    def execute(self, context, *, operation: str, payload: dict | None = None):
        self.calls += 1
        assert operation == "flow_probe"
        data = dict(payload or {})
        marker = parse_qs(urlsplit(str(data["url"])).query)["q"][0]
        page_origin = self.origin or f"{urlsplit(str(data['url'])).scheme}://{urlsplit(str(data['url'])).netloc}"
        flows = []
        if self.sink:
            flows = [
                {
                    "sink": self.sink,
                    "source": "url_query",
                    "transformation": "html-assignment",
                    "context": "DIV",
                    "origin": page_origin,
                    "value": marker if self.sink != "message_received" else "hello",
                    "time_ms": 50,
                }
            ]
        return AdapterResult(
            adapter_id="fake-flow-browser",
            status="BROWSER_FLOW_OBSERVATION",
            data={
                "url": data["url"],
                "baseline_url": data["baseline_url"],
                "payload": {"flows": flows, "url": data["url"], "origin": page_origin},
                "baseline": {"flows": [], "url": data["baseline_url"], "origin": page_origin},
            },
            external_effect=True,
        )


class ClientFlowServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = "http://127.0.0.1:18080"
        engagement = self.store.create_engagement(
            "flow-lab",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Flow lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Flow lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="flow-test",
            role="RESEARCHER",
            rationale="loopback client-flow lab",
        )
        self.evidence = self.system["evidence"]
        self._build_feature("/flow/vuln")

    def _build_feature(self, path: str) -> None:
        feature_evidence_id, _ = self.evidence.save(
            engagement_id=self.engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(
                {
                    "source": "local client-flow lab",
                    "endpoints": [{"path_template": path, "methods": ["GET"]}],
                }
            ).encode(),
            metadata={"source_reference": "live recon observation"},
        )
        asset = self.store.add_asset(
            self.engagement_id,
            origin=self.origin,
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="live recon observation",
        )
        application = self.store.add_application(
            self.engagement_id,
            asset_id=str(asset["asset_id"]),
            name="Client flow lab app",
            technology="HTML",
            evidence_id=feature_evidence_id,
        )
        self.feature = self.store.add_feature(
            self.engagement_id,
            application_id=str(application["application_id"]),
            name="Client flow page",
            description="Client-side page",
            evidence_id=feature_evidence_id,
        )
        self.investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"endpoints": [{"path_template": path, "methods": ["GET"]}]},
        )
        self.scope = client_flow_claim_scope(
            feature_name=str(self.feature["name"]),
            path_template=path,
        )
        self.hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Client-side flow",
            claim="GET page should not move untrusted query input to an executing sink",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[feature_evidence_id],
            rationale="client flow lab",
            claim_scope=self.scope,
        )
        self.plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(self.hypothesis["hypothesis_id"])
        )
        self.attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(self.plan["test_plan_id"]),
            hypothesis_id=str(self.hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="client flow lab",
        )

    def _execute(self, browser, **kwargs):
        return BrowserClientFlowAttemptService(
            self.store, self.evidence, browser
        ).execute(
            self.engagement_id,
            hypothesis_id=str(self.hypothesis["hypothesis_id"]),
            attempt_id=str(self.attempt["test_attempt_id"]),
            **kwargs,
        )

    def test_an_executing_sink_flow_is_confirmed_from_encrypted_evidence(self) -> None:
        outcome = self._execute(_FakeFlowBrowser(sink="innerHTML"), local_lab=True)
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertTrue(outcome["verdict"]["confirms"])
        self.assertEqual(outcome["verdict"]["sink"], "innerHTML")
        self.assertEqual(outcome["verdict"]["source"], "url_query")
        self.assertTrue(outcome["mapping"]["coverage_complete"])
        self.assertEqual(outcome["mapping"]["invalid_count"], 0)
        payload = json.loads(
            self.evidence.read_verified(
                outcome["evidence_ids"][0], accessor="test", purpose="flow-evidence"
            )
        )
        self.assertEqual(payload["variation"], "payload")
        self.assertEqual(payload["response"]["flows"][0]["sink"], "innerHTML")
        self.assertEqual(payload["response"]["flows"][0]["source"], "url_query")
        self.assertEqual(payload["response"]["flows"][0]["transformation"], "html-assignment")
        self.assertEqual(payload["response"]["flows"][0]["origin"], self.origin)

    def test_a_safe_control_with_no_executing_sink_is_not_vulnerable(self) -> None:
        outcome = self._execute(_FakeFlowBrowser(sink=""), local_lab=True)
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)

    def test_a_non_executing_message_sink_is_not_a_finding(self) -> None:
        outcome = self._execute(_FakeFlowBrowser(sink="message_received"), local_lab=True)
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)

    def test_an_origin_mismatch_is_not_attributable(self) -> None:
        outcome = self._execute(
            _FakeFlowBrowser(sink="innerHTML", origin="https://other.example"),
            local_lab=True,
        )
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)

    def test_loopback_requires_explicit_local_lab(self) -> None:
        outcome = self._execute(_FakeFlowBrowser(sink="innerHTML"), local_lab=False)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE", outcome)
        self.assertIn("local_lab", outcome["verdict"]["reason"])

    def test_kill_switch_stops_before_the_browser_runs(self) -> None:
        self.store.set_global_kill_switch(True, reason="test")
        browser = _FakeFlowBrowser(sink="innerHTML")
        outcome = self._execute(browser, local_lab=True)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertEqual(browser.calls, 0)

    def test_marker_tampering_is_refused(self) -> None:
        tampered = json.loads(json.dumps(self.scope))
        tampered["dimensions"]["marker"] = "<script>alert(1)</script>"
        self.hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="Client-side flow tampered",
            claim="tampered",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[str(self.feature["evidence_id"])],
            rationale="tamper check",
            claim_scope=tampered,
        )
        self.plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(self.hypothesis["hypothesis_id"])
        )
        self.attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(self.plan["test_plan_id"]),
            hypothesis_id=str(self.hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="tampered marker",
        )
        outcome = self._execute(_FakeFlowBrowser(sink="innerHTML"), local_lab=True)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("marker", outcome["verdict"]["reason"])

    def test_verifier_requires_marker_and_executing_sink(self) -> None:
        scope = {"dimensions": {"marker": "zetsu-flow-marker"}}
        mapping = {
            "baseline": [
                {
                    "valid": True,
                    "role": "baseline",
                    "_payload": {
                        "request": {"url": "https://a.test/page?q=zetsu-flow-marker", "method": "GET"},
                        "response": {
                            "flows": [
                                {
                                    "sink": "innerHTML",
                                    "value": "zetsu-flow-marker",
                                    "origin": "https://a.test",
                                }
                            ]
                        },
                    },
                }
            ],
            "alternate": [],
            "control": [],
            "mapped": [],
        }
        self.assertEqual(verify("INJ-10", scope, mapping).verdict, "VULNERABLE")
        mapping["baseline"][0]["_payload"]["response"]["flows"][0]["sink"] = "textContent"
        self.assertEqual(verify("INJ-10", scope, mapping).verdict, "NOT_VULNERABLE")
        mapping["baseline"][0]["_payload"]["response"]["flows"] = []
        self.assertEqual(verify("INJ-10", scope, mapping).verdict, "NOT_VULNERABLE")


_VULN_FLOW_PAGE = (
    "<html><body><div id='out'></div><script>"
    "setTimeout(function(){"
    "var q = new URLSearchParams(window.location.search).get('q') || '';"
    "document.getElementById('out').innerHTML = q;"
    "}, 50);"
    "</script></body></html>"
)
_SAFE_FLOW_PAGE = (
    "<html><body><div id='out'></div><script>"
    "setTimeout(function(){"
    "var q = new URLSearchParams(window.location.search).get('q') || '';"
    "document.getElementById('out').textContent = q;"
    "}, 50);"
    "</script></body></html>"
)


class _FlowServerHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        page = _VULN_FLOW_PAGE if self.path.startswith("/flow/vuln") else _SAFE_FLOW_PAGE
        raw = page.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


@unittest.skipIf(
    _COMMAND is None,
    "no MCP browser server is installed on this host (discovery found none)",
)
class RealBrowserClientFlowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingServer(("127.0.0.1", 0), _FlowServerHandler)
        cls.origin = f"http://127.0.0.1:{cls.server.server_address[1]}"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def _run_for_path(self, path: str) -> dict:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "real-flow",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        system = build_mock_system(store, root)
        program = store.create_program(
            engagement_id,
            name="real flow lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(store)
        policy = ingestor.ingest(
            engagement_id=engagement_id,
            program_name="real flow lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="flow-test",
            role="RESEARCHER",
            rationale="loopback real browser flow test",
        )
        evidence = system["evidence"]
        feature_evidence_id, _ = evidence.save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(
                {
                    "source": "local flow lab",
                    "endpoints": [{"path_template": path, "methods": ["GET"]}],
                }
            ).encode(),
            metadata={"source_reference": "live recon observation"},
        )
        asset = store.add_asset(
            engagement_id,
            origin=self.origin,
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="live recon observation",
        )
        application = store.add_application(
            engagement_id,
            asset_id=str(asset["asset_id"]),
            name="real flow app",
            technology="HTML",
            evidence_id=feature_evidence_id,
        )
        feature = store.add_feature(
            engagement_id,
            application_id=str(application["application_id"]),
            name="Real flow page",
            description="Client-side page",
            evidence_id=feature_evidence_id,
        )
        investigation = store.create_feature_investigation(
            engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [{"path_template": path, "methods": ["GET"]}]},
        )
        scope = client_flow_claim_scope(
            feature_name=str(feature["name"]),
            path_template=path,
        )
        hypothesis = store.create_hypothesis(
            engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Client-side flow",
            claim="GET page should not move untrusted query input to an executing sink",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[feature_evidence_id],
            rationale="real browser flow lab",
            claim_scope=scope,
        )
        plan = system["hypothesis"].create_test_plan(
            engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = store.create_test_attempt(
            engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="real browser flow lab",
        )

        def factory():
            return McpStdioClient(
                list(_COMMAND)
                + [
                    "--browser",
                    "chromium",
                    "--headless",
                    "--isolated",
                    "--output-dir",
                    "/tmp/opencode/pwflow",
                ],
                timeout=90,
            )

        adapter = McpBrowserAdapter(
            adapter_id="real-browser-flow",
            client_factory=factory,
            server_name="playwright",
        )
        return BrowserClientFlowAttemptService(store, evidence, adapter).execute(
            engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
            local_lab=True,
            wait_ms=800,
        )

    def test_real_browser_async_innerhtml_flow_is_vulnerable(self) -> None:
        outcome = self._run_for_path("/flow/vuln")
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertTrue(outcome["verdict"]["confirms"])
        self.assertEqual(outcome["verdict"]["sink"], "innerHTML")

    def test_real_browser_textcontent_flow_is_safe(self) -> None:
        outcome = self._run_for_path("/flow/safe")
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)
        self.assertFalse(outcome["verdict"]["confirms"])


if __name__ == "__main__":
    unittest.main()
