"""Technology fingerprinting, JS bundle analysis and native recon tools."""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

import research_core.live_transport as live_transport_module
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.evidence_crypto import EncryptedEvidenceStore, EvidenceKeyManager
from research_core.execution import ExecutionEngine
from research_core.factory import build_mock_system
from research_core.js_analysis import analyze_js_bundle
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_local_live_stack
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from research_core.technology import fingerprint_response, summarize_fingerprints
from research_core.tool_catalog import ToolCall

_PORT = {"value": 0}
_BUNDLE_JS = (
    'const a="/api/v2/widgets";'
    'const gql = `query UserList { users { id } } mutation UpdateUser { update }`;'
    'const ws = "wss://user:pass@example.test/ws/notifications?token=secret";'
    '//# sourceMappingURL=app.js.map\n'
    'const sample = "AKIAIOSFODNN7EXAMPLE";'
)


class _IntelligenceHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        pages = {
            "/": (
                200,
                "<html><head><title>Intel Portal</title>"
                "<meta name='generator' content='Django 5.1'>"
                "<script src='/static/app.js'></script></head>"
                "<body>portal</body></html>",
                {
                    "Server": "nginx/1.27.1",
                    "Set-Cookie": "PHPSESSID=do-not-store; Path=/",
                    "X-Powered-By": "PHP/8.3",
                },
            ),
            "/static/app.js": (200, _BUNDLE_JS, {}),
            "/api/v2/widgets": (200, '{"widgets": []}', {}),
        }
        status, body, extras = pages.get(self.path, (404, "not found", {}))
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        for name, value in extras.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


class FingerprintUnitTests(unittest.TestCase):
    def test_headers_cookies_and_body_are_fingerprinted_without_values(self) -> None:
        response = {
            "headers": {
                "Server": "nginx/1.27.1",
                "Set-Cookie": "PHPSESSID=do-not-return; Path=/",
                "X-Powered-By": "PHP/8.3",
            },
            "body": (
                "<html><meta name='generator' content='Django 5.1'>"
                "<script src='/_next/static/app.js'></script></html>"
            ),
        }
        found = fingerprint_response(response)
        names = {item.name for item in found}
        self.assertTrue({"nginx", "PHP", "Django", "Next.js"} <= names, found)
        text = summarize_fingerprints(response)
        self.assertIn("nginx", text)
        self.assertIn("Django", text)
        self.assertNotIn("do-not-return", text)
        for item in found:
            self.assertNotIn("do-not-return", json.dumps(item.to_dict()))
            self.assertNotIn("PHPSESSID", item.to_dict().get("evidence", ""))
            self.assertFalse(item.evidence.startswith("cookie:value"))

    def test_a_clean_response_has_no_fabricated_fingerprint(self) -> None:
        self.assertEqual(
            fingerprint_response(
                {"headers": {"Server": "custom"}, "body": "<html>hello</html>"}
            ),
            [],
        )


class JsAnalysisUnitTests(unittest.TestCase):
    def test_bundle_facts_are_bounded_and_secret_values_are_not_returned(self) -> None:
        analysis = analyze_js_bundle(
            _BUNDLE_JS, base_url="https://app.example.test/static/app.js"
        )
        self.assertIn("/api/v2/widgets", analysis.api_paths)
        self.assertIn(
            {"type": "query", "name": "UserList"},
            list(analysis.graphql_operations),
        )
        self.assertIn(
            {"type": "mutation", "name": "UpdateUser"},
            list(analysis.graphql_operations),
        )
        self.assertTrue(
            any("ws/notifications" in path for path in analysis.websocket_paths),
            analysis.websocket_paths,
        )
        self.assertNotIn("user:pass", " ".join(analysis.websocket_paths))
        self.assertNotIn("token=secret", " ".join(analysis.websocket_paths))
        self.assertIn("/static/app.js.map", analysis.source_map_paths)
        self.assertEqual(analysis.secret_indicator_counts.get("aws_access_key"), 1)
        blob = json.dumps(analysis.as_dict())
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", blob)
        self.assertNotIn("do-not-store", blob)


class ReconIntelligenceIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(
            ("127.0.0.1", 0), _IntelligenceHandler
        )
        _PORT["value"] = cls.server.server_address[1]
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = f"http://127.0.0.1:{_PORT['value']}"
        engagement = self.store.create_engagement(
            "intel-lab",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
        live_transport_module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(
            lambda: setattr(
                live_transport_module,
                "LIVE_TRANSPORT_ENABLED",
                self.previous_flag,
            )
        )
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Intel Lab",
            source_reference="local fixture",
            text="# Intel\n## In scope\n- 127.0.0.1\n## Rules\n- Only GET and HEAD requests are permitted\n- 600 requests per minute\n",
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="intel-test",
            role="RESEARCHER",
            rationale="local integration",
        )
        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        self.evidence = EncryptedEvidenceStore(
            self.root / "evidence",
            self.store,
            EvidenceKeyManager(self.root / "keys"),
        )
        self.engine = ExecutionEngine(
            self.store,
            self.evidence,
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
        )
        self.recon = LiveReconEngine(self.store, self.evidence, self.engine)

    def test_live_recon_creates_fingerprints_and_bundle_leads_without_secret_values(self) -> None:
        result = self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        self.assertGreaterEqual(result.applications, 1)
        applications = self.store.list_applications(self.engagement_id)
        technology = str(applications[0]["technology"])
        self.assertIn("Django", technology)
        self.assertIn("nginx", technology)
        self.assertIn("PHP", technology)
        leads = self.store.list_leads(self.engagement_id)
        titles = {str(item["title"]) for item in leads}
        self.assertTrue(
            any(
                title.startswith("GraphQL operation declared in bundle: query UserList")
                for title in titles
            ),
            titles,
        )
        self.assertTrue(
            any("WebSocket endpoint declared in bundle:" in title for title in titles),
            titles,
        )
        self.assertTrue(
            any("Source map declared in bundle:" in title for title in titles),
            titles,
        )
        self.assertTrue(
            any(
                "Potential secret indicator in bundle: aws_access_key" in title
                for title in titles
            ),
            titles,
        )
        evidence = self.store.list_evidence(self.engagement_id)
        bundle_ids = [
            str(item["evidence_id"])
            for item in evidence
            if str(item["evidence_type"]) == "LIVE_RECON_BUNDLE_SUMMARY"
        ]
        self.assertTrue(bundle_ids)
        raw = self.evidence.read_verified(
            bundle_ids[0], accessor="test", purpose="bundle-summary"
        )
        self.assertNotIn(b"AKIAIOSFODNN7EXAMPLE", raw)
        summary = json.loads(raw)
        self.assertTrue(summary["graphql_operations"])
        self.assertTrue(summary["websocket_paths"])
        self.assertEqual(summary["secret_indicator_counts"]["aws_access_key"], 1)

    def test_new_native_tools_are_callable_with_grants_and_audited(self) -> None:
        self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
        system = build_mock_system(self.store, self.root)
        feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "Application entry point"
        )
        bundle_evidence = next(
            str(item["evidence_id"])
            for item in self.store.list_evidence(self.engagement_id)
            if str(item["evidence_type"]) == "LIVE_RECON_BUNDLE_SUMMARY"
        )
        token = system["identity_authority"].issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )
        for tool_name, arguments in (
            ("technology_lookup", {"feature_id": str(feature["feature_id"])}),
            ("bundle_surface_lookup", {"evidence_id": bundle_evidence}),
        ):
            with self.subTest(tool=tool_name):
                grant = system["tool_catalog"].issue_grant(
                    identity_token=token,
                    engagement_id=self.engagement_id,
                    tool_name=tool_name,
                    arguments=arguments,
                )
                result = system["tool_catalog"].call(
                    ToolCall(
                        engagement_id=self.engagement_id,
                        tool_name=tool_name,
                        purpose="recon intelligence lookup",
                        authorization_reference="recon-intelligence-test",
                        grant_id=grant,
                        identity_token=token,
                        arguments=arguments,
                    )
                )
                self.assertEqual(result.status, "COMPLETED")
                if tool_name == "technology_lookup":
                    self.assertTrue(result.data["fingerprints"])
                    self.assertTrue(
                        any(
                            item["name"] == "nginx"
                            for item in result.data["fingerprints"]
                        )
                    )
                else:
                    self.assertTrue(result.data["graphql_operations"])
                    self.assertEqual(
                        result.data["secret_indicator_counts"]["aws_access_key"],
                        1,
                    )
        events = [
            item
            for item in self.store.list_events(self.engagement_id)
            if item.get("event_type") == "TOOL_CALL_COMPLETED"
        ]
        self.assertGreaterEqual(len(events), 2)


    def test_live_browser_capture_ingests_same_origin_traffic_into_templates(self) -> None:
        from research_core.adapters import AdapterResult

        class _FakeBrowser:
            def execute(self, context, *, operation, payload=None):
                return AdapterResult(
                    adapter_id="fake-browser",
                    status="BROWSER_CAPTURED",
                    data={
                        "url": self_origin + "/app",
                        "snapshot": "app snapshot",
                        "text": "app text",
                        "traffic": [
                            {
                                "method": "GET",
                                "url": "/api/v1/items/42?token=query-secret",
                                "status": 200,
                                "request_headers": "Authorization: Bearer bearer-secret",
                                "response_headers": "Set-Cookie: sid=cookie-secret",
                                "response_body": "body-secret",
                            },
                            {
                                "method": "GET",
                                "url": "https://other.example/analytics?token=x",
                                "status": 200,
                                "request_headers": "",
                                "response_headers": "",
                                "response_body": "external-body-secret",
                            },
                        ],
                    },
                    external_effect=True,
                )

        self_origin = self.origin
        evidence_id = self.recon._browser_observe(
            self.engagement_id,
            run_id="run-intel",
            url=self.origin + "/app",
            adapter=_FakeBrowser(),
            traffic_limit=5,
            crawl_pages=1,
        )
        self.assertIsNotNone(evidence_id)
        sessions = self.store.list_browser_sessions(self.engagement_id)
        self.assertEqual(len(sessions), 1)
        events = self.store.list_browser_traffic(str(sessions[0]["session_id"]))
        self.assertEqual(len(events), 1)
        stored = json.dumps(events[0])
        self.assertIn("/api/v1/items/42", stored)
        for secret in (
            "query-secret",
            "bearer-secret",
            "cookie-secret",
            "body-secret",
            "external-body-secret",
        ):
            self.assertNotIn(secret, stored)
        self.assertNotIn("other.example", stored)
        templates = self.store.list_endpoint_templates(self.engagement_id)
        self.assertTrue(
            any(
                str(item.get("template")) == "/api/v1/items/{id}?token={value}"
                for item in templates
            ),
            templates,
        )


if __name__ == "__main__":
    unittest.main()
