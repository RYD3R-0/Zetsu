"""Governed browser DOM XSS attempts: scope, policy, Evidence and verification."""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import parse_qs, quote, urlsplit

from research_core.adapters import AdapterResult, McpBrowserAdapter
from research_core.browser_dom_attempt import BrowserDomAttemptService
from research_core.claim_integrity import dom_xss_claim_scope, map_attempt_evidence
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.mcp_client import McpStdioClient
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from tests.test_mcp_browser import _COMMAND

_POLICY = """# DOM Lab
## In scope
- 127.0.0.1
## Rules
- Only GET requests are permitted
- 6000 requests per minute
"""


class _FakeBrowser:
    def __init__(self, *, safe: bool = False):
        self.safe = safe
        self.calls = 0

    def execute(self, context, *, operation: str, payload: dict | None = None):
        self.calls += 1
        assert operation == "dom_probe"
        data = dict(payload or {})
        marker = parse_qs(urlsplit(str(data["url"])).query)["q"][0]
        if self.safe:
            snapshot = f"- generic [ref=e1]: {marker}"
            payload_eval = '### Result\n""\n### x'
        else:
            snapshot = "- img [ref=e2]"
            payload_eval = "### Result\n1\n### x"
        return AdapterResult(
            adapter_id="fake-browser",
            status="BROWSER_DOM_OBSERVATION",
            data={
                "url": data["url"],
                "baseline_url": data["baseline_url"],
                "canary": data["canary"],
                "snapshot": snapshot,
                "baseline_snapshot": "- generic [ref=e1]: benign",
                "payload_evaluation": payload_eval,
                "baseline_evaluation": '### Result\n""\n### x',
                "console": "",
            },
            external_effect=True,
        )


class BrowserDomServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = "http://127.0.0.1:18080"
        engagement = self.store.create_engagement(
            "dom-lab",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="DOM lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="DOM lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="dom-test",
            role="RESEARCHER",
            rationale="loopback DOM lab",
        )
        self.evidence = self.system["evidence"]
        self._build_feature("/vuln")

    def _build_feature(self, path: str) -> None:
        feature_evidence_id, _ = self.evidence.save(
            engagement_id=self.engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(
                {
                    "source": "local DOM lab",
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
            name="DOM lab app",
            technology="HTML",
            evidence_id=feature_evidence_id,
        )
        self.feature = self.store.add_feature(
            self.engagement_id,
            application_id=str(application["application_id"]),
            name="DOM page",
            description="Client-side page",
            evidence_id=feature_evidence_id,
        )
        self.investigation = self.store.create_feature_investigation(
            self.engagement_id,
            feature_id=str(self.feature["feature_id"]),
            feature_model={"endpoints": [{"path_template": path, "methods": ["GET"]}]},
        )
        self.scope = dom_xss_claim_scope(
            feature_name=str(self.feature["name"]),
            path_template=path,
        )
        self.hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(self.investigation["investigation_id"]),
            title="DOM XSS",
            claim="GET page should not execute untrusted query input",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[feature_evidence_id],
            rationale="DOM lab",
            claim_scope=self.scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(self.hypothesis["hypothesis_id"])
        )
        self.attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(self.hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="DOM lab",
        )

    def _service(self, adapter: _FakeBrowser) -> BrowserDomAttemptService:
        return BrowserDomAttemptService(self.store, self.evidence, adapter)

    def _run(self, adapter: _FakeBrowser, *, local_lab: bool = True):
        return self._service(adapter).execute(
            self.engagement_id,
            hypothesis_id=str(self.hypothesis["hypothesis_id"]),
            attempt_id=str(self.attempt["test_attempt_id"]),
            local_lab=local_lab,
        )

    def test_a_dom_canary_execution_is_confirmed_from_encrypted_evidence(self) -> None:
        adapter = _FakeBrowser(safe=False)
        outcome = self._run(adapter)
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertTrue(outcome["verdict"]["confirms"])
        self.assertEqual(len(outcome["evidence_ids"]), 2)
        self.assertTrue(outcome["mapping"]["coverage_complete"])
        self.assertEqual(outcome["mapping"]["invalid_count"], 0)
        self.assertEqual(adapter.calls, 1)
        for evidence_id in outcome["evidence_ids"]:
            raw = self.evidence.read_verified(
                evidence_id, accessor="test", purpose="dom evidence check"
            )
            payload = json.loads(raw)
            self.assertEqual(payload["source"], "browser-dom-observation")
            self.assertIn("snapshot", payload["response"])

    def test_a_text_sink_is_not_reported_vulnerable(self) -> None:
        outcome = self._run(_FakeBrowser(safe=True))
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)
        self.assertFalse(outcome["verdict"]["confirms"])

    def test_loopback_requires_explicit_local_lab(self) -> None:
        adapter = _FakeBrowser()
        outcome = self._run(adapter, local_lab=False)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("local_lab", outcome["verdict"]["reason"])
        self.assertEqual(adapter.calls, 0)
        self.assertEqual(outcome["evidence_ids"], [])

    def test_kill_switch_stops_before_the_browser_runs(self) -> None:
        adapter = _FakeBrowser()
        self.store.set_global_kill_switch(True, reason="test stop")
        outcome = self._run(adapter)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("kill switch", outcome["verdict"]["reason"])
        self.assertEqual(adapter.calls, 0)

    def test_marker_tampering_is_refused(self) -> None:
        self.scope["dimensions"]["marker"] = "<img src=x onerror=evil()>"
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE hypotheses SET claim_scope_json = ? WHERE hypothesis_id = ?",
                (
                    json.dumps(self.scope),
                    str(self.hypothesis["hypothesis_id"]),
                ),
            )
        adapter = _FakeBrowser()
        outcome = self._run(adapter)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("canary", outcome["verdict"]["reason"].lower())
        self.assertEqual(adapter.calls, 0)

    def test_evidence_is_bound_to_the_claim_and_attempt(self) -> None:
        outcome = self._run(_FakeBrowser(safe=False))
        mapping = map_attempt_evidence(
            self.store,
            self.evidence,
            engagement_id=self.engagement_id,
            scope=self.scope,
            attempt={
                "test_attempt_id": str(self.attempt["test_attempt_id"]),
                "evidence_ids_json": json.dumps(outcome["evidence_ids"]),
            },
        )
        self.assertTrue(mapping["coverage_complete"])
        self.assertEqual(mapping["invalid_count"], 0)
        # The central verification dispatch reaches the DOM verifier for the claim.
        class_verification = self.system["verification"]._verify_injection_claim(
            scope=self.scope, mapping=mapping
        )
        self.assertIsNotNone(class_verification)
        self.assertTrue(class_verification["confirms"], class_verification)
        self.assertEqual(class_verification["verdict"], "VULNERABLE")
        # Wrong attempt id refuses the browser Evidence.
        wrong = map_attempt_evidence(
            self.store,
            self.evidence,
            engagement_id=self.engagement_id,
            scope=self.scope,
            attempt={
                "test_attempt_id": "other-attempt",
                "evidence_ids_json": json.dumps(outcome["evidence_ids"]),
            },
        )
        self.assertFalse(wrong["coverage_complete"])
        self.assertGreaterEqual(wrong["invalid_count"], 2)


_VULN_PAGE = b"""<html><head><title>Sink</title></head><body>
<div id="out"></div>
<script>
const p = new URLSearchParams(location.search);
document.getElementById("out").innerHTML = p.get("q") || "";
</script></body></html>"""

_SAFE_PAGE = b"""<html><head><title>Safe</title></head><body>
<div id="out"></div>
<script>
const p = new URLSearchParams(location.search);
document.getElementById("out").textContent = p.get("q") || "";
</script></body></html>"""


class _DomServerHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        page = _VULN_PAGE if self.path.startswith("/vuln") else _SAFE_PAGE
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


@unittest.skipIf(
    _COMMAND is None,
    "no MCP browser server is installed on this host (discovery found none)",
)
class RealBrowserDomAttemptTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingServer(("127.0.0.1", 0), _DomServerHandler)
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
            "real-dom",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(
            engagement_id, f"ACTIVATE {engagement_id}"
        )
        system = build_mock_system(store, root)
        program = store.create_program(
            engagement_id,
            name="real DOM lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab"},
        )
        store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(store)
        policy = ingestor.ingest(
            engagement_id=engagement_id,
            program_name="real DOM lab",
            source_reference="local lab",
            text=_POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="dom-test",
            role="RESEARCHER",
            rationale="loopback real browser DOM test",
        )
        evidence = system["evidence"]
        feature_evidence_id, _ = evidence.save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(
                {
                    "source": "local DOM lab",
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
            name="real DOM app",
            technology="HTML",
            evidence_id=feature_evidence_id,
        )
        feature = store.add_feature(
            engagement_id,
            application_id=str(application["application_id"]),
            name="Real DOM page",
            description="Client-side page",
            evidence_id=feature_evidence_id,
        )
        investigation = store.create_feature_investigation(
            engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"endpoints": [{"path_template": path, "methods": ["GET"]}]},
        )
        scope = dom_xss_claim_scope(
            feature_name=str(feature["name"]),
            path_template=path,
        )
        hypothesis = store.create_hypothesis(
            engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="DOM XSS",
            claim="GET page should not execute untrusted query input",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[feature_evidence_id],
            rationale="real browser DOM lab",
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
            notes="real browser DOM lab",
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
                    "/tmp/opencode/pwdom",
                ],
                timeout=90,
            )

        adapter = McpBrowserAdapter(
            adapter_id="real-browser-dom",
            client_factory=factory,
            server_name="playwright",
        )
        return BrowserDomAttemptService(store, evidence, adapter).execute(
            engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
            local_lab=True,
        )

    def test_real_browser_innerhtml_sink_is_vulnerable(self) -> None:
        outcome = self._run_for_path("/vuln")
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertTrue(outcome["verdict"]["confirms"])
        self.assertTrue(outcome["mapping"]["coverage_complete"])
        self.assertEqual(outcome["mapping"]["invalid_count"], 0)

    def test_real_browser_textcontent_sink_is_safe(self) -> None:
        outcome = self._run_for_path("/safe")
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE", outcome)
        self.assertFalse(outcome["verdict"]["confirms"])


if __name__ == "__main__":
    unittest.main()
