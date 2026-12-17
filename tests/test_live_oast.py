"""End-to-end live OAST attribution for the read-only SSRF class.

The target, callback receiver and policy stack are all loopback-only. These
tests prove the production path: probe planning -> governed callback token ->
target-side fetch -> controlled receiver -> encrypted OAST_CALLBACK Evidence ->
token/request correlation -> class verifier -> finding verdict.
"""
from __future__ import annotations

import http.client
import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import research_core.live_transport as live_transport_module
from research_core.claim_integrity import (
    live_class_claim_scope,
    map_attempt_evidence,
)
from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.live_class_attempt import LiveClassAttemptService
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_live_class_engine, build_local_live_stack
from research_core.oast import OastError, OastService
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store


class _SsrfLabHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        return

    def _send(self, status: int, body: str, content_type: str = "text/html") -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        parts = urlsplit(self.path)
        path = parts.path or "/"
        if path == "/":
            self._send(
                200,
                "<html><body><a href='/ssrf/seed'>seed</a>"
                "<a href='/ssrf/safe'>safe</a></body></html>",
            )
            return
        if path == "/ssrf/seed":
            target = parse_qs(parts.query).get("url", [""])[0]
            if not target:
                self._send(
                    200,
                    json.dumps({"seed": True, "fetched": False}),
                    "application/json",
                )
                return
            parsed = urlsplit(target)
            if (
                parsed.scheme == "http"
                and parsed.hostname in {"127.0.0.1", "localhost"}
                and parsed.path.startswith("/oast/")
            ):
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
                self._send(
                    200,
                    json.dumps({"fetched": True}),
                    "application/json",
                )
            else:
                self._send(400, "callback target refused", "text/plain")
            return
        if path == "/ssrf/safe":
            self._send(
                200, json.dumps({"fetched": False}), "application/json"
            )
            return
        self._send(404, "not found", "text/plain")


class _ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class OastLiveSsrfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.target = _ThreadingServer(("127.0.0.1", 0), _SsrfLabHandler)
        cls.target_port = cls.target.server_address[1]
        cls.origin = f"http://127.0.0.1:{cls.target_port}"
        threading.Thread(target=cls.target.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.target.shutdown()
        cls.target.server_close()

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "oast-live",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Local OAST lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab", "allowed_origin": self.origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local OAST lab",
            source_reference="local lab",
            text=(
                "# Local\n## In scope\n- 127.0.0.1\n"
                "## Rules\n- Only GET and HEAD requests are permitted\n"
                "- 6000 requests per minute\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="oast-test",
            role="RESEARCHER",
            rationale="loopback OAST lab only",
        )
        self.previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
        live_transport_module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore_flag)
        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        self.engine = build_live_class_engine(
            self.store,
            stack=self.stack,
            evidence_store=self.system["evidence"],
        )
        self.recon = LiveReconEngine(
            self.store, self.system["evidence"], self.engine
        )
        self._recon_ready = False

    def _restore_flag(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag

    def _feature_for_path(self, path: str) -> dict:
        if not self._recon_ready:
            self.recon.run(self.engagement_id, depth=ReconDepth.STANDARD)
            self._recon_ready = True
        for feature in self.store.list_features(self.engagement_id):
            raw = self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="oast-test",
                purpose="feature lookup",
            )
            payload = json.loads(raw)
            for endpoint in payload.get("endpoints", []):
                if (
                    isinstance(endpoint, dict)
                    and endpoint.get("path_template") == path
                ):
                    return feature
        self.fail(f"no feature recorded for {path}")

    def _hypothesis_for(self, path: str) -> tuple[dict, dict]:
        feature = self._feature_for_path(path)
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = live_class_claim_scope(
            feature_name=str(feature["name"]),
            path_template=path,
            method="GET",
            subclass_id="SRF-01",
            vulnerability_class="SSRF",
            source="generated-live-ssrf",
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Live SSRF OAST probe",
            claim=f"GET {path} should not fetch an attacker callback.",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="live OAST conformance",
            claim_scope=scope,
        )
        plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(hypothesis["hypothesis_id"])
        )
        attempt = self.store.create_test_attempt(
            self.engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            account_context="account-a",
            notes="live OAST conformance",
        )
        return hypothesis, attempt

    def _oast_receiver(self) -> tuple[OastService, int]:
        service = OastService(
            self.store, evidence_store=self.system["evidence"]
        )
        server = service.create_server(host="127.0.0.1", port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        port = int(server.server_address[1])
        service.base_url = f"http://127.0.0.1:{port}"
        return service, port

    def test_base_url_validation_refuses_ambiguous_callback_origins(self) -> None:
        for value in (
            "ftp://127.0.0.1:8888",
            "http://user:pass@127.0.0.1:8888",
            "http://127.0.0.1:8888/prefix",
            "http://127.0.0.1:8888?x=1",
            "http://127.0.0.1:8888#frag",
            "not-a-url",
        ):
            with self.subTest(value=value):
                with self.assertRaises(OastError):
                    OastService(self.store, base_url=value)
        with self.assertRaises(OastError):
            OastService(self.store).issue_token(
                self.engagement_id, base_url="http://bad host/"
            )

    def test_without_an_oast_receiver_the_ssrf_probe_sends_nothing(self) -> None:
        hypothesis, attempt = self._hypothesis_for("/ssrf/seed")
        service = LiveClassAttemptService(
            self.store, self.system["evidence"], self.engine
        )
        with mock.patch.object(
            self.engine, "execute", wraps=self.engine.execute
        ) as execute_spy:
            outcome = service.execute(
                self.engagement_id,
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                attempt_id=str(attempt["test_attempt_id"]),
            )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertIn("OAST", outcome["verdict"]["reason"])
        self.assertEqual(outcome["evidence_ids"], [])
        execute_spy.assert_not_called()

    def test_ssrf_seed_receives_a_correlated_callback_and_confirms(self) -> None:
        oast, _port = self._oast_receiver()
        hypothesis, attempt = self._hypothesis_for("/ssrf/seed")
        service = LiveClassAttemptService(
            self.store,
            self.system["evidence"],
            self.engine,
            oast_service=oast,
            oast_callback_timeout=2.0,
        )
        outcome = service.execute(
            self.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
        )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE", outcome)
        self.assertTrue(outcome["verdict"]["callback_id"])
        self.assertTrue(outcome["mapping"]["coverage_complete"])
        self.assertEqual(outcome["mapping"]["invalid_count"], 0)
        self.assertGreaterEqual(len(outcome["evidence_ids"]), 3)
        callbacks = oast.list_callbacks(self.engagement_id)
        self.assertEqual(len(callbacks), 1)
        callback = callbacks[0]
        self.assertEqual(callback["method"], "GET")
        self.assertIn("/oast/", callback["path"])
        self.assertTrue(callback["evidence_id"])
        self.assertIn(str(callback["evidence_id"]), outcome["evidence_ids"])
        raw = self.system["evidence"].read_verified(
            str(callback["evidence_id"]),
            accessor="oast-test",
            purpose="callback evidence",
        )
        payload = json.loads(raw)
        self.assertEqual(payload["source"], "oast-callback")
        self.assertEqual(payload["engagement_id"], self.engagement_id)
        self.assertEqual(oast.list_tokens(self.engagement_id)[0]["callback_count"], 1)

    def test_ssrf_safe_control_does_not_confirm_or_record_a_callback(self) -> None:
        oast, _port = self._oast_receiver()
        hypothesis, attempt = self._hypothesis_for("/ssrf/safe")
        service = LiveClassAttemptService(
            self.store,
            self.system["evidence"],
            self.engine,
            oast_service=oast,
            oast_callback_timeout=1.0,
        )
        outcome = service.execute(
            self.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
        )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE", outcome)
        self.assertEqual(oast.list_callbacks(self.engagement_id), [])
        self.assertEqual(
            oast.list_tokens(self.engagement_id)[0]["callback_count"], 0
        )

    def test_callback_evidence_must_correlate_to_the_probe_request_token(self) -> None:
        oast, _port = self._oast_receiver()
        token = oast.issue_token(self.engagement_id, label="uncorrelated")
        callback = oast.record_callback(
            str(token["token"]),
            method="GET",
            path=f"/oast/{token['token']}",
        )
        hypothesis, _attempt = self._hypothesis_for("/ssrf/seed")
        scope = json.loads(str(hypothesis["claim_scope_json"]))
        exchange = self.engine.execute(
            OperationIntent(
                self.engagement_id,
                "GET",
                self.origin + "/ssrf/seed",
                OperationClass.READ_ONLY,
                "non-OAST control exchange",
                account_context="account-a",
                variation="baseline",
                agent_role="EXECUTION",
            )
        )
        self.assertIn("COMPLETED", str(exchange.status))
        mapping = map_attempt_evidence(
            self.store,
            self.system["evidence"],
            engagement_id=self.engagement_id,
            scope=scope,
            attempt={
                "evidence_ids_json": json.dumps(
                    [str(exchange.evidence_id), str(callback["evidence_id"])]
                )
            },
        )
        callback_items = [
            item
            for item in mapping["mapped"]
            if item.get("role") == "oast_callback"
        ]
        self.assertEqual(len(callback_items), 1)
        self.assertFalse(callback_items[0]["valid"])
        self.assertIn(
            "does not match a request",
            " ".join(callback_items[0]["reasons"]),
        )
        self.assertEqual(mapping["oast_callbacks"], [])


if __name__ == "__main__":
    unittest.main()
