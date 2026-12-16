"""Live class runtime: real exchanges, claim context, and a verifier-backed verdict.

The lab is local and deterministic. Nothing here points at Linktree or any third
party; the same runtime and verifier will be used against an authorized target later.
"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import research_core.live_transport as live_transport_module
from lab.security_lab import build_lab_server
from research_core.claim_integrity import live_class_claim_scope
from research_core.class_verifiers import verify_security_headers
from research_core.dispatch import DispatchDenied, dispatch_grant, operation_scope
from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.factory import build_mock_system
from research_core.live_class_attempt import LiveClassAttemptService
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_runtime import LiveClassRuntime, LiveRuntimeRefused
from research_core.live_sender import SocketSender
from research_core.live_stack import build_live_class_engine, build_local_live_stack
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store


class LiveClassRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = build_lab_server()
        host, port = cls.server.server_address
        cls.origin = f"http://{host}:{port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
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
        engagement = self.store.create_engagement(
            "live-class",
            [ScopeRule.from_origin(self.origin, source_reference="local lab")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Local lab",
            platform="local",
            source_reference="local lab",
            roe={"mode": "live-lab", "allowed_origin": self.origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local lab",
            source_reference="local lab",
            text="# Local lab\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- Only GET and HEAD requests are permitted\n"
            "- 6000 requests per minute\n",
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="local live-lab conformance only",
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
            self.store, stack=self.stack, evidence_store=self.system["evidence"]
        )
        self.runtime = self.engine.runtime

    def _restore_flag(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag

    def _get(
        self,
        path: str,
        *,
        variation: str = "baseline",
        headers: tuple[tuple[str, str], ...] = (),
    ) -> dict:
        result = self.engine.execute(
            OperationIntent(
                self.engagement_id,
                "GET",
                self.origin + path,
                OperationClass.READ_ONLY,
                "MIS-04 live-lab probe",
                account_context="account-a",
                variation=variation,
                agent_role="EXECUTION",
                request_headers=tuple(headers),
            )
        )
        self.assertIn("COMPLETED", str(result.status))
        self.assertIsNotNone(result.evidence_id)
        raw = self.system["evidence"].read_verified(
            str(result.evidence_id), accessor="class-test", purpose="lab verdict"
        )
        payload = json.loads(raw.decode("utf-8") if isinstance(raw, bytes) else raw)
        return payload

    def test_the_runtime_is_not_a_mock(self) -> None:
        self.assertFalse(self.runtime.is_mock)
        self.assertIsInstance(self.runtime, LiveClassRuntime)

    def test_missing_security_headers_are_vulnerable_on_a_real_exchange(self) -> None:
        payload = self._get("/insecure")
        verdict = verify_security_headers({}, {"mapped": [{"_payload": payload}]})
        self.assertEqual(verdict.verdict, "VULNERABLE", verdict.reason)
        self.assertIn("content-security-policy", verdict.detail.get("missing", []))

    def test_security_headers_are_not_vulnerable_on_the_secure_variant(self) -> None:
        payload = self._get("/")
        verdict = verify_security_headers({}, {"mapped": [{"_payload": payload}]})
        self.assertEqual(verdict.verdict, "NOT_VULNERABLE", verdict.reason)

    def test_the_exchange_carries_the_claim_context(self) -> None:
        payload = self._get("/insecure", variation="alternate-account")
        request = payload["request"]
        self.assertEqual(request["account_context"], "account-a")
        self.assertEqual(request["variation"], "alternate-account")
        self.assertEqual(request["runtime_kind"], "live-class")

    def test_declared_tenant_is_attached_only_to_authenticated_exchanges(self) -> None:
        labels = {"account-a": "tenant-a", "account-b": "tenant-b"}
        engine = build_live_class_engine(
            self.store,
            stack=self.stack,
            evidence_store=self.system["evidence"],
            tenant_resolver=lambda intent: labels.get(intent.account_context, ""),
        )
        authenticated = engine.execute(
            OperationIntent(
                self.engagement_id,
                "GET",
                self.origin + "/insecure",
                OperationClass.READ_ONLY,
                "AZ-04 live-lab probe",
                account_context="account-a",
                variation="baseline",
                agent_role="EXECUTION",
                request_headers=(("Authorization", "Bearer tenant-a-token"),),
            )
        )
        self.assertIn("COMPLETED", str(authenticated.status))
        raw = self.system["evidence"].read_verified(
            str(authenticated.evidence_id),
            accessor="class-test",
            purpose="tenant metadata",
        )
        payload = json.loads(raw)
        self.assertEqual(payload["request"]["tenant"], "tenant-a")
        anonymous = engine.execute(
            OperationIntent(
                self.engagement_id,
                "GET",
                self.origin + "/insecure",
                OperationClass.READ_ONLY,
                "AZ-04 anonymous control",
                account_context="account-a",
                variation="secure-control",
                agent_role="EXECUTION",
                request_headers=(),
            )
        )
        self.assertIn("COMPLETED", str(anonymous.status))
        raw = self.system["evidence"].read_verified(
            str(anonymous.evidence_id),
            accessor="class-test",
            purpose="tenant metadata",
        )
        self.assertNotIn("tenant", json.loads(raw)["request"])

    def test_tenant_labels_never_reach_the_live_runtime_or_outbound_headers(
        self,
    ) -> None:
        from research_core.execution import RuntimeExchange

        class _Capture:
            def __init__(self) -> None:
                self.intents = []

            def execute(self, intent):
                self.intents.append(intent)
                return RuntimeExchange(
                    request={
                        "method": "GET",
                        "url": intent.url,
                        "headers": {},
                    },
                    response={"status": 200, "headers": {}, "body": ""},
                )

        capture = _Capture()
        runtime = LiveClassRuntime(
            capture, tenant_resolver=lambda intent: "tenant-a"
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            self.origin + "/insecure",
            OperationClass.READ_ONLY,
            "tenant containment",
            account_context="account-a",
            variation="baseline",
            request_headers=(("Authorization", "Bearer token-value"),),
        )
        with dispatch_grant("tenant-test"), operation_scope("tenant-op"):
            exchange = runtime.execute(intent)
            anonymous = runtime.execute(
                OperationIntent(
                    self.engagement_id,
                    "GET",
                    self.origin + "/insecure",
                    OperationClass.READ_ONLY,
                    "anonymous control",
                    account_context="account-a",
                    variation="secure-control",
                )
            )
        self.assertEqual(
            capture.intents[0].request_headers,
            (("Authorization", "Bearer token-value"),),
        )
        self.assertEqual(exchange.request["tenant"], "tenant-a")
        self.assertIsNone(anonymous.request.get("tenant"))
        self.assertEqual(exchange.request["headers"], {})
        self.assertNotIn(
            "tenant-a", json.dumps(capture.intents[0].__dict__, default=str)
        )

    def test_only_session_headers_set_the_authenticated_flag(self) -> None:
        self.assertFalse(
            self._get("/insecure")["request"]["authenticated"]
        )
        self.assertFalse(
            self._get("/insecure")["request"]["authorization"]
        )
        self.assertTrue(
            self._get(
                "/insecure",
                headers=(("Authorization", "Bearer token-value"),),
            )["request"]["authorization"]
        )
        self.assertFalse(
            self._get(
                "/insecure",
                headers=(("Origin", "https://a.test"),),
            )["request"]["authenticated"]
        )
        self.assertFalse(
            self._get(
                "/insecure",
                headers=(("X-CSRF-Token", "csrf-value"),),
            )["request"]["authenticated"]
        )
        self.assertFalse(
            self._get(
                "/insecure",
                headers=(("Cookie", ""),),
            )["request"]["authenticated"]
        )
        self.assertTrue(
            self._get(
                "/insecure",
                headers=(("Cookie", "session=lab-user-a"),),
            )["request"]["authenticated"]
        )
        self.assertTrue(
            self._get(
                "/insecure",
                headers=(("X-Auth-Token", "token-value"),),
            )["request"]["authenticated"]
        )

    def test_a_state_changing_intent_is_refused_before_the_transport(self) -> None:
        intent = OperationIntent(
            self.engagement_id,
            "POST",
            self.origin + "/insecure",
            OperationClass.STATE_CHANGING,
            "must not run",
        )
        with dispatch_grant("cap-test"), operation_scope("op-test"):
            with self.assertRaises(LiveRuntimeRefused):
                self.runtime.execute(intent)

    def test_a_direct_call_without_a_dispatch_grant_is_refused(self) -> None:
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            self.origin + "/",
            OperationClass.READ_ONLY,
            "no grant",
        )
        with self.assertRaises(DispatchDenied):
            self.runtime.execute(intent)

    def _live_features(self):
        if not getattr(self, "_recon_ready", False):
            recon = LiveReconEngine(
                self.store, self.system["evidence"], self.engine
            )
            recon.run(self.engagement_id)
            self._recon_ready = True
        return self.store.list_features(self.engagement_id)

    def _feature_for_path(self, path: str) -> dict:
        for feature in self._live_features():
            try:
                raw = self.system["evidence"].read_verified(
                    str(feature["evidence_id"]),
                    accessor="class-test",
                    purpose="feature lookup",
                )
                payload = json.loads(raw)
            except Exception:
                continue
            for endpoint in payload.get("endpoints", []):
                if (
                    isinstance(endpoint, dict)
                    and endpoint.get("path_template") == path
                ):
                    return feature
        self.fail(f"no live feature recorded for {path}")

    def _hypothesis_for(
        self,
        path: str,
        *,
        method: str = "GET",
        subclass: str = "MIS-04",
        vulnerability: str = "MISCONFIGURATION",
        source: str = "generated-live-security-headers",
    ) -> dict:
        feature = self._feature_for_path(path)
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        scope = live_class_claim_scope(
            feature_name=str(feature["name"]),
            path_template=path,
            method=method,
            subclass_id=subclass,
            vulnerability_class=vulnerability,
            source=source,
        )
        hypothesis = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Live class probe",
            claim=f"{method} {path} should carry the expected security headers.",
            mode="EVIDENCE",
            confidence="LOW",
            evidence_ids=[str(feature["evidence_id"])],
            rationale="live lab conformance",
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
            notes="live-lab conformance",
        )
        return hypothesis, attempt

    def test_the_service_returns_a_live_verifier_verdict(self) -> None:
        service = LiveClassAttemptService(
            self.store, self.system["evidence"], self.engine
        )
        insecure, attempt = self._hypothesis_for("/insecure")
        outcome = service.execute(
            self.engagement_id,
            hypothesis_id=str(insecure["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
        )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "VULNERABLE")
        self.assertEqual(len(outcome["evidence_ids"]), 2)
        self.assertTrue(outcome["mapping"]["coverage_complete"])

        secure, attempt = self._hypothesis_for("/")
        outcome = service.execute(
            self.engagement_id,
            hypothesis_id=str(secure["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
        )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "NOT_VULNERABLE")

    def test_the_service_refuses_a_state_changing_scope(self) -> None:
        service = LiveClassAttemptService(
            self.store, self.system["evidence"], self.engine
        )
        hypothesis, attempt = self._hypothesis_for("/insecure", method="POST")
        outcome = service.execute(
            self.engagement_id,
            hypothesis_id=str(hypothesis["hypothesis_id"]),
            attempt_id=str(attempt["test_attempt_id"]),
        )
        self.assertIsNotNone(outcome)
        self.assertEqual(outcome["verdict"]["verdict"], "INCONCLUSIVE")
        self.assertEqual(outcome["evidence_ids"], [])

    def test_the_service_rejects_an_unenabled_subclass(self) -> None:
        service = LiveClassAttemptService(
            self.store, self.system["evidence"], self.engine
        )
        hypothesis, attempt = self._hypothesis_for(
            "/insecure",
            subclass="AUTH-01",
            vulnerability="AUTHENTICATION",
            source="generated-live-class",
        )
        self.assertIsNone(
            service.execute(
                self.engagement_id,
                hypothesis_id=str(hypothesis["hypothesis_id"]),
                attempt_id=str(attempt["test_attempt_id"]),
            )
        )


class CredentialScrubTests(unittest.TestCase):
    """Live evidence must not store credential-shaped target output."""

    def test_credential_headers_are_removed_and_origin_is_kept(self) -> None:
        from research_core.execution import _redact_exchange_headers

        record = _redact_exchange_headers(
            {
                "headers": {
                    "Cookie": "session=secret",
                    "X-CSRF-Token": "csrf-secret",
                    "Origin": "https://zetsu.invalid",
                }
            },
            scrub_body=True,
        )
        self.assertNotIn("Cookie", record["headers"])
        self.assertNotIn("X-CSRF-Token", record["headers"])
        self.assertEqual(
            record["headers"]["Origin"], "https://zetsu.invalid"
        )

    def test_credential_shaped_body_values_are_redacted(self) -> None:
        from research_core.execution import _scrub_body

        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue"
        body = (
            "DB_PASSWORD=hunter2\n"
            '{"access_token":"abc123","ok":true}\n'
            f"{jwt}\n"
            "-----BEGIN PRIVATE KEY-----\nsecretkeymaterial\n"
            "-----END PRIVATE KEY-----"
        )
        scrubbed = _scrub_body(body)
        self.assertNotIn("hunter2", scrubbed)
        self.assertNotIn("abc123", scrubbed)
        self.assertNotIn(jwt, scrubbed)
        self.assertNotIn("secretkeymaterial", scrubbed)
        self.assertIn('"ok":true', scrubbed)

    def test_live_projection_drops_custom_headers_and_raw_bodies(self) -> None:
        from research_core.execution import _project_exchange

        request = _project_exchange(
            {
                "headers": {
                    "Origin": "https://zetsu.invalid",
                    "X-Access-Token": "custom-secret",
                    "Content-Type": "text/html",
                },
                "body": "<html>should not be stored</html>",
            },
            "MIS-04",
            request=True,
        )
        self.assertEqual(
            request["headers"].get("Origin"), "https://zetsu.invalid"
        )
        self.assertNotIn("X-Access-Token", request["headers"])
        self.assertEqual(request["body"], "")

        debug = _project_exchange(
            {
                "headers": {},
                "body": (
                    "Traceback (most recent call last):\n"
                    "AWS_SECRET_ACCESS_KEY=super-secret"
                ),
            },
            "MIS-02",
            request=False,
        )
        self.assertIn("Traceback (most recent call last)", debug["body"])
        self.assertNotIn("super-secret", debug["body"])

        backup = _project_exchange(
            {"headers": {}, "body": "DB_PASSWORD=super-secret"},
            "MIS-05",
            request=False,
        )
        self.assertNotIn("super-secret", backup["body"])
        self.assertIn("[backup body omitted:", backup["body"])
        self.assertIn("sha256", backup["body"])
        self.assertFalse(backup["body_is_html"])

        html = _project_exchange(
            {"headers": {"content-type": "text/html"}, "body": "<html>x</html>"},
            "MIS-05",
            request=False,
        )
        self.assertTrue(html["body_is_html"])

        capitalized = _project_exchange(
            {"headers": {"Content-Type": "text/html; charset=utf-8"}, "body": ""},
            "MIS-05",
            request=False,
        )
        self.assertTrue(capitalized["body_is_html"])

        body_only = _project_exchange(
            {"headers": {}, "body": "<html>this is a SQL dump fragment</html>"},
            "MIS-05",
            request=False,
        )
        self.assertFalse(body_only["body_is_html"])

        pairs = _project_exchange(
            {
                "headers": [["Content-Type", "text/html"]],
                "body": "<html>x</html>",
            },
            "MIS-05",
            request=False,
        )
        self.assertTrue(pairs["body_is_html"])

        named_html = _project_exchange(
            {
                "headers": {
                    "content-type": 'text/plain; name="backup.html"'
                },
                "body": "CREATE TABLE t (id int);",
            },
            "MIS-05",
            request=False,
        )
        self.assertFalse(named_html["body_is_html"])

        xhtml = _project_exchange(
            {"headers": {"content-type": "application/xhtml+xml"}, "body": ""},
            "MIS-05",
            request=False,
        )
        self.assertTrue(xhtml["body_is_html"])

    def test_the_projected_flag_is_the_field_mis05_reads(self) -> None:
        from research_core.class_verifiers import verify
        from research_core.execution import _project_exchange

        def verdict_for(content_type: str, body: str) -> str:
            projected = _project_exchange(
                {"headers": {"content-type": content_type}, "body": body},
                "MIS-05",
                request=False,
            )
            record = {
                "_payload": {
                    "request": {
                        "url": "https://a.test/backup.zip",
                        "method": "GET",
                        "headers": {},
                    },
                    "response": projected,
                }
            }
            return verify(
                "MIS-05",
                {"dimensions": {}},
                {
                    "baseline": [record],
                    "alternate": [],
                    "control": [],
                    "mapped": [],
                    "coverage_complete": True,
                    "invalid_count": 0,
                },
            ).verdict

        self.assertEqual(
            verdict_for("text/html; charset=utf-8", "<html>Not found</html>"),
            "NOT_VULNERABLE",
        )
        self.assertEqual(
            verdict_for(
                'text/plain; name="backup.html"',
                "CREATE TABLE t (id int);",
            ),
            "VULNERABLE",
        )

    def test_the_p4_probes_are_inert_and_marked(self) -> None:
        from research_core.claim_integrity import LIVE_CLASS_MARKERS
        from research_core.live_class_attempt import LiveClassAttemptService

        host = LiveClassAttemptService._probes_for("BRW-06", "/host")
        self.assertEqual(host[0].headers, ())
        self.assertEqual(
            host[1].headers,
            (("X-Forwarded-Host", LIVE_CLASS_MARKERS["BRW-06"]),),
        )

        injection = LiveClassAttemptService._probes_for("INJ-09", "/reflect")
        self.assertEqual(injection[0].query, "")
        self.assertIn("q=", injection[1].query)
        self.assertIn("%3Cb%3E", injection[1].query)

        traversal = LiveClassAttemptService._probes_for("SRF-03", "/file")
        self.assertEqual(traversal[0].query, "")
        self.assertIn("file=", traversal[1].query)
        self.assertIn("path=", traversal[1].query)
        self.assertIn("..%2F", traversal[1].query)

        ssti = LiveClassAttemptService._probes_for("INJ-07", "/ssti")
        self.assertEqual(ssti[0].query, "")
        self.assertIn("q=", ssti[1].query)
        self.assertIn("%7B%7B", ssti[1].query)

        nosql = LiveClassAttemptService._probes_for("INJ-05", "/nosql")
        self.assertEqual(len(nosql), 3)
        self.assertEqual(nosql[0].variation, "baseline")
        self.assertEqual(nosql[0].query, "q=test")
        self.assertEqual(nosql[1].variation, "alternate-account")
        self.assertIn("[$ne]=1", nosql[1].query)
        self.assertEqual(nosql[2].variation, "secure-control")
        self.assertIn("[$eq]=1", nosql[2].query)
        self.assertEqual(nosql[1].account_context, nosql[2].account_context)
        self.assertEqual(nosql[1].headers, nosql[2].headers)

    def test_the_srf03_projection_keeps_only_the_file_signature(self) -> None:
        from research_core.execution import _project_exchange

        projected = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "text/plain"},
                "body": (
                    "root:x:0:0:root:/root:/bin/bash\n"
                    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                ),
            },
            "SRF-03",
            request=False,
        )
        self.assertIn("[traversal signature: root:x:0:0:]", projected["body"])
        self.assertNotIn("daemon", projected["body"])

        clean = _project_exchange(
            {"status": 404, "headers": {}, "body": "root:x:0:0:"},
            "SRF-03",
            request=False,
        )
        self.assertEqual(clean["body"], "")

        html_page = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "body": "<html><body>[extensions] debug page</body></html>",
            },
            "SRF-03",
            request=False,
        )
        self.assertEqual(html_page["body"], "")

        redirect = _project_exchange(
            {"status": 302, "headers": {}, "body": "root:x:0:0:"},
            "SRF-03",
            request=False,
        )
        self.assertEqual(redirect["body"], "")

        private_key = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "text/plain"},
                "body": (
                    "-----BEGIN PRIVATE KEY-----\n"
                    "SUPER-SECRET-KEY-MATERIAL\n"
                    "-----END PRIVATE KEY-----\n"
                ),
            },
            "SRF-03",
            request=False,
        )
        self.assertIn("BEGIN PRIVATE KEY", private_key["body"])
        self.assertNotIn("SUPER-SECRET", private_key["body"])

        ssti = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "body": "<html><body>Result: 49</body></html>",
            },
            "INJ-07",
            request=False,
        )
        self.assertIn("49", ssti["body"])

        echoed = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "body": "<html><body>Result: {{7*7}}</body></html>",
            },
            "INJ-07",
            request=False,
        )
        self.assertIn("{{7*7}}", echoed["body"])

        nosql = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "text/html"},
                "body": "A" * 120,
            },
            "INJ-05",
            request=False,
        )
        self.assertEqual(nosql["body"], "")
        self.assertEqual(nosql["body_length"], 120)

        cache = _project_exchange(
            {
                "status": 200,
                "headers": {
                    "content-type": "text/html",
                    "cache-control": "public, max-age=60",
                },
                "body": "<html><body>Private account</body></html>",
            },
            "BRW-08",
            request=False,
        )
        self.assertIn("[response:", cache["body"])
        self.assertNotIn("Private account", cache["body"])
        self.assertEqual(
            cache["headers"]["cache-control"], "public, max-age=60"
        )

        cache_request = _project_exchange(
            {
                "headers": {
                    "Cookie": "session=lab-user-a",
                    "Authorization": "Bearer secret-token",
                    "X-Api-Key": "api-secret-value",
                    "Origin": "https://a.test",
                },
                "body": "",
                "authenticated": True,
            },
            "BRW-08",
            request=True,
        )
        serialized_request = json.dumps(cache_request)
        self.assertNotIn("lab-user-a", serialized_request)
        self.assertNotIn("secret-token", serialized_request)
        self.assertNotIn("api-secret-value", serialized_request)
        self.assertIn("https://a.test", serialized_request)
        self.assertTrue(cache_request["authenticated"])

    def test_the_az02_projection_keeps_only_object_ids(self) -> None:
        from research_core.execution import _project_exchange

        bfla = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"users":[{"id":1}]}',
            },
            "AZ-02",
            request=False,
        )
        self.assertEqual(bfla["object_ids"], ["1"])
        self.assertEqual(bfla["body"], "[object ids: 1]")

    def test_the_az02_probe_uses_anonymous_control_and_two_roles(self) -> None:
        probes = LiveClassAttemptService._probes_for("AZ-02", "/admin/users")
        self.assertEqual(len(probes), 3)
        self.assertEqual(probes[0].variation, "baseline")
        self.assertFalse(probes[0].use_session)
        self.assertEqual(probes[0].account_context, "anonymous")
        self.assertEqual(probes[0].method, "GET")
        self.assertEqual(probes[0].path, "/admin/users")
        self.assertEqual(probes[0].headers, ())
        self.assertEqual(probes[1].variation, "secure-control")
        self.assertTrue(probes[1].use_session)
        self.assertEqual(probes[1].account_context, "account-a")
        self.assertEqual(probes[2].variation, "alternate-account")
        self.assertTrue(probes[2].use_session)
        self.assertEqual(probes[2].account_context, "account-b")

    def test_the_auth01_projection_keeps_only_object_ids(self) -> None:
        from research_core.execution import _project_exchange

        auth = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"id":1,"owner":"account-a"}',
            },
            "AUTH-01",
            request=False,
        )
        self.assertEqual(auth["object_ids"], ["1"])
        self.assertEqual(auth["body"], "[object ids: 1]")

    def test_the_auth01_probe_pairs_a_session_with_a_parent_control(self) -> None:
        probes = LiveClassAttemptService._probes_for(
            "AUTH-01", "/private/broken", "", "/private"
        )
        self.assertEqual(len(probes), 3)
        self.assertEqual(probes[0].variation, "baseline")
        self.assertTrue(probes[0].use_session)
        self.assertEqual(probes[0].path, "/private/broken")
        self.assertEqual(probes[1].variation, "alternate-account")
        self.assertFalse(probes[1].use_session)
        self.assertEqual(probes[1].path, "/private/broken")
        self.assertEqual(probes[2].variation, "secure-control")
        self.assertFalse(probes[2].use_session)
        self.assertEqual(probes[2].path, "/private")

    def test_the_az01_projection_keeps_only_object_ids(self) -> None:
        from research_core.execution import _project_exchange

        projected = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": (
                    '{"id":"5512","owner":"account-a","total":40,'
                    '"email":"person@example.test"}'
                ),
            },
            "AZ-01",
            request=False,
        )
        self.assertEqual(projected["object_ids"], ["5512"])
        self.assertEqual(projected["body"], "[object ids: 5512]")
        self.assertNotIn("account-a", projected["body"])
        self.assertNotIn("person@example.test", projected["body"])

        secret = _project_exchange(
            {
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"id":"secret-token-abc","owner":"account-a"}',
            },
            "AZ-01",
            request=False,
        )
        self.assertEqual(secret["object_ids"], [])
        self.assertEqual(secret["body"], "[object ids: none]")

    def test_the_az01_probe_uses_two_accounts_and_an_anonymous_control(self) -> None:
        probes = LiveClassAttemptService._probes_for("AZ-01", "/orders/5512")
        self.assertEqual(
            [probe.account_context for probe in probes[:2]],
            ["account-a", "account-b"],
        )
        self.assertEqual(probes[0].variation, "baseline")
        self.assertEqual(probes[1].variation, "alternate-account")
        self.assertEqual(probes[2].variation, "secure-control")
        self.assertFalse(probes[2].use_session)

    def test_the_brw07_projection_keeps_only_the_reflection_fact(self) -> None:
        from research_core.execution import _project_exchange, evidence_marker

        with evidence_marker("zetsu-cache-probe"):
            reflected = _project_exchange(
                {
                    "status": 200,
                    "headers": {
                        "content-type": "text/html",
                        "cache-control": "public, max-age=60",
                    },
                    "body": (
                        "<html><body>You searched for: zetsu-cache-probe"
                        "</body></html>"
                    ),
                },
                "BRW-07",
                request=False,
            )
            missing = _project_exchange(
                {
                    "status": 200,
                    "headers": {
                        "content-type": "text/html",
                        "cache-control": "private, no-store",
                    },
                    "body": "<html><body>no echo here</body></html>",
                },
                "BRW-07",
                request=False,
            )
        self.assertEqual(
            reflected["body"], "[reflected marker: zetsu-cache-probe]"
        )
        self.assertEqual(missing["body"], "[marker not reflected]")
        self.assertNotIn("You searched for", reflected["body"])
        self.assertEqual(
            reflected["headers"]["cache-control"], "public, max-age=60"
        )

    def test_the_brw07_probe_carries_the_marker_and_a_unique_cache_buster(self) -> None:
        first = LiveClassAttemptService._probes_for(
            "BRW-07", "/cache", "attempt-1"
        )
        second = LiveClassAttemptService._probes_for(
            "BRW-07", "/cache", "attempt-2"
        )
        self.assertEqual(len(first), 2)
        self.assertEqual(first[0].variation, "baseline")
        self.assertEqual(first[0].query, "")
        self.assertEqual(first[1].variation, "alternate-account")
        self.assertIn("q=zetsu-cache-probe", first[1].query)
        self.assertIn("zetsu_cb=attempt-1", first[1].query)
        self.assertNotEqual(first[1].query, second[1].query)

    def test_cache_poisoning_refuses_a_non_loopback_origin(self) -> None:
        from research_core.origin_policy import is_loopback_origin

        for origin in (
            "http://127.0.0.1:8000",
            "http://localhost:8000",
            "http://127.9.9.9:8000",
            "http://[::1]:8000",
        ):
            self.assertTrue(is_loopback_origin(origin), origin)
        for origin in (
            "https://example.test",
            "http://192.0.2.10",
            "ftp://127.0.0.1",
            "//127.0.0.1",
            "not a url",
            "",
        ):
            self.assertFalse(is_loopback_origin(origin), origin)

    def test_the_p4_projection_keeps_the_marker_and_scrubs_credentials(self) -> None:
        from research_core.execution import _project_exchange, evidence_marker

        request = _project_exchange(
            {
                "headers": {"X-Forwarded-Host": "zetsu-host-probe.invalid"},
                "body": "",
            },
            "BRW-06",
            request=True,
        )
        self.assertTrue(
            any(
                str(key).lower() == "x-forwarded-host"
                for key in request["headers"]
            )
        )

        html = _project_exchange(
            {
                "headers": {},
                "body": "<b>zetsu-inj-probe</b> session=super-secret",
            },
            "INJ-09",
            request=False,
        )
        self.assertIn("<b>zetsu-inj-probe</b>", html["body"])
        self.assertNotIn("super-secret", html["body"])

        location = _project_exchange(
            {
                "headers": {"location": "https://a.test/reset?token=super-secret"},
                "body": "",
            },
            "BRW-06",
            request=False,
        )
        self.assertNotIn("super-secret", location["headers"]["location"])
        self.assertIn("token=[redacted]", location["headers"]["location"])

        long_body = ("x" * 5000) + "<b>zetsu-inj-probe</b>"
        with evidence_marker("<b>zetsu-inj-probe</b>"):
            far = _project_exchange(
                {"headers": {}, "body": long_body},
                "INJ-09",
                request=False,
            )
        self.assertIn("<b>zetsu-inj-probe</b>", far["body"])

    def test_a_live_scope_marker_is_bound_to_the_registered_marker(self) -> None:
        from research_core.claim_integrity import (
            live_class_claim_scope,
            live_class_identity,
        )

        arguments = dict(
            feature_name="Reflect",
            path_template="/reflect",
            method="GET",
            subclass_id="INJ-09",
            vulnerability_class="INJECTION",
            source="generated-live-html-injection",
        )
        scope = live_class_claim_scope(**arguments)
        self.assertEqual(
            scope["dimensions"]["marker"], "<b>zetsu-inj-probe</b>"
        )
        self.assertEqual(live_class_identity(scope), "INJ-09")

        with self.assertRaises(ValueError):
            live_class_claim_scope(**arguments, marker="home")

        import json

        forged = json.loads(json.dumps(scope))
        forged["dimensions"]["marker"] = "home"
        self.assertIsNone(live_class_identity(forged))
