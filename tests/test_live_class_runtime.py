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
from research_core.class_verifiers import verify_security_headers
from research_core.dispatch import DispatchDenied, dispatch_grant, operation_scope
from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.factory import build_mock_system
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

    def _get(self, path: str, *, variation: str = "baseline") -> dict:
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
