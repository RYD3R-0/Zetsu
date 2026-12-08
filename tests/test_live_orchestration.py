"""The orchestrator driven by live reconnaissance, and the guard that keeps it honest.

Two things are verified here, and the second is the important one:

1. The existing orchestrator can be pointed at a live recon engine, because
   `recon_engine.run(engagement_id)` is a duck-typed seam rather than a fixture call.
   Discovery, hypotheses and the lifecycle run against real responses.

2. A live engagement must never receive a scripted mock class runtime's verdict.
   During this sweep the pipeline produced "Simulated broken_access_control in Robots
   policy" -- REPORTABLE -- from a `200 OK` on `/robots.txt`, because the mock class
   runtime answered a configured boundary failure without observing the target. That
   is a fabricated finding, and it is refused at the dispatch point now.
"""
from __future__ import annotations

import http.server
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

import research_core.live_transport as live_transport_module
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.execution import (
    ExecutionEngine,
    MockAccessControlRuntime,
    _is_scripted_mock,
    _runtime_is_mock,
)
from research_core.execution import _intent_record
from research_core.factory import build_mock_system
from research_core.live_recon import LiveReconEngine
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_local_live_stack
from research_core.policy import PolicyEngine, RequestPolicyGateway
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_PORT = {"value": 0}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        pages = {
            "/": (200, "<html><title>Acme</title></html>"),
            "/robots.txt": (200, "User-agent: *\n"),
            "/api": (200, "{}"),
            "/graphql": (401, "auth"),
        }
        status, body = pages.get(self.path, (404, "not found"))
        raw = body.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


class _Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        _PORT["value"] = cls.server.server_address[1]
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
        self.origin = f"http://127.0.0.1:{_PORT['value']}"
        engagement = self.store.create_engagement(
            "live-orch",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Local",
            platform="local",
            source_reference="local fixture",
            roe={"mode": "mock-only", "allowed_origin": self.origin},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local",
            source_reference="local fixture",
            text="# Local\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- Only GET and HEAD requests are permitted\n"
            "- 6000 requests per minute\n",
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="local integration only",
        )
        self.previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
        live_transport_module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore)

        self.stack = build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        self.live_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
        )
        self.live_recon = LiveReconEngine(
            self.store, self.system["evidence"], self.live_engine
        )

    def _restore(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag


class SeamTests(_Base):
    def test_live_recon_satisfies_the_recon_contract(self) -> None:
        """The orchestrator calls `run(engagement_id)`; the live engine does too."""
        result = self.live_recon.run(self.engagement_id)
        self.assertTrue(result.recon_run_id)
        self.assertGreaterEqual(result.features, 1)

    def test_discovered_features_carry_an_endpoint_for_planning(self) -> None:
        """Without an endpoint a hypothesis can never become a bounded claim."""
        import json

        self.live_recon.run(self.engagement_id)
        for record in self.store.list_evidence(self.engagement_id):
            raw = self.system["evidence"].read_verified(
                str(record["evidence_id"]), accessor="test", purpose="shape"
            )
            payload = json.loads(raw)
            if payload.get("source") != "live-recon":
                continue
            self.assertIn("endpoints", payload)
            self.assertTrue(payload["endpoints"])
            self.assertTrue(payload["endpoints"][0]["path_template"].startswith("/"))


class FabricationGuardTests(_Base):
    def test_a_mock_class_runtime_is_recognised(self) -> None:
        self.assertTrue(_is_scripted_mock(MockAccessControlRuntime()))

    def test_a_live_runtime_is_not_mistaken_for_a_mock(self) -> None:
        self.assertFalse(_is_scripted_mock(self.stack.runtime))
        self.assertFalse(_runtime_is_mock(self.stack.runtime))

    def test_a_live_engine_refuses_to_dispatch_a_scripted_mock(self) -> None:
        """The defect this guards produced REPORTABLE findings from a 200 OK."""
        live_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
            runtimes={"access_control": MockAccessControlRuntime()},
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            f"{self.origin}/robots.txt",
            OperationClass.READ_ONLY,
            "fabrication guard",
        )
        self.store.record_execution(
            operation_id="op-fabrication",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        result = live_engine.execute(intent, runtime_key="access_control")
        self.assertIn("BLOCKED_BY_POLICY", str(result.status))
        self.assertIn("mock class runtime", str(result.message).lower())

    def test_a_mock_engine_may_still_dispatch_a_mock_runtime(self) -> None:
        """The guard must not break the mock pipeline it was not aimed at."""
        mock_engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            MockAccessControlRuntime(),
            runtimes={"access_control": MockAccessControlRuntime()},
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            "https://app.example.test/x",
            OperationClass.READ_ONLY,
            "mock dispatch",
        )
        result = mock_engine.execute(intent, runtime_key="access_control")
        self.assertNotIn("mock class runtime", str(result.message).lower())


class LifecycleTests(_Base):
    def test_live_recon_drives_the_orchestrator_without_fabricating_findings(self) -> None:
        """The end-to-end property: real discovery, and no invented vulnerabilities.

        The live engine deliberately keeps the mock *runtimes* registered, because
        that is the configuration that produced the defect: the orchestrator asks for
        `runtime_key="access_control"` and the scripted mock answers. Attaching a live
        engine with no runtimes dict would make the test pass for the wrong reason --
        the key would be ignored rather than refused.
        """
        live_with_mocks = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            self.stack.runtime,
            runtimes={
                "access_control": MockAccessControlRuntime(),
                "business_logic": MockAccessControlRuntime(),
            },
        )
        orchestrator = self.system["orchestrator"]
        orchestrator.recon_engine = self.live_recon
        orchestrator.execution_engine = live_with_mocks
        summary = orchestrator.run_mock_engagement(self.engagement_id)

        self.assertGreaterEqual(len(self.store.list_assets(self.engagement_id)), 1)
        self.assertGreaterEqual(len(self.store.list_features(self.engagement_id)), 1)
        self.assertGreaterEqual(summary.hypotheses, 1)
        # A 200 on /robots.txt is not a vulnerability. Nothing may be reported.
        self.assertEqual(summary.findings, 0)
        self.assertEqual(len(self.store.list_findings(self.engagement_id)), 0)
        for finding in self.store.list_findings(self.engagement_id):
            self.assertNotIn("Simulated", str(finding.get("title")), finding)
