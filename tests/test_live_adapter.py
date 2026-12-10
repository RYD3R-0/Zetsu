"""The live target-HTTP adapter: a real adapter over the composed stack.

`ADP-01` was `DISABLED` with a contract and no implementation while the transport,
resolver, sender and permit issuer were all finished. This adapter connects the
contract to that stack. It adds no authority: the gateway, permit issuer, scope
validator and transport refusals all still apply.

The critical property is what it reports. A request that reached a socket had an
external effect, and an adapter that said otherwise would let every downstream
Evidence record understate what happened.
"""
from __future__ import annotations

import http.server
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

import research_core.live_transport as live_transport_module
from research_core.adapters import (
    AdapterCallContext,
    AdapterCategory,
    AdapterRegistry,
    AdapterUnavailable,
    LiveTargetHttpAdapter,
)
from research_core.dispatch import dispatch_grant, operation_scope
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.execution import _intent_record
from research_core.live_resolver import StrictResolver
from research_core.live_sender import SocketSender
from research_core.live_stack import build_local_live_stack
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_PORT = {"value": 0}


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        raw = b'{"ok": true}'
        self.send_response(200)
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
            "adapter",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local",
            source_reference="local fixture",
            text="# Local\n## In scope\n- 127.0.0.1\n"
            "## Rules\n- Only GET and HEAD requests are permitted\n"
            "- 600 requests per minute\n",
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
        self.adapter = LiveTargetHttpAdapter(
            adapter_id="real-target-http", stack=self.stack
        )

    def _restore(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag

    def _intent(self, path: str = "/x") -> OperationIntent:
        return OperationIntent(
            self.engagement_id,
            "GET",
            self.origin + path,
            OperationClass.READ_ONLY,
            "adapter test",
        )


class ContractTests(_Base):
    def test_the_adapter_is_a_real_adapter_in_its_own_category(self) -> None:
        self.assertEqual(self.adapter.category, AdapterCategory.TARGET_HTTP)
        self.assertEqual(
            self.adapter.mode.value, "REAL_ADAPTER_READY_FOR_AUTHORIZED_USE"
        )

    def test_construction_requires_an_executable_stack(self) -> None:
        with self.assertRaises(TypeError):
            LiveTargetHttpAdapter(adapter_id="bad", stack=object())

    def test_an_unsupported_operation_is_refused(self) -> None:
        context = AdapterCallContext(
            engagement_id=self.engagement_id,
            purpose="test",
            authorization_reference="cap",
        )
        with self.assertRaises(ValueError):
            self.adapter.execute(context, operation="delete")

    def test_an_intent_for_another_engagement_is_refused(self) -> None:
        """An adapter must not become a way to reach a different engagement."""
        context = AdapterCallContext(
            engagement_id="another",
            purpose="test",
            authorization_reference="cap",
        )
        with self.assertRaises(ValueError):
            self.adapter.execute(
                context, operation="execute", payload={"intent": self._intent()}
            )


class DispatchTests(_Base):
    def test_a_real_request_is_dispatched_and_reported_as_external(self) -> None:
        intent = self._intent()
        self.store.record_execution(
            operation_id="op-adapter",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        context = AdapterCallContext(
            engagement_id=self.engagement_id,
            purpose="adapter test",
            authorization_reference="cap-1",
        )
        with dispatch_grant("cap-1"), operation_scope("op-adapter"):
            result = self.adapter.execute(
                context, operation="execute", payload={"intent": intent}
            )
        self.assertEqual(result.status, "LIVE_COMPLETED")
        self.assertTrue(result.external_effect)
        self.assertEqual(result.data["response"]["status"], 200)
        self.assertTrue(result.provenance["external_effect"])

    def test_dispatch_outside_a_grant_is_refused(self) -> None:
        """The adapter must not be a way to skip the engine's dispatch grant."""
        intent = self._intent()
        self.store.record_execution(
            operation_id="op-nogrant",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        context = AdapterCallContext(
            engagement_id=self.engagement_id,
            purpose="adapter test",
            authorization_reference="cap",
        )
        with self.assertRaises(Exception):
            self.adapter.execute(
                context, operation="execute", payload={"intent": intent}
            )

    def test_an_out_of_scope_destination_is_refused_by_the_stack(self) -> None:
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            "http://127.0.0.2:9/out",
            OperationClass.READ_ONLY,
            "out of scope",
        )
        self.store.record_execution(
            operation_id="op-oos",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        context = AdapterCallContext(
            engagement_id=self.engagement_id,
            purpose="adapter test",
            authorization_reference="cap",
        )
        with self.assertRaises(Exception):
            with dispatch_grant("cap"), operation_scope("op-oos"):
                self.adapter.execute(
                    context, operation="execute", payload={"intent": intent}
                )


class SelectionTests(_Base):
    def test_a_live_adapter_is_never_the_default_selection(self) -> None:
        """Selection is gated to mock adapters; a live one must be opt-in by id."""
        registry = AdapterRegistry(store=self.store)
        registry.register(self.adapter)
        with self.assertRaises(AdapterUnavailable):
            registry.selected(AdapterCategory.TARGET_HTTP)
        self.assertEqual(
            registry.get("real-target-http").adapter_id, "real-target-http"
        )

    def test_the_boundary_report_is_honest_once_a_live_adapter_exists(self) -> None:
        """Three separate answers, and this adapter must move exactly one of them.

        `mock_only` used to mean "no real adapter is registered", which conflated a
        capability with an exposure: installing a real adapter flipped it to False and
        made every health check report FAIL, which teaches an operator to ignore the
        health check. The three questions are now separate:

          * is every *default* selection a mock?      -> stays True
          * does a real adapter exist that could run? -> becomes True, with its id
          * is any reachable without being named?     -> stays empty
        """
        registry = AdapterRegistry(store=self.store)
        registry.register(self.adapter)
        boundary = registry.assert_mock_only()
        self.assertTrue(
            boundary["mock_only"],
            "registering a capability must not make a default selection real",
        )
        self.assertTrue(boundary["default_selections_are_mock"])
        self.assertIn("real-target-http", boundary["ready_adapters"])
        self.assertEqual(
            boundary["execution_enabled"],
            [],
            "a real adapter became reachable without being named",
        )


class DnsAdapterTests(unittest.TestCase):
    """A real DNS adapter over the strict resolver.

    Resolution needs no external service, so this adapter is always available while
    remaining non-default. The important property is that it inherits the resolver's
    address policy rather than deciding its own: a second place where admissibility is
    judged would drift from the first.
    """

    def _adapter(self, *, allow_private: bool = True):
        from research_core.adapters import DnsAdapter
        from research_core.live_resolver import StrictResolver

        return DnsAdapter(
            adapter_id="real-dns-strict",
            resolver=StrictResolver(allow_private=allow_private),
            allow_private=allow_private,
        )

    def _context(self):
        from research_core.adapters import AdapterCallContext

        return AdapterCallContext(
            engagement_id="e1", purpose="dns test", authorization_reference="cap"
        )

    def test_a_literal_resolves_to_itself_without_a_lookup(self) -> None:
        result = self._adapter().execute(
            self._context(), operation="resolve", payload={"host": "127.0.0.1"}
        )
        self.assertEqual(result.data["addresses"], ["127.0.0.1"])
        self.assertTrue(result.external_effect)

    def test_cloud_metadata_is_refused(self) -> None:
        with self.assertRaises(Exception):
            self._adapter().execute(
                self._context(),
                operation="resolve",
                payload={"host": "169.254.169.254"},
            )

    def test_a_private_address_is_refused_without_lab_mode(self) -> None:
        with self.assertRaises(Exception):
            self._adapter(allow_private=False).execute(
                self._context(), operation="resolve", payload={"host": "10.0.0.1"}
            )

    def test_a_missing_host_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self._adapter().execute(self._context(), operation="resolve", payload={})

    def test_construction_requires_a_resolver(self) -> None:
        from research_core.adapters import DnsAdapter

        with self.assertRaises(TypeError):
            DnsAdapter(adapter_id="x", resolver=object())

    def test_the_adapter_is_registered_but_never_the_default(self) -> None:
        import tempfile
        from pathlib import Path

        from research_core.factory import build_mock_system
        from research_core.store import Store

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            system = build_mock_system(Store(root / "state.sqlite3"), root)
        ready = [
            item["adapter_id"]
            for item in system["adapters"].adapters()
            if item["mode"] == "REAL_ADAPTER_READY_FOR_AUTHORIZED_USE"
        ]
        self.assertIn("real-dns-strict", ready)
        from research_core.adapters import AdapterCategory

        self.assertEqual(
            system["adapters"].selected(AdapterCategory.DNS).mode.value,
            "MOCK_ENABLED",
        )
