"""The composed live stack, exercised against a real local HTTP server.

Every live component was tested in isolation but nothing assembled them, so the
composed read-only path was `NOT_OPERATIONAL` rather than merely inactive. These
tests compose the real stack -- `StrictResolver` -> `SocketSender` ->
`LiveTransport` -> `LiveHttpRuntime` -- and make genuine requests to a loopback
server, then verify that every guard still refuses.

Activation is deliberate and local to this module: the flag is set to `True` for the
duration of a test and restored afterwards. No production path is modified, and no
request leaves this machine.
"""
from __future__ import annotations

import http.server
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

import research_core.live_transport as live_transport_module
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
from research_core.live_stack import (
    LiveStackRefused,
    build_live_stack,
    build_local_live_stack,
)
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - stdlib naming
        body = b'{"ok": true}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - stdlib naming
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args: object) -> None:
        return


class _Base(unittest.TestCase):
    POLICY = """# Local Lab
## In scope
- 127.0.0.1
## Rules
- Only GET and HEAD requests are permitted
- 60 requests per minute
"""

    @classmethod
    def setUpClass(cls) -> None:
        socketserver.TCPServer.allow_reuse_address = True
        cls.server = socketserver.TCPServer(("127.0.0.1", 0), _Handler)
        cls.port = cls.server.server_address[1]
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
        self.origin = f"http://127.0.0.1:{self.port}"
        engagement = self.store.create_engagement(
            "live-stack",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
        live_transport_module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore_flag)

    def _restore_flag(self) -> None:
        live_transport_module.LIVE_TRANSPORT_ENABLED = self.previous_flag

    def _review_policy(self, text: str | None = None) -> None:
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Local Lab",
            source_reference="local integration fixture",
            text=text or self.POLICY,
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="sweeper",
            role="RESEARCHER",
            rationale="local integration only",
        )

    def _stack(self, **kwargs):
        return build_local_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            origin=self.origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
            **kwargs,
        )

    def _prepare(self, operation_id: str, url: str, method: str = "GET") -> OperationIntent:
        intent = OperationIntent(
            engagement_id=self.engagement_id,
            method=method,
            url=url,
            operation_class=OperationClass.READ_ONLY,
            purpose="local integration probe",
        )
        self.store.record_execution(
            operation_id=operation_id,
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared for a local probe",
            evidence_id=None,
        )
        return intent


class CompositionTests(_Base):
    def test_an_active_engagement_with_a_policy_composes_a_real_stack(self) -> None:
        self._review_policy()
        stack = self._stack()
        self.assertFalse(stack.is_mock)
        self.assertEqual(stack.engagement_id, self.engagement_id)
        self.assertTrue(stack.allow_private_addresses)

    def test_the_stack_exposes_the_resolver_it_pins_with(self) -> None:
        """Subdomain enumeration needs the same resolver the transport uses.

        Measured: a DEEP run reported "no resolver is available to this process" while the
        composed stack held one, because recon was constructed without it. Enumeration
        could therefore never run through the product, only through a hand-written driver.
        """
        self._review_policy()
        resolver = StrictResolver(allow_private=True)
        stack = build_live_stack(
            self.store,
            engagement_id=self.engagement_id,
            allowed_cidrs_or_hosts=["127.0.0.1"],
            resolver=resolver,
            sender=SocketSender(),
            allow_private_addresses=True,
        )
        self.assertIs(stack.resolver, resolver)

    def test_composition_refuses_without_an_allowlist(self) -> None:
        self._review_policy()
        with self.assertRaises(LiveStackRefused) as caught:
            build_live_stack(
                self.store,
                engagement_id=self.engagement_id,
                resolver=StrictResolver(allow_private=True),
                sender=SocketSender(),
            )
        self.assertIn("allowlist", str(caught.exception))

    def test_composition_refuses_an_inactive_engagement(self) -> None:
        other = self.store.create_engagement(
            "inactive",
            [ScopeRule.from_origin("http://127.0.0.1", source_reference="x")],
        )
        with self.assertRaises(LiveStackRefused):
            build_live_stack(
                self.store,
                engagement_id=other.engagement_id,
                allowed_cidrs_or_hosts=["127.0.0.1"],
                resolver=StrictResolver(allow_private=True),
                sender=SocketSender(),
            )

    def test_a_closed_gate_still_refuses_composition(self) -> None:
        """The assembler must not open the gate on the caller's behalf."""
        self._review_policy()
        live_transport_module.LIVE_TRANSPORT_ENABLED = False
        with self.assertRaises(Exception) as caught:
            self._stack()
        self.assertIn("disabled", str(caught.exception).lower())


class RealRequestTests(_Base):
    def test_a_permitted_read_returns_the_served_body(self) -> None:
        self._review_policy()
        stack = self._stack()
        intent = self._prepare("op-get", f"{self.origin}/api/health")
        permit = stack.issuer.issue("op-get", intent)
        with dispatch_grant("cap-1"), operation_scope("op-get"):
            result = stack.transport.fetch(intent, permit=permit)
        self.assertEqual(result.status, 200)
        self.assertIn(b'"ok"', result.body)
        self.assertEqual(result.pinned_addresses, ("127.0.0.1",))

    def test_the_pinned_address_is_what_was_dialled(self) -> None:
        """Resolution and connection must agree, or pinning is decorative."""
        self._review_policy()
        stack = self._stack()
        intent = self._prepare("op-pin", f"{self.origin}/x")
        permit = stack.issuer.issue("op-pin", intent)
        with dispatch_grant("cap-2"), operation_scope("op-pin"):
            result = stack.transport.fetch(intent, permit=permit)
        self.assertIn("127.0.0.1", result.pinned_addresses)


class RefusalTests(_Base):
    def test_a_state_changing_method_is_refused_before_any_send(self) -> None:
        self._review_policy()
        stack = self._stack()
        intent = self._prepare("op-post", f"{self.origin}/x", "POST")
        with self.assertRaises(Exception) as caught:
            stack.issuer.issue("op-post", intent)
        self.assertIn("READ_ONLY", str(caught.exception))

    def test_an_out_of_scope_host_is_refused(self) -> None:
        self._review_policy()
        stack = self._stack()
        intent = self._prepare("op-oos", "http://127.0.0.2:9/x")
        with self.assertRaises(Exception) as caught:
            stack.issuer.issue("op-oos", intent)
        self.assertIn("scope", str(caught.exception).lower())

    def test_cloud_metadata_is_refused_even_in_lab_mode(self) -> None:
        """Lab mode must not become an SSRF shortcut."""
        self._review_policy()
        stack = self._stack()
        intent = self._prepare("op-md", "http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(Exception):
            stack.issuer.issue("op-md", intent)

    def test_a_permit_is_single_use(self) -> None:
        self._review_policy()
        stack = self._stack()
        intent = self._prepare("op-once", f"{self.origin}/x")
        permit = stack.issuer.issue("op-once", intent)
        with dispatch_grant("cap-3"), operation_scope("op-once"):
            stack.transport.fetch(intent, permit=permit)
        with self.assertRaises(Exception) as caught:
            with dispatch_grant("cap-4"), operation_scope("op-once"):
                stack.transport.fetch(intent, permit=permit)
        self.assertIn("ALREADY_CONSUMED", str(caught.exception))

    def test_a_local_destination_is_refused_without_lab_mode(self) -> None:
        """The default path still treats a private destination as mock territory.

        Everything here is built *without* the lab flag -- the issuer, the
        transport, and the resolver's own allowance -- so the refusal comes from
        the live path's default policy rather than from an inherited argument.
        """
        self._review_policy()
        intent = self._prepare("op-mock", f"{self.origin}/x")
        from research_core.live_transport import ACTIVATION_TOKEN, LivePermitIssuer

        issuer = LivePermitIssuer(
            store=self.store,
            scope_validator=lambda i, t: True,
            policy_enforcer=None,
        )
        with self.assertRaises(Exception) as caught:
            issuer.issue("op-mock", intent)
        self.assertIn("RESERVED_MOCK_DESTINATION", str(caught.exception))

        # And the transport refuses the same destination at fetch time, so a
        # permit minted elsewhere cannot be used to reach it.
        plain = live_transport_module.LiveTransport(
            self.store,
            activate=ACTIVATION_TOKEN,
            permit_authority=issuer,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
            allowed_cidrs_or_hosts=["127.0.0.1"],
        )
        with self.assertRaises(Exception) as fetch_refusal:
            with dispatch_grant("cap-5"), operation_scope("op-mock"):
                plain.fetch(intent, permit=object())
        self.assertIn(
            "RESERVED_MOCK_DESTINATION", str(fetch_refusal.exception)
        )

    def test_issuance_requires_a_reviewed_policy(self) -> None:
        stack = self._stack()
        intent = self._prepare("op-nopolicy", f"{self.origin}/x")
        with self.assertRaises(Exception) as caught:
            stack.issuer.issue("op-nopolicy", intent)
        self.assertIn("policy", str(caught.exception).lower())


class BrokerContractTests(_Base):
    """The live permit issuer must speak the egress-broker contract.

    Measured: the issuer refused a policy-excluded redirect with `LiveTransportRefused`,
    which escaped the engine's `except EgressDenied` handler. The operation stayed
    PREPARED forever, so the ledger said "prepared but never started" about a request the
    policy had deliberately stopped.
    """

    def test_a_refused_permit_is_an_egress_denial(self) -> None:
        from research_core.egress import EgressDenied
        from research_core.live_stack import LiveEgressBroker

        class Issuer:
            def issue(self, operation_id, intent):
                raise RuntimeError("PERMIT_REJECTED: policy refused")

            def consume(self, permit, intent):
                raise AssertionError("must not be reached")

        broker = LiveEgressBroker(Issuer())
        decision = type("Decision", (), {"outcome": type("O", (), {"value": "ALLOW"})()})()
        with self.assertRaises(EgressDenied) as caught:
            broker.authorize("op", object(), decision)
        self.assertIn("PERMIT_REJECTED", str(caught.exception))

    def test_a_non_allow_decision_never_reaches_the_issuer(self) -> None:
        from research_core.egress import EgressDenied
        from research_core.live_stack import LiveEgressBroker

        class Issuer:
            def issue(self, operation_id, intent):
                raise AssertionError("must not be reached")

            def consume(self, permit, intent):
                raise AssertionError("must not be reached")

        broker = LiveEgressBroker(Issuer())
        decision = type("Decision", (), {"outcome": type("O", (), {"value": "DENY"})()})()
        with self.assertRaises(EgressDenied):
            broker.authorize("op", object(), decision)
