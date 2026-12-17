"""Offline enforcement tests for the deny-by-default live transport.

These tests never touch the network. Every DNS answer and every response is an
injected fake, so a test that asserts "no request was sent" can prove it by
counting calls on a sender that would otherwise succeed.

The load-bearing property is refusal. A permitted GET succeeding proves the
plumbing; the tests that matter are the ones where a single missing condition
leaves the sender at zero calls.
"""
from __future__ import annotations

import sqlite3
import tempfile
import threading
import time
import dataclasses
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from unittest import mock

from research_core.authority import operation_fingerprint
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    ScopeRule,
)
from research_core.egress import EgressDenied, EgressPermit, LocalEgressBroker
from research_core.live_transport import (
    ACTIVATION_TOKEN,
    LIVE_TRANSPORT_ENABLED,
    MAX_RESPONSE_BYTES,
    LiveTransport,
    LiveTransportDisabled,
    LiveTransportRefused,
    LiveTransportTimeout,
    RefusalReason,
    TransportResult,
    resolve_and_validate,
)
from research_core.policy import PolicyEngine
from research_core.store import Store

PUBLIC_ADDRESS = "93.184.216.34"
ALLOWLIST = ("93.184.216.0/24",)
TARGET_URL = "https://target.example.com/api/items"


class LiveBrokerDouble:
    """Test-only stand-in for a future live Egress Broker.

    It is not production code: it exists because the shipped
    ``LocalEgressBroker`` structurally refuses non-mock destinations, so it can
    never issue the permit this layer consumes. The double mirrors the broker
    contract that matters at the effect boundary: a real policy decision, the
    operation fingerprint, the exact origin, expiry, and single use.
    """

    def __init__(self, store: Store):
        self.store = store
        self.policy = PolicyEngine(store)
        self._issued: dict[str, EgressPermit] = {}
        self._consumed: set[str] = set()
        self.consume_calls = 0
        self.last_operation_id: str | None = None

    def issue(self, operation_id: str, intent: OperationIntent) -> EgressPermit:
        from research_core.domain import (
            ExecutionStatus,
            PolicyOutcome,
            parse_target_url,
        )

        decision = self.policy.evaluate(intent)
        if decision.outcome is not PolicyOutcome.ALLOW:
            raise EgressDenied(f"policy refused: {decision.reason}")
        # A live permit must be bound to a durable operation record, exactly as
        # the ExecutionEngine records one before dispatch. The double does the
        # same so the transport's provenance check is exercised for real.
        self.store.record_execution(
            operation_id=operation_id,
            intent={
                "engagement_id": intent.engagement_id,
                "method": intent.method.upper(),
                "url": intent.url,
                "operation_class": intent.operation_class.value,
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=decision.outcome,
            reason="live broker double",
            evidence_id=None,
        )
        self.last_operation_id = operation_id
        target = parse_target_url(intent.url)
        permit = EgressPermit(
            permit_id=f"permit-{len(self._issued) + 1}",
            operation_id=operation_id,
            engagement_id=intent.engagement_id,
            method=intent.method.upper(),
            destination=f"{target.scheme}://{target.host}:{target.port}",
            issued_at=time.monotonic(),
            ttl_seconds=30.0,
            fingerprint=operation_fingerprint(intent),
        )
        self._issued[permit.permit_id] = permit
        return permit

    def consume(self, permit: EgressPermit, intent: OperationIntent) -> None:
        self.consume_calls += 1
        issued = self._issued.get(permit.permit_id)
        if issued is None or issued != permit:
            raise EgressDenied("Unknown or altered egress permit")
        if permit.permit_id in self._consumed:
            raise EgressDenied("Egress permit already consumed")
        if permit.fingerprint != operation_fingerprint(intent):
            raise EgressDenied("Permit fingerprint does not match the operation")
        if time.monotonic() - permit.issued_at > permit.ttl_seconds:
            raise EgressDenied("Egress permit expired")
        self._consumed.add(permit.permit_id)


class FakeSender:
    """A sender that would answer successfully if it were ever invoked."""

    def __init__(
        self,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
        body: bytes = b'{"ok":true}',
    ):
        self.status = status
        self.headers = headers if headers is not None else {"Content-Type": "application/json"}
        self.body = body
        self.calls = 0
        self.requests: list[object] = []

    def __call__(self, request):
        self.calls += 1
        self.requests.append(request)
        return self.status, self.headers, self.body


class FakeResolver:
    def __init__(self, addresses=(PUBLIC_ADDRESS,)):
        self.addresses = tuple(addresses)
        self.calls: list[str] = []

    def __call__(self, host: str):
        self.calls.append(host)
        return self.addresses


class LiveTransportTestBase(unittest.TestCase):
    """Builds a real engagement, scope, policy snapshot, and real decision."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "live-transport",
            [
                ScopeRule.from_origin(
                    "https://target.example.com", source_reference="transport-test"
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.broker = LocalEgressBroker(self.store)
        self.live_broker = LiveBrokerDouble(self.store)
        self.sender = FakeSender()
        self.resolver = FakeResolver()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def intent(
        self,
        *,
        url: str = TARGET_URL,
        method: str = "GET",
        operation_class: OperationClass = OperationClass.READ_ONLY,
        headers: tuple[tuple[str, str], ...] = (),
        engagement_id: str | None = None,
    ) -> OperationIntent:
        return OperationIntent(
            engagement_id or self.engagement_id,
            method,
            url,
            operation_class,
            "live transport fixture",
            request_headers=headers,
        )

    def real_permit(self, intent: OperationIntent) -> EgressPermit:
        operation_id = f"op-{uuid.uuid4()}"
        return self.live_broker.issue(operation_id, intent)

    def synthetic_permit(
        self,
        intent: OperationIntent,
        *,
        destination: str = "https://target.example.com:443",
    ) -> EgressPermit:
        """A well-formed permit the policy layer would never issue.

        Used only to prove the transport's own gate refuses independently of
        broker issuance, e.g. for POST or a STATE_CHANGING intent.
        """
        return EgressPermit(
            permit_id="permit-synthetic",
            operation_id="op-synthetic",
            engagement_id=intent.engagement_id,
            method=intent.method.upper(),
            destination=destination,
            issued_at=time.monotonic(),
            ttl_seconds=30.0,
            fingerprint=operation_fingerprint(intent),
        )

    def enabled_transport(self, **overrides) -> LiveTransport:
        """Construct with the source flag patched on for the whole test.

        The patch is installed on the instance and removed in tearDown, so
        ``fetch`` sees the same flag the constructor saw. Production has no
        such seam: the flag is a source constant read at call time.
        """
        kwargs = {
            "activate": ACTIVATION_TOKEN,
            "permit_authority": self.live_broker,
            "resolver": self.resolver,
            "allowed_cidrs_or_hosts": ALLOWLIST,
            "sender": self.sender,
        }
        kwargs.update(overrides)
        patcher = mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", True
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        return LiveTransport(self.store, **kwargs)


class ModuleDefaultTests(LiveTransportTestBase):
    def test_module_is_enabled_but_still_requires_explicit_activation(self) -> None:
        # The reviewed live path is enabled in source, but construction still
        # requires the explicit activation token plus resolver/sender/allowlist
        # supplied at fetch time.
        self.assertIs(LIVE_TRANSPORT_ENABLED, True)
        with self.assertRaises(LiveTransportDisabled) as raised:
            LiveTransport(
                self.store,
                activate="not-the-review-acknowledgement",
                permit_authority=self.live_broker,
                resolver=self.resolver,
                allowed_cidrs_or_hosts=ALLOWLIST,
                sender=self.sender,
            )
        message = str(raised.exception)
        # The message must name both independent conditions, and must not echo
        # the token value itself: the message is log/evidence material and the
        # token is a deliberate acknowledgement, not a value to leak.
        self.assertIn("LIVE_TRANSPORT_ENABLED", message)
        self.assertIn("ACTIVATION_TOKEN", message)
        self.assertNotIn(ACTIVATION_TOKEN, message)
        self.assertEqual(
            raised.exception.reason, RefusalReason.TRANSPORT_DISABLED
        )
        self.assertEqual(self.sender.calls, 0)

    def test_construction_requires_explicit_token(self) -> None:
        with mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", True
        ):
            with self.assertRaises(LiveTransportDisabled):
                LiveTransport(self.store, activate="please")
            with self.assertRaises(LiveTransportDisabled):
                LiveTransport(self.store, activate="")
            with self.assertRaises(TypeError):
                LiveTransport(self.store)  # activate has no default
            transport = LiveTransport(
                self.store,
                activate=ACTIVATION_TOKEN,
                permit_authority=self.live_broker,
                resolver=self.resolver,
                allowed_cidrs_or_hosts=ALLOWLIST,
                sender=self.sender,
            )
        self.assertIsInstance(transport, LiveTransport)

    def test_non_boolean_truthy_flag_does_not_enable(self) -> None:
        for value in (1, "yes", "True", object()):
            with mock.patch(
                "research_core.live_transport.LIVE_TRANSPORT_ENABLED", value
            ):
                with self.assertRaises(LiveTransportDisabled):
                    LiveTransport(self.store, activate=ACTIVATION_TOKEN)
        self.assertEqual(self.sender.calls, 0)

    def test_flag_is_rechecked_at_effect_time(self) -> None:
        """Flipping the flag back after construction still refuses the fetch."""
        transport = self.enabled_transport()
        intent = self.intent()
        permit = self.real_permit(intent)
        with mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", False
        ):
            with self.assertRaises(LiveTransportDisabled):
                transport.fetch(intent, permit=permit)
        self.assertEqual(self.sender.calls, 0)
        self.assertEqual(self.resolver.calls, [])


class PermitGateTests(LiveTransportTestBase):
    def test_fetch_refuses_without_a_valid_permit(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent()
        for bad in (None, "permit-123", {"permit_id": "x"}, object()):
            with self.subTest(permit=type(bad).__name__):
                with self.assertRaises(LiveTransportRefused) as raised:
                    transport.fetch(intent, permit=bad)  # type: ignore[arg-type]
                self.assertEqual(
                    raised.exception.reason,
                    RefusalReason.PERMIT_MISSING_OR_WRONG_TYPE,
                )
        self.assertEqual(self.sender.calls, 0)

    def test_permit_substitution_for_another_destination_is_refused(self) -> None:
        transport = self.enabled_transport()
        permitted = self.intent(url="https://target.example.com/api/items")
        permit = self.real_permit(permitted)
        other = self.intent(url="https://other.example.com/api/items")
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(other, permit=permit)
        self.assertIn(
            raised.exception.reason,
            {
                RefusalReason.PERMIT_FINGERPRINT_MISMATCH,
                RefusalReason.PERMIT_HOST_MISMATCH,
            },
        )
        self.assertEqual(self.sender.calls, 0)

    def test_permit_is_single_use_even_across_failures(self) -> None:
        transport = self.enabled_transport(resolver=FakeResolver(("10.0.0.5",)))
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as first:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            first.exception.reason, RefusalReason.RESOLVED_ADDRESS_NOT_GLOBAL
        )
        self.assertEqual(self.sender.calls, 0)
        # A permit burned by a failed attempt must not be reusable.
        with self.assertRaises(LiveTransportRefused) as second:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            second.exception.reason, RefusalReason.PERMIT_ALREADY_CONSUMED
        )
        self.assertEqual(self.sender.calls, 0)

    def test_expired_permit_is_refused(self) -> None:
        from dataclasses import replace

        transport = self.enabled_transport()
        intent = self.intent()
        permit = replace(self.real_permit(intent), issued_at=0.0)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.PERMIT_EXPIRED
        )
        self.assertEqual(self.sender.calls, 0)

    def test_permit_for_another_method_is_refused(self) -> None:
        from dataclasses import replace

        transport = self.enabled_transport()
        intent = self.intent()
        permit = replace(self.real_permit(intent), method="HEAD")
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.PERMIT_METHOD_MISMATCH
        )
        self.assertEqual(self.sender.calls, 0)

    def test_permit_authority_failure_burns_the_permit(self) -> None:
        class RejectingAuthority:
            def __init__(self):
                self.calls = 0

            def consume(self, permit, intent):
                self.calls += 1
                raise ValueError("authority says no")

        authority = RejectingAuthority()
        transport = self.enabled_transport(permit_authority=authority)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.PERMIT_REJECTED_BY_AUTHORITY
        )
        self.assertEqual(authority.calls, 1)
        self.assertEqual(self.sender.calls, 0)


class ConfigurationGateTests(LiveTransportTestBase):
    def test_fetch_requires_a_resolver(self) -> None:
        transport = self.enabled_transport(resolver=None)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.RESOLVER_MISSING
        )
        self.assertEqual(self.sender.calls, 0)

    def test_fetch_requires_a_sender(self) -> None:
        transport = self.enabled_transport(sender=None)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(raised.exception.reason, RefusalReason.SENDER_MISSING)
        self.assertEqual(self.resolver.calls, [])

    def test_fetch_requires_an_allowlist(self) -> None:
        transport = self.enabled_transport(allowed_cidrs_or_hosts=None)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.ALLOWLIST_MISSING
        )
        self.assertEqual(self.sender.calls, 0)
        self.assertEqual(self.resolver.calls, [])

    def test_fetch_requires_a_permit_authority(self) -> None:
        transport = self.enabled_transport(permit_authority=None)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.PERMIT_AUTHORITY_MISSING
        )
        self.assertEqual(self.sender.calls, 0)


class MethodGateTests(LiveTransportTestBase):
    def test_state_changing_methods_require_the_state_changing_class(self) -> None:
        transport = self.enabled_transport()
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method):
                intent = self.intent(method=method)
                permit = self.synthetic_permit(intent)
                with self.assertRaises(LiveTransportRefused) as raised:
                    transport.fetch(intent, permit=permit)
                self.assertEqual(
                    raised.exception.reason, RefusalReason.METHOD_NOT_READ_ONLY
                )
        self.assertEqual(self.sender.calls, 0)

    def test_unknown_methods_are_refused(self) -> None:
        transport = self.enabled_transport()
        for method in ("TRACE", "CONNECT", "OPTIONS", "PURGE"):
            with self.subTest(method=method):
                intent = self.intent(method=method)
                permit = self.synthetic_permit(intent)
                with self.assertRaises(LiveTransportRefused) as raised:
                    transport.fetch(intent, permit=permit)
                self.assertEqual(
                    raised.exception.reason, RefusalReason.METHOD_NOT_ALLOWED
                )
        self.assertEqual(self.sender.calls, 0)

    def test_state_changing_operation_class_is_refused_for_get(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent(operation_class=OperationClass.STATE_CHANGING)
        permit = self.synthetic_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason,
            RefusalReason.OPERATION_CLASS_NOT_READ_ONLY,
        )
        self.assertEqual(self.sender.calls, 0)

    def test_get_and_head_are_accepted_by_the_gate(self) -> None:
        for method in ("GET", "HEAD"):
            with self.subTest(method=method):
                transport = self.enabled_transport(sender=FakeSender())
                intent = self.intent(method=method)
                # A permit is method-bound, so each method needs its own.
                permit = self.real_permit(intent)
                result = transport.fetch(intent, permit=permit)
                self.assertIsInstance(result, TransportResult)
                self.assertEqual(result.method, method)
                self.assertTrue(result.network_request_sent)
                self.assertEqual(transport.sender.calls, 1)
                # The resolver is shared across subtests; assert the call.
                self.assertEqual(
                    transport.resolver.calls[-1], "target.example.com"
                )


class DestinationGateTests(LiveTransportTestBase):
    def test_destination_must_match_permit(self) -> None:
        transport = self.enabled_transport()
        permitted = self.intent(url="https://target.example.com/api/items")
        permit = self.real_permit(permitted)
        for url in (
            "https://attacker.example.com/api/items",
            "https://sub.target.example.com/api/items",
            "https://target.example.com:8443/api/items",
        ):
            with self.subTest(url=url):
                with self.assertRaises(LiveTransportRefused):
                    transport.fetch(self.intent(url=url), permit=permit)
        self.assertEqual(self.sender.calls, 0)

    def test_reserved_mock_destination_is_refused_by_live_layer(self) -> None:
        transport = self.enabled_transport()
        for url in (
            "https://app.example.test/api/x",
            "http://localhost:3000/api/x",
            "http://127.0.0.1:8080/api/x",
            "http://10.1.2.3/api/x",
        ):
            with self.subTest(url=url):
                intent = self.intent(url=url)
                permit = self.synthetic_permit(intent)
                with self.assertRaises(LiveTransportRefused) as raised:
                    transport.fetch(intent, permit=permit)
                self.assertEqual(
                    raised.exception.reason,
                    RefusalReason.RESERVED_MOCK_DESTINATION,
                )
        self.assertEqual(self.sender.calls, 0)

    def test_userinfo_and_fragment_are_refused(self) -> None:
        transport = self.enabled_transport()
        for url, reason in (
            (
                "https://user:pass@target.example.com/api/items",
                RefusalReason.USERINFO_PRESENT,
            ),
            (
                "https://target.example.com/api/items#fragment",
                RefusalReason.FRAGMENT_PRESENT,
            ),
        ):
            with self.subTest(url=url):
                intent = self.intent(url=url)
                permit = self.synthetic_permit(intent)
                with self.assertRaises(LiveTransportRefused) as raised:
                    transport.fetch(intent, permit=permit)
                self.assertEqual(raised.exception.reason, reason)
        self.assertEqual(self.sender.calls, 0)

    def test_unsupported_scheme_is_refused(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent(url="ftp://target.example.com/api/items")
        permit = self.synthetic_permit(
            intent, destination="ftp://target.example.com:443"
        )
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertIn(
            raised.exception.reason,
            {
                RefusalReason.DESTINATION_MALFORMED,
                RefusalReason.SCHEME_NOT_SUPPORTED,
                RefusalReason.PERMIT_SCHEME_MISMATCH,
            },
        )
        self.assertEqual(self.sender.calls, 0)


class RedirectTests(LiveTransportTestBase):
    def test_redirects_are_not_followed(self) -> None:
        sender = FakeSender(
            status=302,
            headers={"Location": "https://internal.example.com/admin"},
            body=b"",
        )
        transport = self.enabled_transport(sender=sender)
        intent = self.intent()
        permit = self.real_permit(intent)
        result = transport.fetch(intent, permit=permit)
        self.assertEqual(result.status, 302)
        self.assertEqual(
            result.redirect_location, "https://internal.example.com/admin"
        )
        self.assertEqual(result.headers["location"], "https://internal.example.com/admin")
        # Exactly one send: no second hop, and the internal host was never
        # resolved or attempted by this transport.
        self.assertEqual(sender.calls, 1)
        self.assertEqual(transport.resolver.calls, ["target.example.com"])
        self.assertEqual(result.status, 302)
        self.assertEqual(transport.sender.requests[0].follow_redirects, False)


class ResponseBudgetTests(LiveTransportTestBase):
    def test_body_size_limit_truncates_and_flags(self) -> None:
        oversized = b"a" * (MAX_RESPONSE_BYTES + 17)
        transport = self.enabled_transport(sender=FakeSender(body=oversized))
        intent = self.intent()
        permit = self.real_permit(intent)
        result = transport.fetch(intent, permit=permit)
        self.assertTrue(result.truncated)
        self.assertEqual(len(result.body), MAX_RESPONSE_BYTES)
        self.assertEqual(result.body_bytes, MAX_RESPONSE_BYTES)
        self.assertEqual(result.body_bytes_discarded, 17)

    def test_body_at_the_limit_is_not_truncated(self) -> None:
        exact = b"a" * MAX_RESPONSE_BYTES
        transport = self.enabled_transport(sender=FakeSender(body=exact))
        intent = self.intent()
        permit = self.real_permit(intent)
        result = transport.fetch(intent, permit=permit)
        self.assertFalse(result.truncated)
        self.assertEqual(result.body_bytes, MAX_RESPONSE_BYTES)
        self.assertEqual(result.body_bytes_discarded, 0)

    def test_response_headers_are_lowercased_and_typed(self) -> None:
        transport = self.enabled_transport(
            sender=FakeSender(headers={"X-Frame-Options": "DENY"})
        )
        intent = self.intent()
        permit = self.real_permit(intent)
        result = transport.fetch(intent, permit=permit)
        self.assertEqual(result.headers["x-frame-options"], "DENY")
        self.assertEqual(result.destination_origin, "https://target.example.com:443")

    def test_non_bytes_body_is_refused_after_dispatch(self) -> None:
        class StringBodySender:
            calls = 0

            def __call__(self, request):
                self.calls += 1
                return 200, {"Content-Type": "text/plain"}, "not-bytes"

        sender = StringBodySender()
        transport = self.enabled_transport(sender=sender)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(Exception) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(sender.calls, 1)
        self.assertIn(
            "INVALID_RESPONSE",
            str(raised.exception),
        )


class NoNetworkWithoutAllConditionsTests(LiveTransportTestBase):
    def test_no_network_without_all_three_conditions(self) -> None:
        """The load-bearing test: zero sender calls in all failure cases."""
        intent = self.intent()
        permit = self.real_permit(intent)

        # (a) source flag off, everything else perfect.
        with mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", False
        ):
            with self.assertRaises(LiveTransportDisabled):
                LiveTransport(
                    self.store,
                    activate=ACTIVATION_TOKEN,
                    permit_authority=self.live_broker,
                    resolver=self.resolver,
                    allowed_cidrs_or_hosts=ALLOWLIST,
                    sender=self.sender,
                )
        self.assertEqual(self.sender.calls, 0)

        # (b) flag on, token wrong.
        with mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", True
        ):
            with self.assertRaises(LiveTransportDisabled):
                LiveTransport(
                    self.store,
                    activate="wrong",
                    permit_authority=self.live_broker,
                    resolver=self.resolver,
                    allowed_cidrs_or_hosts=ALLOWLIST,
                    sender=self.sender,
                )
        self.assertEqual(self.sender.calls, 0)

        # (c) flag and token correct, resolver missing: construction succeeds
        # (resolution is an effect-time dependency) but fetch must refuse.
        transport = self.enabled_transport(resolver=None)
        with self.assertRaises(LiveTransportRefused):
            transport.fetch(intent, permit=permit)
        self.assertEqual(self.sender.calls, 0)
        self.assertEqual(self.resolver.calls, [])

    def test_enabled_but_unwired_transport_sends_nothing(self) -> None:
        patcher = mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", True
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        transport = LiveTransport(self.store, activate=ACTIVATION_TOKEN)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.RESOLVER_MISSING
        )
        self.assertEqual(self.sender.calls, 0)
        self.assertEqual(self.resolver.calls, [])


class UncertainEffectTests(LiveTransportTestBase):
    """An uncertain outcome is scoped to the request that produced it.

    A timeout or an unparseable response leaves one question open: did the request reach
    the target, and did it take effect? For a read-only operation the second half cannot
    apply -- the method is defined as having no effect -- so the worst case is a duplicate
    GET, which the program's rate limit already budgets for. Measured live: one timed-out
    host poisoned the transport and the other thirteen in-scope hosts became unreachable,
    every one of them reported as `TRANSPORT_POISONED`.
    """

    def test_a_timeout_records_uncertainty_without_ending_the_engagement(self) -> None:
        class SlowThenFast:
            calls = 0

            def __call__(self, request):
                self.calls += 1
                if self.calls == 1:
                    time.sleep(0.2)
                return 200, {"content-length": "2"}, b"ok"

        sender = SlowThenFast()
        transport = self.enabled_transport(sender=sender)
        with mock.patch(
            "research_core.live_transport.REQUEST_TIMEOUT_SECONDS", 0.01
        ):
            intent = self.intent()
            permit = self.real_permit(intent)
            with self.assertRaises(LiveTransportTimeout):
                transport.fetch(intent, permit=permit)

        self.assertEqual(sender.calls, 1)
        self.assertIn("hard timeout", transport.last_uncertainty)

        # The next request is independent of the one that timed out, and is not refused.
        second_intent = self.intent()
        second_permit = self.real_permit(second_intent)
        result = transport.fetch(second_intent, permit=second_permit)
        self.assertEqual(result.status, 200)
        self.assertEqual(sender.calls, 2)
        self.assertEqual(transport.last_uncertainty, "")

    def test_a_malformed_response_does_not_poison_later_requests(self) -> None:
        class BadThenGood:
            calls = 0

            def __call__(self, request):
                self.calls += 1
                if self.calls == 1:
                    return 200, {}, "text"
                return 200, {"content-length": "2"}, b"ok"

        sender = BadThenGood()
        transport = self.enabled_transport(sender=sender)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(Exception):
            transport.fetch(intent, permit=permit)
        self.assertIn("sender contract", transport.last_uncertainty)

        next_intent = self.intent()
        next_permit = self.real_permit(next_intent)
        result = transport.fetch(next_intent, permit=next_permit)
        self.assertEqual(result.status, 200)
        self.assertEqual(sender.calls, 2)

    def test_a_non_read_only_uncertainty_still_poisons_the_instance(self) -> None:
        """The relaxed rule is specific to read-only operations.

        Today the transport refuses anything else before sending, so this branch is
        unreachable through `fetch`. It is asserted directly so that adding a write path
        cannot silently inherit the read-only rule.
        """
        from research_core.domain import OperationClass

        transport = self.enabled_transport()
        original = self.intent()
        intent = dataclasses.replace(
            original, operation_class=OperationClass.STATE_CHANGING
        )
        transport._record_uncertainty(intent, "effect state is uncertain")
        self.assertEqual(transport._poisoned_reason, "effect state is uncertain")


class ProvenanceTests(LiveTransportTestBase):
    def test_permit_for_an_unrecorded_operation_is_refused(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent()
        permit = self.synthetic_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.OPERATION_NOT_RECORDED
        )
        self.assertEqual(self.sender.calls, 0)

    def test_real_mock_broker_cannot_vouch_for_a_live_permit(self) -> None:
        """The shipped mock broker is structurally disjoint from this layer."""
        transport = self.enabled_transport(permit_authority=self.broker)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.PERMIT_REJECTED_BY_AUTHORITY
        )
        self.assertEqual(self.sender.calls, 0)


class OperationReplayTests(LiveTransportTestBase):
    def test_terminal_operation_is_not_replayed(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent()
        permit = self.real_permit(intent)
        self.store.transition_execution(
            permit.operation_id,
            expected_status=ExecutionStatus.PREPARED,
            new_status=ExecutionStatus.STARTED,
        )
        self.store.transition_execution(
            permit.operation_id,
            expected_status=ExecutionStatus.STARTED,
            new_status=ExecutionStatus.COMPLETED,
        )
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(raised.exception.reason, RefusalReason.PERMIT_REJECTED)
        self.assertEqual(self.sender.calls, 0)

    def test_second_permit_for_the_same_operation_is_refused(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent()
        first_permit = self.real_permit(intent)
        transport.fetch(intent, permit=first_permit)
        self.assertEqual(self.sender.calls, 1)
        # Even a second, well-formed permit for the same operation must not
        # produce a second request through the same transport.
        second_permit = replace(
            first_permit, permit_id="permit-second-issuance"
        )
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=second_permit)
        self.assertEqual(
            raised.exception.reason,
            RefusalReason.OPERATION_ALREADY_DISPATCHED,
        )
        self.assertEqual(self.sender.calls, 1)

    def test_store_failure_fails_closed(self) -> None:
        class BrokenStore:
            def get_engagement(self, engagement_id):
                raise sqlite3.OperationalError("database is locked")

            def is_global_kill_switch_active(self):
                return False

            def is_operation_cancellation_requested(self, operation_id):
                return False

            def get_execution_operation(self, operation_id):
                return None

        transport = self.enabled_transport()
        transport.store = BrokenStore()
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.STORE_UNAVAILABLE
        )
        self.assertEqual(self.sender.calls, 0)

    def test_second_live_request_on_a_completed_operation_is_refused(self) -> None:
        transport = self.enabled_transport()
        first = self.intent()
        first_permit = self.real_permit(first)
        transport.fetch(first, permit=first_permit)
        self.assertEqual(self.sender.calls, 1)
        self.store.transition_execution(
            first_permit.operation_id,
            expected_status=ExecutionStatus.PREPARED,
            new_status=ExecutionStatus.STARTED,
        )
        self.store.transition_execution(
            first_permit.operation_id,
            expected_status=ExecutionStatus.STARTED,
            new_status=ExecutionStatus.COMPLETED,
        )
        # A fresh permit for the same operation id must not re-execute it.
        second_intent = self.intent()
        second_permit = self.synthetic_permit(second_intent)
        second_permit = replace(
            second_permit, operation_id=first_permit.operation_id
        )
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(second_intent, permit=second_permit)
        self.assertEqual(raised.exception.reason, RefusalReason.PERMIT_REJECTED)
        self.assertEqual(self.sender.calls, 1)


class WildcardAllowlistTests(unittest.TestCase):
    """A wildcard scope must be expressible in the transport allowlist.

    Measured: DEEP enumeration resolved four in-scope names under a wildcard rule, added
    them as assets, and the transport then refused every one with
    RESOLVED_ADDRESS_NOT_ALLOWED, because the allowlist held only the seeds. A name the
    reviewed scope authorises has to be a name the transport can reach.
    """

    class _Resolver:
        def __call__(self, host: str) -> list[str]:
            # Resolves everything, so each test below isolates the allowlist decision
            # rather than passing because DNS refused first.
            return ["93.184.216.34"]

    def test_a_wildcard_entry_covers_a_subdomain(self) -> None:
        pinned = resolve_and_validate(
            "api.example.test",
            allowed_cidrs_or_hosts=["*.example.test"],
            resolver=self._Resolver(),
        )
        self.assertEqual(pinned, ("93.184.216.34",))

    def test_a_wildcard_entry_does_not_cover_the_apex(self) -> None:
        with self.assertRaises(LiveTransportRefused) as caught:
            resolve_and_validate(
                "example.test",
                allowed_cidrs_or_hosts=["*.example.test"],
                resolver=self._Resolver(),
            )
        self.assertEqual(
            caught.exception.reason, RefusalReason.RESOLVED_ADDRESS_NOT_ALLOWED
        )

    def test_a_wildcard_entry_does_not_cover_a_lookalike_domain(self) -> None:
        for host in ("notexample.test", "example.test.evil.test"):
            with self.subTest(host=host):
                with self.assertRaises(LiveTransportRefused) as caught:
                    resolve_and_validate(
                        host,
                        allowed_cidrs_or_hosts=["*.example.test"],
                        resolver=self._Resolver(),
                    )
                self.assertEqual(
                    caught.exception.reason, RefusalReason.RESOLVED_ADDRESS_NOT_ALLOWED
                )

    def test_an_exact_host_entry_still_works(self) -> None:
        pinned = resolve_and_validate(
            "api.example.test",
            allowed_cidrs_or_hosts=["api.example.test"],
            resolver=self._Resolver(),
        )
        self.assertEqual(pinned, ("93.184.216.34",))


class ResolutionTests(LiveTransportTestBase):
    def test_resolve_requires_resolver_and_allowlist(self) -> None:
        with self.assertRaises(LiveTransportRefused):
            resolve_and_validate(
                "target.example.com", allowed_cidrs_or_hosts=ALLOWLIST
            )
        with self.assertRaises(LiveTransportRefused):
            resolve_and_validate(
                "target.example.com", resolver=self.resolver
            )
        self.assertEqual(self.resolver.calls, [])

    def test_loopback_private_link_local_and_metadata_are_refused(self) -> None:
        for address in (
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "0.0.0.0",
            "::ffff:127.0.0.1",
        ):
            with self.subTest(address=address):
                with self.assertRaises(LiveTransportRefused) as raised:
                    resolve_and_validate(
                        "target.example.com",
                        allowed_cidrs_or_hosts=("0.0.0.0/0", "::/0"),
                        resolver=FakeResolver((address,)),
                    )
                self.assertEqual(
                    raised.exception.reason,
                    RefusalReason.RESOLVED_ADDRESS_NOT_GLOBAL,
                )

    def test_address_outside_allowlist_is_refused(self) -> None:
        with self.assertRaises(LiveTransportRefused) as raised:
            resolve_and_validate(
                "target.example.com",
                allowed_cidrs_or_hosts=("203.0.113.0/24",),
                resolver=FakeResolver(("93.184.216.34",)),
            )
        self.assertEqual(
            raised.exception.reason, RefusalReason.RESOLVED_ADDRESS_NOT_ALLOWED
        )

    def test_host_allowlist_entry_allows_its_resolved_addresses(self) -> None:
        pinned = resolve_and_validate(
            "target.example.com",
            allowed_cidrs_or_hosts=("target.example.com",),
            resolver=FakeResolver(("93.184.216.34",)),
        )
        self.assertEqual(pinned, ("93.184.216.34",))

    def test_mixed_public_and_private_resolution_is_refused_entirely(self) -> None:
        with self.assertRaises(LiveTransportRefused):
            resolve_and_validate(
                "target.example.com",
                allowed_cidrs_or_hosts=ALLOWLIST,
                resolver=FakeResolver(("93.184.216.34", "127.0.0.1")),
            )

    def test_resolver_returning_a_bare_string_is_refused(self) -> None:
        with self.assertRaises(LiveTransportRefused) as raised:
            resolve_and_validate(
                "target.example.com",
                allowed_cidrs_or_hosts=ALLOWLIST,
                resolver=lambda host: "93.184.216.34",
            )
        self.assertEqual(
            raised.exception.reason, RefusalReason.RESOLUTION_INVALID
        )

    def test_resolver_url_injection_is_refused_as_non_address(self) -> None:
        with self.assertRaises(LiveTransportRefused) as raised:
            resolve_and_validate(
                "target.example.com",
                allowed_cidrs_or_hosts=ALLOWLIST,
                resolver=lambda host: ("https://evil.example.com/",),
            )
        self.assertEqual(
            raised.exception.reason, RefusalReason.RESOLVED_ADDRESS_INVALID
        )

    def test_ip_literal_must_resolve_to_itself(self) -> None:
        with self.assertRaises(LiveTransportRefused) as raised:
            resolve_and_validate(
                "93.184.216.34",
                allowed_cidrs_or_hosts=ALLOWLIST,
                resolver=FakeResolver(("93.184.216.35",)),
            )
        self.assertEqual(
            raised.exception.reason, RefusalReason.RESOLVED_ADDRESS_NOT_ALLOWED
        )

    def test_nat64_and_sixtofour_private_embeddings_are_refused(self) -> None:
        for address in (
            "64:ff9b::7f00:1",          # NAT64 -> 127.0.0.1
            "64:ff9b::a00:1",           # NAT64 -> 10.0.0.1
            "2002:7f00:1::1",           # 6to4 -> 127.0.0.1
            "64:ff9b:1::1",             # local-use NAT64 prefix
        ):
            with self.subTest(address=address):
                with self.assertRaises(LiveTransportRefused):
                    resolve_and_validate(
                        "target.example.com",
                        allowed_cidrs_or_hosts=("0.0.0.0/0", "::/0"),
                        resolver=FakeResolver((address,)),
                    )

    def test_legacy_numeric_and_intranet_hosts_are_refused(self) -> None:
        for host in ("2130706433", "0177.0.0.1", "127.1", "0x7f.1", "intranet"):
            with self.subTest(host=host):
                with self.assertRaises(LiveTransportRefused) as raised:
                    resolve_and_validate(
                        host,
                        allowed_cidrs_or_hosts=("0.0.0.0/0",),
                        resolver=self.resolver,
                    )
                self.assertEqual(
                    raised.exception.reason, RefusalReason.HOST_INVALID
                )
        self.assertEqual(self.resolver.calls, [])

    def test_idn_tld_names_are_not_mistaken_for_numeric_hosts(self) -> None:
        pinned = resolve_and_validate(
            "example.xn--p1ai",
            allowed_cidrs_or_hosts=ALLOWLIST,
            resolver=FakeResolver(),
        )
        self.assertEqual(pinned, (PUBLIC_ADDRESS,))

    def test_empty_allowlist_is_refused(self) -> None:
        with self.assertRaises(LiveTransportRefused) as raised:
            resolve_and_validate(
                "target.example.com",
                allowed_cidrs_or_hosts=(),
                resolver=self.resolver,
            )
        self.assertEqual(
            raised.exception.reason, RefusalReason.ALLOWLIST_MISSING
        )
        self.assertEqual(self.resolver.calls, [])


class StoreStateGateTests(LiveTransportTestBase):
    def test_kill_switch_blocks_the_effect_boundary(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent()
        permit = self.real_permit(intent)
        self.store.set_global_kill_switch(True, reason="transport test")
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(raised.exception.reason, RefusalReason.KILL_SWITCH_ACTIVE)
        self.assertEqual(self.sender.calls, 0)

    def test_cancelled_operation_blocks_the_effect_boundary(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent()
        # Issuing a permit also records the durable operation it binds to.
        permit = self.real_permit(intent)
        self.store.request_operation_cancellation(
            permit.operation_id, requested_by="test", reason="test"
        )
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.OPERATION_CANCELLED
        )
        self.assertEqual(self.sender.calls, 0)

    def test_paused_engagement_blocks_the_effect_boundary(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent()
        permit = self.real_permit(intent)
        self.store.pause_engagement(self.engagement_id, reason="transport test")
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.ENGAGEMENT_NOT_ACTIVE
        )
        self.assertEqual(self.sender.calls, 0)


class ConcurrencyTests(LiveTransportTestBase):
    def test_concurrent_request_is_refused_not_queued(self) -> None:
        entered = threading.Event()
        release = threading.Event()

        class BlockingSender:
            calls = 0

            def __call__(self, request):
                self.calls += 1
                entered.set()
                release.wait(5.0)
                return 200, {}, b""

        blocking = BlockingSender()
        transport = self.enabled_transport(sender=blocking)
        first = self.intent()
        first_permit = self.real_permit(first)
        results: list[object] = []

        def run_first():
            results.append(transport.fetch(first, permit=first_permit))

        worker = threading.Thread(target=run_first)
        worker.start()
        try:
            self.assertTrue(entered.wait(5.0))
            second = self.intent()
            second_permit = self.real_permit(second)
            with self.assertRaises(LiveTransportRefused) as raised:
                transport.fetch(second, permit=second_permit)
            self.assertEqual(
                raised.exception.reason, RefusalReason.TRANSPORT_BUSY
            )
            self.assertEqual(blocking.calls, 1)
        finally:
            release.set()
            worker.join(5.0)
        self.assertEqual(len(results), 1)


class SenderContractTests(LiveTransportTestBase):
    def test_hop_by_hop_request_headers_are_refused(self) -> None:
        transport = self.enabled_transport()
        for header in ("Host", "Content-Length", "Transfer-Encoding", "Upgrade"):
            with self.subTest(header=header):
                intent = self.intent(headers=((header, "x"),))
                permit = self.synthetic_permit(intent)
                with self.assertRaises(LiveTransportRefused) as raised:
                    transport.fetch(intent, permit=permit)
                self.assertEqual(
                    raised.exception.reason,
                    RefusalReason.FORBIDDEN_REQUEST_HEADER,
                )
        self.assertEqual(self.sender.calls, 0)

    def test_header_injection_is_refused(self) -> None:
        transport = self.enabled_transport()
        intent = self.intent(headers=(("X-Test", "a\r\nX-Evil: 1"),))
        permit = self.synthetic_permit(intent)
        with self.assertRaises(LiveTransportRefused) as raised:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            raised.exception.reason, RefusalReason.INVALID_REQUEST_HEADER
        )
        self.assertEqual(self.sender.calls, 0)

    def test_sender_exception_is_propagated_not_swallowed(self) -> None:
        class Boom(Exception):
            pass

        def sender(request):
            raise Boom("socket failed")

        transport = self.enabled_transport(sender=sender)
        intent = self.intent()
        permit = self.real_permit(intent)
        with self.assertRaises(Boom):
            transport.fetch(intent, permit=permit)


if __name__ == "__main__":
    unittest.main()
