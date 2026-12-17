"""Offline tests for the live runtime adapter.

No test here touches the network. The transport is replaced by a double that
records calls, and the permit authority by a double that records issuance and
consumption. The point of the suite is not that a request succeeds; it is that
every boundary the adapter sits between still holds:

- no dispatch grant means no execution, and no probing of operation identity;
- no operation identity means refusal, never a synthesized id;
- issuance happens once and consumption happens zero times in the adapter;
- a transport failure never becomes a response, let alone a 200;
- a redirect is reported, never followed;
- unredacted target output is labeled as such.

The last test proves the adapter cannot reach a live path today: the real
transport refuses to construct while the source flag is off.
"""
from __future__ import annotations

import time
import unittest
from unittest import mock

from research_core.dispatch import (
    DispatchDenied,
    dispatch_grant,
    operation_scope,
)
from research_core.domain import OperationClass, OperationIntent
from research_core.egress import EgressPermit
from research_core.execution import RuntimeExchange
from research_core.live_runtime import LiveHttpRuntime, LiveRuntimeRefused
from research_core.live_transport import (
    ACTIVATION_TOKEN,
    LIVE_TRANSPORT_ENABLED,
    LivePermitIssuer,
    LiveTransport,
    LiveTransportDisabled,
    LiveTransportRefused,
    RefusalReason,
    TransportResult,
)

OPERATION_ID = "op-9f1c-adapter-test"
GRANT = "capability-adapter-test"


class FakeAuthority:
    """Records issuance and consumption without authorizing anything."""

    def __init__(self, *, error: Exception | None = None):
        self.issue_calls: list[tuple[str, OperationIntent]] = []
        self.consume_calls: list[tuple[EgressPermit, OperationIntent]] = []
        self.error = error

    def issue(self, operation_id: str, intent: OperationIntent) -> EgressPermit:
        self.issue_calls.append((operation_id, intent))
        if self.error is not None:
            raise self.error
        return EgressPermit(
            permit_id="permit-adapter-test",
            operation_id=operation_id,
            engagement_id=intent.engagement_id,
            method=intent.method.upper(),
            destination="https://target.example.com:443",
            issued_at=time.monotonic(),
            ttl_seconds=30.0,
            fingerprint="fingerprint-not-checked-by-this-double",
        )

    def consume(self, permit: EgressPermit, intent: OperationIntent) -> None:
        self.consume_calls.append((permit, intent))


class FakeTransport:
    """Returns a prepared result, or raises, and counts fetches."""

    def __init__(
        self,
        result: TransportResult | None = None,
        *,
        error: Exception | None = None,
        consume_on_fetch: FakeAuthority | None = None,
    ):
        self.result = result
        self.error = error
        self.consume_on_fetch = consume_on_fetch
        self.fetch_calls: list[tuple[OperationIntent, EgressPermit]] = []

    def fetch(self, intent: OperationIntent, *, permit: EgressPermit) -> TransportResult:
        self.fetch_calls.append((intent, permit))
        if self.consume_on_fetch is not None:
            # Stands in for LiveTransport.fetch, which burns the permit itself
            # at the effect boundary (live_transport.py, PERMIT_ALREADY_CONSUMED).
            self.consume_on_fetch.consume(permit, intent)
        if self.error is not None:
            raise self.error
        assert self.result is not None
        return self.result


def make_intent() -> OperationIntent:
    return OperationIntent(
        engagement_id="eng-adapter-test",
        method="GET",
        url="https://target.example.com/api/items",
        operation_class=OperationClass.READ_ONLY,
        purpose="adapter test",
    )


def populated_result(**overrides) -> TransportResult:
    fields: dict[str, object] = {
        "status": 200,
        "headers": {"Content-Type": "application/json", "X-Trace": "abc123"},
        "body": b'{"items":[1,2,3]}',
        "body_bytes": 17,
        "body_bytes_discarded": 0,
        "truncated": False,
        "elapsed_ms": 12.5,
        "network_request_sent": True,
        "redirect_location": None,
        "destination_origin": "https://target.example.com:443",
        "method": "GET",
        "pinned_addresses": ("93.184.216.34",),
        "permit_id": "permit-adapter-test",
        "operation_id": OPERATION_ID,
    }
    fields.update(overrides)
    return TransportResult(**fields)  # type: ignore[arg-type]


class AdapterTestCase(unittest.TestCase):
    def run_execute(
        self,
        runtime: LiveHttpRuntime,
        intent: OperationIntent | None = None,
    ) -> RuntimeExchange:
        with dispatch_grant(GRANT), operation_scope(OPERATION_ID):
            return runtime.execute(intent or make_intent())


class GrantAndIdentityTests(AdapterTestCase):
    def test_requires_dispatch_grant(self) -> None:
        authority = FakeAuthority()
        transport = FakeTransport(populated_result())
        runtime = LiveHttpRuntime(transport, permit_authority=authority)

        with self.assertRaises(DispatchDenied):
            runtime.execute(make_intent())

        # The denial happens before identity is read and before any permit is
        # requested, so a direct call cannot even learn whether an operation is
        # in scope.
        self.assertEqual(authority.issue_calls, [])
        self.assertEqual(transport.fetch_calls, [])

    def test_requires_operation_identity(self) -> None:
        authority = FakeAuthority()
        transport = FakeTransport(populated_result())
        runtime = LiveHttpRuntime(transport, permit_authority=authority)

        with dispatch_grant(GRANT):
            with self.assertRaises(LiveRuntimeRefused) as caught:
                runtime.execute(make_intent())

        self.assertIn("operation identity", str(caught.exception))
        self.assertEqual(authority.issue_calls, [])
        self.assertEqual(transport.fetch_calls, [])


class ResponseShapeTests(AdapterTestCase):
    def test_response_shape_is_complete(self) -> None:
        authority = FakeAuthority()
        transport = FakeTransport(populated_result())
        runtime = LiveHttpRuntime(transport, permit_authority=authority)

        exchange = self.run_execute(runtime)

        self.assertIsInstance(exchange, RuntimeExchange)
        self.assertEqual(exchange.request["method"], "GET")
        self.assertEqual(exchange.request["url"], "https://target.example.com/api/items")
        self.assertEqual(exchange.request["operation_id"], OPERATION_ID)
        self.assertEqual(exchange.request["network"], "sent")
        self.assertEqual(exchange.request["headers"], {})
        self.assertEqual(
            set(exchange.request),
            {
                "method",
                "url",
                "operation_id",
                "headers",
                "network",
                "request_body_sha256",
                "request_body_bytes",
                "rollback_plan",
            },
        )

        response = exchange.response
        required = {
            "status",
            "headers",
            "body",
            "body_encoding_replaced",
            "body_bytes",
            "body_bytes_discarded",
            "content_encoding",
            "content_decoded",
            "content_decode_applied",
            "content_decode_error",
            "content_decode_error_detail",
            "decoded_body_bytes",
            "truncated",
            "elapsed_ms",
            "network_request_sent",
            "redirect_location",
            "destination_origin",
            "pinned_addresses",
            "permit_id",
            "operation_id",
            "redacted",
            "unredacted_target_output",
        }
        self.assertEqual(set(response), required)
        self.assertEqual(response["status"], 200)
        self.assertEqual(
            response["headers"],
            {"content-type": "application/json", "x-trace": "abc123"},
        )
        self.assertEqual(response["body"], '{"items":[1,2,3]}')
        self.assertFalse(response["body_encoding_replaced"])
        self.assertEqual(response["body_bytes"], 17)
        self.assertEqual(response["body_bytes_discarded"], 0)
        self.assertFalse(response["truncated"])
        self.assertEqual(response["content_encoding"], "identity")
        self.assertFalse(response["content_decoded"])
        self.assertEqual(response["content_decode_applied"], [])
        self.assertEqual(response["content_decode_error"], "")
        self.assertEqual(response["decoded_body_bytes"], 17)
        self.assertEqual(response["elapsed_ms"], 12.5)
        self.assertTrue(response["network_request_sent"])
        self.assertIsNone(response["redirect_location"])
        self.assertEqual(
            response["destination_origin"], "https://target.example.com:443"
        )
        self.assertEqual(response["pinned_addresses"], ["93.184.216.34"])
        self.assertEqual(response["permit_id"], "permit-adapter-test")
        self.assertEqual(response["operation_id"], OPERATION_ID)

    def test_gzip_response_is_decoded_before_utf8_projection(self) -> None:
        import gzip

        body = b'{"message":"compressed response"}'
        compressed = gzip.compress(body)
        runtime = LiveHttpRuntime(
            FakeTransport(
                populated_result(
                    headers={
                        "Content-Type": "application/json",
                        "Content-Encoding": "gzip",
                    },
                    body=compressed,
                    body_bytes=len(compressed),
                )
            ),
            permit_authority=FakeAuthority(),
        )
        response = self.run_execute(runtime).response
        self.assertEqual(response["body"], body.decode("utf-8"))
        self.assertEqual(response["content_encoding"], "gzip")
        self.assertTrue(response["content_decoded"])
        self.assertEqual(response["content_decode_applied"], ["gzip"])
        self.assertEqual(response["body_bytes"], len(compressed))
        self.assertEqual(response["decoded_body_bytes"], len(body))

    def test_unsupported_content_coding_is_reported_and_raw_body_kept(self) -> None:
        runtime = LiveHttpRuntime(
            FakeTransport(
                populated_result(
                    headers={"Content-Encoding": "br"},
                    body=b"raw-br-body",
                    body_bytes=11,
                )
            ),
            permit_authority=FakeAuthority(),
        )
        response = self.run_execute(runtime).response
        self.assertFalse(response["content_decoded"])
        self.assertEqual(response["content_decode_error"], "UNSUPPORTED_CONTENT_CODING")
        self.assertEqual(response["body"], "raw-br-body")

    def test_invalid_utf8_is_replaced_and_flagged(self) -> None:
        runtime = LiveHttpRuntime(
            FakeTransport(populated_result(body=b"ok\xffbad", body_bytes=6)),
            permit_authority=FakeAuthority(),
        )

        response = self.run_execute(runtime).response

        self.assertTrue(response["body_encoding_replaced"])
        self.assertEqual(response["body"], "ok\ufffdbad")
        # body_bytes remains the retained wire length, not the decoded length.
        self.assertEqual(response["body_bytes"], 6)

    def test_no_network_marker_when_not_sent(self) -> None:
        runtime = LiveHttpRuntime(
            FakeTransport(populated_result(network_request_sent=False,
                                           status=200)),
            permit_authority=FakeAuthority(),
        )

        exchange = self.run_execute(runtime)

        self.assertEqual(exchange.request["network"], "capability_not_exercised")
        self.assertFalse(exchange.response["network_request_sent"])


class PermitTests(AdapterTestCase):
    def test_permit_is_not_double_consumed(self) -> None:
        authority = FakeAuthority()
        transport = FakeTransport(populated_result())
        runtime = LiveHttpRuntime(transport, permit_authority=authority)

        self.run_execute(runtime)

        self.assertEqual(len(authority.issue_calls), 1)
        self.assertEqual(authority.issue_calls[0][0], OPERATION_ID)
        # Load-bearing: the adapter never calls consume. The transport owns the
        # effect-boundary check, and burning the permit here would make its own
        # single-use bookkeeping unreachable.
        self.assertEqual(authority.consume_calls, [])

    def test_transport_side_consumption_is_the_only_consumption(self) -> None:
        authority = FakeAuthority()
        transport = FakeTransport(
            populated_result(), consume_on_fetch=authority
        )
        runtime = LiveHttpRuntime(transport, permit_authority=authority)

        self.run_execute(runtime)

        self.assertEqual(len(authority.issue_calls), 1)
        # Exactly one consume, performed by the transport double. If the
        # adapter also consumed, this would be 2.
        self.assertEqual(len(authority.consume_calls), 1)

    def test_permit_is_issued_for_the_scoped_operation(self) -> None:
        authority = FakeAuthority()
        runtime = LiveHttpRuntime(
            FakeTransport(populated_result(operation_id="some-other-operation")),
            permit_authority=authority,
        )

        with dispatch_grant(GRANT), operation_scope("some-other-operation"):
            exchange = runtime.execute(make_intent())

        # The adapter reports the identity that was actually in scope, not a
        # constant and not something it invented.
        self.assertEqual(authority.issue_calls[0][0], "some-other-operation")
        self.assertEqual(exchange.request["operation_id"], "some-other-operation")
        self.assertEqual(exchange.response["operation_id"], "some-other-operation")

    def test_permit_for_another_operation_is_refused(self) -> None:
        class WrongOperationAuthority(FakeAuthority):
            def issue(self, operation_id, intent):
                permit = super().issue(operation_id, intent)
                return EgressPermit(
                    permit_id=permit.permit_id,
                    operation_id="a-different-operation",
                    engagement_id=permit.engagement_id,
                    method=permit.method,
                    destination=permit.destination,
                    issued_at=permit.issued_at,
                    ttl_seconds=permit.ttl_seconds,
                    fingerprint=permit.fingerprint,
                )

        transport = FakeTransport(populated_result())
        runtime = LiveHttpRuntime(transport, permit_authority=WrongOperationAuthority())

        with self.assertRaises(LiveRuntimeRefused) as caught:
            self.run_execute(runtime)

        self.assertIn("different operation", str(caught.exception))
        self.assertEqual(transport.fetch_calls, [])

    def test_result_for_another_operation_is_refused(self) -> None:
        runtime = LiveHttpRuntime(
            FakeTransport(populated_result(operation_id="a-different-operation")),
            permit_authority=FakeAuthority(),
        )

        with self.assertRaises(LiveRuntimeRefused) as caught:
            self.run_execute(runtime)

        self.assertIn("different operation", str(caught.exception))


class RedirectTests(AdapterTestCase):
    def test_redirect_is_not_followed(self) -> None:
        authority = FakeAuthority()
        transport = FakeTransport(
            populated_result(
                status=302,
                headers={"Location": "https://target.example.com/login"},
                body=b"",
                body_bytes=0,
                redirect_location="https://target.example.com/login",
            )
        )
        runtime = LiveHttpRuntime(transport, permit_authority=authority)

        exchange = self.run_execute(runtime)

        self.assertEqual(exchange.response["status"], 302)
        self.assertEqual(
            exchange.response["redirect_location"],
            "https://target.example.com/login",
        )
        # One request, one result. The next hop needs its own permit.
        self.assertEqual(len(transport.fetch_calls), 1)
        self.assertEqual(len(authority.issue_calls), 1)


class RedactionTests(AdapterTestCase):
    def test_unredacted_output_is_flagged(self) -> None:
        runtime = LiveHttpRuntime(
            FakeTransport(
                populated_result(
                    headers={"Set-Cookie": "session=supersecret"},
                    body=b"token=supersecret",
                    body_bytes=18,
                )
            ),
            permit_authority=FakeAuthority(),
        )

        response = self.run_execute(runtime).response

        self.assertFalse(response["redacted"])
        self.assertTrue(response["unredacted_target_output"])
        self.assertEqual(response["headers"]["set-cookie"], "session=supersecret")
        self.assertEqual(response["body"], "token=supersecret")

    def test_redactor_is_applied(self) -> None:
        calls: list[str] = []

        def redactor(value: str) -> str:
            calls.append(value)
            return value.replace("supersecret", "[REDACTED]")

        runtime = LiveHttpRuntime(
            FakeTransport(
                populated_result(
                    headers={
                        "Set-Cookie": "session=supersecret",
                        "Location": "https://target.example.com/next?t=supersecret",
                    },
                    body=b"token=supersecret",
                    body_bytes=18,
                    status=302,
                    redirect_location=(
                        "https://target.example.com/next?t=supersecret"
                    ),
                )
            ),
            permit_authority=FakeAuthority(),
            redactor=redactor,
        )

        response = self.run_execute(runtime).response

        self.assertTrue(response["redacted"])
        self.assertFalse(response["unredacted_target_output"])
        self.assertEqual(response["body"], "token=[REDACTED]")
        self.assertEqual(response["headers"]["set-cookie"], "session=[REDACTED]")
        # The Location header is duplicated into redirect_location, so leaving
        # one copy raw would defeat the redaction claim.
        self.assertEqual(
            response["headers"]["location"],
            "https://target.example.com/next?t=[REDACTED]",
        )
        self.assertEqual(
            response["redirect_location"],
            "https://target.example.com/next?t=[REDACTED]",
        )
        # Body plus two header values plus the redirect copy.
        self.assertEqual(len(calls), 4)


class FailureTests(AdapterTestCase):
    def test_transport_exception_becomes_runtime_refusal(self) -> None:
        runtime = LiveHttpRuntime(
            FakeTransport(error=ValueError("sender exploded with token=abc")),
            permit_authority=FakeAuthority(),
        )

        with self.assertRaises(LiveRuntimeRefused) as caught:
            self.run_execute(runtime)

        message = str(caught.exception)
        self.assertIn("ValueError", message)
        # Not a response, and certainly not a 200.
        self.assertNotIsInstance(caught.exception, RuntimeExchange)
        self.assertIn("transport fetch failed", message)
        # Attacker-adjacent text must not be copied into the durable error
        # record; only the cause class is named.
        self.assertNotIn("sender exploded", message)
        self.assertNotIn("token=abc", message)

    def test_transport_refusal_keeps_the_reason_code(self) -> None:
        refusal = LiveTransportRefused(
            RefusalReason.OPERATION_NOT_RECORDED,
            "no durable operation record for op-9f1c-adapter-test",
        )
        runtime = LiveHttpRuntime(
            FakeTransport(error=refusal), permit_authority=FakeAuthority()
        )

        with self.assertRaises(LiveRuntimeRefused) as caught:
            self.run_execute(runtime)

        message = str(caught.exception)
        self.assertIn("LiveTransportRefused", message)
        self.assertIn("OPERATION_NOT_RECORDED", message)

    def test_issuance_failure_is_wrapped_and_blocks_fetch(self) -> None:
        authority = FakeAuthority(error=PermissionError("not in scope"))
        transport = FakeTransport(populated_result())
        runtime = LiveHttpRuntime(transport, permit_authority=authority)

        with self.assertRaises(LiveRuntimeRefused) as caught:
            self.run_execute(runtime)

        self.assertIn("permit issuance failed", str(caught.exception))
        self.assertIn("PermissionError", str(caught.exception))
        self.assertEqual(transport.fetch_calls, [])

    def test_non_result_return_is_refused(self) -> None:
        transport = FakeTransport(populated_result())
        transport.result = {"status": 200}  # type: ignore[assignment]
        runtime = LiveHttpRuntime(transport, permit_authority=FakeAuthority())

        with self.assertRaises(LiveRuntimeRefused) as caught:
            self.run_execute(runtime)

        self.assertIn("TransportResult", str(caught.exception))


class ConstructionTests(unittest.TestCase):
    def test_construction_rejects_bad_dependencies(self) -> None:
        class NoFetch:
            pass

        class NoIssue:
            def consume(self, permit, intent):  # pragma: no cover - not called
                raise AssertionError("must not be called")

        with self.assertRaises(TypeError) as caught:
            LiveHttpRuntime(NoFetch(), permit_authority=FakeAuthority())
        self.assertIn("fetch", str(caught.exception))

        with self.assertRaises(TypeError) as caught:
            LiveHttpRuntime(FakeTransport(populated_result()), permit_authority=NoIssue())
        self.assertIn("issue", str(caught.exception))

        with self.assertRaises(TypeError) as caught:
            LiveHttpRuntime(
                FakeTransport(populated_result()),
                permit_authority=FakeAuthority(),
                redactor="not-callable",  # type: ignore[arg-type]
            )
        self.assertIn("redactor", str(caught.exception))


class DisabledPathTests(AdapterTestCase):
    def test_real_transport_still_cannot_be_constructed_while_disabled(self) -> None:
        self.assertIs(LIVE_TRANSPORT_ENABLED, True)

        class MinimalStore:
            def get_engagement(self, engagement_id):  # pragma: no cover
                raise AssertionError("must not be reached while disabled")

        with mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", False
        ):
            with self.assertRaises(LiveTransportDisabled):
                LiveTransport(
                    store=MinimalStore(),
                    activate=ACTIVATION_TOKEN,
                    allowed_cidrs_or_hosts=("93.184.216.0/24",),
                )

            # The real issuer refuses before any other check too, so an adapter
            # wired to production dependencies cannot obtain a permit.
            issuer = LivePermitIssuer(
                store=MinimalStore(), scope_validator=lambda intent, target: True
            )
            transport = FakeTransport(populated_result())
            runtime = LiveHttpRuntime(transport, permit_authority=issuer)

            with self.assertRaises(LiveRuntimeRefused) as caught:
                self.run_execute(runtime)

        self.assertIn("LiveTransportDisabled", str(caught.exception))
        self.assertEqual(transport.fetch_calls, [])


if __name__ == "__main__":
    unittest.main()
