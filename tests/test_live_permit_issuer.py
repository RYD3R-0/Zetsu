"""Offline tests for the inert live permit issuer.

These tests never touch the network. The issuer is a seam, not a capability:
its load-bearing property is that it refuses while the source flag is off, and
that a permit it does issue still passes through every existing transport gate
rather than around them.

Where a test needs a durable operation record, the test writes one explicitly,
standing in for the ``ExecutionEngine`` wiring that does not exist yet. No test
asserts that the issuer creates that record; the opposite is asserted, because
issuance alone is not provenance.
"""
from __future__ import annotations

import ast
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from research_core.authority import operation_fingerprint
from research_core.domain import (
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyOutcome,
    ScopeRule,
)
from research_core.egress import EgressDenied
from research_core.live_transport import (
    ACTIVATION_TOKEN,
    LIVE_TRANSPORT_ENABLED,
    LivePermitIssuer,
    LiveTransport,
    LiveTransportDisabled,
    LiveTransportRefused,
    RefusalReason,
)
from research_core.store import Store

PUBLIC_ADDRESS = "93.184.216.34"
ALLOWLIST = ("93.184.216.0/24",)
TARGET_URL = "https://target.example.com/api/items"
MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "research_core"
    / "live_transport.py"
)


class IssuerTestBase(unittest.TestCase):
    """Builds a real active Engagement and a real (inert) issuer."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "live-permit-issuer",
            [
                ScopeRule.from_origin(
                    "https://target.example.com",
                    source_reference="issuer-test",
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.validator_calls: list[tuple[OperationIntent, object]] = []
        self.scope_allowed: object = True
        self.issuer = self.make_issuer()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def make_issuer(self, **overrides) -> LivePermitIssuer:
        kwargs = {
            "store": self.store,
            "scope_validator": self.scope_validator,
            "ttl_seconds": 30.0,
        }
        kwargs.update(overrides)
        return LivePermitIssuer(**kwargs)

    def scope_validator(self, intent: OperationIntent, target: object) -> object:
        self.validator_calls.append((intent, target))
        return self.scope_allowed

    def intent(
        self,
        *,
        url: str = TARGET_URL,
        method: str = "GET",
        operation_class: OperationClass = OperationClass.READ_ONLY,
        engagement_id: str | None = None,
    ) -> OperationIntent:
        return OperationIntent(
            engagement_id or self.engagement_id,
            method,
            url,
            operation_class,
            "live permit issuer fixture",
        )

    def enable_transport(self) -> None:
        """Patch the source flag on for this test only.

        Production has no such seam: the flag is a source constant read at call
        time, and no argument or store value can set it.
        """
        patcher = mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", True
        )
        patcher.start()
        self.addCleanup(patcher.stop)


class DisabledByDefaultTests(IssuerTestBase):
    def test_issuer_refuses_while_transport_disabled(self) -> None:
        """The load-bearing test: no permit exists while the flag is off."""
        self.assertIs(LIVE_TRANSPORT_ENABLED, True)
        # An otherwise-empty operation id is passed on purpose: the flag check
        # must run first, so the refusal is TRANSPORT_DISABLED, not ValueError.
        with mock.patch(
            "research_core.live_transport.LIVE_TRANSPORT_ENABLED", False
        ):
            with self.assertRaises(LiveTransportDisabled) as raised:
                self.issuer.issue("", self.intent())
        self.assertEqual(
            raised.exception.reason, RefusalReason.TRANSPORT_DISABLED
        )
        message = str(raised.exception)
        self.assertIn("LIVE_TRANSPORT_ENABLED", message)
        self.assertIn("disabled", message)
        # The activation token is an acknowledgement, not a secret to echo.
        self.assertNotIn(ACTIVATION_TOKEN, message)
        self.assertEqual(self.validator_calls, [])

    def test_truthy_non_boolean_flag_does_not_enable(self) -> None:
        """Only the boolean True counts, mirroring the transport's own gate."""
        for value in (1, "yes", "True", object()):
            with self.subTest(value=repr(value)):
                with mock.patch(
                    "research_core.live_transport.LIVE_TRANSPORT_ENABLED", value
                ):
                    with self.assertRaises(LiveTransportDisabled):
                        self.issuer.issue("op-1", self.intent())
        self.assertEqual(self.validator_calls, [])


class IssuanceRefusalTests(IssuerTestBase):
    def test_issuer_refuses_out_of_scope_destination(self) -> None:
        self.enable_transport()
        self.scope_allowed = False
        with self.assertRaises(LiveTransportRefused) as raised:
            self.issuer.issue("op-out-of-scope", self.intent())
        self.assertEqual(raised.exception.reason, RefusalReason.PERMIT_REJECTED)
        self.assertIn("not in current scope", str(raised.exception))
        self.assertEqual(len(self.validator_calls), 1)

    def test_falsy_validator_results_are_refused(self) -> None:
        self.enable_transport()
        for value in (None, False, 0, "", [], {}):
            with self.subTest(value=repr(value)):
                issuer = self.make_issuer(
                    scope_validator=lambda intent, target, value=value: value
                )
                with self.assertRaises(LiveTransportRefused) as raised:
                    issuer.issue("op-falsy", self.intent())
                self.assertEqual(
                    raised.exception.reason, RefusalReason.PERMIT_REJECTED
                )

    def test_validator_exception_fails_closed(self) -> None:
        self.enable_transport()

        def broken(intent, target):
            raise RuntimeError("scope service unavailable")

        issuer = self.make_issuer(scope_validator=broken)
        with self.assertRaises(LiveTransportRefused) as raised:
            issuer.issue("op-broken", self.intent())
        self.assertEqual(raised.exception.reason, RefusalReason.PERMIT_REJECTED)
        self.assertIn("RuntimeError", str(raised.exception))

    def test_issuer_refuses_reserved_mock_destination(self) -> None:
        self.enable_transport()
        for url in (
            "https://app.example.test/api/x",
            "http://localhost:3000/api/x",
            "http://127.0.0.1:8080/api/x",
            "http://10.1.2.3/api/x",
        ):
            with self.subTest(url=url):
                with self.assertRaises(LiveTransportRefused) as raised:
                    self.issuer.issue("op-mock", self.intent(url=url))
                self.assertEqual(
                    raised.exception.reason,
                    RefusalReason.RESERVED_MOCK_DESTINATION,
                )
        # Destination structure is refused before the injected scope decision,
        # so a permissive validator never gets a chance to approve it.
        self.assertEqual(self.validator_calls, [])

    def test_issuer_refuses_userinfo_and_fragment(self) -> None:
        self.enable_transport()
        for url, reason in (
            (
                "https://user:pass@target.example.com/api/items",
                RefusalReason.USERINFO_PRESENT,
            ),
            (
                "https://target.example.com/api/items#fragment",
                RefusalReason.FRAGMENT_PRESENT,
            ),
            (
                "ftp://target.example.com/api/items",
                RefusalReason.DESTINATION_MALFORMED,
            ),
        ):
            with self.subTest(url=url):
                with self.assertRaises(LiveTransportRefused) as raised:
                    self.issuer.issue("op-bad-url", self.intent(url=url))
                self.assertEqual(raised.exception.reason, reason)
        self.assertEqual(self.validator_calls, [])

    def test_issuer_refuses_empty_operation_id(self) -> None:
        self.enable_transport()
        for value in ("", "   ", None, 123, b"op-bytes"):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    self.issuer.issue(value, self.intent())  # type: ignore[arg-type]
        self.assertEqual(self.validator_calls, [])

    def test_issuer_refuses_non_read_only_intents(self) -> None:
        self.enable_transport()
        for method in ("POST", "PUT", "PATCH", "DELETE"):
            with self.subTest(method=method):
                with self.assertRaises(LiveTransportRefused) as raised:
                    self.issuer.issue(
                        "op-write", self.intent(method=method)
                    )
                self.assertEqual(
                    raised.exception.reason, RefusalReason.METHOD_NOT_READ_ONLY
                )
        with self.assertRaises(LiveTransportRefused) as raised:
            self.issuer.issue(
                "op-state",
                self.intent(operation_class=OperationClass.STATE_CHANGING),
            )
        self.assertEqual(
            raised.exception.reason, RefusalReason.OPERATION_CLASS_NOT_READ_ONLY
        )
        self.assertEqual(self.validator_calls, [])


class TransportAcceptanceTests(IssuerTestBase):
    def test_issued_permit_is_accepted_by_transport_validation(self) -> None:
        """A permit reaches the sender without any live network.

        The sender is a sentinel that raises instead of connecting, so reaching
        it proves every permit-shaped gate passed and no request was made.
        """
        self.enable_transport()
        intent = self.intent()
        permit = self.issuer.issue("op-accepted", intent)

        self.assertEqual(permit.engagement_id, intent.engagement_id)
        self.assertEqual(permit.operation_id, "op-accepted")
        self.assertEqual(permit.method, "GET")
        self.assertEqual(permit.destination, "https://target.example.com:443")
        self.assertEqual(permit.fingerprint, operation_fingerprint(intent))
        self.assertGreater(permit.ttl_seconds, 0)
        self.assertTrue(permit.permit_id)

        class SenderReached(RuntimeError):
            pass

        class SentinelSender:
            def __init__(self) -> None:
                self.calls = 0

            def __call__(self, request):
                self.calls += 1
                raise SenderReached("sender stage reached; no packet was sent")

        sender = SentinelSender()
        transport = LiveTransport(
            self.store,
            activate=ACTIVATION_TOKEN,
            permit_authority=self.issuer,
            resolver=lambda host: (PUBLIC_ADDRESS,),
            allowed_cidrs_or_hosts=ALLOWLIST,
            sender=sender,
        )

        # Issuance is not provenance: without a durable PREPARED record the
        # transport still refuses, and the sender is never reached.
        with self.assertRaises(LiveTransportRefused) as unrecorded:
            transport.fetch(intent, permit=permit)
        self.assertEqual(
            unrecorded.exception.reason, RefusalReason.OPERATION_NOT_RECORDED
        )
        self.assertEqual(sender.calls, 0)

        # Stand in for the record ExecutionEngine writes before dispatch. This
        # is test setup, not issuer behaviour; see the module docstring.
        self.store.record_execution(
            operation_id=permit.operation_id,
            intent={
                "engagement_id": intent.engagement_id,
                "method": intent.method.upper(),
                "url": intent.url,
                "operation_class": intent.operation_class.value,
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="issuer transport-acceptance fixture",
            evidence_id=None,
        )

        # The same permit was never burned by the first refusal, so it now
        # passes permit validation, store-state validation, configuration, and
        # authority consumption, and dies only at the injected sender.
        with self.assertRaises(SenderReached):
            transport.fetch(intent, permit=permit)
        self.assertEqual(sender.calls, 1)

    def test_issuer_requires_an_active_approved_engagement(self) -> None:
        self.enable_transport()
        draft = self.store.create_engagement("draft-only")
        draft_intent = self.intent(engagement_id=draft.engagement_id)
        with self.assertRaises(LiveTransportRefused) as raised:
            self.issuer.issue("op-draft", draft_intent)
        self.assertEqual(
            raised.exception.reason, RefusalReason.ENGAGEMENT_NOT_ACTIVE
        )
        # The injected scope decision runs before the store read (see
        # ``issue``'s documented refusal order); it is not a substitute for
        # the current Engagement check.
        self.assertEqual(len(self.validator_calls), 1)
        self.assertIs(self.validator_calls[0][0], draft_intent)


class ConsumptionTests(IssuerTestBase):
    def test_consume_is_single_use(self) -> None:
        self.enable_transport()
        intent = self.intent()
        permit = self.issuer.issue("op-single", intent)
        self.issuer.consume(permit, intent)
        with self.assertRaises(EgressDenied) as raised:
            self.issuer.consume(permit, intent)
        self.assertIn("already consumed", str(raised.exception))

    def test_consume_rejects_fingerprint_mismatch(self) -> None:
        self.enable_transport()
        intent = self.intent()
        permit = self.issuer.issue("op-fingerprint", intent)
        other = self.intent(url="https://target.example.com/api/other")
        self.assertNotEqual(
            operation_fingerprint(other), operation_fingerprint(intent)
        )
        with self.assertRaises(EgressDenied) as raised:
            self.issuer.consume(permit, other)
        self.assertIn("fingerprint", str(raised.exception))
        # A refused presentation does not destroy the permit: only a fully
        # validated presentation burns it.
        self.issuer.consume(permit, intent)

    def test_consume_rejects_altered_permit(self) -> None:
        self.enable_transport()
        intent = self.intent()
        permit = self.issuer.issue("op-altered", intent)
        altered = replace(permit, destination="https://other.example.com:443")
        with self.assertRaises(EgressDenied) as raised:
            self.issuer.consume(altered, intent)
        self.assertIn("Unknown or altered", str(raised.exception))

    def test_consume_rechecks_engagement_and_expiry(self) -> None:
        self.enable_transport()
        intent = self.intent()
        permit = self.issuer.issue("op-engagement", intent)

        other_engagement = self.store.create_engagement("issuer-other")
        other_intent = self.intent(
            engagement_id=other_engagement.engagement_id
        )
        with self.assertRaises(EgressDenied) as wrong_engagement:
            self.issuer.consume(permit, other_intent)
        self.assertIn("another Engagement", str(wrong_engagement.exception))

        short_lived = self.make_issuer(ttl_seconds=0.001)
        short_permit = short_lived.issue("op-expiry", intent)
        time.sleep(0.01)
        with self.assertRaises(EgressDenied) as expired:
            short_lived.consume(short_permit, intent)
        self.assertIn("expired", str(expired.exception))


class ModuleBoundaryTests(unittest.TestCase):
    def test_module_still_cannot_reach_network(self) -> None:
        source = MODULE_PATH.read_text(encoding="utf-8")
        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)

        forbidden_roots = {
            "socket",
            "ssl",
            "http",
            "ftplib",
            "smtplib",
            "telnetlib",
            "xmlrpc",
            "requests",
            "httpx",
            "aiohttp",
            "urllib3",
            "dns",
            "paramiko",
        }
        offenders = sorted(
            name for name in imported if name.split(".")[0] in forbidden_roots
        )
        self.assertEqual(offenders, [], f"network-capable imports: {offenders}")
        for name in imported:
            if name == "urllib" or name.startswith("urllib."):
                self.assertEqual(name, "urllib.parse")

        # The source constant is enabled after the researcher-approved safety
        # review. The explicit activation token remains required, and the module
        # still contains no network client --- resolution and sending are injected.
        self.assertIn("LIVE_TRANSPORT_ENABLED = True", source)
        self.assertIs(LIVE_TRANSPORT_ENABLED, True)


if __name__ == "__main__":
    unittest.main()


class LiveEffectAuthorisationTests(unittest.TestCase):
    """DDR-07 must be enforced at the *live* permit boundary, not only the mock.

    Before this, `LivePermitIssuer` issued on scope and engagement state alone, so
    the tier model that the mock broker enforced was simply absent on the path that
    can reach a real target. These tests exercise the issuer with an effect
    authoriser attached, using the real store and no network.

    The module constant is flipped in-process for the duration of each test and
    restored afterwards, so the on-disk switch stays False and nothing here can
    send a request.
    """

    def setUp(self) -> None:
        import tempfile
        from pathlib import Path

        import research_core.live_transport as module
        from research_core.domain import ScopeRule
        from research_core.effect_authorisation import EffectAuthoriser
        from research_core.store import Store

        self.module = module
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "live-effect",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.previous_flag = module.LIVE_TRANSPORT_ENABLED
        module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore_flag)

        self.issuer = module.LivePermitIssuer(
            store=self.store,
            scope_validator=lambda intent, target: True,
            effect_authoriser=EffectAuthoriser(self.store),
            requester="researcher-1",
        )

    def _restore_flag(self) -> None:
        self.module.LIVE_TRANSPORT_ENABLED = self.previous_flag

    def _intent(self, *, purpose: str, url: str = "https://target.example.com/api/x",
                plan: str = ""):
        from research_core.domain import OperationClass, OperationIntent

        return OperationIntent(
            engagement_id=self.engagement_id,
            method="GET",
            url=url,
            operation_class=OperationClass.READ_ONLY,
            purpose=purpose,
            rollback_plan=plan,
        )

    def test_a_plain_read_only_operation_is_issued(self) -> None:
        permit = self.issuer.issue("op-ro", self._intent(purpose="read items"))
        self.assertTrue(permit.permit_id)

    def test_an_operation_with_no_established_effect_is_refused(self) -> None:
        """A read verb naming a mutation escalates, and without a plan is refused.

        The plain issuer would have issued this permit, which is the gap this
        closes.
        """
        from research_core.live_transport import LiveTransportRefused

        with self.assertRaises(LiveTransportRefused) as caught:
            self.issuer.issue("op-esc", self._intent(purpose="delete account"))
        self.assertIn("effect authorisation refused", str(caught.exception))

    def test_a_destructive_operation_needs_the_researchers_approval(self) -> None:
        from research_core.authority import operation_fingerprint
        from research_core.live_transport import LiveTransportRefused

        intent = self._intent(
            purpose="delete account", url="https://target.example.com/api/account",
            plan="restore from snapshot",
        )
        with self.assertRaises(LiveTransportRefused):
            self.issuer.issue("op-dest", intent)

        approval = self.store.create_approval(
            self.engagement_id,
            operation_id="op-dest",
            operation_fingerprint=operation_fingerprint(intent),
            policy_version=1,
            request={"operation": "op-dest"},
        )
        # The researcher approving their own operation is the decided policy.
        self.store.decide_approval(
            str(approval["approval_id"]), approved=True, approver="researcher-1"
        )
        permit = self.issuer.issue("op-dest", intent)
        self.assertTrue(permit.permit_id)

    def test_an_approval_does_not_transfer_to_a_different_operation(self) -> None:
        from research_core.authority import operation_fingerprint
        from research_core.live_transport import LiveTransportRefused

        first = self._intent(
            purpose="delete account", url="https://target.example.com/api/account",
            plan="restore from snapshot",
        )
        approval = self.store.create_approval(
            self.engagement_id,
            operation_id="op-a",
            operation_fingerprint=operation_fingerprint(first),
            policy_version=1,
            request={},
        )
        self.store.decide_approval(
            str(approval["approval_id"]), approved=True, approver="researcher-1"
        )
        other = self._intent(
            purpose="delete account",
            url="https://target.example.com/api/account/99",
            plan="restore from snapshot",
        )
        with self.assertRaises(LiveTransportRefused):
            self.issuer.issue("op-b", other)


class LiveProgramPolicyTests(unittest.TestCase):
    """A live permit cannot be minted outside a reviewed program's policy.

    This is the integration the earlier work left open: the policy parser and the
    live boundary existed, and nothing joined them. A pure scope lambda would pass
    these tests only if the policy layer were absent, which is the gap.
    """

    POLICY = """# Acme
## In scope
- target.example.com
## Rules
- Only GET and HEAD requests are permitted
- 2 requests per minute
- You must include header: X-Acme-Research
"""

    def setUp(self) -> None:
        import tempfile
        from pathlib import Path

        import research_core.live_transport as module
        from research_core.domain import ScopeRule
        from research_core.policy_enforcement import PolicyEnforcer
        from research_core.program_policy import ProgramPolicyIngestor
        from research_core.store import Store

        self.module = module
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "live-policy",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.ingestor = ProgramPolicyIngestor(self.store)
        self.enforcer = PolicyEnforcer(self.store)

        self.previous_flag = module.LIVE_TRANSPORT_ENABLED
        module.LIVE_TRANSPORT_ENABLED = True
        self.addCleanup(self._restore_flag)

        self.issuer = module.LivePermitIssuer(
            store=self.store,
            scope_validator=lambda intent, target: True,
            policy_enforcer=self.enforcer,
        )

    def _restore_flag(self) -> None:
        self.module.LIVE_TRANSPORT_ENABLED = self.previous_flag

    def _review(self) -> None:
        policy = self.ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Acme",
            source_reference="https://acme.example/policy",
            text=self.POLICY,
        )
        self.ingestor.review(
            policy["policy_id"],
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="Reviewed.",
        )

    def _intent(self, headers=(("X-Acme-Research", "zetsu"),)):
        from research_core.domain import OperationClass, OperationIntent

        return OperationIntent(
            engagement_id=self.engagement_id,
            method="GET",
            url="https://target.example.com/api/items",
            operation_class=OperationClass.READ_ONLY,
            purpose="read items",
            request_headers=tuple(headers),
        )

    def test_without_a_reviewed_policy_no_permit_is_issued(self) -> None:
        from research_core.live_transport import LiveTransportRefused

        with self.assertRaises(LiveTransportRefused) as caught:
            self.issuer.issue("op-1", self._intent())
        self.assertIn("program policy refused", str(caught.exception))

    def test_with_a_reviewed_policy_the_permit_is_issued(self) -> None:
        self._review()
        permit = self.issuer.issue("op-1", self._intent())
        self.assertTrue(permit.permit_id)

    def test_a_request_missing_the_required_header_is_refused(self) -> None:
        self._review()
        from research_core.live_transport import LiveTransportRefused

        with self.assertRaises(LiveTransportRefused) as caught:
            self.issuer.issue("op-1", self._intent(headers=()))
        self.assertIn("X-Acme-Research", str(caught.exception))

    def test_the_rate_limit_is_enforced_through_the_issuer(self) -> None:
        self._review()
        from research_core.live_transport import LiveTransportRefused

        for index in range(2):
            self.issuer.issue(f"op-{index}", self._intent())
            self.enforcer.record_request(
                self.engagement_id, origin="https://target.example.com:443"
            )
        with self.assertRaises(LiveTransportRefused):
            self.issuer.issue("op-over", self._intent())
