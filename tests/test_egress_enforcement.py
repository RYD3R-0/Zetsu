"""The egress broker must refuse anything that is not an authorised mock target.

This is the boundary that would stand between Zetsu and a real target. It is
tested here in mock scope because the refusal behaviour is what makes enabling a
live target a deliberate act rather than an accident.

The important property is not that a valid mock request is allowed. It is that
every other combination is refused: an unapproved policy decision, a
non-reserved destination, an out-of-scope host, an excluded host, a public IP
literal, and an unresolvable scope.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import (
    OperationClass,
    OperationIntent,
    PolicyDecision,
    PolicyOutcome,
    ScopeRule,
    ScopeStatus,
    TestingEligibility,
)
from research_core.egress import EgressDenied, LocalEgressBroker, is_local_mock_destination
from research_core.store import Store

ELIGIBLE = TestingEligibility.ELIGIBLE_FOR_ACTIVE_TESTING
NOT_ELIGIBLE = TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING


def _allow() -> PolicyDecision:
    return PolicyDecision(
        PolicyOutcome.ALLOW, "allow fixture", ScopeStatus.IN_SCOPE, ELIGIBLE, 1
    )


def _deny() -> PolicyDecision:
    return PolicyDecision(
        PolicyOutcome.DENY, "deny fixture", ScopeStatus.OUT_OF_SCOPE, NOT_ELIGIBLE, 1
    )


class LocalDestinationTests(unittest.TestCase):
    def test_reserved_mock_hosts_are_local(self) -> None:
        for url in (
            "https://app.example.test/api/x",
            "http://localhost:3000/x",
            "http://127.0.0.1:8080/x",
            "http://[::1]:9000/x",
            "http://10.1.2.3/x",
            "http://192.168.0.5/x",
        ):
            self.assertTrue(is_local_mock_destination(url), url)

    def test_public_and_named_hosts_are_not_local(self) -> None:
        for url in (
            "https://evil.example.com/x",
            "https://juice-shop.local:3000/rest/user/login",
            "http://8.8.8.8/x",
            "https://1.1.1.1/x",
            # A .test host is only local by suffix; a lookalike is not.
            "https://example.test.evil.com/x",
        ):
            self.assertFalse(is_local_mock_destination(url), url)


class EgressBrokerRefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "egress",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="egress"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id, f"ACTIVATE {self.engagement.engagement_id}"
        )
        self.broker = LocalEgressBroker(self.store)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _intent(self, url: str, method: str = "GET") -> OperationIntent:
        return OperationIntent(
            self.engagement.engagement_id,
            method,
            url,
            OperationClass.READ_ONLY,
            "egress fixture",
        )

    def test_in_scope_mock_destination_is_allowed(self) -> None:
        permit = self.broker.authorize(
            "op-1", self._intent("https://app.example.test/api/x"), _allow()
        )
        self.assertEqual(permit.engagement_id, self.engagement.engagement_id)
        self.assertEqual(permit.operation_id, "op-1")

    def test_policy_deny_is_refused_even_for_an_in_scope_host(self) -> None:
        with self.assertRaises(EgressDenied) as raised:
            self.broker.authorize(
                "op-2", self._intent("https://app.example.test/api/x"), _deny()
            )
        self.assertIn("not ALLOW", str(raised.exception))

    def test_public_host_is_refused(self) -> None:
        with self.assertRaises(EgressDenied):
            self.broker.authorize(
                "op-3", self._intent("https://evil.example.com/x"), _allow()
            )

    def test_real_target_host_is_refused(self) -> None:
        """A live target requires the broker to change, not just a scope rule."""
        with self.assertRaises(EgressDenied) as raised:
            self.broker.authorize(
                "op-4",
                self._intent("https://juice-shop.local:3000/rest/user/login"),
                _allow(),
            )
        self.assertIn("not a reserved local mock destination", str(raised.exception))

    def test_private_ip_outside_scope_is_refused(self) -> None:
        with self.assertRaises(EgressDenied) as raised:
            self.broker.authorize(
                "op-5", self._intent("http://127.0.0.1:8080/x"), _allow()
            )
        self.assertIn("outside current scope", str(raised.exception))

    def test_allowed_mock_host_outside_scope_is_refused(self) -> None:
        # Reserved-local but not covered by any scope rule.
        with self.assertRaises(EgressDenied) as raised:
            self.broker.authorize(
                "op-6", self._intent("https://other.example.test/x"), _allow()
            )
        self.assertIn("outside current scope", str(raised.exception))

    def test_excluded_host_is_refused(self) -> None:
        # Strict target focus allows one active engagement per store, so use an
        # isolated store whose only rule is an exclusion.
        from dataclasses import replace

        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            rule = ScopeRule.from_origin(
                "https://app.example.test", source_reference="exclusion"
            )
            engagement = store.create_engagement(
                "egress-excluded", [replace(rule, excluded=True)]
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            broker = LocalEgressBroker(store)
            with self.assertRaises(EgressDenied) as raised:
                broker.authorize(
                    "op-7",
                    OperationIntent(
                        engagement.engagement_id,
                        "GET",
                        "https://app.example.test/x",
                        OperationClass.READ_ONLY,
                        "exclusion fixture",
                    ),
                    _allow(),
                )
            self.assertIn("excluded", str(raised.exception))

    def test_method_outside_allowlist_is_refused(self) -> None:
        with self.assertRaises(EgressDenied) as raised:
            self.broker.authorize(
                "op-8", self._intent("https://app.example.test/x", method="TRACE"), _allow()
            )
        self.assertIn("not allowed for mock egress", str(raised.exception))

    def test_engagement_without_scope_cannot_be_activated(self) -> None:
        """The layer below the broker already refuses scopeless engagements.

        "No scope rules" is therefore unreachable through activation, which is
        stronger than the broker check: the refusal happens before any request
        could be attempted.
        """
        with tempfile.TemporaryDirectory() as directory:
            store = Store(Path(directory) / "state.sqlite3")
            engagement = store.create_engagement("egress-bare", [])
            with self.assertRaises(ValueError) as raised:
                store.activate_engagement(
                    engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
                )
            self.assertIn("without explicit scope", str(raised.exception))


class EgressPermitConsumptionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.temp.name) / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "egress-permit",
            [ScopeRule.from_origin("https://app.example.test", source_reference="p")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id, f"ACTIVATE {self.engagement.engagement_id}"
        )
        self.broker = LocalEgressBroker(self.store)
        self.intent = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/x",
            OperationClass.READ_ONLY,
            "permit fixture",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_permit_is_single_use(self) -> None:
        permit = self.broker.authorize("op-a", self.intent, _allow())
        self.broker.consume(permit, self.intent)
        with self.assertRaises(EgressDenied):
            self.broker.consume(permit, self.intent)

    def test_permit_cannot_be_used_for_another_operation(self) -> None:
        permit = self.broker.authorize("op-b", self.intent, _allow())
        # A different destination is a different operation intent, so the
        # fingerprint must not match even though the permit is unconsumed.
        other = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/other",
            OperationClass.READ_ONLY,
            "permit fixture",
        )
        with self.assertRaises(EgressDenied) as raised:
            self.broker.consume(permit, other)
        self.assertIn("fingerprint", str(raised.exception))

    def test_permit_cannot_be_used_for_another_destination(self) -> None:
        permit = self.broker.authorize("op-c", self.intent, _allow())
        other = OperationIntent(
            self.engagement.engagement_id,
            "GET",
            "https://app.example.test/api/other",
            OperationClass.READ_ONLY,
            "permit fixture",
        )
        with self.assertRaises(EgressDenied):
            self.broker.consume(permit, other)


if __name__ == "__main__":
    unittest.main()
