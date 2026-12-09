"""Phase 5 WP-06 adapter contract and Mock-Only boundary tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.adapters import (
    AdapterCallContext,
    AdapterCategory,
    AdapterDenied,
    AdapterDisabled,
    AdapterMode,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store


class AdapterBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-adapters",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 adapters"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.registry = self.system["adapters"]
        self.context = AdapterCallContext(
            engagement_id=self.engagement.engagement_id,
            purpose="phase5 adapter contract test",
            authorization_reference="local-test-authorization",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_every_category_has_mock_and_disabled_production_contract(self) -> None:
        contracts = self.registry.adapters()
        categories = {item["category"] for item in contracts}
        self.assertEqual(categories, {item.value for item in AdapterCategory})
        for category in AdapterCategory:
            mock = self.registry.select_mock(category)
            self.assertEqual(mock.mode, AdapterMode.MOCK_ENABLED)
            self.assertFalse(mock.contract.requires_network)
            real = next(
                item
                for item in contracts
                if item["category"] == category.value
                and item["adapter_id"].startswith("real-")
            )
            self.assertIn(
                real["mode"],
                {
                    AdapterMode.REAL_ADAPTER_AVAILABLE_BUT_DISABLED.value,
                    AdapterMode.REAL_ADAPTER_CONFIGURED.value,
                },
            )
            for field in (
                "initialization",
                "capabilities",
                "authentication",
                "operation_authorization",
                "policy_integration",
                "input_validation",
                "resource_limits",
                "timeout_and_cancellation",
                "error_classification",
                "retry_and_idempotency",
                "evidence_capture",
                "provenance",
                "audit_logging",
                "health_state",
                "failure_isolation",
                "context_requirements",
                "safe_shutdown",
            ):
                self.assertTrue(real[field], field)

    def test_mock_adapter_executes_through_contract(self) -> None:
        result = self.registry.execute(
            AdapterCategory.MAILBOX,
            self.context,
            operation="list_messages",
            payload={"alias_address": "nobody@example.test"},
        )
        self.assertEqual(result.status, "MOCK_COMPLETED")
        self.assertFalse(result.external_effect)
        self.assertEqual(result.data["messages"], [])
        event_types = {
            item["event_type"]
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
        }
        self.assertIn("ADAPTER_CALL_COMPLETED", event_types)

    def test_real_adapter_configuration_cannot_enable_execution(self) -> None:
        real_id = "real-target-http"
        configured = self.registry.configure(
            real_id,
            config={
                "endpoint_secret_ref": "secret://target/http",
                "credentials_are_values": False,
            },
        )
        self.assertFalse(configured["execution_permitted"])
        adapter = self.registry.get(real_id)
        self.assertEqual(adapter.mode, AdapterMode.REAL_ADAPTER_CONFIGURED)
        with self.assertRaises(AdapterDisabled):
            adapter.execute(
                self.context, operation="request", payload={"path": "/"}
            )
        with self.assertRaises(AdapterDenied):
            adapter.authorize_for_authorized_use(
                authorization_reference="phase5"
            )
        with self.assertRaises(AdapterDenied):
            self.registry.configure(real_id, select=True)
        self.assertTrue(self.registry.assert_mock_only()["mock_only"])

    def test_raw_credentials_are_rejected(self) -> None:
        adapter = self.registry.get("real-model-provider")
        with self.assertRaises(AdapterDenied):
            adapter.initialize(
                {"credentials_are_values": True, "api_key": "sk-live-value"}
            )

    def test_mock_only_assertion_and_default_selection(self) -> None:
        """The boundary is "nothing executes by default", not "nothing is installed".

        A real adapter being *available* is a capability; a real adapter being a
        *default* is an exposure. This registry now registers a real DNS adapter over
        the strict resolver, which is correct and does not execute anything unless
        named. Asserting an empty `ready_adapters` conflated the two and would fail
        every time a capability was legitimately added.
        """
        state = self.registry.assert_mock_only()
        self.assertTrue(state["mock_only"], "a default selection is not a mock")
        self.assertTrue(state["default_selections_are_mock"])
        self.assertEqual(
            state["execution_enabled"],
            [],
            "a real adapter is reachable without being named",
        )
        health = {item["adapter_id"]: item for item in self.registry.health()}
        self.assertEqual(health["mock-target-http"]["state"], "READY")
        self.assertEqual(health["real-target-http"]["state"], "DISABLED")

    def test_adapter_source_has_no_network_client(self) -> None:
        source = (
            Path(__file__).resolve().parents[1]
            / "src/research_core/adapters.py"
        ).read_text(encoding="utf-8")
        for forbidden in (
            "import socket",
            "import requests",
            "import urllib",
            "from urllib",
            "http.client",
            "aiohttp",
        ):
            self.assertNotIn(forbidden, source)

    def test_mock_mailbox_adapter_uses_explicit_secret_handles(self) -> None:
        identity = self.system["identities"].add_identity(
            principal_id="phase5-adapters",
            platform="bugcrowd",
            external_id="phase5-adapter-handle",
            display_name="Adapter Researcher",
        )
        alias = self.system["identities"].add_alias(
            str(identity["identity_id"]),
            self.engagement.engagement_id,
            address="adapter-researcher@example.test",
            purpose="registration",
        )
        registration = self.system["test_account_lifecycle"].register(
            self.engagement.engagement_id,
            label="adapter-controlled-account",
            role="USER",
            tenant="tenant-a",
            alias_address=str(alias["address"]),
        )
        result = self.registry.execute(
            AdapterCategory.MAILBOX,
            AdapterCallContext(
                engagement_id=self.engagement.engagement_id,
                purpose="list controlled-account verification metadata",
                authorization_reference="phase5-adapters",
            ),
            operation="list_messages",
            payload={"alias_address": str(alias["address"])},
        )
        self.assertEqual(len(result.data["messages"]), 1)
        serialized = repr(result.data)
        self.assertNotIn("token=", serialized)
        self.assertNotIn(
            registration["account"]["credential"], serialized
        )
        self.assertNotIn("secret_value", serialized)


if __name__ == "__main__":
    unittest.main()


class FailClosedCategoryTests(unittest.TestCase):
    """Categories with no legitimate synthetic behaviour must refuse, not fake."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "d06-fail-closed",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="d06 fail closed"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.registry = self.system["adapters"]
        self.context = AdapterCallContext(
            engagement_id=self.engagement.engagement_id,
            purpose="d06 external research refusal",
            authorization_reference="local-test-authorization",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_external_research_adapter_refuses_all_operations(self) -> None:
        for operation in ("search", "cite", "ingest"):
            with self.assertRaises(AdapterDisabled) as raised:
                self.registry.execute(
                    AdapterCategory.EXTERNAL_RESEARCH,
                    self.context,
                    operation=operation,
                    payload={"query": "synthetic"},
                )
            self.assertIn("Strict Mock-Only", str(raised.exception))
        events = [
            item
            for item in self.store.list_system_events(
                self.engagement.engagement_id
            )
            if item["event_type"] == "ADAPTER_CALL_COMPLETED"
        ]
        self.assertEqual(events, [])

    def test_mcp_adapter_refuses_all_operations(self) -> None:
        for operation in ("list_tools", "call_tool"):
            with self.assertRaises(AdapterDisabled):
                self.registry.execute(
                    AdapterCategory.MCP,
                    self.context,
                    operation=operation,
                    payload={"tool_name": "synthetic"},
                )

    def test_refusing_categories_are_not_reported_as_ready_mocks(self) -> None:
        for category in (
            AdapterCategory.EXTERNAL_RESEARCH,
            AdapterCategory.MCP,
        ):
            probe = AdapterCallContext(
                engagement_id=self.engagement.engagement_id,
                purpose="readiness probe",
                authorization_reference="local-test-authorization",
            )
            with self.assertRaises(AdapterDisabled):
                self.registry.execute(category, probe, operation="probe")
        # A category with a real synthetic runtime still answers, so the
        # refusals above are specific rather than a global outage.
        result = self.registry.execute(
            AdapterCategory.DNS, self.context, operation="resolve"
        )
        self.assertEqual(result.status, "MOCK_COMPLETED")
