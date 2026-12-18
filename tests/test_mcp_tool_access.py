"""Governed access to host-provided MCP tools.

These tests separate two capabilities that must never be conflated:

1. **Zetsu's own target egress** — governed by the live-transport and
   egress-permit gates. Untouched here.
2. **Host-provided MCP tools** — capabilities the environment offers to Zetsu.
   They are explicitly registered by name, disabled unless the source flag is
   deliberately flipped, require a host-injected executor, and always return
   untrusted content that cannot be used as Evidence or obeyed as an
   instruction.

A regression here is security-relevant in both directions: an accidental
enable, or a result that loses its trust marker and gets mistaken for a fact.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from research_core import tool_catalog as tool_catalog_module
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.tool_catalog import (
    EXTERNAL_MCP_EXECUTION_ENABLED,
    RiskClass,
    ToolCall,
    ToolContract,
    ToolDenied,
    ToolDisabled,
    ToolKind,
    UNTRUSTED_EXTERNAL_TRUST,
    build_shared_tool_catalog,
)

DISABLED_MESSAGE = (
    "{tool} is an external MCP tool and remains disabled; central "
    "authorization does not enable external execution in this phase"
)


class GovernedMcpAccessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "mcp-access",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="mcp access"
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.catalog = self.system["tool_catalog"]
        self.identity = self.system["identity_authority"]
        self.token = self.identity.issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    # --- helpers ------------------------------------------------------------

    def _contract(self, **overrides) -> ToolContract:
        values: dict[str, object] = {
            "tool_name": "mcp:github",
            "kind": ToolKind.EXTERNAL_MCP,
            "risk": RiskClass.READ_ONLY,
            "description": "Read a repository file through the host MCP server.",
            "requires_network": True,
            "required_permissions": ("mcp:external", "mcp:github"),
            "input_keys": ("path",),
        }
        values.update(overrides)
        return ToolContract(**values)  # type: ignore[arg-type]

    def _grant(self, tool_name: str = "mcp:github", **arguments) -> str:
        # The host that injects an executor decides which named MCP tools this
        # installation may use; Zetsu does not hardcode a vendor permission in
        # its role profiles. Register the tool-specific permission for this
        # fixture the same way an operator would.
        self._authorize_tool_permission(tool_name)
        return self.catalog.issue_grant(
            identity_token=self.token,
            engagement_id=self.engagement_id,
            tool_name=tool_name,
            arguments=arguments,
        )

    def _authorize_tool_permission(self, tool_name: str) -> None:
        """Grant this fixture role the tool-specific permission it needs."""
        from research_core import tool_authority as authority_module

        permission = tool_name
        research_agent = "RESEARCHER"
        permissions = authority_module.ROLE_TOOL_PERMISSIONS
        for role in (research_agent, "APPROVER"):
            permissions[role] = frozenset(set(permissions[role]) | {permission})

    def _call(
        self,
        *,
        grant_id: str | None = None,
        tool_name: str = "mcp:github",
        **arguments,
    ) -> ToolCall:
        return ToolCall(
            engagement_id=self.engagement_id,
            tool_name=tool_name,
            purpose="governed host MCP access test",
            authorization_reference="local-mcp-access-authorization",
            grant_id=grant_id,
            identity_token=self.token,
            arguments=arguments,
        )

    def _events(self, event_type: str) -> list[dict[str, object]]:
        return [
            json.loads(item["details_json"])
            for item in self.store.list_events(self.engagement_id)
            if item["event_type"] == event_type
        ]

    # --- default denial -----------------------------------------------------

    def test_execution_is_disabled_by_default(self) -> None:
        self.assertIs(EXTERNAL_MCP_EXECUTION_ENABLED, False)
        self.catalog.register_external_mcp(self._contract())
        with self.assertRaises(ToolDisabled) as raised:
            self.catalog.call_mcp(self._call(grant_id=None, path="README.md"))
        self.assertEqual(str(raised.exception), DISABLED_MESSAGE.format(tool="mcp:github"))
        denials = self._events("TOOL_CALL_DENIED")
        self.assertEqual(len(denials), 1)
        self.assertEqual(
            denials[0]["reason"], "external_mcp_disabled_in_mock_only_phase"
        )

    # --- registration rules -------------------------------------------------

    def test_registration_rejects_missing_prefix(self) -> None:
        with self.assertRaises(ToolDenied) as raised:
            self.catalog.register_external_mcp(self._contract(tool_name="github"))
        self.assertIn("'mcp:'", str(raised.exception))

    def test_registration_rejects_state_changing_risk(self) -> None:
        with self.assertRaises(ToolDenied) as raised:
            self.catalog.register_external_mcp(
                self._contract(risk=RiskClass.STATE_CHANGING)
            )
        self.assertIn("STATE_CHANGING", str(raised.exception))
        with self.assertRaises(ToolDenied):
            self.catalog.get("mcp:github")

    def test_registration_rejects_generic_only_permission(self) -> None:
        with self.assertRaises(ToolDenied) as raised:
            self.catalog.register_external_mcp(
                self._contract(required_permissions=("mcp:external",))
            )
        self.assertIn("tool-specific", str(raised.exception))
        with self.assertRaises(ToolDenied):
            self.catalog.get("mcp:github")

    def test_registration_rejects_wrong_kind_and_missing_network_declaration(
        self,
    ) -> None:
        with self.assertRaises(ToolDenied):
            self.catalog.register_external_mcp(self._contract(kind=ToolKind.LOCAL))
        with self.assertRaises(ToolDenied):
            self.catalog.register_external_mcp(self._contract(requires_network=False))

    def test_registration_does_not_enable_execution(self) -> None:
        self.catalog.register_external_mcp(self._contract())
        # Registration is a declaration only: a grant can be minted, but the
        # call still refuses at the disabled switch and never reaches a handler.
        grant = self._grant(path="README.md")
        with self.assertRaises(ToolDisabled) as raised:
            self.catalog.call_mcp(self._call(grant_id=grant, path="README.md"))
        self.assertEqual(str(raised.exception), DISABLED_MESSAGE.format(tool="mcp:github"))
        self.assertEqual(self._events("TOOL_CALL_COMPLETED"), [])

    # --- activation ---------------------------------------------------------

    def test_flagged_enabled_without_executor_refuses(self) -> None:
        self.catalog.register_external_mcp(self._contract())
        grant = self._grant(path="README.md")
        with patch.object(
            tool_catalog_module, "EXTERNAL_MCP_EXECUTION_ENABLED", True
        ):
            with self.assertRaises(ToolDisabled) as raised:
                self.catalog.call_mcp(self._call(grant_id=grant, path="README.md"))
        self.assertIn("no MCP executor configured", str(raised.exception))
        self.assertEqual(self._events("TOOL_CALL_COMPLETED"), [])
        reasons = [event["reason"] for event in self._events("TOOL_CALL_DENIED")]
        self.assertIn("no_mcp_executor_configured", reasons)

    def test_flagged_enabled_with_executor_calls_it(self) -> None:
        self.catalog.register_external_mcp(self._contract())
        grant = self._grant(path="README.md")
        invocations: list[ToolCall] = []

        def executor(call: ToolCall) -> object:
            invocations.append(call)
            return {"path": "README.md", "body": "untrusted repository content"}

        self.catalog.set_mcp_executor(executor)
        with patch.object(
            tool_catalog_module, "EXTERNAL_MCP_EXECUTION_ENABLED", True
        ):
            result = self.catalog.call_mcp(self._call(grant_id=grant, path="README.md"))

        self.assertEqual(len(invocations), 1)
        self.assertIs(invocations[0].arguments["path"], "README.md")
        self.assertEqual(result.status, "COMPLETED")
        self.assertEqual(result.data["trust"], UNTRUSTED_EXTERNAL_TRUST)
        self.assertIs(result.data["usable_as_evidence"], False)
        self.assertIs(result.data["usable_as_instruction"], False)
        self.assertEqual(result.data["executor"], "host")
        self.assertEqual(result.data["tool_name"], "mcp:github")
        self.assertEqual(
            result.data["content"],
            {"path": "README.md", "body": "untrusted repository content"},
        )
        # The raw object is never the whole result: the trust markers are
        # structural, not a convention the caller must remember.
        self.assertIsNot(result.data, result.data["content"])
        completed = self._events("TOOL_CALL_COMPLETED")
        self.assertEqual(len(completed), 1)
        self.assertEqual(completed[0]["risk"], "READ_ONLY")
        self.assertEqual(completed[0]["trust"], UNTRUSTED_EXTERNAL_TRUST)

    def test_executor_exception_is_not_swallowed_into_success(self) -> None:
        self.catalog.register_external_mcp(self._contract())
        grant = self._grant(path="README.md")

        def executor(call: ToolCall) -> object:
            raise RuntimeError("host MCP transport failed")

        self.catalog.set_mcp_executor(executor)
        with patch.object(
            tool_catalog_module, "EXTERNAL_MCP_EXECUTION_ENABLED", True
        ):
            with self.assertRaises(RuntimeError) as raised:
                self.catalog.call_mcp(self._call(grant_id=grant, path="README.md"))
        self.assertIn("host MCP transport failed", str(raised.exception))
        self.assertEqual(self._events("TOOL_CALL_COMPLETED"), [])
        failed = self._events("TOOL_CALL_FAILED")
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["error_class"], "RuntimeError")
        self.assertEqual(failed[0]["outcome"], "ERROR")

    # --- unknown / template tools ------------------------------------------

    def test_unknown_mcp_tool_is_refused(self) -> None:
        with patch.object(
            tool_catalog_module, "EXTERNAL_MCP_EXECUTION_ENABLED", True
        ):
            with self.assertRaises(ToolDenied) as raised:
                self.catalog.call_mcp(self._call(tool_name="mcp:nonexistent"))
        self.assertIn("Unknown tool", str(raised.exception))
        self.assertEqual(self._events("TOOL_CALL_DENIED")[0]["reason"], "unknown_tool")

    def test_template_entry_is_never_callable_even_when_enabled(self) -> None:
        with patch.object(
            tool_catalog_module, "EXTERNAL_MCP_EXECUTION_ENABLED", True
        ):
            with self.assertRaises(ToolDisabled) as raised:
                self.catalog.call_mcp(self._call(tool_name="mcp:external"))
        self.assertIn("not a registered host MCP tool", str(raised.exception))
        self.assertEqual(
            self._events("TOOL_CALL_DENIED")[0]["reason"],
            "external_mcp_not_registered",
        )

    # --- audit --------------------------------------------------------------

    def test_audit_event_is_recorded(self) -> None:
        self.catalog.register_external_mcp(self._contract())
        with self.assertRaises(ToolDisabled):
            self.catalog.call_mcp(self._call(path="README.md"))
        denial = self._events("TOOL_CALL_DENIED")[0]
        # The disabled-path reason is unchanged from the pre-existing behavior.
        self.assertEqual(denial["reason"], "external_mcp_disabled_in_mock_only_phase")
        self.assertEqual(denial["outcome"], "DENIED")
        self.assertEqual(denial["risk"], "READ_ONLY")
        self.assertEqual(denial["arguments"]["keys"], ["path"])

        grant = self._grant(path="/sensitive/value/should-not-be-logged")
        self.catalog.set_mcp_executor(lambda call: {"ok": True})
        with patch.object(
            tool_catalog_module, "EXTERNAL_MCP_EXECUTION_ENABLED", True
        ):
            self.catalog.call_mcp(
                self._call(grant_id=grant, path="/sensitive/value/should-not-be-logged")
            )
        completed = self._events("TOOL_CALL_COMPLETED")[0]
        self.assertEqual(completed["outcome"], "SUCCEEDED")
        self.assertEqual(completed["risk"], "READ_ONLY")
        self.assertEqual(completed["tool_name"], "mcp:github")
        serialized = json.dumps(completed)
        self.assertNotIn("/sensitive/value/should-not-be-logged", serialized)

    # --- local tools are untouched -----------------------------------------

    def test_local_tools_are_unaffected(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(self.engagement_id, depth=ReconDepth.DEEP)
        feature = self.store.list_features(self.engagement_id)[0]
        arguments = {"feature_id": str(feature["feature_id"])}
        grant = self.catalog.issue_grant(
            identity_token=self.token,
            engagement_id=self.engagement_id,
            tool_name="feature_lookup",
            arguments=arguments,
        )
        result = self.catalog.call(
            self._call(tool_name="feature_lookup", grant_id=grant, **arguments)
        )
        self.assertEqual(result.status, "COMPLETED")
        self.assertFalse(result.external_effect)
        self.assertEqual(result.data["feature_id"], str(feature["feature_id"]))
        self.assertEqual(set(result.data), {"feature_id", "name", "engagement_id"})
        self.assertTrue(self.catalog.assert_mock_only()["mock_only"])


class McpRegistrationViaBuilderTests(unittest.TestCase):
    """The builder must not silently gain host MCP capability either."""

    def test_builder_registers_template_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "builder",
                [ScopeRule.from_origin("https://app.example.test", source_reference="b")],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            catalog = build_shared_tool_catalog(store)
            self.assertIsNone(catalog.mcp_executor)
            self.assertEqual(
                [item["tool_name"] for item in catalog.catalog()],
                [
                    "api_surface_lookup",
                    "bundle_surface_lookup",
                    "coverage_lookup",
                    "evidence_digest",
                    "feature_lookup",
                    "finding_lookup",
                    "mcp:external",
                    "research_search",
                    "technology_lookup",
                    "traffic_event_lookup",
                ],
            )
            report = catalog.assert_mock_only()
            self.assertIs(report["external_mcp_execution_enabled"], False)
            with self.assertRaises(ToolDisabled) as raised:
                catalog.call_mcp(
                    ToolCall(
                        engagement_id=engagement.engagement_id,
                        tool_name="mcp:external",
                        purpose="builder template check",
                        authorization_reference="builder-template-check",
                        arguments={},
                    )
                )
            self.assertEqual(
                str(raised.exception),
                DISABLED_MESSAGE.format(tool="mcp:external"),
            )


if __name__ == "__main__":
    unittest.main()
