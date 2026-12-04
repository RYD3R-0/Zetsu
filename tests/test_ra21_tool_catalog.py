"""RA21 shared tool/MCP catalog enforcement tests.

RA21 approves a shared tool catalog, not unrestricted execution. These tests
prove the shared catalog is real and executable for local read-only tools, that
authorization is central, and that the external MCP path cannot execute at all.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.adapters import (
    AdapterCallContext,
    AdapterCategory,
    AdapterDisabled,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.tool_catalog import (
    RiskClass,
    ToolCall,
    ToolContract,
    ToolDenied,
    ToolDisabled,
    ToolKind,
    build_shared_tool_catalog,
)


class SharedToolCatalogTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "ra21-tools",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="ra21 tools"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.catalog = self.system["tool_catalog"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _call(self, tool_name: str, **kwargs) -> ToolCall:
        return ToolCall(
            engagement_id=self.engagement.engagement_id,
            tool_name=tool_name,
            purpose="ra21 shared tool test",
            authorization_reference="local-ra21-authorization",
            **kwargs,
        )

    def test_local_read_only_tools_execute_and_are_audited(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        result = self.catalog.call(
            self._call(
                "feature_lookup",
                granted_permissions=frozenset({"research:read"}),
                arguments={"feature_id": str(feature["feature_id"])},
            )
        )
        self.assertEqual(result.status, "COMPLETED")
        self.assertFalse(result.external_effect)
        self.assertEqual(result.data["feature_id"], str(feature["feature_id"]))
        self.assertEqual(
            result.audit["arguments"]["keys"], ["feature_id"]
        )
        events = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_COMPLETED"
        ]
        self.assertEqual(len(events), 1)
        details = json.loads(events[0]["details_json"])
        self.assertEqual(details["tool_name"], "feature_lookup")
        self.assertNotIn(
            str(feature["feature_id"]),
            json.dumps(details),
            "audit metadata must not contain raw argument values",
        )
        system_events = [
            item
            for item in self.store.list_system_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_COMPLETED"
        ]
        self.assertEqual(len(system_events), 1)

    def test_missing_permission_is_denied_centrally_and_audited(self) -> None:
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                self._call("feature_lookup", arguments={"feature_id": "any"})
            )
        denials = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_DENIED"
        ]
        self.assertEqual(len(denials), 1)
        self.assertEqual(
            json.loads(denials[0]["details_json"])["reason"], "missing_permissions"
        )

    def test_unknown_tool_is_denied_and_audited(self) -> None:
        with self.assertRaises(ToolDenied):
            self.catalog.call(self._call("not_a_tool"))
        # An attempt to use a name outside the catalog is itself auditable: the
        # Engagement exists, so dropping the record would hide an attempted
        # reach outside central enforcement.
        denials = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_DENIED"
        ]
        self.assertEqual(len(denials), 1)
        details = json.loads(denials[0]["details_json"])
        self.assertEqual(details["tool_name"], "not_a_tool")
        self.assertEqual(details["kind"], "UNKNOWN")
        self.assertEqual(details["reason"], "unknown_tool")
        self.assertEqual(details["outcome"], "DENIED")
        # The explicit MCP entry point records the same denial shape.
        with self.assertRaises(ToolDenied):
            self.catalog.call_mcp(self._call("not_a_tool_either"))
        reasons = [
            json.loads(item["details_json"])["reason"]
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_DENIED"
        ]
        self.assertEqual(reasons.count("unknown_tool"), 2)

    def test_undeclared_arguments_are_rejected(self) -> None:
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                self._call(
                    "feature_lookup",
                    granted_permissions=frozenset({"research:read"}),
                    arguments={"feature_id": "x", "_store": object()},
                )
            )

    def test_external_mcp_call_is_disabled_and_has_no_executor(self) -> None:
        contract = self.catalog.get("mcp:external")
        self.assertEqual(contract.kind, ToolKind.EXTERNAL_MCP)
        self.assertTrue(contract.requires_network)
        with self.assertRaises(ToolDisabled):
            self.catalog.call(
                self._call(
                    "mcp:external",
                    granted_permissions=frozenset({"mcp:external"}),
                )
            )
        with self.assertRaises(ToolDisabled):
            self.catalog.call_mcp(
                self._call(
                    "mcp:external",
                    granted_permissions=frozenset({"mcp:external"}),
                )
            )
        denials = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_DENIED"
        ]
        self.assertGreaterEqual(len(denials), 2)
        for denial in denials:
            self.assertEqual(
                json.loads(denial["details_json"])["outcome"], "DENIED"
            )

    def test_external_tool_cannot_be_given_a_handler(self) -> None:
        catalog = build_shared_tool_catalog(self.store)
        with self.assertRaises(ToolDenied):
            catalog.register(
                ToolContract(
                    tool_name="mcp:smuggled",
                    kind=ToolKind.EXTERNAL_MCP,
                    risk=RiskClass.EXTERNAL_EFFECT,
                    description="attempt to attach an executor",
                    requires_network=True,
                    required_permissions=("mcp:external",),
                ),
                handler=lambda call: {"smuggled": True},
            )
        with self.assertRaises(ToolDenied):
            catalog.register(
                ToolContract(
                    tool_name="local:networky",
                    kind=ToolKind.LOCAL,
                    risk=RiskClass.READ_ONLY,
                    description="local tool claiming network access",
                    requires_network=True,
                    required_permissions=(),
                ),
                handler=lambda call: {},
            )

    def test_catalog_reports_mock_only_and_lists_contracts(self) -> None:
        catalog = self.catalog.catalog()
        names = {item["tool_name"] for item in catalog}
        self.assertEqual(
            names, {"feature_lookup", "coverage_lookup", "evidence_digest", "mcp:external"}
        )
        for item in catalog:
            self.assertFalse(item["requires_network"] and item["callable"])
        report = self.catalog.assert_mock_only()
        self.assertTrue(report["mock_only"])
        self.assertEqual(report["external_tools_without_executor"], ["mcp:external"])

    def test_mcp_adapter_category_cannot_fabricate_success(self) -> None:
        adapters = self.system["adapters"]
        context = AdapterCallContext(
            engagement_id=self.engagement.engagement_id,
            purpose="ra21 mcp adapter parity",
            authorization_reference="local-ra21-authorization",
        )
        with self.assertRaises(AdapterDisabled):
            adapters.execute(
                AdapterCategory.MCP, context, operation="call_tool"
            )
        # A non-MCP mock category still answers, so the denial is specific.
        result = adapters.execute(
            AdapterCategory.DNS, context, operation="resolve"
        )
        self.assertEqual(result.status, "MOCK_COMPLETED")

    def test_cross_engagement_lookup_is_denied(self) -> None:
        other = self.store.create_engagement(
            "ra21-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="ra21 other"
                )
            ],
        )
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                ToolCall(
                    engagement_id=other.engagement_id,
                    tool_name="feature_lookup",
                    purpose="ra21 cross engagement",
                    authorization_reference="local-ra21-authorization",
                    granted_permissions=frozenset({"research:read"}),
                    arguments={"feature_id": "any"},
                )
            )
        # An Engagement that does not exist cannot be audited and must be denied.
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                ToolCall(
                    engagement_id="eng_does_not_exist",
                    tool_name="feature_lookup",
                    purpose="ra21 missing engagement",
                    authorization_reference="local-ra21-authorization",
                    granted_permissions=frozenset({"research:read"}),
                    arguments={"feature_id": "any"},
                )
            )

    def test_evidence_digest_matches_the_store(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        result = self.catalog.call(
            self._call(
                "evidence_digest",
                granted_permissions=frozenset({"evidence:read"}),
                arguments={"evidence_id": str(feature["evidence_id"])},
            )
        )
        import hashlib

        raw = self.system["evidence"].read_verified(str(feature["evidence_id"]))
        self.assertEqual(result.data["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result.data["bytes"], len(raw))

    def test_tool_catalog_is_reachable_from_the_console(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(["tools", "list", "--data-dir", str(self.root)])
        self.assertEqual(code, 0)
        listed = json.loads(output.getvalue())
        self.assertIn(
            "coverage_lookup", {item["tool_name"] for item in listed}
        )

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "tools",
                    "call",
                    self.engagement.engagement_id,
                    "mcp:external",
                    "--permission",
                    "mcp:external",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 1)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["status"], "DISABLED")
        self.assertFalse(payload["external_effect"])

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "tools",
                    "call",
                    self.engagement.engagement_id,
                    "coverage_lookup",
                    "--permission",
                    "research:read",
                    "--argument",
                    "subclass_id=INJ-04",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["status"], "COMPLETED")
        self.assertEqual(payload["data"]["subclass_id"], "INJ-04")

    def test_every_contract_is_declared_before_use(self) -> None:
        # A tool cannot be called merely because a handler exists: the contract is
        # the gate, and both are required.
        catalog = build_shared_tool_catalog(self.store)
        self.assertTrue(all(item["callable"] == (item["kind"] == "LOCAL") for item in catalog.catalog()))
        for tool in catalog.catalog():
            if tool["kind"] != "LOCAL":
                continue
            try:
                catalog.call(
                    ToolCall(
                        engagement_id=self.engagement.engagement_id,
                        tool_name=str(tool["tool_name"]),
                        purpose="ra21 contract gate",
                        authorization_reference="local-ra21-authorization",
                        granted_permissions=frozenset(
                            tool["required_permissions"]  # type: ignore[arg-type]
                        ),
                        arguments={
                            key: "synthetic"
                            for key in tool["input_keys"]  # type: ignore[union-attr]
                        },
                    )
                )
            except (ToolDenied, ToolDisabled):
                # Denial is acceptable here; execution without a contract is not.
                pass
            self.assertEqual(
                catalog.get(str(tool["tool_name"])).tool_name, tool["tool_name"]
            )


if __name__ == "__main__":
    unittest.main()