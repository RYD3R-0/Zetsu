"""RA21 shared tool/MCP catalog enforcement tests.

RA21 approves a shared tool catalog, not unrestricted execution. These tests
prove the shared catalog is real and executable for local read-only tools, that
authorization is central and derived from a signed identity, and that the
external MCP path cannot execute at all.

The previous implementation let the caller supply ``granted_permissions``. That
is not authority, so these tests assert the stronger property: a call without a
consumable grant is denied even when the caller asks for every permission.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from research_core.adapters import (
    AdapterCallContext,
    AdapterCategory,
    AdapterDisabled,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.identity import LocalIdentityAuthority
from research_core.store import Store
from research_core.tool_authority import (
    ToolAuthority,
    ToolAuthorityDenied,
    argument_fingerprint,
)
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
        self.authority = self.system["tool_authority"]
        self.identity = self.system["identity_authority"]
        self.researcher_token = self.identity.issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement.engagement_id,
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _grant(self, tool_name: str, **arguments) -> str:
        return self.catalog.issue_grant(
            identity_token=self.researcher_token,
            engagement_id=self.engagement.engagement_id,
            tool_name=tool_name,
            arguments=arguments,
        )

    def _call(self, tool_name: str, grant_id: str | None = None, **arguments) -> ToolCall:
        return ToolCall(
            engagement_id=self.engagement.engagement_id,
            tool_name=tool_name,
            purpose="ra21 shared tool test",
            authorization_reference="local-ra21-authorization",
            grant_id=grant_id,
            identity_token=self.researcher_token,
            arguments=arguments,
        )

    # --- positive path ------------------------------------------------------

    def test_local_read_only_tools_execute_and_are_audited(self) -> None:
        from research_core.entities import ReconDepth

        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        arguments = {"feature_id": str(feature["feature_id"])}
        grant = self._grant("feature_lookup", **arguments)
        result = self.catalog.call(self._call("feature_lookup", grant, **arguments))
        self.assertEqual(result.status, "COMPLETED")
        self.assertFalse(result.external_effect)
        self.assertEqual(result.data["feature_id"], str(feature["feature_id"]))
        self.assertEqual(result.audit["arguments"]["keys"], ["feature_id"])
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

    # --- authority denial ---------------------------------------------------

    def test_call_without_grant_is_denied_centrally_and_audited(self) -> None:
        with self.assertRaises(ToolDenied):
            self.catalog.call(self._call("feature_lookup", **{"feature_id": "any"}))
        denials = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_DENIED"
        ]
        self.assertEqual(len(denials), 1)
        self.assertEqual(
            json.loads(denials[0]["details_json"])["reason"],
            "grant_rejected:PermissionError",
        )

    def test_caller_cannot_supply_its_own_permissions(self) -> None:
        # A caller with no grant cannot reach the handler no matter how it
        # spells the call. There is no permission field left to forge.
        with self.assertRaises(TypeError):
            ToolCall(  # type: ignore[call-arg]
                engagement_id=self.engagement.engagement_id,
                tool_name="feature_lookup",
                purpose="forged permission",
                authorization_reference="forged",
                granted_permissions=frozenset({"research:read"}),
            )
        with self.assertRaises(ToolDenied):
            self.catalog.call(self._call("feature_lookup", **{"feature_id": "any"}))
        failed = [
            item
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_FAILED"
        ]
        self.assertEqual(failed, [], "no handler may run without a grant")

    def test_duplicate_grant_consumption_is_denied(self) -> None:
        arguments = {"feature_id": "any"}
        grant = self._grant("feature_lookup", **arguments)
        with self.assertRaises(ToolDenied):
            self.catalog.call(self._call("feature_lookup", grant, **arguments))
        # The handler legitimately rejects an unknown feature; a second call
        # must never reach it because the grant is single-use.
        with self.assertRaises(ToolDenied):
            self.catalog.call(self._call("feature_lookup", grant, **arguments))
        reasons = [
            json.loads(item["details_json"])["reason"]
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_GRANT_DENIED"
        ]
        self.assertIn("grant_already_consumed", reasons)

    def test_argument_mutation_after_grant_is_denied(self) -> None:
        grant = self._grant("feature_lookup", feature_id="expected")
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                self._call("feature_lookup", grant, feature_id="mutated")
            )
        reasons = [
            json.loads(item["details_json"])["reason"]
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_GRANT_DENIED"
        ]
        self.assertIn("argument_mismatch", reasons)

    def test_tool_substitution_after_grant_is_denied(self) -> None:
        grant = self._grant("coverage_lookup", subclass_id="INJ-04")
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                self._call("evidence_digest", grant, subclass_id="INJ-04")
            )
        reasons = [
            json.loads(item["details_json"])["reason"]
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_GRANT_DENIED"
        ]
        self.assertIn("tool_mismatch", reasons)

    def test_foreign_engagement_grant_is_denied(self) -> None:
        other = self.store.create_engagement(
            "ra21-other",
            [ScopeRule.from_origin("https://other.example.test", source_reference="other")],
        )
        # Strict target focus allows one active Engagement. Authority checks the
        # binding before anything else, so activation is not needed here.
        grant = self.catalog.issue_grant(
            identity_token=self.researcher_token,
            engagement_id=self.engagement.engagement_id,
            tool_name="feature_lookup",
            arguments={"feature_id": "any"},
        )
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                ToolCall(
                    engagement_id=other.engagement_id,
                    tool_name="feature_lookup",
                    purpose="foreign engagement",
                    authorization_reference="local-ra21-authorization",
                    grant_id=grant,
                    arguments={"feature_id": "any"},
                )
            )
        reasons = [
            json.loads(item["details_json"])["reason"]
            for item in self.store.list_events(other.engagement_id)
            if item["event_type"] == "TOOL_GRANT_DENIED"
        ]
        self.assertIn("engagement_mismatch", reasons)

    def test_expired_grant_is_denied(self) -> None:
        authority = ToolAuthority(self.store, self.identity, ttl_seconds=1)
        grant = authority.issue(
            self.researcher_token,
            engagement_id=self.engagement.engagement_id,
            tool_name="coverage_lookup",
            arguments={"subclass_id": "INJ-04"},
            required_permissions=("research:read",),
        )
        # Simulate time passing without sleeping on the clock.
        state = authority._grants[grant.grant_id]  # type: ignore[attr-defined]
        state.grant = replace(state.grant, expires_at=0)
        with self.assertRaises(ToolAuthorityDenied):
            authority.consume(
                grant.grant_id,
                engagement_id=self.engagement.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
                required_permissions=("research:read",),
            )

    def test_identity_token_is_required_for_a_grant(self) -> None:
        with self.assertRaises(ToolDenied):
            self.catalog.issue_grant(
                identity_token="",
                engagement_id=self.engagement.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
            )
        with self.assertRaises(ToolDenied):
            self.catalog.issue_grant(
                identity_token="forged.token",
                engagement_id=self.engagement.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
            )
    def test_role_profile_limits_granted_permissions(self) -> None:
        token = self.identity.issue(
            principal_id="agent-bob",
            role="AGENT",
            engagement_id=self.engagement.engagement_id,
        )
        with self.assertRaises((ToolDenied, PermissionError)):
            self.catalog.issue_grant(
                identity_token=token,
                engagement_id=self.engagement.engagement_id,
                tool_name="coverage_lookup",
                arguments={"subclass_id": "INJ-04"},
            )

    def test_foreign_evidence_digest_is_denied_before_read(self) -> None:
        other = self.store.create_engagement(
            "foreign", [ScopeRule.from_origin("https://other.example.test", source_reference="test")]
        )
        evidence_id, _ = self.system["evidence"].save(
            engagement_id=other.engagement_id,
            evidence_type="SYNTHETIC",
            raw_bytes=b"foreign",
            metadata={},
        )
        grant = self._grant("evidence_digest", evidence_id=evidence_id)
        with self.assertRaises(ToolDenied):
            self.catalog.call(
                self._call("evidence_digest", grant, evidence_id=evidence_id)
            )
        self.assertFalse(self.store.list_evidence_access(evidence_id))

    # --- catalog structure --------------------------------------------------

    def test_unknown_tool_is_denied_and_audited(self) -> None:
        with self.assertRaises(ToolDenied):
            self.catalog.call(self._call("not_a_tool"))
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
        with self.assertRaises(ToolDenied):
            self.catalog.call_mcp(self._call("not_a_tool_either"))
        reasons = [
            json.loads(item["details_json"])["reason"]
            for item in self.store.list_events(self.engagement.engagement_id)
            if item["event_type"] == "TOOL_CALL_DENIED"
        ]
        self.assertEqual(reasons.count("unknown_tool"), 2)

    def test_undeclared_arguments_are_rejected(self) -> None:
        arguments = {"feature_id": "x", "_store": "injected"}
        with self.assertRaises(ToolDenied):
            self.catalog.issue_grant(
                identity_token=self.researcher_token,
                engagement_id=self.engagement.engagement_id,
                tool_name="feature_lookup",
                arguments=arguments,
            )

    def test_external_mcp_call_is_disabled_and_has_no_executor(self) -> None:
        contract = self.catalog.get("mcp:external")
        self.assertEqual(contract.kind, ToolKind.EXTERNAL_MCP)
        self.assertTrue(contract.requires_network)
        with self.assertRaises(ToolDisabled):
            self.catalog.call(self._call("mcp:external"))
        with self.assertRaises(ToolDisabled):
            self.catalog.call_mcp(self._call("mcp:external"))
        with self.assertRaises(ToolDisabled):
            self.catalog.issue_grant(
                identity_token=self.researcher_token,
                engagement_id=self.engagement.engagement_id,
                tool_name="mcp:external",
                arguments={},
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
            names,
            {
                "feature_lookup",
                "finding_lookup",
                "research_search",
                "coverage_lookup",
                "evidence_digest",
                "technology_lookup",
                "bundle_surface_lookup",
                "api_surface_lookup",
                "traffic_event_lookup",
                "mcp:external",
            },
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
            [ScopeRule.from_origin("https://other.example.test", source_reference="ra21 other")],
        )
        with self.assertRaises(ToolDenied):
            self.catalog.issue_grant(
                identity_token=self.researcher_token,
                engagement_id=other.engagement_id,
                tool_name="feature_lookup",
                arguments={"feature_id": "any"},
            )
        # An Engagement that does not exist cannot be audited and must be denied.
        with self.assertRaises(ToolDenied):
            self.catalog.issue_grant(
                identity_token=self.researcher_token,
                engagement_id="eng_does_not_exist",
                tool_name="feature_lookup",
                arguments={"feature_id": "any"},
            )

    def test_evidence_digest_matches_the_store(self) -> None:
        from research_core.entities import ReconDepth
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        arguments = {"evidence_id": str(feature["evidence_id"])}
        grant = self._grant("evidence_digest", **arguments)
        result = self.catalog.call(
            self._call("evidence_digest", grant, **arguments)
        )
        import hashlib

        raw = self.system["evidence"].read_verified(str(feature["evidence_id"]))
        self.assertEqual(result.data["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(result.data["bytes"], len(raw))

    def test_tool_catalog_is_reachable_from_the_console(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        token_file = self.root / "researcher.token"
        token_file.write_text(self.researcher_token, encoding="utf-8")

        output = StringIO()
        with redirect_stdout(output):
            code = main(["tools", "list", "--data-dir", str(self.root)])
        self.assertEqual(code, 0)
        listed = json.loads(output.getvalue())
        self.assertIn("coverage_lookup", {item["tool_name"] for item in listed})

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "tools",
                    "call",
                    self.engagement.engagement_id,
                    "mcp:external",
                    "--token-file",
                    str(token_file),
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
                    "grant",
                    self.engagement.engagement_id,
                    "coverage_lookup",
                    "--token-file",
                    str(token_file),
                    "--argument",
                    "subclass_id=INJ-04",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        grant_payload = json.loads(output.getvalue())
        self.assertEqual(grant_payload["status"], "GRANTED")
        grant_id = grant_payload["grant_id"]

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "tools",
                    "call",
                    self.engagement.engagement_id,
                    "coverage_lookup",
                    "--token-file",
                    str(token_file),
                    "--grant-id",
                    grant_id,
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

    def test_identity_cli_writes_default_owner_only_file(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO
        import os

        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "identity",
                    "issue",
                    "--principal",
                    "local-researcher",
                    "--role",
                    "RESEARCHER",
                    "--engagement-id",
                    self.engagement.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertNotIn(
            "token", payload, "a token must not be printed by default"
        )
        token_file = Path(payload["token_file"])
        self.assertTrue(token_file.exists())
        self.assertEqual(os.stat(token_file).st_mode & 0o777, 0o600)
        # The issued token is accepted by the grant path.
        grant_id = self.catalog.issue_grant(
            identity_token=token_file.read_text(encoding="utf-8").strip(),
            engagement_id=self.engagement.engagement_id,
            tool_name="coverage_lookup",
            arguments={"subclass_id": "INJ-04"},
        )
        self.assertTrue(grant_id)

    def test_identity_cli_refuses_to_clobber_existing_file(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        token_file = self.root / "existing.token"
        token_file.write_text("existing", encoding="utf-8")
        base = [
            "identity",
            "issue",
            "--principal",
            "local-researcher",
            "--role",
            "RESEARCHER",
            "--engagement-id",
            self.engagement.engagement_id,
            "--output",
            str(token_file),
            "--data-dir",
            str(self.root),
        ]
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(base), 1)
        self.assertEqual(
            token_file.read_text(encoding="utf-8"), "existing"
        )
        output = StringIO()
        with redirect_stdout(output):
            self.assertEqual(main(base + ["--force"]), 0)
        self.assertNotEqual(
            token_file.read_text(encoding="utf-8"), "existing"
        )

    def test_identity_cli_refuses_a_symlink_target(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        real = self.root / "real.token"
        real.write_text("sentinel", encoding="utf-8")
        link = self.root / "link.token"
        link.symlink_to(real)
        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "identity",
                    "issue",
                    "--principal",
                    "local-researcher",
                    "--role",
                    "RESEARCHER",
                    "--engagement-id",
                    self.engagement.engagement_id,
                    "--output",
                    str(link),
                    "--force",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 1)
        # The symlink target was not overwritten.
        self.assertEqual(real.read_text(encoding="utf-8"), "sentinel")

    def test_identity_cli_rejects_an_unknown_engagement(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        output = StringIO()
        with redirect_stdout(output):
            code = main(
                [
                    "identity",
                    "issue",
                    "--principal",
                    "local-researcher",
                    "--role",
                    "RESEARCHER",
                    "--engagement-id",
                    "eng_does_not_exist",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 2)

    def test_cli_grant_replay_is_refused(self) -> None:
        from contextlib import redirect_stdout
        from io import StringIO

        from research_core.cli import main

        token_file = self.root / "replay.token"
        token_file.write_text(self.researcher_token, encoding="utf-8")
        output = StringIO()
        with redirect_stdout(output):
            main(
                [
                    "tools",
                    "grant",
                    self.engagement.engagement_id,
                    "coverage_lookup",
                    "--token-file",
                    str(token_file),
                    "--argument",
                    "subclass_id=INJ-04",
                    "--data-dir",
                    str(self.root),
                ]
            )
        grant_id = json.loads(output.getvalue())["grant_id"]
        call_args = [
            "tools",
            "call",
            self.engagement.engagement_id,
            "coverage_lookup",
            "--token-file",
            str(token_file),
            "--grant-id",
            grant_id,
            "--argument",
            "subclass_id=INJ-04",
            "--data-dir",
            str(self.root),
        ]
        first = StringIO()
        with redirect_stdout(first):
            self.assertEqual(main(call_args), 0)
        second = StringIO()
        with redirect_stdout(second):
            self.assertEqual(main(call_args), 1)
        self.assertEqual(json.loads(second.getvalue())["status"], "DENIED")

    def test_argument_fingerprint_is_stable_and_order_independent(self) -> None:
        left = argument_fingerprint({"a": "1", "b": "2"})
        right = argument_fingerprint({"b": "2", "a": "1"})
        self.assertEqual(left, right)
        self.assertNotEqual(left, argument_fingerprint({"a": "1", "b": "3"}))

    def test_every_contract_is_declared_before_use(self) -> None:
        catalog = build_shared_tool_catalog(
            self.store, authority=ToolAuthority(self.store, self.identity)
        )
        self.assertTrue(
            all(
                item["callable"] == (item["kind"] == "LOCAL")
                for item in catalog.catalog()
            )
        )
        for tool in catalog.catalog():
            if tool["kind"] != "LOCAL":
                continue
            try:
                catalog.issue_grant(
                    identity_token=self.researcher_token,
                    engagement_id=self.engagement.engagement_id,
                    tool_name=str(tool["tool_name"]),
                    arguments={
                        key: "synthetic"
                        for key in tool["input_keys"]  # type: ignore[union-attr]
                    },
                )
            except (ToolDenied, ToolDisabled):
                # Denial is acceptable here; execution without a grant is not.
                pass
            self.assertEqual(
                catalog.get(str(tool["tool_name"])).tool_name, tool["tool_name"]
            )



from research_core.tool_authority import ToolAuthorityDenied  # noqa: E402


if __name__ == "__main__":
    unittest.main()
