"""Environment discovery: describe the host, propose capability, adopt nothing.

The capability exists so Zetsu can run inside a host it does not own -- OpenCode,
a CLI, a library embedding -- and still know what is available without letting the
host decide what Zetsu may do.

These tests hold four lines:

1. Discovery produces *proposals*, never registrations.
2. A network binary present in the host is recorded as not-beneficial, because
   presence is not permission and using it would bypass the Egress Broker.
3. An unrecognised capability is not assumed useful.
4. Benefit is not permission: nothing here can authorise a call.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.environment_discovery import (
    CapabilityBenefit,
    EnvironmentProbe,
    HostFacts,
    HostInterface,
    McpEffect,
    OpenCodeProbe,
    assess_capability,
    discover_mcp_servers,
    probe_environment,
)
from research_core.store import Store
from research_core.tool_catalog import SharedToolCatalog

_MODULE = (
    Path(__file__).resolve().parents[1]
    / "src/research_core/environment_discovery.py"
)


class EnvironmentProbeTests(unittest.TestCase):
    def test_a_known_local_binary_is_moderately_beneficial(self) -> None:
        report = probe_environment(
            HostFacts(interface=HostInterface.CLI, available_binaries=("git", "rg"))
        )
        names = {item.name for item in report.beneficial()}
        self.assertIn("git", names)

    def test_a_network_binary_is_recorded_but_not_beneficial(self) -> None:
        """Presence is not permission."""
        report = probe_environment(
            HostFacts(interface=HostInterface.CLI, available_binaries=("curl",))
        )
        curl = next(item for item in report.capabilities if item.name == "curl")
        self.assertIs(curl.benefit, CapabilityBenefit.NOT_BENEFICIAL)
        self.assertTrue(any("curl" in warning for warning in report.warnings))
        self.assertEqual(report.beneficial(), [])

    def test_an_unrecognised_binary_is_not_assumed_useful(self) -> None:
        report = probe_environment(
            HostFacts(available_binaries=("mystery-tool",))
        )
        item = next(i for i in report.capabilities if i.name == "mystery-tool")
        self.assertIs(item.benefit, CapabilityBenefit.LOW)
        self.assertIn("not assumed useful", " ".join(item.reasons))

    def test_the_interface_is_reported_not_guessed(self) -> None:
        report = probe_environment(HostFacts(interface=HostInterface.LIBRARY))
        self.assertIs(report.interface, HostInterface.LIBRARY)

    def test_subprocess_capability_is_reported_when_present(self) -> None:
        report = probe_environment(HostFacts(can_spawn_subprocess=True))
        self.assertIn("subprocess", {item.name for item in report.capabilities})

    def test_an_empty_environment_yields_an_empty_report(self) -> None:
        report = probe_environment(HostFacts())
        self.assertEqual(report.capabilities, ())
        self.assertEqual(report.beneficial(), [])


class McpDiscoveryTests(unittest.TestCase):
    def test_a_server_becomes_a_candidate_not_a_registration(self) -> None:
        candidates = discover_mcp_servers(
            ({"name": "burp", "tools": ["history.list", "history.get"]},)
        )
        self.assertEqual(len(candidates), 1)
        candidate = candidates[0]
        self.assertFalse(candidate["registered"])
        self.assertFalse(candidate["executable"])
        self.assertTrue(candidate["requires_researcher_approval"])

    def test_read_only_tools_are_classified_read_only(self) -> None:
        candidates = discover_mcp_servers(
            ({"name": "burp", "tools": ["history.list"]},)
        )
        self.assertEqual(candidates[0]["effect"], McpEffect.READ_ONLY.value)

    def test_a_writing_tool_is_classified_external_effect(self) -> None:
        candidates = discover_mcp_servers(
            ({"name": "tracker", "tools": ["issue.create"]},)
        )
        self.assertEqual(candidates[0]["effect"], McpEffect.EXTERNAL_EFFECT.value)

    def test_an_unclassifiable_server_stays_unknown(self) -> None:
        """Unknown is reported as unknown, not reassuringly as read-only."""
        candidates = discover_mcp_servers(({"name": "mystery", "tools": []},))
        self.assertEqual(candidates[0]["effect"], McpEffect.UNKNOWN.value)

    def test_a_nameless_server_is_skipped(self) -> None:
        self.assertEqual(discover_mcp_servers(({"tools": ["x"]},)), [])

    def test_discovery_never_registers_into_the_catalog(self) -> None:
        """The single most important property: discovery cannot adopt."""
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        store = Store(Path(temp.name) / "state.sqlite3")
        store.create_engagement(
            "env", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        catalog = SharedToolCatalog(store)
        before = catalog.catalog()
        discover_mcp_servers(({"name": "burp", "tools": ["history.list"]},))
        self.assertEqual(catalog.catalog(), before)
        self.assertFalse(
            catalog.catalog(),
            "discovery must not populate the tool catalog",
        )


class BenefitIsNotPermissionTests(unittest.TestCase):
    def test_a_network_capability_is_never_beneficial(self) -> None:
        assessment = assess_capability(
            "http-fetch", purpose="Fetch a page.", has_network=True,
            requires_approval=False,
        )
        self.assertIs(assessment.benefit, CapabilityBenefit.NOT_BENEFICIAL)

    def test_approval_requirement_lowers_benefit_but_does_not_grant_it(self) -> None:
        assessment = assess_capability(
            "burp-history", purpose="Read proxy history.", has_network=False,
            requires_approval=True,
        )
        self.assertIs(assessment.benefit, CapabilityBenefit.MODERATE)
        self.assertIn("approval", " ".join(assessment.reasons))

    def test_a_local_unapproved_capability_is_high_benefit(self) -> None:
        assessment = assess_capability(
            "git-log", purpose="Read history.", has_network=False,
            requires_approval=False,
        )
        self.assertIs(assessment.benefit, CapabilityBenefit.HIGH)


class IndependenceTests(unittest.TestCase):
    def test_the_protocol_admits_any_host(self) -> None:
        class AnyHost:
            name = "other-host"

            def facts(self) -> HostFacts:
                return HostFacts(interface=HostInterface.UNKNOWN)

        probe: EnvironmentProbe = AnyHost()
        report = probe_environment(probe.facts())
        self.assertIs(report.interface, HostInterface.UNKNOWN)

    def test_the_opencode_probe_reports_without_connecting(self) -> None:
        probe = OpenCodeProbe(
            mcp_servers=({"name": "burp", "tools": ["history.list"]},),
            available_binaries=("git",),
        )
        report = probe_environment(probe.facts())
        self.assertIs(report.interface, HostInterface.OPENCODE)
        self.assertEqual(len(report.mcp_candidates), 1)

    def test_the_module_imports_no_mcp_or_http_client(self) -> None:
        """Discovery must not become a second egress path."""
        import ast

        tree = ast.parse(_MODULE.read_text(encoding="utf-8"))
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        for forbidden in (
            "socket",
            "http",
            "urllib",
            "requests",
            "httpx",
            "mcp",
            "subprocess",
            "asyncio",
        ):
            self.assertNotIn(
                forbidden,
                imported,
                f"environment_discovery must not import {forbidden!r}",
            )


if __name__ == "__main__":
    unittest.main()
