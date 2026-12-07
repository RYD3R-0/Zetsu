"""Scope-ambiguity enforcement at the human entry points.

`domain.scope_ambiguities()` stays advisory; enforcement is wired only into the
two places a human types a scope: `EngagementConsoleService.parse_scope` and the
CLI `engagement create` command. `ScopeRule.from_origin` is intentionally left
unchanged so the reviewed API path keeps its existing spellings.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule, parse_target_url, scope_ambiguities
from research_core.engagement_console import EngagementConsoleService
from research_core.factory import build_mock_system
from research_core.store import Store


class ScopeEnforcementTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.system = build_mock_system(self.store, self.root)
        self.console: EngagementConsoleService = self.system["engagement_console"]
        self.token = self.system["identity_authority"].issue(
            principal_id="scope-enforcement-researcher",
            role="RESEARCHER",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()


class ConsoleScopeEnforcementTests(ScopeEnforcementTestCase):
    def test_console_rejects_ambiguous_scope_with_line_number(self) -> None:
        scope_text = "https://app.example.test\nhttps://Example.COM\n"
        with self.assertRaises(ValueError) as caught:
            self.console.parse_scope(scope_text)
        message = str(caught.exception)
        self.assertIn("Line 2", message)
        self.assertIn("uppercase", message.lower())
        # Nothing was persisted: parse_scope is a pure pre-flight step.
        self.assertEqual(self.store.list_engagements(), [])

    def test_console_rejects_multiple_reasons(self) -> None:
        origin = "https://example.com.:443/x"
        self.assertGreater(len(scope_ambiguities(origin)), 1)
        with self.assertRaises(ValueError) as caught:
            self.console.parse_scope(origin)
        message = str(caught.exception)
        self.assertIn("Line 1", message)
        for keyword in ("default", "trailing dot", "path"):
            self.assertIn(keyword, message.lower())

    def test_console_accepts_clean_scope(self) -> None:
        rules = self.console.parse_scope(
            "# reviewed scope\n\nhttps://app.example.test\n"
        )
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertEqual(rule.scheme, "https")
        self.assertEqual(rule.host, "app.example.test")
        self.assertEqual(rule.port, 443)
        self.assertEqual(rule.path_prefix, "/")
        self.assertEqual(rule.source_reference, "researcher-console")
        self.assertFalse(rule.excluded)
        self.assertEqual(rule.host_pattern, "")
        self.assertEqual(rule.cidr, "")
        self.assertTrue(
            rule.matches(parse_target_url("https://app.example.test/api/users"))
        )
        self.assertFalse(
            rule.matches(parse_target_url("https://other.example.test/api/users"))
        )

    def test_console_still_rejects_exclusions(self) -> None:
        # The pre-existing exclusion rule is unchanged by ambiguity enforcement.
        with self.assertRaisesRegex(ValueError, "exclusions are not created"):
            self.console.parse_scope("!https://app.example.test")

    def test_console_still_requires_at_least_one_origin(self) -> None:
        with self.assertRaisesRegex(ValueError, "At least one exact scope origin"):
            self.console.parse_scope("   \n# only a comment\n")


class CliScopeEnforcementTests(ScopeEnforcementTestCase):
    def _create_args(self, origin: str, data_dir: Path) -> list[str]:
        return [
            "engagement",
            "create",
            "--name",
            "Scope enforcement CLI test",
            "--scope-origin",
            origin,
            "--source-reference",
            "synthetic enforcement fixture",
            "--data-dir",
            str(data_dir),
        ]

    def test_cli_rejects_ambiguous_scope_with_nonzero_exit(self) -> None:
        data_dir = self.root / "ambiguous-cli-data"
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = main(self._create_args("https://Example.COM", data_dir))
        self.assertNotEqual(exit_code, 0)
        self.assertIn("uppercase", stderr.getvalue().lower())
        # The failure is reported as a JSON error document, matching the CLI's
        # existing user-error convention, and no Engagement was created.
        payload = json.loads(stdout.getvalue())
        self.assertIn("error", payload)
        self.assertIn("uppercase", payload["error"].lower())
        if (data_dir / "state.sqlite3").exists():
            self.assertEqual(Store(data_dir / "state.sqlite3").list_engagements(), [])

    def test_cli_accepts_clean_scope(self) -> None:
        data_dir = self.root / "clean-cli-data"
        stdout = StringIO()
        stderr = StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            exit_code = main(self._create_args("https://app.example.test", data_dir))
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr.getvalue(), "")
        created = json.loads(stdout.getvalue())
        self.assertEqual(created["name"], "Scope enforcement CLI test")

        reopened = Store(data_dir / "state.sqlite3")
        rules = reopened.get_scope_rules(created["engagement_id"])
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0].scheme, "https")
        self.assertEqual(rules[0].host, "app.example.test")
        self.assertEqual(rules[0].port, 443)
        self.assertEqual(rules[0].path_prefix, "/")
        self.assertEqual(
            rules[0].source_reference, "synthetic enforcement fixture"
        )


class BoundaryOnlyEnforcementTests(ScopeEnforcementTestCase):
    def test_scope_rule_from_origin_is_unchanged(self) -> None:
        # The reviewed API path must still construct the same rules it always
        # did; enforcement lives only at the human boundary.
        rule = ScopeRule.from_origin(
            "https://example.com.", source_reference="boundary fixture"
        )
        self.assertEqual(rule.scheme, "https")
        self.assertEqual(rule.host, "example.com")
        self.assertEqual(rule.port, 443)
        self.assertEqual(rule.path_prefix, "/")

    def test_exclusion_and_wildcard_still_work(self) -> None:
        wildcard = ScopeRule.wildcard(
            "*.example.test", source_reference="boundary fixture"
        )
        exclusion = ScopeRule.from_origin(
            "https://admin.example.test",
            source_reference="boundary fixture",
        ).as_exclusion()
        engagement = self.store.create_engagement(
            "boundary semantics", [wildcard, exclusion]
        )
        rules = self.store.get_scope_rules(engagement.engagement_id)
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0].host_pattern, "*.example.test")
        self.assertFalse(rules[0].excluded)
        self.assertTrue(rules[1].excluded)

        in_scope = parse_target_url("https://app.example.test/api")
        apex = parse_target_url("https://example.test/api")
        excluded = parse_target_url("https://admin.example.test/api")
        self.assertTrue(wildcard.matches(in_scope))
        self.assertTrue(wildcard.matches(excluded))
        self.assertFalse(wildcard.matches(apex))
        self.assertTrue(exclusion.matches(excluded))
        self.assertFalse(exclusion.matches(in_scope))

        # The console still creates a matching exact rule alongside them.
        console_rules = self.console.parse_scope("https://app.example.test")
        self.assertEqual(len(console_rules), 1)
        self.assertTrue(console_rules[0].matches(in_scope))
        self.assertFalse(console_rules[0].matches(excluded))


if __name__ == "__main__":
    unittest.main()
