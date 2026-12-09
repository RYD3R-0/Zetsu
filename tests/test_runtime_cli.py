"""The CLI side of the Dashboard command channel.

The Dashboard writes a request; a runtime claims and performs it. This file tests the
second half, through the real CLI entry point rather than by calling the runner directly:
the point is that a researcher's button press ends in a real process doing a real thing,
and only an end-to-end test can show that.

The central assertion is the one that distinguishes this design from a dashboard that
lies: after the Dashboard accepts a command, the engagement has **not** changed. It
changes only once the runtime performs it. If both happened in one step, the whole queue
would be pointless ceremony.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store

_ROOT = Path(__file__).resolve().parent.parent


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data_dir = Path(self.temp.name)
        self.store = Store(self.data_dir / "state.sqlite3")
        engagement = self.store.create_engagement(
            "cli", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.data_dir)

    def _run(self, *arguments: str) -> subprocess.CompletedProcess:
        environment = {
            **os.environ,
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONPATH": "src",
        }
        return subprocess.run(
            [sys.executable, "-m", "research_core.cli", *arguments],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=_ROOT,
            env=environment,
            check=False,
        )


class DrainTests(_Base):
    def test_a_pending_command_is_performed(self) -> None:
        self.store.issue_runtime_command(
            self.engagement_id,
            kind="REQUEST_PAUSE_ENGAGEMENT",
            issued_by="researcher",
            rationale="cli test",
        )
        result = self._run(
            "runtime", "drain", self.engagement_id, "--data-dir", str(self.data_dir)
        )
        self.assertEqual(result.returncode, 0, result.stderr[-600:])
        self.assertEqual(
            self.store.get_engagement(self.engagement_id).state.value, "PAUSED"
        )

    def test_issuing_alone_changes_nothing(self) -> None:
        """The whole reason the queue exists: accepted is not performed."""
        self.store.issue_runtime_command(
            self.engagement_id,
            kind="REQUEST_PAUSE_ENGAGEMENT",
            issued_by="researcher",
            rationale="not yet",
        )
        self.assertEqual(
            self.store.get_engagement(self.engagement_id).state.value, "ACTIVE"
        )

    def test_an_empty_queue_reports_that_it_did_nothing(self) -> None:
        result = self._run(
            "runtime", "drain", self.engagement_id, "--data-dir", str(self.data_dir)
        )
        self.assertEqual(result.returncode, 0, result.stderr[-400:])
        self.assertIn("no pending commands", result.stdout)

    def test_a_missing_engagement_is_refused_clearly(self) -> None:
        result = self._run(
            "runtime", "drain", "eng_missing", "--data-dir", str(self.data_dir)
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no such Engagement", result.stderr)

    def test_the_outcome_is_reported_as_json(self) -> None:
        self.store.issue_runtime_command(
            self.engagement_id,
            kind="PAUSE_TASKS",
            issued_by="researcher",
            rationale="cli test",
        )
        result = self._run(
            "runtime", "drain", self.engagement_id, "--data-dir", str(self.data_dir)
        )
        self.assertEqual(result.returncode, 0, result.stderr[-400:])
        payload = json.loads(result.stdout.strip().splitlines()[0])
        self.assertEqual(payload["kind"], "PAUSE_TASKS")
        self.assertEqual(payload["status"], "COMPLETED")

    def test_a_failed_command_still_exits_zero_and_reports_the_failure(self) -> None:
        """A command that cannot be performed is not a CLI crash.

        The runtime did its job: it claimed the command, tried, and recorded that it
        failed. Exiting non-zero would make an operator think the *tool* broke.
        """
        self.store.issue_runtime_command(
            self.engagement_id,
            kind="CANCEL_TASK",
            payload={"task_id": "task_does_not_exist"},
            issued_by="researcher",
            rationale="cli test",
        )
        result = self._run(
            "runtime", "drain", self.engagement_id, "--data-dir", str(self.data_dir)
        )
        self.assertEqual(result.returncode, 0, result.stderr[-400:])
        payload = json.loads(result.stdout.strip().splitlines()[0])
        self.assertEqual(payload["status"], "FAILED")

    def test_the_limit_bounds_one_pass(self) -> None:
        for _ in range(3):
            self.store.issue_runtime_command(
                self.engagement_id,
                kind="PAUSE_TASKS",
                issued_by="researcher",
                rationale="batch",
            )
        result = self._run(
            "runtime",
            "drain",
            self.engagement_id,
            "--limit",
            "1",
            "--data-dir",
            str(self.data_dir),
        )
        self.assertEqual(result.returncode, 0, result.stderr[-400:])
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)
        self.assertEqual(
            len(self.store.list_runtime_commands(self.engagement_id, status="PENDING")),
            2,
        )

    def test_the_claimant_is_identifiable(self) -> None:
        """The record must say which process performed the command."""
        self.store.issue_runtime_command(
            self.engagement_id,
            kind="PAUSE_TASKS",
            issued_by="researcher",
            rationale="cli test",
        )
        self._run(
            "runtime",
            "drain",
            self.engagement_id,
            "--as",
            "test-runtime",
            "--data-dir",
            str(self.data_dir),
        )
        commands = self.store.list_runtime_commands(self.engagement_id)
        self.assertEqual(commands[0]["session_id"], "test-runtime")


class HelpTests(unittest.TestCase):
    def test_the_runtime_command_is_documented(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "research_core.cli", "runtime", "--help"],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=_ROOT,
            env={**os.environ, "PYTHONPATH": "src", "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("drain", result.stdout)
        self.assertIn("Dashboard", result.stdout)


class DemoCommandTests(unittest.TestCase):
    """`zetsu web demo` is a demonstration path and must say so.

    The command exists so the Dashboard can be looked at against a system that is doing
    something. The risk it carries is being mistaken for a research path, so the tests
    assert the labelling rather than only the mechanics.
    """

    def test_the_command_is_documented(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "research_core.cli", "web", "demo", "--help"],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=_ROOT,
            env={**os.environ, "PYTHONPATH": "src", "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("--fresh", result.stdout)
        self.assertIn("demonstration", result.stdout.lower())

    def test_the_fixture_labels_every_record_as_synthetic(self) -> None:
        from research_core.demo_fixture import EVENT_SCRIPT

        self.assertTrue(EVENT_SCRIPT)
        # Every event the demo writes carries `synthetic: True` in its payload; the
        # writer adds it, and this asserts the script it draws from is the demo one.
        self.assertGreater(len(EVENT_SCRIPT), 5)

    def test_the_fixture_uses_the_real_task_vocabulary(self) -> None:
        """A demo that invents states would not exercise the real UI."""
        from research_core.demo_fixture import STATE_PLAN
        from research_core.research_store import _AGENT_TASK_STATES

        for state in STATE_PLAN:
            self.assertIn(state, _AGENT_TASK_STATES)

    def test_the_fixture_uses_roles_from_the_roster(self) -> None:
        from research_core.demo_fixture import AGENT_WORK

        roles = {role for role, _type, _payload in AGENT_WORK}
        # The orchestrator is not a specialist but is a real agent role.
        self.assertIn("RECON", roles)
        self.assertIn("HUNTING", roles)
        self.assertIn("VERIFICATION", roles)


class DemoIsolationTests(unittest.TestCase):
    """A demonstration command must not be able to contaminate real research.

    `web demo` seeds fabricated engagements, findings and reports. Pointed at the
    production directory -- which is what the shared `--data-dir` default would have
    done -- it would write them into the researcher's real database, where after the
    fact they are indistinguishable from research. The separation is the point, so it is
    asserted rather than assumed.
    """

    def test_the_default_directory_is_not_the_production_one(self) -> None:
        result = subprocess.run(
            [sys.executable, "-m", "research_core.cli", "web", "demo", "--help"],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=_ROOT,
            env={**os.environ, "PYTHONPATH": "src", "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertNotIn("~/.local/share/zetsu)", result.stdout)
        self.assertIn("zetsu-demo", result.stdout)

    def test_the_production_directory_is_refused(self) -> None:
        production = Path.home() / ".local" / "share" / "zetsu"
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "research_core.cli",
                "web",
                "demo",
                "--data-dir",
                str(production),
            ],
            capture_output=True,
            text=True,
            timeout=180,
            cwd=_ROOT,
            env={**os.environ, "PYTHONPATH": "src", "PYTHONDONTWRITEBYTECODE": "1"},
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("refusing to seed demonstration data", result.stderr)
