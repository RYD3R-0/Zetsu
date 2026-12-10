"""The CLI module must be runnable, and a refusal must not look like success.

Two related defects are pinned here.

1. `src/research_core/cli.py` had no `if __name__ == "__main__"` guard, so
   `python -m research_core.cli demo ...` imported the module, called nothing,
   and exited **0**. A user reading the exit code would believe the demo ran.
   The documented entry point is `python -m research_core`, but a module that
   exits 0 without doing anything is a foot-gun regardless.

2. The store refuses a database directory that is not owner-only. That refusal
   is correct and is asserted here too, so a future change cannot quietly turn
   the permission check into a warning.
"""
from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _run(args: list[str], data_dir: Path) -> subprocess.CompletedProcess:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(ROOT / "src")
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "research_core", *args, "--data-dir", str(data_dir)],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
        env=environment,
        timeout=300,
    )


class CliEntryPointTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.data_dir = Path(self.temp.name)
        # The store requires an owner-only directory and refuses otherwise.
        os.chmod(self.data_dir, 0o700)

    def test_module_entry_point_runs_the_demo_and_produces_evidence(self) -> None:
        completed = _run(["demo"], self.data_dir)
        self.assertEqual(
            completed.returncode,
            0,
            f"demo failed: {completed.stderr[-2000:]}",
        )
        payload = json.loads(completed.stdout)
        self.assertEqual(payload["execution_status"], "COMPLETED")
        self.assertEqual(payload["policy_outcome"], "ALLOW")
        self.assertIs(payload["network_request_sent"], False)
        self.assertTrue(payload["evidence_id"])
        # Real side effects, not just a printed message.
        self.assertTrue((self.data_dir / "state.sqlite3").exists())

    def test_cli_module_is_directly_runnable(self) -> None:
        """`python -m research_core.cli` must do the work, not exit 0 silently."""
        environment = dict(os.environ)
        environment["PYTHONPATH"] = str(ROOT / "src")
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "research_core.cli",
                "demo",
                "--data-dir",
                str(self.data_dir),
            ],
            capture_output=True,
            text=True,
            cwd=str(ROOT),
            env=environment,
            timeout=300,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr[-2000:])
        self.assertIn(
            "engagement_id",
            completed.stdout,
            "running the module produced no output, which is the silent-exit-0 "
            "defect this test exists to prevent",
        )

    def test_permissive_data_directory_is_refused_with_a_nonzero_exit(self) -> None:
        """A refusal must be visible as a failure, not as success."""
        permissive = self.data_dir / "permissive"
        permissive.mkdir()
        os.chmod(permissive, 0o777)
        completed = _run(["demo"], permissive)
        self.assertNotEqual(
            completed.returncode,
            0,
            "a refused data directory must not exit 0",
        )
        self.assertIn(
            "owner-only",
            (completed.stderr or "") + (completed.stdout or ""),
        )
        self.assertFalse((permissive / "state.sqlite3").exists())
        # Restore so TemporaryDirectory cleanup cannot fail on a permissive dir.
        os.chmod(permissive, stat.S_IRWXU)


if __name__ == "__main__":
    unittest.main()


class CliRefusalContractTests(unittest.TestCase):
    """A user-facing refusal must read as a refusal, not as a crash.

    Every command that needs an active Engagement, a completed Recon run or an
    enabled adapter can raise an expected precondition failure. Those are
    refusals the operator caused and can fix, so they are reported as a JSON
    error document with a non-zero status. A traceback is indistinguishable from
    a genuine fault and buries the reason.

    The handler lives in `main` rather than in each of the 38 command functions,
    so a command added later inherits the behaviour rather than having to
    remember it.
    """

    def setUp(self) -> None:
        import tempfile
        from pathlib import Path

        from research_core.domain import ScopeRule
        from research_core.store import Store

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "cli-refusal",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        # Deliberately left un-activated: this is the precondition the sweep needs.
        self.engagement_id = engagement.engagement_id

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from research_core.cli import main

        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv + ["--data-dir", str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def test_an_inactive_engagement_is_a_structured_refusal(self) -> None:
        """A denial with its own document keeps that document, not a generic error.

        `class-coverage` handles its PermissionError itself and returns a
        `DENIED` result with exit 1, which says more than a bare error: it states
        that no sweep was attempted. The generic handler exists for every other
        command; this one is deliberately better, and the test pins that.
        """
        code, out, err = self._run(["class-coverage", self.engagement_id])
        self.assertEqual(code, 1)
        self.assertIn("DENIED", out)
        self.assertIn("sweep_executed", out)
        self.assertNotIn("Traceback", err)

    def test_a_missing_engagement_is_a_structured_refusal(self) -> None:
        """A KeyError reaches the same handler as a ValueError."""
        code, out, err = self._run(["coverage", "does-not-exist"])
        self.assertEqual(code, 2)
        self.assertNotIn("Traceback", err)
        self.assertIn("error", out)

    def test_a_successful_command_is_unaffected(self) -> None:
        code, out, err = self._run(["taxonomy", "list"])
        self.assertEqual(code, 0)
        self.assertNotIn("error", err)


class CliArgumentValidationTests(unittest.TestCase):
    """Bad arguments must be caught before any state is touched.

    `web serve --port 70000` reached `socket.bind` and surfaced as an
    OverflowError traceback. A bad port is a typo, so it should read like one:
    argparse reports it with usage and exit 2, before a store is opened.
    """

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        import tempfile
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO
        from pathlib import Path

        from research_core.cli import main

        with tempfile.TemporaryDirectory() as tmp:
            out, err = StringIO(), StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    code = main(argv + ["--data-dir", str(Path(tmp))])
                except SystemExit as exc:
                    # argparse reports an argument error by exiting; a CLI test
                    # should observe that as an exit status, not a test error.
                    code = int(exc.code or 0)
        return code, out.getvalue(), err.getvalue()

    def test_an_out_of_range_port_is_refused_by_argparse(self) -> None:
        code, _, err = self._run(["web", "serve", "--port", "70000"])
        self.assertEqual(code, 2)
        self.assertIn("between 1 and 65535", err)
        self.assertNotIn("Traceback", err)

    def test_a_non_numeric_port_is_refused_by_argparse(self) -> None:
        code, _, err = self._run(["web", "serve", "--port", "abc"])
        self.assertEqual(code, 2)
        self.assertIn("must be an integer", err)
        self.assertNotIn("Traceback", err)


class LoopbackEnforcementTests(unittest.TestCase):
    """The control center must not be bindable off-host."""

    def test_a_non_loopback_host_is_refused(self) -> None:
        import tempfile
        from pathlib import Path

        from research_core.factory import build_mock_system
        from research_core.store import Store
        from research_core.web_ui import WebControlCenter

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            store = Store(root / "state.sqlite3")
            system = build_mock_system(store, root)
            center = WebControlCenter(system, store)
            for host in ("0.0.0.0", "::", "192.168.1.5", "example.com"):
                with self.assertRaises(ValueError):
                    center.create_server(port=18435, host=host)


class ScopeAllowlistTests(unittest.TestCase):
    """The transport allowlist must be derivable from the Engagement's own scope.

    Measured: `live recon` required every host to be retyped as `--allow-host`, and a
    wildcard scope could not be expressed at all, so names discovered under it resolved
    and were then refused by the transport as "not allowed".
    """

    def test_a_host_rule_becomes_an_exact_entry(self) -> None:
        from research_core.cli import _allowlist_from_scope
        from research_core.domain import ScopeRule
        from research_core.store import Store

        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "state.sqlite3")
            engagement = store.create_engagement(
                "cli",
                [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            self.assertEqual(
                _allowlist_from_scope(store, engagement.engagement_id),
                ["app.example.test"],
            )

    def test_a_wildcard_rule_keeps_its_wildcard(self) -> None:
        from research_core.cli import _allowlist_from_scope
        from research_core.domain import ScopeRule
        from research_core.store import Store

        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "state.sqlite3")
            engagement = store.create_engagement(
                "cli",
                [ScopeRule.wildcard("*.example.test", source_reference="t")],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            self.assertEqual(
                _allowlist_from_scope(store, engagement.engagement_id),
                ["*.example.test"],
            )

    def test_no_active_rules_yields_no_allowlist(self) -> None:
        from research_core.cli import _allowlist_from_scope
        from research_core.store import Store

        with tempfile.TemporaryDirectory() as temp:
            store = Store(Path(temp) / "state.sqlite3")
            engagement = store.create_engagement("cli", None)
            self.assertEqual(
                _allowlist_from_scope(store, engagement.engagement_id), []
            )


class SessionFileTests(unittest.TestCase):
    """Authenticated recon takes a researcher-supplied session, never a stored secret."""

    def _file(self, text: str, mode: int = 0o600):
        import tempfile

        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / "session"
        path.write_text(text, encoding="utf-8")
        path.chmod(mode)
        return path

    def test_an_owner_only_cookie_file_is_read(self) -> None:
        from research_core.cli import _read_session_headers

        path = self._file("Cookie: session=secret-token\n")
        self.assertEqual(
            _read_session_headers(path), (("Cookie", "session=secret-token"),)
        )

    def test_a_group_readable_file_is_refused(self) -> None:
        from research_core.cli import _read_session_headers

        path = self._file("Cookie: session=secret-token\n", mode=0o644)
        with self.assertRaises(PermissionError) as caught:
            _read_session_headers(path)
        self.assertIn("owner-only", str(caught.exception))
        self.assertNotIn("secret-token", str(caught.exception))

    def test_a_framing_header_is_refused(self) -> None:
        from research_core.cli import _read_session_headers

        path = self._file("Host: evil.test\n")
        with self.assertRaises(ValueError) as caught:
            _read_session_headers(path)
        self.assertIn("framing", str(caught.exception))

    def test_an_empty_file_is_refused(self) -> None:
        from research_core.cli import _read_session_headers

        with self.assertRaises(ValueError):
            _read_session_headers(self._file("# only a comment\n"))

    def test_a_session_requires_a_host_binding(self) -> None:
        import argparse

        from research_core.cli import _session_arguments

        path = self._file("Cookie: session=secret-token\n")
        headers, hosts = _session_arguments(
            argparse.Namespace(session_file=str(path), session_host=[])
        )
        self.assertIsNone(headers)
        self.assertEqual(hosts, ())

    def test_the_file_and_host_are_passed_through_when_both_are_supplied(self) -> None:
        import argparse

        from research_core.cli import _session_arguments

        path = self._file("Cookie: session=secret-token\n")
        headers, hosts = _session_arguments(
            argparse.Namespace(session_file=str(path), session_host=["App.Example"])
        )
        self.assertEqual(headers, (("Cookie", "session=secret-token"),))
        self.assertEqual(hosts, ("app.example",))
