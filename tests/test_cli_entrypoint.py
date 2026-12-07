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
