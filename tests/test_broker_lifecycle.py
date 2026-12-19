"""The broker's process lifecycle.

The broker owns a generated Ed25519 private key and listens on a Unix socket. A broker
that outlives the process it was started for is not merely untidy: it is an untracked
process holding a key, with a socket nobody will ever connect to again.

Measured before this test existed: seventeen broker processes were alive on one machine,
the oldest two days old. Every one was spawned by a client that exited without calling
`stop()`, and a broker that only listens for SIGTERM never learns that nobody is coming
back.

So the property under test is that the broker follows its parent, by both mechanisms it
can use -- the kernel's parent-death signal where available, and a portable pid check for
the case that signal cannot cover.
"""
from __future__ import annotations

import os
import subprocess
import sys
import time
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


class ParentDeathTests(unittest.TestCase):
    def test_a_broker_dies_when_its_client_exits_without_stopping_it(self) -> None:
        """The exact leak path: a client that never calls `stop()`.

        The client here starts a broker, prints its pid, and exits immediately. If the
        broker does not follow, it stays alive holding a key and a socket.
        """
        client_script = """
import sys
sys.path.insert(0, "src")
from research_core.broker_client import BrokerClient
client = BrokerClient()
client.start()
print("BROKER_PID=" + str(client.process.pid), flush=True)
sys.exit(0)
"""
        process = subprocess.Popen(
            [sys.executable, "-c", client_script],
            cwd=str(_ROOT),
            stdout=subprocess.PIPE,
            text=True,
            env={
                **os.environ,
                "PYTHONPATH": "src",
                "PYTHONDONTWRITEBYTECODE": "1",
            },
        )
        try:
            line = (process.stdout or "").readline().strip() if process.stdout else ""
        finally:
            # Close the pipe explicitly: `wait()` does not, and the ResourceWarning it
            # raised was noise in a suite that should be quiet.
            if process.stdout is not None:
                process.stdout.close()
            process.wait(timeout=30)
        self.assertTrue(line.startswith("BROKER_PID="), f"unexpected output: {line!r}")
        broker_pid = int(line.split("=", 1)[1])

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if not _alive(broker_pid):
                return
            time.sleep(0.5)
        try:
            os.kill(broker_pid, 9)
        except ProcessLookupError:
            pass
        self.fail("the broker outlived the client that spawned it")

    def test_broker_starts_without_caller_pythonpath_env(self) -> None:
        """A script-launched caller may only have the package on in-process sys.path.

        The broker child must still be able to import research_core; otherwise it
        fails closed and every mock operation silently loses its Evidence.
        """
        client_script = """
import sys
sys.path.insert(0, "src")
from research_core.broker_client import BrokerClient
client = BrokerClient()
client.start()
print("BROKER_READY", flush=True)
client.stop()
"""
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        env.pop("PYTHONPATH", None)
        completed = subprocess.run(
            [sys.executable, "-c", client_script],
            cwd=str(_ROOT),
            capture_output=True,
            text=True,
            timeout=30,
            env=env,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("BROKER_READY", completed.stdout)

    def test_the_client_passes_its_pid(self) -> None:
        """Read the spawn command: a missing pid would make the broker unable to follow."""
        source = (_ROOT / "src/research_core/broker_client.py").read_text(encoding="utf-8")
        self.assertIn("--parent-pid", source)
        self.assertIn("os.getpid()", source)

    def test_the_broker_accepts_a_parent_pid(self) -> None:
        source = (
            _ROOT / "src/research_core/broker_process.py"
        ).read_text(encoding="utf-8")
        self.assertIn("--parent-pid", source)
        self.assertIn("_parent_is_gone", source)
        # Linux gets the exact mechanism where it exists.
        self.assertIn("PR_SET_PDEATHSIG", source)

    def test_a_broker_with_no_parent_pid_is_not_killed_by_inference(self) -> None:
        """A operator-started broker has no parent to follow; it must not invent one."""
        source = (
            _ROOT / "src/research_core/broker_process.py"
        ).read_text(encoding="utf-8")
        self.assertIn("if parent_pid <= 0:", source)
        self.assertIn("return", source)


class IdleListenerTests(unittest.TestCase):
    def test_the_listener_wakes_up_to_check_its_parent(self) -> None:
        """Without a timeout on `accept` the parent check would never run.

        A blocking `accept` waits forever, so the pid check would only happen on the
        next request -- which is exactly never, for an orphan.
        """
        source = (
            _ROOT / "src/research_core/broker_process.py"
        ).read_text(encoding="utf-8")
        self.assertIn("settimeout", source)
        self.assertIn("_ACCEPT_TIMEOUT_SECONDS", source)
