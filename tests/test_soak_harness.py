"""The soak harness runs the complete local pipeline without a target.

The one-hour soak is an operator procedure, not a unit test. This smoke test
verifies the harness itself: one complete cycle exits cleanly, reports its cost,
confirms that no request was sent, and observes the live transport as off. It
also checks the guard that refuses to run while the live transport is enabled.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core import live_transport
from scripts.soak import run_soak


class SoakHarnessTests(unittest.TestCase):
    def test_one_cycle_completes_without_a_target(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            report = run_soak(root=Path(temporary), cycles=1)
        self.assertEqual(report["status"], "OK", report["failures"])
        self.assertEqual(report["mode"], "mock-only")
        self.assertFalse(report["live_transport_enabled"])
        self.assertFalse(report["growth_checked"])
        cycles = report["cycles"]
        self.assertEqual(len(cycles), 1)
        self.assertGreater(int(cycles[0]["db_bytes"]), 0)
        self.assertGreater(int(cycles[0]["allocated_bytes"]), 0)
        self.assertGreater(int(cycles[0]["max_rss_kb"]), 0)
        self.assertGreaterEqual(int(cycles[0]["findings"]), 0)

    def test_an_enabled_live_transport_refuses_the_soak(self) -> None:
        with mock.patch.object(live_transport, "LIVE_TRANSPORT_ENABLED", True):
            with tempfile.TemporaryDirectory() as temporary:
                with self.assertRaises(RuntimeError):
                    run_soak(root=Path(temporary), cycles=1)
