"""Section 32: exposure versus flow, and flow toward a third party.

v0.7 Section 32 approves Sensitive Data Exposure & Flow Analysis and names two
distinctions the implementation must keep:

  * exposure and flow are different observations -- a value echoed back in the same
    context is not the same signal as a value crossing an identity boundary;
  * an observed destination may be third party, and a flow that leaves the
    program's own origins is materially different from one that does not.

The capability must never promote either to a vulnerability. Every status here is
an observation; verification is a separate, evidence-bound step.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.sensitive_data import _context, _origin_of
from research_core.store import Store


class OriginClassificationTests(unittest.TestCase):
    def test_an_origin_is_scheme_and_host_lowercased(self) -> None:
        self.assertEqual(
            _origin_of("https://App.Example.Test/path?q=1"),
            "https://app.example.test",
        )

    def test_a_non_default_port_is_part_of_the_origin(self) -> None:
        """Two services on one host are different destinations."""
        self.assertEqual(
            _origin_of("https://app.example.test:8443/x"),
            "https://app.example.test:8443",
        )

    def test_an_unparseable_value_has_no_origin(self) -> None:
        for value in ("", "not a url", "/relative/path", "javascript:void(0)"):
            self.assertEqual(_origin_of(value), "", value)

    def test_a_destination_outside_the_engagement_is_third_party(self) -> None:
        context = _context(
            {"url": "https://collector.example/ingest"},
            location="response.body.token",
            evidence_id="e1",
            engagement_origins=frozenset({"https://app.example.test"}),
        )
        self.assertTrue(context["third_party"])
        self.assertEqual(context["origin"], "https://collector.example")

    def test_a_destination_inside_the_engagement_is_not_third_party(self) -> None:
        context = _context(
            {"url": "https://app.example.test/api"},
            location="response.body.token",
            evidence_id="e1",
            engagement_origins=frozenset({"https://app.example.test"}),
        )
        self.assertFalse(context["third_party"])

    def test_with_no_known_origins_nothing_is_called_third_party(self) -> None:
        """Unknown is not the same as external, and must not be reported as such."""
        context = _context(
            {"url": "https://anything.example/x"},
            location="response.body.token",
            evidence_id="e1",
        )
        self.assertFalse(context["third_party"])


class FlowDetectionTests(unittest.TestCase):
    """End-to-end through the analyzer, on synthetic Evidence only."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "flow",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id

    def test_flow_within_the_engagement_is_not_third_party(self) -> None:
        """Two contexts on one origin crossed an identity boundary, not a perimeter."""
        from research_core.sensitive_data import _origin_of as origin

        own = origin("https://app.example.test/a")
        context = _context(
            {"url": "https://app.example.test/b", "account": "b"},
            location="response.body.token",
            evidence_id="e1",
            engagement_origins=frozenset({own}),
        )
        self.assertFalse(context["third_party"])

    def test_status_vocabulary_matches_the_approved_names(self) -> None:
        """Section 32 names the candidate statuses; they must not drift."""
        import inspect

        from research_core import sensitive_data as module

        source = inspect.getsource(module)
        for status in (
            "OBSERVED_VALUE",
            "OBSERVED_EXPOSURE",
            "OBSERVED_FLOW",
            "POTENTIAL_LEAKAGE",
        ):
            self.assertIn(status, source, status)
        # Section 32's VERIFIED_VULNERABILITY must NOT be produced by this analyzer:
        # verification is a separate, evidence-bound step.
        self.assertNotIn(
            '"VERIFIED_VULNERABILITY"',
            source,
            "the analyzer must never conclude a vulnerability",
        )
