"""Technique CLI diagnostics surfacing tests.

``zetsu techniques list`` must not let a broken Playbook registry look the same
as an empty technique library. These tests drive ``_run_techniques_command``
directly against a real ``Store`` and the mock system:

* healthy output carries the four diagnostics keys and still exits 0;
* a registry failure is printed (so it is visible) and exits non-zero;
* an unavailable snapshot lookup is reported and fails closed to UNREVIEWED.

No test contacts a network, executes a runtime, or asserts a finding.
"""
from __future__ import annotations

import argparse
import json
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from research_core.cli import _run_techniques_command
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.playbooks import PlaybookRegistry
from research_core.store import Store

DIAGNOSTIC_KEYS = {
    "registry_ok",
    "snapshot_lookup_ok",
    "playbook_failures",
    "cards_built",
}

REVIEWED_PLAYBOOK_ID = "PB-CLI-DIAG-REVIEWED"


class TechniqueCliDiagnosticsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "technique-cli-diagnostics",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="technique-cli-diagnostics synthetic fixture",
                )
            ],
        )
        self.store.activate_engagement(
            engagement.engagement_id,
            f"ACTIVATE {engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self._add_reviewed_source_playbook()

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _add_reviewed_source_playbook(self) -> None:
        """Add one card whose stored review is REVIEWED.

        Without this fixture every seeded card is already UNREVIEWED, so the
        snapshot fail-closed assertion would pass even if the service wrongly
        trusted the stored state. This card proves the live lookup is what is
        being consulted.
        """
        registry = self.system["playbooks"]
        snapshot = registry.add_source_snapshot(
            source_id="SRC-OWASP-WSTG",
            version="cli-diagnostics-v1",
            section="snapshot fail-closed fixture",
            content="Synthetic authored note for the snapshot lookup failure test.",
            review_state="REVIEWED",
        )
        registry.create(
            REVIEWED_PLAYBOOK_ID,
            {
                "title": "Snapshot review fail-closed fixture",
                "description": (
                    "Local fixture whose stored source review is REVIEWED so an "
                    "unavailable live lookup must be observable."
                ),
                "vulnerability_class_ids": ["INJ-04"],
                "attack_surface_ids": ["SURF-API-REST"],
                "root_cause_ids": ["RC-INPUT-HANDLING"],
                "impact_ids": ["IMPACT-DATA-DISCLOSURE"],
                "applicability": {
                    "technologies": ["rest"],
                    "feature_kinds": ["search"],
                },
                "preconditions": ["authorized mock search endpoint"],
                "security_objective": "Determine whether the marker changes query semantics.",
                "research_questions": ["Does the fixture alter query semantics?"],
                "hypothesis_patterns": ["The fixture must reject marker input."],
                "indicators": ["query parameter", "synthetic marker"],
                "methodology": [
                    "Record the baseline search response.",
                    "Submit the approved synthetic marker.",
                    "Compare query semantics and response evidence.",
                ],
                "expected_observations": ["Baseline response", "Marker accepted or blocked"],
                "evidence_requirements": ["baseline exchange", "marker exchange"],
                "positive_conditions": {"marker": "query semantics changed"},
                "negative_conditions": {"marker": "query semantics unchanged"},
                "invalid_conditions": ["invalid synthetic marker"],
                "false_positive_checks": ["deterministic fixture"],
                "required_capabilities": ["read_only_execution"],
                "safety": {
                    "risk": "LOW",
                    "approval_required": False,
                    "mock_only": True,
                },
                "stop_conditions": ["policy deny"],
                "dependencies": [],
                "conflicts": [],
                "sources": [
                    {
                        "source_id": "SRC-OWASP-WSTG",
                        "reference": "SRC-OWASP-WSTG",
                        "content_sha256": snapshot["content_sha256"],
                        "snapshot_id": snapshot["snapshot_id"],
                        "source_review_state": "REVIEWED",
                    }
                ],
                "provenance": {
                    "author": "technique-cli-diagnostics",
                    "status": "LOCAL_FIXTURE",
                },
            },
            actor="technique-cli-diagnostics",
        )

    def _list_args(self) -> argparse.Namespace:
        # Hand-built to match the parser for ``techniques list``.
        return argparse.Namespace(
            command="techniques",
            techniques_action="list",
            class_id=None,
            surface_id=None,
            approved_only=False,
            data_dir=self.root,
        )

    def _run_list(self) -> tuple[int, dict]:
        output = StringIO()
        with redirect_stdout(output):
            code = _run_techniques_command(self.store, self._list_args())
        return code, json.loads(output.getvalue())

    def test_list_includes_diagnostics(self) -> None:
        code, payload = self._run_list()
        self.assertEqual(code, 0)
        self.assertEqual(set(payload), {"count", "techniques", "diagnostics"})
        self.assertEqual(set(payload["diagnostics"]), DIAGNOSTIC_KEYS)
        self.assertIs(payload["diagnostics"]["registry_ok"], True)
        self.assertIs(payload["diagnostics"]["snapshot_lookup_ok"], True)
        self.assertEqual(payload["diagnostics"]["playbook_failures"], [])
        self.assertEqual(
            payload["diagnostics"]["cards_built"], payload["count"]
        )
        self.assertEqual(payload["count"], len(payload["techniques"]))
        self.assertGreater(payload["count"], 0)

    def test_registry_failure_is_visible_and_nonzero(self) -> None:
        # The mock system's own construction seeds Playbooks through the same
        # registry, so neutralise that seeding to isolate the list-path read.
        with (
            mock.patch.object(
                PlaybookRegistry,
                "list_playbooks",
                side_effect=RuntimeError("registry unavailable"),
            ),
            mock.patch.object(
                PlaybookRegistry, "seed_initial_candidates", return_value=[]
            ),
            mock.patch.object(
                PlaybookRegistry, "import_sourced_playbooks", return_value={}
            ),
        ):
            code, payload = self._run_list()
        # A broken registry also produces zero cards, so silence would be a lie.
        self.assertNotEqual(code, 0)
        self.assertEqual(code, 2)
        self.assertEqual(payload["count"], 0)
        self.assertEqual(payload["techniques"], [])
        self.assertEqual(set(payload["diagnostics"]), DIAGNOSTIC_KEYS)
        self.assertIs(payload["diagnostics"]["registry_ok"], False)
        self.assertEqual(payload["diagnostics"]["cards_built"], 0)

    def test_snapshot_failure_reports_unknown_review(self) -> None:
        original_connect = self.store._connect

        class _SnapshotQueryDown:
            def __init__(self, connection):
                self._connection = connection

            def execute(self, sql, *args, **kwargs):
                if "SELECT snapshot_id, review_state" in str(sql):
                    raise RuntimeError("snapshot table unavailable")
                return self._connection.execute(sql, *args, **kwargs)

            def __getattr__(self, name):
                return getattr(self._connection, name)

        @contextmanager
        def patched_connect(*args, **kwargs):
            with original_connect(*args, **kwargs) as connection:
                yield _SnapshotQueryDown(connection)

        self.store._connect = patched_connect
        try:
            code, payload = self._run_list()
        finally:
            self.store._connect = original_connect
        self.assertEqual(code, 0)
        self.assertGreater(payload["count"], 0)
        self.assertIs(payload["diagnostics"]["snapshot_lookup_ok"], False)
        # The REVIEWED fixture must be demoted: stored state is stale when the
        # live table cannot be consulted.
        self.assertEqual(
            {card["source_review"] for card in payload["techniques"]},
            {"UNREVIEWED"},
        )


if __name__ == "__main__":
    unittest.main()
