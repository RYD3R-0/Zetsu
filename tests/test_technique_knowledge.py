"""Technique knowledge card derivation tests.

These tests build a real Store and a real PlaybookRegistry, then derive
technique cards from stored Playbook versions. They assert the deterministic,
provenance-bearing contract of the knowledge layer only: no execution, no
network, no finding claims.
"""
from __future__ import annotations

import hashlib
import re
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

from research_core.playbooks import PlaybookRegistry
from research_core.store import Store
from research_core.taxonomy import TaxonomyRegistry
from research_core.technique_knowledge import (
    TECHNIQUE_ID_PREFIX,
    TechniqueCard,
    TechniqueKnowledgeService,
    make_technique_id,
)


class TechniqueKnowledgeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        TaxonomyRegistry(self.store).seed_default()
        self.registry = PlaybookRegistry(self.store)
        self.registry.seed_sources()
        self.service = TechniqueKnowledgeService(self.store, self.registry)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _content(self, **overrides):
        content = {
            "title": "Synthetic technique knowledge fixture",
            "description": "Local synthetic methodology fixture for technique cards.",
            "vulnerability_class_ids": ["INJ-04"],
            "attack_surface_ids": ["SURF-API-REST"],
            "root_cause_ids": ["RC-INPUT-HANDLING"],
            "impact_ids": ["IMPACT-DATA-DISCLOSURE"],
            "applicability": {"technologies": ["rest"], "feature_kinds": ["search"]},
            "preconditions": ["authorized mock search endpoint"],
            "security_objective": "Determine whether a marker changes query semantics.",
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
            "safety": {"risk": "LOW", "approval_required": False, "mock_only": True},
            "stop_conditions": ["policy deny"],
            "dependencies": [],
            "conflicts": [],
            "sources": [
                {"source_id": "SRC-OWASP-WSTG", "reference": "SRC-OWASP-WSTG"}
            ],
            "provenance": {"author": "technique-test", "status": "LOCAL_FIXTURE"},
        }
        content.update(overrides)
        return content

    def _create(self, playbook_id: str, **overrides):
        return self.registry.create(
            playbook_id,
            self._content(**overrides),
            actor="technique-test",
        )

    def test_make_technique_id_is_deterministic_and_shaped(self) -> None:
        first = make_technique_id("PB-ONE", 1, "INJ-04", "SURF-API-REST")
        second = make_technique_id("PB-ONE", 1, "INJ-04", "SURF-API-REST")
        self.assertEqual(first, second)
        self.assertTrue(first.startswith(TECHNIQUE_ID_PREFIX))
        self.assertRegex(first, r"^TECH-[0-9a-f]{20}$")
        self.assertEqual(len(first), len("TECH-") + 20)
        self.assertEqual(
            first,
            "TECH-"
            + hashlib.sha256(b"PB-ONE:1:INJ-04:SURF-API-REST").hexdigest()[:20],
        )
        self.assertNotEqual(
            first, make_technique_id("PB-ONE", 1, "INJ-05", "SURF-API-REST")
        )
        self.assertRegex(first, re.escape(TECHNIQUE_ID_PREFIX) + r"[0-9a-f]{20}")

    def test_cross_product_and_dedupe(self) -> None:
        self._create(
            "PB-CROSS",
            vulnerability_class_ids=["INJ-04", "AZ-01", "INJ-04"],
            attack_surface_ids=["SURF-API-REST", "SURF-WEB-UI"],
        )
        cards = self.service.cards()
        pairs = [(card.class_id, card.surface_id) for card in cards]
        self.assertEqual(
            pairs,
            [
                ("AZ-01", "SURF-API-REST"),
                ("AZ-01", "SURF-WEB-UI"),
                ("INJ-04", "SURF-API-REST"),
                ("INJ-04", "SURF-WEB-UI"),
            ],
        )
        self.assertEqual(len({card.technique_id for card in cards}), 4)

    def test_empty_class_list_and_empty_surface_list_degrade(self) -> None:
        self._create(
            "PB-NO-SURFACE",
            attack_surface_ids=[],
            vulnerability_class_ids=["INJ-04", "AZ-01"],
        )
        self._create(
            "PB-NO-CLASS",
            attack_surface_ids=["SURF-API-REST", "SURF-WEB-UI"],
            vulnerability_class_ids=[],
        )
        self._create(
            "PB-NEITHER",
            attack_surface_ids=[],
            vulnerability_class_ids=[],
        )
        cards = self.service.cards()
        self.assertEqual(
            [(card.playbook_id, card.class_id, card.surface_id) for card in cards],
            [
                ("PB-NO-CLASS", "", "SURF-API-REST"),
                ("PB-NO-CLASS", "", "SURF-WEB-UI"),
                ("PB-NO-SURFACE", "AZ-01", ""),
                ("PB-NO-SURFACE", "INJ-04", ""),
            ],
        )

    def test_malformed_stored_version_normalizes(self) -> None:
        self._create("PB-MALFORMED")

        def mutate(version: dict[str, object]) -> dict[str, object]:
            version = dict(version)
            version["sources"] = "not-a-list"
            version["methodology"] = "a single string step"
            version["indicators"] = ["ok", 7, "", "   ", None, "kept"]
            version["applicability"] = "not-a-dict"
            version["positive_conditions"] = ["not", "a", "dict"]
            version["security_objective"] = None
            return version

        original = self.registry.list_playbooks
        self.registry.list_playbooks = lambda: [
            mutate(item) for item in original()
        ]
        try:
            cards = self.service.cards()
        finally:
            self.registry.list_playbooks = original

        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertIsInstance(card, TechniqueCard)
        self.assertEqual(card.methodology, ("a single string step",))
        self.assertEqual(card.indicators, ("ok", "kept"))
        self.assertEqual(card.applicability, {})
        self.assertEqual(card.positive_condition, {})
        self.assertEqual(card.objective, "")
        self.assertEqual(card.source_review, "NONE")
        self.assertEqual(card.source_ids, ())
        self.assertEqual(card.as_dict()["methodology"], ["a single string step"])

    def test_source_review_uses_live_snapshot_state(self) -> None:
        snapshot = self.registry.add_source_snapshot(
            source_id="SRC-OWASP-WSTG",
            version="technique-fixture-v1",
            section="synthetic-section",
            content="Local synthetic snapshot for live review-state lookup.",
            review_state="UNREVIEWED",
            provenance="technique-test",
        )
        content = self._content()
        content["sources"] = [
            {
                "source_id": "SRC-OWASP-WSTG",
                "reference": "SRC-OWASP-WSTG",
                "snapshot_id": snapshot["snapshot_id"],
                "content_sha256": snapshot["content_sha256"],
                "source_review_state": "UNREVIEWED",
            }
        ]
        self.registry.create(
            "PB-LIVE-REVIEW", content, actor="technique-test"
        )
        self.assertEqual(self.service.cards()[0].source_review, "UNREVIEWED")
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE playbook_source_snapshots SET review_state = 'REVIEWED' "
                "WHERE snapshot_id = ?",
                (snapshot["snapshot_id"],),
            )
        cards = self.service.cards()
        self.assertEqual(cards[0].source_review, "REVIEWED")
        self.assertEqual(cards[0].source_ids, ("SRC-OWASP-WSTG",))

    def test_source_review_aggregation_states(self) -> None:
        self._create("PB-REVIEW-MIX")
        content = self._content(
            sources=[
                {
                    "source_id": "SRC-OWASP-WSTG",
                    "reference": "SRC-OWASP-WSTG",
                    "source_review_state": "REVIEWED",
                },
                {
                    "source_id": "SRC-MITRE-CWE",
                    "reference": "SRC-MITRE-CWE",
                    "source_review_state": "UNREVIEWED",
                },
            ]
        )
        self.registry.create("PB-REVIEW-MIXED", content, actor="technique-test")
        rejected = self._content(
            sources=[
                {
                    "source_id": "SRC-OWASP-WSTG",
                    "reference": "SRC-OWASP-WSTG",
                    "source_review_state": "REJECTED",
                }
            ]
        )
        self.registry.create("PB-REVIEW-REJECTED", rejected, actor="technique-test")
        by_playbook = {
            card.playbook_id: card for card in self.service.cards()
        }
        self.assertEqual(by_playbook["PB-REVIEW-MIX"].source_review, "UNREVIEWED")
        self.assertEqual(by_playbook["PB-REVIEW-MIXED"].source_review, "MIXED")
        self.assertEqual(by_playbook["PB-REVIEW-REJECTED"].source_review, "MIXED")

    def test_coverage_counts_covered_and_uncovered_classes(self) -> None:
        self._create("PB-COVERAGE", vulnerability_class_ids=["INJ-04"])
        coverage = self.service.coverage(
            taxonomy_classes=[
                ("INJ-04", "INJ", "SQL injection", "Semantics change."),
                ("AZ-01", "AZ", "IDOR/BOLA", "Object authorization."),
            ]
        )
        self.assertEqual(coverage["total_classes"], 2)
        self.assertEqual(coverage["classes_with_technique"], 1)
        self.assertEqual(coverage["classes_without_technique"], ["AZ-01"])
        self.assertEqual(coverage["classes_with_reviewed_technique"], 0)
        self.assertEqual(coverage["classes_unreviewed_only"], ["INJ-04"])
        self.assertEqual(coverage["techniques_total"], 1)
        self.assertEqual(
            coverage["by_surface"], {"SURF-API-REST": 1}
        )
        self.assertEqual(
            coverage["by_review"],
            {"REVIEWED": 0, "UNREVIEWED": 1, "MIXED": 0, "NONE": 0},
        )
        self.assertIn("not verified findings", str(coverage["note"]))

    def test_coverage_counts_reviewed_technique(self) -> None:
        content = self._content(
            sources=[
                {
                    "source_id": "SRC-OWASP-WSTG",
                    "reference": "SRC-OWASP-WSTG",
                    "source_review_state": "REVIEWED",
                }
            ]
        )
        self.registry.create("PB-COVERAGE-REVIEWED", content, actor="technique-test")
        coverage = self.service.coverage(
            taxonomy_classes=[
                ("INJ-04", "INJ", "SQL injection", "Semantics change."),
                ("AZ-01", "AZ", "IDOR/BOLA", "Object authorization."),
            ]
        )
        self.assertEqual(coverage["classes_with_technique"], 1)
        self.assertEqual(coverage["classes_with_reviewed_technique"], 1)
        self.assertEqual(coverage["classes_unreviewed_only"], [])
        self.assertEqual(
            coverage["by_review"],
            {"REVIEWED": 1, "UNREVIEWED": 0, "MIXED": 0, "NONE": 0},
        )

    def test_include_untrusted_false_excludes_untrusted_version(self) -> None:
        self._create("PB-TRUSTED")
        self._create("PB-UNTRUSTED", title="Untrusted technique fixture")
        original = self.registry.list_playbooks

        def patched():
            result = []
            for item in original():
                copy = dict(item)
                if copy["playbook_id"] == "PB-UNTRUSTED":
                    copy["integrity_ok"] = False
                result.append(copy)
            return result

        self.registry.list_playbooks = patched
        try:
            trusted_only = self.service.cards(include_untrusted=False)
            everything = self.service.cards(include_untrusted=True)
        finally:
            self.registry.list_playbooks = original
        self.assertEqual(
            [card.playbook_id for card in trusted_only], ["PB-TRUSTED"]
        )
        self.assertEqual(
            [card.playbook_id for card in everything],
            ["PB-TRUSTED", "PB-UNTRUSTED"],
        )

    def test_status_filter_and_deterministic_ordering(self) -> None:
        self._create("PB-B", title="Ordering fixture B")
        self._create("PB-A", title="Ordering fixture A")
        first = self.service.cards()
        second = self.service.cards()
        self.assertEqual(
            [(card.class_id, card.surface_id, card.playbook_id, card.version)
             for card in first],
            [(card.class_id, card.surface_id, card.playbook_id, card.version)
             for card in second],
        )
        self.assertEqual(
            [card.playbook_id for card in first], ["PB-A", "PB-B"]
        )
        self.assertEqual(
            self.service.cards(statuses=("APPROVED",)), []
        )

    def test_for_class_and_for_surface_filter(self) -> None:
        self._create(
            "PB-FILTER",
            vulnerability_class_ids=["INJ-04", "AZ-01"],
            attack_surface_ids=["SURF-API-REST", "SURF-WEB-UI"],
        )
        class_cards = self.service.for_class("INJ-04")
        self.assertEqual(
            {(card.class_id, card.surface_id) for card in class_cards},
            {("INJ-04", "SURF-API-REST"), ("INJ-04", "SURF-WEB-UI")},
        )
        surface_cards = self.service.for_surface("SURF-WEB-UI")
        self.assertEqual(
            {(card.class_id, card.surface_id) for card in surface_cards},
            {("INJ-04", "SURF-WEB-UI"), ("AZ-01", "SURF-WEB-UI")},
        )

    def test_cards_tolerate_missing_or_failing_registry(self) -> None:
        self.assertEqual(TechniqueKnowledgeService(self.store, None).cards(), [])

        class Broken:
            def list_playbooks(self):
                raise RuntimeError("registry unavailable")

        service = TechniqueKnowledgeService(self.store, Broken())
        self.assertEqual(service.cards(), [])
        self.assertIs(service.diagnostics()["registry_ok"], False)
        self.assertIs(service.diagnostics()["snapshot_lookup_ok"], False)
        self.assertEqual(service.diagnostics()["cards_built"], 0)
        self.assertEqual(
            service.coverage(
                taxonomy_classes=[("INJ-04", "INJ", "SQL injection", "Semantics.")]
            )["diagnostics"]["registry_ok"],
            False,
        )

        class NonList:
            def list_playbooks(self):
                return ("not", "a", "list")

        service = TechniqueKnowledgeService(self.store, NonList())
        self.assertEqual(service.cards(), [])
        self.assertIs(service.diagnostics()["registry_ok"], False)

    def test_diagnostics_default_before_first_cards_call(self) -> None:
        service = TechniqueKnowledgeService(self.store, self.registry)
        self.assertEqual(
            service.diagnostics(),
            {
                "registry_ok": False,
                "snapshot_lookup_ok": False,
                "playbook_failures": [],
                "cards_built": 0,
            },
        )

    def test_card_as_dict_round_trips_content(self) -> None:
        self._create("PB-DICT")
        card = self.service.cards()[0]
        # Contract field mappings from stored Playbook content.
        self.assertEqual(card.objective, "Determine whether a marker changes query semantics.")
        self.assertEqual(card.disconfirmation, ("deterministic fixture",))
        self.assertEqual(card.invalid_conditions, ("invalid synthetic marker",))
        self.assertEqual(card.positive_condition, {"marker": "query semantics changed"})
        self.assertEqual(card.negative_condition, {"marker": "query semantics unchanged"})
        self.assertEqual(card.required_capabilities, ("read_only_execution",))
        self.assertEqual(card.stop_conditions, ("policy deny",))
        self.assertEqual(card.applicability["technologies"], ["rest"])
        self.assertEqual(card.class_id, "INJ-04")
        self.assertEqual(card.surface_id, "SURF-API-REST")
        self.assertEqual(card.status, "DRAFT")
        self.assertTrue(card.integrity_ok)
        self.assertEqual(len(card.content_hash), 64)
        payload = card.as_dict()
        self.assertEqual(payload["technique_id"], card.technique_id)
        self.assertEqual(payload["objective"], card.objective)
        self.assertEqual(payload["methodology"], list(card.methodology))
        self.assertEqual(payload["positive_condition"], card.positive_condition)
        self.assertIsInstance(payload["indicators"], list)
        self.assertIsInstance(payload["source_ids"], list)

    def test_latest_version_only_is_emitted(self) -> None:
        self._create("PB-VERSIONED", title="Version one technique")
        self.registry.add_version(
            "PB-VERSIONED",
            self._content(title="Version two technique"),
            actor="technique-test",
        )
        cards = self.service.cards()
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0].version, 2)
        self.assertEqual(cards[0].title, "Version two technique")

    def test_missing_snapshot_row_uses_stored_review(self) -> None:
        content = self._content(
            sources=[
                {
                    "source_id": "SRC-OWASP-WSTG",
                    "reference": "SRC-OWASP-WSTG",
                    "snapshot_id": "snapshot-does-not-exist",
                    "source_review_state": "REVIEWED",
                }
            ]
        )
        self.registry.create("PB-MISSING-SNAP", content, actor="technique-test")
        card = self.service.cards()[0]
        # The live lookup ran successfully and simply had no row, so the stored
        # state remains the best available evidence.
        self.assertEqual(card.source_review, "REVIEWED")
        self.assertIs(self.service.diagnostics()["snapshot_lookup_ok"], True)

    def test_unavailable_snapshot_lookup_fails_closed(self) -> None:
        content = self._content(
            sources=[
                {
                    "source_id": "SRC-OWASP-WSTG",
                    "reference": "SRC-OWASP-WSTG",
                    "snapshot_id": "snapshot-live-table-down",
                    "source_review_state": "REVIEWED",
                }
            ]
        )
        self.registry.create("PB-STALE-SNAP", content, actor="technique-test")

        original_connect = self.store._connect

        class _SnapshotQueryDown:
            def __init__(self, connection):
                self._connection = connection

            def execute(self, sql, *args, **kwargs):
                if "playbook_source_snapshots" in str(sql):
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
            cards = self.service.cards()
            diagnostics = self.service.diagnostics()
        finally:
            self.store._connect = original_connect
        self.assertEqual(len(cards), 1)
        # A stored REVIEWED state is stale when the live table is unreachable.
        self.assertEqual(cards[0].source_review, "UNREVIEWED")
        self.assertIs(diagnostics["snapshot_lookup_ok"], False)

    def test_per_playbook_conversion_failure_is_recorded(self) -> None:
        self._create("PB-FAIL")
        self._create("PB-OK", title="Healthy technique fixture")

        original = self.service._cards_for_playbook

        def flaky(version, pairs, live_reviews, live_available):
            if version.get("playbook_id") == "PB-FAIL":
                raise ValueError("conversion failed")
            return original(version, pairs, live_reviews, live_available)

        with mock.patch.object(self.service, "_cards_for_playbook", flaky):
            cards = self.service.cards()
            coverage = self.service.coverage(
                taxonomy_classes=[
                    ("INJ-04", "INJ", "SQL injection", "Semantics change."),
                ]
            )
        self.assertEqual([card.playbook_id for card in cards], ["PB-OK"])
        failures = self.service.diagnostics()["playbook_failures"]
        self.assertEqual(
            failures,
            [{"playbook_id": "PB-FAIL", "error_class": "ValueError"}],
        )
        self.assertEqual(
            coverage["diagnostics"]["playbook_failures"],
            [{"playbook_id": "PB-FAIL", "error_class": "ValueError"}],
        )

    def test_trusted_vs_reviewed_coverage_separation(self) -> None:
        reviewed_sources = [
            {
                "source_id": "SRC-OWASP-WSTG",
                "reference": "SRC-OWASP-WSTG",
                "source_review_state": "REVIEWED",
            }
        ]
        draft = self._content(sources=reviewed_sources)
        self.registry.create("PB-DRAFT-REVIEWED", draft, actor="technique-test")
        coverage = self.service.coverage(
            taxonomy_classes=[
                ("INJ-04", "INJ", "SQL injection", "Semantics change."),
            ]
        )
        self.assertEqual(coverage["classes_with_reviewed_technique"], 1)
        self.assertEqual(coverage["classes_with_trusted_technique"], 0)
        self.assertEqual(coverage["techniques_trusted"], 0)
        self.assertIn(
            "counts source review only, not execution approval",
            str(coverage["note"]),
        )

        approved = self._content(
            title="Approved technique fixture",
            sources=reviewed_sources,
        )
        self.registry.create("PB-APPROVED-REVIEWED", approved, actor="technique-test")
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            self.registry.transition(
                "PB-APPROVED-REVIEWED",
                1,
                status,
                actor=f"reviewer-{role.lower()}",
                role=role,
                rationale="reviewed for trust-separation coverage test",
            )
        coverage = self.service.coverage(
            taxonomy_classes=[
                ("INJ-04", "INJ", "SQL injection", "Semantics change."),
            ]
        )
        self.assertEqual(coverage["classes_with_trusted_technique"], 1)
        self.assertEqual(coverage["techniques_trusted"], 1)
        self.assertEqual(coverage["techniques_total_label"], "technique_cards")

    def test_coverage_counts_card_with_unknown_class_id(self) -> None:
        self._create("PB-NO-CLASS-COVERAGE", vulnerability_class_ids=[])
        coverage = self.service.coverage(
            taxonomy_classes=[
                ("INJ-04", "INJ", "SQL injection", "Semantics change."),
            ]
        )
        self.assertEqual(coverage["classes_with_unknown_class_id"], 1)
        self.assertEqual(coverage["classes_with_technique"], 0)

    def test_module_does_not_expose_execution_surface(self) -> None:
        import research_core.technique_knowledge as module

        for forbidden in (
            "requests",
            "urllib",
            "socket",
            "subprocess",
            "http.client",
            "browser",
            "execution",
        ):
            self.assertFalse(
                hasattr(module, forbidden),
                f"technique knowledge must not import {forbidden}",
            )


if __name__ == "__main__":
    unittest.main()
