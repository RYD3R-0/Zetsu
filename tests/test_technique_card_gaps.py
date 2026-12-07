"""Coverage-gap tests for technique cards on reachable taxonomy classes.

These assert that the authored sourced playbooks close the measured knowledge
gap for mock-representable classes, and that closing it stays at the knowledge
layer: cards are DRAFT, cite registered sources, carry class-specific
methodology, and grant no execution authority. Classes the project has declared
``NOT_MOCK_REPRESENTABLE`` must stay without cards.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.factory import build_mock_system
from research_core.sourced_playbooks import sourced_playbooks
from research_core.store import Store
from research_core.technique_knowledge import TechniqueKnowledgeService

# The measured gap: reachable classes that previously had no technique card.
GAP_CLASSES = (
    "AUTH-07",
    "BL-02",
    "BL-03",
    "BL-04",
    "BL-05",
    "BRW-04",
    "BRW-09",
    "INJ-02",
    "MIS-02",
    "MIS-03",
    "MIS-04",
    "SRF-02",
    "SRF-03",
    "SRF-04",
)

NEW_PLAYBOOK_IDS = (
    "PB-WSTG-IDNT-02-REGISTRATION",
    "PB-WSTG-BUSL-01-PRICE-MANIP",
    "PB-WSTG-BUSL-04-RACE",
    "PB-WSTG-BUSL-03-TOCTOU",
    "PB-WSTG-BUSL-05-REPLAY",
    "PB-WSTG-CLNT-04-OPEN-REDIRECT",
    "PB-WSTG-CLNT-11-ORIGIN-REFERER",
    "PB-WSTG-INPV-02-STORED-XSS",
    "PB-WSTG-CONF-05-ADMIN-DEBUG",
    "PB-WSTG-CONF-11-CLOUD-STORAGE",
    "PB-WSTG-CONF-07-HEADER-POLICY",
    "PB-WSTG-INPV-07-XXE",
    "PB-WSTG-ATHZ-01-PATH-TRAVERSAL",
    "PB-WSTG-BUSL-08-FILE-UPLOAD",
)

NOT_REPRESENTABLE = ("INJ-03", "BRW-03")


class TechniqueCardGapTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.store = Store(cls.root / "state.sqlite3")
        cls.system = build_mock_system(cls.store, cls.root)
        cls.service = TechniqueKnowledgeService(
            cls.store, cls.system["playbooks"]
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def _entries_by_id(self):
        return {entry.playbook_id: entry for entry in sourced_playbooks()}

    def _new_cards(self):
        return [
            card
            for card in self.service.cards()
            if card.playbook_id in NEW_PLAYBOOK_IDS
        ]

    def test_all_reachable_gaps_now_have_a_card(self) -> None:
        coverage = self.service.coverage()
        with_technique = set(coverage["classes_without_technique"])
        missing = [class_id for class_id in GAP_CLASSES if class_id in with_technique]
        self.assertEqual(missing, [], f"gap classes still uncovered: {missing}")

        covered_classes = {
            card.class_id
            for card in self.service.cards()
            if card.playbook_id in NEW_PLAYBOOK_IDS
        }
        self.assertEqual(
            sorted(set(GAP_CLASSES) - covered_classes),
            [],
            "each gap class needs at least one card from a new playbook",
        )

    def test_new_entries_have_class_specific_methodology(self) -> None:
        entries = self._entries_by_id()
        seen: dict[tuple[str, ...], str] = {}
        for playbook_id in NEW_PLAYBOOK_IDS:
            entry = entries.get(playbook_id)
            self.assertIsNotNone(entry, f"missing new playbook {playbook_id}")
            assert entry is not None
            steps = tuple(entry.methodology)
            self.assertGreaterEqual(
                len(steps), 4, f"{playbook_id} needs at least four method steps"
            )
            self.assertNotIn(
                steps,
                seen,
                f"{playbook_id} reuses {seen.get(steps)} methodology",
            )
            seen[steps] = playbook_id

    def test_new_entries_cite_registered_sources_only(self) -> None:
        registered = {
            str(source["source_id"])
            for source in self.system["playbooks"].list_sources()
        }
        self.assertTrue(registered, "source registry must be seeded")
        entries = self._entries_by_id()
        for playbook_id in NEW_PLAYBOOK_IDS:
            entry = entries.get(playbook_id)
            self.assertIsNotNone(entry, f"missing new playbook {playbook_id}")
            assert entry is not None
            self.assertTrue(entry.citations, f"{playbook_id} needs a citation")
            for citation in entry.citations:
                self.assertIn(
                    citation.source_id,
                    registered,
                    f"{playbook_id} cites unregistered {citation.source_id}",
                )

    def test_new_entries_are_draft_not_trusted(self) -> None:
        cards = self._new_cards()
        self.assertTrue(cards, "new playbooks must produce technique cards")
        for card in cards:
            self.assertEqual(card.status, "DRAFT", card.technique_id)
            self.assertNotEqual(card.status, "APPROVED", card.technique_id)
        coverage = self.service.coverage()
        self.assertEqual(
            coverage["classes_with_trusted_technique"],
            0,
            "adding knowledge must not create executable capability",
        )

    def test_not_representable_classes_remain_without_cards(self) -> None:
        without = set(self.service.coverage()["classes_without_technique"])
        for class_id in NOT_REPRESENTABLE:
            self.assertIn(class_id, without)

    def test_coverage_rises(self) -> None:
        coverage = self.service.coverage()
        # 46, not 49. The earlier 49 included five classes that were only
        # "covered" because a playbook claimed a mechanism it did not actually
        # test (INJ-05, INJ-09, MIS-06, BRW-08, AZ-07). Removing those false
        # claims is correct, so the honest threshold is lower: asserting 49
        # would require restoring the inaccuracies.
        self.assertGreaterEqual(coverage["classes_with_technique"], 46)


if __name__ == "__main__":
    unittest.main()
