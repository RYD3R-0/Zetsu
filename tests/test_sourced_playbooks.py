"""Tests for sourced playbooks.

These assert the properties that make a playbook trustworthy rather than merely
present:

- every cited source is a registered source;
- the cited section is captured as a local snapshot whose hash the playbook
  binds to, so a playbook cannot exist without captured provenance;
- the methodology is class-specific, not one template renamed;
- the sources span more than one trusted publisher;
- nothing is auto-approved, and a sourced playbook can be reviewed and approved
  through the normal lifecycle with integrity intact.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.playbooks import SOURCES, PlaybookRegistry
from research_core.sourced_playbooks import (
    CWE,
    PORTSWIGGER,
    WSTG,
    sourced_playbooks,
)
from research_core.store import Store

TRUSTED_SOURCE_IDS = {entry[0] for entry in SOURCES}


class SourcedPlaybookTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "sourced",
            [ScopeRule.from_origin("https://app.example.test", source_reference="sourced")],
        )
        self.registry = PlaybookRegistry(self.store)
        self.system = build_mock_system(self.store, self.root)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_a_meaningful_number_of_playbooks_exist(self) -> None:
        entries = sourced_playbooks()
        self.assertGreaterEqual(len(entries), 20)
        ids = [entry.playbook_id for entry in entries]
        self.assertEqual(len(ids), len(set(ids)))

    def test_every_citation_uses_a_registered_trusted_source(self) -> None:
        for entry in sourced_playbooks():
            self.assertTrue(entry.citations, entry.playbook_id)
            for citation in entry.citations:
                self.assertIn(
                    citation.source_id,
                    TRUSTED_SOURCE_IDS,
                    f"{entry.playbook_id} cites unregistered {citation.source_id}",
                )
                self.assertTrue(citation.url.startswith("https://"))
                self.assertTrue(citation.excerpt.strip())

    def test_sources_span_multiple_publishers(self) -> None:
        used = {
            citation.source_id
            for entry in sourced_playbooks()
            for citation in entry.citations
        }
        self.assertIn(WSTG, used)
        self.assertIn(CWE, used)
        self.assertIn(PORTSWIGGER, used)
        self.assertGreaterEqual(len(used), 3)

    def test_methodology_is_class_specific(self) -> None:
        seen_steps = {}
        for entry in sourced_playbooks():
            steps = tuple(entry.methodology)
            self.assertGreaterEqual(len(steps), 3, entry.playbook_id)
            # A pure template would reuse the same steps for different classes.
            self.assertNotIn(
                steps,
                seen_steps,
                f"{entry.playbook_id} reuses {seen_steps.get(steps)} methodology",
            )
            seen_steps[steps] = entry.playbook_id

    def test_import_binds_snapshots_and_stays_draft(self) -> None:
        # The factory imports at construction, so this may already be present.
        result = self.system["playbooks"].import_sourced_playbooks()
        self.assertTrue(
            result["created"] or result["skipped"],
            "import must either create or recognise existing sourced playbooks",
        )
        versions = {
            item["playbook_id"]: item
            for item in self.system["playbooks"].list_playbooks()
            if item["playbook_id"].startswith("PB-WSTG-")
        }
        self.assertGreaterEqual(len(versions), 20)
        for playbook_id, version in versions.items():
            self.assertEqual(version["status"], "DRAFT", playbook_id)
            self.assertTrue(version["integrity_ok"], playbook_id)
            self.assertTrue(version["sources"], playbook_id)
            for source in version["sources"]:
                self.assertEqual(len(str(source["content_sha256"])), 64)
                self.assertTrue(source["snapshot_id"])
                # Honesty: these are authored summaries, not captured pages.
                self.assertEqual(source["artifact_kind"], "AUTHORED_SUMMARY")
                self.assertEqual(source["source_review_state"], "UNREVIEWED")
                self.assertFalse(source["external_access"])

    def test_snapshot_is_labelled_authored_not_captured(self) -> None:
        from research_core.sourced_playbooks import citation_snapshot_content

        entry = sourced_playbooks()[0]
        content = citation_snapshot_content(entry.citations[0])
        self.assertIn("AUTHORED_SUMMARY", content)
        self.assertIn("not a captured page", content)

    def test_unregistered_source_cannot_be_cited(self) -> None:
        from research_core.sourced_playbooks import (
            SourceCitation,
            SourcedPlaybook,
            playbook_content,
        )

        base = sourced_playbooks()[0]
        forged = SourcedPlaybook(
            **{
                **base.__dict__,
                "playbook_id": "PB-FORGED-SOURCE",
                "citations": (
                    SourceCitation(
                        "SRC-NOT-REGISTERED",
                        "FAKE-1",
                        "https://example.invalid/x",
                        "fabricated",
                    ),
                ),
            }
        )
        content = playbook_content(forged)
        content["sources"] = [
            {
                "source_id": "SRC-NOT-REGISTERED",
                "reference": "FAKE-1",
                "content_sha256": "a" * 64,
            }
        ]
        with self.assertRaises(ValueError):
            self.registry.create("PB-FORGED-SOURCE", content, actor="test")

    def test_sourced_playbook_approves_with_integrity_and_selects(self) -> None:
        self.system["playbooks"].import_sourced_playbooks()
        registry = self.system["playbooks"]
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            registry.transition(
                "PB-WSTG-ATHZ-04-IDOR",
                1,
                status,
                actor=f"reviewer-{role.lower()}",
                role=role,
                rationale="Reviewed sourced IDOR methodology.",
            )
        version = registry.get_version("PB-WSTG-ATHZ-04-IDOR", 1)
        self.assertEqual(version["status"], "APPROVED")
        self.assertTrue(version["integrity_ok"])
        selection = registry.select(
            self.engagement.engagement_id,
            classification_ids=["AZ-01", "SURF-API-REST"],
            technologies=["rest"],
            capabilities=["read_only_execution", "two_account_contexts"],
        )
        ids = [item["playbook_id"] for item in selection["selected"]]
        self.assertIn("PB-WSTG-ATHZ-04-IDOR", ids)
        # The selected guidance is advisory only.
        for item in selection["selected"]:
            self.assertFalse(item["execution_authorized"])
            self.assertTrue(item["advisory_only"])

    def test_class_coverage_of_playbooks_increased(self) -> None:
        from research_core.capability_matrix import CapabilityMatrixService

        self.system["playbooks"].import_sourced_playbooks()
        # Approve every sourced playbook so the matrix reports real coverage.
        registry = self.system["playbooks"]
        for item in registry.list_playbooks():
            if not item["playbook_id"].startswith("PB-WSTG-"):
                continue
            for status, role in (
                ("PROPOSED", "AUTHOR"),
                ("REVIEWED", "REVIEWER"),
                ("APPROVED", "APPROVER"),
            ):
                registry.transition(
                    item["playbook_id"],
                    item["version"],
                    status,
                    actor=f"r-{role.lower()}",
                    role=role,
                    rationale="bulk review for coverage measure",
                )
        matrix = CapabilityMatrixService(
            self.store, playbooks=registry
        ).build()
        # All sourced playbooks were just approved, so they count.
        self.assertGreater(matrix["with_approved_playbook"], 15)
        self.assertEqual(matrix["live_capable"], 0)


if __name__ == "__main__":
    unittest.main()
