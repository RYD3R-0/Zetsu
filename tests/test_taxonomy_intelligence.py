"""Taxonomy governance and adaptive discovery (DDR-02).

Two properties are pinned here.

**Governance.** Subclass IDs are a permanent public identity. Change is versioned,
append-only, attributed, and APPROVER-gated. A retired ID stays interpretable for
history but cannot receive new classifications, because extending a withdrawn
meaning silently redefines the past.

**Intelligence.** The taxonomy is not treated as an unquestionable boundary: the
system notices when observations map to no subclass, when one entity is split
across several, and when an identifier is still being used through migration, and
turns those into proposals with reasoning and a computed impact. A proposal is a
recommendation; nothing here changes the taxonomy, which is the point.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.store import Store
from research_core.taxonomy import TaxonomyRegistry
from research_core.taxonomy_intelligence import (
    PROPOSAL_KINDS,
    TaxonomyGovernanceError,
    TaxonomyIntelligence,
    classify_with_governance,
)


class TaxonomyGovernanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "taxonomy-governance",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.registry = TaxonomyRegistry(self.store)
        self.registry.seed_default()
        self.intelligence = TaxonomyIntelligence(self.store)

    # -- proposal lifecycle -------------------------------------------------
    def test_unknown_proposal_kind_is_refused(self) -> None:
        with self.assertRaises(TaxonomyGovernanceError):
            self.intelligence.draft_proposal(
                proposal_kind="MAKE_IT_BETTER", reasoning="vague"
            )

    def test_a_proposal_requires_reasoning(self) -> None:
        with self.assertRaises(TaxonomyGovernanceError):
            self.intelligence.draft_proposal(
                proposal_kind="NEW_SUBCLASS", reasoning="   "
            )

    def test_drafting_does_not_change_the_taxonomy(self) -> None:
        """A proposal is a recommendation, never an effect."""
        before = self.intelligence.list_proposals()
        proposal = self.intelligence.draft_proposal(
            proposal_kind="NEW_SUBCLASS",
            reasoning="An observed shape has no subclass.",
            payload={"observed_id": "AUTH-99"},
        )
        after = self.intelligence.list_proposals()
        self.assertEqual(len(after), len(before) + 1)
        self.assertEqual(proposal["status"], "PROPOSED")
        self.assertEqual(len(TaxonomyRegistry(self.store).list_entries(dimension="VULNERABILITY_CLASS")), 53)

    def test_only_an_approver_may_decide(self) -> None:
        proposal = self.intelligence.draft_proposal(
            proposal_kind="NEW_SUBCLASS", reasoning="Gap."
        )
        for role in ("RESEARCHER", "LEARNING", "RA18", ""):
            with self.assertRaises(TaxonomyGovernanceError):
                self.intelligence.decide(
                    str(proposal["proposal_id"]),
                    approved=True,
                    approver="someone",
                    role=role,
                    rationale="trying",
                )
        self.assertEqual(
            self.intelligence.get_proposal(str(proposal["proposal_id"]))["status"],
            "PROPOSED",
        )

    def test_approval_is_attributed_and_recorded(self) -> None:
        proposal = self.intelligence.draft_proposal(
            proposal_kind="NEW_SUBCLASS", reasoning="Gap."
        )
        decided = self.intelligence.decide(
            str(proposal["proposal_id"]),
            approved=True,
            approver="researcher-1",
            role="APPROVER",
            rationale="Worth adding.",
        )
        self.assertEqual(decided["status"], "APPROVED")
        self.assertEqual(decided["decided_by"], "researcher-1")
        self.assertEqual(decided["decision_rationale"], "Worth adding.")
        self.assertIsNotNone(decided["decided_at"])

    def test_a_decided_proposal_cannot_be_decided_again(self) -> None:
        proposal = self.intelligence.draft_proposal(
            proposal_kind="NEW_SUBCLASS", reasoning="Gap."
        )
        self.intelligence.decide(
            str(proposal["proposal_id"]),
            approved=False,
            approver="researcher-1",
            role="APPROVER",
            rationale="Not warranted.",
        )
        with self.assertRaises(TaxonomyGovernanceError):
            self.intelligence.decide(
                str(proposal["proposal_id"]),
                approved=True,
                approver="researcher-1",
                role="APPROVER",
                rationale="Changed my mind.",
            )

    def test_unapproved_proposal_cannot_be_applied(self) -> None:
        proposal = self.intelligence.draft_proposal(
            proposal_kind="MERGE_SUBCLASSES",
            reasoning="Overlap.",
            payload={"entry_ids": ["AUTH-01", "AUTH-02"]},
        )
        with self.assertRaises(TaxonomyGovernanceError) as caught:
            self.intelligence.apply(
                str(proposal["proposal_id"]), role="APPROVER", actor="r1"
            )
        self.assertIn("APPROVED", str(caught.exception))

    def test_deprecation_requires_a_replacement(self) -> None:
        """Retired must stay different from deleted: history needs a target."""
        with self.assertRaises(TaxonomyGovernanceError) as caught:
            self.intelligence.draft_proposal(
                proposal_kind="DEPRECATE",
                reasoning="No longer distinct.",
                payload={"entry_id": "AUTH-02"},
            )
        self.assertIn("replacement_id", str(caught.exception))

    def test_deprecation_preserves_historical_resolution(self) -> None:
        proposal = self.intelligence.draft_proposal(
            proposal_kind="DEPRECATE",
            reasoning="AUTH-02 is subsumed by AUTH-01.",
            payload={"entry_id": "AUTH-02", "replacement_id": "AUTH-01"},
        )
        self.intelligence.decide(
            str(proposal["proposal_id"]),
            approved=True,
            approver="researcher-1",
            role="APPROVER",
            rationale="Confirmed.",
        )
        self.intelligence.apply(
            str(proposal["proposal_id"]), role="APPROVER", actor="researcher-1"
        )
        resolved = self.registry.resolve_entry("AUTH-02")
        self.assertIsNotNone(resolved, "a retired ID must still resolve")
        self.assertEqual(str(resolved["entry_id"]), "AUTH-01")

    def test_applying_an_alias_records_a_migration(self) -> None:
        proposal = self.intelligence.draft_proposal(
            proposal_kind="ALIAS",
            reasoning="AUTH-02 is the same class as AUTH-01.",
            payload={"old_id": "AUTH-02", "entry_ids": ["AUTH-01"]},
        )
        self.intelligence.decide(
            str(proposal["proposal_id"]),
            approved=True,
            approver="researcher-1",
            role="APPROVER",
            rationale="Confirmed equivalent.",
        )
        applied = self.intelligence.apply(
            str(proposal["proposal_id"]), role="APPROVER", actor="researcher-1"
        )
        self.assertEqual(applied["status"], "APPLIED")
        resolved = self.registry.resolve_entry("AUTH-02")
        self.assertIsNotNone(resolved)
        self.assertEqual(str(resolved["entry_id"]), "AUTH-01")

    # -- permanent identity + retirement ------------------------------------
    def test_a_retired_id_still_resolves_for_history(self) -> None:
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE taxonomy_entries SET lifecycle_status = 'DEPRECATED' "
                "WHERE entry_id = ?",
                ("AUTH-01",),
            )
        resolved = self.registry.resolve_entry("AUTH-01")
        self.assertIsNotNone(resolved, "a retired ID must stay interpretable")
        self.assertEqual(str(resolved["lifecycle_status"]), "DEPRECATED")

    def test_a_retired_id_cannot_receive_new_classifications(self) -> None:
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE taxonomy_entries SET lifecycle_status = 'DEPRECATED' "
                "WHERE entry_id = ?",
                ("AUTH-01",),
            )
        with self.assertRaises(TaxonomyGovernanceError) as caught:
            classify_with_governance(
                self.store,
                self.engagement_id,
                entity_type="finding",
                entity_id="f-1",
                entry_ids=["AUTH-01"],
                provenance="test",
            )
        self.assertIn("cannot receive new classifications", str(caught.exception))

    def test_an_active_id_can_be_classified(self) -> None:
        created = classify_with_governance(
            self.store,
            self.engagement_id,
            entity_type="finding",
            entity_id="f-2",
            entry_ids=["AUTH-01"],
            provenance="test",
        )
        self.assertEqual(len(created), 1)

    # -- adaptive discovery -------------------------------------------------
    def test_unmapped_observation_becomes_a_proposal(self) -> None:
        self.intelligence.observe(
            self.engagement_id,
            entity_type="behavior",
            entity_id="b-1",
            observed_subclass_id="AUTH-99",
            notes="No subclass covers this.",
        )
        signals = self.intelligence.detect_gaps()
        self.assertTrue(
            any(item["kind"] == "UNMAPPED_OBSERVATION" for item in signals),
            signals,
        )
        proposal = self.intelligence.draft_from_signal(
            next(i for i in signals if i["kind"] == "UNMAPPED_OBSERVATION"),
            engagement_id=self.engagement_id,
        )
        self.assertIsNotNone(proposal)
        self.assertEqual(proposal["proposal_kind"], "NEW_SUBCLASS")
        self.assertIn("AUTH-99", str(proposal["payload"]))

    def test_a_mapped_observation_is_not_a_gap(self) -> None:
        result = self.intelligence.observe(
            self.engagement_id,
            entity_type="behavior",
            entity_id="b-2",
            observed_subclass_id="AUTH-01",
        )
        self.assertFalse(result["coverage_gap"])
        self.assertTrue(result["resolved"])

    def test_overlapping_classification_is_detected(self) -> None:
        for entry_id in ("AUTH-01", "AUTH-02", "AUTH-03"):
            classify_with_governance(
                self.store,
                self.engagement_id,
                entity_type="finding",
                entity_id="f-overlap",
                entry_ids=[entry_id],
                provenance="test",
            )
        signals = self.intelligence.detect_gaps()
        overlap = [i for i in signals if i["kind"] == "OVERLAPPING_CLASSIFICATION"]
        self.assertTrue(overlap, signals)
        self.assertGreaterEqual(overlap[0]["count"], 3)

    def test_alias_pressure_is_detected(self) -> None:
        for index in range(3):
            self.registry.add_migration(
                "OLD-AUTH", "AUTH-01", reason=f"rename {index}"
            )
        signals = self.intelligence.detect_gaps()
        self.assertTrue(any(i["kind"] == "ALIAS_PRESSURE" for i in signals), signals)

    def test_impact_assessment_reports_blast_radius(self) -> None:
        classify_with_governance(
            self.store,
            self.engagement_id,
            entity_type="finding",
            entity_id="f-impact",
            entry_ids=["AUTH-01"],
            provenance="test",
        )
        proposal = self.intelligence.draft_proposal(
            proposal_kind="MERGE_SUBCLASSES",
            reasoning="Overlap.",
            payload={"entry_ids": ["AUTH-01", "AUTH-02"]},
        )
        impact = proposal["impact"]
        self.assertEqual(impact["existing_subclasses"], 53)
        self.assertGreaterEqual(impact["affected_classifications"], 1)
        self.assertTrue(impact["historical_meaning_preserved"])
        self.assertTrue(impact["requires_new_version"])

    def test_every_proposal_kind_is_recognised(self) -> None:
        for kind in PROPOSAL_KINDS:
            payload = (
                {"entry_id": "AUTH-02", "replacement_id": "AUTH-01"}
                if kind == "DEPRECATE"
                else {}
            )
            proposal = self.intelligence.draft_proposal(
                proposal_kind=kind, reasoning=f"{kind} fixture", payload=payload
            )
            self.assertEqual(proposal["proposal_kind"], kind)

    def test_detection_is_deterministic(self) -> None:
        self.intelligence.observe(
            self.engagement_id,
            entity_type="behavior",
            entity_id="b-3",
            observed_subclass_id="AUTH-98",
        )
        first = self.intelligence.detect_gaps()
        second = self.intelligence.detect_gaps()
        self.assertEqual(first, second)




class TaxonomyCliTests(unittest.TestCase):
    """The workflow must be reachable by an operator, not only by Python."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "taxonomy-cli",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        TaxonomyRegistry(self.store).seed_default()
        TaxonomyIntelligence(self.store).observe(
            self.engagement_id,
            entity_type="behavior",
            entity_id="cli-gap",
            observed_subclass_id="NOVEL-01",
        )

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from research_core.cli import main

        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv + ["--data-dir", str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def test_gaps_are_reported_from_the_command_line(self) -> None:
        code, out, _ = self._run(["taxonomy", "gaps"])
        self.assertEqual(code, 0)
        self.assertIn("UNMAPPED_OBSERVATION", out)
        self.assertIn("NOVEL-01", out)

    def test_a_researcher_cannot_decide_via_the_cli(self) -> None:
        code, out, err = self._run(["taxonomy", "propose"])
        self.assertEqual(code, 0)
        proposal_id = str(TaxonomyIntelligence(self.store).list_proposals()[0]["proposal_id"])
        code, out, err = self._run(
            [
                "taxonomy", "decide", proposal_id, "--approve",
                "--approver", "r1", "--role", "RESEARCHER",
                "--rationale", "trying",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("APPROVER", out)
        self.assertIn("error:", err)

    def test_the_full_governance_cycle_runs_from_the_cli(self) -> None:
        self._run(["taxonomy", "propose"])
        proposal_id = str(TaxonomyIntelligence(self.store).list_proposals()[0]["proposal_id"])
        code, _, _ = self._run(
            [
                "taxonomy", "decide", proposal_id, "--approve",
                "--approver", "researcher-1", "--role", "APPROVER",
                "--rationale", "Warranted.",
            ]
        )
        self.assertEqual(code, 0)
        code, out, _ = self._run(
            ["taxonomy", "apply", proposal_id, "--actor", "researcher-1",
             "--role", "APPROVER"]
        )
        self.assertEqual(code, 0)
        self.assertIn("APPLIED", out)

    def test_apply_before_approval_is_refused_from_the_cli(self) -> None:
        self._run(["taxonomy", "propose"])
        proposal_id = str(TaxonomyIntelligence(self.store).list_proposals()[0]["proposal_id"])
        code, out, _ = self._run(
            ["taxonomy", "apply", proposal_id, "--actor", "r1", "--role", "APPROVER"]
        )
        self.assertEqual(code, 2)
        self.assertIn("APPROVED", out)

    def test_classify_refuses_a_retired_entry_from_the_cli(self) -> None:
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "UPDATE taxonomy_entries SET lifecycle_status = 'DEPRECATED' "
                "WHERE entry_id = ?",
                ("AUTH-01",),
            )
        code, out, _ = self._run(
            ["taxonomy", "classify", self.engagement_id, "finding", "f-cli", "AUTH-01"]
        )
        self.assertEqual(code, 2)
        self.assertIn("cannot receive new classifications", out)

if __name__ == "__main__":
    unittest.main()
