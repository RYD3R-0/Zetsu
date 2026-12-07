"""Durable technique attribution on persisted hypotheses.

The technique candidate layer already knows which technique (``technique_ids``)
and Playbook (``playbook_ids``) produced a proposal, but those fields were
dropped at the persistence boundary, leaving the creation rationale as the only
attribution source. These tests freeze the additive fix:

* a fresh database has the ``technique_id``/``playbook_id`` columns;
* an existing database is migrated in place and its old rows decode with the
  documented empty default;
* a technique-derived hypothesis durably records its reference, which survives
  a later rationale rewrite;
* ordinary hypotheses keep the empty default;
* ``TechniqueFeedbackService`` keeps working without importing provenance from
  the new column (its rationale fallback is deliberately untouched here).

No test contacts a network, sleeps, asserts a clock, or asserts a vulnerability.
"""
from __future__ import annotations

import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.hunting import HypothesisEngine
from research_core.store import Store
from research_core.technique_feedback import TechniqueFeedbackService

SEARCH_FEATURE = "Search and pagination"
FIXTURE_PLAYBOOK = "PB-WSTG-INPV-04-SQLI"

# Current hypotheses shape minus the two attribution columns. Used to simulate a
# database written before the additive migration existed.
_LEGACY_HYPOTHESES = """
CREATE TABLE hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    feature_id TEXT NOT NULL,
    investigation_id TEXT NOT NULL,
    title TEXT NOT NULL,
    claim TEXT NOT NULL,
    mode TEXT NOT NULL,
    lifecycle TEXT NOT NULL,
    conclusion TEXT NOT NULL,
    version INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    claim_scope_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
)
"""


class TechniqueAttributionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "technique-attribution",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="technique attribution fixture",
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.playbooks = self.system["playbooks"]
        # The INJ-04 fixture-backed candidate for the search Feature is only
        # executable when its Playbook is APPROVED with verified integrity.
        self._approve(FIXTURE_PLAYBOOK)
        self.system["recon"].run(self.engagement_id, depth=ReconDepth.DEEP)
        self.features = {
            str(feature["name"]): feature
            for feature in self.store.list_features(self.engagement_id)
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    # -- helpers --------------------------------------------------------------

    def _approve(self, playbook_id: str) -> None:
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            self.playbooks.transition(
                playbook_id,
                1,
                status,
                actor=f"attribution-{role.lower()}",
                role=role,
                rationale="Technique attribution fixture approval.",
            )
        approved = self.playbooks.get_version(playbook_id, 1)
        self.assertIsNotNone(approved)
        self.assertEqual(approved["status"], "APPROVED")
        self.assertIs(approved["integrity_ok"], True)

    def _investigation(self, feature_name: str = SEARCH_FEATURE):
        feature = self.features[feature_name]
        return self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def _generate(
        self, investigation, engine: HypothesisEngine | None = None
    ) -> list[dict[str, object]]:
        active = engine or self.system["hypothesis"]
        return active.generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )

    def _rationale_technique_hypotheses(self) -> list[dict[str, object]]:
        """Technique hypotheses identified by the creation rationale alone.

        Deliberately independent of the new columns: this is the fallback the
        feedback service uses today, so it can prove the persisted reference
        agrees with it.
        """
        result: list[dict[str, object]] = []
        for hypothesis in self.store.list_hypotheses(self.engagement_id):
            first = self.store.list_hypothesis_versions(
                str(hypothesis["hypothesis_id"])
            )[0]
            if "Derived from learned technique" in str(first["rationale"]):
                result.append(hypothesis)
        return result

    def _technique_hypotheses(self) -> list[dict[str, object]]:
        return [
            hypothesis
            for hypothesis in self.store.list_hypotheses(self.engagement_id)
            if str(hypothesis["technique_id"])
        ]

    def _column_names(self, database: Path) -> list[str]:
        connection = sqlite3.connect(database)
        try:
            return [
                str(row[1])
                for row in connection.execute("PRAGMA table_info(hypotheses)")
            ]
        finally:
            connection.close()

    @staticmethod
    def _columns(database: Path) -> dict[str, sqlite3.Row]:
        connection = sqlite3.connect(database)
        try:
            connection.row_factory = sqlite3.Row
            rows = connection.execute("PRAGMA table_info(hypotheses)").fetchall()
        finally:
            connection.close()
        return {str(row["name"]): row for row in rows}

    # -- 1. fresh schema ------------------------------------------------------

    def test_fresh_database_has_attribution_columns(self) -> None:
        columns = self._columns(self.store.database_path)
        self.assertIn("technique_id", columns)
        self.assertIn("playbook_id", columns)
        for name in ("technique_id", "playbook_id"):
            self.assertEqual(columns[name]["type"], "TEXT")
            self.assertEqual(columns[name]["notnull"], 1)
            self.assertEqual(columns[name]["dflt_value"], "''")

    # -- 2. additive migration of an existing database -----------------------

    def test_existing_database_migrates_additively(self) -> None:
        legacy_root = self.root / "legacy"
        legacy_root.mkdir(mode=0o700)
        database = legacy_root / "state.sqlite3"
        connection = sqlite3.connect(database)
        try:
            connection.execute(_LEGACY_HYPOTHESES)
            connection.execute(
                """
                INSERT INTO hypotheses
                    (hypothesis_id, engagement_id, feature_id, investigation_id,
                     title, claim, mode, lifecycle, conclusion, version,
                     confidence, evidence_ids_json, claim_scope_json,
                     created_at, updated_at)
                VALUES ('legacy-hypothesis', 'legacy-engagement', 'legacy-feature',
                        'legacy-investigation', 'Legacy title', 'Legacy claim',
                        'LOGIC', 'READY_FOR_TESTING', 'UNRESOLVED', 1, 'LOW',
                        '[]', '{}', '2025-01-01T00:00:00+00:00',
                        '2025-01-01T00:00:00+00:00')
                """
            )
            connection.commit()
        finally:
            connection.close()
        os.chmod(database, 0o600)

        migrated = Store(database)
        columns = self._columns(database)
        self.assertIn("technique_id", columns)
        self.assertIn("playbook_id", columns)

        # The row written before the migration still decodes, with the
        # documented empty default for both new columns.
        legacy = migrated.get_hypothesis("legacy-hypothesis")
        self.assertIsNotNone(legacy)
        self.assertEqual(legacy["title"], "Legacy title")
        self.assertEqual(legacy["technique_id"], "")
        self.assertEqual(legacy["playbook_id"], "")

        # Re-opening an already-migrated database is a no-op: the guarded ALTER
        # statements must not run twice.
        Store(database)
        names = self._column_names(database)
        self.assertEqual(names.count("technique_id"), 1)
        self.assertEqual(names.count("playbook_id"), 1)

    # -- 3. a technique hypothesis records its reference ----------------------

    def test_technique_hypothesis_persists_its_reference(self) -> None:
        investigation = self._investigation()
        created = self._generate(investigation)
        self.assertTrue(
            any("technique" in str(item["claim"]).lower() for item in created),
            "expected a technique-derived hypothesis",
        )

        attributed = self._technique_hypotheses()
        self.assertTrue(attributed, "expected a persisted technique_id")
        # Every hypothesis the creation rationale attributes to a technique must
        # agree exactly with the persisted reference, and the reverse.
        rationale_attributed = self._rationale_technique_hypotheses()
        self.assertEqual(
            {str(item["hypothesis_id"]) for item in attributed},
            {str(item["hypothesis_id"]) for item in rationale_attributed},
        )
        registrations = {str(item["playbook_id"]) for item in attributed}
        for hypothesis in attributed:
            technique_id = str(hypothesis["technique_id"])
            playbook_id = str(hypothesis["playbook_id"])
            self.assertTrue(technique_id.startswith("TECH-"), technique_id)
            self.assertTrue(playbook_id, technique_id)
            self.assertIsNotNone(
                self.playbooks.get_version(playbook_id, 1),
                (technique_id, playbook_id),
            )
        for hypothesis in rationale_attributed:
            first = self.store.list_hypothesis_versions(
                str(hypothesis["hypothesis_id"])
            )[0]
            rationale = str(first["rationale"])
            self.assertIn(str(hypothesis["technique_id"]), rationale)
            self.assertIn(str(hypothesis["playbook_id"]), rationale)
        self.assertEqual(
            str(attributed[0]["investigation_id"]),
            str(investigation["investigation_id"]),
        )
        self.assertIn(FIXTURE_PLAYBOOK, registrations)

    # -- 4. provenance survives a rationale rewrite ---------------------------

    def test_attribution_survives_rationale_change(self) -> None:
        investigation = self._investigation()
        self._generate(investigation)
        attributed = self._rationale_technique_hypotheses()
        self.assertTrue(attributed, "expected a persisted technique_id")
        hypothesis = attributed[0]
        technique_id = str(hypothesis["technique_id"])
        playbook_id = str(hypothesis["playbook_id"])

        revised = self.system["hypothesis"].revise_hypothesis(
            str(hypothesis["hypothesis_id"]),
            claim=str(hypothesis["claim"]),
            confidence=str(hypothesis["confidence"]),
            rationale="Manual review rewrote this explanation in its own words.",
        )
        self.assertEqual(str(revised["technique_id"]), technique_id)
        self.assertEqual(str(revised["playbook_id"]), playbook_id)

        reloaded = self.store.get_hypothesis(str(hypothesis["hypothesis_id"]))
        self.assertIsNotNone(reloaded)
        self.assertEqual(str(reloaded["technique_id"]), technique_id)
        self.assertEqual(str(reloaded["playbook_id"]), playbook_id)
        # The new rationale no longer matches the generation template, which is
        # exactly the case where rationale-parsed attribution would degrade.
        latest = self.store.list_hypothesis_versions(
            str(hypothesis["hypothesis_id"])
        )[-1]
        self.assertEqual(
            latest["rationale"],
            "Manual review rewrote this explanation in its own words.",
        )

        # Column-only attribution: a hypothesis whose rationale never matches the
        # generation template is still attributable from the persisted reference.
        # This is the property the rationale parser cannot provide.
        untemplated = self.store.create_hypothesis(
            self.engagement_id,
            investigation_id=str(investigation["investigation_id"]),
            title="Unrelated advisory candidate",
            claim="Column-only attribution fixture.",
            mode="PATTERN",
            confidence="LOW",
            evidence_ids=[str(self.features[SEARCH_FEATURE]["evidence_id"])],
            rationale="Deliberately not the generation template.",
            technique_id=technique_id,
            playbook_id=playbook_id,
            initial_lifecycle="NEEDS_CONTEXT",
        )
        self.assertEqual(untemplated["technique_id"], technique_id)
        self.assertEqual(untemplated["playbook_id"], playbook_id)
        self.assertNotIn(
            "Derived from learned technique",
            str(
                self.store.list_hypothesis_versions(
                    str(untemplated["hypothesis_id"])
                )[0]["rationale"]
            ),
        )

    # -- 5. non-technique hypotheses keep the empty default -------------------

    def test_non_technique_hypotheses_have_empty_reference(self) -> None:
        investigation = self._investigation()
        baseline = HypothesisEngine(self.store, self.system["evidence"])
        self.assertIsNone(baseline.technique_knowledge)
        created = self._generate(investigation, engine=baseline)
        self.assertGreaterEqual(len(created), 4)
        for hypothesis in created:
            self.assertEqual(hypothesis["technique_id"], "")
            self.assertEqual(hypothesis["playbook_id"], "")
            self.assertNotIn("technique", str(hypothesis["claim"]).lower())
        self.assertEqual(self._technique_hypotheses(), [])

    # -- 6. feedback keeps working unchanged ----------------------------------

    def test_technique_feedback_still_works(self) -> None:
        investigation = self._investigation()
        self._generate(investigation)
        attributed = self._rationale_technique_hypotheses()
        self.assertTrue(attributed, "expected a persisted technique_id")
        expected_ids = {str(item["technique_id"]) for item in attributed}

        service = TechniqueFeedbackService(self.store)
        outcomes = service.outcomes(self.engagement_id)
        summary = service.summary(self.engagement_id)

        reported = {outcome.technique_id for outcome in outcomes}
        self.assertTrue(expected_ids.issubset(reported))
        self.assertGreaterEqual(summary["techniques_observed"], len(expected_ids))
        self.assertGreaterEqual(summary["executions"], 0)
        self.assertIn("no execution authority", summary["note"])


if __name__ == "__main__":
    unittest.main()
