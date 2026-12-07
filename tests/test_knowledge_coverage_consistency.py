"""Cross-subsystem consistency of vulnerability-class coverage claims.

Three subsystems each report a notion of class coverage, derived from three
different declarations:

1. ``taxonomy.CLASSES`` — the 53 registered classes (the vocabulary).
2. ``class_readiness`` — runtime support, fixture bindings, and explicitly
   not-representable classes (the capability declaration).
3. ``capability_matrix`` — the per-class level and its counts (the report).

A fourth layer, ``technique_knowledge.coverage()``, counts authored technique
cards against the taxonomy, and ``sourced_playbooks()`` declares the class,
surface, and capability requirements of the curated methodology. Nothing
previously asserted that these agree, so a drift would silently change
reported capability. These tests pin the relationships without executing
anything:

* no network, no sleeps, no live egress;
* a real ``Store`` on a temporary path and the real ``build_mock_system``
  wiring, so the seeded playbooks and sourced methodology are the product's;
* no recon is run. ``ReconDepth.DEEP`` is unnecessary here because every
  assertion reads declarations and the capability matrix, not discovered
  features.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.capability_matrix import CapabilityLevel, CapabilityMatrixService
from research_core.class_mock import CLASS_FIXTURES
from research_core.class_readiness import (
    FIXTURE_SUBCLASSES,
    NOT_MOCK_REPRESENTABLE,
    _SUPPORTED,
    _SUPPORTED_VIA_SHARED_RUNTIME,
    ClassReadinessRegistry,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.hunting import TECHNIQUE_CAPABILITIES
from research_core.sourced_playbooks import sourced_playbooks
from research_core.store import Store
from research_core.taxonomy import CLASSES, SURFACES
from research_core.technique_knowledge import TechniqueKnowledgeService

# Playbooks whose declared capabilities include something the mock does not
# provide (see ``hunting.TECHNIQUE_CAPABILITIES``). Each is real, not stale:
# the set below must equal the observed set exactly, so a new gap fails and a
# silently closed gap fails too (a stale allowlist entry).
KNOWN_CAPABILITY_GAPS: set[str] = {
    "PB-WSTG-INPV-01-REFLECTED-XSS",
    "PB-WSTG-INPV-18-SSRF",
    "PB-WSTG-CLNT-07-CORS",
    "PB-WSTG-CONFIG-14-CACHE-POISON",
    "PB-WSTG-ATHZ-05-OAUTH",
    "PB-WSTG-INPV-21-PROTOTYPE-POLLUTION",
}

# The capability names those playbooks require. Keeping the names explicit
# means a *new* undeclared capability fails even on an already-listed playbook;
# the id set alone would let the requirement silently change.
#
# `controlled_mfa` and `controlled_mailbox` were removed from this set: the
# auth fixture genuinely implements both (MFA challenge/session enforcement in
# `auth_mock.login`, single-use reset tokens in `request_password_reset` /
# `validate_reset_token`, and `SyntheticMailbox.issue_verification`), so they
# are now declared runtime capabilities and those two playbooks are no longer
# capability-blocked. `oauth_client_fixture` stays: no authorization server or
# client registry exists, only the fixed `oauth_flaw` marker fixture.
KNOWN_UNDECLARED_CAPABILITIES: frozenset[str] = frozenset(
    {
        "browser_context",
        "oob_listener",
        "cache_probe",
        "oauth_client_fixture",
    }
)


def _expected_level(
    subclass_id: str,
    *,
    supported: dict[str, dict[str, str]],
    fixture_subclasses: dict[str, str],
    shared: set[str],
    not_representable: dict[str, str],
) -> str:
    """Mirror of ``CapabilityMatrixService._classify``'s actual precedence.

    The real rule is a set-membership chain, not "supported / otherwise":

    1. ``OBSERVATION_ONLY`` wins first. If a class is ever both observation-only
       and a fixture, the matrix reports the weaker observation level, because
       the fixture branch is reached only *after* this check.
    2. ``FIXTURE_ONLY`` — membership in ``FIXTURE_SUBCLASSES``.
    3. ``SHARED_RUNTIME_ONLY`` — membership in ``_SUPPORTED_VIA_SHARED_RUNTIME``.
    4. ``NOT_REPRESENTABLE`` — membership in ``NOT_MOCK_REPRESENTABLE``.
    5. ``REGISTERED`` — the fallback for a taxonomy entry with no binding.

    The "runtime_supported and otherwise -> SHARED_RUNTIME_ONLY" shorthand in
    the consistency brief is therefore only equivalent while every supported
    class is in the fixture, shared-runtime, or observation set. That partition
    is asserted in ``test_matrix_levels_agree_with_readiness`` so the
    equivalence is checked rather than assumed; if it breaks, the real rule
    would silently report ``REGISTERED`` for a class the readiness registry
    calls supported.
    """
    stages = supported.get(subclass_id)
    if stages is not None and stages.get("runtime") == "OBSERVATION_ONLY":
        return CapabilityLevel.OBSERVATION_ONLY
    if subclass_id in fixture_subclasses:
        return CapabilityLevel.FIXTURE_ONLY
    if subclass_id in shared:
        return CapabilityLevel.SHARED_RUNTIME_ONLY
    if subclass_id in not_representable:
        return CapabilityLevel.NOT_REPRESENTABLE
    return CapabilityLevel.REGISTERED


class KnowledgeCoverageConsistencyTests(unittest.TestCase):
    # The system is built once: these assertions are read-only, so rebuilding a
    # store and seeding every subsystem per test only adds runtime. ``cards()``
    # does write ``last_diagnostics``, but it is derived state that every test
    # recomputes from the same immutable declarations.
    @classmethod
    def setUpClass(cls) -> None:
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)
        cls.store = Store(cls.root / "state.sqlite3")
        cls.engagement = cls.store.create_engagement(
            "knowledge-coverage",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="coverage"
                )
            ],
        )
        cls.store.activate_engagement(
            cls.engagement.engagement_id,
            f"ACTIVATE {cls.engagement.engagement_id}",
        )
        cls.system = build_mock_system(cls.store, cls.root)
        cls.matrix = CapabilityMatrixService(
            cls.store, playbooks=cls.system["playbooks"]
        ).build()
        cls.readiness = ClassReadinessRegistry(cls.store)
        cls.technique = TechniqueKnowledgeService(
            cls.store, cls.system["playbooks"]
        )
        cls.taxonomy_ids = [str(entry[0]) for entry in CLASSES]
        cls.taxonomy_id_set = set(cls.taxonomy_ids)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temp.cleanup()

    def _matrix_rows(self) -> list[dict[str, object]]:
        return [
            item
            for items in self.matrix["families"].values()
            for item in items
        ]

    def test_capability_matrix_covers_every_taxonomy_class_exactly_once(self) -> None:
        rows = self._matrix_rows()
        seen = [str(item["subclass_id"]) for item in rows]

        self.assertEqual(
            sorted(seen),
            sorted(self.taxonomy_ids),
            "matrix subclass ids must equal the taxonomy class ids",
        )
        self.assertEqual(
            len(seen),
            len(set(seen)),
            "no taxonomy class may appear in more than one matrix row",
        )
        self.assertEqual(len(seen), len(CLASSES))
        self.assertEqual(self.matrix["total_subclasses"], len(CLASSES))
        self.assertEqual(
            sum(int(count) for count in self.matrix["levels"].values()),
            len(CLASSES),
            "every class must contribute exactly one level count",
        )

    def test_class_readiness_status_resolves_for_every_taxonomy_class(self) -> None:
        supported: set[str] = set()
        unsupported: set[str] = set()

        for subclass_id in self.taxonomy_ids:
            with self.subTest(subclass_id=subclass_id):
                status = self.readiness.status(subclass_id)

                self.assertIsInstance(status["runtime_supported"], bool)
                self.assertIn(
                    status["claim_generation"],
                    {"COMPLETE", "PARTIAL", "MISSING"},
                )
                (
                    supported if status["runtime_supported"] else unsupported
                ).add(subclass_id)

                if not status["runtime_supported"]:
                    self.assertEqual(
                        status["readiness"], "NOT_MOCK_REPRESENTABLE"
                    )
                    self.assertTrue(str(status["reason"]).strip())

        # The four explicitly declared classes are the only non-runtime classes.
        # surfacing the exact set means an undeclared class cannot hide as a
        # generic "UNSUPPORTED" entry: the registry's stated policy is that a
        # non-runtime class carries an explicit reason in the declaration table.
        self.assertEqual(unsupported, set(NOT_MOCK_REPRESENTABLE))
        for subclass_id in NOT_MOCK_REPRESENTABLE:
            with self.subTest(subclass_id=subclass_id):
                status = self.readiness.status(subclass_id)
                self.assertIs(
                    status["runtime_supported"],
                    False,
                    f"{subclass_id} is declared not mock-representable",
                )
                self.assertEqual(status["readiness"], "NOT_MOCK_REPRESENTABLE")

        self.assertEqual(supported | unsupported, self.taxonomy_id_set)
        self.assertFalse(supported & unsupported)

    def test_matrix_levels_agree_with_readiness(self) -> None:
        rows = {str(item["subclass_id"]): item for item in self._matrix_rows()}
        allowed_levels = {
            CapabilityLevel.REGISTERED,
            CapabilityLevel.FIXTURE_ONLY,
            CapabilityLevel.SHARED_RUNTIME_ONLY,
            CapabilityLevel.OBSERVATION_ONLY,
            CapabilityLevel.NOT_REPRESENTABLE,
        }

        # ``status()`` treats a class as runtime-supported iff it has any
        # ``_SUPPORTED`` entry, so the key set (not a stage-value filter) is the
        # accurate mirror of ``runtime_supported``.
        supported_classes = set(_SUPPORTED)
        observation_classes = {
            subclass_id
            for subclass_id, stages in _SUPPORTED.items()
            if stages.get("runtime") == "OBSERVATION_ONLY"
        }

        # Structural invariant behind the shorthand mapping: every runtime
        # supported class is bound to a fixture, the shared runtime, or the
        # observation layer. Without this, "_classify" would fall through to
        # REGISTERED (no method bound) while readiness reports support, which is
        # precisely the drift this test exists to catch.
        bound_supported = (
            set(FIXTURE_SUBCLASSES)
            | _SUPPORTED_VIA_SHARED_RUNTIME
            | observation_classes
        )
        self.assertEqual(
            bound_supported,
            supported_classes,
            "every runtime_supported class must be bound to a declared runtime",
        )
        self.assertFalse(set(FIXTURE_SUBCLASSES) & observation_classes)
        self.assertFalse(set(NOT_MOCK_REPRESENTABLE) & supported_classes)
        self.assertFalse(set(NOT_MOCK_REPRESENTABLE) & set(FIXTURE_SUBCLASSES))
        self.assertFalse(set(NOT_MOCK_REPRESENTABLE) & _SUPPORTED_VIA_SHARED_RUNTIME)

        for subclass_id in self.taxonomy_ids:
            with self.subTest(subclass_id=subclass_id):
                row = rows.get(subclass_id)
                self.assertIsNotNone(row, f"{subclass_id} missing from matrix")
                assert row is not None
                level = str(row["level"])
                self.assertIn(level, allowed_levels)

                # 1. Authoritative rule mirror: the report must match the
                #    classifier's actual precedence exactly (see _expected_level).
                self.assertEqual(
                    level,
                    _expected_level(
                        subclass_id,
                        supported=_SUPPORTED,
                        fixture_subclasses=FIXTURE_SUBCLASSES,
                        shared=_SUPPORTED_VIA_SHARED_RUNTIME,
                        not_representable=NOT_MOCK_REPRESENTABLE,
                    ),
                    f"{subclass_id} level disagrees with the classification rule",
                )

                # 2. Readiness agreement, stated per the consistency brief's
                #    four cases. The observation case is tested before the
                #    fixture case because _classify gives it precedence.
                status = self.readiness.status(subclass_id)
                runtime_supported = bool(status["runtime_supported"])
                runtime_kind = str(status.get("runtime", ""))

                if not runtime_supported:
                    self.assertEqual(level, CapabilityLevel.NOT_REPRESENTABLE)
                elif runtime_kind == "OBSERVATION_ONLY":
                    self.assertEqual(level, CapabilityLevel.OBSERVATION_ONLY)
                elif subclass_id in FIXTURE_SUBCLASSES:
                    self.assertEqual(level, CapabilityLevel.FIXTURE_ONLY)
                else:
                    self.assertIn(
                        subclass_id,
                        _SUPPORTED_VIA_SHARED_RUNTIME,
                        f"{subclass_id} is runtime_supported with no fixture, "
                        "observation layer, or shared-runtime declaration",
                    )
                    self.assertEqual(level, CapabilityLevel.SHARED_RUNTIME_ONLY)

        # The reported spread must be recomputable from the rows, not a stale
        # count carried alongside them.
        observed_counts: dict[str, int] = {}
        for row in rows.values():
            level = str(row["level"])
            observed_counts[level] = observed_counts.get(level, 0) + 1
        self.assertEqual(
            {str(key): int(value) for key, value in self.matrix["levels"].items()},
            observed_counts,
        )
        self.assertEqual(
            observed_counts.get(CapabilityLevel.NOT_REPRESENTABLE, 0),
            len(NOT_MOCK_REPRESENTABLE),
        )

    def test_every_fixture_declares_a_taxonomy_subclass(self) -> None:
        self.assertGreater(len(CLASS_FIXTURES), 0)
        for class_key, fixture in CLASS_FIXTURES.items():
            with self.subTest(class_key=class_key):
                self.assertIn(
                    fixture.subclass_id,
                    self.taxonomy_id_set,
                    f"{class_key} declares unknown subclass {fixture.subclass_id}",
                )
                self.assertIsInstance(fixture.vulnerability_class, str)
                self.assertTrue(
                    fixture.vulnerability_class.strip(),
                    f"{class_key} must declare a non-empty vulnerability class",
                )

        self.assertEqual(
            {fixture.subclass_id for fixture in CLASS_FIXTURES.values()},
            set(FIXTURE_SUBCLASSES),
            "fixture table and derived readiness map must describe the same "
            "subclasses",
        )

    def test_technique_coverage_never_exceeds_taxonomy(self) -> None:
        cards = self.technique.cards()
        coverage = self.technique.coverage()

        taxonomy = self.taxonomy_id_set
        covered = {card.class_id for card in cards if card.class_id}
        reviewed = {
            card.class_id
            for card in cards
            if card.class_id and card.source_review == "REVIEWED"
        }
        trusted = {
            card.class_id
            for card in cards
            if card.class_id
            and card.status == "APPROVED"
            and card.integrity_ok is True
        }

        # --- arithmetic ---------------------------------------------------
        self.assertEqual(coverage["total_classes"], len(CLASSES))
        self.assertEqual(
            int(coverage["classes_with_technique"])
            + len(coverage["classes_without_technique"]),
            int(coverage["total_classes"]),
            "covered + uncovered must equal the taxonomy size",
        )

        # --- recomputed from cards() --------------------------------------
        self.assertEqual(
            coverage["classes_with_technique"], len(taxonomy & covered)
        )
        self.assertEqual(
            coverage["classes_without_technique"], sorted(taxonomy - covered)
        )
        self.assertEqual(
            coverage["classes_with_reviewed_technique"],
            len(taxonomy & reviewed),
        )
        self.assertEqual(
            coverage["classes_unreviewed_only"],
            sorted((taxonomy & covered) - reviewed),
        )
        self.assertEqual(
            coverage["classes_with_trusted_technique"], len(taxonomy & trusted)
        )
        self.assertEqual(coverage["techniques_total"], len(cards))
        self.assertEqual(
            coverage["techniques_trusted"],
            sum(
                1
                for card in cards
                if card.status == "APPROVED" and card.integrity_ok is True
            ),
        )
        self.assertEqual(
            coverage["classes_with_unknown_class_id"],
            sum(
                1
                for card in cards
                if card.class_id == "" or card.class_id not in taxonomy
            ),
        )

        # Covered and uncovered class sets cannot overlap, and their union is
        # the taxonomy. Source review and execution trust are separate
        # dimensions (a trusted card may cite unreviewed sources), so no
        # disjointness is asserted between those two counts.
        without = set(coverage["classes_without_technique"])
        unreviewed_only = set(coverage["classes_unreviewed_only"])
        self.assertEqual(without, taxonomy - covered)
        self.assertFalse(without & covered)
        self.assertTrue(unreviewed_only <= (taxonomy & covered))
        self.assertTrue((taxonomy & trusted) <= covered)
        self.assertTrue((taxonomy & reviewed) <= covered)

        # --- conservation of cards ----------------------------------------
        technique_ids = [card.technique_id for card in cards]
        self.assertEqual(
            len(technique_ids),
            len(set(technique_ids)),
            "technique ids must be unique per (playbook, version, class, surface)",
        )
        self.assertTrue(all(technique_ids))
        self.assertGreater(len(cards), 0, "seeded playbooks must yield cards")

        self.assertEqual(
            sum(int(count) for count in coverage["by_surface"].values()),
            len(cards),
        )
        self.assertEqual(
            sum(int(count) for count in coverage["by_review"].values()),
            len(cards),
        )
        self.assertEqual(
            coverage["by_review"],
            {
                state: sum(1 for card in cards if card.source_review == state)
                for state in ("REVIEWED", "UNREVIEWED", "MIXED", "NONE")
            },
        )
        for card in cards:
            self.assertIn(card.source_review, coverage["by_review"])
        self.assertEqual(
            coverage["diagnostics"]["cards_built"], len(cards)
        )
        self.assertEqual(
            coverage["diagnostics"]["playbook_failures"], []
        )

    def test_every_sourced_playbook_class_is_a_real_class(self) -> None:
        surface_ids = {str(entry[0]) for entry in SURFACES}
        playbooks = sourced_playbooks()

        self.assertGreater(len(playbooks), 0)
        for playbook in playbooks:
            with self.subTest(playbook_id=playbook.playbook_id):
                # Non-empty first: otherwise "every entry is valid" is vacuous.
                self.assertTrue(
                    playbook.class_ids,
                    f"{playbook.playbook_id} claims no vulnerability class",
                )
                self.assertTrue(
                    playbook.surface_ids,
                    f"{playbook.playbook_id} claims no attack surface",
                )
                for class_id in playbook.class_ids:
                    self.assertIn(
                        class_id,
                        self.taxonomy_id_set,
                        f"{playbook.playbook_id} claims unknown class {class_id}",
                    )
                for surface_id in playbook.surface_ids:
                    self.assertIn(
                        surface_id,
                        surface_ids,
                        f"{playbook.playbook_id} claims unknown surface "
                        f"{surface_id}",
                    )

    def test_no_playbook_requires_an_undeclared_capability(self) -> None:
        declared = set(TECHNIQUE_CAPABILITIES)
        self.assertEqual(
            len(declared),
            len(TECHNIQUE_CAPABILITIES),
            "the declared capability list must not contain duplicates",
        )
        self.assertGreater(len(declared), 0)
        for capability in declared:
            self.assertIsInstance(capability, str)
            self.assertTrue(capability.strip())

        observed_gap_ids: set[str] = set()
        observed_undeclared: set[str] = set()
        for playbook in sourced_playbooks():
            with self.subTest(playbook_id=playbook.playbook_id):
                self.assertTrue(
                    playbook.capabilities,
                    f"{playbook.playbook_id} declares no capability requirement",
                )
                self.assertEqual(
                    len(set(playbook.capabilities)),
                    len(playbook.capabilities),
                    f"{playbook.playbook_id} repeats a capability",
                )
                difference = set(playbook.capabilities) - declared
                if difference:
                    observed_gap_ids.add(playbook.playbook_id)
                    observed_undeclared.update(difference)

        # A new gap must fail, and a resolved gap must fail as stale: exact set
        # equality in both directions.
        self.assertEqual(
            observed_gap_ids,
            KNOWN_CAPABILITY_GAPS,
            "playbooks requiring an undeclared capability must be documented "
            "explicitly and stay current",
        )
        self.assertEqual(
            observed_undeclared,
            set(KNOWN_UNDECLARED_CAPABILITIES),
            "a playbook requires a capability name outside the documented set",
        )
        self.assertTrue(
            KNOWN_CAPABILITY_GAPS <= {pb.playbook_id for pb in sourced_playbooks()}
        )

    def test_matrix_and_technique_coverage_use_the_same_taxonomy(self) -> None:
        matrix_ids = {
            str(item["subclass_id"]) for item in self._matrix_rows()
        }
        card_ids = {
            card.class_id for card in self.technique.cards() if card.class_id
        }

        self.assertEqual(matrix_ids, self.taxonomy_id_set)
        self.assertTrue(card_ids, "seeded playbooks must bind taxonomy classes")
        self.assertTrue(
            card_ids <= self.taxonomy_id_set,
            f"unknown technique class ids: {sorted(card_ids - self.taxonomy_id_set)}",
        )
        self.assertEqual(
            matrix_ids | card_ids,
            self.taxonomy_id_set,
            "the union of both views must stay inside the taxonomy",
        )
        self.assertFalse((matrix_ids | card_ids) - self.taxonomy_id_set)

        # The default coverage taxonomy is CLASSES, not a private list.
        coverage = self.technique.coverage()
        self.assertEqual(coverage["total_classes"], len(CLASSES))
        self.assertTrue(
            set(coverage["classes_without_technique"]) <= self.taxonomy_id_set
        )
        self.assertEqual(coverage["classes_with_unknown_class_id"], 0)


if __name__ == "__main__":
    unittest.main()
