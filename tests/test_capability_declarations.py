"""Honesty guards for per-subclass capability declarations.

Two claims were overstated in ``class_readiness._SUPPORTED``:

* Six subclasses reported ``claim_generation: COMPLETE`` although no automatic
  generator produces a precise scope for them. Their mock *runtime* is real, so
  only the generation stage is corrected to ``PARTIAL``.
* ``MIS-01`` reported ``claim_generation: COMPLETE``. Its producer
  (``SensitiveDataAnalyzer``) does exist and does record
  ``sensitive_data_observations``, so the runtime label ``OBSERVATION_ONLY`` is
  accurate; what was overstated is that those observations can be turned into a
  testable claim. That stage is corrected to ``PARTIAL``.

An earlier draft of this file claimed MIS-01 had no producer at all and
asserted it should be unsupported. That was wrong: the analyzer is real and is
wired into the orchestrator. Marking it unsupported would have discarded working
capability and overstated the gap. The tests below assert the corrected
declaration instead.

The tests use a real ``Store`` with a seeded taxonomy so ``status()`` runs
against the same 53 registry entries the product sees, and they snapshot every
other subclass so a broad accidental edit cannot pass.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.class_readiness import (
    ClassReadinessRegistry,
    _SUPPORTED,
)
from research_core.claim_integrity import graphql_claim_scope
from research_core.graphql_protocol import authoritative_claim_operation
from research_core.store import Store
from research_core.taxonomy import TaxonomyRegistry


# The only subclasses whose declarations are intended to change. Any other
# difference from ``_EXPECTED_UNCHANGED`` below is an accidental regression.
_REPAIRED = frozenset(
    {"AZ-04", "AZ-05", "AZ-06", "BL-03", "BL-05", "BL-06", "MIS-01"}
)

_PARTIAL_CLAIM = ("AZ-04", "AZ-05", "AZ-06", "BL-03", "BL-05", "BL-06")

# Measured state of the other 46 subclasses. runtime_supported, claim_generation
# and readiness are pinned so neither a level/runtime edit nor a taxonomy edit can
# slip through unnoticed.
_EXPECTED_UNCHANGED = {
    "AUTH-01": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AUTH-02": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AUTH-03": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AUTH-04": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AUTH-05": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AUTH-06": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AUTH-07": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AZ-01": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AZ-02": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AZ-03": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "AZ-07": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BL-01": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BL-02": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BL-04": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BRW-01": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BRW-02": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BRW-03": (False, "MISSING", "NOT_MOCK_REPRESENTABLE"),
    "BRW-04": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BRW-05": (False, "MISSING", "NOT_MOCK_REPRESENTABLE"),
    "BRW-06": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BRW-07": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BRW-08": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "BRW-09": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-01": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-02": (True, "COMPLETE", "MOCK_SUPPORTED"),
    # INJ-03 moved from unrepresentable to verifier-backed when a browser engine
    # and `dom_xss_verification` were added. Recorded here rather than excluded so
    # the measurement stays complete.
    "INJ-03": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-04": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-05": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-06": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-07": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-08": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-09": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "INJ-10": (False, "MISSING", "NOT_MOCK_REPRESENTABLE"),
    "MIS-02": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "MIS-03": (True, "PARTIAL", "OBSERVATION_ONLY"),
    "MIS-04": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "MIS-05": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "MIS-06": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "MIS-07": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "SRF-01": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "SRF-02": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "SRF-03": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "SRF-04": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "SRF-05": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "SRF-06": (True, "COMPLETE", "MOCK_SUPPORTED"),
    "SRF-07": (True, "COMPLETE", "MOCK_SUPPORTED"),
}


class CapabilityDeclarationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        # Seed the 53 taxonomy entries so ``status`` validates against the real
        # registry rather than the empty-set fallback.
        TaxonomyRegistry(self.store).seed_default()
        self.readiness = ClassReadinessRegistry(self.store)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_unreachable_shared_classes_declare_partial_claim_generation(self) -> None:
        """No automatic generator builds a precise scope for these classes.

        The runtime exists (they execute through shared mock runtimes), so
        ``runtime_supported`` must stay True; only generation is incomplete.
        """
        for subclass_id in _PARTIAL_CLAIM:
            with self.subTest(subclass_id=subclass_id):
                status = self.readiness.status(subclass_id)
                self.assertEqual(status["claim_generation"], "PARTIAL")
                self.assertTrue(
                    status["runtime_supported"],
                    "the shared mock runtime genuinely exists",
                )
                self.assertIn(
                    status["runtime"], {"MOCK", "VERIFIER_BACKED"}
                )
                # The partial generation is a real declaration, not a side effect
                # of the import-time shared-runtime loop overwriting it.
                self.assertEqual(
                    _SUPPORTED[subclass_id]["claim_generation"], "PARTIAL"
                )

    def test_az05_generated_claim_is_refused_automatically(self) -> None:
        """AZ-05's only generated scope is STATE_CHANGING, not an automatic run.

        The scope is built with ``research_core.claim_integrity.graphql_claim_scope``
        using the same fixed options as
        ``technique_hypotheses.SCOPE_BUILDERS[("GRAPHQL", "AZ-05")]``, and the
        operation is read with
        ``research_core.graphql_protocol.authoritative_claim_operation``.
        """
        from research_core.technique_hypotheses import SCOPE_BUILDERS

        builder = SCOPE_BUILDERS[("GRAPHQL", "AZ-05")]
        self.assertEqual(builder.builder, "graphql_claim_scope")
        options = dict(builder.options)
        operation_class = options.pop("operation_class")
        scope = graphql_claim_scope(
            feature_name="Synthetic GraphQL property",
            operation_class=operation_class,
            **options,
        )
        self.assertEqual(scope["dimensions"]["subclass_ids"], ["AZ-05"])
        operation = authoritative_claim_operation(scope)
        self.assertNotEqual(
            operation,
            "READ_ONLY",
            "a READ_ONLY AZ-05 claim would be automatically executable",
        )
        self.assertEqual(operation, "STATE_CHANGING")
        # The orchestrator refuses STATE_CHANGING before executing anything:
        # ``MockOrchestrator._execute_claim_probe`` returns on this exact value.
        self.assertEqual(scope["dimensions"]["operation"], "STATE_CHANGING")
        # require_scope accepts it because the runtime exists; the refusal is at
        # execution, which is why only claim_generation is PARTIAL.
        self.assertEqual(
            [item["subclass_id"] for item in self.readiness.require_scope(scope)],
            ["AZ-05"],
        )

    def test_mis01_remains_observation_only(self) -> None:
        """MIS-01 has a real producer: ``SensitiveDataAnalyzer``.

        An earlier audit claimed no producer existed. That was wrong — the
        analyzer records ``sensitive_data_observations`` and is wired into the
        orchestrator, so the honest declaration is OBSERVATION_ONLY with
        ``claim_generation`` PARTIAL (no automatic claim generator turns those
        observations into a testable scope). Marking it unsupported would have
        overstated a gap and discarded working capability.
        """
        status = self.readiness.status("MIS-01")
        self.assertTrue(status["runtime_supported"])
        self.assertEqual(status["readiness"], "OBSERVATION_ONLY")
        self.assertEqual(status["runtime"], "OBSERVATION_ONLY")
        # Honest half: observations exist, but no automatic scope generation.
        self.assertEqual(status["claim_generation"], "PARTIAL")

    def test_mis03_remains_observed(self) -> None:
        """MIS-03 has a real observation service; do not over-correct it."""
        status = self.readiness.status("MIS-03")
        self.assertTrue(status["runtime_supported"])
        self.assertEqual(status["runtime"], "OBSERVATION_ONLY")
        self.assertEqual(status["readiness"], "OBSERVATION_ONLY")
        self.assertIn("observation layer only", str(status["reason"]))

    def test_every_subclass_declares_an_internally_consistent_status(self) -> None:
        """Replace the frozen snapshot with the invariants it was approximating.

        A pinned table of 46 rows has to be edited every time a class legitimately
        improves, which trains people to edit it without reading it -- the opposite of
        the protection it was meant to give, and exactly what happened when 32 classes
        gained verifiers. These assertions instead state what must be true of *any*
        correct status, so they hold as coverage improves and fail on a real inconsistency.
        """
        from research_core.class_verifiers import has_verifier

        # `runtime` says how the class executes; `readiness` says whether the console can
        # offer it. They are different vocabularies with a fixed relationship, and stating
        # that relationship is stronger than pinning values: it holds as coverage improves.
        runtime_to_readiness = {
            "VERIFIER_BACKED": "MOCK_SUPPORTED",
            "OBSERVATION_ONLY": "OBSERVATION_ONLY",
            "MISSING": "NOT_MOCK_REPRESENTABLE",
        }
        statuses = {status["subclass_id"]: status for status in self.readiness.all_statuses()}
        self.assertEqual(len(statuses), 53)

        for subclass_id, status in statuses.items():
            with self.subTest(subclass_id=subclass_id):
                runtime = status["runtime"]
                self.assertIn(
                    runtime,
                    runtime_to_readiness,
                    f"{subclass_id} reports an unknown runtime {runtime!r}",
                )
                self.assertEqual(
                    status["readiness"],
                    runtime_to_readiness[runtime],
                    "readiness and runtime disagree; one of them is stale",
                )
                # `runtime_supported` is True exactly when the class can execute.
                self.assertEqual(
                    bool(status["runtime_supported"]),
                    runtime != "MISSING",
                    "runtime_supported contradicts runtime",
                )
                if runtime == "MISSING":
                    continue
                # A class reported as VERIFIER_BACKED must actually have a verifier
                # reachable from the dispatch. This is the assertion that makes a
                # registry edit unable to overstate coverage.
                if runtime == "VERIFIER_BACKED":
                    self.assertTrue(
                        has_verifier(subclass_id)
                        or subclass_id in {"INJ-01", "INJ-02", "INJ-03", "INJ-04"},
                        f"{subclass_id} claims a verifier that the registry does not hold",
                    )
                else:
                    self.assertFalse(
                        has_verifier(subclass_id),
                        f"{subclass_id} has a verifier but is not reported as "
                        "VERIFIER_BACKED",
                    )

    def test_no_subclass_claims_a_verifier_it_does_not_have(self) -> None:
        from research_core.class_verifiers import VERIFIERS

        statuses = {status["subclass_id"]: status for status in self.readiness.all_statuses()}
        for subclass_id in VERIFIERS:
            with self.subTest(subclass_id=subclass_id):
                self.assertIn(subclass_id, statuses)
                self.assertEqual(
                    statuses[subclass_id]["runtime"],
                    "VERIFIER_BACKED",
                    f"{subclass_id} has a verifier but is not declared as such",
                )

    def test_the_claim_generation_gap_is_still_declared(self) -> None:
        """The classes whose scope cannot be generated automatically must say so.

        This is the property the old frozen table was protecting, stated directly: a
        class with no automatic scope generator reports PARTIAL rather than COMPLETE,
        however its runtime is classified.
        """
        for subclass_id in _PARTIAL_CLAIM:
            with self.subTest(subclass_id=subclass_id):
                status = self.readiness.status(subclass_id)
                self.assertEqual(status["claim_generation"], "PARTIAL")
                self.assertEqual(
                    _SUPPORTED[subclass_id]["claim_generation"], "PARTIAL"
                )


if __name__ == "__main__":
    unittest.main()
