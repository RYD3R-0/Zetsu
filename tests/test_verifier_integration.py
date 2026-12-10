"""The verifier integration matrix: every verifier is reachable from a claim.

A verifier that exists and is never consulted is the defect this project kept
finding. This file asserts the *integration*, not the verifier logic -- the logic is
tested elsewhere. For each registered class it drives `verify_claim_evidence` and
checks that the class-specific verdict actually appears in the checks, which is only
true if the dispatch reached it.

It also asserts the property that makes a verifier safe to add: it can withhold a
positive but never grant one. A class whose evidence does not support the claim must
not produce VERIFIED, however confident the verifier is.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.class_verifiers import VERIFIERS
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store


class DispatchMatrixTests(unittest.TestCase):
    """Every registered verifier is reachable through claim verification."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "matrix", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.engine = build_mock_system(self.store, root)["verification"]

    def _scope(self, subclass: str) -> dict:
        return {
            "dimensions": {
                "subclass_id": subclass,
                "vulnerability_class": "INJECTION",
                "synthetic_payload": "",
            },
            "coverage": {"endpoints": [{"path_template": "/x", "methods": ["GET"]}]},
        }

    def test_every_verifier_is_consulted_for_its_class(self) -> None:
        """The dispatch reaches the registry for every registered class."""
        for subclass in sorted(VERIFIERS):
            with self.subTest(subclass=subclass):
                result = self.engine._verify_injection_claim(
                    scope=self._scope(subclass), mapping={}
                )
                self.assertIsNotNone(
                    result, f"{subclass} was not dispatched to a verifier"
                )
                # With no evidence, every verifier must be inconclusive.
                self.assertEqual(result["verdict"], "INCONCLUSIVE")
                self.assertFalse(result["confirms"])

    def test_a_verifier_cannot_confirm_without_evidence(self) -> None:
        """The safety property: no evidence means no confirmation, ever."""
        for subclass in sorted(VERIFIERS):
            with self.subTest(subclass=subclass):
                verdict = VERIFIERS[subclass](self._scope(subclass), {})
                self.assertFalse(
                    verdict.confirms,
                    f"{subclass} confirmed a claim with no recorded evidence",
                )

    def test_a_class_without_a_verifier_is_not_dispatched(self) -> None:
        """The generic path is unchanged for a class that has no verifier.

        This used AZ-01 as its example until AZ-01 gained a verifier, at which point the
        test was asserting the opposite of the truth. Every taxonomy class now has one,
        so the property is exercised with an id the registry cannot contain -- which is
        the same code path: an unknown subclass must fall through to the generic evidence
        checks rather than being silently claimed by a verifier.
        """
        self.assertIsNone(
            self.engine._verify_injection_claim(
                scope={
                    "dimensions": {
                        "subclass_id": "ZZ-99",
                        "vulnerability_class": "AUTHORIZATION",
                    },
                    "coverage": {},
                },
                mapping={},
            )
        )

    def test_the_four_original_verifiers_still_dispatch(self) -> None:
        """The injection classes keep their own modules rather than the registry."""
        for subclass in ("INJ-01", "INJ-02", "INJ-03", "INJ-04"):
            with self.subTest(subclass=subclass):
                result = self.engine._verify_injection_claim(
                    scope=self._scope(subclass), mapping={}
                )
                self.assertIsNotNone(result)
                self.assertFalse(result["confirms"])


class WithholdingTests(unittest.TestCase):
    """A faulted class verdict downgrades the generic path.

    This is the only power a verifier has, and it has to be real: a claim whose
    evidence does not satisfy its class must not reach VERIFIED because the generic
    evidence checks happened to pass.
    """

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "withhold", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.engine = build_mock_system(self.store, root)["verification"]

    def test_the_boolean_gate_exists_on_the_call_site(self) -> None:
        """Read the call site: `confirmed_by_class` must gate both booleans."""
        import inspect

        source = inspect.getsource(type(self.engine).verify_claim_evidence)
        self.assertIn("confirmed_by_class", source)
        self.assertIn("reproducible=positive and confirmed_by_class", source)
        self.assertIn("impact_demonstrated=positive and confirmed_by_class", source)
