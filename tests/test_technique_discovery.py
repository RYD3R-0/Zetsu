"""Deterministic technique-discovery matcher tests.

These tests pin the advisory, pure matching contract between observed Feature
facts and authored technique cards. They use a local stub card and never touch
the knowledge service, a store, the network, or the clock.
"""
from __future__ import annotations

import unittest
from dataclasses import dataclass, field

from research_core.technique_discovery import (
    FUNCTION_CLASS_HYPOTHESES,
    DiscoveryResult,
    ObservedSurface,
    discover_techniques,
    observe_feature,
)


@dataclass(frozen=True)
class StubCard:
    """Minimal duck-typed stand-in for the knowledge layer's TechniqueCard."""

    technique_id: str
    class_id: str
    surface_id: str
    playbook_id: str = "PB-STUB"
    version: int = 1
    title: str = "Stub technique"
    applicability: dict[str, object] = field(default_factory=dict)
    indicators: tuple[str, ...] = ()
    source_review: str = "LOCAL_FIXTURE: unreviewed stub"
    required_capabilities: tuple[str, ...] = ()
    status: str = "DRAFT"
    integrity_ok: bool = True


def _card(
    technique_id: str,
    class_id: str,
    surface_id: str,
    **overrides: object,
) -> StubCard:
    values: dict[str, object] = {
        "technique_id": technique_id,
        "class_id": class_id,
        "surface_id": surface_id,
    }
    values.update(overrides)
    return StubCard(**values)  # type: ignore[arg-type]


def _observe_rest() -> ObservedSurface:
    return observe_feature(
        feature_name="REST account lookup",
        endpoint_facts=[
            {
                "function_class": "REST_API",
                "methods": ["GET"],
                "path_template": "/api/rest/accounts/{account_id}",
            }
        ],
    )


class TechniqueDiscoveryTests(unittest.TestCase):
    def test_rest_feature_matches_class_and_surface_cards(self) -> None:
        observed = _observe_rest()
        cards = [
            _card("TECH-REST-AZ01", "AZ-01", "SURF-API-REST"),
            _card("TECH-REST-AZ02", "AZ-02", "SURF-API-REST"),
            _card("TECH-UNRELATED", "INJ-08", "SURF-BROWSER-PROTOCOL"),
        ]

        result = discover_techniques(observed=observed, cards=cards)

        by_id = {candidate.technique_id: candidate for candidate in result.candidates}
        self.assertEqual(set(by_id), {"TECH-REST-AZ01", "TECH-REST-AZ02"})
        for technique_id in ("TECH-REST-AZ01", "TECH-REST-AZ02"):
            candidate = by_id[technique_id]
            self.assertIn("class", candidate.matched_on)
            self.assertIn("surface", candidate.matched_on)
        self.assertNotIn("TECH-UNRELATED", by_id)

    def test_unrelated_card_is_not_counted(self) -> None:
        observed = _observe_rest()
        cards = [
            _card("TECH-REST-AZ01", "AZ-01", "SURF-API-REST"),
            _card("TECH-REST-AZ02", "AZ-02", "SURF-API-REST"),
            _card("TECH-UNRELATED", "INJ-08", "SURF-BROWSER-PROTOCOL"),
        ]

        result = discover_techniques(observed=observed, cards=cards)

        # Only the two cards matching the observed class or surface are eligible.
        self.assertEqual(result.summary["cards_considered"], 2)
        self.assertEqual(result.summary["candidates_before_limit"], 2)
        self.assertEqual(len(result.candidates), 2)

    def test_missing_capability_lowers_score_and_reports_gap(self) -> None:
        observed = _observe_rest()
        required = (
            "read_only_execution",
            "write_execution",
            "admin_console",
            "shell_execution",
        )
        card = _card(
            "TECH-CAP",
            "AZ-01",
            "SURF-API-REST",
            required_capabilities=required,
        )

        supplied = discover_techniques(
            observed=observed,
            cards=[card],
            capabilities=required,
        )
        self.assertEqual(len(supplied.candidates), 1)
        supplied_candidate = supplied.candidates[0]
        self.assertEqual(supplied_candidate.score, 70)
        self.assertEqual(supplied_candidate.missing_capabilities, ())

        # Omitting one required capability deducts 20 and records the gap.
        partial = discover_techniques(
            observed=observed,
            cards=[card],
            capabilities=required[:-1],
        )
        self.assertEqual(len(partial.candidates), 1)
        partial_candidate = partial.candidates[0]
        self.assertEqual(partial_candidate.score, 50)
        self.assertLess(partial_candidate.score, supplied_candidate.score)
        self.assertEqual(
            partial_candidate.missing_capabilities,
            ("shell_execution",),
        )

        # Omitting every capability keeps the card out of the proposals and its
        # sole class is reported as a capability gap with the union of missing
        # capability names.
        missing = discover_techniques(
            observed=observed,
            cards=[card],
            capabilities=(),
        )
        self.assertEqual(missing.candidates, ())
        self.assertEqual(missing.summary["cards_considered"], 1)
        self.assertIn(
            {
                "class_id": "AZ-01",
                "reason": "capability_gap",
                "missing_capabilities": sorted(required),
            },
            missing.gaps,
        )
        coverage = {
            entry["class_id"]: entry for entry in missing.class_coverage
        }
        self.assertFalse(coverage["AZ-01"]["covered"])
        self.assertEqual(coverage["AZ-01"]["techniques"], 1)
        self.assertLessEqual(coverage["AZ-01"]["best_score"], 0)

    def test_capability_gap_is_independent_of_positive_score(self) -> None:
        observed = _observe_rest()
        # Class(40) + surface(25) + unspecified technology(5) = 70, minus one
        # 20-point capability deduction = 50. The card is a strong proposal, yet
        # the class has no capability-complete technique.
        card = _card(
            "TECH-CAP-POSITIVE",
            "AZ-01",
            "SURF-API-REST",
            required_capabilities=("write_execution",),
        )

        result = discover_techniques(observed=observed, cards=[card], capabilities=())

        self.assertEqual(len(result.candidates), 1)
        self.assertEqual(result.candidates[0].score, 50)
        self.assertGreaterEqual(result.candidates[0].score, 45)
        self.assertIn(
            {
                "class_id": "AZ-01",
                "reason": "capability_gap",
                "missing_capabilities": ["write_execution"],
            },
            result.gaps,
        )
        coverage = {
            entry["class_id"]: entry for entry in result.class_coverage
        }
        # ``covered`` means a technique was proposed; the gap is independent.
        self.assertTrue(coverage["AZ-01"]["covered"])
        self.assertEqual(coverage["AZ-01"]["best_score"], 50)

    def test_no_capability_gap_when_one_card_satisfies_capabilities(self) -> None:
        observed = _observe_rest()
        poor = _card(
            "TECH-CAP-POOR",
            "AZ-01",
            "SURF-API-REST",
            required_capabilities=("write_execution",),
        )
        complete = _card(
            "TECH-CAP-COMPLETE",
            "AZ-01",
            "SURF-API-REST",
        )

        result = discover_techniques(
            observed=observed,
            cards=[poor, complete],
            capabilities=(),
        )

        self.assertNotIn("AZ-01", [gap["class_id"] for gap in result.gaps])
        coverage = {
            entry["class_id"]: entry for entry in result.class_coverage
        }
        self.assertTrue(coverage["AZ-01"]["covered"])
        self.assertEqual(coverage["AZ-01"]["techniques"], 2)

    def test_class_without_any_card_reports_no_technique_for_class(self) -> None:
        observed = _observe_rest()
        cards = [_card("TECH-REST-AZ01", "AZ-01", "SURF-API-REST")]

        result = discover_techniques(observed=observed, cards=cards)

        # AZ-07 is an observed hypothesis class from REST_API; no card covers it.
        self.assertIn("AZ-07", FUNCTION_CLASS_HYPOTHESES["REST_API"])
        self.assertIn(
            {
                "class_id": "AZ-07",
                "reason": "no_technique_for_class",
                "missing_capabilities": [],
            },
            result.gaps,
        )
        coverage = {
            entry["class_id"]: entry for entry in result.class_coverage
        }
        self.assertFalse(coverage["AZ-07"]["covered"])
        self.assertEqual(coverage["AZ-07"]["techniques"], 0)

    def test_ties_sort_deterministically(self) -> None:
        observed = _observe_rest()
        cards = [
            _card("TECH-TIE-B", "AZ-01", "SURF-API-REST"),
            _card("TECH-TIE-C", "AZ-02", "SURF-API-REST"),
            _card("TECH-TIE-A", "AZ-01", "SURF-API-REST"),
        ]

        result = discover_techniques(observed=observed, cards=cards)

        self.assertEqual(
            [
                (candidate.class_id, candidate.technique_id)
                for candidate in result.candidates
            ],
            [
                ("AZ-01", "TECH-TIE-A"),
                ("AZ-01", "TECH-TIE-B"),
                ("AZ-02", "TECH-TIE-C"),
            ],
        )
        self.assertEqual(
            [candidate.score for candidate in result.candidates],
            [70, 70, 70],
        )

    def test_max_candidates_truncates_but_reports_true_count(self) -> None:
        observed = _observe_rest()
        cards = [
            _card(f"TECH-LIMIT-{class_id}", class_id, "SURF-API-REST")
            for class_id in ("AZ-01", "AZ-02", "AZ-04", "AZ-06", "AZ-07")
        ]

        result = discover_techniques(
            observed=observed,
            cards=cards,
            max_candidates=2,
        )

        self.assertEqual(len(result.candidates), 2)
        self.assertGreaterEqual(result.summary["candidates_before_limit"], 5)
        self.assertEqual(result.summary["candidates_before_limit"], 5)
        self.assertEqual(result.summary["candidates"], 2)
        self.assertIs(result.summary["truncated"], True)
        self.assertEqual(result.summary["omitted_by_limit"], 3)
        self.assertEqual(
            [candidate.class_id for candidate in result.candidates],
            ["AZ-01", "AZ-02"],
        )

    def test_no_truncation_reported_when_limit_not_reached(self) -> None:
        observed = _observe_rest()
        cards = [_card("TECH-NOLIMIT-AZ01", "AZ-01", "SURF-API-REST")]

        result = discover_techniques(
            observed=observed,
            cards=cards,
            max_candidates=25,
        )

        self.assertIs(result.summary["truncated"], False)
        self.assertEqual(result.summary["omitted_by_limit"], 0)

    def test_observe_feature_tolerates_malformed_endpoints(self) -> None:
        observed = observe_feature(
            feature_name="Malformed endpoint facts",
            endpoint_facts=[
                None,
                "not-a-mapping",
                {"function_class": "REST_API", "methods": "GET"},
                {"methods": ["GET"], "path_template": "/accounts/{id}/notes"},
                {"function_class": None, "methods": [None, ""], "path_template": 42},
            ],
        )

        self.assertIsInstance(observed, ObservedSurface)
        self.assertEqual(observed.function_classes, ("REST_API",))
        self.assertEqual(observed.methods, ("GET",))
        self.assertEqual(observed.api_surfaces, ("REST",))
        self.assertEqual(observed.technologies, ())
        self.assertTrue(observed.has_object_reference)
        self.assertFalse(observed.has_admin_surface)
        self.assertFalse(observed.has_file_operations)
        self.assertFalse(observed.has_auth_operations)
        self.assertFalse(observed.has_workflow_operations)
        self.assertFalse(observed.has_search)

    def test_discovery_is_deterministic(self) -> None:
        observed = _observe_rest()
        cards = [
            _card("TECH-DET-A", "AZ-01", "SURF-API-REST"),
            _card("TECH-DET-B", "AZ-02", "SURF-API-REST"),
        ]

        first = discover_techniques(observed=observed, cards=cards)
        second = discover_techniques(observed=observed, cards=cards)

        self.assertIsInstance(first, DiscoveryResult)
        self.assertEqual(first, second)
        self.assertEqual(first.candidates, second.candidates)
        self.assertEqual(first.class_coverage, second.class_coverage)
        self.assertEqual(first.gaps, second.gaps)
        self.assertEqual(first.summary, second.summary)

    def test_match_inherits_card_approval_fields(self) -> None:
        observed = _observe_rest()
        cards = [
            _card(
                "TECH-APPROVED",
                "AZ-01",
                "SURF-API-REST",
                status="APPROVED",
                integrity_ok=True,
            ),
            _card(
                "TECH-DRAFT",
                "AZ-02",
                "SURF-API-REST",
                status="DRAFT",
                integrity_ok=False,
            ),
        ]

        result = discover_techniques(observed=observed, cards=cards)

        by_id = {candidate.technique_id: candidate for candidate in result.candidates}
        approved = by_id["TECH-APPROVED"]
        self.assertEqual(approved.status, "APPROVED")
        self.assertIs(approved.integrity_ok, True)
        draft = by_id["TECH-DRAFT"]
        self.assertEqual(draft.status, "DRAFT")
        self.assertIs(draft.integrity_ok, False)

    def test_match_defaults_when_card_lacks_approval_fields(self) -> None:
        @dataclass(frozen=True)
        class BareCard:
            technique_id: str
            class_id: str
            surface_id: str

        observed = _observe_rest()
        card = BareCard("TECH-BARE", "AZ-01", "SURF-API-REST")

        result = discover_techniques(observed=observed, cards=[card])

        self.assertEqual(len(result.candidates), 1)
        candidate = result.candidates[0]
        self.assertEqual(candidate.technique_id, "TECH-BARE")
        self.assertEqual(candidate.status, "")
        self.assertIs(candidate.integrity_ok, False)

    def test_empty_cards_yields_all_gaps(self) -> None:
        observed = _observe_rest()
        expected_classes = sorted(FUNCTION_CLASS_HYPOTHESES["REST_API"])

        result = discover_techniques(observed=observed, cards=[])

        self.assertEqual(result.candidates, ())
        self.assertEqual(
            [gap["reason"] for gap in result.gaps],
            ["no_technique_for_class"] * len(expected_classes),
        )
        self.assertEqual(
            [gap["class_id"] for gap in result.gaps],
            expected_classes,
        )
        self.assertEqual(result.summary["feature_name"], observed.feature_name)
        self.assertEqual(
            result.summary["observed_classes"],
            len(expected_classes),
        )
        self.assertEqual(result.summary["observed_surfaces"], ["REST"])
        self.assertEqual(result.summary["cards_considered"], 0)
        self.assertEqual(result.summary["candidates_before_limit"], 0)
        self.assertEqual(result.summary["candidates"], 0)
        self.assertEqual(result.summary["gaps"], len(expected_classes))
        self.assertTrue(result.summary["note"])
        self.assertEqual(len(result.class_coverage), len(expected_classes))
        for entry in result.class_coverage:
            self.assertFalse(entry["covered"])
            self.assertEqual(entry["techniques"], 0)
            self.assertEqual(entry["best_score"], 0)


if __name__ == "__main__":
    unittest.main()
