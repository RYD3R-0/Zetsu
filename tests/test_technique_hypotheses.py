"""Technique-to-hypothesis candidate conversion tests.

These tests use local stubs for the observation, discovery, technique-match and
readiness collaborators. They assert the frozen candidate contract only: rank
preservation, one candidate per class, trust-first representative selection,
fixture-backed scopes, surface scope builders, honest ``NEEDS_CONTEXT``
fallback, dedupe, truncation, fail-closed readiness handling, JSON-safe
payloads, and determinism. No execution, store, network, or clock is involved.
"""
from __future__ import annotations

import json
import unittest
from dataclasses import dataclass
from types import SimpleNamespace
from unittest import mock

from research_core.claim_integrity import validate_claim_scope
from research_core.technique_hypotheses import (
    SCOPE_BUILDERS,
    TechniqueCandidate,
    _RankedMatch,
    _representative_key,
    technique_candidates,
)

CANDIDATE_KEYS = {
    "title",
    "claim",
    "mode",
    "confidence",
    "rationale",
    "claim_scope",
    "lifecycle",
    "subclass_ids",
    "technique_ids",
    "playbook_ids",
    "source_review",
    "evidence_basis",
}


@dataclass(frozen=True)
class StubMatch:
    technique_id: str
    class_id: str
    playbook_id: str
    source_review: str = "REVIEWED"
    status: str = "APPROVED"
    integrity_ok: bool = True


@dataclass(frozen=True)
class LegacyMatch:
    """Pre-amendment match shape: no status/integrity_ok attributes."""

    technique_id: str
    class_id: str
    playbook_id: str
    source_review: str = "UNREVIEWED"


class FakeReadiness:
    """Minimal readiness collaborator with explicit per-class behavior."""

    def __init__(self, statuses: dict[str, object]):
        self._statuses = statuses
        self.calls: list[str] = []

    def status(self, subclass_id: str):
        self.calls.append(subclass_id)
        value = self._statuses.get(subclass_id)
        if isinstance(value, Exception):
            raise value
        if value is None:
            return {"runtime_supported": False, "readiness": "UNSUPPORTED"}
        return value


def supported() -> dict[str, object]:
    return {"runtime_supported": True, "readiness": "MOCK_SUPPORTED"}


def unsupported() -> dict[str, object]:
    return {"runtime_supported": False, "readiness": "UNSUPPORTED"}


def discovery(*matches: StubMatch):
    return SimpleNamespace(candidates=tuple(matches))


def observed_stub():
    return SimpleNamespace(
        feature_name="Profile API",
        technologies=("rest",),
        function_classes=("REST_API",),
        api_surfaces=("REST",),
        methods=("GET",),
        has_object_reference=True,
        has_file_operations=False,
        has_auth_operations=False,
        has_workflow_operations=False,
        has_search=False,
        has_admin_surface=False,
    )


REST_ENDPOINT_FACTS = [
    {
        "path_template": "/api/rest/accounts/{account_id}",
        "methods": ["GET"],
        "function_class": "REST_API",
    }
]


class TechniqueCandidateTests(unittest.TestCase):
    def _convert(
        self,
        matches,
        readiness,
        *,
        existing=(),
        limit=8,
        endpoint_facts=None,
    ):
        return technique_candidates(
            feature_name="Profile API",
            observed=observed_stub(),
            discovery=discovery(*matches),
            class_readiness=readiness,
            existing_class_ids=existing,
            max_candidates=limit,
            endpoint_facts=endpoint_facts,
        )

    def test_fixture_backed_class_is_ready_with_precise_scope(self) -> None:
        match = StubMatch(
            technique_id="TECH-aaaa",
            class_id="INJ-04",
            playbook_id="PB-SQL",
            status="APPROVED",
            integrity_ok=True,
        )
        [candidate] = self._convert(
            [match], FakeReadiness({"INJ-04": supported()})
        )
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(candidate.evidence_basis, "synthetic_fixture")
        self.assertEqual(candidate.confidence, "MEDIUM")
        self.assertEqual(candidate.mode, "PATTERN")
        self.assertEqual(candidate.subclass_ids, ("INJ-04",))
        self.assertEqual(candidate.technique_ids, ("TECH-aaaa",))
        self.assertEqual(candidate.playbook_ids, ("PB-SQL",))
        self.assertEqual(candidate.source_review, "REVIEWED")
        self.assertEqual(candidate.class_id, "INJ-04")
        self.assertIsNotNone(candidate.claim_scope)
        self.assertEqual(
            candidate.claim_scope["dimensions"]["class_key"], "sql_injection"
        )
        self.assertEqual(
            candidate.claim_scope["dimensions"]["subclass_ids"], ["INJ-04"]
        )
        self.assertEqual(candidate.claim_scope["source"], "technique-discovery")
        validation = validate_claim_scope(candidate.claim_scope)
        self.assertTrue(validation["precise"], validation)
        self.assertEqual(
            candidate.claim,
            "The Profile API feature must enforce the INJ-04 control "
            "exercised by the PB-SQL technique.",
        )
        self.assertEqual(
            candidate.title, "INJ-04 technique from PB-SQL: Profile API"
        )

    def test_supported_non_fixture_class_needs_context(self) -> None:
        match = StubMatch(
            technique_id="TECH-bbbb",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
        )
        [candidate] = self._convert(
            [match], FakeReadiness({"AZ-01": supported()})
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertIsNone(candidate.claim_scope)
        self.assertEqual(candidate.evidence_basis, "class_known_no_scope")
        self.assertEqual(candidate.confidence, "LOW")
        self.assertEqual(
            candidate.claim,
            "AZ-01 is applicable to Profile API per the PB-BOLA technique, "
            "but no precise execution scope has been built yet.",
        )
        self.assertEqual(
            candidate.title,
            "Applicable technique awaiting scope: AZ-01 in Profile API",
        )

    # --- surface scope builders -------------------------------------------

    def test_rest_bola_builds_precise_scope_when_trusted(self) -> None:
        match = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
        )
        [candidate] = self._convert(
            [match],
            FakeReadiness({"AZ-01": supported()}),
            endpoint_facts=REST_ENDPOINT_FACTS,
        )
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(candidate.evidence_basis, "precise_scope_builder")
        self.assertEqual(candidate.confidence, "MEDIUM")
        self.assertIsNotNone(candidate.claim_scope)
        self.assertTrue(
            validate_claim_scope(candidate.claim_scope)["precise"],
            validate_claim_scope(candidate.claim_scope),
        )
        dimensions = candidate.claim_scope["dimensions"]
        self.assertEqual(dimensions["api_mechanism"], "BOLA")
        self.assertEqual(dimensions["subclass_ids"], ["AZ-01"])
        self.assertEqual(
            dimensions["endpoint"]["path_template"],
            "/api/rest/accounts/{account_id}",
        )
        self.assertEqual(dimensions["endpoint"]["methods"], ["GET"])
        self.assertEqual(candidate.claim_scope["source"], "technique-discovery")

    def test_rest_scope_requires_trust(self) -> None:
        match = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
            status="DRAFT",
        )
        [candidate] = self._convert(
            [match],
            FakeReadiness({"AZ-01": supported()}),
            endpoint_facts=REST_ENDPOINT_FACTS,
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertIsNone(candidate.claim_scope)
        self.assertEqual(candidate.evidence_basis, "technique_source_unreviewed")

    def test_unsupported_pair_gets_no_scope_even_when_trusted(self) -> None:
        match = StubMatch(
            technique_id="TECH-bfla-admin",
            class_id="AZ-04",
            playbook_id="PB-AZ04",
        )
        [candidate] = self._convert(
            [match],
            FakeReadiness({"AZ-04": supported()}),
            endpoint_facts=REST_ENDPOINT_FACTS,
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertEqual(candidate.evidence_basis, "class_known_no_scope")
        self.assertIsNone(candidate.claim_scope)
        self.assertNotIn(("REST", "AZ-04"), SCOPE_BUILDERS)

    def test_no_endpoint_facts_means_no_scope(self) -> None:
        match = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
        )
        readiness = FakeReadiness({"AZ-01": supported()})
        for facts in (
            None,
            [],
            [{"methods": ["GET"], "function_class": "REST_API"}],
            [{"path_template": "", "methods": ["GET"]}],
            [{"path_template": "/api/rest/accounts/{account_id}", "methods": []}],
        ):
            with self.subTest(facts=facts):
                [candidate] = self._convert(
                    [match], readiness, endpoint_facts=facts
                )
                self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
                self.assertEqual(
                    candidate.evidence_basis, "class_known_no_scope"
                )
                self.assertIsNone(candidate.claim_scope)

    def test_imprecise_scope_is_downgraded(self) -> None:
        match = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
        )
        with mock.patch(
            "research_core.technique_hypotheses.rest_api_claim_scope",
            return_value={},
        ):
            [candidate] = self._convert(
                [match],
                FakeReadiness({"AZ-01": supported()}),
                endpoint_facts=REST_ENDPOINT_FACTS,
            )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertEqual(candidate.evidence_basis, "class_known_no_scope")
        self.assertIsNone(candidate.claim_scope)

    def test_every_supported_pair_builds_a_precise_scope(self) -> None:
        cases = {
            ("REST", "AZ-01"): (
                "REST_API", "/api/rest/accounts/{account_id}", "GET"
            ),
            ("REST", "AZ-02"): ("REST_API", "/api/rest/admin/users", "GET"),
            ("GRAPHQL", "AZ-01"): ("GRAPHQL", "/graphql", "POST"),
            ("GRAPHQL", "AZ-02"): ("GRAPHQL", "/graphql", "POST"),
            ("GRAPHQL", "AZ-05"): ("GRAPHQL", "/graphql", "POST"),
            ("AUTH", "AUTH-01"): ("AUTHENTICATION", "/auth/login", "POST"),
            ("AUTH", "AUTH-03"): ("AUTHENTICATION", "/auth/reset", "POST"),
            ("AUTH", "AUTH-04"): ("AUTHENTICATION", "/auth/login", "POST"),
            ("AUTH", "AUTH-05"): ("AUTHENTICATION", "/auth/session", "GET"),
            ("WORKFLOW", "BL-01"): (
                "BUSINESS_LOGIC", "/api/orders/{order_id}", "PATCH"
            ),
            ("FILE", "SRF-04"): ("FILE_HANDLING", "/api/files", "POST"),
            ("FILE", "SRF-05"): (
                "FILE_HANDLING", "/api/files/{file_id}", "GET"
            ),
        }
        self.assertEqual(set(cases), set(SCOPE_BUILDERS))
        for (surface, class_id), (function_class, path, method) in cases.items():
            with self.subTest(surface=surface, class_id=class_id):
                match = StubMatch(
                    technique_id=f"TECH-{class_id}",
                    class_id=class_id,
                    playbook_id=f"PB-{class_id}",
                )
                [candidate] = self._convert(
                    [match],
                    FakeReadiness({class_id: supported()}),
                    endpoint_facts=[
                        {
                            "path_template": path,
                            "methods": [method],
                            "function_class": function_class,
                        }
                    ],
                )
                self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
                self.assertEqual(
                    candidate.evidence_basis, "precise_scope_builder"
                )
                self.assertTrue(
                    validate_claim_scope(candidate.claim_scope)["precise"],
                    validate_claim_scope(candidate.claim_scope),
                )
                self.assertEqual(
                    candidate.claim_scope["dimensions"]["subclass_ids"],
                    [class_id],
                )
                self.assertEqual(candidate.claim_scope["source"], "technique-discovery")

    def test_auth_templated_path_is_downgraded_not_forced(self) -> None:
        # ``authentication_claim_scope`` has no resource-id parameter, so a
        # templated auth path cannot bind the single resource identifier a
        # precise scope requires. The guard must downgrade rather than force it.
        match = StubMatch(
            technique_id="TECH-AUTH-template",
            class_id="AUTH-01",
            playbook_id="PB-AUTH",
        )
        [candidate] = self._convert(
            [match],
            FakeReadiness({"AUTH-01": supported()}),
            endpoint_facts=[
                {
                    "path_template": "/auth/accounts/{account_id}/login",
                    "methods": ["POST"],
                    "function_class": "AUTHENTICATION",
                }
            ],
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertEqual(candidate.evidence_basis, "class_known_no_scope")
        self.assertIsNone(candidate.claim_scope)

    def test_endpoint_without_function_class_uses_unambiguous_surface(self) -> None:
        match = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
        )
        [candidate] = self._convert(
            [match],
            FakeReadiness({"AZ-01": supported()}),
            endpoint_facts=[
                {"path_template": "/api/rest/accounts/{account_id}", "methods": ["GET"]}
            ],
        )
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertTrue(
            validate_claim_scope(candidate.claim_scope)["precise"],
            validate_claim_scope(candidate.claim_scope),
        )

    def test_endpoint_selection_uses_first_usable_fact(self) -> None:
        match = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
        )
        [candidate] = self._convert(
            [match],
            FakeReadiness({"AZ-01": supported()}),
            endpoint_facts=[
                None,
                {"methods": ["GET"], "function_class": "REST_API"},
                {
                    "path_template": "/api/rest/accounts/{account_id}",
                    "methods": ["get", "PATCH"],
                    "function_class": "REST_API",
                },
            ],
        )
        self.assertEqual(
            candidate.claim_scope["dimensions"]["endpoint"],
            {
                "path_template": "/api/rest/accounts/{account_id}",
                "methods": ["GET"],
            },
        )

    def test_graphql_scope_requires_observed_graphql_endpoint(self) -> None:
        # The GraphQL builder always claims /graphql POST. It must not be
        # attached to a different observed endpoint.
        match = StubMatch(
            technique_id="TECH-gql",
            class_id="AZ-01",
            playbook_id="PB-GQL",
        )
        [candidate] = self._convert(
            [match],
            FakeReadiness({"AZ-01": supported()}),
            endpoint_facts=[
                {
                    "path_template": "/api/v2/gql",
                    "methods": ["POST"],
                    "function_class": "GRAPHQL",
                }
            ],
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertEqual(candidate.evidence_basis, "class_known_no_scope")
        self.assertIsNone(candidate.claim_scope)

    def test_ambiguous_observed_surfaces_are_not_guessed(self) -> None:
        match = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
        )
        ambiguous = SimpleNamespace(
            feature_name="Profile API",
            technologies=("rest",),
            function_classes=("REST_API", "GRAPHQL"),
            api_surfaces=("REST", "GRAPHQL"),
            methods=("GET",),
            has_object_reference=True,
            has_file_operations=False,
            has_auth_operations=False,
            has_workflow_operations=False,
            has_search=False,
            has_admin_surface=False,
        )
        [candidate] = technique_candidates(
            feature_name="Profile API",
            observed=ambiguous,
            discovery=discovery(match),
            class_readiness=FakeReadiness({"AZ-01": supported()}),
            endpoint_facts=[
                {"path_template": "/graphql", "methods": ["POST"]}
            ],
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertEqual(candidate.evidence_basis, "class_known_no_scope")
        self.assertIsNone(candidate.claim_scope)

    # --- trust-first representative selection ------------------------------

    def test_trusted_candidate_wins_within_class(self) -> None:
        draft = StubMatch(
            technique_id="TECH-rank-1-draft",
            class_id="INJ-04",
            playbook_id="PB-DRAFT",
            status="DRAFT",
        )
        approved = StubMatch(
            technique_id="TECH-rank-2-approved",
            class_id="INJ-04",
            playbook_id="PB-APPROVED",
            status="APPROVED",
            integrity_ok=True,
        )
        result = self._convert(
            [draft, approved], FakeReadiness({"INJ-04": supported()})
        )
        self.assertEqual(len(result), 1)
        [candidate] = result
        self.assertEqual(candidate.class_id, "INJ-04")
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(candidate.evidence_basis, "synthetic_fixture")
        self.assertEqual(candidate.technique_ids, ("TECH-rank-2-approved",))

    def test_trusted_candidate_wins_within_builder_class(self) -> None:
        draft = StubMatch(
            technique_id="TECH-rank-1-draft",
            class_id="AZ-01",
            playbook_id="PB-DRAFT",
            status="DRAFT",
        )
        approved = StubMatch(
            technique_id="TECH-rank-2-approved",
            class_id="AZ-01",
            playbook_id="PB-APPROVED",
            status="APPROVED",
            integrity_ok=True,
        )
        [candidate] = self._convert(
            [draft, approved],
            FakeReadiness({"AZ-01": supported()}),
            endpoint_facts=REST_ENDPOINT_FACTS,
        )
        self.assertEqual(candidate.technique_ids, ("TECH-rank-2-approved",))
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(candidate.evidence_basis, "precise_scope_builder")

    def test_trust_precedes_rank_even_without_scope(self) -> None:
        # Trust is the first key element. A trusted match that cannot be scoped
        # still wins the class slot over an earlier-ranked untrusted match.
        untrusted = StubMatch(
            technique_id="TECH-rank-1-draft",
            class_id="AZ-04",
            playbook_id="PB-draft",
            status="DRAFT",
        )
        trusted = StubMatch(
            technique_id="TECH-rank-2-approved",
            class_id="AZ-04",
            playbook_id="PB-AZ04",
        )
        [candidate] = self._convert(
            [untrusted, trusted],
            FakeReadiness({"AZ-04": supported()}),
            endpoint_facts=REST_ENDPOINT_FACTS,
        )
        self.assertEqual(candidate.technique_ids, ("TECH-rank-2-approved",))
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertEqual(candidate.evidence_basis, "class_known_no_scope")

    def test_untrusted_still_emitted_when_no_trusted_alternative(self) -> None:
        draft = StubMatch(
            technique_id="TECH-only-draft",
            class_id="INJ-04",
            playbook_id="PB-DRAFT",
            status="DRAFT",
        )
        [candidate] = self._convert(
            [draft], FakeReadiness({"INJ-04": supported()})
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertEqual(candidate.evidence_basis, "technique_source_unreviewed")
        self.assertIsNone(candidate.claim_scope)

    def test_class_order_follows_first_appearance(self) -> None:
        matches = [
            StubMatch("TECH-b", "AZ-02", "PB-b"),
            StubMatch("TECH-a", "AZ-01", "PB-a"),
        ]
        result = self._convert(
            matches,
            FakeReadiness({"AZ-01": supported(), "AZ-02": supported()}),
        )
        self.assertEqual([item.class_id for item in result], ["AZ-02", "AZ-01"])
        truncated = self._convert(
            matches,
            FakeReadiness({"AZ-01": supported(), "AZ-02": supported()}),
            limit=1,
        )
        self.assertEqual([item.class_id for item in truncated], ["AZ-02"])

    def test_representative_selection_is_deterministic(self) -> None:
        first = StubMatch(
            technique_id="TECH-b",
            class_id="INJ-04",
            playbook_id="PB-b",
        )
        second = StubMatch(
            technique_id="TECH-a",
            class_id="INJ-04",
            playbook_id="PB-a",
        )
        readiness = FakeReadiness({"INJ-04": supported()})
        for order in ([first, second], [second, first]):
            with self.subTest(order=[m.technique_id for m in order]):
                result = self._convert(order, readiness)
                self.assertEqual(len(result), 1)
                # Rank precedes the id tie-break, so the first-ranked wins.
                self.assertEqual(
                    result[0].technique_ids, (order[0].technique_id,)
                )
                repeated = self._convert(order, readiness)
                self.assertEqual(result, repeated)

        # With equal trust, scope capability and rank, the documented final
        # tie-break is the ascending technique_id.
        low = _RankedMatch(rank=0, candidate=first, class_id="INJ-04")
        high = _RankedMatch(rank=0, candidate=second, class_id="INJ-04")
        self.assertLess(
            _representative_key(
                high, observed=observed_stub(), endpoint_facts=None
            ),
            _representative_key(
                low, observed=observed_stub(), endpoint_facts=None
            ),
        )

    def test_draft_fixture_class_is_not_ready(self) -> None:
        match = StubMatch(
            technique_id="TECH-draft",
            class_id="INJ-04",
            playbook_id="PB-SQL",
            source_review="UNREVIEWED",
            status="DRAFT",
            integrity_ok=True,
        )
        [candidate] = self._convert(
            [match], FakeReadiness({"INJ-04": supported()})
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertIsNone(candidate.claim_scope)
        self.assertEqual(candidate.confidence, "LOW")
        self.assertEqual(candidate.evidence_basis, "technique_source_unreviewed")
        self.assertEqual(
            candidate.claim,
            "INJ-04 is applicable to Profile API per the PB-SQL technique, "
            "but that technique is not approved for execution yet.",
        )
        self.assertEqual(
            candidate.title,
            "Unreviewed technique awaiting approval: INJ-04 in Profile API",
        )

    def test_approved_with_failed_integrity_is_not_ready(self) -> None:
        match = StubMatch(
            technique_id="TECH-tampered",
            class_id="INJ-04",
            playbook_id="PB-SQL",
            status="APPROVED",
            integrity_ok=False,
        )
        [candidate] = self._convert(
            [match], FakeReadiness({"INJ-04": supported()})
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertIsNone(candidate.claim_scope)
        self.assertEqual(candidate.evidence_basis, "technique_source_unreviewed")

    def test_missing_trust_attributes_default_to_untrusted(self) -> None:
        legacy = LegacyMatch(
            technique_id="TECH-legacy",
            class_id="INJ-04",
            playbook_id="PB-SQL",
        )
        self.assertFalse(hasattr(legacy, "status"))
        self.assertFalse(hasattr(legacy, "integrity_ok"))
        [candidate] = self._convert(
            [legacy], FakeReadiness({"INJ-04": supported()})
        )
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertIsNone(candidate.claim_scope)
        self.assertEqual(candidate.evidence_basis, "technique_source_unreviewed")

    def test_ready_requires_every_trust_condition(self) -> None:
        readiness = FakeReadiness({"INJ-04": supported()})
        variants = [
            ("APPROVED", True),
            ("APPROVED", False),
            ("DRAFT", True),
            ("DRAFT", False),
            ("", False),
            (None, True),
            ("APPROVED", None),
        ]
        for status, integrity_ok in variants:
            with self.subTest(status=status, integrity_ok=integrity_ok):
                match = StubMatch(
                    technique_id="TECH-gate",
                    class_id="INJ-04",
                    playbook_id="PB-SQL",
                    status=status,
                    integrity_ok=integrity_ok,
                )
                [candidate] = self._convert([match], readiness)
                if status == "APPROVED" and integrity_ok is True:
                    self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
                    self.assertIsNotNone(candidate.claim_scope)
                else:
                    self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
                    self.assertIsNone(candidate.claim_scope)

    def test_unsupported_class_is_skipped(self) -> None:
        matches = [
            StubMatch("TECH-1", "INJ-03", "PB-1"),
            StubMatch("TECH-2", "AZ-01", "PB-2"),
        ]
        result = self._convert(
            matches,
            FakeReadiness({"INJ-03": unsupported(), "AZ-01": supported()}),
        )
        self.assertEqual([item.class_id for item in result], ["AZ-01"])

    def test_missing_readiness_status_skips(self) -> None:
        result = self._convert(
            [StubMatch("TECH-1", "AZ-99", "PB-1")], FakeReadiness({})
        )
        self.assertEqual(result, [])

    def test_existing_class_id_is_skipped(self) -> None:
        result = self._convert(
            [StubMatch("TECH-1", "INJ-04", "PB-1")],
            FakeReadiness({"INJ-04": supported()}),
            existing=("INJ-04",),
        )
        self.assertEqual(result, [])

    def test_duplicate_class_ids_keep_first_ranked(self) -> None:
        matches = [
            StubMatch("TECH-first", "INJ-04", "PB-first"),
            StubMatch("TECH-second", "INJ-04", "PB-second"),
            StubMatch("TECH-other", "AZ-01", "PB-other"),
        ]
        result = self._convert(
            matches,
            FakeReadiness({"INJ-04": supported(), "AZ-01": supported()}),
        )
        self.assertEqual(
            [item.class_id for item in result], ["INJ-04", "AZ-01"]
        )
        self.assertEqual(result[0].technique_ids, ("TECH-first",))
        self.assertEqual(result[0].playbook_ids, ("PB-first",))

    def test_max_candidates_truncates_in_rank_order(self) -> None:
        matches = [
            StubMatch("TECH-a", "INJ-04", "PB-a"),
            StubMatch("TECH-b", "AZ-01", "PB-b"),
            StubMatch("TECH-c", "BL-01", "PB-c"),
        ]
        result = self._convert(
            matches,
            FakeReadiness(
                {
                    "INJ-04": supported(),
                    "AZ-01": supported(),
                    "BL-01": supported(),
                }
            ),
            limit=2,
        )
        self.assertEqual(
            [item.class_id for item in result], ["INJ-04", "AZ-01"]
        )
        self.assertEqual(self._convert(matches, FakeReadiness({}), limit=0), [])

    def test_status_value_error_is_treated_as_unsupported(self) -> None:
        matches = [
            StubMatch("TECH-1", "AZ-99", "PB-1"),
            StubMatch("TECH-2", "INJ-04", "PB-2"),
        ]
        result = self._convert(
            matches,
            FakeReadiness(
                {"AZ-99": ValueError("not approved"), "INJ-04": supported()}
            ),
        )
        self.assertEqual([item.class_id for item in result], ["INJ-04"])

    def test_as_candidate_has_exact_keys_and_is_json_safe(self) -> None:
        match = StubMatch("TECH-1", "INJ-04", "PB-1")
        [candidate] = self._convert(
            [match], FakeReadiness({"INJ-04": supported()})
        )
        self.assertIsInstance(candidate, TechniqueCandidate)
        payload = candidate.as_candidate()
        self.assertEqual(set(payload), CANDIDATE_KEYS)
        self.assertIsInstance(payload["subclass_ids"], list)
        self.assertIsInstance(payload["technique_ids"], list)
        self.assertIsInstance(payload["playbook_ids"], list)
        self.assertIsInstance(payload["claim_scope"], dict)
        self.assertEqual(json.loads(json.dumps(payload)), payload)

        needs_context = self._convert(
            [StubMatch("TECH-2", "AZ-01", "PB-2")],
            FakeReadiness({"AZ-01": supported()}),
        )[0].as_candidate()
        self.assertEqual(set(needs_context), CANDIDATE_KEYS)
        self.assertIsNone(needs_context["claim_scope"])
        self.assertEqual(
            json.loads(json.dumps(needs_context)), needs_context
        )

    def test_as_candidate_scope_is_a_copy(self) -> None:
        match = StubMatch("TECH-1", "INJ-04", "PB-1")
        [candidate] = self._convert(
            [match], FakeReadiness({"INJ-04": supported()})
        )
        payload = candidate.as_candidate()
        payload["claim_scope"]["dimensions"]["feature"] = "mutated"
        self.assertEqual(
            candidate.claim_scope["dimensions"]["feature"], "Profile API"
        )
        self.assertEqual(
            candidate.as_candidate()["claim_scope"]["dimensions"]["feature"],
            "Profile API",
        )

    def test_determinism_same_inputs_equal_outputs(self) -> None:
        matches = [
            StubMatch("TECH-1", "INJ-04", "PB-1"),
            StubMatch("TECH-2", "AZ-01", "PB-2"),
        ]
        readiness = FakeReadiness({"INJ-04": supported(), "AZ-01": supported()})
        first = self._convert(matches, readiness)
        second = self._convert(matches, readiness)
        self.assertEqual(first, second)
        self.assertEqual(
            [item.as_candidate() for item in first],
            [item.as_candidate() for item in second],
        )

    def test_rationale_states_technique_and_not_a_claim(self) -> None:
        match = StubMatch("TECH-1", "INJ-04", "PB-1", source_review="UNREVIEWED")
        [candidate] = self._convert(
            [match], FakeReadiness({"INJ-04": supported()})
        )
        self.assertEqual(
            candidate.rationale,
            "Derived from learned technique TECH-1 (PB-1) with source review "
            "UNREVIEWED; applicability came from observed feature facts. "
            "Candidate is not a vulnerability claim.",
        )

    def test_empty_class_id_is_skipped(self) -> None:
        result = self._convert(
            [StubMatch("TECH-1", "", "PB-1")],
            FakeReadiness({"": supported()}),
        )
        self.assertEqual(result, [])


if __name__ == "__main__":
    unittest.main()
