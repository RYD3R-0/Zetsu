"""Trust-boundary regression tests for technique learning.

These tests substantiate ``docs/architecture/technique-learning-and-trust-boundary.md``
against the real ``Store``, ``build_mock_system`` and DEEP recon:

* Playbook prose never reaches a generated claim scope; the scope is exactly the
  deterministic builder output for the class and observed fixture/endpoint.
* A DRAFT technique never yields an executable candidate.
* An APPROVED technique with UNREVIEWED source snapshots is the documented,
  intentional boundary: approval quality, not citation verification, gates
  readiness.
* ``NEEDS_CONTEXT`` hypotheses are never planned.
* Candidates and the technique event carry no execution authority.
* Within one class, an untrusted high-ranked technique cannot suppress a
  trusted, scope-capable one.

No test contacts a network, asserts a vulnerability, sleeps, or asserts a clock.
"""
from __future__ import annotations

import copy
import json
import re
import tempfile
import unittest
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

from research_core.class_mock import CLASS_FIXTURES
from research_core.class_readiness import FIXTURE_SUBCLASSES, ClassReadinessRegistry
from research_core.claim_integrity import (
    synthetic_class_claim_scope,
    validate_claim_scope,
)
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.hunting import TECHNIQUE_CAPABILITIES
from research_core.playbooks import CONTENT_FIELDS
from research_core.store import Store
from research_core.technique_discovery import discover_techniques, observe_feature
from research_core.technique_hypotheses import technique_candidates

FEATURE_NAME = "Synthetic class fixtures"
SEARCH_FEATURE = "Search and pagination"
FIXTURE_CLASS = "INJ-04"
FIXTURE_PLAYBOOK = "PB-WSTG-INPV-04-SQLI"
SCOPE_SOURCE = "technique-discovery"

PROSE_FIELDS = (
    "methodology",
    "indicators",
    "hypothesis_patterns",
    "expected_observations",
    "false_positive_checks",
    "preconditions",
)

# Frozen persistence contract of TechniqueCandidate.as_candidate(). No key here
# grants authorization.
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

AUTHORITY_KEYS = {
    "execution_authorized",
    "authorization",
    "authorized",
    "execution_grant",
    "policy_grant",
    "approval",
    "approved",
}

# Injected into every prose field of a second approved Playbook version. If
# prose could flow into a scope, this marker would appear there.
CANARY = "ZETSU-CANARY-PROSE-7F3A9C"

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{7,}")


def _tokens(text: str) -> set[str]:
    """Token candidates of length >= 8, lowercased."""
    return set(_TOKEN_RE.findall(text.lower()))


@dataclass(frozen=True)
class StubMatch:
    """Stub-card shape from the technique candidate unit tests."""

    technique_id: str
    class_id: str
    playbook_id: str
    source_review: str = "UNREVIEWED"
    status: str = "DRAFT"
    integrity_ok: bool = True


class StubReadiness:
    def __init__(self, supported: set[str]):
        self._supported = supported

    def status(self, subclass_id: str) -> dict[str, object]:
        if subclass_id not in self._supported:
            return {"runtime_supported": False, "readiness": "UNSUPPORTED"}
        return {"runtime_supported": True, "readiness": "MOCK_SUPPORTED"}


class TechniqueTrustBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "technique-trust-boundary",
            [
                ScopeRule.from_origin(
                    "https://app.example.test",
                    source_reference="technique trust boundary fixture",
                )
            ],
        )
        self.engagement_id = self.engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.playbooks = self.system["playbooks"]
        self.system["recon"].run(
            self.engagement_id, depth=ReconDepth.DEEP
        )
        self.features = {
            str(feature["name"]): feature
            for feature in self.store.list_features(self.engagement_id)
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    # --- helpers ---------------------------------------------------------

    def _approve(self, playbook_id: str, version: int = 1) -> dict[str, object]:
        for status, role in (
            ("PROPOSED", "AUTHOR"),
            ("REVIEWED", "REVIEWER"),
            ("APPROVED", "APPROVER"),
        ):
            self.playbooks.transition(
                playbook_id,
                version,
                status,
                actor=f"trust-boundary-{role.lower()}",
                role=role,
                rationale="Technique trust-boundary review.",
            )
        approved = self.playbooks.get_version(playbook_id, version)
        self.assertIsNotNone(approved)
        self.assertEqual(approved["status"], "APPROVED")
        self.assertIs(approved["integrity_ok"], True)
        return approved

    def _feature_payload(self, feature_name: str) -> dict:
        feature = self.features[feature_name]
        return json.loads(
            self.system["evidence"].read_verified(str(feature["evidence_id"]))
        )

    def _cards(self) -> list:
        return self.system["hypothesis"].technique_knowledge.cards()

    def _candidates(
        self, feature_name: str = FEATURE_NAME, *, cards=None
    ) -> list:
        feature = self.features[feature_name]
        endpoints = list(self._feature_payload(feature_name).get("endpoints", []))
        application = self.store.get_application(
            str(feature["application_id"])
        )
        observed = observe_feature(
            feature_name=feature_name,
            endpoint_facts=endpoints,
            application_technology=str(
                (application or {}).get("technology") or ""
            ),
        )
        discovery = discover_techniques(
            observed=observed,
            cards=self._cards() if cards is None else cards,
            capabilities=TECHNIQUE_CAPABILITIES,
            max_candidates=50,
        )
        return technique_candidates(
            feature_name=feature_name,
            observed=observed,
            discovery=discovery,
            class_readiness=ClassReadinessRegistry(self.store),
            max_candidates=100,
            endpoint_facts=endpoints,
        )

    def _start_investigation(self, feature_name: str):
        feature = self.features[feature_name]
        return self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )

    def _generate(self, feature_name: str) -> list[dict[str, object]]:
        investigation = self._start_investigation(feature_name)
        return self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )

    def _technique_hypotheses(
        self, feature_name: str
    ) -> list[dict[str, object]]:
        return [
            item
            for item in self.store.list_hypotheses(self.engagement_id)
            if "technique" in str(item["title"]).lower()
            and feature_name in str(item["title"])
        ]

    @staticmethod
    def _prose(version: dict[str, object]) -> list[str]:
        values: list[str] = []
        for field in PROSE_FIELDS:
            raw = version.get(field) or []
            if isinstance(raw, str):
                raw = [raw]
            values.extend(str(item) for item in raw if str(item).strip())
        return values

    @staticmethod
    def _fixed_scope_vocabulary() -> set[str]:
        """Every token the fixed fixture builders emit for this Feature.

        The builders are deterministic and independent of any Playbook.
        Subtracting this vocabulary isolates words only Playbook prose could
        have supplied, so a collision with structural scope text such as
        ``endpoint`` or ``baseline`` cannot mask a real prose flow.
        """
        vocabulary = _tokens(FEATURE_NAME)
        for class_key in CLASS_FIXTURES:
            scope = synthetic_class_claim_scope(
                feature_name=FEATURE_NAME,
                class_key=class_key,
                source=SCOPE_SOURCE,
            )
            vocabulary |= _tokens(json.dumps(scope, sort_keys=True))
        for subclass_id in FIXTURE_SUBCLASSES:
            vocabulary |= _tokens(subclass_id)
        return vocabulary

    # --- 1. the load-bearing proof --------------------------------------

    def test_claim_scope_contains_no_playbook_prose(self) -> None:
        approved = self._approve(FIXTURE_PLAYBOOK)
        [candidate] = [
            item for item in self._candidates() if item.class_id == FIXTURE_CLASS
        ]
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(candidate.evidence_basis, "synthetic_fixture")
        self.assertIsNotNone(candidate.claim_scope)
        self.assertTrue(validate_claim_scope(candidate.claim_scope)["precise"])

        serialized = json.dumps(candidate.claim_scope, sort_keys=True)
        prose = self._prose(approved)
        self.assertTrue(prose)
        for text in prose:
            self.assertNotIn(
                text, serialized,
                f"Playbook prose reached the claim scope: {text!r}",
            )

        scope_tokens = _tokens(serialized)
        vocabulary = self._fixed_scope_vocabulary()
        distinctive = {
            token
            for text in prose
            for token in _tokens(text)
            if token not in vocabulary
        }
        # Non-vacuous check: prose contributes words the fixed builders cannot
        # emit on their own.
        self.assertGreaterEqual(len(distinctive), 3, sorted(distinctive))
        self.assertEqual(
            sorted(distinctive & scope_tokens), [],
            "distinctive Playbook tokens reached the claim scope",
        )

        # Stronger structural proof: the scope is byte-for-byte the deterministic
        # fixture-builder output for this class, built with no Playbook input.
        expected = synthetic_class_claim_scope(
            feature_name=FEATURE_NAME,
            class_key=FIXTURE_SUBCLASSES[FIXTURE_CLASS],
            source=SCOPE_SOURCE,
        )
        self.assertEqual(candidate.claim_scope, expected)

        # The fixture path is trustworthy only if every entry in its closed table
        # yields a precise scope. Assert the whole table, not just this class.
        for subclass_id, class_key in FIXTURE_SUBCLASSES.items():
            fixture_scope = synthetic_class_claim_scope(
                feature_name=FEATURE_NAME,
                class_key=class_key,
                source=SCOPE_SOURCE,
            )
            validation = validate_claim_scope(fixture_scope)
            self.assertTrue(
                validation["precise"],
                (subclass_id, class_key, validation["reasons"]),
            )

        # Causal proof by prose mutation: inject a marker into every prose field
        # of a new approved version. The builder never receives it, so an
        # unchanged scope plus an absent marker proves prose is not an input.
        content = {
            key: copy.deepcopy(approved[key]) for key in CONTENT_FIELDS
        }
        for field in PROSE_FIELDS:
            content[field] = [
                f"{item} {CANARY}".strip() for item in content[field]
            ]
        version_two = self.playbooks.add_version(
            FIXTURE_PLAYBOOK, content, actor="trust-boundary-author"
        )
        self.assertEqual(version_two["version"], 2)
        canary_version = self._approve(FIXTURE_PLAYBOOK, 2)
        self.assertIn(CANARY, " ".join(self._prose(canary_version)))

        cards = [
            card for card in self._cards()
            if card.playbook_id == FIXTURE_PLAYBOOK
        ]
        self.assertTrue(cards)
        self.assertEqual({card.version for card in cards}, {2})

        [mutated] = [
            item for item in self._candidates() if item.class_id == FIXTURE_CLASS
        ]
        mutated_scope = json.dumps(mutated.claim_scope, sort_keys=True)
        self.assertNotIn(CANARY, mutated_scope)
        for text in self._prose(canary_version):
            self.assertNotIn(text, mutated_scope)
        self.assertEqual(mutated.claim_scope, candidate.claim_scope)

    # --- 2. untrusted techniques cannot become executable ---------------

    def test_draft_technique_cannot_become_ready(self) -> None:
        versions = self.playbooks.list_playbooks()
        self.assertTrue(versions)
        self.assertEqual(
            {str(item["status"]) for item in versions},
            {"DRAFT"},
            "fresh system must hold seed playbooks in DRAFT",
        )

        candidates = self._candidates()
        self.assertTrue(candidates)
        self.assertTrue(any(item.class_id == FIXTURE_CLASS for item in candidates))
        for candidate in candidates:
            self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
            self.assertIsNone(candidate.claim_scope)
            self.assertNotEqual(candidate.evidence_basis, "synthetic_fixture")
            self.assertNotEqual(candidate.evidence_basis, "precise_scope_builder")

    # --- 3. the documented gap ------------------------------------------

    def test_approved_playbook_with_unreviewed_sources_is_documented_behavior(
        self,
    ) -> None:
        before = {
            str(snapshot["snapshot_id"]): str(snapshot["review_state"])
            for snapshot in self.playbooks.list_source_snapshots()
        }
        approved = self._approve(FIXTURE_PLAYBOOK)
        after = {
            str(snapshot["snapshot_id"]): str(snapshot["review_state"])
            for snapshot in self.playbooks.list_source_snapshots()
        }
        self.assertEqual(after, before, "approval changed a source review state")
        self.assertEqual(set(after.values()), {"UNREVIEWED"})
        self.assertEqual(
            {str(source["source_review_state"]) for source in approved["sources"]},
            {"UNREVIEWED"},
        )

        cards = [
            card for card in self._cards()
            if card.playbook_id == FIXTURE_PLAYBOOK
        ]
        self.assertTrue(cards)
        for card in cards:
            self.assertEqual(card.status, "APPROVED")
            self.assertIs(card.integrity_ok, True)
            self.assertEqual(card.source_review, "UNREVIEWED")

        [candidate] = [
            item for item in self._candidates() if item.class_id == FIXTURE_CLASS
        ]
        # DOCUMENTED, INTENTIONAL BOUNDARY: approval plus integrity authorizes a
        # candidate; source review is provenance transparency only. If source
        # review ever becomes an execution gate, this test must change together
        # with `_trusted` in technique_hypotheses.py. This is not accidental.
        self.assertEqual(candidate.source_review, "UNREVIEWED")
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(candidate.evidence_basis, "synthetic_fixture")
        self.assertIsNotNone(candidate.claim_scope)

    # --- 4. NEEDS_CONTEXT is never planned -------------------------------

    def test_needs_context_never_planned(self) -> None:
        self._approve(FIXTURE_PLAYBOOK)
        self._generate(SEARCH_FEATURE)

        technique = self._technique_hypotheses(SEARCH_FEATURE)
        self.assertTrue(technique)
        needs_context = [
            item for item in technique if item["lifecycle"] == "NEEDS_CONTEXT"
        ]
        ready = [
            item for item in technique if item["lifecycle"] == "READY_FOR_TESTING"
        ]
        self.assertTrue(needs_context)
        self.assertTrue(ready, "expected at least one trusted technique candidate")

        # Planning works in this engagement, so the absence below is not
        # vacuous. The READY technique is planned; NEEDS_CONTEXT is not.
        ready_plan = self.system["hypothesis"].create_test_plan(
            self.engagement_id, str(ready[0]["hypothesis_id"])
        )
        planned = {
            str(plan["hypothesis_id"])
            for plan in self.store.list_test_plans(self.engagement_id)
        }
        self.assertEqual(planned, {str(ready[0]["hypothesis_id"])})
        self.assertEqual(ready_plan["hypothesis_id"], ready[0]["hypothesis_id"])
        needs_context_ids = {
            str(item["hypothesis_id"]) for item in needs_context
        }
        self.assertEqual(planned & needs_context_ids, set())

        for hypothesis in needs_context:
            with self.assertRaises(ValueError):
                self.system["hypothesis"].create_test_plan(
                    self.engagement_id, str(hypothesis["hypothesis_id"])
                )
        self.assertEqual(
            {
                str(plan["hypothesis_id"])
                for plan in self.store.list_test_plans(self.engagement_id)
            },
            planned,
        )

    # --- 5. no execution authority --------------------------------------

    def test_candidates_carry_no_execution_authority(self) -> None:
        self._approve(FIXTURE_PLAYBOOK)
        payload = [
            item for item in self._candidates() if item.class_id == FIXTURE_CLASS
        ][0].as_candidate()
        self.assertEqual(set(payload), CANDIDATE_KEYS)
        self.assertEqual(set(payload) & AUTHORITY_KEYS, set())
        for key in payload:
            lowered = key.casefold()
            self.assertNotIn("authoriz", lowered)
            self.assertNotIn("execute", lowered)
        self.assertEqual(json.loads(json.dumps(payload)), payload)

        self._generate(SEARCH_FEATURE)
        persisted = self._technique_hypotheses(SEARCH_FEATURE)
        self.assertTrue(persisted)
        for hypothesis in persisted:
            self.assertEqual(hypothesis["mode"], "PATTERN")

        events = self.store.list_system_events(
            self.engagement_id,
            event_type="TECHNIQUE_CANDIDATES_GENERATED",
        )
        self.assertEqual(len(events), 1)
        event_payload = json.loads(str(events[0]["payload_json"]))
        self.assertEqual(
            set(event_payload),
            {"count", "class_ids", "advisory_only", "execution_authorized"},
        )
        self.assertIs(event_payload["advisory_only"], True)
        self.assertIs(event_payload["execution_authorized"], False)
        self.assertEqual(event_payload["count"], len(persisted))

    # --- supplemental: trust beats rank within a class -------------------

    def test_untrusted_does_not_suppress_trusted_within_class(self) -> None:
        self.assertIn(FIXTURE_CLASS, FIXTURE_SUBCLASSES)
        untrusted = StubMatch(
            technique_id="TECH-rank-1-draft",
            class_id=FIXTURE_CLASS,
            playbook_id="PB-DRAFT",
        )
        trusted = StubMatch(
            technique_id="TECH-rank-2-approved",
            class_id=FIXTURE_CLASS,
            playbook_id="PB-APPROVED",
            status="APPROVED",
        )
        observed = SimpleNamespace(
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
        result = technique_candidates(
            feature_name="Profile API",
            observed=observed,
            discovery=SimpleNamespace(candidates=(untrusted, trusted)),
            class_readiness=StubReadiness({FIXTURE_CLASS}),
            max_candidates=8,
        )
        self.assertEqual(len(result), 1)
        selected = result[0]
        self.assertEqual(selected.class_id, FIXTURE_CLASS)
        self.assertEqual(selected.technique_ids, ("TECH-rank-2-approved",))
        self.assertEqual(selected.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(selected.evidence_basis, "synthetic_fixture")
        self.assertIsNotNone(selected.claim_scope)
        self.assertTrue(validate_claim_scope(selected.claim_scope)["precise"])


if __name__ == "__main__":
    unittest.main()
