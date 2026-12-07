"""Capability-gate tests for technique-to-hypothesis conversion.

Discovery reports, per card, which capabilities the runtime does not declare
(``missing_capabilities``). Before this gate existed nothing consumed that field,
so a technique requiring a browser, an out-of-band listener, a controlled
mailbox, MFA, cache probing, or an OAuth client could still be persisted as
``READY_FOR_TESTING`` merely because its class had a synthetic fixture.

These tests assert the frozen correction: a reported capability gap forces
``NEEDS_CONTEXT`` with no claim scope, ahead of both the fixture path and the
surface-scope path. They also assert the gate does not over-block when nothing
is missing, that malformed field shapes fail closed, and that the persisted
candidate keys are unchanged.

The tests use local stubs only: no Store, I/O, network, or clock is involved.
"""
from __future__ import annotations

import unittest
from dataclasses import dataclass
from types import SimpleNamespace

from research_core.technique_hypotheses import (
    TechniqueCandidate,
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
    """Trusted discovery-match shape, with the capability field under test."""

    technique_id: str
    class_id: str
    playbook_id: str
    missing_capabilities: object = ()
    source_review: str = "REVIEWED"
    status: str = "APPROVED"
    integrity_ok: bool = True


class FakeReadiness:
    """Minimal readiness collaborator; every requested class is supported."""

    def status(self, subclass_id: str):
        return {"runtime_supported": True, "readiness": "MOCK_SUPPORTED"}


def discovery(*matches):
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


class CapabilityGateTests(unittest.TestCase):
    def _convert(self, matches, *, endpoint_facts=None):
        return technique_candidates(
            feature_name="Profile API",
            observed=observed_stub(),
            discovery=discovery(*matches),
            class_readiness=FakeReadiness(),
            max_candidates=8,
            endpoint_facts=endpoint_facts,
        )

    def _assert_capability_gap(self, candidate, class_id: str, capability: str):
        self.assertIsInstance(candidate, TechniqueCandidate)
        self.assertEqual(candidate.lifecycle, "NEEDS_CONTEXT")
        self.assertIsNone(candidate.claim_scope)
        self.assertEqual(candidate.confidence, "LOW")
        self.assertEqual(candidate.evidence_basis, "capability_gap")
        self.assertEqual(
            candidate.claim,
            f"{class_id} is applicable to Profile API per the "
            f"{candidate.playbook_ids[0]} technique, but the runtime lacks "
            f"required capabilities: {capability}.",
        )
        self.assertEqual(
            candidate.title,
            f"Technique awaiting capability: {class_id} in Profile API",
        )

    def test_missing_capability_blocks_ready(self) -> None:
        # INJ-01 is fixture-backed (reflected_xss) and trusted. Its authored
        # playbook requires a browser, which the mock runtime does not have, so
        # the fixture must not make it executable.
        match = StubMatch(
            technique_id="TECH-xss",
            class_id="INJ-01",
            playbook_id="PB-XSS",
            missing_capabilities=("browser_context",),
        )
        [candidate] = self._convert([match])
        self._assert_capability_gap(candidate, "INJ-01", "browser_context")
        self.assertIn("browser_context", candidate.claim)

        # The same card is READY only once discovery reports no gap, proving the
        # lifecycle change above is caused by the capability field.
        [ready] = self._convert([StubMatch("TECH-xss", "INJ-01", "PB-XSS")])
        self.assertEqual(ready.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(ready.evidence_basis, "synthetic_fixture")

    def test_no_missing_capability_still_ready(self) -> None:
        match = StubMatch(
            technique_id="TECH-xss",
            class_id="INJ-01",
            playbook_id="PB-XSS",
            missing_capabilities=(),
        )
        [candidate] = self._convert([match])
        self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(candidate.evidence_basis, "synthetic_fixture")
        self.assertIsNotNone(candidate.claim_scope)

    def test_gate_applies_to_surface_scope_path(self) -> None:
        # AZ-01 on REST is a supported surface/class pair, so without the gate
        # this trusted card would build a precise scope and become READY.
        gapped = StubMatch(
            technique_id="TECH-bola",
            class_id="AZ-01",
            playbook_id="PB-BOLA",
            missing_capabilities=("two_account_contexts",),
        )
        [candidate] = self._convert(
            [gapped], endpoint_facts=REST_ENDPOINT_FACTS
        )
        self._assert_capability_gap(candidate, "AZ-01", "two_account_contexts")

        # Control: the identical card with no gap still takes the surface path.
        [ready] = self._convert(
            [StubMatch("TECH-bola", "AZ-01", "PB-BOLA")],
            endpoint_facts=REST_ENDPOINT_FACTS,
        )
        self.assertEqual(ready.lifecycle, "READY_FOR_TESTING")
        self.assertEqual(ready.evidence_basis, "precise_scope_builder")

    def test_malformed_missing_capabilities_fails_closed(self) -> None:
        def convert(value):
            return self._convert(
                [
                    StubMatch(
                        "TECH-xss",
                        "INJ-01",
                        "PB-XSS",
                        missing_capabilities=value,
                    )
                ]
            )

        # ``None`` and a non-sequence name no capability, so nothing is missing
        # and the trusted fixture path still applies.
        for value in (None, 42, object()):
            with self.subTest(value=value):
                [candidate] = convert(value)
                self.assertEqual(candidate.lifecycle, "READY_FOR_TESTING")
                self.assertEqual(candidate.evidence_basis, "synthetic_fixture")

        # A bare string is one capability name. Discovery always emits a tuple,
        # so a scalar is a caller shape mistake; treating it as nothing would
        # silently drop a real gap, so the safe reading is one capability.
        [scalar] = convert("browser_context")
        self._assert_capability_gap(scalar, "INJ-01", "browser_context")

        # Non-string and blank entries are dropped without raising, and a real
        # capability in the same value still blocks readiness.
        [mixed] = convert([None, "", "  ", "browser_context", 7])
        self._assert_capability_gap(mixed, "INJ-01", "browser_context")

        # Blank-only entries name nothing and therefore do not invent a gap.
        [blank] = convert([None, "", "   "])
        self.assertEqual(blank.lifecycle, "READY_FOR_TESTING")

    def test_mapping_candidate_shape_is_supported(self) -> None:
        # ``_field`` supports mapping access as well as attributes; the gate
        # must read the capability set identically for both shapes.
        card = {
            "technique_id": "TECH-xss",
            "class_id": "INJ-01",
            "playbook_id": "PB-XSS",
            "missing_capabilities": ("browser_context",),
            "source_review": "REVIEWED",
            "status": "APPROVED",
            "integrity_ok": True,
        }
        [candidate] = self._convert([card])
        self._assert_capability_gap(candidate, "INJ-01", "browser_context")

    def test_as_candidate_keys_unchanged(self) -> None:
        [candidate] = self._convert(
            [
                StubMatch(
                    "TECH-xss",
                    "INJ-01",
                    "PB-XSS",
                    missing_capabilities=("browser_context",),
                )
            ]
        )
        payload = candidate.as_candidate()
        self.assertEqual(set(payload), CANDIDATE_KEYS)
        self.assertEqual(payload["lifecycle"], "NEEDS_CONTEXT")
        self.assertIsNone(payload["claim_scope"])
        self.assertEqual(payload["evidence_basis"], "capability_gap")
        self.assertEqual(payload["subclass_ids"], ["INJ-01"])
        self.assertEqual(payload["technique_ids"], ["TECH-xss"])
        self.assertEqual(payload["playbook_ids"], ["PB-XSS"])


if __name__ == "__main__":
    unittest.main()
