"""Factory wiring tests for the structured reasoning service.

``StructuredReasoningService`` validates model output against the reasoning
contract, which requires a JSON object. The general ``ModelGateway`` is backed by
``LocalDeterministicProvider``, which returns prose for the services that want a
readable audit string. Wiring the reasoning service to that gateway made every
production call raise ``ReasoningContractViolation`` immediately, so the factory
now gives the reasoning service its own gateway backed by
``LocalStructuredProvider``.

These tests pin that split: the reasoning gateway always emits contract-valid
output, the general gateway keeps its prose provider, and no external provider is
enabled.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.providers import LocalDeterministicProvider, ModelRequest
from research_core.reasoning_contract import (
    ReasoningContractViolation,
    validate_reasoning_output,
)
from research_core.store import Store
from research_core.structured_provider import LocalStructuredProvider

LOCAL_PROVIDER_TYPES = (LocalDeterministicProvider, LocalStructuredProvider)


class ReasoningWiringTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "reasoning-wiring",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="reasoning wiring"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.engagement_id = self.engagement.engagement_id
        self.system = build_mock_system(self.store, self.root)
        self.evidence_id, _ = self.system["evidence"].save(
            engagement_id=self.engagement_id,
            evidence_type="SYNTHETIC",
            raw_bytes=b"grounding for the reasoning wiring test",
            metadata={"fixture": "reasoning-wiring"},
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_factory_reasoning_service_returns_valid_contract(self) -> None:
        service = self.system["structured_reasoning"]
        output = service.reason(
            self.engagement_id,
            task_type="hypothesis_generation",
            prompt="Generate a testable hypothesis from the supplied Evidence.",
            available_evidence_ids=[self.evidence_id],
            context={"available_evidence_ids": self.evidence_id},
        )

        self.assertTrue(output.claims)
        self.assertFalse(output.as_dict()["authority_granted"])
        accepted = [
            item
            for item in self.store.list_events(self.engagement_id)
            if item["event_type"] == "REASONING_CONTRACT_ACCEPTED"
        ]
        self.assertEqual(len(accepted), 1)
        import json

        details = json.loads(str(accepted[0]["details_json"]))
        self.assertEqual(details["provider"], "local-structured")
        self.assertFalse(details["reasoning_performed"])
        self.assertTrue(details["local_deterministic_fixture"])
        self.assertFalse(details["authority_granted"])

    def test_factory_reasoning_service_rejects_foreign_evidence(self) -> None:
        other = self.store.create_engagement(
            "reasoning-wiring-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="reasoning wiring"
                )
            ],
        )
        foreign_id, _ = self.system["evidence"].save(
            engagement_id=other.engagement_id,
            evidence_type="SYNTHETIC",
            raw_bytes=b"foreign grounding",
            metadata={"fixture": "foreign"},
        )

        with self.assertRaisesRegex(
            ReasoningContractViolation, "belongs to another Engagement"
        ):
            self.system["structured_reasoning"].reason(
                self.engagement_id,
                task_type="hunting",
                prompt="Reason over the supplied context.",
                available_evidence_ids=[foreign_id],
            )

    def test_prose_provider_would_fail_the_contract(self) -> None:
        response = LocalDeterministicProvider().complete(
            ModelRequest(
                engagement_id=self.engagement_id,
                task_type="hypothesis_generation",
                prompt="Generate a testable hypothesis.",
            )
        )

        # The defect this wiring fixes: the prose provider's output is not JSON,
        # so contract validation rejects it before any claim is trusted.
        with self.assertRaisesRegex(
            ReasoningContractViolation, "not valid JSON"
        ):
            validate_reasoning_output(
                response.content,
                task_type="hypothesis_generation",
                available_evidence_ids=[self.evidence_id],
            )

    def test_other_gateway_consumers_unchanged(self) -> None:
        general_gateway = self.system["model_gateway"]
        self.assertEqual(
            [type(provider) for provider in general_gateway.providers],
            [LocalDeterministicProvider],
        )

        # The reviewer consumes the general gateway as prose; it is not
        # contract-validated, so the readable deterministic string must remain.
        review = self.system["review_agent"].review(
            engagement_id=self.engagement_id,
            review_kind="WIRING_REGRESSION",
            prompt="Challenge the claim using the supplied Evidence summary.",
            context={"finding_summary": "Fixture claim"},
            task_type="critic",
        )
        self.assertEqual(review["provider"], "local-deterministic")
        self.assertIn("Deterministic local analysis", review["content"])

        # Provider readiness reports on the same general gateway and must keep
        # seeing the prose provider rather than the structured one.
        response = self.system["provider_readiness"].invoke(
            self.engagement_id,
            task_type="critic",
            prompt="Challenge the claim using the supplied Evidence summary.",
            context={"finding_summary": "Fixture claim"},
        )
        self.assertEqual(response.provider, "local-deterministic")
        status = self.system["provider_readiness"].status()
        self.assertEqual(status["enabled_provider"], "local-deterministic")

    def test_no_external_provider_is_enabled(self) -> None:
        status = self.system["provider_readiness"].status()
        self.assertIs(status["external_providers_enabled"], False)
        self.assertIs(status["execution_authority"], False)

        for service_name in ("structured_reasoning", "model_gateway"):
            with self.subTest(service=service_name):
                service = self.system[service_name]
                gateway = service.gateway if hasattr(service, "gateway") else service
                self.assertTrue(gateway.providers)
                for provider in gateway.providers:
                    self.assertIsInstance(provider, LOCAL_PROVIDER_TYPES)
                    self.assertTrue(provider.name.startswith("local-"))


if __name__ == "__main__":
    unittest.main()
