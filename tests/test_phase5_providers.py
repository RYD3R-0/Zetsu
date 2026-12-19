"""Phase 5 WP-09 provider and specialist readiness tests."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.provider_readiness import (
    DisabledExternalProvider,
    ProviderDenied,
    ProviderDisabled,
    ProviderSecurityPolicy,
    SpecialistRoster,
)
from research_core.providers import ModelRequest
from research_core.store import Store


class ProviderReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-provider",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 provider"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = self.system["provider_readiness"]

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_context_is_minimized_and_secret_filtered(self) -> None:
        sanitized = ProviderSecurityPolicy.sanitize_context(
            {
                "finding_summary": "Access control issue",
                "evidence_summary": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature",
                "password": "should-not-pass",
                "authorization_header": "Bearer value",
                "unapproved_key": "drop",
            }
        )
        self.assertEqual(set(sanitized), {"finding_summary", "evidence_summary"})
        self.assertEqual(sanitized["finding_summary"], "Access control issue")
        self.assertEqual(sanitized["evidence_summary"], "[REDACTED_SECRET]")
        long_value = ProviderSecurityPolicy.sanitize_context(
            {"finding_summary": "x" * 3_000}
        )["finding_summary"]
        self.assertLessEqual(len(long_value), 2_000 + len("…[truncated]"))

    def test_local_provider_invocation_records_telemetry(self) -> None:
        response = self.service.invoke(
            self.engagement.engagement_id,
            task_type="critic",
            prompt="Challenge the claim using the supplied Evidence summary.",
            context={
                "finding_summary": "Claim summary",
                "password": "not-passed",
            },
        )
        self.assertEqual(response.provider, "local-deterministic")
        telemetry = self.service.telemetry(self.engagement.engagement_id)
        self.assertEqual(telemetry["invocations"], 1)
        self.assertEqual(telemetry["cost_usd"], 0.0)
        status = self.service.status()
        self.assertFalse(status["external_providers_enabled"])
        self.assertFalse(status["execution_authority"])

    def test_external_provider_is_disabled_and_secret_referenced(self) -> None:
        provider = DisabledExternalProvider(
            name="external-model",
            model_id="external-v1",
            secret_reference="secret://providers/external",
        )
        provider.validate()
        with self.assertRaises(ProviderDisabled):
            provider.complete(
                ModelRequest(
                    engagement_id=self.engagement.engagement_id,
                    task_type="critic",
                    prompt="prompt",
                )
            )
        with self.assertRaises(ValueError):
            DisabledExternalProvider(
                name="external-model",
                model_id="external-v1",
                secret_reference="plaintext-key",
            ).validate()

    def test_provider_output_cannot_carry_execution_authority(self) -> None:
        class Response:
            content = '"capability": "cap-123"'

        with self.assertRaises(ProviderDenied):
            ProviderSecurityPolicy.assert_no_authority(Response())
        with self.assertRaises(ProviderDenied):
            ProviderSecurityPolicy.validate_prompt("")

    def test_specialist_roster_is_bounded_and_advisory(self) -> None:
        roster = SpecialistRoster()
        identifiers = {item["specialist_id"] for item in roster.list()}
        self.assertIn("METHODOLOGY_RESEARCH", identifiers)
        self.assertIn("BLIND_SPOT_RESEARCH", identifiers)
        self.assertIn("CRITIC", identifiers)
        self.assertNotIn("UNRESTRICTED_PENTESTER", identifiers)
        for identifier in (
            "METHODOLOGY_RESEARCH",
            "BLIND_SPOT_RESEARCH",
            "CROSS_AGENT_SYNTHESIS",
        ):
            contract = roster.assert_advisory(identifier)
            self.assertTrue(contract.advisory_only)
            self.assertFalse(contract.execution_authority)
        with self.assertRaises(ProviderDenied):
            roster.assert_advisory("UNKNOWN_SPECIALIST")
        orchestrator = roster.get("ORCHESTRATOR")
        self.assertTrue(orchestrator.control_plane)
        self.assertFalse(orchestrator.execution_authority)
        # The local deterministic advisory services do not call a model
        # provider; the dashboard must not offer a model selector for them.
        for identifier in (
            "METHODOLOGY_RESEARCH",
            "BLIND_SPOT_RESEARCH",
            "CROSS_AGENT_SYNTHESIS",
        ):
            self.assertFalse(roster.get(identifier).uses_model_provider)


if __name__ == "__main__":
    unittest.main()
