"""Bounded automatic research re-entry on newly discovered surfaces/Evidence."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.campaign_loop import CampaignLoopService
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.research_reentry import ResearchReentryService
from research_core.store import Store

ORIGIN = "https://app.example.test"


class _FakePlanner:
    def _handoff_context(self, engagement_id: str) -> dict[str, object]:
        return {"status": "ACTIVE", "handoff_id": "handoff-1"}


class _FakeCampaign:
    def __init__(self, store: Store, evidence_store: object):
        self.store = store
        self.evidence_store = evidence_store
        self.planner = _FakePlanner()
        self.calls = 0

    def list_campaigns(self, engagement_id: str) -> list[dict[str, object]]:
        return []

    def run_round(
        self,
        engagement_id: str,
        *,
        execute_read_only_plan=None,
        max_actions: int = 5,
        round_number: int = 1,
    ) -> dict[str, object]:
        self.calls += 1
        if self.calls == 1:
            evidence_id, _sha = self.evidence_store.save(
                engagement_id=engagement_id,
                evidence_type="LIVE_RECON_OBSERVATION",
                raw_bytes=json.dumps(
                    {
                        "endpoints": [
                            {
                                "path_template": "/api/discovered",
                                "methods": ["GET"],
                                "function_class": "UNKNOWN",
                            }
                        ],
                        "security_assumptions": ["public route"],
                    },
                    sort_keys=True,
                ).encode("utf-8"),
                metadata={"origin": ORIGIN},
            )
            application = self.store.list_applications(engagement_id)[0]
            self.store.add_feature(
                engagement_id,
                application_id=str(application["application_id"]),
                name="Newly discovered surface",
                description="Surface discovered during a campaign round.",
                evidence_id=evidence_id,
            )
        return {
            "campaign_id": f"campaign-{self.calls}",
            "status": "COMPLETED",
            "resumed": False,
            "summary": {
                "planned": 0,
                "executed": 0,
                "applied": 0,
                "stop_reason": "NO_EXECUTABLE_WORK",
            },
            "decisions": [],
        }


class ResearchReentryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "reentry",
            [ScopeRule.from_origin(ORIGIN, source_reference="local test")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.root_evidence, _sha = self.system["evidence"].save(
            engagement_id=self.engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=b'{"source":"root"}',
            metadata={"origin": ORIGIN},
        )
        self.asset = self.store.add_asset(
            self.engagement_id,
            origin=ORIGIN,
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="reentry test",
        )
        self.application = self.store.add_application(
            self.engagement_id,
            asset_id=str(self.asset["asset_id"]),
            name="Portal",
            technology="",
            evidence_id=self.root_evidence,
        )

    def _add_new_feature(self) -> str:
        evidence_id, _sha = self.system["evidence"].save(
            engagement_id=self.engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(
                {
                    "endpoints": [
                        {
                            "path_template": "/api/new-object/1",
                            "methods": ["GET"],
                            "function_class": "UNKNOWN",
                        }
                    ],
                    "security_assumptions": ["requires authenticated account"],
                },
                sort_keys=True,
            ).encode("utf-8"),
            metadata={"origin": ORIGIN},
        )
        feature = self.store.add_feature(
            self.engagement_id,
            application_id=str(self.application["application_id"]),
            name="GET /api/new-object/1",
            description="New surface discovered after the baseline.",
            evidence_id=evidence_id,
        )
        self.store.create_lead(
            self.engagement_id,
            title="Feature discovered: GET /api/new-object/1",
            fact="New observed surface discovered during a campaign round.",
            category="FEATURE_DISCOVERY",
            confidence="HIGH",
            evidence_ids=[evidence_id],
            future_use="Investigate the newly discovered surface.",
        )
        return str(feature["feature_id"])

    def _service(self) -> ResearchReentryService:
        service = self.system.get("research_reentry")
        if service is not None:
            return service  # type: ignore[return-value]
        return ResearchReentryService(
            self.store,
            self.system["evidence"],
            self.system["hunting"],
            self.system["hypothesis"],
        )

    def test_factory_wires_reentry_into_campaign_loop(self) -> None:
        service = self.system.get("research_reentry")
        self.assertIsInstance(service, ResearchReentryService)
        self.assertIs(
            self.system["campaign_loop"].reentry,
            service,
        )

    def test_new_feature_evidence_and_lead_trigger_bounded_investigation(self) -> None:
        service = self._service()
        before = service.snapshot(self.engagement_id)
        feature_id = self._add_new_feature()
        detected = service.detect(self.engagement_id, before)
        self.assertTrue(detected["requires_reentry"])
        self.assertEqual(detected["new_feature_ids"], [feature_id])
        self.assertEqual(detected["uninvestigated_feature_ids"], [feature_id])
        self.assertEqual(len(detected["new_lead_ids"]), 1)
        self.assertEqual(detected["new_evidence_count"], 1)
        result = service.apply(
            self.engagement_id, before, reason="new surface during campaign"
        )
        self.assertTrue(result["applied"])
        self.assertEqual(result["investigations_created"], 1)
        self.assertGreaterEqual(result["hypotheses_created"], 1)
        investigations = self.store.list_feature_investigations(
            self.engagement_id
        )
        self.assertEqual(len(investigations), 1)
        self.assertEqual(investigations[0]["feature_id"], feature_id)
        hypotheses = self.store.list_hypotheses(self.engagement_id)
        self.assertTrue(hypotheses)
        self.assertTrue(
            any(
                event.get("event_type") == "RESEARCH_REENTRY_APPLIED"
                for event in self.store.list_system_events(self.engagement_id)
            )
        )
        # Re-applying against the original baseline must not duplicate an
        # investigation for a Feature that now already has one.
        second = service.apply(self.engagement_id, before)
        self.assertEqual(second["investigations_created"], 0)
        self.assertEqual(
            len(self.store.list_feature_investigations(self.engagement_id)), 1
        )
        # A fresh snapshot has nothing new.
        current = service.snapshot(self.engagement_id)
        self.assertFalse(service.detect(self.engagement_id, current)["requires_reentry"])
        self.assertFalse(service.apply(self.engagement_id, current)["applied"])

    def test_apply_respects_feature_bound_and_invalid_bounds(self) -> None:
        service = self._service()
        before = service.snapshot(self.engagement_id)
        self._add_new_feature()
        with self.assertRaises(ValueError):
            service.apply(self.engagement_id, before, max_features=0)
        with self.assertRaises(ValueError):
            service.apply(self.engagement_id, before, max_features=26)
        result = service.apply(self.engagement_id, before, max_features=1)
        self.assertEqual(result["investigations_created"], 1)

    def test_campaign_loop_reenters_after_round_discovers_new_feature(self) -> None:
        fake = _FakeCampaign(self.store, self.system["evidence"])
        loop = CampaignLoopService(
            self.store,
            fake,
            reentry=self._service(),
        )
        result = loop.run(
            self.engagement_id,
            max_rounds=3,
            max_actions=2,
            total_action_budget=4,
        )
        self.assertEqual(fake.calls, 2)
        self.assertEqual(result["rounds_run"], 2)
        self.assertEqual(result["stop_reason"], "NO_PROGRESS")
        first_round = result["rounds"][0]
        self.assertIn("reentry", first_round)
        self.assertEqual(
            first_round["reentry"]["investigations_created"], 1
        )
        self.assertGreaterEqual(
            first_round["reentry"]["hypotheses_created"], 1
        )
        self.assertEqual(
            len(self.store.list_feature_investigations(self.engagement_id)), 1
        )
        self.assertFalse(
            bool(first_round["reentry"].get("execution_authorized", False))
        )


if __name__ == "__main__":
    unittest.main()
