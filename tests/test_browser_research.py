"""Passive browser research modeling and integration with Evidence/hypotheses."""
from __future__ import annotations

import json
import tempfile
import types
import unittest
from pathlib import Path

from research_core.adapters import AdapterResult
from research_core.browser_research import (
    analyze_browser_observation,
    record_browser_research,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.live_recon import LiveReconEngine
from research_core.store import Store

ORIGIN = "https://app.example.test"


def _payload() -> dict[str, object]:
    return {
        "url": ORIGIN + "/app",
        "title": "Portal",
        "text": "Portal text",
        "pages": [
            {
                "url": ORIGIN + "/app",
                "title": "Portal",
                "text": "Portal text",
                "links": [
                    ORIGIN + "/dashboard?token=LINK_SECRET",
                    "https://other.example/away",
                    ORIGIN + "/static/style.css",
                ],
                "forms": [
                    {
                        "action": ORIGIN + "/api/profile",
                        "method": "POST",
                        "inputs": [
                            {
                                "name": "email",
                                "type": "email",
                                "value": "user@example.test",
                                "required": True,
                            },
                            {
                                "name": "csrf_token",
                                "type": "hidden",
                                "value": "CSRF_SECRET",
                            },
                            {
                                "name": "password",
                                "type": "password",
                                "value": "PASSWORD_SECRET",
                            },
                        ],
                    },
                    {
                        "action": "https://evil.example/collect",
                        "method": "POST",
                        "inputs": [{"name": "page", "type": "hidden"}],
                    },
                    {
                        "action": "/login",
                        "method": "GET",
                        "inputs": [{"name": "username", "type": "text"}],
                    },
                ],
                "inputs": [
                    {"name": "search", "type": "search"},
                    {"name": "consent", "type": "checkbox", "required": True},
                ],
            },
            {
                "url": ORIGIN + "/dashboard",
                "title": "Dashboard",
                "links": [ORIGIN + "/app", ORIGIN + "/settings"],
                "forms": [],
                "inputs": [],
            },
        ],
        "traffic": [
            {
                "method": "GET",
                "url": ORIGIN + "/api/items/42?token=QUERY_SECRET",
                "status": 200,
            },
            {"method": "POST", "url": ORIGIN + "/api/items", "status": 201},
            {"method": "GET", "url": "https://other.example/tracker", "status": 200},
        ],
    }


class BrowserModelTests(unittest.TestCase):
    def test_model_builds_forms_inputs_routes_api_calls_and_workflows(self) -> None:
        model = analyze_browser_observation(_payload(), origin=ORIGIN)
        self.assertEqual(model["origin"], ORIGIN)
        self.assertEqual(model["summary"]["pages"], 2)
        self.assertEqual(model["summary"]["forms"], 3)
        self.assertEqual(model["summary"]["state_changing_forms"], 2)
        self.assertGreaterEqual(model["summary"]["input_surfaces"], 5)
        self.assertGreaterEqual(model["summary"]["dynamic_routes"], 4)
        self.assertEqual(model["summary"]["api_calls"], 2)
        self.assertEqual(model["summary"]["observed_state_changing_requests"], 1)
        self.assertTrue(model["workflows"][0]["multi_step"])
        self.assertEqual(
            len(model["workflows"][0]["traffic_steps"]), 2
        )
        self.assertEqual(
            model["workflows"][0]["traffic_steps"][1]["state_changing_method"],
            True,
        )
        forms = model["forms"]
        profile = next(form for form in forms if form["action_path"] == "/api/profile")
        self.assertTrue(profile["state_changing_method"])
        self.assertIn("password_form", profile["risk_indicators"])
        self.assertNotIn("no_csrf_token_candidate", profile["risk_indicators"])
        cross = next(form for form in forms if form["off_origin_action"])
        self.assertEqual(cross["action_path"], "")
        self.assertIn("cross_origin_action", cross["risk_indicators"])
        routes = {item["path"]: item["sources"] for item in model["dynamic_routes"]}
        self.assertIn("/dashboard", routes)
        self.assertNotIn("/static/style.css", routes)
        self.assertFalse(any("other.example" in path for path in routes))
        blobs = json.dumps(model)
        for secret in (
            "LINK_SECRET",
            "CSRF_SECRET",
            "PASSWORD_SECRET",
            "QUERY_SECRET",
            "user@example.test",
            "evil.example",
        ):
            self.assertNotIn(secret, blobs)
        templates = [item["template"] for item in model["api_calls"]]
        self.assertIn("/api/items/{id}?token={value}", templates)
        self.assertIn("/api/items", templates)
        self.assertFalse(any("token=QUERY_SECRET" in item for item in templates))

    def test_model_digest_is_reproducible_and_sensitive_to_changes(self) -> None:
        first = analyze_browser_observation(_payload(), origin=ORIGIN)
        second = analyze_browser_observation(_payload(), origin=ORIGIN)
        self.assertEqual(first["model_sha256"], second["model_sha256"])
        changed = _payload()
        forms = changed["pages"][0]["forms"]  # type: ignore[index]
        forms[0]["method"] = "PUT"  # type: ignore[index]
        third = analyze_browser_observation(changed, origin=ORIGIN)
        self.assertNotEqual(first["model_sha256"], third["model_sha256"])

    def test_record_browser_research_persists_evidence_and_leads(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "browser-model",
            [ScopeRule.from_origin(ORIGIN, source_reference="local test")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        system = build_mock_system(store, root)
        model = analyze_browser_observation(_payload(), origin=ORIGIN)
        browser_evidence, _sha = system["evidence"].save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_BROWSER",
            raw_bytes=json.dumps(_payload()).encode(),
            metadata={"origin": ORIGIN},
        )
        recorded = record_browser_research(
            store,
            system["evidence"],
            engagement_id,
            model,
            browser_evidence_id=browser_evidence,
        )
        self.assertTrue(recorded["model_evidence_id"])
        self.assertGreaterEqual(recorded["leads_created"], 4)
        categories = {
            str(item["category"]) for item in store.list_leads(engagement_id)
        }
        self.assertTrue(
            {
                "BROWSER_FORM_SURFACE",
                "BROWSER_DYNAMIC_ROUTE",
                "BROWSER_API_DISCOVERY",
                "BROWSER_WORKFLOW",
            }
            <= categories
        )
        raw = system["evidence"].read_verified(
            str(recorded["model_evidence_id"]),
            accessor="test",
            purpose="browser model evidence",
        )
        self.assertNotIn(b"PASSWORD_SECRET", raw)
        self.assertNotIn(b"QUERY_SECRET", raw)
        self.assertIn(b"browser-research-model", raw)
        self.assertTrue(
            any(
                event["event_type"] == "FEATURE_HYPOTHESES_GENERATED"
                for event in store.list_system_events(engagement_id)
            )
            is False
        )


class BrowserResearchLiveReconIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "browser-recon",
            [ScopeRule.from_origin(ORIGIN, source_reference="local test")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.recon = LiveReconEngine(
            self.store,
            self.system["evidence"],
            types.SimpleNamespace(execute=lambda intent: None),
        )

    def test_browser_observation_creates_model_evidence_leads_traffic_and_hypotheses(self) -> None:
        browser_data = _payload()
        fake_browser = types.SimpleNamespace(
            execute=lambda context, *, operation, payload=None: AdapterResult(
                adapter_id="fake-browser",
                status="BROWSER_CAPTURED",
                data={
                    "url": ORIGIN + "/app",
                    "title": "Portal",
                    "snapshot": "portal snapshot",
                    "text": "Portal text",
                    "pages": browser_data["pages"],
                    "traffic": [
                        {
                            "method": "GET",
                            "url": ORIGIN + "/api/items/42?token=QUERY_SECRET",
                            "status": 200,
                            "request_headers": "Authorization: Bearer BROWSER_TOKEN",
                            "response_headers": "Content-Type: application/json",
                            "response_body": '{"id":42,"name":"item"}',
                        },
                        {
                            "method": "POST",
                            "url": ORIGIN + "/api/items",
                            "status": 201,
                            "request_headers": "",
                            "response_headers": "Content-Type: application/json",
                            "response_body": '{"id":43}',
                        },
                    ],
                },
                external_effect=True,
            )
        )
        evidence_id = self.recon._browser_observe(
            self.engagement_id,
            run_id="run-browser",
            url=ORIGIN + "/app",
            adapter=fake_browser,
            traffic_limit=5,
            crawl_pages=2,
        )
        self.assertIsNotNone(evidence_id)
        assert evidence_id is not None
        raw = self.system["evidence"].read_verified(
            str(evidence_id), accessor="test", purpose="browser observation"
        )
        payload = json.loads(raw)
        model = payload["browser_research"]
        self.assertEqual(model["summary"]["forms"], 3)
        self.assertEqual(model["summary"]["api_calls"], 2)
        self.assertTrue(model["model_sha256"])
        for secret in (
            "QUERY_SECRET",
            "BROWSER_TOKEN",
            "PASSWORD_SECRET",
            "CSRF_SECRET",
        ):
            self.assertNotIn(secret, json.dumps(model))
        model_evidence = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if item["evidence_type"] == "BROWSER_RESEARCH_MODEL"
        ]
        self.assertEqual(len(model_evidence), 1)
        templates = [
            item
            for item in self.store.list_endpoint_templates(self.engagement_id)
            if item["method"] == "POST" and item["template"] == "/api/items"
        ]
        self.assertTrue(templates)
        app_evidence, _ = self.system["evidence"].save(
            engagement_id=self.engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps({"source": "test-root"}).encode(),
            metadata={"origin": ORIGIN},
        )
        asset = self.store.add_asset(
            self.engagement_id,
            origin=ORIGIN,
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="browser research test",
        )
        application = self.store.add_application(
            self.engagement_id,
            asset_id=str(asset["asset_id"]),
            name="Portal",
            technology="React",
            evidence_id=app_evidence,
        )
        feature = self.store.add_feature(
            self.engagement_id,
            application_id=str(application["application_id"]),
            name="Client-rendered observation",
            description="Browser research test feature",
            evidence_id=str(evidence_id),
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        browser_hypotheses = [
            item
            for item in generated
            if "browser-research" in str(
                json.loads(str(item.get("claim_scope_json") or "{}")).get("source")
                or ""
            )
        ]
        self.assertGreaterEqual(len(browser_hypotheses), 2)
        for hypothesis in browser_hypotheses:
            self.assertEqual(hypothesis["lifecycle"], "NEEDS_CONTEXT")
            scope = json.loads(str(hypothesis["claim_scope_json"]))
            self.assertIn("browser-research", str(scope["source"]))
        form_lead = next(
            lead
            for lead in self.store.list_leads(self.engagement_id)
            if lead["category"] == "BROWSER_FORM_SURFACE"
        )
        self.assertEqual(form_lead["lead_lifecycle"], "HYPOTHESIS")
        self.assertTrue(self.store.list_lead_hypotheses(str(form_lead["lead_id"])))
        self.assertTrue(
            any(
                event["event_type"] == "BROWSER_TRAFFIC_CAPTURED"
                for event in self.store.list_events(self.engagement_id)
            )
        )


if __name__ == "__main__":
    unittest.main()
