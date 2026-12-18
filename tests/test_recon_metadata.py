"""Recon metadata: HTML inputs, robots policy, web manifest and observed OpenAPI."""
from __future__ import annotations

import json
import tempfile
import types
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.live_recon import LiveReconEngine
from research_core.recon_metadata import (
    analyze_recon_metadata,
    record_recon_metadata,
)
from research_core.store import Store

ORIGIN = "https://app.example.test"


class ReconMetadataUnitTests(unittest.TestCase):
    def test_html_metadata_records_forms_inputs_and_paths_without_values(self) -> None:
        html = """
        <!doctype html><html><head>
        <meta name="generator" content="AcmeCMS 2">
        <link rel="manifest" href="/manifest.json">
        <script src="/static/app.js"></script>
        </head><body>
        <a href="/dashboard?token=LINK_SECRET">Dash</a>
        <a href="https://other.example/x">Offsite</a>
        <form action="/api/profile" method="post">
          <input name="email" type="email" value="USER_SECRET" required>
          <input name="password" type="password" value="PASSWORD_SECRET">
          <input name="csrf_token" type="hidden" value="CSRF_SECRET">
        </form>
        <form action="/login" method="get">
          <input name="username" value="USER_SECRET">
        </form>
        <form action="https://evil.example/collect" method="post">
          <input name="payload" type="hidden" value="PAYLOAD_SECRET">
        </form>
        </body></html>
        """
        metadata = analyze_recon_metadata(
            {"body": html, "headers": {"content-type": "text/html"}},
            url=ORIGIN + "/app",
            origin=ORIGIN,
        )
        self.assertEqual(metadata["kind"], "html")
        self.assertEqual(metadata["summary"]["form_count"], 3)
        self.assertEqual(metadata["summary"]["state_changing_form_count"], 2)
        self.assertTrue(metadata["summary"]["has_password_form"])
        self.assertTrue(metadata["summary"]["has_cross_origin_form"])
        profile = next(form for form in metadata["forms"] if form["action_path"] == "/api/profile")
        self.assertIn("state_changing_form", profile["risk_indicators"])
        self.assertIn("password_form", profile["risk_indicators"])
        self.assertNotIn("no_csrf_token_candidate", profile["risk_indicators"])
        login = next(form for form in metadata["forms"] if form["action_path"] == "/login")
        self.assertEqual(login["method"], "GET")
        cross = next(form for form in metadata["forms"] if form["off_origin_action"])
        self.assertEqual(cross["action_path"], "")
        self.assertIn("cross_origin_action", cross["risk_indicators"])
        self.assertEqual(
            {item["name"] for item in metadata["inputs"]},
            {"email", "password", "csrf_token", "username", "payload"},
        )
        self.assertIn("/dashboard", metadata["links"])
        self.assertNotIn("https://other.example/x", metadata["links"])
        self.assertEqual(metadata["manifest_path"], "/manifest.json")
        self.assertEqual(metadata["generator"], "AcmeCMS 2")
        blob = json.dumps(metadata)
        for secret in (
            "USER_SECRET",
            "PASSWORD_SECRET",
            "CSRF_SECRET",
            "PAYLOAD_SECRET",
            "LINK_SECRET",
            "evil.example",
        ):
            self.assertNotIn(secret, blob)

    def test_robots_metadata_extracts_policy_and_sensitive_disallows(self) -> None:
        robots = """
        User-agent: *
        Disallow: /admin/
        Disallow: /private/config
        Allow: /admin/public
        Crawl-delay: 5
        Sitemap: https://app.example.test/sitemap.xml
        """
        metadata = analyze_recon_metadata(
            {"body": robots, "headers": {"content-type": "text/plain"}},
            url=ORIGIN + "/robots.txt",
            origin=ORIGIN,
        )
        self.assertEqual(metadata["kind"], "robots")
        self.assertEqual(metadata["disallow"], ["/admin/", "/private/config"])
        self.assertEqual(metadata["allow"], ["/admin/public"])
        self.assertEqual(metadata["crawl_delay"], "5")
        self.assertEqual(metadata["sitemaps"], ["https://app.example.test/sitemap.xml"])
        self.assertEqual(
            metadata["sensitive_disallow"], ["/admin/", "/private/config"]
        )
        self.assertEqual(metadata["summary"]["sensitive_disallow_count"], 2)

    def test_manifest_metadata_records_same_origin_routes_only(self) -> None:
        manifest = {
            "name": "Acme App",
            "display": "standalone",
            "start_url": "/app/?source=pwa",
            "scope": "/app/",
            "icons": [{"src": "/icon.png"}],
            "shortcuts": [
                {"name": "New order", "url": "/app/new"},
                {"name": "External", "url": "https://evil.example/x"},
            ],
        }
        metadata = analyze_recon_metadata(
            {"body": json.dumps(manifest), "headers": {"content-type": "application/manifest+json"}},
            url=ORIGIN + "/manifest.json",
            origin=ORIGIN,
        )
        self.assertEqual(metadata["kind"], "manifest")
        self.assertEqual(metadata["start_url_path"], "/app/")
        self.assertEqual(metadata["scope_path"], "/app/")
        self.assertEqual(metadata["shortcut_urls"], ["/app/new"])
        self.assertIn("/app/", metadata["routes"])
        self.assertIn("/app/new", metadata["routes"])
        self.assertNotIn("evil.example", json.dumps(metadata))

    def test_observed_openapi_document_is_summarized_without_credentials(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Live API", "version": "1"},
            "servers": [{"url": "https://user:secret@api.example.test/v1"}],
            "paths": {
                "/admin/users": {
                    "post": {
                        "security": [],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        metadata = analyze_recon_metadata(
            {"body": json.dumps(spec), "headers": {"content-type": "application/json"}},
            url=ORIGIN + "/openapi.json",
            origin=ORIGIN,
        )
        self.assertEqual(metadata["kind"], "openapi_document")
        self.assertEqual(metadata["operation_count"], 1)
        self.assertEqual(metadata["summary"]["public_operations"], 1)
        self.assertIn("POST /v1/admin/users", metadata["operations"][0]["operation_key"])
        self.assertNotIn("secret", json.dumps(metadata))


class ReconMetadataIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "recon-meta",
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

    def test_feature_observation_embeds_metadata_and_creates_deduplicated_leads(self) -> None:
        app_evidence, _ = self.system["evidence"].save(
            engagement_id=self.engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=b"{}",
            metadata={"origin": ORIGIN},
        )
        asset = self.store.add_asset(
            self.engagement_id,
            origin=ORIGIN,
            kind="WEB_APP",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="metadata test",
        )
        application = self.store.add_application(
            self.engagement_id,
            asset_id=str(asset["asset_id"]),
            name="App",
            technology="",
            evidence_id=app_evidence,
        )
        html = (
            '<html><body><form action="/login" method="post">'
            '<input name="user" type="text"><input name="password" type="password">'
            "</form></body></html>"
        )
        response = {
            "status": 200,
            "headers": {"content-type": "text/html"},
            "body": html,
            "final_url": ORIGIN + "/login",
        }
        created = self.recon._discover_feature(
            self.engagement_id,
            "run-meta",
            application_id=str(application["application_id"]),
            origin=ORIGIN,
            path="/login",
            label="Login page",
            response=response,
            requests_made=1,
        )
        self.assertTrue(created)
        feature = next(
            item for item in self.store.list_features(self.engagement_id)
            if item["name"] == "Login page"
        )
        payload = json.loads(
            self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="test",
                purpose="metadata feature evidence",
            )
        )
        self.assertEqual(payload["recon_metadata"]["kind"], "html")
        self.assertEqual(payload["recon_metadata"]["summary"]["form_count"], 1)
        self.assertTrue(payload["recon_metadata"]["summary"]["has_password_form"])
        lead_categories = {
            str(item["category"]) for item in self.store.list_leads(self.engagement_id)
        }
        self.assertIn("RECON_INPUT_SURFACE", lead_categories)
        metadata = analyze_recon_metadata(response, url=ORIGIN + "/login", origin=ORIGIN)
        recorded = record_recon_metadata(
            self.store,
            self.engagement_id,
            metadata,
            evidence_id=str(feature["evidence_id"]),
            url=ORIGIN + "/login",
        )
        self.assertEqual(recorded["leads_created"], 0)


if __name__ == "__main__":
    unittest.main()
