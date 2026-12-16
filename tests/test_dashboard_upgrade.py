"""Dashboard views added for methodology, risk and printable reports.

The assertions are over the real loopback console and persisted records, not a
template fixture: a finding created in the store appears on the findings page
with its derived risk band, the methodology page reports the phases actually
touched, and a report's Markdown body is rendered with raw HTML escaped.
"""
from __future__ import annotations

import http.client
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.web_ui import WebControlCenter


class DashboardUpgradeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "upgrade", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, root)
        self.finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="AZ-02 in /admin/users",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            impact="A privileged function returned its result to a lower role.",
        )
        self.info_finding = self.store.create_finding(
            self.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="MIS-04 in /",
            vulnerability_class="MISCONFIGURATION",
            impact="Headers are missing.",
        )
        self.report = self.store.create_report(
            self.engagement_id,
            finding_id=str(self.finding["finding_id"]),
            title="AZ-02 report",
            body_markdown=(
                "# Summary\n\nA **bold** claim with `code` and "
                "<script>alert(1)</script>.\n\n- one\n- two"
            ),
        )
        token = self.system["identity_authority"].issue(
            principal_id="researcher-1", role="APPROVER", engagement_id=None
        )
        session = self.system["researcher_sessions"].start(
            self.engagement_id, token=token
        )
        self.center = WebControlCenter(self.system, self.store)
        self.server = self.center.create_server(port=0)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.server_close)
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        try:
            connection.request(
                "POST",
                "/login",
                body=urllib.parse.urlencode(
                    {"session_id": session["session_id"], "token": token}
                ),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            response = connection.getresponse()
            response.read()
            self.cookie = (
                dict(response.getheaders()).get("Set-Cookie") or ""
            ).split(";", 1)[0]
        finally:
            connection.close()

    def _get_full(
        self, path: str, *, cookie: bool = True
    ) -> tuple[int, dict[str, str], str]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        try:
            headers = {"Cookie": self.cookie} if cookie else {}
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            body = response.read().decode("utf-8", "replace")
            return response.status, dict(response.getheaders()), body
        finally:
            connection.close()

    def _get(self, path: str) -> tuple[int, str]:
        status, _headers, body = self._get_full(path)
        return status, body

    def test_finding_detail_shows_cvss_when_researcher_assigns_it(self) -> None:
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.store.set_finding_triage(
            str(self.finding["finding_id"]),
            cvss_vector=vector,
            assessed_by="researcher-ui",
            rationale="Unauthenticated high-impact behavior.",
        )
        status, body = self._get(
            f"/finding?finding_id={self.finding['finding_id']}"
        )
        self.assertEqual(status, 200)
        self.assertIn("CVSS 3.1 9.8 (CRITICAL)", body)
        self.assertIn(vector, body)
        self.assertIn("assessed by researcher-ui", body)

    def test_findings_api_requires_auth_and_filters_metadata(self) -> None:
        import json

        status, _headers, _body = self._get_full(
            "/api/findings", cookie=False
        )
        self.assertEqual(status, 401)
        status, headers, body = self._get_full("/api/findings")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        payload = json.loads(body)
        self.assertEqual(
            set(payload), {"engagement_id", "count", "findings"}
        )
        self.assertEqual(payload["count"], 2)
        self.assertEqual(
            {row["subclass_id"] for row in payload["findings"]},
            {"AZ-02", "MIS-04"},
        )
        expected_keys = {
            "finding_id",
            "hypothesis_id",
            "title",
            "vulnerability_class",
            "subclass_id",
            "risk",
            "qualification",
        }
        for row in payload["findings"]:
            self.assertEqual(set(row), expected_keys)
        status, _headers, body = self._get_full("/api/findings?risk=HIGH")
        payload = json.loads(body)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["findings"][0]["subclass_id"], "AZ-02")
        status, _headers, body = self._get_full(
            "/api/findings?class=MISCONFIGURATION"
        )
        payload = json.loads(body)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["findings"][0]["subclass_id"], "MIS-04")
        status, _headers, body = self._get_full("/api/findings?risk=unknown")
        self.assertEqual(status, 400)
        self.assertIn("unknown risk band", body)

    def test_findings_api_excludes_other_engagements(self) -> None:
        import json

        other = self.store.create_engagement(
            "other-engagement",
            [ScopeRule.from_origin("https://a.test", source_reference="other")],
        )
        foreign = self.store.create_finding(
            other.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="FOREIGN finding",
            vulnerability_class="INJECTION",
            impact="foreign",
        )
        self.store.create_report(
            other.engagement_id,
            finding_id=str(foreign["finding_id"]),
            title="Foreign report",
            body_markdown="# foreign secret body",
        )
        status, _headers, body = self._get_full("/api/findings")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertEqual(payload["count"], 2)
        self.assertNotIn("FOREIGN", json.dumps(payload))
        # The API session remains scoped to its own engagement.
        self.assertEqual(payload["engagement_id"], self.engagement_id)
        # A report from another engagement is not downloadable with this session.
        foreign_reports = [
            item
            for item in self.store.list_reports(other.engagement_id)
            if str(item["title"]) == "Foreign report"
        ]
        self.assertTrue(foreign_reports)
        status, _headers, body = self._get_full(
            f"/report?report_id={foreign_reports[0]['report_id']}"
            "&download=markdown"
        )
        self.assertEqual(status, 404)
        self.assertNotIn("foreign secret body", body)

    def test_report_markdown_download_is_attachment_only(self) -> None:
        status, headers, body = self._get_full(
            f"/report?report_id={self.report['report_id']}&download=markdown"
        )
        self.assertEqual(status, 200)
        self.assertIn("text/markdown", headers.get("Content-Type", ""))
        self.assertEqual(headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(headers.get("Cache-Control"), "no-store")
        disposition = headers.get("Content-Disposition", "")
        self.assertIn("attachment", disposition)
        self.assertTrue(disposition.endswith('.md"'))
        self.assertEqual(body, str(self.report["body_markdown"]))
        # A non-download query renders the normal HTML report page.
        status, html_headers, html_body = self._get_full(
            f"/report?report_id={self.report['report_id']}&download=bogus"
        )
        self.assertEqual(status, 200)
        self.assertIn("text/html", html_headers.get("Content-Type", ""))
        self.assertIn("<h2>Summary</h2>", html_body)
        # Raw Markdown is only returned to an authenticated session.
        status, _headers, body = self._get_full(
            f"/report?report_id={self.report['report_id']}&download=markdown",
            cookie=False,
        )
        self.assertEqual(status, 200)  # login page, not report content
        self.assertNotIn("bold claim", body)
        status, _headers, _body = self._get_full(
            "/report?report_id=missing&download=markdown"
        )
        self.assertEqual(status, 404)

    def test_findings_show_risk_and_filter_by_band(self) -> None:
        status, body = self._get("/findings")
        self.assertEqual(status, 200)
        self.assertIn("AZ-02 in /admin/users", body)
        self.assertIn("MIS-04 in /", body)
        self.assertIn('class="pill HIGH"', body)
        self.assertIn('class="pill INFO"', body)
        self.assertIn('action="/findings"', body)

        status, body = self._get("/findings?risk=HIGH")
        self.assertEqual(status, 200)
        self.assertIn("AZ-02 in /admin/users", body)
        self.assertNotIn("MIS-04 in /", body)
        self.assertIn("Showing 1 of 2 finding(s)", body)

        status, body = self._get("/findings?risk=INFO")
        self.assertIn("MIS-04 in /", body)
        self.assertNotIn("AZ-02 in /admin/users", body)

        status, body = self._get("/findings?class=BROKEN_ACCESS_CONTROL")
        self.assertIn("AZ-02 in /admin/users", body)
        self.assertNotIn("MIS-04 in /", body)

    def test_findings_without_matches_says_so(self) -> None:
        status, body = self._get("/findings?risk=LOW")
        self.assertEqual(status, 200)
        self.assertIn("No findings match this filter.", body)

    def test_a_reflected_class_filter_is_not_rendered_as_markup(self) -> None:
        status, body = self._get("/findings?class=%3Cscript%3Ealert(1)%3C%2Fscript%3E")
        self.assertEqual(status, 200)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("No findings match this filter.", body)

    def test_empty_risk_and_progress_bars_do_not_divide_by_zero(self) -> None:
        from research_core.app_pages import _progress_bar, _risk_bar

        self.assertIn("riskbar", _risk_bar({}, 0))
        self.assertIn("progress", _progress_bar(0, 0))
        self.assertIn("width:0.0%", _progress_bar(0, 0))

    def test_phases_page_maps_phases_and_counts_progress(self) -> None:
        status, body = self._get("/phases")
        self.assertEqual(status, 200)
        self.assertIn("An assessment-phase overlay", body)
        self.assertIn("does not replace Zetsu's original methodology", body)
        self.assertIn("Phase 01", body)
        self.assertIn("Phase 22", body)
        self.assertIn("Reconnaissance", body)
        self.assertIn("no Zetsu subclass yet", body)
        self.assertIn("AZ-02", body)
        self.assertIn('class="pill live">MIS-04</span>', body)
        # One finding in phase 8 (AZ-02) and one in phase 4 (MIS-04) = 2 of 13 mapped.
        self.assertIn("Assessment phase progress: 2 of", body)
        self.assertIn("mapped phases have persisted work", body)

    def test_overview_adds_risk_and_phase_sections(self) -> None:
        status, body = self._get("/overview")
        self.assertEqual(status, 200)
        self.assertIn("<h2>Risk</h2>", body)
        self.assertIn("Findings by risk band", body)
        self.assertIn("<h2>Assessment phases</h2>", body)
        self.assertIn("/phases", body)

    def test_finding_detail_shows_risk_and_validation_counts(self) -> None:
        status, body = self._get(
            f"/finding?finding_id={self.finding['finding_id']}"
        )
        self.assertEqual(status, 200)
        self.assertIn('class="pill HIGH"', body)
        self.assertIn("not a CVSS score", body)
        self.assertIn("Validation evidence:", body)

    def test_the_phases_page_shows_the_last_engine_run(self) -> None:
        for event_type, payload in (
            ("LIVE_ENGINE_STARTED", {"phases": [4, 8]}),
            (
                "LIVE_ENGINE_PHASE_COMPLETED",
                {"phase": 8, "status": "COMPLETED", "selected": 1},
            ),
            (
                "LIVE_ENGINE_COMPLETED",
                {
                    "status": "COMPLETED",
                    "reason": "",
                    "selected": 1,
                    "executed": 1,
                    "findings": 1,
                    "reports": 0,
                    "phases": 2,
                },
            ),
        ):
            self.store.publish_event(
                self.engagement_id,
                event_type=event_type,
                aggregate_type="engagement",
                aggregate_id=self.engagement_id,
                payload=payload,
            )
        status, body = self._get("/phases")
        self.assertEqual(status, 200)
        self.assertIn("<h2>Last engine run</h2>", body)
        self.assertIn('class="pill COMPLETED"', body)
        self.assertIn("selected 1", body)
        self.assertIn("Last engine run:", body)

    def test_a_hostile_engine_event_does_not_break_markup(self) -> None:
        for event_type, payload in (
            ("LIVE_ENGINE_STARTED", {"phases": [8]}),
            (
                "LIVE_ENGINE_STOPPED",
                {
                    "status": 'COMPLETED" onmouseover="x',
                    "reason": "<img src=x onerror=alert(1)>",
                },
            ),
        ):
            self.store.publish_event(
                self.engagement_id,
                event_type=event_type,
                aggregate_type="engagement",
                aggregate_id=self.engagement_id,
                payload=payload,
            )
        status, body = self._get("/phases")
        self.assertEqual(status, 200)
        self.assertNotIn("<img src=x", body)
        self.assertNotIn('onmouseover="x"', body)
        self.assertIn("&lt;img src=x", body)
        self.assertIn("counts not recorded", body)

    def test_settings_page_shows_effective_configuration_read_only(self) -> None:
        status, body = self._get("/settings")
        self.assertEqual(status, 200)
        self.assertIn("<h1>Settings</h1>", body)
        self.assertIn("Runtime boundary", body)
        self.assertIn("live_transport_enabled", body)
        self.assertIn("Provider", body)
        self.assertIn("Kill switch", body)
        self.assertIn("Adapters", body)
        # Read-only: no settings write form is offered.
        self.assertNotIn('action="/settings"', body)

    def test_report_body_is_rendered_and_printable(self) -> None:
        status, body = self._get(
            f"/report?report_id={self.report['report_id']}"
        )
        self.assertEqual(status, 200)
        self.assertIn("<h2>Summary</h2>", body)
        self.assertIn("<strong>bold</strong>", body)
        self.assertIn("<code>code</code>", body)
        self.assertIn("<ul><li>one</li><li>two</li></ul>", body)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", body)
        self.assertIn("Save as PDF", body)
        self.assertIn("@media print", body)


if __name__ == "__main__":
    unittest.main()
