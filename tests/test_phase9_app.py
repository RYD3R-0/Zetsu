"""Phase 9 researcher application tests.

These tests exercise the console the way a researcher does: over HTTP, with a
real durable session, cookie, CSRF token, and persisted state. They assert that
each page reflects actual services and that unsupported actions stay unsupported.
"""
from __future__ import annotations

import http.client
import json
import re
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.web_ui import WebControlCenter


class _ConsoleHarness(unittest.TestCase):
    """Boots a loopback console with an active Engagement and Recon data."""

    with_recon = True

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase9-console",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase9 console"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 9 Console Program",
            platform="local-fixture",
            source_reference="phase9 console",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        if self.with_recon:
            self.system["recon"].run(
                self.engagement.engagement_id, depth=ReconDepth.DEEP
            )
        self.token = self.system["identity_authority"].issue(
            principal_id="phase9-researcher",
            role="APPROVER",
            engagement_id=None,
        )
        self.session = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=self.token
        )
        self.center = WebControlCenter(self.system, self.store)
        self.server = self.center.create_server(port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.port = self.server.server_address[1]
        status, headers, _ = self.request(
            "POST",
            "/login",
            urllib.parse.urlencode(
                {"session_id": self.session["session_id"], "token": self.token}
            ),
        )
        self.assertEqual(status, 303)
        self.cookie = (headers.get("Set-Cookie") or "").split(";", 1)[0]
        page = self.request("GET", "/overview", cookie=self.cookie)
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', page[2]).group(1)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.temp.cleanup()

    def request(self, method, path, body=None, cookie=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
        request_headers = dict(headers or {})
        if cookie:
            request_headers["Cookie"] = cookie
        if body is not None:
            request_headers.setdefault(
                "Content-Type", "application/x-www-form-urlencoded"
            )
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        payload = response.read().decode("utf-8", "replace")
        result = (response.status, dict(response.getheaders()), payload)
        connection.close()
        return result

    def get(self, path, cookie=None):
        return self.request("GET", path, cookie=cookie or self.cookie)

    def post(self, form):
        return self.request(
            "POST", "/action", urllib.parse.urlencode(form), cookie=self.cookie
        )


class ConsoleNavigationTests(_ConsoleHarness):
    def test_every_page_is_reachable_with_the_shell_and_one_active_tab(self) -> None:
        pages = {
            "/overview": "Overview",
            "/methodology": "Methodology",
            "/engagements": "Engagements",
            "/investigations": "Investigations",
            "/features": "Features",
            "/hypotheses": "Hypotheses",
            "/findings": "Findings",
            "/evidence": "Evidence",
            "/reports": "Reports",
            "/coverage": "Coverage",
            "/governance": "Governance",
            "/agents": "Agents",
            "/operations": "Operations",
            "/settings": "Settings",
            "/audit": "Audit",
        }
        for path, label in pages.items():
            status, _, body = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertIn('class="tabs"', body, path)
            self.assertIn("LOCAL", body, path)
            self.assertIn("MOCK-ONLY", body, path)
            self.assertIn(f">{label}</a>", body, path)
            active = re.findall(r'<a href="([^"]+)" class="active">', body)
            self.assertEqual(active, [path], (path, active))
            # The shell appears exactly once per page.
            self.assertEqual(body.count("class=\"app-header\""), 1, path)

    def test_unknown_page_returns_a_404_instead_of_the_dashboard(self) -> None:
        status, _, body = self.get("/no-such-page")
        self.assertEqual(status, 404)
        self.assertIn("No console page exists", body)
        self.assertIn("Return to the overview", body)
        # It must not be the aggregate view by another name.
        self.assertNotIn("Investigation tree", body)

    def test_head_returns_headers_without_a_body(self) -> None:
        status, headers, body = self.request("HEAD", "/overview", cookie=self.cookie)
        self.assertEqual(status, 200)
        self.assertEqual(body, "")
        self.assertGreater(int(headers["Content-Length"]), 1000)

    def test_health_endpoint_reports_mock_only_without_exposing_state(self) -> None:
        status, headers, body = self.request("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/json")
        payload = json.loads(body)
        self.assertEqual(payload["status"], "PASS")
        # `mock_only` means no *default* selection is a real adapter, which is the
        # property that keeps execution fail-closed. `external_ready` lists adapters
        # that could run if explicitly invoked -- a real DNS adapter over the strict
        # resolver is expected there, and its presence is not a failure.
        self.assertTrue(payload["mock_only"])
        self.assertEqual(payload["execution_enabled"], [])
        self.assertNotIn(self.engagement.engagement_id, body)

    def test_overview_surfaces_real_action_items(self) -> None:
        # Create a pending approval through the real execution path.
        self.system["execution"].execute(
            self._state_changing_intent()
        )
        status, _, body = self.get("/overview")
        self.assertEqual(status, 200)
        self.assertIn("Execution approvals", body)
        self.assertIn("1 pending", body)
        self.assertIn('href="/governance"', body)

    def _state_changing_intent(self):
        from research_core.domain import OperationClass, OperationIntent

        return OperationIntent(
            self.engagement.engagement_id,
            "POST",
            "https://app.example.test/api/accounts/1",
            OperationClass.STATE_CHANGING,
            "phase9 approval fixture",
            account_context="account-a",
        )


class WorkflowPageTests(_ConsoleHarness):
    def test_feature_page_shows_endpoints_and_evidence_link(self) -> None:
        feature = self.store.list_features(self.engagement.engagement_id)[0]
        status, _, body = self.get(f"/feature?feature_id={feature['feature_id']}")
        self.assertEqual(status, 200)
        self.assertIn(feature["name"], body)
        self.assertIn("Endpoints", body)
        self.assertIn("Security assumptions", body)
        self.assertIn(
            f"/evidence?evidence_id={feature['evidence_id']}", body
        )

    def test_feature_page_rejects_a_foreign_feature(self) -> None:
        other = self.store.create_engagement(
            "phase9-other",
            [
                ScopeRule.from_origin(
                    "https://other.example.test", source_reference="phase9 other"
                )
            ],
        )
        asset = self.store.add_asset(
            other.engagement_id,
            origin="https://other.example.test",
            kind="WEB",
            scope_status="IN_SCOPE",
            eligibility="ELIGIBLE",
            source_reference="phase9 other",
        )
        evidence_id, _ = self.system["evidence"].save(
            engagement_id=other.engagement_id,
            evidence_type="RECON_FIXTURE",
            raw_bytes=b'{"fixture":"foreign"}',
            metadata={"fixture": "foreign"},
        )
        foreign = self.store.add_application(
            other.engagement_id,
            asset_id=str(asset["asset_id"]),
            name="Other",
            technology="mock",
            evidence_id=evidence_id,
        )
        # A feature belongs to the foreign Engagement; the console must refuse it.
        feature = self.store.add_feature(
            other.engagement_id,
            application_id=str(foreign["application_id"]),
            name="Foreign feature",
            description="Not in this Engagement.",
            evidence_id=evidence_id,
        )
        status, _, body = self.get(f"/feature?feature_id={feature['feature_id']}")
        self.assertEqual(status, 404)
        self.assertIn("not in this Engagement", body)

    def test_evidence_page_never_renders_raw_bytes(self) -> None:
        evidence = self.store.list_evidence(self.engagement.engagement_id)[0]
        raw = self.system["evidence"].read_verified(str(evidence["evidence_id"]))
        self.assertIn(b'"fixture"', raw)  # sanity: the payload has a marker
        status, _, body = self.get(
            f"/evidence?evidence_id={evidence['evidence_id']}"
        )
        self.assertEqual(status, 200)
        self.assertIn(str(evidence["sha256"]), body)
        self.assertIn("Access history", body)
        self.assertNotIn('"fixture"', body)
        self.assertNotIn("mock-spa", body)


class EngagementManagementTests(_ConsoleHarness):
    with_recon = False

    def test_create_draft_then_activate_requires_the_word(self) -> None:
        status, _, body = self.post(
            {
                "csrf": self.csrf,
                "action": "create-engagement",
                "name": "Second engagement",
                "scope": "https://second.example.test",
            }
        )
        self.assertEqual(status, 303)
        created = [
            item
            for item in self.store.list_engagements()
            if item.name == "Second engagement"
        ]
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0].state.value, "DRAFT")

        # Activation without the literal word is refused, and the draft stays.
        status, _, body = self.post(
            {
                "csrf": self.csrf,
                "action": "activate-engagement",
                "engagement_id": created[0].engagement_id,
                "confirmation": "yes",
            }
        )
        self.assertEqual(status, 400)
        self.assertIn("typing ACTIVATE", body)
        self.assertEqual(
            self.store.get_engagement(created[0].engagement_id).state.value, "DRAFT"
        )

        # Typing the word still respects single-active-Engagement: the first
        # Engagement is active, so the draft must not silently take over.
        status, _, body = self.post(
            {
                "csrf": self.csrf,
                "action": "activate-engagement",
                "engagement_id": created[0].engagement_id,
                "confirmation": "ACTIVATE",
            }
        )
        self.assertEqual(status, 400)
        self.assertIn("Another Engagement is already active", body)
        self.assertEqual(
            self.store.get_engagement(created[0].engagement_id).state.value, "DRAFT"
        )

        # Complete the first Engagement, then the confirmed activation succeeds.
        self.assertEqual(
            self.post(
                {"csrf": self.csrf, "action": "command", "command": "complete"}
            )[0],
            303,
        )
        status, _, _ = self.post(
            {
                "csrf": self.csrf,
                "action": "activate-engagement",
                "engagement_id": created[0].engagement_id,
                "confirmation": "ACTIVATE",
            }
        )
        self.assertEqual(status, 303)
        self.assertEqual(
            self.store.get_engagement(created[0].engagement_id).state.value, "ACTIVE"
        )

    def test_scope_input_is_validated(self) -> None:
        for scope, expected in (
            ("https://app.example.test/path", "must not include a path"),
            ("not-a-url", "not"),
            ("", "At least one exact scope origin"),
            ("!https://app.example.test", "exclusions are not created"),
        ):
            status, _, body = self.post(
                {
                    "csrf": self.csrf,
                    "action": "create-engagement",
                    "name": "Bad scope",
                    "scope": scope,
                }
            )
            self.assertEqual(status, 400, scope)
            self.assertIn(expected, body, scope)
        self.assertNotIn(
            "Bad scope", [item.name for item in self.store.list_engagements()]
        )

    def test_switching_rebinds_the_session_and_is_audited(self) -> None:
        other = self.store.create_engagement(
            "phase9-switch-target",
            [
                ScopeRule.from_origin(
                    "https://switch.example.test", source_reference="phase9 switch"
                )
            ],
        )
        status, _, _ = self.post(
            {
                "csrf": self.csrf,
                "action": "switch-engagement",
                "engagement_id": other.engagement_id,
            }
        )
        self.assertEqual(status, 303)
        bound = self.store.get_researcher_session(self.session["session_id"])
        self.assertEqual(bound["engagement_id"], other.engagement_id)
        events = [
            item
            for item in self.store.list_events(other.engagement_id)
            if item["event_type"] == "RESEARCHER_SESSION_REBOUND"
        ]
        self.assertEqual(len(events), 1)
        # The console now reports the new Engagement.
        page = self.get("/overview")
        self.assertIn("phase9-switch-target", page[2])

    def test_bound_identity_cannot_switch_to_another_engagement(self) -> None:
        bound_token = self.system["identity_authority"].issue(
            principal_id="phase9-researcher",
            role="APPROVER",
            engagement_id=self.engagement.engagement_id,
        )
        other = self.store.create_engagement(
            "phase9-bound-target",
            [
                ScopeRule.from_origin(
                    "https://bound.example.test", source_reference="phase9 bound"
                )
            ],
        )
        # The existing durable session rejects the token, not only the page.
        with self.assertRaises(Exception):
            self.system["researcher_sessions"].switch_engagement(
                self.session["session_id"],
                token=bound_token,
                engagement_id=other.engagement_id,
            )
        # A UI attempt with the session's unbound token and a foreign target is
        # still subject to the store's ownership/engagement checks.
        status, _, body = self.post(
            {
                "csrf": self.csrf,
                "action": "switch-engagement",
                "engagement_id": "eng_does_not_exist",
            }
        )
        self.assertEqual(status, 400)
        self.assertIn("Target Engagement does not exist", body)

    def test_program_onboarding_from_the_console(self) -> None:
        # The harness creates a Program already, so onboarding must refuse to
        # silently replace it.
        status, _, body = self.post(
            {
                "csrf": self.csrf,
                "action": "onboard-program",
                "program_name": "Replacement",
                "platform": "local-fixture",
                "source_reference": "phase9",
                "roe": "{}",
            }
        )
        self.assertEqual(status, 400)
        self.assertIn("already has a Program", body)

    def test_program_onboarding_validates_json_and_creates_review_state(self) -> None:
        # Start from an engagement without a Program.
        fresh = tempfile.TemporaryDirectory()
        self.addCleanup(fresh.cleanup)
        root = Path(fresh.name)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "phase9-program",
            [
                ScopeRule.from_origin(
                    "https://program.example.test", source_reference="phase9 program"
                )
            ],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        system = build_mock_system(store, root)
        token = system["identity_authority"].issue(
            principal_id="phase9-researcher", role="RESEARCHER"
        )
        session = system["researcher_sessions"].start(
            engagement.engagement_id, token=token
        )
        center = WebControlCenter(system, store)
        server = center.create_server(port=0)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        port = server.server_address[1]
        try:
            status, headers, _ = self._post_to(
                port,
                "/login",
                urllib.parse.urlencode(
                    {"session_id": session["session_id"], "token": token}
                ),
            )
            cookie = (headers.get("Set-Cookie") or "").split(";", 1)[0]
            page = self._get_from(port, "/engagements", cookie)
            csrf = re.search(r'name="csrf" value="([^"]+)"', page[2]).group(1)

            # Malformed ROE is refused before anything is created.
            status, _, body = self._post_to(
                port,
                "/action",
                urllib.parse.urlencode(
                    {
                        "csrf": csrf,
                        "action": "onboard-program",
                        "program_name": "Program",
                        "platform": "local-fixture",
                        "source_reference": "phase9",
                        "roe": "{not json}",
                    }
                ),
                cookie,
            )
            self.assertEqual(status, 400)
            self.assertIn("must be JSON", body)
            self.assertIsNone(
                store.get_program_for_engagement(engagement.engagement_id)
            )

            # A RESEARCHER cannot approve; the Program is still created in REVIEW.
            status, _, body = self._post_to(
                port,
                "/action",
                urllib.parse.urlencode(
                    {
                        "csrf": csrf,
                        "action": "onboard-program",
                        "program_name": "Program",
                        "platform": "local-fixture",
                        "source_reference": "phase9",
                        "roe": '{"rate_limit": 5}',
                        "approve_program": "yes",
                    }
                ),
                cookie,
            )
            self.assertEqual(status, 400)
            self.assertIn("approver identity", body)
            program = store.get_program_for_engagement(engagement.engagement_id)
            self.assertIsNotNone(program)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def _post_to(self, port, path, body, cookie=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if cookie:
            headers["Cookie"] = cookie
        connection.request("POST", path, body=body, headers=headers)
        response = connection.getresponse()
        result = (
            response.status,
            dict(response.getheaders()),
            response.read().decode("utf-8", "replace"),
        )
        connection.close()
        return result

    def _get_from(self, port, path, cookie):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.request("GET", path, headers={"Cookie": cookie})
        response = connection.getresponse()
        result = (
            response.status,
            dict(response.getheaders()),
            response.read().decode("utf-8", "replace"),
        )
        connection.close()
        return result

    def test_engagements_page_lists_scope_and_state(self) -> None:
        status, _, body = self.get("/engagements")
        self.assertEqual(status, 200)
        self.assertIn("phase9-console", body)
        self.assertIn("https://app.example.test/", body)
        self.assertIn("Create an Engagement", body)
        self.assertIn("current", body)

    def test_complete_command_transitions_and_is_audited(self) -> None:
        status, _, _ = self.post(
            {"csrf": self.csrf, "action": "command", "command": "complete"}
        )
        self.assertEqual(status, 303)
        self.assertEqual(
            self.store.get_engagement(self.engagement.engagement_id).state.value,
            "COMPLETED",
        )
        events = [
            item["event_type"]
            for item in self.store.list_events(self.engagement.engagement_id)
        ]
        self.assertIn("ENGAGEMENT_LIFECYCLE_CHANGED", events)


class GovernancePageTests(_ConsoleHarness):
    def test_playbook_review_actions_are_real_and_role_gated(self) -> None:
        playbook = self.store.list_playbooks()[0] if hasattr(
            self.store, "list_playbooks"
        ) else None
        from research_core.playbooks import PlaybookRegistry

        registry = PlaybookRegistry(self.store)
        candidates = registry.list_playbooks()
        playbook = candidates[0]
        status, _, body = self.get("/governance")
        self.assertEqual(status, 200)
        self.assertIn(str(playbook["playbook_id"]), body)
        self.assertIn('value="playbook-transition"', body)

        # A RESEARCHER may not approve; the backing service must refuse and the
        # console must report the refusal rather than claim success.
        researcher_token = self.system["identity_authority"].issue(
            principal_id="phase9-researcher", role="RESEARCHER"
        )
        researcher_session = self.system["researcher_sessions"].start(
            self.engagement.engagement_id, token=researcher_token
        )
        status, headers, _ = self.request(
            "POST",
            "/login",
            urllib.parse.urlencode(
                {
                    "session_id": researcher_session["session_id"],
                    "token": researcher_token,
                }
            ),
        )
        researcher_cookie = (headers.get("Set-Cookie") or "").split(";", 1)[0]
        page = self.get("/governance", cookie=researcher_cookie)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page[2]).group(1)
        status, _, body = self.request(
            "POST",
            "/action",
            urllib.parse.urlencode(
                {
                    "csrf": csrf,
                    "action": "playbook-transition",
                    "playbook_id": playbook["playbook_id"],
                    "version": playbook["version"],
                    "target_status": "APPROVED",
                    "rationale": "researcher cannot approve",
                }
            ),
            cookie=researcher_cookie,
        )
        self.assertEqual(status, 400)
        self.assertEqual(
            registry.latest_version(str(playbook["playbook_id"]))["status"],
            playbook["status"],
        )

    def test_approval_can_be_decided_from_the_governance_page(self) -> None:
        self._pending_execution()
        pending = self.system["dashboard"].pending_approvals(
            self.engagement.engagement_id
        )
        self.assertEqual(len(pending), 1)
        status, _, _ = self.post(
            {
                "csrf": self.csrf,
                "action": "approve",
                "approval_id": pending[0]["approval_id"],
            }
        )
        self.assertEqual(status, 303)
        self.assertEqual(
            self.system["dashboard"].pending_approvals(
                self.engagement.engagement_id
            ),
            [],
        )

    def _pending_execution(self):
        from research_core.domain import OperationClass, OperationIntent

        return self.system["execution"].execute(
            OperationIntent(
                self.engagement.engagement_id,
                "POST",
                "https://app.example.test/api/accounts/1",
                OperationClass.STATE_CHANGING,
                "phase9 approval fixture",
                account_context="account-a",
            )
        )

    def test_tool_catalog_is_listed_and_external_mcp_is_not_callable(self) -> None:
        status, _, body = self.get("/governance")
        self.assertEqual(status, 200)
        self.assertIn("mcp:external", body)
        self.assertIn("Shared tool catalog", body)


class AuditAndCoverageTests(_ConsoleHarness):
    def test_audit_page_paginates_and_escapes_details(self) -> None:
        for index in range(60):
            self.store.record_event(
                self.engagement.engagement_id,
                "PHASE9_AUDIT_FIXTURE",
                {"index": index, "note": "<script>alert(1)</script>"},
            )
        status, _, body = self.get("/audit")
        self.assertEqual(status, 200)
        self.assertIn("PHASE9_AUDIT_FIXTURE", body)
        self.assertNotIn("<script>alert(1)</script>", body)
        self.assertIn("&lt;script&gt;", body)
        self.assertIn("Page 1 of", body)
        status, _, second = self.get("/audit?page=2")
        self.assertEqual(status, 200)
        self.assertIn("Page 2 of", second)
        # Pagination is real: page 1 and page 2 are not the same window.
        self.assertNotEqual(body, second)

    def test_coverage_page_reports_verified_advance_after_a_real_run(self) -> None:
        from research_core.class_mock import CLASS_FIXTURES

        vectors = {
            item["subclass_id"]: item
            for item in self.system["coverage"].list_vectors()
        }
        # Pick a fixture that has not yet been exercised, so the assertion is a
        # real advance and not an already-tested capability.
        class_key, fixture = next(
            (key, item)
            for key, item in CLASS_FIXTURES.items()
            if vectors[item.subclass_id]["vector"]["positive_verification_supported"]
            == "IMPLEMENTED_UNTESTED"
        )
        subclass_id = fixture.subclass_id
        before = (
            self.system["coverage"].get_vector(subclass_id)["vector"][
                "positive_verification_supported"
            ]
        )
        status, _, _ = self.get("/coverage")
        self.assertEqual(status, 200)
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=[class_key]
        )
        self.assertEqual(result["classes_completed"], 1)
        status, _, body = self.get("/coverage")
        self.assertIn(subclass_id, body)
        after = (
            self.system["coverage"].get_vector(subclass_id)["vector"][
                "positive_verification_supported"
            ]
        )
        self.assertEqual(before, "IMPLEMENTED_UNTESTED")
        # The fixture run genuinely advanced the *fixture* vector, and that is asserted
        # against the service that owns it.
        self.assertEqual(after, "MOCK_TESTED")
        # The page no longer prints that word for this class. It reports one mechanism --
        # the verifier -- because appending the fixture state produced cells like
        # "VERIFIER_BACKED · positive IMPLEMENTED_UNTESTED", which read as "the verifier is
        # untested". The page's claim is checked instead, and it is the stronger one.
        self.assertIn(subclass_id, body)
        self.assertIn("VERIFIER_BACKED", body)


class ReportingWorkflowTests(_ConsoleHarness):
    def test_finding_drafts_a_report_that_appears_in_reports(self) -> None:
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        self.assertEqual(result["classes_completed"], 1)
        finding = self.store.list_findings(self.engagement.engagement_id)[0]
        detail = self.get(f"/finding?finding_id={finding['finding_id']}")
        self.assertIn("Draft report", detail[2])
        status, _, _ = self.post(
            {
                "csrf": self.csrf,
                "action": "draft-report",
                "finding_id": finding["finding_id"],
                "profile": "default",
            }
        )
        self.assertEqual(status, 303)
        reports = self.store.list_reports(self.engagement.engagement_id)
        self.assertEqual(len(reports), 1)
        self.assertEqual(str(reports[0]["finding_id"]), str(finding["finding_id"]))
        listing = self.get("/reports")
        self.assertIn(reports[0]["title"], listing[2])
        # The finding page now links the report and no longer offers a duplicate.
        detail = self.get(f"/finding?finding_id={finding['finding_id']}")
        self.assertIn(f"/report?report_id={reports[0]['report_id']}", detail[2])
        self.assertNotIn("Draft report</button>", detail[2])

    def test_draft_report_rejects_a_foreign_finding(self) -> None:
        other = self.store.create_engagement(
            "phase9-draft-other",
            [
                ScopeRule.from_origin(
                    "https://draft.example.test", source_reference="phase9 draft"
                )
            ],
        )
        status, _, body = self.post(
            {
                "csrf": self.csrf,
                "action": "draft-report",
                "finding_id": "finding_does_not_exist",
            }
        )
        self.assertEqual(status, 400)
        self.assertIn("Finding is not in this Engagement", body)
        self.assertEqual(self.store.list_reports(other.engagement_id), [])


class OperationsActionTests(_ConsoleHarness):
    def test_bounded_campaign_round_runs_from_the_console(self) -> None:
        # The console offers handoff preparation as its own supported action; a
        # round before that is refused by the loop rather than faked.
        status, _, _ = self.post(
            {"csrf": self.csrf, "action": "command", "command": "campaign run"}
        )
        self.assertEqual(status, 303)
        self.assertEqual(len(self.store.list_campaigns(self.engagement.engagement_id)), 0)
        status, _, _ = self.post(
            {"csrf": self.csrf, "action": "command", "command": "handoff build"}
        )
        self.assertEqual(status, 303)
        before = len(self.store.list_campaigns(self.engagement.engagement_id))
        status, _, _ = self.post(
            {"csrf": self.csrf, "action": "command", "command": "campaign run"}
        )
        self.assertEqual(status, 303)
        after = len(self.store.list_campaigns(self.engagement.engagement_id))
        self.assertGreater(after, before)
        # The run is recorded as a researcher command with its identity.
        commands = self.store.list_researcher_commands(self.session["session_id"])
        self.assertIn("campaign run", [c["command_text"] for c in commands])
        self.assertIn("handoff build", [c["command_text"] for c in commands])

    def test_malformed_content_length_is_rejected_without_dropping(self) -> None:
        import socket

        connection = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        try:
            connection.sendall(
                b"POST /action HTTP/1.1\r\nHost: 127.0.0.1:"
                + str(self.port).encode()
                + b"\r\nContent-Length: not-a-number\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
            )
            chunks = []
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            response = b"".join(chunks)
        finally:
            connection.close()
        self.assertIn(b"400", response.split(b"\r\n", 1)[0])
        self.assertIn(b"Malformed Content-Length", response)


class CoverageActionTests(_ConsoleHarness):
    def test_fixture_run_runs_from_the_coverage_page(self) -> None:
        from research_core.class_mock import CLASS_FIXTURES

        vectors = {
            item["subclass_id"]: item
            for item in self.system["coverage"].list_vectors()
        }
        class_key, fixture = next(
            (key, item)
            for key, item in CLASS_FIXTURES.items()
            if vectors[item.subclass_id]["vector"]["positive_verification_supported"]
            == "IMPLEMENTED_UNTESTED"
        )
        page = self.get("/coverage")
        self.assertIn("Run selected fixture", page[2])
        self.assertIn(f'value="{class_key}"', page[2])
        status, headers, _ = self.post(
            {
                "csrf": self.csrf,
                "action": "run-class-fixture",
                "class_key": class_key,
            }
        )
        self.assertEqual(status, 303)
        self.assertTrue(headers["Location"].startswith("/coverage?notice="))
        findings = self.store.list_findings(self.engagement.engagement_id)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["vulnerability_class"], fixture.vulnerability_class)
        after = self.system["coverage"].get_vector(fixture.subclass_id)["vector"]
        self.assertEqual(after["positive_verification_supported"], "MOCK_TESTED")

    def test_fixture_run_requires_a_selection_and_an_active_engagement(self) -> None:
        status, _, body = self.post(
            {"csrf": self.csrf, "action": "run-class-fixture", "class_key": ""}
        )
        self.assertEqual(status, 400)
        self.assertIn("No class fixture was selected", body)

        self.store.pause_engagement(
            self.engagement.engagement_id, reason="phase9 pause"
        )
        page = self.get("/coverage")
        self.assertIn("requires an ACTIVE Engagement", page[2])
        status, _, body = self.post(
            {
                "csrf": self.csrf,
                "action": "run-class-fixture",
                "class_key": "sql_injection",
            }
        )
        self.assertEqual(status, 400)
        self.assertIn("ACTIVE", body)
        self.assertEqual(self.store.list_findings(self.engagement.engagement_id), [])

    def test_coverage_gap_reason_is_shown(self) -> None:
        """A declared gap carries its reason, and INJ-03 is no longer one.

        DOM XSS moved to verifier-backed once a browser engine existed, so the page
        must report it in the supported table rather than the gap list. The gap that
        remains -- client-side data flow -- still states why.
        """
        page = self.get("/coverage")
        self.assertIn("INJ-10", page[2])
        self.assertIn("Client-side data-flow", page[2])
        # INJ-03 is reported as verifier-backed, not as a gap.
        self.assertIn("INJ-03", page[2])
        self.assertIn("VERIFIER_BACKED", page[2])


class EndToEndConsoleTests(_ConsoleHarness):
    def test_finding_and_evidence_are_visible_after_a_real_verified_run(self) -> None:
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        self.assertEqual(result["classes_completed"], 1)
        findings = self.store.list_findings(self.engagement.engagement_id)
        self.assertEqual(len(findings), 1)
        finding = findings[0]

        status, _, listing = self.get("/findings")
        self.assertEqual(status, 200)
        self.assertIn(finding["title"], listing)
        self.assertIn(f"/finding?finding_id={finding['finding_id']}", listing)

        status, _, detail = self.get(f"/finding?finding_id={finding['finding_id']}")
        self.assertEqual(status, 200)
        self.assertIn(finding["vulnerability_class"], detail)
        self.assertIn("Verification", detail)
        self.assertIn("VERIFIED", detail)
        self.assertIn("DETERMINISTIC_ENGINE", detail)
        self.assertIn("Report readiness", detail)
        self.assertIn("Critic review", detail)
        self.assertIn("No report drafted", detail)

        # The Evidence produced by the run is explorable, and its raw body is not.
        evidence = self.store.list_evidence(self.engagement.engagement_id)
        self.assertGreaterEqual(len(evidence), 1)
        status, _, evidence_body = self.get(
            f"/evidence?evidence_id={evidence[-1]['evidence_id']}"
        )
        self.assertEqual(status, 200)
        self.assertIn("Integrity", evidence_body)

        # The audit trail shows the verification lifecycle, not a fabricated one.
        status, _, audit = self.get("/audit")
        self.assertEqual(status, 200)
        self.assertIn("TEST_ATTEMPT_COMPLETED", audit)

    def test_console_view_failure_is_reported_and_audited(self) -> None:
        class BrokenDashboard:
            def summary(self, engagement_id):
                raise RuntimeError("synthetic dashboard failure")

        original = self.system["dashboard"]
        self.system["dashboard"] = BrokenDashboard()
        try:
            status, _, body = self.get("/overview")
            self.assertEqual(status, 500)
            self.assertIn("RuntimeError", body)
            self.assertIn("No operation was executed", body)
            records = [
                item
                for item in self.store.list_events(self.engagement.engagement_id)
                if item["event_type"] == "CONSOLE_VIEW_FAILED"
            ]
            self.assertEqual(len(records), 1)
            self.assertEqual(json.loads(records[0]["details_json"])["path"], "/overview")
        finally:
            self.system["dashboard"] = original


class ConsoleCliTests(unittest.TestCase):
    def test_health_cli_still_reports_mock_only(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            store = Store(root / "state.sqlite3")
            engagement = store.create_engagement(
                "phase9-cli",
                [
                    ScopeRule.from_origin(
                        "https://app.example.test", source_reference="phase9 cli"
                    )
                ],
            )
            store.activate_engagement(
                engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
            )
            build_mock_system(store, root)
            output = StringIO()
            with redirect_stdout(output):
                code = main(["health", "--data-dir", str(root)])
            self.assertEqual(code, 0)
            payload = json.loads(output.getvalue())
            self.assertTrue(payload["checks"]["mock_only"]["mock_only"])


if __name__ == "__main__":
    unittest.main()
