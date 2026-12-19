"""Governed traffic replay, differential analysis and safe baseline summaries."""
from __future__ import annotations

import http.server
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from research_core.tool_catalog import ToolCall
from research_core.traffic_replay import (
    baseline_from_event,
    compare_responses,
    replay_traffic_event,
    request_summary,
    response_summary,
)

POLICY_ALL_METHODS = """# Local Replay Lab
## In scope
- 127.0.0.1
## Rules
- GET, POST, PUT, PATCH, DELETE requests are permitted
- 600 requests per minute
"""

_ORDERS_BODY = b'{"id":"5512","status":"open"}'
_OTHER_BODY = b'{"different":true,"extra":"value"}'
_STATE_BODY = b'{"changed":true}'


class _ReplayHandler(http.server.BaseHTTPRequestHandler):
    requests: list[tuple[str, str, dict[str, str], bytes]] = []
    lock = threading.Lock()

    def _handle(self) -> None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        body = self.rfile.read(length) if length else b""
        with self.lock:
            type(self).requests.append(
                (self.command, self.path, dict(self.headers), body)
            )
        if self.path.startswith("/api/orders/5512"):
            raw = _ORDERS_BODY
            status = 200
        elif self.path.startswith("/api/other"):
            raw = _OTHER_BODY
            status = 200
        elif self.command == "POST" and self.path.startswith("/api/state"):
            raw = _STATE_BODY
            status = 200
        else:
            raw = b'{"not_found":true}'
            status = 404
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("X-Replayed", "yes")
        self.end_headers()
        self.wfile.write(raw)

    do_GET = _handle
    do_HEAD = _handle
    do_POST = _handle
    do_PUT = _handle
    do_PATCH = _handle
    do_DELETE = _handle

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def _policy_review(store: Store, engagement_id: str, text: str) -> None:
    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name="Local Replay Lab",
        source_reference="local test fixture",
        text=text,
    )
    ingestor.review(
        policy["policy_id"],
        reviewer="researcher-1",
        role="RESEARCHER",
        rationale="local test review",
    )


class ResponseSummaryTests(unittest.TestCase):
    def test_summary_omits_header_values_body_and_credentials(self) -> None:
        summary = response_summary(
            {
                "status": 200,
                "headers": (
                    "Content-Type: application/json; charset=utf-8\r\n"
                    "Set-Cookie: session=SECRET_COOKIE\r\n"
                    "Authorization: Bearer SECRET_TOKEN\r\n"
                    "X-Trace: trace-SECRET\r\n"
                ),
                "body": '{"id":"1","access_token":"SECRET_BODY","items":[1]}',
            }
        )
        blob = json.dumps(summary)
        for secret in (
            "SECRET_COOKIE",
            "SECRET_TOKEN",
            "SECRET_BODY",
            "trace-SECRET",
        ):
            self.assertNotIn(secret, blob)
        self.assertEqual(summary["status"], 200)
        self.assertEqual(summary["content_type"], "application/json")
        self.assertIn("x-trace", summary["header_names"])
        self.assertNotIn("set-cookie", summary["header_names"])
        self.assertNotIn("authorization", summary["header_names"])
        self.assertEqual(summary["json_keys"], ["access_token", "id", "items"])
        self.assertEqual(summary["body_length"], len(
            b'{"id":"1","access_token":"SECRET_BODY","items":[1]}'
        ))
        self.assertTrue(summary["body_sha256"])

    def test_compare_responses_reports_behavior_differences_without_values(self) -> None:
        base = response_summary(
            {
                "status": 200,
                "headers": {"Content-Type": "application/json"},
                "body": '{"id":"1","role":"user"}',
            }
        )
        replay = response_summary(
            {
                "status": 403,
                "headers": {"Content-Type": "text/html"},
                "body": "<html>denied</html>",
            }
        )
        diff = compare_responses(base, replay)
        self.assertTrue(diff["status_changed"])
        self.assertTrue(diff["content_type_changed"])
        self.assertNotEqual(diff["body_length_delta"], 0)
        self.assertTrue(diff["body_hash_changed"])
        self.assertTrue(diff["behavior_changed"])
        self.assertIn("role", diff["json_keys_removed"])
        self.assertTrue(diff["advisory_only"])
        self.assertNotIn("user", json.dumps(diff))

    def test_request_summary_keeps_only_names_and_template(self) -> None:
        summary = request_summary(
            "GET",
            "https://app.example.test/api/orders/5512?status=open&token=SECRET",
            {
                "headers": "Authorization: Bearer SECRET\nX-Trace: trace-value\n",
                "params": {"coupon": "SAVE"},
            },
        )
        blob = json.dumps(summary)
        for secret in ("SECRET", "open", "SAVE", "trace-value"):
            self.assertNotIn(secret, blob)
        self.assertIn("status={value}", summary["url_template"])
        self.assertEqual(summary["origin"], "https://app.example.test")
        self.assertIn("coupon", summary["parameter_names"])
        self.assertNotIn("authorization", summary["header_names"])
        self.assertIn("x-trace", summary["header_names"])


class TrafficReplayIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        _ReplayHandler.requests.clear()
        cls.server = _ThreadingServer(("127.0.0.1", 0), _ReplayHandler)
        port = cls.server.server_address[1]
        cls.origin = f"http://127.0.0.1:{port}"
        cls.thread = threading.Thread(
            target=cls.server.serve_forever, daemon=True
        )
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _ReplayHandler.requests.clear()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "traffic-replay",
            [ScopeRule.from_origin(self.origin, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        _policy_review(self.store, self.engagement_id, POLICY_ALL_METHODS)
        self.session = self.store.create_browser_session(
            self.engagement_id, label="replay-capture"
        )
        self.session_id = str(self.session["session_id"])

    def _capture(
        self,
        *,
        method: str = "GET",
        path: str = "/api/orders/5512",
        status: int = 200,
        body: bytes = _ORDERS_BODY,
        request_headers: str = "Authorization: Bearer CAPTURE_SECRET\n",
    ) -> str:
        event = self.store.add_browser_traffic_event(
            self.session_id,
            page_url=self.origin + "/app",
            request_method=method,
            request_url=self.origin + path,
            status=status,
            initiator="browser-navigation",
            request={
                "method": method,
                "headers": request_headers,
                "params": {"status": "open"},
            },
            response={
                "status": status,
                "headers": "Content-Type: application/json\r\nSet-Cookie: sid=COOKIE_SECRET\r\n",
                "content_length": len(body),
                "body": body.decode("utf-8"),
            },
        )
        return str(event["event_id"])

    def test_captured_event_baseline_and_tool_lookup_hide_credentials(self) -> None:
        event_id = self._capture()
        event = self.store.list_browser_traffic(self.session_id)[0]
        baseline = baseline_from_event(event)
        blob = json.dumps(baseline)
        for secret in ("CAPTURE_SECRET", "COOKIE_SECRET", "open"):
            self.assertNotIn(secret, blob)
        self.assertTrue(baseline["auth_header_present"])
        self.assertEqual(baseline["request"]["url_template"], "/api/orders/{id}")
        self.assertIn("status", baseline["request"]["parameter_names"])
        token = self.system["identity_authority"].issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )
        arguments = {"event_id": event_id}
        grant = self.system["tool_catalog"].issue_grant(
            identity_token=token,
            engagement_id=self.engagement_id,
            tool_name="traffic_event_lookup",
            arguments=arguments,
        )
        result = self.system["tool_catalog"].call(
            ToolCall(
                engagement_id=self.engagement_id,
                tool_name="traffic_event_lookup",
                purpose="inspect captured traffic baseline",
                authorization_reference="traffic-replay-test",
                grant_id=grant,
                identity_token=token,
                arguments=arguments,
            )
        )
        self.assertEqual(result.status, "COMPLETED")
        self.assertEqual(result.data["event_id"], event_id)
        self.assertEqual(result.data["method"], "GET")
        self.assertEqual(result.data["url_template"], "/api/orders/{id}")
        self.assertIn("status", result.data["parameter_names"])
        self.assertTrue(result.data["auth_header_present"])
        self.assertNotIn("CAPTURE_SECRET", json.dumps(result.data))
        self.assertFalse(result.external_effect)

    def test_read_only_replay_matches_baseline_and_records_evidence(self) -> None:
        event_id = self._capture()
        result = replay_traffic_event(
            store=self.store,
            evidence_store=self.system["evidence"],
            engagement_id=self.engagement_id,
            event_id=event_id,
            purpose="verify captured orders response",
            local_lab=True,
        )
        self.assertEqual(result["live_result"]["status"], "COMPLETED")
        self.assertTrue(result["network_request_sent"])
        self.assertEqual(len(_ReplayHandler.requests), 1)
        method, path, headers, _body = _ReplayHandler.requests[0]
        self.assertEqual(method, "GET")
        self.assertTrue(path.startswith("/api/orders/5512"))
        self.assertNotIn("Authorization", headers)
        self.assertIsNotNone(result["diff_evidence_id"])
        self.assertFalse(result["diff"]["behavior_changed"])
        self.assertEqual(result["diff"]["baseline_status"], 200)
        self.assertEqual(result["diff"]["replay_status"], 200)
        self.assertFalse(result["lead_created"])
        diff_records = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if item["evidence_type"] == "TRAFFIC_REPLAY_DIFF"
        ]
        self.assertEqual(len(diff_records), 1)
        raw = self.system["evidence"].read_verified(
            str(diff_records[0]["evidence_id"]),
            accessor="test",
            purpose="replay diff",
        )
        self.assertNotIn(b"CAPTURE_SECRET", raw)
        self.assertNotIn(b"COOKIE_SECRET", raw)
        self.assertIn(b"/api/orders/{id}", raw)

    def test_replay_difference_creates_lead_and_never_replays_captured_auth(self) -> None:
        event_id = self._capture()
        result = replay_traffic_event(
            store=self.store,
            evidence_store=self.system["evidence"],
            engagement_id=self.engagement_id,
            event_id=event_id,
            purpose="replay against alternate response",
            url=self.origin + "/api/other",
            local_lab=True,
        )
        self.assertEqual(result["live_result"]["status"], "COMPLETED")
        self.assertTrue(result["diff"]["behavior_changed"])
        self.assertTrue(result["lead_created"])
        self.assertEqual(len(_ReplayHandler.requests), 1)
        _method, _path, headers, _body = _ReplayHandler.requests[0]
        self.assertNotIn("Authorization", headers)
        self.assertNotIn("Cookie", headers)
        leads = [
            item
            for item in self.store.list_leads(self.engagement_id)
            if item["category"] == "TRAFFIC_BEHAVIOR_DIFF"
        ]
        self.assertEqual(len(leads), 1)
        self.assertEqual(leads[0]["lead_lifecycle"], "OBSERVATION")
        self.assertTrue(
            any(
                event.get("event_type") == "TRAFFIC_REPLAY_COMPLETED"
                for event in self.store.list_system_events(self.engagement_id)
            )
        )

    def test_cli_traffic_replay_runs_governed_read_only_replay(self) -> None:
        import contextlib
        import io

        from research_core.cli import main

        event_id = self._capture()
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "traffic",
                    "replay",
                    self.engagement_id,
                    "--event-id",
                    event_id,
                    "--purpose",
                    "cli read-only replay",
                    "--local-lab",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["live_result"]["status"], "COMPLETED")
        self.assertTrue(payload["network_request_sent"])
        self.assertEqual(len(_ReplayHandler.requests), 1)
        self.assertFalse(payload["diff"]["behavior_changed"])

    def test_replay_refuses_redacted_url_and_missing_recovery_plan(self) -> None:
        redacted_id = self._capture(path="/api/orders/5512?token=[redacted]")
        with self.assertRaises(ValueError):
            replay_traffic_event(
                store=self.store,
                evidence_store=self.system["evidence"],
                engagement_id=self.engagement_id,
                event_id=redacted_id,
                purpose="should refuse redacted URL",
                local_lab=True,
            )
        self.assertEqual(_ReplayHandler.requests, [])
        post_id = self._capture(method="POST", path="/api/state", status=200)
        with self.assertRaises(ValueError):
            replay_traffic_event(
                store=self.store,
                evidence_store=self.system["evidence"],
                engagement_id=self.engagement_id,
                event_id=post_id,
                purpose="state change without recovery plan",
                body=b'{"x":1}',
                local_lab=True,
            )
        self.assertEqual(_ReplayHandler.requests, [])

    def test_state_changing_replay_requires_approval_and_delivers_exact_body(self) -> None:
        event_id = self._capture(method="POST", path="/api/state", status=200)
        base_kwargs = {
            "store": self.store,
            "evidence_store": self.system["evidence"],
            "engagement_id": self.engagement_id,
            "event_id": event_id,
            "purpose": "state change replay test",
            "method": "POST",
            "url": self.origin + "/api/state",
            "body": b'{"x":1}',
            "rollback_plan": "delete the replayed test record",
            "local_lab": True,
        }
        pending = replay_traffic_event(**base_kwargs)
        self.assertEqual(pending["live_result"]["status"], "AWAITING_APPROVAL")
        self.assertFalse(pending["network_request_sent"])
        self.assertIsNone(pending["diff"])
        self.assertIsNone(pending["diff_evidence_id"])
        approval_id = str(pending["live_result"]["approval_id"] or "")
        self.assertTrue(approval_id)
        self.assertEqual(_ReplayHandler.requests, [])

        self.store.decide_approval(
            approval_id, approved=True, approver="researcher-1"
        )
        completed = replay_traffic_event(
            **base_kwargs, approval_id=approval_id
        )
        self.assertEqual(completed["live_result"]["status"], "COMPLETED")
        self.assertTrue(completed["network_request_sent"])
        self.assertEqual(len(_ReplayHandler.requests), 1)
        method, _path, _headers, body = _ReplayHandler.requests[0]
        self.assertEqual(method, "POST")
        self.assertEqual(body, b'{"x":1}')
        self.assertTrue(completed["diff"]["behavior_changed"])
        self.assertIn("introduced_content", completed["diff"])
        self.assertFalse(completed["diff"]["introduced_content"].get("values_retained", True))
        self.assertTrue(completed["lead_created"])
        self.assertEqual(
            self.store.get_approval(approval_id)["state"],
            "CONSUMED",
        )

        # Replaying with the consumed approval must not send a second request.
        again = replay_traffic_event(
            **base_kwargs, approval_id=approval_id
        )
        self.assertNotEqual(again["live_result"]["status"], "COMPLETED")
        self.assertFalse(again["network_request_sent"])
        self.assertEqual(len(_ReplayHandler.requests), 1)


if __name__ == "__main__":
    unittest.main()
