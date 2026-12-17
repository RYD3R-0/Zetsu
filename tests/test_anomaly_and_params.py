"""Advisory response-anomaly and parameter-semantic analysis."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.anomaly import detect_response_anomalies, summarize_response
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.parameter_intel import (
    analyze_parameters,
    classify_parameter,
    name_type_hint,
    probe_suggestions,
)
from research_core.store import Store


class ParameterIntelTests(unittest.TestCase):
    def test_value_types_are_classified_without_retaining_values(self) -> None:
        cases = {
            "12345": "integer",
            "3.14": "number",
            "123e4567-e89b-12d3-a456-426614174000": "uuid",
            "user@example.test": "email",
            "https://example.test/callback": "url",
            "127.0.0.1": "ip",
            "2026-12-17": "date",
            "yes": "boolean",
            "open": "enum",
            "a" * 40: "hex",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop": "jwt",
        }
        for value, expected in cases.items():
            with self.subTest(value=value):
                entry = classify_parameter("field", value)
                self.assertEqual(entry["value_type"], expected)
                self.assertFalse(entry["value_retained"])
                self.assertNotIn(value, json.dumps(entry))

    def test_name_hints_and_secret_values_are_never_echoed(self) -> None:
        self.assertEqual(name_type_hint("account_id"), "identifier")
        self.assertEqual(name_type_hint("redirect_uri"), "url")
        self.assertEqual(name_type_hint("is_admin"), "boolean")
        self.assertEqual(name_type_hint("csrf_token"), "secret")
        secret = classify_parameter("password", "hunter2-super-secret")
        self.assertEqual(secret["type"], "secret")
        self.assertEqual(secret["value_type"], "secret")
        self.assertNotIn("hunter2", json.dumps(secret))
        rows = analyze_parameters(
            [("limit", "10"), ("limit", "20"), ("next", "/home"), ("", "x")]
        )
        self.assertEqual([row["name"] for row in rows], ["limit", "next"])
        self.assertEqual(rows[0]["type"], "integer")
        self.assertEqual(rows[1]["type"], "url")
        for suggestion in probe_suggestions("uuid"):
            self.assertTrue(suggestion["advisory_only"])
            self.assertFalse(suggestion["execution_authorized"])


class ResponseAnomalyTests(unittest.TestCase):
    def test_status_content_type_and_length_outliers_are_flagged(self) -> None:
        records = []
        for index in range(3):
            records.append(
                {
                    "key": ("GET", "/api/items/{id}"),
                    "event_id": f"base-{index}",
                    "method": "GET",
                    "template": "/api/items/{id}",
                    "response": {
                        "status": 200,
                        "content_type": "application/json",
                        "body": "x" * 100,
                    },
                }
            )
        records.extend(
            [
                {
                    "key": ("GET", "/api/items/{id}"),
                    "event_id": "outlier-status",
                    "method": "GET",
                    "template": "/api/items/{id}",
                    "response": {
                        "status": 403,
                        "content_type": "application/json",
                        "body": "x" * 100,
                    },
                },
                {
                    "key": ("GET", "/api/items/{id}"),
                    "event_id": "outlier-length",
                    "method": "GET",
                    "template": "/api/items/{id}",
                    "response": {
                        "status": 200,
                        "content_type": "application/json",
                        "body": "y" * 800,
                    },
                },
            ]
        )
        report = detect_response_anomalies(records)
        found = {item["event_id"]: item for item in report["anomalies"]}
        self.assertIn("outlier-status", found)
        self.assertIn("outlier-length", found)
        self.assertTrue(found["outlier-status"]["advisory_only"])
        self.assertTrue(
            any("status 403" in reason for reason in found["outlier-status"]["reasons"])
        )
        self.assertTrue(
            any("body length" in reason for reason in found["outlier-length"]["reasons"])
        )

    def test_small_groups_are_not_baselined_and_bad_responses_are_ignored(self) -> None:
        report = detect_response_anomalies(
            [
                {
                    "key": ("GET", "/one"),
                    "response": {"status": 200, "content_type": "text/html"},
                },
                {"key": ("GET", "/one"), "response": "not-a-response"},
                {"key": ("GET", "/empty"), "response": None},
            ],
            min_baseline=2,
        )
        self.assertEqual(report["anomalies"], [])
        self.assertEqual(report["baselined_groups"], 0)
        self.assertEqual(report["groups"], 1)
        summary = summarize_response(
            {
                "status": 200,
                "headers": {"Content-Type": "text/html; charset=utf-8"},
                "body": "<html>hello world</html>",
                "location": "/next",
            }
        )
        self.assertEqual(summary["content_type"], "text/html")
        self.assertGreater(summary["length"], 0)
        self.assertEqual(summary["location"], "/next")


class TrafficAnalysisIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "traffic-intel",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.system = build_mock_system(self.store, self.root)

    def test_analyze_reports_anomalies_and_parameter_types_without_values(self) -> None:
        session = self.store.create_browser_session(
            self.engagement_id, label="capture"
        )
        session_id = str(session["session_id"])
        for index in range(3):
            self.store.add_browser_traffic_event(
                session_id,
                page_url="https://app.example.test/app",
                request_method="GET",
                request_url=(
                    "https://app.example.test/api/orders?"
                    f"page={index + 1}&email=user{index}@example.test&token=SECRET_VALUE"
                ),
                status=200,
                initiator="fetch",
                request={
                    "method": "GET",
                    "params": {"redirect_uri": "https://app.example.test/after"},
                },
                response={
                    "status": 200,
                    "content_type": "application/json",
                    "body": "a" * 120,
                },
            )
        self.store.add_browser_traffic_event(
            session_id,
            page_url="https://app.example.test/app",
            request_method="GET",
            request_url=(
                "https://app.example.test/api/orders?"
                "page=999&email=other@example.test&token=OTHER_SECRET"
            ),
            status=500,
            initiator="fetch",
            request={"method": "GET"},
            response={
                "status": 500,
                "content_type": "text/html",
                "body": "error" * 400,
            },
        )
        report = self.system["traffic_analysis"].analyze(self.engagement_id)
        self.assertGreaterEqual(report["anomaly_count"], 1)
        anomalous = report["anomalies"][0]
        self.assertTrue(anomalous["advisory_only"])
        self.assertIn(anomalous["status"], {500, 200})
        profile = next(
            row
            for row in report["parameters"]
            if row["method"] == "GET"
            and row["template"].startswith("/api/orders")
            and any(item["name"] == "email" for item in row["parameters"])
        )
        by_name = {item["name"]: item for item in profile["parameters"]}
        self.assertEqual(by_name["page"]["type"], "integer")
        self.assertEqual(by_name["email"]["type"], "email")
        self.assertEqual(by_name["token"]["type"], "secret")
        self.assertEqual(by_name["redirect_uri"]["type"], "url")
        for item in profile["parameters"]:
            self.assertFalse(item["value_retained"])
        serialized = json.dumps(report, sort_keys=True)
        self.assertNotIn("SECRET_VALUE", serialized)
        self.assertNotIn("OTHER_SECRET", serialized)
        self.assertNotIn("user0@example.test", serialized)
        events = self.store.list_system_events(self.engagement_id)
        analyzed = [
            event for event in events if event["event_type"] == "BROWSER_TRAFFIC_ANALYZED"
        ]
        self.assertTrue(analyzed)
        payload = json.loads(str(analyzed[-1]["payload_json"]))
        self.assertGreaterEqual(payload["anomaly_count"], 1)

    def test_cli_traffic_analyze_prints_report(self) -> None:
        import contextlib
        import io

        from research_core.cli import main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "traffic",
                    "analyze",
                    self.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["engagement_id"], self.engagement_id)
        self.assertIn("anomalies", report)
        self.assertIn("parameters", report)


if __name__ == "__main__":
    unittest.main()
