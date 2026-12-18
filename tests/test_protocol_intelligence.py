"""Native gRPC/Protobuf and WebSocket protocol intelligence tests."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from research_core.api_intelligence import ApiIntelligenceService
from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.protocol_intelligence import (
    ProtocolIntelligenceService,
    analyze_proto_schema,
    analyze_websocket_transcript,
    detect_protocol_kind,
    protocol_hypothesis_candidates,
    protocol_surface_summary,
    websocket_transcript_from_stream_events,
)
from research_core.store import Store
from research_core.surface_import import SurfaceImportService
from research_core.tool_catalog import ToolCall
from research_core.traffic_analysis import TrafficAnalysis

ORIGIN = "https://api.example.test"

PROTO = '''syntax = "proto3";
package acme.v1;
import "google/api/annotations.proto";
// comment with SECRET_COMMENT must never be retained
message GetUserRequest {
  string user_id = 1;
  string role = 2;
  string avatar_url = 3;
  map<string, string> labels = 4;
  oneof contact { string email = 5; string phone = 6; }
  reserved 9;
  option deprecated = true;
}
message GetUserResponse {
  string id = 1;
  string access_token = 2;
  User user = 3;
}
message User {
  string id = 1;
  string password_hash = 2;
  User manager = 3;
}
service Users {
  rpc GetUser(GetUserRequest) returns (GetUserResponse) {
    option (google.api.http) = { get: "/v1/users/{user_id}" };
  }
  rpc UpdateUser(GetUserRequest) returns (GetUserResponse) {
    option (google.api.http) = { post: "/v1/users/{user_id}" body: "*" };
  }
  rpc Upload(stream GetUserRequest) returns (stream GetUserResponse);
  rpc Search(GetUserRequest) returns (GetUserResponse);
}
'''

INTROSPECTION_FREE_WS = {
    "endpoint": "wss://user:endpoint-password@api.example.test/ws/chat?token=QUERY_SECRET&room=1",
    "handshake": {
        "headers": {
            "Cookie": "session=COOKIE_SECRET",
            "Origin": "https://api.example.test",
        }
    },
    "messages": [
        {
            "direction": "client",
            "data": {
                "action": "createMessage",
                "text": "BODY_SECRET",
                "token": "TOKEN_SECRET",
            },
        },
        {
            "direction": "server",
            "data": {
                "type": "messageCreated",
                "id": "1",
                "content": "SERVER_BODY_SECRET",
            },
        },
        {
            "direction": "client",
            "data": {"action": "deleteMessage", "messageId": "1"},
        },
        {
            "direction": "server",
            "data": {"type": "ack", "request_id": "1"},
        },
    ],
}


class ProtoParserTests(unittest.TestCase):
    def test_services_messages_fields_streaming_and_http_bindings(self) -> None:
        analysis = analyze_proto_schema(PROTO)
        self.assertEqual(analysis["kind"], "proto")
        self.assertEqual(analysis["syntax"], "proto3")
        self.assertEqual(analysis["package"], "acme.v1")
        self.assertEqual(analysis["services"], ["Users"])
        self.assertEqual(analysis["summary"]["operation_count"], 4)
        self.assertEqual(analysis["summary"]["message_count"], 3)
        self.assertEqual(analysis["summary"]["http_binding_count"], 2)
        operations = {
            item["operation_key"]: item for item in analysis["operations"]
        }
        get_user = operations["Users.GetUser"]
        self.assertEqual(get_user["method"], "GET")
        self.assertEqual(get_user["path"], "/v1/users/{user_id}")
        self.assertEqual(get_user["operation_class"], "READ_ONLY")
        self.assertFalse(get_user["streaming"])
        self.assertIn("http_transcoding_binding", get_user["risk_indicators"])
        self.assertIn("mass_assignment_fields", get_user["risk_indicators"])
        self.assertIn("sensitive_response_fields", get_user["risk_indicators"])
        self.assertIn("argument_sink_candidate", get_user["risk_indicators"])
        self.assertIn("role", get_user["privileged_fields"])
        self.assertIn("avatar_url", get_user["sink_inputs"])
        self.assertIn(
            "access_token",
            get_user["sensitive_output_fields"],
        )
        self.assertTrue(
            any(
                field["name"] == "labels" and field["type"].startswith("map<")
                for field in get_user["input_fields"]
            )
        )
        self.assertTrue(
            any(
                field.get("oneof") == "contact" and field["name"] == "email"
                for field in get_user["input_fields"]
            )
        )
        update = operations["Users.UpdateUser"]
        self.assertEqual(update["operation_class"], "STATE_CHANGING")
        self.assertIn("state_changing_rpc", update["risk_indicators"])
        upload = operations["Users.Upload"]
        self.assertTrue(upload["client_streaming"])
        self.assertTrue(upload["server_streaming"])
        self.assertIn("bidirectional_streaming", upload["risk_indicators"])
        self.assertEqual(upload["path"], "/acme.v1.Users/Upload")
        search = operations["Users.Search"]
        self.assertEqual(search["operation_class"], "READ_ONLY")
        self.assertEqual(search["method"], "POST")
        self.assertTrue(
            any(
                item["source_type"] == "GetUserResponse"
                and item["target_type"] == "User"
                for item in analysis["resource_relationships"]
            )
        )
        blob = json.dumps(analysis)
        self.assertNotIn("SECRET_COMMENT", blob)
        self.assertNotIn("password_hash_value", blob)

    def test_recursive_messages_are_bounded_and_crashing_inputs_refused(self) -> None:
        recursive = '''
        message Node { Node child = 1; string value = 2; }
        service Nodes { rpc Get(Node) returns (Node); }
        '''
        analysis = analyze_proto_schema(recursive)
        self.assertEqual(analysis["summary"]["operation_count"], 1)
        self.assertLessEqual(len(analysis["operations"][0]["input_fields"]), 12)
        with self.assertRaises(ValueError):
            analyze_proto_schema("syntax = \"proto3\"; message Broken { /* unterminated")

    def test_detection_and_unsupported_inputs(self) -> None:
        self.assertEqual(
            detect_protocol_kind(PROTO.encode(), name="users.proto"), "proto"
        )
        self.assertEqual(
            detect_protocol_kind(
                json.dumps(INTROSPECTION_FREE_WS).encode(), name="ws.json"
            ),
            "websocket_transcript",
        )
        self.assertEqual(
            detect_protocol_kind(b"not a protocol", name="notes.txt"), ""
        )


class WebSocketAnalysisTests(unittest.TestCase):
    def test_message_flow_model_is_bounded_and_never_returns_values(self) -> None:
        analysis = analyze_websocket_transcript(INTROSPECTION_FREE_WS)
        self.assertEqual(analysis["kind"], "websocket")
        self.assertEqual(analysis["format"], "websocket_transcript")
        self.assertEqual(analysis["endpoint_path"], "/ws/chat")
        self.assertEqual(analysis["query_parameter_names"], ["token", "room"])
        self.assertEqual(analysis["summary"]["message_count"], 4)
        self.assertEqual(analysis["summary"]["client_messages"], 2)
        self.assertEqual(analysis["summary"]["server_messages"], 2)
        self.assertEqual(analysis["summary"]["message_type_count"], 4)
        self.assertEqual(analysis["summary"]["transition_count"], 3)
        self.assertEqual(analysis["summary"]["state_changing_client_type_count"], 2)
        self.assertEqual(analysis["summary"]["sensitive_field_count"], 1)
        self.assertEqual(analysis["summary"]["correlation_id_messages"], 2)
        self.assertTrue(analysis["summary"]["handshake_auth_observed"])
        self.assertIn("state_changing_client_message", analysis["risk_indicators"])
        self.assertIn("sensitive_fields", analysis["risk_indicators"])
        self.assertIn("query_credential_in_endpoint", analysis["risk_indicators"])
        self.assertIn("multi_message_flow", analysis["risk_indicators"])
        self.assertEqual(
            analysis["state_changing_client_types"],
            ["createMessage", "deleteMessage"],
        )
        self.assertEqual(analysis["sensitive_fields"], ["token"])
        message_types = {
            item["message_type"]: item for item in analysis["message_types"]
        }
        self.assertEqual(message_types["createMessage"]["directions"], ["CLIENT"])
        self.assertEqual(message_types["ack"]["directions"], ["SERVER"])
        self.assertTrue(message_types["createMessage"]["state_changing"])
        self.assertEqual(
            analysis["transitions"][0],
            {
                "from_type": "createMessage",
                "to_type": "messageCreated",
                "direction_pair": "CLIENT->SERVER",
                "count": 1,
            },
        )
        self.assertTrue(analysis["flow_sha256"])
        blob = json.dumps(analysis)
        for secret in (
            "endpoint-password",
            "QUERY_SECRET",
            "COOKIE_SECRET",
            "BODY_SECRET",
            "TOKEN_SECRET",
            "SERVER_BODY_SECRET",
            "session=",
        ):
            self.assertNotIn(secret, blob)
        self.assertEqual(
            analysis["flow_sha256"],
            analyze_websocket_transcript(INTROSPECTION_FREE_WS)["flow_sha256"],
        )

    def test_handshake_without_declared_auth_is_flagged_as_candidate(self) -> None:
        transcript = {
            "endpoint": "/ws/events",
            "handshake": {"headers": []},
            "messages": [
                {"direction": "client", "data": {"type": "ping"}},
                {"direction": "server", "data": {"type": "pong"}},
            ],
        }
        analysis = analyze_websocket_transcript(transcript)
        self.assertIn("handshake_without_declared_auth", analysis["risk_indicators"])
        self.assertFalse(analysis["summary"]["handshake_auth_observed"])
        with self.assertRaises(ValueError):
            analyze_websocket_transcript({"endpoint": "/ws", "messages": []})
        with self.assertRaises(ValueError):
            analyze_websocket_transcript({"endpoint": "ftp://x/ws", "messages": [{}]})

    def test_stream_events_adapter_and_traffic_analysis(self) -> None:
        events = [
            {
                "stream_kind": "WEBSOCKET",
                "stream_url": "https://api.example.test/ws/notifications",
                "direction": "OPEN",
                "payload_json": "{}",
            },
            {
                "stream_kind": "WEBSOCKET",
                "stream_url": "https://api.example.test/ws/notifications",
                "direction": "SENT",
                "payload_json": '{"action":"subscribe","channel":"alerts"}',
            },
            {
                "stream_kind": "WEBSOCKET",
                "stream_url": "https://api.example.test/ws/notifications",
                "direction": "RECEIVED",
                "payload_json": '{"event":"notification","token":"SECRET_WS"}',
            },
        ]
        transcript = websocket_transcript_from_stream_events(events)
        analysis = analyze_websocket_transcript(transcript)
        self.assertEqual(analysis["endpoint_path"], "/ws/notifications")
        self.assertEqual(analysis["summary"]["message_count"], 3)
        self.assertNotIn("SECRET_WS", json.dumps(analysis))
        self.assertIn("subscribe", analysis["state_changing_client_types"])


class ProtocolServiceIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "protocol-intel",
            [ScopeRule.from_origin(ORIGIN, source_reference="local test")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = ProtocolIntelligenceService(
            self.store, self.system["evidence"]
        )

    def _write(self, name: str, body: str | bytes) -> Path:
        path = self.root / name
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(body, encoding="utf-8")
        return path

    def test_proto_import_correlation_hypotheses_cli_and_tool(self) -> None:
        session = self.store.create_browser_session(
            self.engagement_id, label="proto-capture"
        )
        self.store.add_browser_traffic_event(
            str(session["session_id"]),
            page_url=ORIGIN + "/app",
            request_method="GET",
            request_url=ORIGIN + "/v1/users/42?debug=1",
            status=200,
            initiator="browser-navigation",
            request={"method": "GET", "headers": ""},
            response={"status": 200, "content_type": "application/json", "body": "{}"},
        )
        path = self._write("users.proto", PROTO)
        summary = SurfaceImportService(
            self.store, self.system["evidence"]
        ).import_artifact(
            self.engagement_id,
            path=path,
            base_url=ORIGIN,
            label="users-proto",
        )
        self.assertEqual(summary["formats"], ["proto"])
        self.assertEqual(summary["features_mapped"], 4)
        self.assertEqual(summary["api_intelligence"]["schema_kind"], "proto")
        self.assertGreaterEqual(summary["api_intelligence"]["leads_created"], 4)
        self.assertGreaterEqual(
            summary["api_intelligence"]["correlation"]["matched_endpoint_count"], 1
        )
        schema_records = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if item["evidence_type"] == "PROTO_SCHEMA_SUMMARY"
        ]
        self.assertEqual(len(schema_records), 1)
        schema_raw = self.system["evidence"].read_verified(
            str(schema_records[0]["evidence_id"]),
            accessor="test",
            purpose="proto schema",
        )
        self.assertNotIn(b"SECRET_COMMENT", schema_raw)
        feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "gRPC Users.UpdateUser"
        )
        payload = json.loads(
            self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="test",
                purpose="proto operation",
            )
        )
        self.assertEqual(payload["api_intelligence"]["kind"], "proto_operation")
        self.assertEqual(
            payload["api_intelligence"]["operation"]["operation_class"],
            "STATE_CHANGING",
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        proto_hypotheses = [
            item
            for item in generated
            if "protocol-intelligence-grpc" in str(item.get("claim_scope_json") or "")
        ]
        self.assertGreaterEqual(len(proto_hypotheses), 3)
        for hypothesis in proto_hypotheses:
            self.assertEqual(hypothesis["lifecycle"], "NEEDS_CONTEXT")
            scope = json.loads(str(hypothesis["claim_scope_json"]))
            self.assertIn("protocol-intelligence-grpc", str(scope["source"]))
        leads = self.store.list_leads(self.engagement_id)
        state_lead = next(
            item
            for item in leads
            if item["category"] == "GRPC_STATE_CHANGING_RPC"
            and "Users.UpdateUser" in str(item["title"])
        )
        self.assertEqual(state_lead["lead_lifecycle"], "HYPOTHESIS")
        self.assertTrue(
            self.store.list_lead_hypotheses(str(state_lead["lead_id"]))
        )
        report = ApiIntelligenceService(
            self.store, self.system["evidence"]
        ).attack_surface_report(self.engagement_id)
        self.assertEqual(len(report["protocol_summaries"]), 1)
        self.assertEqual(report["protocol_summaries"][0]["kind"], "proto")
        token = self.system["identity_authority"].issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )
        arguments = {"evidence_id": str(schema_records[0]["evidence_id"])}
        grant = self.system["tool_catalog"].issue_grant(
            identity_token=token,
            engagement_id=self.engagement_id,
            tool_name="api_surface_lookup",
            arguments=arguments,
        )
        result = self.system["tool_catalog"].call(
            ToolCall(
                engagement_id=self.engagement_id,
                tool_name="api_surface_lookup",
                purpose="inspect proto schema",
                authorization_reference="protocol-test",
                grant_id=grant,
                identity_token=token,
                arguments=arguments,
            )
        )
        self.assertEqual(result.status, "COMPLETED")
        self.assertEqual(result.data["kind"], "proto")
        self.assertEqual(result.data["operation_count"], 4)
        self.assertTrue(
            any("Users.UpdateUser" in str(item["key"]) for item in result.data["operations"])
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "context",
                    "report",
                    self.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        cli_report = json.loads(output.getvalue())
        self.assertEqual(len(cli_report["protocol_summaries"]), 1)

    def test_websocket_import_hypotheses_and_stream_evidence_bridge(self) -> None:
        path = self._write("ws.json", json.dumps(INTROSPECTION_FREE_WS))
        summary = SurfaceImportService(
            self.store, self.system["evidence"]
        ).import_artifact(
            self.engagement_id,
            path=path,
            base_url=ORIGIN,
            label="ws-capture",
        )
        self.assertEqual(summary["formats"], ["websocket"])
        self.assertEqual(summary["features_mapped"], 1)
        self.assertEqual(summary["api_intelligence"]["schema_kind"], "websocket")
        self.assertGreaterEqual(summary["api_intelligence"]["leads_created"], 4)
        evidence_records = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if item["evidence_type"] == "WEBSOCKET_FLOW_MODEL"
        ]
        self.assertEqual(len(evidence_records), 1)
        model_raw = self.system["evidence"].read_verified(
            str(evidence_records[0]["evidence_id"]),
            accessor="test",
            purpose="websocket model",
        )
        for secret in (
            b"QUERY_SECRET",
            b"COOKIE_SECRET",
            b"BODY_SECRET",
            b"TOKEN_SECRET",
            b"endpoint-password",
        ):
            self.assertNotIn(secret, model_raw)
        feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "WebSocket /ws/chat"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        ws_hypotheses = [
            item
            for item in generated
            if "protocol-intelligence-websocket" in str(item.get("claim_scope_json") or "")
        ]
        self.assertGreaterEqual(len(ws_hypotheses), 4)
        for hypothesis in ws_hypotheses:
            self.assertEqual(hypothesis["lifecycle"], "NEEDS_CONTEXT")
        leads = [
            item
            for item in self.store.list_leads(self.engagement_id)
            if str(item["category"]).startswith("WEBSOCKET_")
        ]
        self.assertTrue(leads)
        self.assertTrue(any(item["lead_lifecycle"] == "HYPOTHESIS" for item in leads))

        # Persisted browser_stream_events bridge.
        session = self.store.create_browser_session(
            self.engagement_id, label="stream-session"
        )
        session_id = str(session["session_id"])
        for kind, direction, payload in (
            ("WEBSOCKET", "OPEN", {"fixture": True}),
            ("WEBSOCKET", "SENT", {"action": "subscribe", "channel": "alerts"}),
            ("WEBSOCKET", "RECEIVED", {"event": "notification", "content": "SECRET_STREAM_BODY"}),
        ):
            self.store.add_browser_stream_event(
                session_id,
                stream_kind=kind,
                stream_url=ORIGIN + "/ws/live",
                direction=direction,
                payload=payload,
            )
        stream_summary = self.service.ingest_stream_events(
            self.engagement_id,
            session_id,
            base_url=ORIGIN,
            label="stream-bridge",
        )
        self.assertEqual(stream_summary["formats"], ["websocket"])
        self.assertEqual(stream_summary["api_intelligence"]["endpoint_path"], "/ws/live")
        traffic = TrafficAnalysis(self.store).analyze(self.engagement_id)
        self.assertTrue(traffic["streams"])
        self.assertTrue(
            any(item["endpoint_path"] == "/ws/live" for item in traffic["streams"])
        )
        self.assertNotIn("SECRET_STREAM_BODY", json.dumps(traffic))

        # CLI import-stream path.
        cli_output = io.StringIO()
        with contextlib.redirect_stdout(cli_output):
            code = main(
                [
                    "context",
                    "import-stream",
                    self.engagement_id,
                    session_id,
                    "--base-url",
                    ORIGIN,
                    "--label",
                    "cli stream",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        cli_payload = json.loads(cli_output.getvalue())
        self.assertEqual(cli_payload["formats"], ["websocket"])

    def test_import_requires_base_url_and_scope(self) -> None:
        for name, body in (
            ("x.proto", PROTO),
            ("x.json", json.dumps(INTROSPECTION_FREE_WS)),
        ):
            path = self._write(name, body)
            with self.assertRaises(ValueError):
                SurfaceImportService(
                    self.store, self.system["evidence"]
                ).import_artifact(
                    self.engagement_id,
                    path=path,
                    base_url="",
                    label="missing-base",
                )
            with self.assertRaises(PermissionError):
                SurfaceImportService(
                    self.store, self.system["evidence"]
                ).import_artifact(
                    self.engagement_id,
                    path=path,
                    base_url="https://out-of-scope.example.test",
                    label="oos",
                )

    def test_proto_hypothesis_candidates_are_empty_for_other_payloads(self) -> None:
        self.assertEqual(
            protocol_hypothesis_candidates({"api_intelligence": {"kind": "openapi_operation"}}, feature_name="x"),
            [],
        )
        self.assertEqual(protocol_hypothesis_candidates({}, feature_name="x"), [])

    def test_protocol_surface_summary_empty_for_clean_engagement(self) -> None:
        summary = protocol_surface_summary(
            self.store, self.system["evidence"], self.engagement_id
        )
        self.assertEqual(summary, {"protocol_summaries": [], "websocket_flows": []})


if __name__ == "__main__":
    unittest.main()
