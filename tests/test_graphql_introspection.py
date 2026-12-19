"""Governed GraphQL introspection preparation, approval and schema import."""
from __future__ import annotations

import contextlib
import http.server
import io
import json
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path

from research_core.cli import main
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.graphql_introspection import (
    GRAPHQL_INTROSPECTION_OPERATION,
    GraphQLIntrospectionService,
    build_introspection_body,
    prepare_introspection,
)
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_INTROSPECTION = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": {"name": "Mutation"},
            "subscriptionType": None,
            "directives": [],
            "types": [
                {
                    "kind": "OBJECT",
                    "name": "Query",
                    "fields": [
                        {
                            "name": "account",
                            "args": [],
                            "type": {"kind": "OBJECT", "name": "Account"},
                        }
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Mutation",
                    "fields": [
                        {
                            "name": "setRole",
                            "args": [
                                {
                                    "name": "userId",
                                    "type": {"kind": "SCALAR", "name": "ID"},
                                }
                            ],
                            "type": {"kind": "OBJECT", "name": "Account"},
                        }
                    ],
                },
                {
                    "kind": "OBJECT",
                    "name": "Account",
                    "fields": [
                        {
                            "name": "id",
                            "args": [],
                            "type": {"kind": "SCALAR", "name": "ID"},
                        },
                        {
                            "name": "secret",
                            "args": [],
                            "type": {"kind": "SCALAR", "name": "String"},
                        },
                    ],
                },
            ],
        }
    }
}


class _GraphQLHandler(http.server.BaseHTTPRequestHandler):
    mode = "introspection"
    requests: list[tuple[str, str, dict[str, str], bytes]] = []
    lock = threading.Lock()

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        with type(self).lock:
            type(self).requests.append(
                (self.command, self.path, dict(self.headers), body)
            )
        if type(self).mode == "non-introspection":
            payload = {"data": {"hello": "world"}}
        else:
            payload = _INTROSPECTION
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args: object) -> None:
        return


class _ThreadingServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class GraphQLIntrospectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.server = _ThreadingServer(("127.0.0.1", 0), _GraphQLHandler)
        cls.origin = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.url = cls.origin + "/graphql"
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        _GraphQLHandler.requests = []
        _GraphQLHandler.mode = "introspection"
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "graphql-introspection",
            [ScopeRule.from_origin(self.origin, source_reference="local test")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="GraphQL Lab",
            source_reference="local test",
            text="# GraphQL Lab\n## In scope\n- 127.0.0.1\n## Rules\n"
            "- GET and POST requests are permitted\n- 6000 requests per minute\n",
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="local loopback GraphQL introspection test",
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = GraphQLIntrospectionService(
            self.store, self.system["evidence"]
        )

    def test_request_builder_plan_is_stable_and_credential_safe(self) -> None:
        body = build_introspection_body()
        payload = json.loads(body)
        self.assertEqual(payload["operationName"], GRAPHQL_INTROSPECTION_OPERATION)
        self.assertIn("__schema", payload["query"])
        self.assertIn("fragment TypeRef on __Type", payload["query"])
        plan = self.service.prepare(
            url=self.url,
            headers=(("Authorization", "Bearer SUPER_SECRET"),),
        )
        self.assertEqual(plan["method"], "POST")
        self.assertEqual(plan["path"], "/graphql")
        self.assertFalse(plan["network_request_sent"])
        self.assertFalse(plan["approval_created"])
        self.assertEqual(plan["body_sha256"], prepare_introspection(self.url)["body_sha256"])
        self.assertIn(
            {"name": "Authorization", "value_present": True},
            plan["headers"],
        )
        self.assertNotIn("SUPER_SECRET", json.dumps(plan))

    def test_approval_bound_cli_prepare_only_never_sends_request(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "live",
                    "graphql-introspect",
                    "--url",
                    self.url,
                    "--header",
                    "Authorization: Bearer SUPER_SECRET",
                    "--prepare-only",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["method"], "POST")
        self.assertFalse(payload["network_request_sent"])
        self.assertNotIn("SUPER_SECRET", output.getvalue())
        self.assertEqual(_GraphQLHandler.requests, [])

    def test_approval_required_then_executes_once_and_imports_schema(self) -> None:
        pending = self.service.execute(
            self.engagement_id,
            url=self.url,
            local_lab=True,
            label="introspection test",
        )
        self.assertEqual(pending["status"], "AWAITING_APPROVAL")
        self.assertFalse(pending["network_request_sent"])
        self.assertFalse(pending["schema_imported"])
        self.assertEqual(_GraphQLHandler.requests, [])
        approval_id = str(pending.get("approval_id") or "")
        self.assertTrue(approval_id)

        self.store.decide_approval(
            approval_id, approved=True, approver="researcher-1"
        )
        completed = self.service.execute(
            self.engagement_id,
            url=self.url,
            local_lab=True,
            approval_id=approval_id,
            label="introspection test",
        )
        self.assertEqual(completed["status"], "COMPLETED")
        self.assertTrue(completed["network_request_sent"])
        self.assertEqual(len(_GraphQLHandler.requests), 1)
        method, path, _headers, raw_body = _GraphQLHandler.requests[0]
        self.assertEqual((method, path), ("POST", "/graphql"))
        sent = json.loads(raw_body)
        self.assertEqual(sent["operationName"], GRAPHQL_INTROSPECTION_OPERATION)
        self.assertIn("__schema", sent["query"])
        self.assertTrue(completed["schema_imported"])
        imported = completed["introspection_import"]
        self.assertEqual(imported["formats"], ["graphql"])
        self.assertTrue(imported["api_intelligence"]["introspection_available"])
        self.assertEqual(
            imported["api_intelligence"]["source_evidence_id"],
            completed["evidence_id"],
        )
        features = {
            str(item["name"]) for item in self.store.list_features(self.engagement_id)
        }
        self.assertIn("GraphQL mutation setRole", features)
        self.assertIn("GraphQL query account", features)
        self.assertEqual(
            self.store.get_approval(approval_id)["state"],
            "CONSUMED",
        )
        self.assertTrue(
            self.store.list_system_events(
                self.engagement_id, event_type="GRAPHQL_INTROSPECTION_COMPLETED"
            )
        )
        # Reusing the consumed approval does not send another request.
        again = self.service.execute(
            self.engagement_id,
            url=self.url,
            local_lab=True,
            approval_id=approval_id,
            label="introspection test",
        )
        self.assertNotEqual(again["status"], "COMPLETED")
        self.assertFalse(again["network_request_sent"])
        self.assertEqual(len(_GraphQLHandler.requests), 1)

    def test_non_introspection_response_is_imported_only_as_failed_import(self) -> None:
        _GraphQLHandler.mode = "non-introspection"
        pending = self.service.execute(
            self.engagement_id, url=self.url, local_lab=True
        )
        approval_id = str(pending.get("approval_id") or "")
        self.store.decide_approval(
            approval_id, approved=True, approver="researcher-1"
        )
        completed = self.service.execute(
            self.engagement_id,
            url=self.url,
            local_lab=True,
            approval_id=approval_id,
        )
        self.assertEqual(completed["status"], "COMPLETED")
        self.assertFalse(completed["schema_imported"])
        self.assertEqual(completed["schema_import_error"], "ValueError")
        self.assertEqual(len(_GraphQLHandler.requests), 1)
        self.assertFalse(self.store.list_features(self.engagement_id))


if __name__ == "__main__":
    unittest.main()
