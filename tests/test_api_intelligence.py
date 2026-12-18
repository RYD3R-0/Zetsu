"""API intelligence: schema analysis, correlation, leads, hypotheses, tools."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.api_intelligence import (
    ApiIntelligenceService,
    analyze_graphql_introspection,
    analyze_graphql_sdl,
    analyze_openapi_schema,
    analyze_schema_bytes,
    api_hypothesis_candidates,
    correlate_observed,
    detect_schema_kind,
)
from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.store import Store
from research_core.surface_import import SurfaceImportService
from research_core.tool_catalog import ToolCall

_OPENAPI = {
    "openapi": "3.1.0",
    "info": {"title": "Acme API", "version": "2.3"},
    "servers": [
        {
            "url": "https://api.example.test/v2",
            "description": "production server",
        }
    ],
    "components": {
        "securitySchemes": {
            "bearer": {"type": "http", "scheme": "bearer"},
            "apiKeyQuery": {"type": "apiKey", "in": "query", "name": "api_key"},
        },
        "schemas": {
            "Member": {
                "type": "object",
                "properties": {
                    "id": {"type": "string"},
                    "role": {"type": "string"},
                    "password_hash": {"type": "string"},
                },
                "required": ["id"],
            }
        },
    },
    "security": [{"bearer": []}],
    "paths": {
        "/orgs/{org_id}/members/{member_id}": {
            "parameters": [
                {"name": "org_id", "in": "path", "required": True, "schema": {"type": "string"}},
                {"name": "member_id", "in": "path", "required": True, "schema": {"type": "string"}},
            ],
            "get": {
                "operationId": "getMember",
                "tags": ["Members"],
                "parameters": [
                    {"name": "expand", "in": "query", "schema": {"type": "string"}}
                ],
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/Member"}
                            }
                        },
                    }
                },
            },
            "post": {
                "operationId": "updateMember",
                "security": [],
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "allOf": [
                                    {"$ref": "#/components/schemas/Member"},
                                    {
                                        "type": "object",
                                        "properties": {
                                            "redirect_url": {"type": "string"},
                                            "is_admin": {"type": "boolean"},
                                        },
                                    },
                                ]
                            }
                        }
                    },
                },
                "responses": {"201": {"description": "created"}},
            },
        },
        "/search": {
            "get": {
                "security": [{"apiKeyQuery": []}],
                "parameters": [
                    {"name": "api_key", "in": "query", "schema": {"type": "string"}},
                    {"name": "q", "in": "query", "schema": {"type": "string"}},
                ],
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "access_token": {"type": "string"},
                                        "items": {"type": "array", "items": {"type": "string"}},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
        "/uploads": {
            "post": {
                "deprecated": True,
                "security": [],
                "requestBody": {
                    "content": {
                        "multipart/form-data": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "file": {"type": "string", "format": "binary"},
                                    "description": {"type": "string"},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
}


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = "https://api.example.test"
        engagement = self.store.create_engagement(
            "api-intel",
            [ScopeRule.from_origin(self.origin, source_reference="local test")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = ApiIntelligenceService(
            self.store, self.system["evidence"]
        )

    def _write(self, name: str, body: str | bytes) -> Path:
        path = self.root / name
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(body, encoding="utf-8")
        return path


class OpenApiAnalysisTests(unittest.TestCase):
    def test_operations_parameters_schemas_security_and_relationships(self) -> None:
        analysis = analyze_openapi_schema(_OPENAPI, base_url="https://api.example.test/v2")
        self.assertEqual(analysis["kind"], "openapi")
        self.assertEqual(analysis["api_version"], "2.3")
        self.assertEqual(analysis["version_hints"], ["v2"])
        self.assertEqual(analysis["environments"][0]["url"], "https://api.example.test/v2")
        self.assertIn("bearer", analysis["security_schemes"])
        self.assertIn("apiKeyQuery", analysis["security_schemes"])
        operations = {
            item["operation_key"]: item for item in analysis["operations"]
        }
        get_member = operations["GET /v2/orgs/{org_id}/members/{member_id}"]
        self.assertFalse(get_member["appears_public"])
        self.assertEqual(get_member["auth_requirement"], "INHERITS_GLOBAL")
        locations = {
            (param["name"], param["location"])
            for param in get_member["parameters"]
        }
        self.assertTrue(
            {
                ("org_id", "path"),
                ("member_id", "path"),
                ("expand", "query"),
            }
            <= locations
        )
        response_fields = {
            field["name"]
            for response in get_member["responses"]
            for field in response["fields"]
        }
        self.assertIn("role", response_fields)
        self.assertIn("password_hash", response_fields)
        post_member = operations["POST /v2/orgs/{org_id}/members/{member_id}"]
        self.assertTrue(post_member["appears_public"])
        self.assertEqual(post_member["auth_requirement"], "EXPLICIT_PUBLIC")
        self.assertEqual(post_member["operation_class"], "STATE_CHANGING")
        self.assertIn("public_state_change", post_member["risk_indicators"])
        self.assertIn("mass_assignment_fields", post_member["risk_indicators"])
        self.assertIn("redirect_parameter", post_member["risk_indicators"])
        self.assertIn(
            "is_admin",
            post_member["risk_details"]["privileged_fields"],
        )
        request_fields = {
            field["name"]
            for field in post_member["request_body"]["fields"]
        }
        self.assertIn("role", request_fields)
        self.assertIn("is_admin", request_fields)
        self.assertTrue(
            any(
                item["parent_resource"] == "orgs"
                and item["child_resource"] == "members"
                for item in analysis["resource_relationships"]
            ),
            analysis["resource_relationships"],
        )
        search = operations["GET /v2/search"]
        self.assertFalse(search["appears_public"])
        self.assertIn("auth_in_query", search["risk_indicators"])
        self.assertIn("sensitive_response_fields", search["risk_indicators"])
        upload = operations["POST /v2/uploads"]
        self.assertTrue(upload["deprecated"])
        self.assertIn("file_upload", upload["risk_indicators"])

    def test_server_credentials_and_schema_examples_are_not_retained(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Secret API", "version": "1"},
            "servers": [
                {
                    "url": "https://user:server-secret@api.example.test/v1?token=query-secret",
                    "description": "server",
                }
            ],
            "paths": {
                "/token/{token}": {
                    "post": {
                        "security": [],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "password": {
                                                "type": "string",
                                                "example": "schema-example-secret",
                                            }
                                        },
                                    }
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        analysis = analyze_openapi_schema(spec, base_url="")
        blob = json.dumps(analysis)
        for secret in (
            "server-secret",
            "query-secret",
            "schema-example-secret",
        ):
            self.assertNotIn(secret, blob)
        self.assertEqual(analysis["servers"][0]["url"], "https://api.example.test/v1")
        self.assertIn("password", blob)

    def test_local_refs_and_allof_are_bounded_without_external_dereference(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://api.example.test"}],
            "paths": {
                "/items": {
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "allOf": [
                                            {"type": "object", "properties": {"name": {"type": "string"}}},
                                            {"$ref": "https://evil.example/schema.json"},
                                        ]
                                    }
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        analysis = analyze_openapi_schema(spec)
        operation = analysis["operations"][0]
        self.assertIn(
            "name",
            {field["name"] for field in operation["request_body"]["fields"]},
        )
        self.assertNotIn("evil.example", json.dumps(analysis))


class GraphQlAnalysisTests(unittest.TestCase):
    SDL = """
    directive @auth(role: String) on FIELD_DEFINITION
    type Query {
      viewer: User
      search(first: Int, query: String!): [User!]!
    }
    type Mutation {
      updateProfile(redirectUrl: String, avatarUrl: String): User
    }
    type Subscription {
      notifications: Notification
    }
    type User {
      id: ID!
      email: String
      passwordHash: String
      organization: Organization
    }
    type Organization { id: ID! members: [User!]! }
    type Notification { id: ID! message: String }
    """

    def test_sdl_operations_relationships_and_risks(self) -> None:
        analysis = analyze_graphql_sdl(self.SDL)
        self.assertEqual(analysis["kind"], "graphql")
        self.assertEqual(analysis["format"], "graphql_sdl")
        operations = {item["operation_key"]: item for item in analysis["operations"]}
        self.assertIn("query:viewer", operations)
        self.assertIn("mutation:updateProfile", operations)
        self.assertIn("subscription:notifications", operations)
        mutation = operations["mutation:updateProfile"]
        self.assertEqual(mutation["operation_class"], "STATE_CHANGING")
        self.assertIn("mutation_without_auth_directive", mutation["risk_indicators"])
        self.assertIn("sensitive_return_fields", mutation["risk_indicators"])
        self.assertIn("argument_sink_candidate", mutation["risk_indicators"])
        self.assertTrue(
            any(
                item["source_type"] == "User"
                and item["target_type"] == "Organization"
                for item in analysis["resource_relationships"]
            )
        )
        self.assertIn("pagination_arguments", operations["query:search"]["risk_indicators"])

    def test_auth_directive_is_recognized_without_copying_descriptions(self) -> None:
        sdl = '''
        """SECRET_DESCRIPTION_SHOULD_NOT_BE_KEPT"""
        type Query { ok: String }
        type Mutation { safeChange: String @auth(role: "admin") @deprecated }
        '''
        analysis = analyze_graphql_sdl(sdl)
        mutation = next(
            item for item in analysis["operations"] if item["name"] == "safeChange"
        )
        self.assertTrue(mutation["appears_protected"])
        self.assertEqual(mutation["auth_directives"], ["auth"])
        self.assertIn("deprecated_operation", mutation["risk_indicators"])
        self.assertNotIn("SECRET_DESCRIPTION_SHOULD_NOT_BE_KEPT", json.dumps(analysis))

    def test_introspection_json_and_schema_detection(self) -> None:
        document = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": {"name": "Mutation"},
                    "subscriptionType": None,
                    "directives": [{"name": "auth"}],
                    "types": [
                        {
                            "kind": "OBJECT",
                            "name": "Query",
                            "fields": [
                                {
                                    "name": "user",
                                    "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
                                    "type": {"kind": "OBJECT", "name": "User"},
                                    "isDeprecated": False,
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
                                        {"name": "userId", "type": {"kind": "SCALAR", "name": "ID"}},
                                        {"name": "role", "type": {"kind": "SCALAR", "name": "String"}},
                                    ],
                                    "type": {"kind": "OBJECT", "name": "User"},
                                    "isDeprecated": False,
                                }
                            ],
                        },
                        {
                            "kind": "OBJECT",
                            "name": "User",
                            "fields": [
                                {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID"}},
                                {
                                    "name": "password",
                                    "args": [],
                                    "type": {"kind": "SCALAR", "name": "String"},
                                },
                            ],
                        },
                    ],
                }
            }
        }
        raw = json.dumps(document).encode()
        self.assertEqual(
            detect_schema_kind(raw, name="introspection.json"),
            "graphql_introspection",
        )
        analysis = analyze_schema_bytes(raw, name="introspection.json")
        self.assertTrue(analysis["introspection_available"])
        mutation = next(
            item
            for item in analysis["operations"]
            if item["operation_key"] == "mutation:setRole"
        )
        self.assertIn("mutation_without_auth_directive", mutation["risk_indicators"])
        self.assertIn("sensitive_return_fields", mutation["risk_indicators"])


class ApiImportIntegrationTests(_Base):
    def _import_openapi(self) -> dict[str, object]:
        path = self._write("openapi.json", json.dumps(_OPENAPI))
        return SurfaceImportService(
            self.store, self.system["evidence"]
        ).import_artifact(
            self.engagement_id,
            path=path,
            base_url="https://api.example.test/v2",
            label="acme-openapi",
        )

    def test_openapi_import_persists_intelligence_leads_and_hypotheses(self) -> None:
        summary = self._import_openapi()
        self.assertIn("api_intelligence", summary)
        intelligence = summary["api_intelligence"]
        self.assertEqual(intelligence["schema_kind"], "openapi")
        self.assertEqual(intelligence["operation_count"], 4)
        self.assertEqual(intelligence["summary"]["version_hints"], ["v2"])
        self.assertGreaterEqual(intelligence["leads_created"], 2)
        schema_records = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if item["evidence_type"] == "API_SCHEMA_SUMMARY"
        ]
        self.assertEqual(len(schema_records), 1)
        schema_id = str(schema_records[0]["evidence_id"])
        raw_schema = self.system["evidence"].read_verified(
            schema_id, accessor="test", purpose="api schema"
        )
        self.assertNotIn(b"server-secret", raw_schema)
        self.assertNotIn(b"schema-example-secret", raw_schema)
        feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "POST /v2/orgs/{org_id}/members/{member_id}"
        )
        feature_payload = json.loads(
            self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="test",
                purpose="api operation",
            )
        )
        self.assertEqual(
            feature_payload["api_intelligence"]["kind"], "openapi_operation"
        )
        self.assertEqual(
            feature_payload["endpoints"][0]["function_class"], "REST_API"
        )
        self.assertIn(
            "public_state_change",
            feature_payload["api_intelligence"]["operation"]["risk_indicators"],
        )
        leads = self.store.list_leads(self.engagement_id)
        titles = {str(item["title"]) for item in leads}
        self.assertTrue(
            any("API_PUBLIC_STATE_CHANGE" in title for title in titles), titles
        )
        self.assertTrue(
            any("API_MASS_ASSIGNMENT" in title for title in titles), titles
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        api_hypotheses = [
            item
            for item in generated
            if "api-intelligence" in json.dumps(
                json.loads(str(item.get("claim_scope_json") or "{}"))
            )
        ]
        self.assertGreaterEqual(len(api_hypotheses), 2)
        for hypothesis in api_hypotheses:
            self.assertEqual(hypothesis["lifecycle"], "NEEDS_CONTEXT")
            scope = json.loads(str(hypothesis["claim_scope_json"]))
            self.assertIn(
                "api-intelligence",
                str(scope.get("source") or ""),
            )
            self.assertEqual(
                scope["dimensions"]["endpoint"],
                "/v2/orgs/{org_id}/members/{member_id}",
            )
        linked_leads = [
            lead
            for lead in self.store.list_leads(self.engagement_id)
            if str(lead["category"]) == "API_PUBLIC_STATE_CHANGE"
        ]
        self.assertTrue(linked_leads)
        self.assertEqual(linked_leads[0]["lead_lifecycle"], "HYPOTHESIS")
        self.assertTrue(
            self.store.list_lead_hypotheses(str(linked_leads[0]["lead_id"]))
        )

    def test_documented_vs_observed_correlation_creates_features_and_hypotheses(self) -> None:
        session = self.store.create_browser_session(
            self.engagement_id, label="capture"
        )
        session_id = str(session["session_id"])
        self.store.add_browser_traffic_event(
            session_id,
            page_url="https://api.example.test/app",
            request_method="GET",
            request_url="https://api.example.test/v2/search?q=test&coupon=SAVE",
            status=200,
            initiator="browser-navigation",
            request={
                "method": "GET",
                "headers": "Authorization: Bearer capture-secret\n",
            },
            response={
                "status": 200,
                "content_type": "application/json",
                "body": '{"items": ["a"], "extra_field": true}',
            },
        )
        self.store.add_browser_traffic_event(
            session_id,
            page_url="https://api.example.test/app",
            request_method="POST",
            request_url="https://api.example.test/v2/orgs/1/members/2",
            status=201,
            initiator="browser-navigation",
            request={"method": "POST", "headers": "Authorization: Bearer member-token\n"},
            response={"status": 201, "content_type": "application/json", "body": "{}"},
        )
        self.store.add_browser_traffic_event(
            session_id,
            page_url="https://api.example.test/app",
            request_method="POST",
            request_url="https://api.example.test/v2/admin/export",
            status=202,
            initiator="browser-navigation",
            request={"method": "POST", "headers": ""},
            response={"status": 202, "content_type": "application/json", "body": "{}"},
        )
        summary = self._import_openapi()
        correlation = summary["api_intelligence"]["correlation"]
        self.assertGreaterEqual(correlation["observed_endpoint_count"], 2)
        self.assertGreaterEqual(correlation["undocumented_endpoint_count"], 1)
        counts = correlation["differential_counts"]
        self.assertGreaterEqual(counts.get("undocumented_observed_endpoint", 0), 1)
        self.assertGreaterEqual(counts.get("undocumented_observed_parameters", 0), 1)
        self.assertGreaterEqual(counts.get("documented_public_but_auth_observed", 0), 1)
        self.assertGreaterEqual(counts.get("undocumented_response_fields", 0), 1)
        correlation_evidence = next(
            item
            for item in self.store.list_evidence(self.engagement_id)
            if item["evidence_type"] == "API_BEHAVIOR_CORRELATION"
        )
        raw_corr = self.system["evidence"].read_verified(
            str(correlation_evidence["evidence_id"]),
            accessor="test",
            purpose="api correlation",
        )
        self.assertNotIn(b"capture-secret", raw_corr)
        self.assertNotIn(b"SAVE", raw_corr)
        features = self.store.list_features(self.engagement_id)
        undocumented = next(
            (item for item in features if item["name"] == "POST /v2/admin/export"),
            None,
        )
        self.assertIsNotNone(undocumented)
        assert undocumented is not None
        observation = json.loads(
            self.system["evidence"].read_verified(
                str(undocumented["evidence_id"]),
                accessor="test",
                purpose="undocumented endpoint",
            )
        )
        self.assertEqual(
            observation["api_intelligence"]["kind"], "observed_endpoint"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(undocumented["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        self.assertTrue(
            any(
                "Undocumented observed endpoint" in str(item["title"])
                for item in generated
            )
        )
        linked = [
            lead
            for lead in self.store.list_leads(self.engagement_id)
            if str(lead["category"]) == "API_UNDOCUMENTED_ENDPOINT"
        ]
        self.assertTrue(linked)
        self.assertEqual(linked[0]["lead_lifecycle"], "HYPOTHESIS")

    def test_graphql_sdl_import_creates_operation_features_and_leads(self) -> None:
        path = self._write("schema.graphql", GraphQlAnalysisTests.SDL)
        summary = SurfaceImportService(
            self.store, self.system["evidence"]
        ).import_artifact(
            self.engagement_id,
            path=path,
            base_url="https://api.example.test",
            label="graphql-schema",
        )
        self.assertEqual(summary["formats"], ["graphql"])
        self.assertEqual(summary["features_mapped"], 4)
        self.assertIn("api_intelligence", summary)
        self.assertEqual(summary["api_intelligence"]["schema_kind"], "graphql")
        features = {
            str(item["name"]): item
            for item in self.store.list_features(self.engagement_id)
        }
        self.assertIn("GraphQL mutation updateProfile", features)
        self.assertIn("GraphQL subscription notifications", features)
        self.assertIn("GraphQL query viewer", features)
        operation = json.loads(
            self.system["evidence"].read_verified(
                str(features["GraphQL mutation updateProfile"]["evidence_id"]),
                accessor="test",
                purpose="graphql operation",
            )
        )
        self.assertEqual(operation["api_intelligence"]["kind"], "graphql_operation")
        self.assertEqual(
            operation["api_intelligence"]["operation"]["operation_class"],
            "STATE_CHANGING",
        )
        self.assertNotIn("SECRET_DESCRIPTION", json.dumps(operation))
        leads = self.store.list_leads(self.engagement_id)
        titles = {str(item["title"]) for item in leads}
        self.assertTrue(
            any("GRAPHQL_UNPROTECTED_MUTATION" in title for title in titles), titles
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(features["GraphQL mutation updateProfile"]["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        titles = [str(item["title"]) for item in generated]
        self.assertTrue(
            any("GraphQL mutation authorization" in title for title in titles), titles
        )
        self.assertTrue(
            any("GraphQL mutation protection" in title for title in titles), titles
        )
        mutation_lead = next(
            lead
            for lead in self.store.list_leads(self.engagement_id)
            if str(lead["category"]) == "GRAPHQL_UNPROTECTED_MUTATION"
        )
        self.assertEqual(mutation_lead["lead_lifecycle"], "HYPOTHESIS")

    def test_graphql_introspection_import_and_api_tool_lookup(self) -> None:
        introspection = {
            "data": {
                "__schema": {
                    "queryType": {"name": "Query"},
                    "mutationType": None,
                    "subscriptionType": None,
                    "directives": [],
                    "types": [
                        {
                            "kind": "OBJECT",
                            "name": "Query",
                            "fields": [
                                {
                                    "name": "account",
                                    "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "ID"}}],
                                    "type": {"kind": "OBJECT", "name": "Account"},
                                }
                            ],
                        },
                        {
                            "kind": "OBJECT",
                            "name": "Account",
                            "fields": [
                                {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID"}},
                                {"name": "secret", "args": [], "type": {"kind": "SCALAR", "name": "String"}},
                            ],
                        },
                    ],
                }
            }
        }
        path = self._write("introspection.json", json.dumps(introspection))
        summary = self.service.ingest_artifact(
            self.engagement_id,
            path=path,
            base_url="https://api.example.test",
            label="introspection",
        )
        self.assertEqual(summary["formats"], ["graphql"])
        self.assertTrue(summary["api_intelligence"]["introspection_available"])
        schema_id = summary["api_intelligence"]["schema_evidence_id"]
        token = self.system["identity_authority"].issue(
            principal_id="local-researcher",
            role="RESEARCHER",
            engagement_id=self.engagement_id,
        )
        arguments = {"evidence_id": str(schema_id)}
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
                purpose="inspect API schema summary",
                authorization_reference="api-intelligence-test",
                grant_id=grant,
                identity_token=token,
                arguments=arguments,
            )
        )
        self.assertEqual(result.status, "COMPLETED")
        self.assertEqual(result.data["kind"], "graphql")
        self.assertEqual(result.data["operation_count"], 1)
        self.assertTrue(result.data["operations"][0]["key"].startswith("query:account"))
        self.assertFalse(result.external_effect)
        self.assertTrue(
            any(
                event.get("event_type") == "TOOL_CALL_COMPLETED"
                for event in self.store.list_events(self.engagement_id)
            )
        )
        report = self.service.attack_surface_report(self.engagement_id)
        self.assertTrue(report["schema_summaries"])
        self.assertEqual(report["schema_summaries"][0]["kind"], "graphql")
        self.assertFalse(report["network_request_sent"])


    def test_approved_exchange_evidence_can_become_graphql_schema_intelligence(self) -> None:
        introspection = {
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
                                        {"name": "userId", "type": {"kind": "SCALAR", "name": "ID"}}
                                    ],
                                    "type": {"kind": "OBJECT", "name": "Account"},
                                }
                            ],
                        },
                        {
                            "kind": "OBJECT",
                            "name": "Account",
                            "fields": [
                                {"name": "id", "args": [], "type": {"kind": "SCALAR", "name": "ID"}},
                                {"name": "secret", "args": [], "type": {"kind": "SCALAR", "name": "String"}},
                            ],
                        },
                    ],
                }
            }
        }
        exchange_evidence, _sha = self.system["evidence"].save(
            engagement_id=self.engagement_id,
            evidence_type="RUNTIME_EXCHANGE",
            raw_bytes=json.dumps(
                {
                    "operation_id": "op-introspection",
                    "request": {"method": "POST", "url": "https://api.example.test/graphql"},
                    "response": {
                        "status": 200,
                        "headers": {"content-type": "application/json"},
                        "body": json.dumps(introspection),
                    },
                },
                sort_keys=True,
            ).encode("utf-8"),
            metadata={"source": "approved-live-request"},
        )
        summary = self.service.ingest_evidence_artifact(
            self.engagement_id,
            str(exchange_evidence),
            base_url="https://api.example.test",
            label="approved introspection",
        )
        self.assertEqual(summary["formats"], ["graphql"])
        self.assertEqual(
            summary["api_intelligence"]["source_evidence_id"],
            str(exchange_evidence),
        )
        self.assertTrue(summary["api_intelligence"]["introspection_available"])
        features = {
            str(item["name"]) for item in self.store.list_features(self.engagement_id)
        }
        self.assertIn("GraphQL mutation setRole", features)
        self.assertIn("GraphQL query account", features)
        self.assertTrue(
            any(
                event.get("event_type") == "API_INTROSPECTION_IMPORTED_FROM_EVIDENCE"
                for event in self.store.list_system_events(self.engagement_id)
            )
        )
        with self.assertRaises(ValueError):
            self.service.ingest_evidence_artifact(
                self.engagement_id,
                "missing-evidence-id",
                base_url="https://api.example.test",
            )

    def test_cli_context_import_graphql_and_report(self) -> None:
        import contextlib
        import io

        from research_core.cli import main

        path = self._write("cli.graphql", GraphQlAnalysisTests.SDL)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "context",
                    "import",
                    self.engagement_id,
                    str(path),
                    "--base-url",
                    "https://api.example.test",
                    "--label",
                    "cli graphql",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["formats"], ["graphql"])
        self.assertEqual(summary["api_intelligence"]["schema_kind"], "graphql")
        report_output = io.StringIO()
        with contextlib.redirect_stdout(report_output):
            report_code = main(
                [
                    "context",
                    "report",
                    self.engagement_id,
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(report_code, 0)
        report = json.loads(report_output.getvalue())
        self.assertEqual(report["engagement_id"], self.engagement_id)
        self.assertTrue(report["schema_summaries"])
        self.assertGreaterEqual(report["api_lead_count"], 1)
        self.assertFalse(report["network_request_sent"])


class ApiAutonomousLifecycleTests(unittest.TestCase):
    """Unfamiliar schema -> Orchestrator control plane -> hypothesis/lead linkage."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = "https://app.example.test"
        engagement = self.store.create_engagement(
            "unfamiliar-api",
            [ScopeRule.from_origin(self.origin, source_reference="unfamiliar app")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement_id,
            name="Unfamiliar API Program",
            platform="local-fixture",
            source_reference="unfamiliar app",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))

    def test_orchestrator_processes_imported_api_intelligence_end_to_end(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Unknown Admin API", "version": "3"},
            "servers": [{"url": self.origin + "/v3"}],
            "paths": {
                "/admin/users": {
                    "post": {
                        "security": [],
                        "requestBody": {
                            "required": True,
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": {
                                            "role": {"type": "string"},
                                            "is_admin": {"type": "boolean"},
                                        },
                                    }
                                }
                            },
                        },
                        "responses": {"201": {"description": "created"}},
                    }
                },
                "/admin/users/{user_id}/roles": {
                    "put": {
                        "parameters": [
                            {
                                "name": "user_id",
                                "in": "path",
                                "required": True,
                                "schema": {"type": "string"},
                            }
                        ],
                        "responses": {"200": {"description": "ok"}},
                    }
                },
            },
        }
        path = self.root / "unfamiliar.json"
        path.write_text(json.dumps(spec), encoding="utf-8")
        summary = SurfaceImportService(
            self.store, self.system["evidence"]
        ).import_artifact(
            self.engagement_id,
            path=path,
            base_url=self.origin + "/v3",
            label="unfamiliar-admin",
        )
        self.assertEqual(summary["api_intelligence"]["operation_count"], 2)
        run = self.system["orchestrator"].run_mock_engagement(self.engagement_id)
        self.assertGreaterEqual(run.investigations, 1)
        self.assertTrue(
            any(
                feature["name"] == "POST /v3/admin/users"
                for feature in self.store.list_features(self.engagement_id)
            )
        )
        hypotheses = self.store.list_hypotheses(self.engagement_id)
        api_hypotheses = [
            item
            for item in hypotheses
            if "api-intelligence" in str(item.get("claim_scope_json") or "")
        ]
        self.assertTrue(api_hypotheses)
        self.assertTrue(
            any(
                item["lifecycle"] == "NEEDS_CONTEXT"
                and "api-intelligence"
                in str(json.loads(str(item["claim_scope_json"])).get("source") or "")
                for item in api_hypotheses
            )
        )
        leads = [
            item
            for item in self.store.list_leads(self.engagement_id)
            if item["category"] == "API_PUBLIC_STATE_CHANGE"
        ]
        self.assertTrue(leads)
        self.assertTrue(
            any(item["lead_lifecycle"] == "HYPOTHESIS" for item in leads)
        )
        plan_events = [
            event
            for event in self.store.list_system_events(self.engagement_id)
            if event.get("event_type") == "API_BEHAVIOR_CORRELATED"
        ]
        self.assertTrue(plan_events)


if __name__ == "__main__":
    unittest.main()
