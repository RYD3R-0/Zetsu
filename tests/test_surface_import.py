"""Offline attack-surface import from HAR, OpenAPI JSON and Postman JSON."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store
from research_core.surface_import import (
    SurfaceImportService,
    parse_surface_artifact,
)


class SurfaceImportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = "https://app.example.test"
        engagement = self.store.create_engagement(
            "surface-import",
            [ScopeRule.from_origin(self.origin, source_reference="local test")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        self.service = SurfaceImportService(
            self.store, self.system["evidence"]
        )

    def _write(self, name: str, document: object) -> Path:
        path = self.root / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def _evidence_payloads(self) -> list[dict]:
        payloads: list[dict] = []
        for feature in self.store.list_features(self.engagement_id):
            raw = self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="test",
                purpose="surface import test",
            )
            payloads.append(json.loads(raw))
        for application in self.store.list_applications(self.engagement_id):
            if not application.get("evidence_id"):
                continue
            raw = self.system["evidence"].read_verified(
                str(application["evidence_id"]),
                accessor="test",
                purpose="surface import test",
            )
            payloads.append(json.loads(raw))
        return payloads

    def test_har_import_maps_shape_only_and_withholds_credentials(self) -> None:
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": (
                                "https://app.example.test/api/orders"
                                "?status=open&page=1"
                            ),
                            "headers": [
                                {
                                    "name": "Authorization",
                                    "value": "Bearer SUPER_SECRET_TOKEN",
                                },
                                {
                                    "name": "Cookie",
                                    "value": "session=SECRET_COOKIE",
                                },
                            ],
                            "cookies": [
                                {"name": "session", "value": "SECRET_COOKIE"}
                            ],
                        },
                        "response": {
                            "status": 200,
                            "content": {
                                "mimeType": "application/json",
                                "text": '{"secret":"response-secret-value"}',
                            },
                            "headers": [
                                {"name": "Set-Cookie", "value": "session=SECRET"},
                                {"name": "X-Internal", "value": "internal-only"},
                            ],
                        },
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/orders?sort=desc",
                            "queryString": [{"name": "status", "value": "open"}],
                        },
                        "response": {"status": 200},
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://app.example.test/api/login",
                            "postData": {
                                "mimeType": "application/json",
                                "text": (
                                    '{"username":"alice-value",'
                                    '"password":"login-secret-value"}'
                                ),
                            },
                        },
                        "response": {"status": 200},
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/assets/app.js",
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://other.example.net/api/orders",
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://user:pass@app.example.test/private",
                        }
                    },
                ]
            }
        }
        path = self._write("capture.har", har)
        summary = self.service.import_artifact(
            self.engagement_id, path=path, label="logged-in capture"
        )
        self.assertEqual(summary["formats"], ["har"])
        self.assertEqual(summary["endpoints_parsed"], 3)
        self.assertEqual(summary["endpoints_imported"], 2)
        self.assertEqual(summary["features_mapped"], 2)
        self.assertEqual(summary["credentials_withheld"], 1)
        self.assertFalse(summary["network_request_sent"])
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        self.assertGreaterEqual(summary["skipped"]["invalid"], 1)
        self.assertEqual(summary["skipped"]["static_assets"], 1)
        features = self.store.list_features(self.engagement_id)
        names = {str(item["name"]) for item in features}
        self.assertEqual(
            names,
            {
                "GET /api/orders",
                "POST /api/login",
            },
        )
        order = next(
            item for item in features if item["name"] == "GET /api/orders"
        )
        raw = json.loads(
            self.system["evidence"].read_verified(
                str(order["evidence_id"]),
                accessor="test",
                purpose="surface import test",
            )
        )
        endpoint = raw["endpoints"][0]
        self.assertEqual(endpoint["path_template"], "/api/orders")
        self.assertEqual(endpoint["methods"], ["GET"])
        self.assertEqual(
            endpoint["parameters"], ["page", "sort", "status"]
        )
        self.assertEqual(raw["response"]["headers"], {
            "content-type": "application/json"
        })
        self.assertEqual(
            raw["provenance"],
            {"observed_by_zetsu": False, "basis": "captured"},
        )
        self.assertEqual(
            raw["source"], "context-artifact"
        )
        self.assertIn("not observed through Zetsu transport", raw["endpoints"][0]["security_notes"])
        serialized = json.dumps(self._evidence_payloads(), sort_keys=True)
        for secret in (
            "SUPER_SECRET_TOKEN",
            "SECRET_COOKIE",
            "response-secret-value",
            "login-secret-value",
            "alice-value",
            "internal-only",
            "open",
            "desc",
        ):
            self.assertNotIn(secret, serialized)
        events = self.store.list_system_events(self.engagement_id)
        self.assertTrue(
            any(
                event["event_type"] == "CONTEXT_ARTIFACT_IMPORTED"
                for event in events
            )
        )

    def test_openapi_json_uses_absolute_server_and_parameters(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "info": {"title": "Example", "version": "1"},
            "servers": [{"url": "https://app.example.test/v1"}],
            "paths": {
                "/users/{user_id}": {
                    "parameters": [
                        {"name": "user_id", "in": "path", "required": True}
                    ],
                    "get": {
                        "parameters": [{"name": "expand", "in": "query"}],
                        "responses": {
                            "200": {
                                "content": {"application/json": {"schema": {}}}
                            }
                        },
                    },
                    "post": {
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "properties": {"email": {"type": "string"}}
                                    }
                                }
                            }
                        },
                        "responses": {"201": {"description": "created"}},
                    },
                },
                "/health": {
                    "get": {
                        "responses": {
                            "200": {
                                "content": {"application/json": {"schema": {}}}
                            }
                        }
                    }
                },
                "/admin": {
                    "get": {"responses": {"200": {"description": "ok"}}}
                },
            },
        }
        path = self._write("openapi.json", spec)
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["formats"], ["openapi"])
        self.assertEqual(summary["endpoints_imported"], 4)
        assets = self.store.list_assets(self.engagement_id)
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["kind"], "API")
        features = {
            str(item["name"]): item
            for item in self.store.list_features(self.engagement_id)
        }
        self.assertIn("GET /v1/users/{user_id}", features)
        self.assertIn("POST /v1/users/{user_id}", features)
        self.assertIn("GET /v1/health", features)
        raw = json.loads(
            self.system["evidence"].read_verified(
                str(features["GET /v1/users/{user_id}"]["evidence_id"]),
                accessor="test",
                purpose="surface import test",
            )
        )
        endpoint = raw["endpoints"][0]
        self.assertEqual(
            endpoint["parameters"], ["expand", "user_id"]
        )
        self.assertEqual(
            raw["provenance"],
            {"observed_by_zetsu": False, "basis": "documented"},
        )
        self.assertEqual(raw["response"]["status"], 0)
        self.assertEqual(raw["response"]["headers"], {})
        self.assertEqual(
            raw["documented_response"],
            {"status": 200, "content_type": "application/json"},
        )
        post_raw = json.loads(
            self.system["evidence"].read_verified(
                str(features["POST /v1/users/{user_id}"]["evidence_id"]),
                accessor="test",
                purpose="surface import test",
            )
        )
        self.assertIn("email", post_raw["endpoints"][0]["parameters"])

    def test_postman_collection_uses_base_url_and_skips_unresolved(self) -> None:
        collection = {
            "info": {"name": "Example", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [
                {
                    "name": "folder",
                    "item": [
                        {
                            "name": "tasks",
                            "request": {
                                "method": "GET",
                                "url": "https://app.example.test/api/tasks?limit=10",
                            },
                        },
                        {
                            "name": "profile",
                            "request": {
                                "method": "GET",
                                "url": {"raw": "/api/profile"},
                            },
                        },
                    ],
                },
                {
                    "name": "unresolved",
                    "request": {
                        "method": "GET",
                        "url": "{{baseUrl}}/api/unknown",
                    },
                },
                {
                    "name": "protocol-relative",
                    "request": {
                        "method": "GET",
                        "url": "//evil.example.test/api/orders",
                    },
                },
            ],
        }
        path = self._write("collection.json", collection)
        summary = self.service.import_artifact(
            self.engagement_id,
            path=path,
            base_url="https://app.example.test",
        )
        self.assertEqual(summary["formats"], ["postman"])
        self.assertEqual(summary["endpoints_imported"], 2)
        self.assertEqual(summary["skipped"]["unresolved"], 1)
        self.assertGreaterEqual(summary["skipped"]["invalid"], 1)
        names = {item["name"] for item in self.store.list_features(self.engagement_id)}
        self.assertEqual(names, {"GET /api/tasks", "GET /api/profile"})
        origins = {item["origin"] for item in self.store.list_assets(self.engagement_id)}
        self.assertEqual(origins, {"https://app.example.test"})

    def test_swagger2_host_basepath_scheme_is_honoured(self) -> None:
        spec = {
            "swagger": "2.0",
            "host": "app.example.test",
            "basePath": "/api",
            "schemes": ["https"],
            "paths": {
                "/users": {
                    "get": {
                        "produces": ["application/json"],
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        parsed = parse_surface_artifact(
            json.dumps(spec).encode("utf-8"), name="swagger.json"
        )
        self.assertEqual(len(parsed.endpoints), 1)
        endpoint = parsed.endpoints[0]
        self.assertEqual(endpoint.origin, "https://app.example.test")
        self.assertEqual(endpoint.method, "GET")
        self.assertEqual(endpoint.path, "/api/users")
        self.assertEqual(endpoint.content_type, "application/json")
        self.assertEqual(endpoint.basis, "documented")

    def test_active_program_policy_can_refuse_an_in_scope_path_or_method(self) -> None:
        program = self.store.create_program(
            self.engagement_id,
            name="Example",
            platform="local",
            source_reference="test",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Example",
            source_reference="test",
            text=(
                "# Example\n## In scope\n- app.example.test\n"
                "## Out of scope\n- app.example.test/admin\n"
                "## Rules\n- Only GET and HEAD requests are permitted\n"
                "- 60 requests per minute\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="tester",
            role="RESEARCHER",
            rationale="test policy",
        )
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/orders",
                        },
                        "response": {"status": 200},
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/admin",
                        },
                        "response": {"status": 200},
                    },
                    {
                        "request": {
                            "method": "POST",
                            "url": "https://app.example.test/api/orders",
                        },
                        "response": {"status": 201},
                    },
                ]
            }
        }
        path = self._write("policy.har", har)
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["endpoints_imported"], 1)
        self.assertEqual(summary["skipped"]["policy_refused"], 2)
        names = {item["name"] for item in self.store.list_features(self.engagement_id)}
        self.assertEqual(names, {"GET /api/orders"})

    def test_imported_evidence_can_drive_live_class_hypotheses(self) -> None:
        from research_core.execution import engagement_has_live_assets

        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/orders/5512",
                        },
                        "response": {
                            "status": 200,
                            "content": {"mimeType": "application/json"},
                        },
                    }
                ]
            }
        }
        self.service.import_artifact(
            self.engagement_id,
            path=self._write("object.har", har),
        )
        self.assertTrue(
            engagement_has_live_assets(self.store, self.engagement_id)
        )
        feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "GET /api/orders/5512"
        )
        raw = json.loads(
            self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="test",
                purpose="surface import hypothesis test",
            )
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={
                "roles": ["account-a", "account-b"],
                "endpoints": raw["endpoints"],
            },
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        subclasses = set()
        for hypothesis in generated:
            scope = json.loads(
                str(hypothesis.get("claim_scope_json") or "{}")
            )
            subclass_ids = scope.get("dimensions", {}).get("subclass_ids", [])
            if subclass_ids:
                subclasses.add(str(subclass_ids[0]))
        self.assertIn("AZ-01", subclasses)
        self.assertIn("AZ-04", subclasses)

    def test_burp_xml_import_maps_urls_and_withholds_request_content(self) -> None:
        xml = (
            "<items>"
            "<item><url><![CDATA[https://app.example.test/api/orders?status=open]]></url>"
            "<method>GET</method>"
            "<request base64=\"false\">GET /api/orders?status=open HTTP/1.1\r\n"
            "Authorization: Bearer BURP_SECRET\r\n\r\n</request></item>"
            "<item><host>app.example.test</host><port>443</port>"
            "<protocol>https</protocol><path>/api/health</path>"
            "<method>GET</method></item>"
            "<item><url>https://other.example.net/api/x</url><method>GET</method></item>"
            "</items>"
        ).encode("utf-8")
        parsed = parse_surface_artifact(xml, name="burp.xml")
        self.assertEqual(parsed.formats, ["burp-xml"])
        self.assertEqual(len(parsed.endpoints), 3)
        self.assertEqual(
            {item.path for item in parsed.endpoints},
            {"/api/orders", "/api/health", "/api/x"},
        )
        orders = next(item for item in parsed.endpoints if item.path == "/api/orders")
        self.assertEqual(orders.params, ("status",))
        self.assertEqual(orders.basis, "documented")
        path = self.root / "burp.xml"
        path.write_bytes(xml)
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["endpoints_imported"], 2)
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        serialized = json.dumps(self._evidence_payloads(), sort_keys=True)
        self.assertNotIn("BURP_SECRET", serialized)

    def test_url_list_import_filters_scope_and_static_assets(self) -> None:
        text = (
            "# captured URLs\n"
            "https://app.example.test/api/orders?page=2\n"
            "https://app.example.test/assets/app.js\n"
            "https://other.example.net/api/orders\n"
        )
        path = self.root / "urls.txt"
        path.write_text(text, encoding="utf-8")
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["formats"], ["url-list"])
        self.assertEqual(summary["endpoints_imported"], 1)
        self.assertEqual(summary["skipped"]["static_assets"], 1)
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        feature = self.store.list_features(self.engagement_id)[0]
        self.assertEqual(feature["name"], "GET /api/orders")

    def test_curl_import_parses_method_headers_and_body_keys_safely(self) -> None:
        curl = (
            "curl -X POST 'https://app.example.test/api/login' "
            "-H 'Authorization: Bearer CURL_SECRET' "
            "-H 'Content-Type: application/json' "
            "--data '{\"username\":\"alice-value\",\"password\":\"curl-secret-value\"}'\n"
        )
        parsed = parse_surface_artifact(curl.encode("utf-8"), name="request.curl")
        self.assertEqual(parsed.formats, ["curl"])
        endpoint = parsed.endpoints[0]
        self.assertEqual(endpoint.method, "POST")
        self.assertEqual(endpoint.path, "/api/login")
        self.assertEqual(endpoint.params, ("password", "username"))
        self.assertEqual(endpoint.content_type, "application/json")
        self.assertEqual(parsed.counts["auth_material_withheld"], 1)
        path = self.root / "request.curl"
        path.write_text(curl, encoding="utf-8")
        self.service.import_artifact(self.engagement_id, path=path)
        serialized = json.dumps(self._evidence_payloads(), sort_keys=True)
        for secret in ("CURL_SECRET", "alice-value", "curl-secret-value"):
            self.assertNotIn(secret, serialized)

    def test_raw_http_request_import_uses_host_and_base_url(self) -> None:
        request = (
            "POST /api/login HTTP/1.1\r\n"
            "Host: app.example.test\r\n"
            "Authorization: Bearer RAW_SECRET\r\n"
            "Content-Type: application/json\r\n\r\n"
            '{"username":"raw-alice","password":"raw-secret-value"}'
        )
        parsed = parse_surface_artifact(
            request.encode("utf-8"), name="request.txt"
        )
        self.assertEqual(parsed.formats, ["burp-raw"])
        endpoint = parsed.endpoints[0]
        self.assertEqual(endpoint.origin, "https://app.example.test")
        self.assertEqual(endpoint.method, "POST")
        self.assertEqual(endpoint.path, "/api/login")
        self.assertEqual(endpoint.params, ("password", "username"))
        self.assertEqual(parsed.counts["auth_material_withheld"], 1)
        path = self.root / "request.txt"
        path.write_text(request, encoding="utf-8")
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["endpoints_imported"], 1)
        serialized = json.dumps(self._evidence_payloads(), sort_keys=True)
        for secret in ("RAW_SECRET", "raw-alice", "raw-secret-value"):
            self.assertNotIn(secret, serialized)
        relative = (
            "GET /api/orders HTTP/1.1\nHost: app.example.test\n\n"
        )
        override = parse_surface_artifact(
            relative.encode("utf-8"),
            name="relative.txt",
            base_url="http://app.example.test:8080",
        )
        self.assertEqual(override.endpoints[0].origin, "http://app.example.test:8080")

    def test_burp_xml_with_dtd_is_refused(self) -> None:
        xml = b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><items></items>'
        with self.assertRaises(ValueError):
            parse_surface_artifact(xml, name="burp.xml")

    def test_curl_option_values_never_become_the_target_url(self) -> None:
        proxy_command = (
            "curl --proxy http://user:pass@corp-proxy:8080 "
            "https://app.example.test/api/orders"
        )
        parsed = parse_surface_artifact(proxy_command.encode("utf-8"))
        self.assertEqual(len(parsed.endpoints), 1)
        self.assertEqual(parsed.endpoints[0].origin, "https://app.example.test")
        self.assertEqual(parsed.endpoints[0].path, "/api/orders")
        bearer = parse_surface_artifact(
            b"curl --oauth2-bearer SECRET_TOKEN https://app.example.test/api/orders"
        )
        self.assertEqual(bearer.endpoints[0].path, "/api/orders")
        self.assertEqual(bearer.counts["auth_material_withheld"], 1)
        unknown = parse_surface_artifact(
            b"curl --unknown-option value https://app.example.test/api/orders"
        )
        self.assertEqual(unknown.endpoints, [])
        self.assertEqual(unknown.counts["invalid"], 1)

    def test_url_list_refuses_userinfo_and_never_persists_query_values(self) -> None:
        text = (
            "https://user:pass@app.example.test/api/orders?token=QUERY_SECRET&page=1\n"
            "https://user:pass@app.example.test/api/private\n"
            "https://app.example.test/api/orders?token=QUERY_SECRET&page=1\n"
        )
        parsed = parse_surface_artifact(text.encode("utf-8"), name="urls.txt")
        self.assertEqual(len(parsed.endpoints), 1)
        endpoint = parsed.endpoints[0]
        self.assertEqual(endpoint.url, "https://app.example.test/api/orders")
        self.assertEqual(endpoint.params, ("page", "token"))
        self.assertEqual(parsed.counts["invalid"], 2)
        self.assertNotIn("QUERY_SECRET", repr(endpoint))

    def test_burp_xml_with_utf16_dtd_is_refused(self) -> None:
        xml = '<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><items></items>'.encode("utf-16")
        with self.assertRaises(ValueError):
            parse_surface_artifact(xml, name="burp.xml")
        valid_utf16 = '<items><item><url>https://app.example.test/x</url><method>GET</method></item></items>'.encode("utf-16")
        with self.assertRaises(ValueError):
            parse_surface_artifact(valid_utf16, name="burp.xml")

    def test_postman_variables_resolve_without_storing_variable_values(self) -> None:
        collection = {
            "info": {"name": "Vars", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
            "item": [
                {
                    "name": "tasks",
                    "request": {
                        "method": "GET",
                        "url": (
                            "{{baseUrl}}/api/tasks?token={{token}}&page=2"
                        ),
                    },
                },
                {
                    "name": "unresolved",
                    "request": {
                        "method": "GET",
                        "url": "{{baseUrl}}/api/missing/{{unknown}}",
                    },
                },
            ],
        }
        path = self._write("vars.json", collection)
        variables = {
            "baseUrl": "https://app.example.test",
            "token": "VARIABLE_SECRET_VALUE",
        }
        summary = self.service.import_artifact(
            self.engagement_id,
            path=path,
            variables=variables,
        )
        self.assertEqual(summary["formats"], ["postman"])
        self.assertEqual(summary["endpoints_imported"], 1)
        self.assertEqual(summary["skipped"]["unresolved"], 1)
        feature = self.store.list_features(self.engagement_id)[0]
        self.assertEqual(feature["name"], "GET /api/tasks")
        raw = json.loads(
            self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="test",
                purpose="surface import variables test",
            )
        )
        endpoint = raw["endpoints"][0]
        self.assertEqual(
            endpoint["parameter_types"],
            {"page": "integer", "token": "secret"},
        )
        serialized = json.dumps(self._evidence_payloads(), sort_keys=True)
        self.assertNotIn("VARIABLE_SECRET_VALUE", serialized)

    def test_wsdl_import_maps_service_addresses_and_respects_scope(self) -> None:
        wsdl = (
            '<?xml version="1.0"?>'
            '<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" '
            'xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" '
            'targetNamespace="urn:example">'
            '<service name="Orders"><port name="OrdersPort" '
            'binding="tns:OrdersBinding">'
            '<soap:address location="https://app.example.test/soap/orders"/>'
            '</port></service>'
            '<service name="Other"><port name="OtherPort" binding="tns:OtherBinding">'
            '<soap:address location="https://other.example.net/soap/orders"/>'
            '</port></service>'
            '</definitions>'
        ).encode("utf-8")
        parsed = parse_surface_artifact(wsdl, name="service.wsdl")
        self.assertEqual(parsed.formats, ["wsdl"])
        self.assertEqual(len(parsed.endpoints), 2)
        for endpoint in parsed.endpoints:
            self.assertEqual(endpoint.method, "POST")
            self.assertEqual(endpoint.content_type, "text/xml")
            self.assertEqual(endpoint.basis, "documented")
        path = self.root / "service.wsdl"
        path.write_bytes(wsdl)
        summary = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(summary["formats"], ["wsdl"])
        self.assertEqual(summary["endpoints_imported"], 1)
        self.assertEqual(summary["skipped"]["out_of_scope"], 1)
        feature = self.store.list_features(self.engagement_id)[0]
        self.assertEqual(feature["name"], "POST /soap/orders")
        with self.assertRaises(ValueError):
            parse_surface_artifact(
                b'<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
                b'<definitions></definitions>',
                name="bad.wsdl",
            )

    def test_openapi_schema_types_are_stored_without_values(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "servers": [{"url": "https://app.example.test"}],
            "paths": {
                "/api/users": {
                    "post": {
                        "parameters": [
                            {"name": "limit", "in": "query", "schema": {"type": "integer"}},
                            {"name": "email", "in": "query", "schema": {"type": "string", "format": "email"}},
                        ],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "properties": {
                                            "user_id": {"type": "string", "format": "uuid"}
                                        }
                                    }
                                }
                            }
                        },
                        "responses": {"200": {"description": "ok"}},
                    }
                }
            },
        }
        path = self._write("typed.json", spec)
        self.service.import_artifact(self.engagement_id, path=path)
        feature = self.store.list_features(self.engagement_id)[0]
        raw = json.loads(
            self.system["evidence"].read_verified(
                str(feature["evidence_id"]),
                accessor="test",
                purpose="surface schema type test",
            )
        )
        self.assertEqual(
            raw["endpoints"][0]["parameter_types"],
            {"email": "email", "limit": "integer", "user_id": "uuid"},
        )

    def test_variables_file_loader_and_cli_import(self) -> None:
        from research_core.surface_import import load_variables_file

        vars_path = self.root / "vars.json"
        vars_path.write_text(
            json.dumps({"baseUrl": "https://app.example.test"}), encoding="utf-8"
        )
        self.assertEqual(
            load_variables_file(vars_path),
            {"baseUrl": "https://app.example.test"},
        )
        for content in ("[]", "{}", '{"a": 1}', '{"a": "x"}' * 0):
            bad = self.root / "bad-vars.json"
            bad.write_text(content, encoding="utf-8")
            with self.subTest(content=content):
                with self.assertRaises(ValueError):
                    load_variables_file(bad)

        collection = {
            "info": {"name": "CLI vars", "schema": "x"},
            "item": [
                {
                    "request": {
                        "method": "GET",
                        "url": "{{baseUrl}}/api/orders",
                    }
                }
            ],
        }
        col_path = self._write("cli-vars.json", collection)
        import contextlib
        import io

        from research_core.cli import main

        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "context",
                    "import",
                    self.engagement_id,
                    str(col_path),
                    "--variables",
                    str(vars_path),
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output.getvalue())["endpoints_imported"], 1)

    def test_openapi_without_absolute_server_requires_base_url(self) -> None:
        spec = {
            "openapi": "3.0.0",
            "servers": [{"url": "/api"}],
            "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}},
        }
        with self.assertRaises(ValueError):
            parse_surface_artifact(
                json.dumps(spec).encode("utf-8"), name="openapi.json"
            )

    def test_unsupported_artifacts_and_yaml_are_refused(self) -> None:
        with self.assertRaises(ValueError):
            parse_surface_artifact(b'{"hello": "world"}', name="unknown.json")
        with self.assertRaises(ValueError) as caught:
            parse_surface_artifact(
                b"openapi: 3.0.0\npaths: {}\n", name="openapi.yaml"
            )
        self.assertIn("YAML", str(caught.exception))

    def test_import_requires_an_active_scope_rule(self) -> None:
        engagement = self.store.create_engagement("no-scope", [])
        with self.assertRaises(PermissionError):
            self.service.import_artifact(
                engagement.engagement_id,
                path=self._write("empty.json", {"log": {"entries": []}}),
            )

    def test_secret_shaped_path_segments_are_skipped_but_uuids_import(self) -> None:
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": (
                                "https://app.example.test/"
                                "bot123456:AAHsupersecretpathvalue/sendMessage"
                            ),
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/reset/"
                            "0123456789abcdef0123456789abcdef",
                        }
                    },
                    {
                        "request": {
                            "method": "GET",
                            "url": (
                                "https://app.example.test/api/orders/"
                                "123e4567-e89b-12d3-a456-426614174000"
                            ),
                        },
                        "response": {
                            "status": 200,
                            "content": {"mimeType": "application/json"},
                        },
                    },
                ]
            }
        }
        summary = self.service.import_artifact(
            self.engagement_id, path=self._write("tokens.har", har)
        )
        self.assertEqual(summary["skipped"]["sensitive_paths"], 2)
        self.assertEqual(summary["endpoints_imported"], 1)
        names = {item["name"] for item in self.store.list_features(self.engagement_id)}
        self.assertEqual(
            names,
            {
                "GET /api/orders/123e4567-e89b-12d3-a456-426614174000"
            },
        )
        serialized = json.dumps(self._evidence_payloads(), sort_keys=True)
        self.assertNotIn("AAHsupersecretpathvalue", serialized)
        self.assertNotIn("0123456789abcdef0123456789abcdef", serialized)

    def test_reimport_updates_the_same_feature_map(self) -> None:
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/orders",
                        },
                        "response": {"status": 200},
                    }
                ]
            }
        }
        path = self._write("repeat.har", har)
        first = self.service.import_artifact(self.engagement_id, path=path)
        second = self.service.import_artifact(self.engagement_id, path=path)
        self.assertEqual(first["features_mapped"], 1)
        self.assertEqual(second["features_mapped"], 1)
        self.assertEqual(
            len(self.store.list_assets(self.engagement_id)), 1
        )
        features = self.store.list_features(self.engagement_id)
        self.assertEqual(len(features), 1)
        self.assertEqual(features[0]["name"], "GET /api/orders")

    def test_all_out_of_scope_import_maps_nothing_and_says_so(self) -> None:
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://other.example.net/api/orders",
                        }
                    }
                ]
            }
        }
        summary = self.service.import_artifact(
            self.engagement_id, path=self._write("foreign.har", har)
        )
        self.assertEqual(summary["endpoints_imported"], 0)
        self.assertEqual(self.store.list_assets(self.engagement_id), [])
        self.assertEqual(self.store.list_features(self.engagement_id), [])

    def test_truncation_is_disclosed_at_the_endpoint_cap(self) -> None:
        from research_core.surface_import import MAX_ENDPOINTS

        entries = [
            {
                "request": {
                    "method": "GET",
                    "url": f"https://app.example.test/api/items/{index}",
                }
            }
            for index in range(MAX_ENDPOINTS + 3)
        ]
        parsed = parse_surface_artifact(
            json.dumps({"log": {"entries": entries}}).encode("utf-8"),
            name="large.har",
        )
        self.assertEqual(len(parsed.endpoints), MAX_ENDPOINTS)
        self.assertEqual(parsed.counts["truncated"], 3)
        self.assertTrue(
            any("import cap" in note for note in parsed.notes)
        )

    def test_import_negative_paths_and_size_limit(self) -> None:
        from research_core.surface_import import MAX_ARTIFACT_BYTES

        with self.assertRaises(ValueError):
            self.service.import_artifact(
                self.engagement_id, path=self.root / "missing.har"
            )
        malformed = self.root / "malformed.json"
        malformed.write_text("{not-json", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.service.import_artifact(self.engagement_id, path=malformed)
        oversized = self.root / "oversized.har"
        with open(oversized, "wb") as handle:
            handle.truncate(MAX_ARTIFACT_BYTES + 1)
        with self.assertRaises(ValueError) as caught:
            self.service.import_artifact(self.engagement_id, path=oversized)
        self.assertIn("limit", str(caught.exception))

    def test_imported_surface_refuses_a_scripted_mock_runtime(self) -> None:
        from research_core.domain import OperationClass, OperationIntent, PolicyOutcome
        from research_core.execution import (
            ExecutionEngine,
            ExecutionStatus,
            MockAccessControlRuntime,
            _intent_record,
        )
        from research_core.policy import PolicyEngine, RequestPolicyGateway

        program = self.store.create_program(
            self.engagement_id,
            name="Example",
            platform="local",
            source_reference="test",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        ingestor = ProgramPolicyIngestor(self.store)
        policy = ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Example",
            source_reference="test",
            text=(
                "# Example\n## In scope\n- app.example.test\n"
                "## Rules\n- Only GET and HEAD requests are permitted\n"
                "- 60 requests per minute\n"
            ),
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="tester",
            role="RESEARCHER",
            rationale="test policy",
        )
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/orders",
                        },
                        "response": {"status": 200},
                    }
                ]
            }
        }
        self.service.import_artifact(
            self.engagement_id, path=self._write("guard.har", har)
        )
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            RequestPolicyGateway(self.store, PolicyEngine(self.store)),
            MockAccessControlRuntime(),
            runtimes={"access_control": MockAccessControlRuntime()},
        )
        intent = OperationIntent(
            self.engagement_id,
            "GET",
            "https://app.example.test/api/orders",
            OperationClass.READ_ONLY,
            "mock-on-imported fixture",
        )
        self.store.record_execution(
            operation_id="op-mock-on-imported",
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="prepared",
            evidence_id=None,
        )
        result = engine.execute(intent, runtime_key="access_control")
        self.assertIn("BLOCKED_BY_POLICY", str(result.status))
        self.assertIn("mock class runtime", str(result.message).lower())

    def test_cli_import_prints_summary(self) -> None:
        import contextlib
        import io

        from research_core.cli import main

        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/orders",
                        },
                        "response": {"status": 200},
                    }
                ]
            }
        }
        path = self._write("cli.har", har)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "context",
                    "import",
                    self.engagement_id,
                    str(path),
                    "--label",
                    "cli capture",
                    "--data-dir",
                    str(self.root),
                ]
            )
        self.assertEqual(code, 0)
        summary = json.loads(output.getvalue())
        self.assertEqual(summary["endpoints_imported"], 1)
        self.assertEqual(summary["artifact_label"], "cli capture")
        self.assertFalse(summary["network_request_sent"])


if __name__ == "__main__":
    unittest.main()
