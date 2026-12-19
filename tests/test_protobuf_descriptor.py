"""Binary Protobuf FileDescriptorSet decoding and runtime import tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.factory import build_mock_system
from research_core.protobuf_descriptor import (
    DescriptorError,
    descriptor_set_to_proto_source,
    looks_like_descriptor_set,
    parse_descriptor_set,
)
from research_core.protocol_intelligence import (
    ProtocolSchemaError,
    analyze_proto_descriptor_set,
    detect_protocol_kind,
)
from research_core.store import Store
from research_core.surface_import import SurfaceImportService


def _vi(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _tag(field: int, wire: int) -> bytes:
    return _vi((field << 3) | wire)


def _ld(field: int, payload: bytes) -> bytes:
    return _tag(field, 2) + _vi(len(payload)) + payload


def _str(field: int, value: str) -> bytes:
    return _ld(field, value.encode("utf-8"))


def _vint(field: int, value: int) -> bytes:
    return _tag(field, 0) + _vi(value)


def _field(
    name: str,
    number: int,
    type_enum: int,
    *,
    label: int = 1,
    type_name: str = "",
) -> bytes:
    payload = _str(1, name) + _vint(3, number) + _vint(4, label) + _vint(5, type_enum)
    if type_name:
        payload += _str(6, type_name)
    return payload


def _message(
    name: str,
    fields: list[bytes],
    *,
    nested: list[bytes] | None = None,
    enums: list[bytes] | None = None,
    oneofs: list[str] | None = None,
    map_entry: bool = False,
) -> bytes:
    payload = _str(1, name)
    for field in fields:
        payload += _ld(2, field)
    for child in nested or []:
        payload += _ld(3, child)
    for enum in enums or []:
        payload += _ld(4, enum)
    if map_entry:
        payload += _ld(7, _vint(7, 1))
    for oneof in oneofs or []:
        payload += _ld(8, _str(1, oneof))
    return payload


def _method(
    name: str,
    input_type: str,
    output_type: str,
    *,
    client_streaming: bool = False,
    server_streaming: bool = False,
    deprecated: bool = False,
    http_binding: tuple[int, str] | None = None,
) -> bytes:
    payload = _str(1, name) + _str(2, input_type) + _str(3, output_type)
    options = b""
    if deprecated:
        options += _vint(33, 1)
    if http_binding is not None:
        verb, path = http_binding
        options += _ld(72295728, _str(verb, path))
    if options:
        payload += _ld(4, options)
    if client_streaming:
        payload += _vint(5, 1)
    if server_streaming:
        payload += _vint(6, 1)
    return payload


def sample_descriptor_set() -> bytes:
    enum = _str(1, "OrderStatus") + _ld(2, _str(1, "UNKNOWN") + _vint(2, 0))
    map_entry = _message(
        "LabelsEntry",
        [_field("key", 1, 9), _field("value", 2, 9)],
        map_entry=True,
    )
    request = _message(
        "OrderRequest",
        [
            _field("id", 1, 3),
            _field("coupon", 2, 9),
            _field("role", 3, 9),
            _field("status", 4, 14, type_name=".shop.v1.OrderStatus"),
            _field(
                "labels",
                5,
                11,
                label=3,
                type_name=".shop.v1.OrderRequest.LabelsEntry",
            ),
        ],
        nested=[map_entry],
    )
    reply = _message(
        "OrderReply",
        [_field("id", 1, 3), _field("access_token", 2, 9)],
    )
    service = _str(1, "Orders")
    for method in (
        _method(
            "GetOrder",
            ".shop.v1.OrderRequest",
            ".shop.v1.OrderReply",
            http_binding=(2, "/v1/orders/{id}"),
        ),
        _method(
            "UpdateOrder",
            ".shop.v1.OrderRequest",
            ".shop.v1.OrderReply",
            deprecated=True,
            http_binding=(4, "/v1/orders/{id}"),
        ),
        _method(
            "WatchOrders",
            ".shop.v1.OrderRequest",
            ".shop.v1.OrderReply",
            server_streaming=True,
        ),
    ):
        service += _ld(2, method)
    descriptor_file = (
        _str(1, "orders.proto")
        + _str(2, "shop.v1")
        + _ld(4, request)
        + _ld(4, reply)
        + _ld(5, enum)
        + _ld(6, service)
        + _str(12, "proto3")
    )
    return _ld(1, descriptor_file)


class ProtobufDescriptorParserTests(unittest.TestCase):
    def test_descriptor_set_decodes_to_proto_and_preserves_schema_facts(self) -> None:
        raw = sample_descriptor_set()
        self.assertTrue(looks_like_descriptor_set(raw))
        self.assertEqual(
            detect_protocol_kind(raw, name="orders.pb"),
            "protobuf_descriptor_set",
        )
        files = parse_descriptor_set(raw)
        self.assertEqual(len(files), 1)
        self.assertEqual(files[0].package, "shop.v1")
        source, metadata = descriptor_set_to_proto_source(raw)
        self.assertEqual(metadata["package"], "shop.v1")
        self.assertEqual(metadata["service_count"], 1)
        self.assertIn("map<string, string> labels = 5;", source)
        self.assertIn("rpc WatchOrders(OrderRequest) returns (stream OrderReply)", source)
        self.assertIn('option (google.api.http) = { post: "/v1/orders/{id}" };', source)
        analysis = analyze_proto_descriptor_set(raw)
        self.assertEqual(analysis["artifact_format"], "protobuf-descriptor-set")
        self.assertEqual(analysis["package"], "shop.v1")
        self.assertEqual(analysis["services"], ["Orders"])
        self.assertEqual(analysis["summary"]["operation_count"], 3)
        self.assertEqual(analysis["summary"]["http_binding_count"], 2)
        self.assertEqual(analysis["summary"]["streaming_operation_count"], 1)
        operations = {item["operation_key"]: item for item in analysis["operations"]}
        get_order = operations["Orders.GetOrder"]
        self.assertEqual(get_order["method"], "GET")
        self.assertEqual(get_order["operation_class"], "READ_ONLY")
        self.assertEqual(get_order["input_names"], ["id", "coupon", "role", "status", "labels"])
        self.assertIn("role", get_order["privileged_fields"])
        self.assertIn("access_token", get_order["sensitive_output_fields"])
        update = operations["Orders.UpdateOrder"]
        self.assertTrue(update["deprecated"])
        self.assertEqual(update["method"], "POST")
        self.assertEqual(update["operation_class"], "STATE_CHANGING")
        self.assertEqual(operations["Orders.WatchOrders"]["request_type"], "OrderRequest")
        self.assertEqual(operations["Orders.WatchOrders"]["response_type"], "OrderReply")
        self.assertTrue(operations["Orders.WatchOrders"]["streaming"])
        message = analysis["messages"]["OrderRequest"]
        self.assertIn("map<string,string>", message["field_types"]["labels"])

    def test_malformed_and_oversized_descriptors_fail_closed(self) -> None:
        with self.assertRaises(DescriptorError):
            parse_descriptor_set(b"")
        with self.assertRaises(DescriptorError):
            parse_descriptor_set(b"\x0a\xff\xff\xff\xff")
        with self.assertRaises(ProtocolSchemaError):
            analyze_proto_descriptor_set(b"not protobuf")
        self.assertFalse(looks_like_descriptor_set(b"not protobuf"))
        self.assertEqual(detect_protocol_kind(b"not protobuf"), "")


class ProtobufDescriptorIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.origin = "https://api.example.test"
        engagement = self.store.create_engagement(
            "descriptor",
            [ScopeRule.from_origin(self.origin, source_reference="local test")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)

    def _write(self, name: str, raw: bytes) -> Path:
        path = self.root / name
        path.write_bytes(raw)
        return path

    def test_surface_import_maps_binary_descriptor_to_features_leads_and_evidence(self) -> None:
        path = self._write("orders.pb", sample_descriptor_set())
        summary = SurfaceImportService(
            self.store, self.system["evidence"]
        ).import_artifact(
            self.engagement_id,
            path=path,
            base_url=self.origin,
            label="binary descriptor",
        )
        self.assertEqual(summary["formats"], ["protobuf-descriptor-set"])
        self.assertEqual(summary["api_intelligence"]["schema_kind"], "protobuf-descriptor-set")
        self.assertEqual(summary["features_mapped"], 3)
        self.assertGreaterEqual(summary["api_intelligence"]["leads_created"], 1)
        features = {item["name"] for item in self.store.list_features(self.engagement_id)}
        self.assertIn("gRPC Orders.GetOrder", features)
        self.assertIn("gRPC Orders.UpdateOrder", features)
        self.assertIn("gRPC Orders.WatchOrders", features)
        schema_records = [
            item
            for item in self.store.list_evidence(self.engagement_id)
            if item["evidence_type"] == "PROTO_SCHEMA_SUMMARY"
        ]
        self.assertEqual(len(schema_records), 1)
        raw = self.system["evidence"].read_verified(
            str(schema_records[0]["evidence_id"]),
            accessor="test",
            purpose="descriptor evidence",
        )
        payload = json.loads(raw)
        self.assertEqual(payload["analysis"]["artifact_format"], "protobuf-descriptor-set")
        self.assertEqual(payload["analysis"]["descriptor_set"]["file_count"], 1)
        # Feature -> investigation -> NEEDS_CONTEXT protocol hypotheses works.
        feature = next(
            item
            for item in self.store.list_features(self.engagement_id)
            if item["name"] == "gRPC Orders.UpdateOrder"
        )
        investigation = self.system["hunting"].start_feature_investigation(
            self.engagement_id,
            feature_id=str(feature["feature_id"]),
            feature_model={"roles": ["account-a", "account-b"]},
        )
        generated = self.system["hypothesis"].generate_for_investigation(
            self.engagement_id, str(investigation["investigation_id"])
        )
        self.assertTrue(
            any(
                "protocol-intelligence-grpc" in str(item.get("claim_scope_json") or "")
                for item in generated
            )
        )


if __name__ == "__main__":
    unittest.main()
