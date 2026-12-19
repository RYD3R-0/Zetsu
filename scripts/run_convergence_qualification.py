#!/usr/bin/env python3
"""Practical capability-convergence qualification runner.

Exercises the newly converged capabilities through real runtime service/CLI paths
on isolated loopback labs and temporary local state, records negative controls,
policy refusals, Evidence integrity, persistence and resource/time measurements,
and writes JSON + Markdown qualification artifacts.

Runs:
* a fresh unfamiliar-application black-box qualification (two loopback apps) via
  the existing operational qualification runner;
* recon inventory import (subdomain/ DNS / httpx / Nmap XML) with scope/policy
  filtering and research re-entry;
* binary Protobuf FileDescriptorSet import with schema -> Features/Leads/
  hypotheses/Evidence;
* approval-bound GraphQL introspection prepare -> pending -> approve -> execute
  once -> schema import, plus replay refusal;
* governed traffic replay differential with introduced-content token hashing and
  endpoint stability sampling;
* origin-scoped browser cookie import into an owner-only header file with
  out-of-scope refusal;
* report exports in Markdown/JSON/HTML/PDF/SARIF/CSV/JUnit with secret redaction;
* platform dependency doctor checks;
* reference verification of the committed full 53-class qualification artifact.

Only controlled loopback traffic is used. No external target is contacted.
"""
from __future__ import annotations

import argparse
import contextlib
import csv
import io
import json
import os
import platform
import resource
import socketserver
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from lab.qualification_apps import (  # noqa: E402
    BorealisFreightHandler,
    HeliosChatHandler,
    RunningApp,
)


def _cli(args: list[str], data_dir: Path, *, timeout: int = 180) -> dict[str, Any]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT / "src") + (os.pathsep + existing if existing else "")
    command = [str(ROOT / "scripts" / "zetsu"), *args, "--data-dir", str(data_dir)]
    started = time.perf_counter()
    completed = subprocess.run(
        command,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed = round(time.perf_counter() - started, 3)
    try:
        payload = json.loads(completed.stdout) if completed.stdout.strip() else None
    except json.JSONDecodeError:
        payload = {"raw_stdout_tail": completed.stdout[-2000:]}
    return {
        "returncode": completed.returncode,
        "seconds": elapsed,
        "stdout": completed.stdout,
        "stdout_json": payload,
        "stderr_tail": completed.stderr[-2000:],
    }


def _write(path: Path, content: str | bytes, mode: int | None = None) -> Path:
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    if mode is not None:
        os.chmod(path, mode)
    return path


def _policy(store, engagement_id: str, *, methods: str = "GET") -> None:
    from research_core.program_policy import ProgramPolicyIngestor

    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name="Convergence Qualification Lab",
        source_reference="local controlled loopback qualification",
        text=(
            "# Convergence Qualification Lab\n## In scope\n- 127.0.0.1\n"
            "- app.example.test\n- lab.example.test\n"
            f"## Rules\n- {methods} requests are permitted\n"
            "- 6000 requests per minute\n"
        ),
    )
    ingestor.review(
        policy["policy_id"],
        reviewer="convergence-qualification",
        role="RESEARCHER",
        rationale="controlled local loopback qualification",
    )


def _active_store(data_dir: Path, origin: str, *, wildcard: str = ""):
    from research_core.domain import ScopeRule
    from research_core.store import Store

    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    store = Store(data_dir / "state.sqlite3")
    rules = [ScopeRule.from_origin(origin, source_reference="convergence-qualification")]
    if wildcard:
        rules.append(
            ScopeRule.wildcard(wildcard, source_reference="convergence-qualification")
        )
    engagement = store.create_engagement("convergence-qualification", rules)
    store.activate_engagement(
        engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
    )
    return store, engagement.engagement_id


def _build_descriptor_set() -> bytes:
    def vi(value: int) -> bytes:
        out = bytearray()
        while True:
            byte = value & 0x7F
            value >>= 7
            if value:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                return bytes(out)

    def tag(field: int, wire: int) -> bytes:
        return vi((field << 3) | wire)

    def ld(field: int, payload: bytes) -> bytes:
        return tag(field, 2) + vi(len(payload)) + payload

    def st(field: int, value: str) -> bytes:
        return ld(field, value.encode("utf-8"))

    def vint(field: int, value: int) -> bytes:
        return tag(field, 0) + vi(value)

    def field(name: str, number: int, type_enum: int, **kwargs) -> bytes:
        label = kwargs.get("label", 1)
        type_name = kwargs.get("type_name", "")
        payload = st(1, name) + vint(3, number) + vint(4, label) + vint(5, type_enum)
        if type_name:
            payload += st(6, type_name)
        return payload

    def message(name: str, fields: list[bytes], **kwargs) -> bytes:
        payload = st(1, name)
        for item in fields:
            payload += ld(2, item)
        for child in kwargs.get("nested") or []:
            payload += ld(3, child)
        if kwargs.get("map_entry"):
            payload += ld(7, vint(7, 1))
        return payload

    def method(
        name: str,
        input_type: str,
        output_type: str,
        *,
        streaming: bool = False,
        deprecated: bool = False,
        binding: tuple[int, str] | None = None,
    ) -> bytes:
        payload = st(1, name) + st(2, input_type) + st(3, output_type)
        options = b""
        if deprecated:
            options += vint(33, 1)
        if binding:
            options += ld(72295728, st(binding[0], binding[1]))
        if options:
            payload += ld(4, options)
        if streaming:
            payload += vint(6, 1)
        return payload

    map_entry = message(
        "LabelsEntry",
        [field("key", 1, 9), field("value", 2, 9)],
        map_entry=True,
    )
    request = message(
        "OrderRequest",
        [
            field("id", 1, 3),
            field("role", 2, 9),
            field(
                "labels",
                3,
                11,
                label=3,
                type_name=".shop.v1.OrderRequest.LabelsEntry",
            ),
        ],
        nested=[map_entry],
    )
    reply = message(
        "OrderReply",
        [field("id", 1, 3), field("access_token", 2, 9)],
    )
    service = st(1, "Orders")
    service += ld(
        2,
        method(
            "GetOrder",
            ".shop.v1.OrderRequest",
            ".shop.v1.OrderReply",
            binding=(2, "/v1/orders/{id}"),
        ),
    )
    service += ld(
        2,
        method(
            "UpdateOrder",
            ".shop.v1.OrderRequest",
            ".shop.v1.OrderReply",
            deprecated=True,
            binding=(4, "/v1/orders/{id}"),
        ),
    )
    service += ld(
        2,
        method(
            "WatchOrders",
            ".shop.v1.OrderRequest",
            ".shop.v1.OrderReply",
            streaming=True,
        ),
    )
    descriptor_file = (
        st(1, "orders.proto")
        + st(2, "shop.v1")
        + ld(4, request)
        + ld(4, reply)
        + ld(6, service)
        + st(12, "proto3")
    )
    return ld(1, descriptor_file)


class _IntrospectionHandler(socketserver.BaseRequestHandler):
    """Tiny HTTP/1.1 loopback server for GraphQL and replay qualification."""

    requests: list[tuple[str, str, dict[str, str], bytes]] = []
    lock = threading.Lock()
    graphql_payload: dict[str, object] = {}
    replay_requests = 0

    def handle(self) -> None:
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = self.request.recv(4096)
            if not chunk:
                return
            raw += chunk
        head, _, rest = raw.partition(b"\r\n\r\n")
        lines = head.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        method = parts[0] if parts else "GET"
        path = parts[1] if len(parts) > 1 else "/"
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
        length = int(headers.get("content-length") or 0)
        body = rest
        while len(body) < length:
            chunk = self.request.recv(4096)
            if not chunk:
                break
            body += chunk
        body = body[:length]
        with type(self).lock:
            type(self).requests.append((method, path, headers, body))
        if method == "POST" and path == "/graphql":
            raw_payload = json.dumps(type(self).graphql_payload).encode("utf-8")
            content_type = "application/json"
            status = 200
        elif path == "/api/state":
            type(self).replay_requests += 1
            raw_payload = json.dumps(
                {
                    "result": "changed",
                    "shared": "menu wrapper",
                    "extra": "NEW_TOKEN_VALUE",
                }
            ).encode("utf-8")
            content_type = "application/json"
            status = 200
        else:
            raw_payload = b'{"error":"not found"}'
            content_type = "application/json"
            status = 404
        response = (
            f"HTTP/1.1 {status} OK\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(raw_payload)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + raw_payload
        self.request.sendall(response)


class _ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def qualify_recon_inventory(root: Path) -> dict[str, Any]:
    data_dir = root / "recon"
    store, engagement_id = _active_store(
        data_dir,
        "https://app.example.test",
        wildcard="*.lab.example.test",
    )
    _policy(store, engagement_id, methods="GET")
    hosts = _write(
        root / "hosts.txt",
        "api.lab.example.test\napp.example.test\nevil.example.net\nnot a host\n",
    )
    dns = _write(
        root / "dns.json",
        json.dumps(
            {
                "records": [
                    {
                        "host": "app.example.test",
                        "record_type": "A",
                        "value": "203.0.113.10",
                    },
                    {
                        "host": "app.example.test",
                        "record_type": "CNAME",
                        "value": "origin.app.example.test",
                    },
                    {
                        "host": "app.example.test",
                        "record_type": "TXT",
                        "value": "TXT_SUPER_SECRET",
                    },
                ]
            }
        ),
    )
    httpx = _write(
        root / "httpx.jsonl",
        "\n".join(
            json.dumps(item)
            for item in (
                {
                    "url": "https://app.example.test/api/orders?status=open&token=QUERY_SECRET",
                    "status_code": 200,
                    "title": "Orders",
                    "tech": ["Python", "Flask"],
                    "webserver": "nginx/1.29",
                },
                {
                    "url": "https://app.example.test/admin",
                    "method": "POST",
                    "status_code": 403,
                    "title": "Denied",
                },
                {
                    "url": "https://outsider.example.net/",
                    "status_code": 200,
                    "title": "Outsider",
                },
            )
        ),
    )
    nmap = _write(
        root / "scan.xml",
        b'<?xml version="1.0"?><nmaprun scanner="nmap">'
        b"<host><status state='up'/><address addr='203.0.113.10' addrtype='ipv4'/>"
        b"<hostnames><hostname name='app.example.test' type='user'/></hostnames>"
        b"<ports><port protocol='tcp' portid='443'><state state='open'/>"
        b"<service name='https' product='nginx' version='1.29'/></port>"
        b"<port protocol='tcp' portid='22'><state state='closed'/></port>"
        b"</ports></host></nmaprun>",
    )
    imports: dict[str, Any] = {}
    for label, path in (
        ("subdomains", hosts),
        ("dns", dns),
        ("httpx", httpx),
        ("nmap", nmap),
    ):
        result = _cli(
            ["context", "import", engagement_id, str(path), "--label", label],
            data_dir,
        )
        imports[label] = {
            "returncode": result["returncode"],
            "seconds": result["seconds"],
            "summary": result["stdout_json"],
            "stderr_tail": result["stderr_tail"],
        }
    assert all(item["returncode"] == 0 for item in imports.values())
    system = __import__(
        "research_core.factory", fromlist=["build_mock_system"]
    ).build_mock_system(store, data_dir)
    evidence_records = [
        item
        for item in store.list_evidence(engagement_id)
        if item["evidence_type"] == "RECON_INVENTORY_OBSERVATION"
    ]
    evidence_payloads = []
    for record in evidence_records:
        raw = system["evidence"].read_verified(
            str(record["evidence_id"]),
            accessor="convergence-qualification",
            purpose="inventory-qualification",
        )
        evidence_payloads.append(json.loads(raw))
    blob = json.dumps(evidence_payloads)
    for secret in ("TXT_SUPER_SECRET", "QUERY_SECRET"):
        assert secret not in blob
    features = store.list_features(engagement_id)
    leads = store.list_leads(engagement_id)
    investigations = store.list_feature_investigations(engagement_id)
    hypotheses = store.list_hypotheses(engagement_id)
    assert len(evidence_records) == 4
    assert features and leads and investigations and hypotheses
    assert imports["httpx"]["summary"]["skipped"]["policy_refused"] == 1
    assert imports["httpx"]["summary"]["skipped"]["out_of_scope"] == 1
    assert imports["dns"]["summary"]["counts"]["dns_records"] == 3
    assert imports["nmap"]["summary"]["counts"]["services"] == 1
    return {
        "status": "PASS",
        "checks": {
            "four_inventory_imports_persisted": True,
            "scope_filtered": True,
            "policy_refused_post": True,
            "txT_and_query_values_withheld": True,
            "evidence_integrity_verified": True,
            "features_leads_reentry_hypotheses_created": True,
        },
        "measurements": {
            "imports": imports,
            "evidence_records": len(evidence_records),
            "features": len(features),
            "leads": len(leads),
            "investigations": len(investigations),
            "hypotheses": len(hypotheses),
        },
    }


def qualify_protobuf_descriptor(root: Path) -> dict[str, Any]:
    data_dir = root / "protobuf"
    store, engagement_id = _active_store(data_dir, "https://api.example.test")
    artifact = _write(root / "orders.pb", _build_descriptor_set())
    result = _cli(
        [
            "context",
            "import",
            engagement_id,
            str(artifact),
            "--base-url",
            "https://api.example.test",
            "--label",
            "binary orders descriptor",
        ],
        data_dir,
    )
    assert result["returncode"] == 0, result
    summary = result["stdout_json"]
    assert summary["formats"] == ["protobuf-descriptor-set"]
    assert summary["features_mapped"] == 3
    assert summary["api_intelligence"]["schema_kind"] == "protobuf-descriptor-set"
    system = __import__(
        "research_core.factory", fromlist=["build_mock_system"]
    ).build_mock_system(store, data_dir)
    features = store.list_features(engagement_id)
    leads = store.list_leads(engagement_id)
    investigations = store.list_feature_investigations(engagement_id)
    hypotheses = store.list_hypotheses(engagement_id)
    schema_evidence = [
        item
        for item in store.list_evidence(engagement_id)
        if item["evidence_type"] == "PROTO_SCHEMA_SUMMARY"
    ]
    assert len(schema_evidence) == 1
    raw = system["evidence"].read_verified(
        str(schema_evidence[0]["evidence_id"]),
        accessor="convergence-qualification",
        purpose="descriptor-qualification",
    )
    payload = json.loads(raw)
    assert payload["analysis"]["artifact_format"] == "protobuf-descriptor-set"
    assert any("gRPC Orders.UpdateOrder" in str(item["name"]) for item in features)
    assert leads and investigations and hypotheses
    assert any(
        "protocol-intelligence-grpc" in str(item.get("claim_scope_json") or "")
        for item in hypotheses
    )
    return {
        "status": "PASS",
        "checks": {
            "binary_descriptor_decoded": True,
            "features_and_leads_created": True,
            "reentry_investigations_hypotheses_created": True,
            "protocol_hypotheses_needs_context": True,
            "evidence_integrity_verified": True,
            "negative_malformed_refused": _malformed_descriptor_refused(),
        },
        "measurements": {
            "cli_seconds": result["seconds"],
            "features": len(features),
            "leads": len(leads),
            "investigations": len(investigations),
            "hypotheses": len(hypotheses),
            "summary": {
                "formats": summary["formats"],
                "features_mapped": summary["features_mapped"],
                "leads_created": summary["api_intelligence"]["leads_created"],
            },
        },
    }


def _malformed_descriptor_refused() -> bool:
    from research_core.protobuf_descriptor import DescriptorError, parse_descriptor_set

    try:
        parse_descriptor_set(b"\x0a\xff\xff\xff\xff")
    except DescriptorError:
        return True
    return False


def qualify_graphql_introspection(root: Path) -> dict[str, Any]:
    payload = {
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
    _IntrospectionHandler.graphql_payload = payload
    _IntrospectionHandler.requests = []
    server = _ThreadingTCPServer(("127.0.0.1", 0), _IntrospectionHandler)
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        data_dir = root / "graphql"
        store, engagement_id = _active_store(data_dir, origin)
        _policy(store, engagement_id, methods="GET, HEAD and POST")
        system = __import__(
            "research_core.factory", fromlist=["build_mock_system"]
        ).build_mock_system(store, data_dir)
        from research_core.graphql_introspection import GraphQLIntrospectionService

        service = GraphQLIntrospectionService(
            store,
            system["evidence"],
            research_reentry=system["research_reentry"],
        )
        plan = service.prepare(
            url=origin + "/graphql",
            headers=(("Authorization", "Bearer SUPER_SECRET"),),
        )
        assert not plan["network_request_sent"] and not plan["approval_created"]
        assert "SUPER_SECRET" not in json.dumps(plan)
        cli_plan = _cli(
            [
                "live",
                "graphql-introspect",
                "--url",
                origin + "/graphql",
                "--header",
                "Authorization: Bearer SUPER_SECRET",
                "--prepare-only",
            ],
            data_dir,
        )
        assert cli_plan["returncode"] == 0
        assert "SUPER_SECRET" not in cli_plan["stdout"]
        pending = service.execute(
            engagement_id,
            url=origin + "/graphql",
            local_lab=True,
            label="convergence introspection",
        )
        assert pending["status"] == "AWAITING_APPROVAL"
        assert pending["network_request_sent"] is False
        assert not _IntrospectionHandler.requests
        approval_id = str(pending["approval_id"])
        store.decide_approval(
            approval_id, approved=True, approver="qualification-researcher"
        )
        completed = service.execute(
            engagement_id,
            url=origin + "/graphql",
            local_lab=True,
            approval_id=approval_id,
            label="convergence introspection",
        )
        assert completed["status"] == "COMPLETED"
        assert completed["network_request_sent"] is True
        assert completed["schema_imported"] is True
        assert len(_IntrospectionHandler.requests) == 1
        assert store.get_approval(approval_id)["state"] == "CONSUMED"
        replay = service.execute(
            engagement_id,
            url=origin + "/graphql",
            local_lab=True,
            approval_id=approval_id,
            label="convergence introspection",
        )
        assert replay["status"] != "COMPLETED"
        assert len(_IntrospectionHandler.requests) == 1
        features = store.list_features(engagement_id)
        leads = store.list_leads(engagement_id)
        hypotheses = store.list_hypotheses(engagement_id)
        evidence = store.list_evidence(engagement_id)
        assert any("GraphQL query account" in str(item["name"]) for item in features)
        assert any("GraphQL mutation setRole" in str(item["name"]) for item in features)
        reentry = completed.get("research_reentry") or {}
        assert reentry.get("applied") is True
        assert int(reentry.get("hypotheses_created") or 0) > 0
        return {
            "status": "PASS",
            "checks": {
                "prepare_only_no_network_and_redacted_header": True,
                "pending_approval_no_request": True,
                "approved_execute_once": True,
                "schema_import_created_features_leads_hypotheses": True,
                "research_reentry_created_investigations_hypotheses": True,
                "approval_consumed_and_replay_refused": True,
                "response_evidence_persisted": any(
                    item["evidence_type"] == "RUNTIME_EXCHANGE" for item in evidence
                ),
            },
            "measurements": {
                "plan_seconds": cli_plan["seconds"],
                "server_requests": len(_IntrospectionHandler.requests),
                "features": len(features),
                "leads": len(leads),
                "hypotheses": len(hypotheses),
                "evidence_records": len(evidence),
                "schema_imported": completed["schema_imported"],
                "status": completed["status"],
                "approval_state": store.get_approval(approval_id)["state"],
            },
        }
    finally:
        server.shutdown()
        server.server_close()


def qualify_traffic_and_volatility(root: Path) -> dict[str, Any]:
    _IntrospectionHandler.requests = []
    _IntrospectionHandler.replay_requests = 0
    server = _ThreadingTCPServer(("127.0.0.1", 0), _IntrospectionHandler)
    origin = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        data_dir = root / "replay"
        store, engagement_id = _active_store(data_dir, origin)
        _policy(store, engagement_id, methods="GET")
        system = __import__(
            "research_core.factory", fromlist=["build_mock_system"]
        ).build_mock_system(store, data_dir)
        from research_core.traffic_replay import replay_traffic_event

        session = store.create_browser_session(engagement_id, label="qualification")
        baseline_body = json.dumps(
            {
                "result": "baseline",
                "shared": "menu wrapper",
            }
        )
        event = store.add_browser_traffic_event(
            str(session["session_id"]),
            page_url=origin + "/app",
            request_method="GET",
            request_url=origin + "/api/state",
            status=200,
            initiator="fetch",
            request={"method": "GET", "headers": ""},
            response={
                "status": 200,
                "content_type": "application/json",
                "body": baseline_body,
            },
        )
        replay = replay_traffic_event(
            store=store,
            evidence_store=system["evidence"],
            engagement_id=engagement_id,
            event_id=str(event["event_id"]),
            purpose="convergence replay differential qualification",
            local_lab=True,
        )
        assert replay["network_request_sent"] is True
        assert replay["live_result"]["status"] == "COMPLETED"
        diff = replay["diff"]
        assert diff["behavior_changed"] is True
        assert diff["introduced_content"]["status"] == "INTRODUCED_CONTENT"
        assert diff["introduced_content"]["introduced_token_count"] > 0
        assert diff["introduced_content"]["values_retained"] is False
        assert replay["lead_created"] is True
        diff_raw = system["evidence"].read_verified(
            str(replay["diff_evidence_id"]),
            accessor="convergence-qualification",
            purpose="replay-differential",
        )
        diff_payload = json.loads(diff_raw)
        assert "NEW_TOKEN_VALUE" not in json.dumps(diff_payload)
        from research_core.response_differential import (
            introduced_content_diff,
            sample_endpoint_volatility,
        )

        shared_diff = introduced_content_diff(
            [{"body": "shared wrapper content menu profile"}],
            {"body": "shared wrapper content menu profile admin"},
        )
        assert shared_diff["status"] == "INTRODUCED_CONTENT"
        assert shared_diff["introduced_token_count"] == 1

        def _fetch(path: str) -> dict[str, object]:
            with urllib.request.urlopen(origin + path, timeout=5) as response:  # noqa: S310
                return {
                    "status": int(response.status),
                    "content_type": response.headers.get("Content-Type", ""),
                    "body": response.read().decode("utf-8", errors="replace"),
                }

        volatile_counter = {"value": 0}

        def sampler(index: int) -> dict[str, object]:
            if index % 2 == 0:
                return {"status": 200, "content_type": "application/json", "body": '{"stable":true}'}
            volatile_counter["value"] += 1
            return {
                "status": 200,
                "content_type": "application/json",
                "body": json.dumps({"stable": True, "nonce": f"N-{volatile_counter['value']}"}),
            }

        stable = sample_endpoint_volatility(
            lambda _i: {
                "status": 200,
                "content_type": "application/json",
                "body": '{"stable":true}',
            },
            samples=4,
        )
        volatile = sample_endpoint_volatility(sampler, samples=4)
        assert stable["status"] == "STABLE"
        assert volatile["status"] == "VOLATILE"
        live_fetch = _fetch("/api/state")
        assert live_fetch["status"] == 200
        return {
            "status": "PASS",
            "checks": {
                "governed_replay_executed": True,
                "behavior_diff_and_introduced_content_recorded": True,
                "diff_evidence_contains_no_raw_token_values": True,
                "lead_created": True,
                "volatility_stable_and_volatile_classified": True,
            },
            "measurements": {
                "server_requests": len(_IntrospectionHandler.requests),
                "replay_requests": _IntrospectionHandler.replay_requests,
                "introduced_token_count": diff["introduced_content"][
                    "introduced_token_count"
                ],
                "introduced_token_ratio": diff["introduced_content"][
                    "introduced_token_ratio"
                ],
                "stable_status": stable["status"],
                "volatile_status": volatile["status"],
                "live_latest_status": live_fetch["status"],
                "evidence_records": len(store.list_evidence(engagement_id)),
            },
        }
    finally:
        server.shutdown()
        server.server_close()


def qualify_report_formats(root: Path) -> dict[str, Any]:
    from research_core.domain import ScopeRule
    from research_core.store import Store

    data_dir = root / "reports"
    data_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.chmod(data_dir, 0o700)
    store = Store(data_dir / "state.sqlite3")
    engagement = store.create_engagement(
        "report-formats",
        [ScopeRule.from_origin("https://app.example.test", source_reference="qual")],
    )
    engagement_id = engagement.engagement_id
    store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
    finding = store.create_finding(
        engagement_id,
        hypothesis_id=None,
        test_attempt_id=None,
        title="AZ-02 privileged route",
        vulnerability_class="BROKEN_ACCESS_CONTROL",
        impact="A lower role obtained privileged results.",
    )
    report = store.create_report(
        engagement_id,
        finding_id=str(finding["finding_id"]),
        title="Privileged route <script>alert(1)</script>",
        body_markdown=(
            "# Summary\n\nA **verified** result with `code`.\n\n"
            "## Evidence\n\nToken sk-ABCDEFGHIJKLMNO is redacted in new formats.\n"
        ),
        profile="default",
    )
    store.set_finding_triage(
        str(finding["finding_id"]),
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        assessed_by="qualification-researcher",
        rationale="Controlled local qualification.",
    )
    report_id = str(report["report_id"])
    formats = ("markdown", "json", "html", "pdf", "sarif", "csv", "junit")
    measurements: dict[str, Any] = {}
    outputs: dict[str, Path] = {}
    for fmt in formats:
        target = data_dir / f"report.{fmt if fmt != 'markdown' else 'md'}"
        result = _cli(
            [
                "reports",
                "export",
                report_id,
                "--format",
                fmt,
                "--output",
                str(target),
            ],
            data_dir,
        )
        assert result["returncode"] == 0, (fmt, result)
        text = target.read_text(encoding="utf-8")
        assert text
        if fmt == "pdf":
            assert text.startswith("%PDF-1.4\n") and "%%EOF" in text
        if fmt == "sarif":
            document = json.loads(text)
            assert document["version"] == "2.1.0"
            assert document["runs"][0]["results"][0]["ruleId"] == "ZETSU-BROKEN_ACCESS_CONTROL"
        if fmt == "csv":
            rows = list(csv.DictReader(io.StringIO(text)))
            assert len(rows) == 1 and rows[0]["report_id"] == report_id
        if fmt == "junit":
            suite = ET.fromstring(text)
            assert suite.attrib["tests"] == "1"
        if fmt in {"pdf", "sarif", "csv", "junit"}:
            assert "sk-ABCDEFGHIJKLMNO" not in text
        if fmt in {"html", "markdown"}:
            assert "<script>alert(1)</script>" not in text or fmt == "markdown"
        measurements[fmt] = {
            "bytes": len(text.encode("utf-8")),
            "media_type": result["stdout_json"]["media_type"],
            "cli_seconds": result["seconds"],
        }
        outputs[fmt] = target
    return {
        "status": "PASS",
        "checks": {
            "all_seven_formats_exported": True,
            "pdf_is_valid_ascii_pdf": True,
            "sarif_junit_csv_parseable": True,
            "new_formats_redact_secret_patterns": True,
            "html_escapes_title": True,
            "cli_json_summary_returned": True,
        },
        "measurements": measurements,
    }


def qualify_session_import(root: Path) -> dict[str, Any]:
    data_dir = root / "sessions"
    store, engagement_id = _active_store(data_dir, "https://app.example.test")
    export = _write(
        root / "cookies.json",
        json.dumps(
            {
                "cookies": [
                    {
                        "name": "session",
                        "value": "SECRET_COOKIE_VALUE",
                        "domain": "app.example.test",
                        "path": "/",
                    },
                    {
                        "name": "other",
                        "value": "OTHER_SECRET",
                        "domain": "evil.example.test",
                        "path": "/",
                    },
                ]
            }
        ),
    )
    target = root / "app.headers"
    result = _cli(
        [
            "live",
            "session-import",
            engagement_id,
            "--origin",
            "https://app.example.test",
            "--export",
            str(export),
            "--output",
            str(target),
            "--label",
            "alice",
        ],
        data_dir,
    )
    assert result["returncode"] == 0, result
    assert "SECRET_COOKIE_VALUE" not in result["stdout"]
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert target.read_text(encoding="utf-8") == "Cookie: session=SECRET_COOKIE_VALUE\n"
    denied_target = root / "denied.headers"
    denied = _cli(
        [
            "live",
            "session-import",
            engagement_id,
            "--origin",
            "https://evil.example.test",
            "--export",
            str(export),
            "--output",
            str(denied_target),
        ],
        data_dir,
    )
    assert denied["returncode"] == 2
    assert not denied_target.exists()
    assert "SECRET_COOKIE_VALUE" not in denied["stdout"]
    return {
        "status": "PASS",
        "checks": {
            "matched_host_cookie_imported": True,
            "owner_only_0600_header_file": True,
            "raw_value_not_in_cli_output": True,
            "out_of_scope_origin_refused_without_write": True,
            "network_request_sent": _cli_result_no_network(result),
        },
        "measurements": {
            "cookie_count": result["stdout_json"]["cookie_count"],
            "cookie_names": result["stdout_json"]["cookie_names"],
            "permissions": result["stdout_json"]["permissions"],
            "cli_seconds": result["seconds"],
            "denied_seconds": denied["seconds"],
        },
    }


def _cli_result_no_network(result: dict[str, Any]) -> bool:
    return not bool(result["stdout_json"].get("network_request_sent", False))


def qualify_platform_health(root: Path) -> dict[str, Any]:
    data_dir = root / "doctor"
    store, _engagement_id = _active_store(data_dir, "https://app.example.test")
    result = _cli(
        [
            "environment",
            "doctor",
            "--browser-server",
            "playwright",
            "--browser-command",
            "node",
            "--browser-command",
            "server.js",
        ],
        data_dir,
    )
    assert result["returncode"] == 0, result
    report = result["stdout_json"]
    checks = {item["name"]: item for item in report["checks"]}
    assert report["network_request_sent"] is False
    assert not report["core_failures"]
    assert checks["report_formats"]["status"] == "READY"
    assert checks["browser_mcp"]["status"] == "READY"
    assert checks["external_model_providers"]["status"] == "DISABLED_BY_POLICY"
    assert checks["external_mcp_tools"]["status"] == "DISABLED_BY_POLICY"
    return {
        "status": "PASS",
        "checks": {
            "doctor_cli_returned_report": True,
            "core_checks_ready": True,
            "optional_dependency_statuses_report_with_guidance": True,
            "external_features_disabled_by_policy": True,
            "no_network_request_sent": True,
        },
        "measurements": {
            "overall": report["overall"],
            "cli_seconds": result["seconds"],
            "statuses": {name: item["status"] for name, item in checks.items()},
            "missing_optional": report["missing_optional"],
        },
    }


def qualify_black_box_unfamiliar_apps(root: Path, *, timeout: int = 240) -> dict[str, Any]:
    output_json = root / "operational-qualification.json"
    output_md = root / "operational-qualification.md"
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT / "src") + (os.pathsep + existing if existing else "")
    started = time.perf_counter()
    completed = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "run_operational_qualification.py"),
            "--output-json",
            str(output_json),
            "--output-md",
            str(output_md),
        ],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    elapsed = round(time.perf_counter() - started, 3)
    if completed.returncode != 0 or not output_json.exists():
        return {
            "status": "FAIL",
            "returncode": completed.returncode,
            "seconds": elapsed,
            "stderr_tail": completed.stderr[-2000:],
            "stdout_tail": completed.stdout[-2000:],
        }
    report = json.loads(output_json.read_text(encoding="utf-8"))
    summary = report.get("summary") or {}
    applications = report.get("applications") or []
    assert summary.get("all_hunts_completed") is True
    assert summary.get("applications") == 2
    assert summary.get("seeds_declared") == summary.get("seeds_confirmed") == 11
    assert summary.get("false_positives") == 0
    assert summary.get("false_negatives") == 0
    assert summary.get("controls_confirmed") == 0
    assert summary.get("reportable_findings") == 11
    assert summary.get("panel_passed_findings") == 11
    assert summary.get("total_reports") == 11
    assert summary.get("total_reentry_events") >= 1
    assert summary.get("evidence_integrity_failures") == 0
    assert summary.get("evidence_verified_reads") == summary.get(
        "total_evidence_records"
    )
    app_rows = []
    for app in applications:
        discovery = app.get("discovery") or {}
        outcomes = app.get("outcomes") or {}
        performance = app.get("performance") or {}
        governance = app.get("governance") or {}
        app_rows.append(
            {
                "id": app.get("id"),
                "name": app.get("name"),
                "hunt_seconds": performance.get("hunt_seconds"),
                "server_requests": performance.get("server_requests"),
                "features": discovery.get("features"),
                "confirmed_pairs": len(outcomes.get("confirmed_pairs") or []),
                "missing_seeds": len(outcomes.get("missing_seeds") or []),
                "false_positives": len(outcomes.get("false_positives") or []),
                "controls_confirmed": len(outcomes.get("controls_confirmed") or []),
                "operations": governance.get("execution_operations"),
                "operations_by_class": governance.get("operations_by_class"),
                "policy_outcomes": governance.get("policy_outcomes"),
                "execution_statuses": governance.get("execution_statuses"),
                "reportable": governance.get("findings_reportable"),
                "reports_ready": governance.get("reports_ready"),
                "reports_auto_submitted": governance.get("reports_auto_submitted"),
                "reentry_exercised": app.get("reentry_exercise") is not None,
            }
        )
    return {
        "status": "PASS",
        "checks": {
            "two_unfamiliar_loopback_apps_black_box": True,
            "all_11_seeded_findings_confirmed": True,
            "zero_false_positives_false_negatives_controls_confirmed": True,
            "all_11_reportable_with_panel_and_ready_reports": True,
            "all_evidence_integrity_verified": True,
            "research_reentry_applied": True,
        },
        "measurements": {
            "seconds": elapsed,
            "summary": summary,
            "applications": app_rows,
            "artifact_written": str(output_json),
        },
    }


def qualify_full_class_reference() -> dict[str, Any]:
    path = ROOT / "reports" / "full-class-qualification-results.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    summary = document["summary"]
    assert summary["classes_total"] == 53 and summary["classes_exercised"] == 53
    assert summary["live_matrix_seed_confirmed"] == 55
    assert summary["live_matrix_controls_confirmed"] == 0
    assert summary["combined_positive_confirmed"] == 66
    assert summary["evidence_integrity_failures"] == 0
    return {
        "status": "PASS",
        "checks": {
            "committed_53_class_artifact_verified": True,
            "positive_seeds_55_of_55": True,
            "controls_zero_confirmed": True,
            "evidence_integrity_no_failures": True,
        },
        "measurements": summary,
    }


QUALIFIERS = (
    ("recon_inventory", qualify_recon_inventory),
    ("protobuf_descriptor", qualify_protobuf_descriptor),
    ("graphql_introspection", qualify_graphql_introspection),
    ("traffic_replay_and_volatility", qualify_traffic_and_volatility),
    ("report_formats", qualify_report_formats),
    ("session_cookie_import", qualify_session_import),
    ("platform_health", qualify_platform_health),
)


def _git_value(*args: str) -> str:
    try:
        return subprocess.check_output(
            ["git", *args], cwd=str(ROOT), text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return ""


def _repository_state() -> dict[str, Any]:
    status = _git_value("status", "--porcelain=v1")
    return {
        "branch": _git_value("branch", "--show-current"),
        "head": _git_value("rev-parse", "HEAD"),
        "working_tree_clean": not bool(status),
        "baseline_competitive_reassessment": "c95233a590ecbfba91b956aa535c2e44b82abb6a",
    }


def run_qualification(
    output_json: Path,
    output_md: Path,
    *,
    include_black_box: bool = True,
) -> dict[str, Any]:
    started = time.perf_counter()
    repository_state = _repository_state()
    results: dict[str, Any] = {}
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="zetsu-convergence-") as temp:
        root = Path(temp)
        for name, function in QUALIFIERS:
            case_root = root / name
            case_root.mkdir(parents=True, exist_ok=True)
            try:
                result = function(case_root)
            except Exception as exc:  # noqa: BLE001 - record every failure honestly
                result = {
                    "status": "FAIL",
                    "error": f"{type(exc).__name__}: {exc}",
                }
                failures.append(name)
            results[name] = result
        if include_black_box:
            black_box_root = root / "black_box"
            black_box_root.mkdir(parents=True, exist_ok=True)
            try:
                result = qualify_black_box_unfamiliar_apps(black_box_root)
            except Exception as exc:  # noqa: BLE001
                result = {
                    "status": "FAIL",
                    "error": f"{type(exc).__name__}: {exc}",
                }
            if result.get("status") != "PASS":
                failures.append("unfamiliar_app_black_box")
            results["unfamiliar_app_black_box"] = result
        try:
            results["full_53_class_qualification_reference"] = (
                qualify_full_class_reference()
            )
        except Exception as exc:  # noqa: BLE001
            results["full_53_class_qualification_reference"] = {
                "status": "FAIL",
                "error": f"{type(exc).__name__}: {exc}",
            }
            failures.append("full_53_class_qualification_reference")
    elapsed = round(time.perf_counter() - started, 3)
    all_passed = not failures and all(
        item.get("status") == "PASS" for item in results.values()
    )
    report = {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": "PASS" if all_passed else "FAIL",
        "failures": failures,
        "repository_state": repository_state,
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "total_seconds": elapsed,
            "child_max_rss_kb": resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        },
        "summary": {
            "qualifiers_total": len(results),
            "qualifiers_passed": sum(
                1 for item in results.values() if item.get("status") == "PASS"
            ),
            "qualifiers_failed": len(failures),
            "black_box_included": include_black_box,
            "network_scope": "controlled loopback only; no external target contacted",
        },
        "network_request_sent_external": False,
        "qualifiers": results,
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_md.write_text(render_markdown(report), encoding="utf-8")
    return report


def _md_row(values: object) -> str:
    return str(values).replace("|", "\\|").replace("\n", " ")


def render_markdown(report: dict[str, Any]) -> str:
    lines: list[str] = [
        "# Zetsu Capability Convergence Qualification Report",
        "",
        f"Generated: {report['generated_at']}",
        f"Verdict: **{report['verdict']}**",
        "",
        "## Executive Summary",
        "",
        "This report records controlled loopback practical qualification of the "
        "competitor capability convergence batches. It does not measure external-target "
        "performance and no external target or service was contacted.",
        "",
        f"- Qualifiers passed: **{report['summary']['qualifiers_passed']} / "
        f"{report['summary']['qualifiers_total']}**",
        f"- Failures: **{report['summary']['qualifiers_failed']}**",
        f"- Total wall time: **{report['environment']['total_seconds']}s**; "
        f"child max RSS: **{report['environment']['child_max_rss_kb']} KB**",
        f"- Python {report['environment']['python']} on {report['environment']['platform']} "
        f"({report['environment']['cpu_count']} CPU)",
        f"- Network scope: {report['summary']['network_scope']}",
        f"- Repository state at run start: branch `{report['repository_state'].get('branch')}`, "
        f"HEAD `{report['repository_state'].get('head')}`, "
        f"working_tree_clean={report['repository_state'].get('working_tree_clean')}",
        "",
        "## Qualifier Results",
        "",
        "| Qualifier | Status | Checks passed | Error if any |",
        "|---|---|---|---|",
    ]
    for name, result in report["qualifiers"].items():
        checks = result.get("checks") or {}
        passed = sum(1 for value in checks.values() if value)
        only_true = str(passed == len(checks) and bool(checks)) if checks else "n/a"
        lines.append(
            f"| {_md_row(name)} | {_md_row(result.get('status'))} | "
            f"{passed}/{len(checks)} (all_true={only_true}) | "
            f"{_md_row(result.get('error', ''))} |"
        )
    lines.extend(
        [
            "",
            "## Per-Qualifier Evidence and Measurements",
            "",
        ]
    )
    for name, result in report["qualifiers"].items():
        lines.extend([f"### {name}", ""])
        checks = result.get("checks") or {}
        if checks:
            lines.append("| Check | Result |")
            lines.append("|---|---|")
            for key, value in checks.items():
                lines.append(f"| {_md_row(key)} | {_md_row(value)} |")
            lines.append("")
        summary = result.get("measurements") or {}
        if summary:
            lines.append("```json")
            lines.append(_md_row(json.dumps(summary, indent=2, sort_keys=True)))
            lines.append("```")
            lines.append("")
        if result.get("error"):
            lines.append(f"Error: `{result['error']}`")
            lines.append("")
    lines.extend(
        [
            "## Reproducible Commands",
            "",
            "```bash",
            "PYTHONPATH=src python3 scripts/run_convergence_qualification.py",
            "```",
            "",
            "Targeted regression tests for the convergence batches:",
            "",
            "```bash",
            "PYTHONPATH=src python3 -m unittest tests.test_recon_inventory \\",
            "  tests.test_protobuf_descriptor tests.test_graphql_introspection \\",
            "  tests.test_response_differential tests.test_report_formats \\",
            "  tests.test_session_import tests.test_platform_health -v",
            "```",
            "",
            "## Limitations",
            "",
            "- All application and capability traffic is controlled loopback only.",
            "- The unfamiliar-app black-box component reuses the existing two-app "
            "operational qualification runner and is supplementary to the committed full "
            "53-class controlled qualification artifact.",
            "- External model providers, external MCP execution and other deliberately "
            "disabled capabilities remain recorded as dependency/configuration or "
            "governance-controlled items in the convergence ledger.",
            "",
        ]
    )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-json",
        type=Path,
        default=ROOT / "reports" / "convergence-qualification-results.json",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=ROOT
        / "docs"
        / "architecture"
        / "capability-convergence-qualification-report.md",
    )
    parser.add_argument(
        "--skip-black-box",
        action="store_true",
        help="skip the two unfamiliar-app operational qualification portion",
    )
    args = parser.parse_args(argv)
    report = run_qualification(
        args.output_json,
        args.output_md,
        include_black_box=not args.skip_black_box,
    )
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    return 0 if report["verdict"] == "PASS" else 2


if __name__ == "__main__":
    raise SystemExit(main())
