#!/usr/bin/env python3
"""Deterministic engine verification smoke across Zetsu's local engines.

This script runs each major local engine against an isolated temporary state
directory, reports a pass/fail row per engine, and leaves no repository state.
It contacts no external target and mutates no source tree; the live transport
(including approved state-changing methods), precision matrix and real loopback
paths remain verified by the test suite and ``tests/test_live_state_changing.py``.

Usage:
    PYTHONPATH=src python3 scripts/verify_engines.py
"""
from __future__ import annotations

import contextlib
import html
import io
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))


def _write_json(path: Path, value: object) -> Path:
    path.write_text(json.dumps(value), encoding="utf-8")
    return path


def _active_system(root: Path, origin: str = "https://app.example.test"):
    from research_core.domain import ScopeRule
    from research_core.factory import build_mock_system
    from research_core.store import Store

    store = Store(root / "state.sqlite3")
    engagement = store.create_engagement(
        "verify-engines",
        [ScopeRule.from_origin(origin, source_reference="engine verification")],
    )
    store.activate_engagement(
        engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
    )
    system = build_mock_system(store, root)
    return store, engagement.engagement_id, system


def check_store() -> str:
    from research_core.domain import ScopeRule
    from research_core.store import Store

    with tempfile.TemporaryDirectory() as temp:
        store = Store(Path(temp) / "state.sqlite3")
        engagement = store.create_engagement(
            "store-check",
            [ScopeRule.from_origin("https://app.example.test", source_reference="v")],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        loaded = store.get_engagement(engagement.engagement_id)
        assert loaded is not None and loaded.state.value == "ACTIVE"
        assert store.list_events(engagement.engagement_id)
        return "schema, scoped engagement, audit event"


def check_policy_scope() -> str:
    from research_core.domain import OperationClass, OperationIntent
    from research_core.policy import PolicyEngine

    with tempfile.TemporaryDirectory() as temp:
        store, engagement_id, _system = _active_system(Path(temp))
        engine = PolicyEngine(store)
        allowed = engine.evaluate(
            OperationIntent(
                engagement_id,
                "GET",
                "https://app.example.test/",
                OperationClass.READ_ONLY,
                "verify policy",
            )
        )
        denied = engine.evaluate(
            OperationIntent(
                engagement_id,
                "GET",
                "https://other.example.net/",
                OperationClass.READ_ONLY,
                "verify refusal",
            )
        )
        assert allowed.outcome.value == "ALLOW", allowed.reason
        assert denied.outcome.value == "DENY", denied.reason
        return "in-scope ALLOW, out-of-scope DENY"


def check_mock_pipeline_and_evidence() -> str:
    from research_core.domain import ScopeRule
    from research_core.factory import build_mock_system
    from research_core.store import Store

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store = Store(root / "state.sqlite3")
        origin = "https://app.example.test"
        engagement = store.create_engagement(
            "pipeline-check",
            [ScopeRule.from_origin(origin, source_reference="verify")],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        system = build_mock_system(store, root)
        summary = system["orchestrator"].run_mock_engagement(
            engagement.engagement_id
        )
        assert summary.findings >= 1, summary
        assert summary.reports >= 1, summary
        assert summary.hypotheses >= 1, summary
        evidence = system["evidence"]
        records = store.list_evidence(engagement.engagement_id)
        assert records
        payload = evidence.read_verified(
            str(records[0]["evidence_id"]),
            accessor="verify-engines",
            purpose="engine verification",
        )
        assert payload
        dashboard = system["dashboard"].summary(engagement.engagement_id)
        assert dashboard["counts"]["findings"] >= 1
        return (
            f"recon/hunting/planning/execution/verification/evidence/reporting: "
            f"{summary.findings} findings, {summary.reports} reports, "
            f"{len(records)} evidence records"
        )


def check_surface_import() -> str:
    from research_core.surface_import import (
        SurfaceImportService,
        parse_surface_artifact,
    )

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store, engagement_id, system = _active_system(root)
        har = {
            "log": {
                "entries": [
                    {
                        "request": {
                            "method": "GET",
                            "url": "https://app.example.test/api/orders?page=1",
                        },
                        "response": {
                            "status": 200,
                            "content": {"mimeType": "application/json"},
                        },
                    }
                ]
            }
        }
        path = _write_json(root / "capture.har", har)
        service = SurfaceImportService(store, system["evidence"])
        summary = service.import_artifact(engagement_id, path=path)
        assert summary["endpoints_imported"] == 1, summary
        assert summary["features_mapped"] == 1, summary
        wsdl = (
            b'<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" '
            b'xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/">'
            b'<service><port><soap:address '
            b'location="https://app.example.test/soap"/></port></service></definitions>'
        )
        parsed = parse_surface_artifact(wsdl, name="service.wsdl")
        assert parsed.formats == ["wsdl"] and len(parsed.endpoints) == 1
        return "HAR import, WSDL parse, scope-mapped feature/Evidence"


def check_verifiers() -> str:
    from research_core.class_verifiers import VERIFIERS, verify
    from research_core.injection_verification import classify_reflection
    from research_core.sql_verification import verify_boolean_differential

    for subclass in VERIFIERS:
        verdict = verify(subclass, {"dimensions": {}}, {})
        assert verdict is not None and verdict.verdict == "INCONCLUSIVE", subclass
    marker = "zetsu-verify<i>x</i>"
    assert classify_reflection(marker, f"<p>{marker}</p>").verdict == "VULNERABLE"
    assert (
        classify_reflection(marker, f"<p>{html.escape(marker)}</p>").verdict
        == "NOT_VULNERABLE"
    )
    finding = verify_boolean_differential(
        baseline="Showing results for alpha",
        true_response="Search results: " + ("row;" * 80),
        false_response="No rows found",
    )
    assert finding.verdict == "VULNERABLE", finding
    return (
        f"{len(VERIFIERS)} class verifiers fail closed; reflection and SQL "
        "differential decisions correct"
    )


def check_triage_and_report_export() -> str:
    from research_core.cli import main
    from research_core.cvss import score_vector
    from research_core.domain import ScopeRule
    from research_core.store import Store

    assert score_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").base_score == 9.8
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "report-check",
            [ScopeRule.from_origin("https://app.example.test", source_reference="v")],
        )
        finding = store.create_finding(
            engagement.engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="INJ-04 in /search",
            vulnerability_class="INJECTION",
            impact="A boolean SQL predicate changes the result set.",
        )
        store.set_finding_triage(
            str(finding["finding_id"]),
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            assessed_by="verify-engines",
        )
        report = store.create_report(
            engagement.engagement_id,
            finding_id=str(finding["finding_id"]),
            title="INJ-04 report",
            body_markdown="# Summary\n\nA **verified** claim.",
        )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            code = main(
                [
                    "reports",
                    "export",
                    str(report["report_id"]),
                    "--format",
                    "html",
                    "--data-dir",
                    str(root),
                ]
            )
        assert code == 0
        assert "INJ-04 report" in output.getvalue()
        assert "<strong>verified</strong>" in output.getvalue()
        assert "CVSS 3.1 9.8 (CRITICAL)" in output.getvalue()
        return "CVSS 3.1 scoring, finding triage, escaped HTML report export"


def check_traffic_and_parameter_intel() -> str:
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store, engagement_id, system = _active_system(root)
        session = store.create_browser_session(engagement_id, label="verify")
        session_id = str(session["session_id"])
        for index in range(3):
            store.add_browser_traffic_event(
                session_id,
                page_url="https://app.example.test/app",
                request_method="GET",
                request_url=(
                    "https://app.example.test/api/orders?"
                    f"page={index + 1}&email=user{index}@example.test"
                ),
                status=200,
                initiator="fetch",
                request={"method": "GET"},
                response={
                    "status": 200,
                    "content_type": "application/json",
                    "body": "a" * 120,
                },
            )
        store.add_browser_traffic_event(
            session_id,
            page_url="https://app.example.test/app",
            request_method="GET",
            request_url=(
                "https://app.example.test/api/orders?"
                "page=999&email=other@example.test"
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
        report = system["traffic_analysis"].analyze(engagement_id)
        assert report["anomaly_count"] >= 1, report
        profiles = report["parameters"]
        assert any(
            item["type"] == "integer"
            for row in profiles
            for item in row["parameters"]
        ), profiles
        return (
            f"template normalization, {report['anomaly_count']} anomaly, "
            f"{len(profiles)} parameter profile(s)"
        )


def check_session_profile() -> str:
    from research_core.session_profile import (
        load_session_profile,
        parse_session_profile,
    )

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        for name in ("a.headers", "b.headers"):
            path = root / name
            path.write_text("Cookie: session=placeholder\n", encoding="utf-8")
            path.chmod(0o600)
        profile = _write_json(
            root / "sessions.json",
            {
                "schema_version": 1,
                "sessions": [
                    {
                        "label": "user-a",
                        "tenant": "tenant-a",
                        "headers_file": "a.headers",
                        "hosts": ["app.example.test"],
                    },
                    {
                        "label": "user-b",
                        "tenant": "tenant-b",
                        "headers_file": "b.headers",
                        "hosts": ["app.example.test"],
                    },
                ],
            },
        )
        loaded = load_session_profile(
            profile,
            header_reader=lambda path: (("Cookie", f"session={path.name}"),),
        )
        assert [item["account_context"] for item in loaded] == [
            "account-a",
            "account-b",
        ]
        assert parse_session_profile(
            {"sessions": [{"label": "x", "headers_file": "a", "hosts": ["app.test"]}]}
        )
        return "two identities, relative header files, validated schema"


def check_dashboard_and_search() -> str:
    from research_core.app_pages import AppPages
    from research_core.domain import ScopeRule
    from research_core.factory import build_mock_system
    from research_core.program_policy import ProgramPolicyIngestor
    from research_core.store import Store

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "dashboard-check",
            [ScopeRule.from_origin("https://app.example.test", source_reference="v")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(
            engagement_id, f"ACTIVATE {engagement_id}"
        )
        system = build_mock_system(store, root)
        ingestor = ProgramPolicyIngestor(store)
        policy = ingestor.ingest(
            engagement_id=engagement_id,
            program_name="Verify",
            source_reference="verify",
            text="# Verify\n## In scope\n- app.example.test\n"
            "## Rules\n- GET requests are permitted\n- 60 requests per minute\n",
        )
        ingestor.review(
            policy["policy_id"],
            reviewer="verify-engines",
            role="RESEARCHER",
            rationale="engine verification",
        )
        store.create_finding(
            engagement_id,
            hypothesis_id=None,
            test_attempt_id=None,
            title="Verify finding",
            vulnerability_class="MISCONFIGURATION",
            impact="verification fixture",
        )
        summary = system["dashboard"].summary(engagement_id)
        pages = AppPages(system, store)
        overview = pages.overview(summary, csrf="csrf", session_id="verify")
        live = pages.live(summary, csrf="csrf", session_id="verify")
        search = pages.search(summary, query="Verify", session_id="verify")
        assert 'class="sidebar"' in overview and "--bg:#030507" in overview
        assert "Live operations" in live and "live-request" in live
        assert "Verify finding" in search
        return "dark sidebar shell, live operations page, global search"

def check_tool_catalog() -> str:
    from research_core.domain import ScopeRule
    from research_core.factory import build_mock_system
    from research_core.store import Store

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "tools-check",
            [ScopeRule.from_origin("https://app.example.test", source_reference="v")],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        system = build_mock_system(store, root)
        catalog = system["tool_catalog"]
        names = {item["tool_name"] for item in catalog.catalog()}
        expected = {
            "coverage_lookup",
            "evidence_digest",
            "feature_lookup",
            "finding_lookup",
            "research_search",
            "technology_lookup",
            "bundle_surface_lookup",
            "api_surface_lookup",
            "traffic_event_lookup",
            "mcp:external",
        }
        assert expected <= names, sorted(names)
        report = catalog.assert_mock_only()
        assert report["mock_only"] is True
        assert report["external_tools_without_executor"] == ["mcp:external"]
        return (
            f"{len(names)} catalog entries, local read-only tools executable, "
            "external MCP still disabled"
        )

def check_wordlist_and_oast() -> str:
    from research_core.domain import ScopeRule
    from research_core.factory import build_mock_system
    from research_core.live_recon import load_path_wordlist
    from research_core.oast import OastService
    from research_core.store import Store

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "oast-check",
            [ScopeRule.from_origin("https://app.example.test", source_reference="v")],
        )
        engagement_id = engagement.engagement_id
        store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
        system = build_mock_system(store, root)
        wordlist = root / "paths.txt"
        wordlist.write_text(
            "# probes\n/health\n/logout\n/admin/../etc/passwd\n/hidden-admin\n",
            encoding="utf-8",
        )
        assert load_path_wordlist(wordlist) == ("/health", "/hidden-admin")
        service = OastService(store, evidence_store=system["evidence"])
        token = service.issue_token(engagement_id, label="verify")
        callback = service.record_callback(
            str(token["token"]),
            method="GET",
            path=f"/oast/{token['token']}",
            headers=[("Authorization", "Bearer secret")],
        )
        assert callback["headers"]["authorization"] == "[redacted]"
        assert callback["evidence_id"]
        assert service.wait_for_callback(str(token["token_id"]), timeout_seconds=1)
        from research_core.class_verifiers import verify as verify_class
        from research_core.hunting import _live_class_rules
        from research_core.live_class_attempt import LiveClassAttemptService
        from research_core.oast import validate_callback_base_url

        assert "SRF-01" in LiveClassAttemptService.DEFAULT_ENABLED_SUBCLASSES
        assert any(
            rule[0] == "SRF-01" for rule in _live_class_rules("/fetch", False)
        )
        assert validate_callback_base_url("http://127.0.0.1:8888") == "http://127.0.0.1:8888"
        verdict = verify_class(
            "SRF-01",
            {"dimensions": {}},
            {
                "baseline": [
                    {
                        "_payload": {
                            "request": {
                                "url": "https://app.example.test/fetch?url=http://callback",
                                "method": "GET",
                                "headers": {},
                            },
                            "response": {"status": 200, "headers": {}, "body": ""},
                        }
                    }
                ],
                "alternate": [],
                "control": [],
                "mapped": [],
                "oast_callbacks": [{"callback_id": "verify", "valid": True}],
                "coverage_complete": True,
                "invalid_count": 0,
            },
        )
        assert verdict is not None and verdict.confirms
        return "bounded safe wordlist and redacted correlated OAST callback Evidence"

def check_live_gate() -> str:
    from research_core.live_stack import LiveStackRefused, build_live_stack
    from research_core.live_transport import (
        LIVE_TRANSPORT_ENABLED,
        LiveTransport,
        LiveTransportDisabled,
    )

    with tempfile.TemporaryDirectory() as temp:
        store, engagement_id, _system = _active_system(Path(temp))
        assert LIVE_TRANSPORT_ENABLED is True
        try:
            LiveTransport(store, activate="wrong")
        except LiveTransportDisabled:
            pass
        else:
            raise AssertionError("a wrong activation token composed the transport")
        stack = build_live_stack(
            store,
            engagement_id=engagement_id,
            allowed_cidrs_or_hosts=("app.example.test",),
            allow_private_addresses=False,
        )
        assert stack.is_mock is False and stack.issuer is not None
        try:
            build_live_stack(
                store,
                engagement_id=engagement_id,
                allowed_cidrs_or_hosts=(),
                allow_private_addresses=False,
            )
        except LiveStackRefused:
            return (
                "LIVE_TRANSPORT_ENABLED=True; token/no-allowlist refusals hold "
                "and the real stack composes"
            )
        raise AssertionError("the live stack composed without an allowlist")


def check_capability_completion() -> str:
    from research_core.browser_dom_attempt import BrowserDomAttemptService
    from research_core.claim_integrity import dom_xss_claim_scope
    from research_core.oast_body_probe import XxeOastBodyService, build_xxe_payload
    from research_core.scenario_runner import ScenarioExecutionService
    from research_core.session_lifecycle import SessionLifecycleService
    from research_core.vulnerability_coverage import build_universe

    universe = build_universe()
    assert universe["denominator"]["canonical_classes"] == 53
    assert universe["denominator"]["total_universe_entries"] == 70
    assert len(universe["operational_entries"]) == 53
    assert all(
        not item["unmapped_ids"]
        for item in universe["framework_catalog"].values()
    )
    scope = dom_xss_claim_scope(
        feature_name="DOM page", path_template="/dom"
    )
    assert scope["dimensions"]["canary"] and scope["dimensions"]["marker"]
    payload = build_xxe_payload("http://127.0.0.1:8888/oast/token")
    assert b"<!ENTITY xxe SYSTEM" in payload
    for service in (
        BrowserDomAttemptService,
        SessionLifecycleService,
        XxeOastBodyService,
        ScenarioExecutionService,
    ):
        assert service is not None and service.__name__
    return (
        "coverage matrix 53 canonical/17 universe candidates/53 operational; "
        "DOM/AUTH-05/XXE-body/scenario services wired and importable"
    )


def check_protocol_and_reentry() -> str:
    import json
    import tempfile
    from pathlib import Path

    from research_core.domain import ScopeRule
    from research_core.factory import build_mock_system
    from research_core.protocol_intelligence import (
        analyze_proto_schema,
        analyze_websocket_transcript,
    )
    from research_core.research_reentry import ResearchReentryService
    from research_core.store import Store

    proto = analyze_proto_schema(
        'syntax = "proto3"; message Req { string id = 1; string role = 2; } '
        'message Res { string access_token = 1; } '
        'service S { rpc Update(Req) returns (Res) { '
        'option (google.api.http) = { post: "/v1/update/{id}" }; } }'
    )
    assert proto["operation_count"] == 1
    assert proto["operations"][0]["operation_class"] == "STATE_CHANGING"
    ws = analyze_websocket_transcript(
        {
            "endpoint": "wss://app.example.test/ws?token=SECRET",
            "messages": [
                {"direction": "client", "data": {"action": "deleteItem", "token": "SECRET"}},
                {"direction": "server", "data": {"type": "deleted"}},
            ],
        }
    )
    assert ws["summary"]["state_changing_client_type_count"] == 1
    blob = json.dumps({"proto": proto, "ws": ws})
    assert "SECRET" not in blob
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        store = Store(root / "state.sqlite3")
        engagement = store.create_engagement(
            "verify-protocol",
            [ScopeRule.from_origin("https://app.example.test", source_reference="verify")],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        system = build_mock_system(store, root)
        assert isinstance(system["research_reentry"], ResearchReentryService)
        assert system["campaign_loop"].reentry is system["research_reentry"]
    return (
        "gRPC/Protobuf and WebSocket transcript analysis are bounded and "
        "secret-free; research re-entry is wired into campaign loops"
    )


def check_convergence_recon_and_session() -> str:
    import json
    import stat
    import tempfile
    from pathlib import Path

    from research_core.domain import ScopeRule
    from research_core.factory import build_mock_system
    from research_core.recon_inventory import (
        ReconInventoryService,
        detect_inventory_kind,
    )
    from research_core.session_import import (
        import_cookies_to_header_file,
        parse_cookie_export,
    )
    from research_core.store import Store

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        data_dir = root / "data"
        data_dir.mkdir(mode=0o700)
        data_dir.chmod(0o700)
        store = Store(data_dir / "state.sqlite3")
        engagement = store.create_engagement(
            "verify-inventory",
            [ScopeRule.from_origin("https://app.example.test", source_reference="v")],
        )
        store.activate_engagement(
            engagement.engagement_id, f"ACTIVATE {engagement.engagement_id}"
        )
        system = build_mock_system(store, data_dir)
        hosts = root / "hosts.txt"
        hosts.write_text("app.example.test\nevil.example.net\n", encoding="utf-8")
        assert detect_inventory_kind(hosts.read_bytes(), name="hosts.txt") == "subdomain_list"
        summary = ReconInventoryService(store, system["evidence"]).import_artifact(
            engagement.engagement_id, path=hosts
        )
        assert summary["entries_imported"] == 1 and summary["skipped"]["out_of_scope"] == 1
        parsed = parse_cookie_export(
            json.dumps(
                [
                    {
                        "name": "session",
                        "value": "SECRET",
                        "domain": "app.example.test",
                        "path": "/",
                    }
                ]
            ),
            name="cookies.json",
        )
        assert parsed["format"] == "json"
        target = root / "headers.txt"
        cookie_summary = import_cookies_to_header_file(
            root / "cookies.json" if False else _write_json(root / "cookies.json", [{"name": "session", "value": "SECRET", "domain": "app.example.test", "path": "/"}]),
            output_path=target,
            host="app.example.test",
        )
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert cookie_summary["raw_values_returned"] is False
        return "scoped recon inventory import, cookie parsing and 0600 header export"


def check_convergence_protobuf_and_graphql() -> str:
    from research_core.graphql_introspection import (
        GRAPHQL_INTROSPECTION_OPERATION,
        prepare_introspection,
    )
    from research_core.protobuf_descriptor import descriptor_set_to_proto_source
    from research_core.protocol_intelligence import analyze_proto_descriptor_set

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

    field = (
        st(1, "id")
        + vint(3, 1)
        + vint(4, 1)
        + vint(5, 3)
    )
    message = st(1, "Req") + ld(2, field)
    method_payload = st(1, "Get") + st(2, ".acme.Req") + st(3, ".acme.Req")
    method_payload += ld(
        4, ld(72295728, st(2, "/v1/get"))
    )
    service = st(1, "Svc") + ld(2, method_payload)
    descriptor_file = (
        st(1, "acme.proto")
        + st(2, "acme")
        + ld(4, message)
        + ld(6, service)
        + st(12, "proto3")
    )
    raw = ld(1, descriptor_file)
    source, metadata = descriptor_set_to_proto_source(raw)
    assert metadata["package"] == "acme" and "service Svc" in source
    analysis = analyze_proto_descriptor_set(raw)
    assert analysis["artifact_format"] == "protobuf-descriptor-set"
    assert analysis["operations"][0]["method"] == "GET"
    plan = prepare_introspection(
        "https://app.example.test/graphql",
        headers=(("Authorization", "Bearer SECRET"),),
    )
    assert plan["method"] == "POST"
    assert plan["operation_name"] == GRAPHQL_INTROSPECTION_OPERATION
    assert plan["network_request_sent"] is False
    blob = json.dumps(plan)
    assert "SECRET" not in blob and "Bearer" not in blob
    return "binary FileDescriptorSet -> proto analysis; credential-safe introspection plan"


def check_convergence_report_formats() -> str:
    from research_core.report_formats import REPORT_FORMATS, export_report

    report = {
        "report_id": "verify-report",
        "engagement_id": "verify-engagement",
        "finding_id": "verify-finding",
        "title": "Verify <script>alert(1)</script>",
        "lifecycle": "DRAFT",
        "profile": "default",
        "body_markdown": "# Summary\n\nToken sk-ABCDEFGHIJKLMNO should be redacted.\n",
    }
    finding = {
        "vulnerability_class": "MISCONFIGURATION",
        "qualification": "CONFIRMED",
        "impact": "verify",
    }
    triage = {
        "cvss_version": "3.1",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cvss_base_score": 5.3,
        "cvss_severity": "MEDIUM",
        "assessed_by": "verify-engines",
    }
    outputs = {}
    for fmt in REPORT_FORMATS:
        rendered = export_report(report, finding, triage, fmt)
        assert rendered.content
        outputs[fmt] = rendered.content
    assert outputs["sarif"].lstrip().startswith("{")
    assert '"version": "2.1.0"' in outputs["sarif"]
    assert outputs["pdf"].startswith("%PDF-1.4\n")
    assert "<testsuite" in outputs["junit"]
    for fmt in ("pdf", "sarif", "csv", "junit"):
        assert "sk-ABCDEFGHIJKLMNO" not in outputs[fmt]
    assert "<script>" not in outputs["html"]
    return "Markdown/JSON/HTML/PDF/SARIF/CSV/JUnit export with redaction and escaping"


def check_convergence_platform_health() -> str:
    import tempfile
    from pathlib import Path

    from research_core.platform_health import platform_health_report

    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        report = platform_health_report(
            None, root, discover_host_browser=False
        )
        checks = {item["name"]: item for item in report["checks"]}
        assert report["network_request_sent"] is False
        assert checks["python_runtime"]["status"] == "READY"
        assert checks["report_formats"]["status"] == "READY"
        assert checks["external_model_providers"]["status"] == "DISABLED_BY_POLICY"
        assert report["overall"] != "NOT_READY"
        return "platform doctor core checks, optional detection, fail-closed external policy"


CHECKS = (
    ("store", check_store),
    ("policy_scope", check_policy_scope),
    ("mock_pipeline_evidence", check_mock_pipeline_and_evidence),
    ("surface_import", check_surface_import),
    ("verifiers", check_verifiers),
    ("cvss_triage_report_export", check_triage_and_report_export),
    ("traffic_parameter_intel", check_traffic_and_parameter_intel),
    ("session_profile", check_session_profile),
    ("dashboard_search", check_dashboard_and_search),
    ("tool_catalog", check_tool_catalog),
    ("wordlist_and_oast", check_wordlist_and_oast),
    ("capability_completion", check_capability_completion),
    ("live_gate", check_live_gate),
    ("protocol_and_reentry", check_protocol_and_reentry),
    ("convergence_recon_session", check_convergence_recon_and_session),
    ("convergence_protobuf_graphql", check_convergence_protobuf_and_graphql),
    ("convergence_report_formats", check_convergence_report_formats),
    ("convergence_platform_health", check_convergence_platform_health),
)


def main() -> int:
    failures = 0
    for name, check in CHECKS:
        try:
            detail = check()
            print(f"[PASS] {name}: {detail}")
        except Exception as exc:  # noqa: BLE001 - report every engine failure
            failures += 1
            print(f"[FAIL] {name}: {type(exc).__name__}: {exc}")
    print(
        f"engine verification: {len(CHECKS) - failures}/{len(CHECKS)} checks passed"
    )
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
