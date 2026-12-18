#!/usr/bin/env python3
"""Run Zetsu's controlled practical benchmark corpus and write JSON results.

The benchmark corpus consists of loopback-only labs exercised through Zetsu's
real governed runtime and verifier paths. It is deliberately a controlled
fixture benchmark, not an external-target performance claim. Every scenario
entry records the command, observed result, duration, and whether the test is a
positive detection or a negative control.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

SCENARIOS = (
    {
        "id": "live_readonly_precision_matrix",
        "module": "tests.test_precision_matrix",
        "kind": "controlled_live_loopback",
        "detection": "55 seeded vulnerable cases across 42 live classes (30 read-only, 12 approval-bound)",
        "correct_rejection": "54 secure control cases",
        "notes": "Loopback precision lab, explicit OAST receiver, two identities/tenants; curated fixture not population precision.",
    },
    {
        "id": "browser_dom_xss",
        "module": "tests.test_browser_dom_attempt",
        "kind": "browser_real_playwright_mcp",
        "detection": "innerHTML sink canary execution",
        "correct_rejection": "textContent sink inert; loopback-off/kill-switch/marker-tamper refusals",
        "notes": "Uses host-discovered Playwright MCP server; fake-adapter governance tests plus real-browser positive/negative.",
    },
    {
        "id": "auth05_session_lifecycle",
        "module": "tests.test_session_lifecycle",
        "kind": "controlled_stateful_live_loopback",
        "detection": "session fixation and failure-to-revoke logout",
        "correct_rejection": "rotated+revoked secure server",
        "notes": "Approval-bound login/logout through execute_live_request; raw cookies absent from Evidence.",
    },
    {
        "id": "business_logic_and_race",
        "module": "tests.test_scenario_runner",
        "kind": "controlled_stateful_and_concurrent_loopback",
        "detection": "workflow bypass BL-01, negative economic total BL-02, double redemption BL-03, TOCTOU BL-04, token replay BL-05",
        "correct_rejection": "serialized redemption, safe economic total, missing-approval/non-loopback/different-operation refusals",
        "notes": "Every state-changing step has its own exact approval; bounded concurrency 2-4.",
    },
    {
        "id": "xxe_oast_body",
        "module": "tests.test_oast_body_probe",
        "kind": "controlled_oast_live_loopback",
        "detection": "approved XML external entity resolves controlled callback",
        "correct_rejection": "safe endpoint without callback; missing approval/replay/non-loopback refusals",
        "notes": "Exact body-digest approval, callback token/Engagement/Evidence correlation.",
    },
    {
        "id": "ssrf_oast_read_only",
        "module": "tests.test_live_oast",
        "kind": "controlled_oast_live_loopback",
        "detection": "server-side GET fetches per-attempt callback URL",
        "correct_rejection": "safe endpoint; no-OAST fail-closed; mismatched token",
        "notes": "Existing SRF-01 regression corpus.",
    },
    {
        "id": "client_flow_inj10",
        "module": "tests.test_client_flow_attempt",
        "kind": "browser_real_playwright_mcp_and_fake_governance",
        "detection": "async query marker reaches instrumented innerHTML sink",
        "correct_rejection": "textContent safe control; origin mismatch; loopback-off; kill switch; marker tamper; non-executing message sink",
        "notes": "Governed loopback browser flow instrumentation with bounded encrypted Evidence; inherited from INJ-03 DOM path but extended to client-side source-to-sink.",
    },
    {
        "id": "parser_pair_brw05",
        "module": "tests.test_request_smuggling_attempt",
        "kind": "controlled_native_parser_pair_loopback",
        "detection": "CL/TE parser models agree on disagreement and smuggled request marker reaches back-end",
        "correct_rejection": "strict parser pair rejects ambiguous framing; missing approval sends nothing; non-loopback/local_lab refused; malformed/oversized inputs bounded",
        "notes": "Two independently implemented HTTP/1.1 parser models plus real loopback front/back TCP servers and exact approval consumer.",
    },
    {
        "id": "autonomous_research_lifecycle",
        "module": "tests.test_autonomous_research_lifecycle",
        "kind": "controlled_mock_application_full_lifecycle",
        "detection": "discovery -> understanding -> competing hypotheses -> adaptive prioritization -> specialist assignment -> plan -> evidence-gated execution -> verification -> critic/panel -> report -> learning changes next campaign score -> new feature re-enters discovery",
        "correct_rejection": "unproven hypotheses remain unresolved; inconclusive attempt rejects auto-apply and proposes REVISE_OR_REOPEN; tool/capability selection is advisory only",
        "notes": "Deterministic local mock application and real harness services; not an external-target benchmark.",
    },
    {
        "id": "recon_intelligence_and_native_tools",
        "module": "tests.test_recon_intelligence",
        "kind": "controlled_loopback_recon_plus_unit_contracts",
        "detection": "technology fingerprinting, JS GraphQL/WebSocket/source-map/secret-indicator facts, live same-origin browser traffic ingestion into endpoint templates, native tool grant/audit calls",
        "correct_rejection": "clean response produces no fabricated fingerprint; off-origin traffic dropped; credential-shaped header/query values redacted; secret values never returned by analyzer or stored in bundle Evidence",
        "notes": "Extends Recon with native technology and JS analysis and connects captured browser traffic to the traffic-analysis pipeline.",
    },
    {
        "id": "api_intelligence_and_autonomous_hypotheses",
        "module": "tests.test_api_intelligence",
        "kind": "controlled_schema_correlation_and_full_orchestrator_lifecycle",
        "detection": "OpenAPI/Swagger operation/parameter/security/schema analysis, GraphQL SDL/introspection analysis, documented-vs-observed traffic correlation, Evidence-backed API leads, NEEDS_CONTEXT hypotheses and Lead-to-Hypothesis lifecycle including a full Orchestrator campaign on an unfamiliar imported schema",
        "correct_rejection": "server userinfo/query secrets, schema examples and request/response values are never retained; external $refs are not dereferenced; clean/empty schemas do not fabricate operations; hypotheses stay NEEDS_CONTEXT and never auto-confirm",
        "notes": "Native API intelligence integrated with SurfaceImport, HypothesisEngine, ToolCatalog and Orchestrator; no external schema retrieval.",
    },
    {
        "id": "browser_research_model_and_forms",
        "module": "tests.test_browser_research",
        "kind": "controlled_passive_browser_model_and_recon_integration",
        "detection": "rendered page/form/input/link/traffic model, dynamic routes, API call templates, multi-step workflow model, reproducible model digest, Evidence/leads/hypotheses and live-recon browser observation ingestion",
        "correct_rejection": "input values and credentials are omitted; off-origin forms/links are isolated; static assets excluded; passive observation does not submit forms or claim active testing",
        "notes": "Pairs with the real Playwright MCP browser tests that verify rendered form/input metadata capture without values.",
    },
    {
        "id": "traffic_replay_differential",
        "module": "tests.test_traffic_replay",
        "kind": "controlled_loopback_replay_plus_safe_summary_contracts",
        "detection": "governed read-only and approval-bound state-changing replay through execute_live_request, request/response comparison, behavior-difference Evidence and lead creation, trailing CLI path and read-only tool lookup",
        "correct_rejection": "redacted/placeholder URLs and missing recovery plans refuse before send; captured Authorization/Cookie headers are never replayed; consumed approvals do not permit a second request; summaries omit header/body/query values",
        "notes": "Replay uses the existing single Execution Authority and approval/effect boundary; no alternate egress path.",
    },
    {
        "id": "recon_metadata_and_input_surface",
        "module": "tests.test_recon_metadata",
        "kind": "controlled_metadata_parsers_and_live_recon_integration",
        "detection": "HTML form/input/link/manifest analysis, robots policy/sensitive disallow analysis, web manifest route discovery, observed OpenAPI summary and deduplicated discovery leads embedded in feature Evidence",
        "correct_rejection": "form values, secrets, off-origin links and credentials are not retained; robots and manifest declarations are not treated as findings or automatically fetched",
        "notes": "Extends live recon metadata without adding unbounded requests or active form submission.",
    },
    {
        "id": "protocol_intelligence_and_stream_evidence",
        "module": "tests.test_protocol_intelligence",
        "kind": "controlled_proto_websocket_parser_and_import_integration",
        "detection": "gRPC/Protobuf services/RPCs/streaming/HTTP transcoding/message fields/relationships, WebSocket transcript and persisted browser stream message-flow analysis, Evidence/leads/NEEDS_CONTEXT hypotheses, CLI and ToolCatalog lookup",
        "correct_rejection": "proto comments/options values, WebSocket endpoints credentials/query values, handshake values and message payloads are never retained; out-of-scope/missing base URLs refuse; projection/analysis stays offline without new network requests",
        "notes": "Closes native protocol intelligence gaps with integration into SurfaceImport, HypothesisEngine, API report, TrafficAnalysis and tools.",
    },
    {
        "id": "research_reentry_and_campaign_loop",
        "module": "tests.test_research_reentry",
        "kind": "controlled_campaign_reentry_and_factory_wiring",
        "detection": "bounded snapshot/detect/apply of new Features/Leads/Evidence, investigation/hypothesis creation, audit event, CampaignLoopService re-entry round and factory wiring",
        "correct_rejection": "existing investigations are not duplicated; invalid bounds are refused; re-entry grants no execution authority and remains queue-only for the governed planner",
        "notes": "Closes automatic research re-entry when new surfaces appear during campaign rounds.",
    },
    {
        "id": "dynamic_capability_and_tool_selection",
        "module": "tests.test_capability_router",
        "kind": "controlled_runtime_capability_router",
        "detection": "ranked selection with reliability/evidence/cost/risk; contract-matched tool selection; catalog execution with grant and audit",
        "correct_rejection": "unconfigured capability creates improvement proposal; redundant attempted capability avoided; external MCP excluded; conflicting results flagged for review",
        "notes": "Advisory selection; policy gateway, permits, grants and approvals remain mandatory.",
    },
)


def run_module(module: str) -> dict[str, object]:
    env = dict(os.environ)
    env["PYTHONPATH"] = "src:tests"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    started = time.monotonic()
    completed = subprocess.run(
        [sys.executable, "-m", "unittest", module],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    elapsed = round(time.monotonic() - started, 3)
    output = completed.stdout + "\n" + completed.stderr
    match = re.search(r"Ran (\d+) tests? in ([0-9.]+)s", output)
    tests = int(match.group(1)) if match else 0
    reported_seconds = float(match.group(2)) if match else elapsed
    skipped = 0
    skip_match = re.search(r"OK \(skipped=(\d+)\)", output)
    if skip_match:
        skipped = int(skip_match.group(1))
    return {
        "command": f"PYTHONPATH=src:tests python3 -m unittest {module}",
        "exit_code": completed.returncode,
        "tests": tests,
        "skipped": skipped,
        "reported_seconds": reported_seconds,
        "wall_seconds": elapsed,
        "status": "PASS" if completed.returncode == 0 else "FAIL",
        "output_tail": "\n".join(output.strip().splitlines()[-8:]),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default=str(ROOT / "reports" / "practical-benchmark-results.json"),
    )
    args = parser.parse_args()
    results = []
    total_tests = 0
    total_seconds = 0.0
    for scenario in SCENARIOS:
        row = {**scenario, **run_module(scenario["module"])}
        results.append(row)
        total_tests += int(row["tests"])
        total_seconds += float(row["reported_seconds"])
    document = {
        "schema_version": "1.0",
        "environment": "local loopback only; Python 3.12; host-discovered Playwright MCP where available",
        "methodology": (
            "Controlled fixture benchmark: each scenario module drives Zetsu's real "
            "governed services/verifiers against loopback labs with positive detections and "
            "negative controls. It does not measure external-target performance or competitor parity."
        ),
        "scenario_count": len(results),
        "total_tests": total_tests,
        "total_reported_seconds": round(total_seconds, 3),
        "all_passed": all(item["status"] == "PASS" for item in results),
        "scenarios": results,
    }
    target = Path(args.output)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(target), "all_passed": document["all_passed"], "total_tests": total_tests, "seconds": document["total_reported_seconds"]}, indent=2))
    return 0 if document["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
