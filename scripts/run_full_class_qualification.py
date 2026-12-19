#!/usr/bin/env python3
"""Full 53-class operational qualification runner for Zetsu.

Two controlled loopback layers are exercised through the real services:

1. The enabled live-class matrix (42 classes: 30 read-only + 12 approval-bound
   state-changing) is run through the real live recon pipeline, policy gateway,
   permit/effect path, live-class executor, deterministic verifiers and the
   explicit researcher approval loop against the 55-seed / 54-control precision
   lab.  Every seed must confirm and every safe control must remain unconfirmed.
2. The 11 specialized governed workflows (AUTH-05, INJ-03, INJ-10, SRF-02,
   BRW-05 and BL-01..BL-06) are exercised through their real service entry
   points with positive and negative controls, including exact per-step
   approvals, real Playwright MCP DOM/flow observations, OAST correlation and
   native CL.TE parser-pair transport.
3. A two-identity real-browser session check verifies both authenticated
   identities see only their own rendered content, and an optional local soak
   records multi-cycle reliability and growth behavior.

All targets are ephemeral loopback labs. The runner writes machine-readable
results and a durable Markdown report. It never contacts an external target,
auto-submits reports, or grants execution authority to a model/agent.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import resource
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

import research_core.live_transport as live_transport_module  # noqa: E402
from lab.precision_lab import (  # noqa: E402
    CONTROL_CASES,
    SEED_CASES,
    PrecisionLabHandler,
)
from lab.qualification_apps import ThreadedServer  # noqa: E402
from lab.smuggling_lab import SmugglingLabPair  # noqa: E402
from lab.specialized_lab import SpecializedLabHandler, SpecializedLabApp  # noqa: E402
from research_core.adapters import AdapterCallContext, McpBrowserAdapter  # noqa: E402
from research_core.browser_dom_attempt import BrowserDomAttemptService  # noqa: E402
from research_core.browser_flow_attempt import BrowserClientFlowAttemptService  # noqa: E402
from research_core.claim_integrity import (  # noqa: E402
    client_flow_claim_scope,
    dom_xss_claim_scope,
    parser_pair_claim_scope,
)
from research_core.domain import ScopeRule  # noqa: E402
from research_core.entities import ReconDepth  # noqa: E402
from research_core.execution import ExecutionEngine  # noqa: E402
from research_core.factory import build_mock_system  # noqa: E402
from research_core.live_class_attempt import (  # noqa: E402
    LiveClassAttemptService,
)
from research_core.live_engine import MethodologyLiveEngine  # noqa: E402
from research_core.live_recon import LiveReconEngine  # noqa: E402
from research_core.live_resolver import StrictResolver  # noqa: E402
from research_core.live_sender import SocketSender  # noqa: E402
from research_core.live_stack import (  # noqa: E402
    build_live_class_engine,
    build_local_live_stack,
)
from research_core.oast import OastService  # noqa: E402
from research_core.oast_body_probe import XxeOastBodyService  # noqa: E402
from research_core.parser_pair import ParserPairAttemptService  # noqa: E402
from research_core.policy import PolicyEngine, RequestPolicyGateway  # noqa: E402
from research_core.program_policy import ProgramPolicyIngestor  # noqa: E402
from research_core.scenario_runner import ScenarioExecutionService  # noqa: E402
from research_core.session_lifecycle import SessionLifecycleService  # noqa: E402
from research_core.store import Store  # noqa: E402

POLICY_TEXT = """# Full-Class Loopback Qualification
## In scope
- 127.0.0.1
## Rules
- GET, HEAD and POST requests are permitted
- 6000 requests per minute
"""


class _DeepRecon:
    def __init__(self, engine: LiveReconEngine):
        self.engine = engine

    def run(self, engagement_id: str):
        return self.engine.run(engagement_id, depth=ReconDepth.DEEP)


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _setup_engagement(
    root: Path,
    origin: str,
    name: str,
    *,
    policy_text: str = POLICY_TEXT,
    roe_mode: str = "live-lab",
) -> dict[str, Any]:
    _private_dir(root)
    store = Store(root / "state.sqlite3")
    engagement = store.create_engagement(
        name,
        [
            ScopeRule.from_origin(
                origin, source_reference="controlled full-class qualification lab"
            )
        ],
    )
    engagement_id = engagement.engagement_id
    store.activate_engagement(engagement_id, f"ACTIVATE {engagement_id}")
    system = build_mock_system(store, root)
    program = store.create_program(
        engagement_id,
        name=name,
        platform="local",
        source_reference="controlled full-class qualification lab",
        roe={"mode": roe_mode, "allowed_origin": origin},
    )
    store.approve_program(str(program["program_id"]))
    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name=name,
        source_reference="controlled full-class qualification lab",
        text=policy_text,
    )
    ingestor.review(
        policy["policy_id"],
        reviewer="qualification-operator",
        role="RESEARCHER",
        rationale="controlled loopback full-class qualification lab",
    )
    return {
        "root": root,
        "store": store,
        "system": system,
        "evidence": system["evidence"],
        "engagement_id": engagement_id,
        "origin": origin,
    }


def _evidence_integrity(
    store: Store, evidence_store: Any, engagement_id: str
) -> dict[str, Any]:
    records = store.list_evidence(engagement_id)
    failures: list[dict[str, str]] = []
    verified = 0
    for record in records:
        try:
            evidence_store.read_verified(
                str(record["evidence_id"]),
                accessor="full-class-qualification-integrity",
                purpose="full-class qualification Evidence integrity",
            )
            verified += 1
        except Exception as exc:  # noqa: BLE001
            failures.append(
                {
                    "evidence_id": str(record.get("evidence_id")),
                    "error": type(exc).__name__,
                }
            )
    types = Counter(str(item.get("evidence_type") or "") for item in records)
    return {
        "evidence_records": len(records),
        "verified_reads": verified,
        "failures": failures,
        "evidence_by_type": dict(sorted(types.items())),
    }


def _approvals_summary(store: Store, engagement_id: str) -> dict[str, Any]:
    approvals = store.list_approvals(engagement_id)
    states = Counter(str(item.get("state") or "") for item in approvals)
    return {
        "total": len(approvals),
        "states": dict(sorted(states.items())),
        "items": [
            {
                "approval_id": str(item.get("approval_id")),
                "state": item.get("state"),
                "operation_fingerprint": item.get("operation_fingerprint"),
            }
            for item in approvals
        ],
    }


def _operations_summary(store: Store, engagement_id: str) -> dict[str, Any]:
    operations = store.list_execution_operations(engagement_id)
    return {
        "total": len(operations),
        "by_class": dict(
            sorted(Counter(str(item.get("operation_class")) for item in operations).items())
        ),
        "by_policy_outcome": dict(
            sorted(Counter(str(item.get("policy_outcome")) for item in operations).items())
        ),
        "by_status": dict(
            sorted(Counter(str(item.get("execution_status")) for item in operations).items())
        ),
        "effect_authorisations": len(
            store.list_effect_authorisations(engagement_id)
        ),
    }


def _seed_claim(
    setup: dict[str, Any],
    *,
    path: str,
    feature_name: str,
    scope: dict[str, Any],
    title: str,
    claim: str,
    method: str = "GET",
) -> dict[str, Any]:
    store = setup["store"]
    system = setup["system"]
    evidence = setup["evidence"]
    engagement_id = setup["engagement_id"]
    origin = setup["origin"]
    feature_evidence_id, _sha = evidence.save(
        engagement_id=engagement_id,
        evidence_type="LIVE_RECON_OBSERVATION",
        raw_bytes=json.dumps(
            {
                "source": "controlled full-class qualification lab",
                "origin": origin,
                "path": path,
                "endpoints": [
                    {
                        "path_template": path,
                        "methods": [method],
                        "function_class": "UNKNOWN",
                    }
                ],
                "security_assumptions": [
                    "Observed loopback qualification surface; security behaviour is "
                    "tested only by the governed probe."
                ],
            },
            sort_keys=True,
        ).encode("utf-8"),
        metadata={"origin": origin, "label": feature_name},
    )
    asset = store.add_asset(
        engagement_id,
        origin=origin,
        kind="WEB_APP",
        scope_status="IN_SCOPE",
        eligibility="ELIGIBLE",
        source_reference="controlled full-class qualification lab",
    )
    application = store.add_application(
        engagement_id,
        asset_id=str(asset["asset_id"]),
        name=f"{feature_name} application",
        technology="HTTP",
        evidence_id=feature_evidence_id,
    )
    feature = store.add_feature(
        engagement_id,
        application_id=str(application["application_id"]),
        name=feature_name,
        description=f"Qualification surface at {path}.",
        evidence_id=feature_evidence_id,
    )
    investigation = store.create_feature_investigation(
        engagement_id,
        feature_id=str(feature["feature_id"]),
        feature_model={
            "roles": ["account-a", "account-b"],
            "endpoints": [{"path_template": path, "methods": [method]}],
        },
    )
    hypothesis = store.create_hypothesis(
        engagement_id,
        investigation_id=str(investigation["investigation_id"]),
        title=title,
        claim=claim,
        mode="EVIDENCE",
        confidence="LOW",
        evidence_ids=[feature_evidence_id],
        rationale="controlled full-class qualification lab",
        claim_scope=scope,
    )
    plan = system["hypothesis"].create_test_plan(
        engagement_id, str(hypothesis["hypothesis_id"])
    )
    attempt = store.create_test_attempt(
        engagement_id,
        test_plan_id=str(plan["test_plan_id"]),
        hypothesis_id=str(hypothesis["hypothesis_id"]),
        account_context="account-a",
        notes="controlled full-class qualification lab",
    )
    return {
        "feature": feature,
        "investigation": investigation,
        "hypothesis": hypothesis,
        "plan": plan,
        "attempt": attempt,
        "evidence_id": feature_evidence_id,
    }


def _approve_blocked_state_changing_probes(
    store: Store, engagement_id: str, events: list[dict]
) -> dict[str, str]:
    rationales = []
    for event in events:
        if event.get("event_type") != "TEST_ATTEMPT_COMPLETED":
            continue
        try:
            payload = json.loads(str(event.get("details_json") or "{}"))
        except json.JSONDecodeError:
            continue
        text = str(payload.get("rationale") or "")
        if "fingerprint" in text:
            rationales.append(text)
    if not rationales:
        return {}
    approvals: dict[str, str] = {}
    snapshot = store.get_active_policy_snapshot(engagement_id) or {}
    policy_version = int(snapshot.get("policy_version") or 1)
    for text in rationales:
        fingerprint = text.split("fingerprint ", 1)[1].split()[0]
        approval = store.create_approval(
            engagement_id,
            operation_id=None,
            operation_fingerprint=fingerprint,
            policy_version=policy_version,
            request={"method": "POST", "redacted_destination": True},
        )
        store.decide_approval(str(approval["approval_id"]), approved=True)
        approvals[fingerprint] = str(approval["approval_id"])
    return approvals


def _scope_pair(hypothesis: dict[str, Any]) -> tuple[str, str]:
    try:
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        scope = {}
    dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
    if not isinstance(dimensions, dict):
        return "", ""
    ids = dimensions.get("subclass_ids")
    endpoint = dimensions.get("endpoint")
    subclass = (
        str(ids[0]).upper() if isinstance(ids, list) and ids else ""
    )
    path = (
        str(endpoint.get("path_template") or "")
        if isinstance(endpoint, dict)
        else ""
    )
    return subclass, path


def _run_live_class_matrix(work_root: Path) -> dict[str, Any]:
    """Exercise the 42 live classes through the real live stack and approval loop."""
    store_holder: dict[str, Any] = {}
    started = time.perf_counter()
    previous_flag = live_transport_module.LIVE_TRANSPORT_ENABLED
    live_transport_module.LIVE_TRANSPORT_ENABLED = True
    server = ThreadedServer(("127.0.0.1", 0), PrecisionLabHandler)
    port = int(server.server_address[1])
    origin = f"http://127.0.0.1:{port}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    oast_server = None
    failures: list[str] = []
    try:
        PrecisionLabHandler.role_state.clear()
        PrecisionLabHandler.comment_state.clear()
        setup = _setup_engagement(
            _private_dir(work_root / "live_class_matrix"),
            origin,
            "Full-class live matrix (42 live classes)",
        )
        store_holder.update(setup)
        store = setup["store"]
        system = setup["system"]
        evidence = setup["evidence"]
        engagement_id = setup["engagement_id"]
        stack = build_local_live_stack(
            store,
            engagement_id=engagement_id,
            origin=origin,
            resolver=StrictResolver(allow_private=True),
            sender=SocketSender(),
        )
        live_engine = ExecutionEngine(
            store,
            evidence,
            RequestPolicyGateway(store, PolicyEngine(store)),
            stack.runtime,
        )
        live_recon = LiveReconEngine(store, evidence, live_engine)
        tenant_labels = {"account-a": "tenant-a", "account-b": "tenant-b"}
        live_class_engine = build_live_class_engine(
            store,
            stack=stack,
            evidence_store=evidence,
            tenant_resolver=lambda intent: tenant_labels.get(
                intent.account_context, ""
            ),
        )
        oast_service = OastService(store, evidence_store=evidence)
        oast_server = oast_service.create_server(host="127.0.0.1", port=0)
        threading.Thread(
            target=oast_server.serve_forever, daemon=True
        ).start()
        oast_service.base_url = (
            f"http://127.0.0.1:{int(oast_server.server_address[1])}"
        )
        host = urlsplit(origin).hostname or ""
        orchestrator = system["orchestrator"]
        orchestrator.recon_engine = _DeepRecon(live_recon)
        orchestrator.execution_engine = live_class_engine
        orchestrator.live_request_headers = (("Cookie", "session=matrix-a"),)
        orchestrator.live_alternate_request_headers = (
            ("Cookie", "session=matrix-b"),
        )
        orchestrator.live_auth_hosts = (host,)
        orchestrator.live_alternate_auth_hosts = (host,)
        orchestrator.live_oast_service = oast_service
        orchestrator.live_oast_callback_timeout = 5.0
        orchestrator.live_mfa_context = {"skip_query": "mfa=bypass"}
        engine = MethodologyLiveEngine(store, orchestrator)
        approvals_by_fingerprint: dict[str, str] = {}
        passes = 0
        last_result: dict[str, Any] = {}
        approval_loop_events: list[dict[str, Any]] = []
        for _pass in range(8):
            before = len(store.list_events(engagement_id))
            last_result = engine.run(
                engagement_id,
                plan=True,
                draft_reports=False,
                max_per_feature=38,
                max_hypotheses=1200,
            )
            passes += 1
            if last_result.get("status") != "COMPLETED":
                failures.append(
                    f"live matrix pass {passes} status {last_result.get('status')}"
                )
                break
            if last_result.get("budget", {}).get("exhausted"):
                failures.append(f"live matrix pass {passes} exhausted hypothesis budget")
            new_events = store.list_events(engagement_id)[before:]
            blocked = _approve_blocked_state_changing_probes(
                store, engagement_id, new_events
            )
            if not blocked:
                break
            approval_loop_events.append(
                {"pass": passes, "fingerprints_approved": sorted(blocked)}
            )
            approvals_by_fingerprint.update(blocked)
            orchestrator.live_state_changing_approvals = dict(
                approvals_by_fingerprint
            )
        else:
            failures.append("state-changing approval loop did not settle in 8 passes")

        hypotheses = {
            str(item["hypothesis_id"]): item
            for item in store.list_hypotheses(engagement_id)
        }
        findings = store.list_findings(engagement_id)
        findings_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
        for finding in findings:
            hypothesis = hypotheses.get(str(finding.get("hypothesis_id") or ""))
            if hypothesis is None:
                failures.append(
                    f"finding without hypothesis: {finding.get('finding_id')}"
                )
                continue
            pair = _scope_pair(hypothesis)
            verifications = store.list_verifications(str(finding["finding_id"]))
            attempt = (
                store.get_test_attempt(str(finding.get("test_attempt_id") or ""))
                if finding.get("test_attempt_id")
                else None
            )
            findings_by_pair[pair].append(
                {
                    "finding_id": str(finding["finding_id"]),
                    "hypothesis_id": str(finding.get("hypothesis_id") or ""),
                    "title": finding.get("title"),
                    "qualification": finding.get("qualification"),
                    "verification_outcomes": [
                        item.get("outcome") for item in verifications
                    ],
                    "hypothesis_conclusion": hypothesis.get("conclusion"),
                    "attempt_result": (attempt or {}).get("result"),
                    "evidence_ids": (
                        json.loads(str(attempt.get("evidence_ids_json") or "[]"))
                        if attempt
                        else []
                    ),
                }
            )
        pair_attempt_results: dict[tuple[str, str], list[str]] = defaultdict(list)
        for attempt in store.list_test_attempts(engagement_id):
            hypothesis = hypotheses.get(str(attempt.get("hypothesis_id") or ""))
            if hypothesis is None:
                continue
            pair = _scope_pair(hypothesis)
            if pair[0] and pair[1]:
                pair_attempt_results[pair].append(str(attempt.get("result") or ""))
        confirmed_pairs = set(findings_by_pair)
        seed_results = []
        for subclass, path in SEED_CASES:
            matched = findings_by_pair.get((subclass, path), [])
            seed_results.append(
                {
                    "subclass": subclass,
                    "path": path,
                    "confirmed": bool(matched),
                    "outcome": "VULNERABLE" if matched else "MISSED",
                    "findings": matched,
                    "attempt_results": pair_attempt_results.get(
                        (subclass, path), []
                    ),
                }
            )
        control_results = []
        for subclass, path in CONTROL_CASES:
            matched = findings_by_pair.get((subclass, path), [])
            attempts = pair_attempt_results.get((subclass, path), [])
            control_results.append(
                {
                    "subclass": subclass,
                    "path": path,
                    "confirmed": bool(matched),
                    "outcome": "VULNERABLE" if matched else (
                        "NOT_VULNERABLE"
                        if any(result == "NOT_SUPPORTED" for result in attempts)
                        else "NOT_CONFIRMED"
                    ),
                    "findings": matched,
                    "attempt_results": attempts,
                    "attempted": bool(attempts),
                }
            )
        # Infer which classes used the state-changing approval path.
        state_changing_classes = {
            subclass
            for subclass, _path in SEED_CASES
            if subclass in LiveClassAttemptService.DEFAULT_STATE_CHANGING_SUBCLASSES
        }
        class_results: dict[str, dict[str, Any]] = {}
        for subclass in sorted({s for s, _p in SEED_CASES}):
            seeds = [item for item in seed_results if item["subclass"] == subclass]
            controls = [
                item for item in control_results if item["subclass"] == subclass
            ]
            missing = [item["path"] for item in seeds if not item["confirmed"]]
            control_fp = [
                item["path"] for item in controls if item["confirmed"]
            ]
            if missing:
                failures.append(f"{subclass} missing seeds: {missing}")
            if control_fp:
                failures.append(f"{subclass} confirmed controls: {control_fp}")
            class_results[subclass] = {
                "subclass_id": subclass,
                "workflow_kind": "LIVE_CLASS_SWEEP_AND_APPROVAL_LOOP",
                "positive_controls": seeds,
                "negative_controls": controls,
                "positive_count": len(seeds),
                "positive_confirmed": sum(
                    1 for item in seeds if item["confirmed"]
                ),
                "negative_count": len(controls),
                "negative_not_vulnerable": sum(
                    1 for item in controls if not item["confirmed"]
                ),
                "false_negatives": missing,
                "false_positives": control_fp,
                "approval_bound": subclass in state_changing_classes,
            }
        evidence_integrity = _evidence_integrity(store, evidence, engagement_id)
        approvals = _approvals_summary(store, engagement_id)
        operations = _operations_summary(store, engagement_id)
        if evidence_integrity["failures"]:
            failures.append(
                f"live matrix evidence integrity failures: "
                f"{len(evidence_integrity['failures'])}"
            )
        # Control pair coverage check from the conformance test.
        attempted_pairs = set(pair_attempt_results)
        untested_controls = sorted(
            {pair for pair in CONTROL_CASES if pair not in attempted_pairs}
        )
        if untested_controls:
            failures.append(f"controls never attempted: {untested_controls}")
        return {
            "status": "COMPLETED" if not failures else "FAILED",
            "classes_total": len(class_results),
            "classes": class_results,
            "seed_cases": seed_results,
            "control_cases": control_results,
            "seed_total": len(seed_results),
            "seed_confirmed": sum(1 for item in seed_results if item["confirmed"]),
            "control_total": len(control_results),
            "controls_tested": sum(
                1 for item in control_results if item["attempted"]
            ),
            "controls_confirmed": sum(
                1 for item in control_results if item["confirmed"]
            ),
            "approval_loop_passes": passes,
            "approval_loop_events": approval_loop_events,
            "approvals_assigned_to_orchestrator": len(approvals_by_fingerprint),
            "approvals": approvals,
            "operations": operations,
            "evidence_integrity": evidence_integrity,
            "failures": failures,
            "duration_seconds": round(time.perf_counter() - started, 3),
            "attempt_results": dict(
                sorted(Counter(
                    str(attempt.get("result") or "")
                    for attempt in store.list_test_attempts(engagement_id)
                ).items())
            ),
        }
    finally:
        live_transport_module.LIVE_TRANSPORT_ENABLED = previous_flag
        if oast_server is not None:
            try:
                oast_server.shutdown()
            finally:
                oast_server.server_close()
        server.shutdown()
        server.server_close()


def _build_real_browser_adapter(store: Store) -> Any:
    """Return the configured product MCP browser adapter (real Playwright MCP)."""
    from research_core.environment_discovery import discover_browser_server
    from research_core.mcp_client import McpStdioClient

    # Prefer the host-declared browser server, matching the product CLI path.
    errors: list[str] = []
    try:
        from research_core.cli import _build_browser_adapter

        adapter = _build_browser_adapter(store)
        if callable(getattr(adapter, "execute", None)):
            return adapter
    except Exception as exc:  # noqa: BLE001
        errors.append(type(exc).__name__)
    fallback = [
        "node",
        str(
            Path.home()
            / ".local/share/playwright-mcp/node_modules/@playwright/mcp/cli.js"
        ),
    ]
    if Path(fallback[1]).is_file():
        proposal = discover_browser_server(
            [
                {
                    "name": "playwright",
                    "tools": ["browser_navigate", "browser_snapshot", "browser_click"],
                    "command": fallback,
                }
            ]
        )
        if proposal is not None and proposal.get("command"):
            command = list(proposal["command"]) + [
                "--browser",
                "chromium",
                "--headless",
                "--isolated",
                "--output-dir",
                "/tmp/opencode/full-class-browser",
            ]
            return McpBrowserAdapter(
                adapter_id="real-browser-mcp",
                client_factory=lambda: McpStdioClient(command, timeout=120),
                server_name="playwright",
            )
    raise RuntimeError(
        "no real MCP browser server is available: " + ", ".join(errors or ["none"])
    )


def _flow_verdict(outcome: dict[str, Any]) -> dict[str, Any]:
    verdict = outcome.get("verdict") if isinstance(outcome.get("verdict"), dict) else {}
    return {
        "subclass": str(
            verdict.get("subclass")
            or outcome.get("subclass_id")
            or ""
        ),
        "verdict": str(verdict.get("verdict") or ""),
        "confirms": bool(verdict.get("confirms")),
        "reason": str(verdict.get("reason") or ""),
        "evidence_ids": [
            str(item) for item in (outcome.get("evidence_ids") or [])
        ],
    }


def _record_specialized(
    *,
    subclass: str,
    workflow_kind: str,
    setup: dict[str, Any],
    positive: dict[str, Any],
    negative: dict[str, Any],
    extra: dict[str, Any] | None = None,
    extra_setups: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    all_setups = [setup, *(extra_setups or [])]
    integrities = [
        _evidence_integrity(
            item["store"], item["evidence"], item["engagement_id"]
        )
        for item in all_setups
    ]
    integrity = {
        "evidence_records": sum(
            int(item["evidence_records"]) for item in integrities
        ),
        "verified_reads": sum(int(item["verified_reads"]) for item in integrities),
        "failures": [
            failure for item in integrities for failure in item["failures"]
        ],
        "evidence_by_type": dict(
            sorted(
                sum(
                    (Counter(item["evidence_by_type"]) for item in integrities),
                    Counter(),
                ).items()
            )
        ),
    }
    approval_total = 0
    approval_states: Counter[str] = Counter()
    approval_items: list[dict[str, Any]] = []
    operations_total = 0
    operations_classes: Counter[str] = Counter()
    operations_outcomes: Counter[str] = Counter()
    operations_statuses: Counter[str] = Counter()
    effect_authorisations = 0
    for item in all_setups:
        summary = _approvals_summary(item["store"], item["engagement_id"])
        approval_total += int(summary["total"])
        approval_states.update(summary["states"])
        approval_items.extend(summary["items"])
        operations = _operations_summary(item["store"], item["engagement_id"])
        operations_total += int(operations["total"])
        operations_classes.update(operations["by_class"])
        operations_outcomes.update(operations["by_policy_outcome"])
        operations_statuses.update(operations["by_status"])
        effect_authorisations += int(operations["effect_authorisations"])
    approvals = {
        "total": approval_total,
        "states": dict(sorted(approval_states.items())),
        "items": approval_items,
    }
    operations = {
        "total": operations_total,
        "by_class": dict(sorted(operations_classes.items())),
        "by_policy_outcome": dict(sorted(operations_outcomes.items())),
        "by_status": dict(sorted(operations_statuses.items())),
        "effect_authorisations": effect_authorisations,
    }
    failures: list[str] = []
    if positive.get("verdict") != "VULNERABLE" or not positive.get("confirms"):
        failures.append(
            f"{subclass} positive control did not confirm: {positive.get('verdict')}"
        )
    if negative.get("verdict") == "VULNERABLE" or negative.get("confirms"):
        failures.append(
            f"{subclass} negative control confirmed vulnerability: "
            f"{negative.get('verdict')}"
        )
    if integrity["failures"]:
        failures.append(
            f"{subclass} evidence integrity failures: {len(integrity['failures'])}"
        )
    return {
        "subclass_id": subclass,
        "workflow_kind": workflow_kind,
        "positive_controls": [{"label": "positive", **positive}],
        "negative_controls": [{"label": "control", **negative}],
        "positive_count": 1,
        "positive_confirmed": int(positive.get("verdict") == "VULNERABLE"),
        "negative_count": 1,
        "negative_not_vulnerable": int(negative.get("verdict") != "VULNERABLE"),
        "false_negatives": [] if positive.get("verdict") == "VULNERABLE" else ["positive"],
        "false_positives": (
            ["control"] if negative.get("verdict") == "VULNERABLE" else []
        ),
        "evidence_integrity": integrity,
        "approvals": approvals,
        "operations": operations,
        "extra": extra or {},
        "failures": failures,
        "status": "COMPLETED" if not failures else "FAILED",
    }


def _run_dom_and_flow(
    work_root: Path,
    lab_origin: str,
    browser_adapter: Any,
) -> dict[str, dict[str, Any]]:
    results: dict[str, dict[str, Any]] = {}
    for subclass, service_kind in (("INJ-03", "dom"), ("INJ-10", "flow")):
        path_vuln = "/dom/vuln" if service_kind == "dom" else "/flow/vuln"
        path_safe = "/dom/safe" if service_kind == "dom" else "/flow/safe"
        setup = _setup_engagement(
            _private_dir(work_root / f"{subclass}_browser"),
            lab_origin,
            f"{subclass} real-browser qualification",
        )
        store = setup["store"]
        evidence = setup["evidence"]
        engagement_id = setup["engagement_id"]
        pair: dict[str, dict[str, Any]] = {}
        for variant, path in (("positive", path_vuln), ("control", path_safe)):
            base_feature_name = (
                "DOM qualification page"
                if service_kind == "dom"
                else "Client-flow qualification page"
            )
            feature_name = f"{base_feature_name} ({variant})"
            scope_factory = (
                dom_xss_claim_scope if service_kind == "dom" else client_flow_claim_scope
            )
            scope = scope_factory(feature_name=feature_name, path_template=path)
            claim = (
                "GET page should not execute untrusted query input"
                if service_kind == "dom"
                else "GET page should not move untrusted query input to an executing sink"
            )
            title = "DOM XSS" if service_kind == "dom" else "Client-side flow"
            seeded = _seed_claim(
                setup,
                path=path,
                feature_name=feature_name,
                scope=scope,
                title=title,
                claim=claim,
            )
            try:
                if service_kind == "dom":
                    outcome = BrowserDomAttemptService(
                        store, evidence, browser_adapter
                    ).execute(
                        engagement_id,
                        hypothesis_id=str(seeded["hypothesis"]["hypothesis_id"]),
                        attempt_id=str(seeded["attempt"]["test_attempt_id"]),
                        local_lab=True,
                    )
                else:
                    outcome = BrowserClientFlowAttemptService(
                        store, evidence, browser_adapter
                    ).execute(
                        engagement_id,
                        hypothesis_id=str(seeded["hypothesis"]["hypothesis_id"]),
                        attempt_id=str(seeded["attempt"]["test_attempt_id"]),
                        local_lab=True,
                        wait_ms=800,
                    )
                summary = _flow_verdict(outcome)
            except Exception as exc:  # noqa: BLE001 - record the exact failure
                summary = {
                    "subclass": subclass,
                    "verdict": "ERROR",
                    "confirms": False,
                    "reason": f"{type(exc).__name__}: {exc}",
                    "evidence_ids": [],
                }
            summary["path"] = path
            pair[variant] = summary
        results[subclass] = _record_specialized(
            subclass=subclass,
            workflow_kind=(
                "REAL_BROWSER_DOM_PROBE"
                if service_kind == "dom"
                else "REAL_BROWSER_CLIENT_FLOW_PROBE"
            ),
            setup=setup,
            positive=pair["positive"],
            negative=pair["control"],
            extra={
                "browser_adapter": getattr(browser_adapter, "adapter_id", "unknown"),
                "positive_path": path_vuln,
                "negative_path": path_safe,
            },
        )
    return results

def _run_session_lifecycle(work_root: Path, lab_origin: str) -> dict[str, Any]:
    setup = _setup_engagement(
        _private_dir(work_root / "AUTH-05_session_lifecycle"),
        lab_origin,
        "AUTH-05 session lifecycle qualification",
    )
    store = setup["store"]
    evidence = setup["evidence"]
    engagement_id = setup["engagement_id"]
    service = SessionLifecycleService(store, evidence)
    results: dict[str, dict[str, Any]] = {}
    for variant, mode in (("positive", "fixation"), ("control", "secure")):
        SpecializedLabHandler.reset_state(session_mode=mode)
        try:
            start = service.start(
                engagement_id,
                login_url=lab_origin + "/session/login",
                protected_url=lab_origin + "/session/protected",
                logout_url=lab_origin + "/session/logout",
                login_body=b'{"user":"alice","password":"secret"}',
            )
            if start.get("status") != "AWAITING_LOGIN_APPROVAL":
                raise RuntimeError(f"unexpected start status {start.get('status')}")
            store.decide_approval(
                str(start["approval_id"]), approved=True, approver="qualification-operator"
            )
            login = service.complete_login(
                engagement_id, approval_id=str(start["approval_id"])
            )
            if login.get("status") != "AWAITING_LOGOUT_APPROVAL":
                raise RuntimeError(f"unexpected login status {login.get('status')}")
            store.decide_approval(
                str(login["approval_id"]), approved=True, approver="qualification-operator"
            )
            outcome = service.complete_logout(
                engagement_id, approval_id=str(login["approval_id"])
            )
            verdict = outcome.get("verdict") if isinstance(outcome.get("verdict"), dict) else {}
            results[variant] = {
                "subclass": "AUTH-05",
                "verdict": str(verdict.get("verdict") or ""),
                "confirms": bool(verdict.get("confirms")),
                "reason": str(verdict.get("reason") or ""),
                "evidence_ids": [
                    str(item) for item in (outcome.get("evidence_ids") or [])
                ],
                "mode": mode,
            }
        except Exception as exc:  # noqa: BLE001
            results[variant] = {
                "subclass": "AUTH-05",
                "verdict": "ERROR",
                "confirms": False,
                "reason": f"{type(exc).__name__}: {exc}",
                "evidence_ids": [],
                "mode": mode,
            }
    return _record_specialized(
        subclass="AUTH-05",
        workflow_kind="GOVERNED_COOKIE_SESSION_LIFECYCLE",
        setup=setup,
        positive=results["positive"],
        negative=results["control"],
        extra={"modes": {"positive": "fixation", "negative": "secure"}},
    )


def _run_xxe(work_root: Path, lab_origin: str) -> dict[str, Any]:
    setup = _setup_engagement(
        _private_dir(work_root / "SRF-02_xxe_oast"),
        lab_origin,
        "SRF-02 XXE OAST qualification",
    )
    store = setup["store"]
    evidence = setup["evidence"]
    engagement_id = setup["engagement_id"]
    oast = OastService(store, evidence_store=evidence)
    oast_server = oast.create_server(host="127.0.0.1", port=0)
    threading.Thread(target=oast_server.serve_forever, daemon=True).start()
    oast.base_url = f"http://127.0.0.1:{int(oast_server.server_address[1])}"
    service = XxeOastBodyService(
        store, evidence, oast, oast_callback_timeout=0.5
    )
    results: dict[str, dict[str, Any]] = {}
    try:
        for variant, path in (("positive", "/xml/import"), ("control", "/xml/import-safe")):
            try:
                prepared = service.prepare(
                    engagement_id,
                    url=lab_origin + path,
                    rollback_plan="no durable server-side state is expected from XML parsing",
                )
                if prepared.get("status") != "AWAITING_APPROVAL":
                    raise RuntimeError(f"unexpected prepare status {prepared.get('status')}")
                sent_before = len(SpecializedLabHandler.requests)
                approval_id = str(prepared["approval_id"])
                store.decide_approval(
                    approval_id, approved=True, approver="qualification-operator"
                )
                outcome = service.execute(
                    engagement_id,
                    prepared_id=str(prepared["prepared_id"]),
                    approval_id=approval_id,
                )
                sent_after = len(SpecializedLabHandler.requests)
                verdict = (
                    outcome.get("verdict")
                    if isinstance(outcome.get("verdict"), dict)
                    else {}
                )
                results[variant] = {
                    "subclass": "SRF-02",
                    "verdict": str(verdict.get("verdict") or ""),
                    "confirms": bool(verdict.get("confirms")),
                    "reason": str(verdict.get("reason") or ""),
                    "evidence_ids": [
                        str(item) for item in (outcome.get("evidence_ids") or [])
                    ],
                    "path": path,
                    "callback_id": str(outcome.get("callback_id") or ""),
                    "requests_sent": max(0, sent_after - sent_before),
                    "approval_prepared_before_send": True,
                }
            except Exception as exc:  # noqa: BLE001
                results[variant] = {
                    "subclass": "SRF-02",
                    "verdict": "ERROR",
                    "confirms": False,
                    "reason": f"{type(exc).__name__}: {exc}",
                    "evidence_ids": [],
                    "path": path,
                }
    finally:
        try:
            oast_server.shutdown()
        finally:
            oast_server.server_close()
    return _record_specialized(
        subclass="SRF-02",
        workflow_kind="APPROVAL_BOUND_OAST_XXE_BODY",
        setup=setup,
        positive=results["positive"],
        negative=results["control"],
    )


def _run_parser_pair(work_root: Path) -> dict[str, Any]:
    last_setup: dict[str, Any] = {}
    variant_setups: dict[str, dict[str, Any]] = {}
    results: dict[str, dict[str, Any]] = {}
    for variant, strict in (("positive", False), ("control", True)):
        lab = SmugglingLabPair(strict=strict)
        lab.start()
        try:
            setup = _setup_engagement(
                _private_dir(work_root / f"BRW-05_parser_pair_{variant}"),
                lab.origin,
                f"BRW-05 parser-pair {variant}",
            )
            last_setup = setup
            variant_setups[variant] = setup
            store = setup["store"]
            evidence = setup["evidence"]
            engagement_id = setup["engagement_id"]
            feature_name = "Parser endpoint"
            scope = parser_pair_claim_scope(
                feature_name=feature_name, path_template="/parse"
            )
            seeded = _seed_claim(
                setup,
                path="/parse",
                feature_name=feature_name,
                scope=scope,
                title="Request smuggling",
                claim="The front-end and back-end parsers must agree on request boundaries",
            )
            service = ParserPairAttemptService(store, evidence)
            prepared = service.prepare(
                engagement_id,
                hypothesis_id=str(seeded["hypothesis"]["hypothesis_id"]),
                attempt_id=str(seeded["attempt"]["test_attempt_id"]),
                local_lab=True,
            )
            if prepared.get("status") != "AWAITING_APPROVAL":
                raise RuntimeError(f"unexpected prepare status {prepared.get('status')}")
            approval_id = str(prepared["approval_id"])
            if store.get_approval(approval_id)["state"] != "PENDING":
                raise RuntimeError("parser-pair approval was not pending before send")
            store.decide_approval(
                approval_id, approved=True, approver="qualification-operator"
            )
            outcome = service.execute(
                engagement_id,
                hypothesis_id=str(seeded["hypothesis"]["hypothesis_id"]),
                attempt_id=str(seeded["attempt"]["test_attempt_id"]),
                local_lab=True,
                approval_id=approval_id,
            )
            verdict = outcome.get("verdict") if isinstance(outcome.get("verdict"), dict) else {}
            results[variant] = {
                "subclass": "BRW-05",
                "verdict": str(verdict.get("verdict") or ""),
                "confirms": bool(verdict.get("confirms")),
                "reason": str(verdict.get("reason") or ""),
                "evidence_ids": [
                    str(item) for item in (outcome.get("evidence_ids") or [])
                ],
                "strict_parser": strict,
                "frontend_requests": int(lab.frontend.frontend_requests),
                "backend_requests": int(lab.backend.backend_requests),
                "approval_state": store.get_approval(approval_id)["state"],
            }
        except Exception as exc:  # noqa: BLE001
            results[variant] = {
                "subclass": "BRW-05",
                "verdict": "ERROR",
                "confirms": False,
                "reason": f"{type(exc).__name__}: {exc}",
                "evidence_ids": [],
                "strict_parser": strict,
            }
        finally:
            lab.stop()
    # Use one representative engagement setup summary for the report; both were
    # integrity-checked individually below.
    positive_setup = variant_setups.get("positive")
    result = _record_specialized(
        subclass="BRW-05",
        workflow_kind="NATIVE_LOOPBACK_PARSER_PAIR",
        setup=last_setup,
        positive=results["positive"],
        negative=results["control"],
        extra_setups=[positive_setup] if positive_setup is not None else [],
        extra={
            "strict_parser_control": {
                "verdict": results["control"].get("verdict"),
                "frontend_requests": results["control"].get("frontend_requests"),
                "backend_requests": results["control"].get("backend_requests"),
            }
        },
    )
    return result


def _scenario_step(
    origin: str,
    step_id: str,
    method: str,
    path: str,
    *,
    body: object = None,
    headers: list[list[str]] | None = None,
) -> dict[str, Any]:
    step: dict[str, Any] = {
        "step_id": step_id,
        "method": method,
        "url": origin + path,
        "purpose": f"controlled qualification scenario step {step_id}",
    }
    if method in {"POST", "PUT", "PATCH", "DELETE"}:
        if body is None:
            step["body"] = b"{}"
        elif isinstance(body, (bytes, bytearray, str)):
            step["body"] = body
        else:
            step["body"] = json.dumps(body, sort_keys=True).encode("utf-8")
        step["headers"] = headers or [["Content-Type", "application/json"]]
        step["rollback_plan"] = "reset the ephemeral specialized loopback lab state"
    return step


def _run_scenario(
    store: Store,
    service: ScenarioExecutionService,
    engagement_id: str,
    steps: list[dict[str, Any]],
    *,
    subclass_id: str,
    concurrent: list[str] | None = None,
) -> dict[str, Any]:
    prepared = service.prepare(engagement_id, steps)
    if prepared.get("status") != "PREPARED":
        raise RuntimeError(f"scenario prepare failed: {prepared}")
    approvals = {str(k): str(v) for k, v in (prepared.get("approvals") or {}).items()}
    for approval_id in approvals.values():
        store.decide_approval(
            approval_id, approved=True, approver="qualification-operator"
        )
    outcome = service.execute(
        engagement_id,
        steps,
        approvals=approvals,
        concurrent_group=concurrent,
        subclass_id=subclass_id,
    )
    verdict = outcome.get("verdict") if isinstance(outcome.get("verdict"), dict) else {}
    return {
        "subclass": subclass_id,
        "verdict": str(verdict.get("verdict") or ""),
        "confirms": bool(verdict.get("confirms")),
        "reason": str(verdict.get("reason") or ""),
        "evidence_ids": [
            str(item) for item in (outcome.get("evidence_ids") or [])
        ],
        "status": outcome.get("status"),
        "approval_ids": sorted(approvals.values()),
        "step_results": outcome.get("results"),
    }


def _run_business_logic_scenarios(
    work_root: Path, lab_origin: str
) -> dict[str, dict[str, Any]]:
    specs: dict[str, dict[str, Any]] = {
        "BL-01": {
            "positive": [
                _scenario_step(lab_origin, "step-2", "POST", "/ops/checkout/step/2")
            ],
            "negative": [
                _scenario_step(lab_origin, "step-1", "POST", "/ops/checkout/step/1")
            ],
            "positive_concurrent": None,
            "negative_concurrent": None,
        },
        "BL-02": {
            "positive": [
                _scenario_step(
                    lab_origin,
                    "price",
                    "POST",
                    "/ops/checkout/price",
                    body={"quantity": 1, "price": -5},
                )
            ],
            "negative": [
                _scenario_step(
                    lab_origin,
                    "price-safe",
                    "POST",
                    "/ops/checkout/price-safe",
                    body={"quantity": 1, "price": -5},
                )
            ],
            "positive_concurrent": None,
            "negative_concurrent": None,
        },
        "BL-03": {
            "positive": [
                _scenario_step(
                    lab_origin,
                    "race-1",
                    "POST",
                    "/ops/race-vuln",
                    body={"coupon": "SAVE10"},
                ),
                _scenario_step(
                    lab_origin,
                    "race-2",
                    "POST",
                    "/ops/race-vuln",
                    body={"coupon": "SAVE10"},
                ),
            ],
            "negative": [
                _scenario_step(
                    lab_origin,
                    "race-safe-1",
                    "POST",
                    "/ops/race-safe",
                    body={"coupon": "SAVE10"},
                ),
                _scenario_step(
                    lab_origin,
                    "race-safe-2",
                    "POST",
                    "/ops/race-safe",
                    body={"coupon": "SAVE10"},
                ),
            ],
            "positive_concurrent": ["race-1", "race-2"],
            "negative_concurrent": ["race-safe-1", "race-safe-2"],
        },
        "BL-04": {
            "positive": [
                _scenario_step(lab_origin, "check", "GET", "/ops/auth/check"),
                _scenario_step(lab_origin, "revoke", "POST", "/ops/auth/revoke"),
                _scenario_step(lab_origin, "use", "GET", "/ops/auth/use"),
            ],
            "negative": [
                _scenario_step(lab_origin, "check-safe", "GET", "/ops/auth/check"),
                _scenario_step(lab_origin, "revoke-safe", "POST", "/ops/auth/revoke"),
                _scenario_step(lab_origin, "use-safe", "GET", "/ops/auth/use-safe"),
            ],
            "positive_concurrent": None,
            "negative_concurrent": None,
        },
        "BL-05": {
            "positive": [
                _scenario_step(
                    lab_origin, "replay-1", "POST", "/ops/replay?nonce=token123"
                ),
                _scenario_step(
                    lab_origin, "replay-2", "POST", "/ops/replay?nonce=token123"
                ),
            ],
            "negative": [
                _scenario_step(
                    lab_origin, "replay-safe-1", "POST", "/ops/replay?nonce=token123"
                ),
                _scenario_step(
                    lab_origin, "replay-safe-2", "POST", "/ops/replay?nonce=token124"
                ),
            ],
            "positive_concurrent": None,
            "negative_concurrent": None,
        },
        "BL-06": {
            "positive": [
                _scenario_step(lab_origin, "deny", "POST", "/ops/transition/deny"),
                _scenario_step(lab_origin, "allow", "POST", "/ops/transition/allow"),
            ],
            "negative": [
                _scenario_step(lab_origin, "allow-a", "POST", "/ops/transition/allow"),
                _scenario_step(lab_origin, "allow-b", "POST", "/ops/transition/allow-b"),
            ],
            "positive_concurrent": None,
            "negative_concurrent": None,
        },
    }
    all_results: dict[str, dict[str, Any]] = {}
    for subclass, spec in specs.items():
        setup = _setup_engagement(
            _private_dir(work_root / f"{subclass}_scenario"),
            lab_origin,
            f"{subclass} governed scenario qualification",
        )
        store = setup["store"]
        evidence = setup["evidence"]
        engagement_id = setup["engagement_id"]
        service = ScenarioExecutionService(store, evidence)
        outcomes: dict[str, dict[str, Any]] = {}
        for variant in ("positive", "negative"):
            SpecializedLabHandler.reset_state()
            before = len(SpecializedLabHandler.requests)
            steps = spec[variant]
            concurrent = spec[f"{variant}_concurrent"]
            try:
                outcome = _run_scenario(
                    store,
                    service,
                    engagement_id,
                    steps,
                    subclass_id=subclass,
                    concurrent=concurrent,
                )
                outcome["requests_sent"] = len(SpecializedLabHandler.requests) - before
                outcomes[variant] = outcome
            except Exception as exc:  # noqa: BLE001
                outcomes[variant] = {
                    "subclass": subclass,
                    "verdict": "ERROR",
                    "confirms": False,
                    "reason": f"{type(exc).__name__}: {exc}",
                    "evidence_ids": [],
                }
        all_results[subclass] = _record_specialized(
            subclass=subclass,
            workflow_kind="GOVERNED_LOOPBACK_SCENARIO",
            setup=setup,
            positive=outcomes["positive"],
            negative=outcomes["negative"],
            extra={
                "positive_step_count": len(spec["positive"]),
                "negative_step_count": len(spec["negative"]),
                "concurrent_group": spec["positive_concurrent"],
            },
        )
    return all_results


def _run_browser_identity_sessions(
    work_root: Path,
    lab_origin: str,
    browser_adapter: Any,
) -> dict[str, Any]:
    setup = _setup_engagement(
        _private_dir(work_root / "browser_identity_sessions"),
        lab_origin,
        "Browser multi-identity session qualification",
    )
    store = setup["store"]
    evidence = setup["evidence"]
    engagement_id = setup["engagement_id"]
    SpecializedLabHandler.reset_state()
    sessions: list[dict[str, Any]] = []
    failures: list[str] = []
    for label, display, other_display in (
        ("ops-alpha", "alpha-profile-only", "beta-profile-only"),
        ("ops-beta", "beta-profile-only", "alpha-profile-only"),
    ):
        try:
            result = browser_adapter.execute(
                AdapterCallContext(
                    engagement_id=engagement_id,
                    purpose=f"multi-identity browser session check ({label})",
                    authorization_reference="qualification-browser-session",
                ),
                operation="session_page",
                payload={
                    "url": lab_origin + "/browser/account",
                    "cookies": [{"name": "session", "value": label}],
                    "wait_ms": 500,
                    "crawl_pages": 1,
                },
            )
            data = result.data if isinstance(result.data, dict) else {}
            text = " ".join(
                str(data.get(key) or "")
                for key in ("title", "text", "snapshot", "pages")
            )
            sees_self = display in text
            sees_other = other_display in text
            if not sees_self:
                failures.append(f"{label} session did not render its own identity")
            if sees_other:
                failures.append(f"{label} session rendered another identity's content")
            observation = {
                "label": label,
                "display_marker": display,
                "url": lab_origin + "/browser/account",
                "sees_own_identity": sees_self,
                "sees_other_identity": sees_other,
                "external_effect": bool(getattr(result, "external_effect", False)),
            }
            evidence_id, _sha = evidence.save(
                engagement_id=engagement_id,
                evidence_type="BROWSER_SESSION_IDENTITY_CHECK",
                raw_bytes=json.dumps(observation, sort_keys=True).encode("utf-8"),
                metadata={
                    "origin": lab_origin,
                    "label": label,
                    "source": "real-playwright-mcp",
                },
            )
            observation["evidence_id"] = evidence_id
            sessions.append(observation)
        except Exception as exc:  # noqa: BLE001
            failures.append(f"{label} browser session error: {type(exc).__name__}: {exc}")
            sessions.append(
                {
                    "label": label,
                    "sees_own_identity": False,
                    "sees_other_identity": False,
                    "error": f"{type(exc).__name__}: {exc}",
                }
            )
    integrity = _evidence_integrity(store, evidence, engagement_id)
    if integrity["failures"]:
        failures.append(
            f"browser session evidence integrity failures: {len(integrity['failures'])}"
        )
    return {
        "status": "COMPLETED" if not failures else "FAILED",
        "identities": sessions,
        "evidence_integrity": integrity,
        "browser_adapter": getattr(browser_adapter, "adapter_id", "unknown"),
        "failures": failures,
    }


def _run_soak(cycles: int, work_root: Path) -> dict[str, Any]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = str(ROOT / "src") + (
        os.pathsep + existing if existing else ""
    )
    command = [
        sys.executable,
        str(ROOT / "scripts" / "soak.py"),
        "--cycles",
        str(cycles),
        "--json",
    ]
    started = time.perf_counter()
    completed = subprocess.run(
        command,
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
    )
    payload: Any = None
    try:
        payload = json.loads(completed.stdout) if completed.stdout.strip() else None
    except json.JSONDecodeError:
        payload = {"raw_stdout_tail": completed.stdout[-1000:]}
    return {
        "status": payload.get("status", "FAILED") if isinstance(payload, dict) else "FAILED",
        "cycles": cycles,
        "returncode": completed.returncode,
        "duration_seconds": round(time.perf_counter() - started, 3),
        "report": payload,
        "stderr_tail": completed.stderr[-1000:],
    }


def _md(value: object) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def run_full_qualification(
    output_json: Path,
    output_md: Path,
    *,
    soak_cycles: int = 0,
) -> dict[str, Any]:
    started = time.perf_counter()
    failures: list[str] = []
    with tempfile.TemporaryDirectory(prefix="zetsu-full-class-") as temp:
        work_root = _private_dir(Path(temp))
        live_matrix = _run_live_class_matrix(work_root)
        failures.extend(live_matrix.get("failures") or [])

        specialized: dict[str, dict[str, Any]] = {}
        lab = SpecializedLabApp()
        try:
            browser_adapter = None
            browser_error = ""
            # Use an ephemeral store only to resolve the host-declared browser.
            adapter_setup = _setup_engagement(
                _private_dir(work_root / "browser_adapter_probe"),
                lab.origin,
                "browser adapter probe",
            )
            try:
                browser_adapter = _build_real_browser_adapter(
                    adapter_setup["store"]
                )
            except Exception as exc:  # noqa: BLE001
                browser_error = f"{type(exc).__name__}: {exc}"
                failures.append(f"real browser adapter unavailable: {browser_error}")
            if browser_adapter is not None:
                specialized.update(
                    _run_dom_and_flow(work_root, lab.origin, browser_adapter)
                )
            else:
                for subclass, kind in (
                    ("INJ-03", "REAL_BROWSER_DOM_PROBE"),
                    ("INJ-10", "REAL_BROWSER_CLIENT_FLOW_PROBE"),
                ):
                    specialized[subclass] = {
                        "subclass_id": subclass,
                        "workflow_kind": kind,
                        "positive_controls": [
                            {
                                "label": "positive",
                                "verdict": "ERROR",
                                "confirms": False,
                                "reason": browser_error,
                                "evidence_ids": [],
                            }
                        ],
                        "negative_controls": [
                            {
                                "label": "control",
                                "verdict": "ERROR",
                                "confirms": False,
                                "reason": browser_error,
                                "evidence_ids": [],
                            }
                        ],
                        "positive_count": 1,
                        "positive_confirmed": 0,
                        "negative_count": 1,
                        "negative_not_vulnerable": 0,
                        "false_negatives": ["positive"],
                        "false_positives": [],
                        "failures": [browser_error],
                        "status": "FAILED",
                    }
            specialized["AUTH-05"] = _run_session_lifecycle(work_root, lab.origin)
            specialized["SRF-02"] = _run_xxe(work_root, lab.origin)
            specialized["BRW-05"] = _run_parser_pair(work_root)
            specialized.update(
                _run_business_logic_scenarios(work_root, lab.origin)
            )
            for subclass, result in specialized.items():
                failures.extend(result.get("failures") or [])
            browser_sessions = (
                _run_browser_identity_sessions(work_root, lab.origin, browser_adapter)
                if browser_adapter is not None
                else {
                    "status": "FAILED",
                    "identities": [],
                    "failures": [browser_error],
                }
            )
            failures.extend(browser_sessions.get("failures") or [])
        finally:
            lab.close()
        soak_result = (
            _run_soak(soak_cycles, work_root)
            if soak_cycles > 0
            else {
                "status": "NOT_RUN",
                "cycles": 0,
                "report": None,
                "failures": [],
            }
        )
        if soak_result.get("status") not in {"OK", "NOT_RUN"}:
            failures.append(
                f"soak failed: {soak_result.get('status')} "
                f"{soak_result.get('report', {}).get('failures') if isinstance(soak_result.get('report'), dict) else ''}"
            )

    total_seconds = round(time.perf_counter() - started, 3)
    child_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    matrix_path = ROOT / "reports" / "zetsu-class-acceptance-matrix.json"
    matrix = {}
    if matrix_path.exists():
        try:
            matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            matrix = {}
    combined_classes: list[dict[str, Any]] = []
    live_classes = live_matrix["classes"]
    for item in matrix.get("canonical_classes") or []:
        class_id = str(item.get("class_id") or "")
        if class_id in live_classes:
            result = live_classes[class_id]
            qualification_status = (
                "LIVE_SWEEP_CONFIRMED"
                if not result["false_negatives"] and not result["false_positives"]
                else "LIVE_SWEEP_INCOMPLETE"
            )
            source = "42-class live matrix (live stack + exact approval loop)"
        elif class_id in specialized:
            result = specialized[class_id]
            qualification_status = (
                "SPECIALIZED_WORKFLOW_CONFIRMED"
                if result.get("status") == "COMPLETED"
                else "SPECIALIZED_WORKFLOW_FAILED"
            )
            source = "specialized governed loopback workflow"
        else:
            result = {}
            qualification_status = "NOT_EXERCISED"
            source = "none"
            failures.append(f"{class_id} was not exercised by any qualification layer")
        combined_classes.append(
            {
                "class_id": class_id,
                "family": item.get("family"),
                "name": item.get("name"),
                "acceptance_status": item.get("acceptance_status"),
                "safety_classification": item.get("safety_classification"),
                "qualification_status": qualification_status,
                "source": source,
                "workflow_kind": result.get("workflow_kind"),
                "positive_count": result.get("positive_count", 0),
                "positive_confirmed": result.get("positive_confirmed", 0),
                "negative_count": result.get("negative_count", 0),
                "negative_not_vulnerable": result.get("negative_not_vulnerable", 0),
                "approval_bound": bool(result.get("approval_bound")),
                "positive_controls": result.get("positive_controls", []),
                "negative_controls": result.get("negative_controls", []),
                "known_limitations_or_gap": item.get("known_limitations_or_gap"),
                "required_prerequisites": item.get("required_prerequisites"),
            }
        )
    status_counts = Counter(
        item["qualification_status"] for item in combined_classes
    )
    live_classes_status = Counter()
    for result in live_classes.values():
        live_classes_status[
            "COMPLETED"
            if not result["false_negatives"] and not result["false_positives"]
            else "FAILED"
        ] += 1
    specialized_status = Counter(item.get("status") for item in specialized.values())
    combined_positive_total = sum(
        item["positive_count"] for item in combined_classes
    )
    combined_positive_confirmed = sum(
        item["positive_confirmed"] for item in combined_classes
    )
    combined_negative_total = sum(
        item["negative_count"] for item in combined_classes
    )
    combined_controls_confirmed = sum(
        item["negative_count"] - item["negative_not_vulnerable"]
        for item in combined_classes
    )
    evidence_total = (
        live_matrix["evidence_integrity"]["evidence_records"]
        + sum(
            item.get("evidence_integrity", {}).get("evidence_records", 0)
            for item in specialized.values()
        )
        + browser_sessions.get("evidence_integrity", {}).get("evidence_records", 0)
    )
    evidence_verified = (
        live_matrix["evidence_integrity"]["verified_reads"]
        + sum(
            item.get("evidence_integrity", {}).get("verified_reads", 0)
            for item in specialized.values()
        )
        + browser_sessions.get("evidence_integrity", {}).get("verified_reads", 0)
    )
    evidence_failures = (
        len(live_matrix["evidence_integrity"]["failures"])
        + sum(
            len(item.get("evidence_integrity", {}).get("failures", []))
            for item in specialized.values()
        )
        + len(browser_sessions.get("evidence_integrity", {}).get("failures", []))
    )
    all_53 = len(combined_classes) == 53 and all(
        item["qualification_status"]
        in {"LIVE_SWEEP_CONFIRMED", "SPECIALIZED_WORKFLOW_CONFIRMED"}
        for item in combined_classes
    )
    approvals_total = (
        live_matrix["approvals"]["total"]
        + sum(item.get("approvals", {}).get("total", 0) for item in specialized.values())
    )
    approvals_consumed = (
        live_matrix["approvals"]["states"].get("CONSUMED", 0)
        + sum(
            item.get("approvals", {}).get("states", {}).get("CONSUMED", 0)
            for item in specialized.values()
        )
    )
    verdict_status = (
        "FULL 53-CLASS CONTROLLED QUALIFICATION COMPLETE"
        if all_53
        and not failures
        and combined_controls_confirmed == 0
        and evidence_failures == 0
        else "NOT QUALIFIED"
    )
    report: dict[str, Any] = {
        "schema_version": 1,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "verdict": {
            "status": verdict_status,
            "all_53_classes_exercised": all_53,
            "failures": failures,
            "scope_note": (
                "This qualification exercises all 53 canonical classes in controlled "
                "loopback labs. It does not replace the separate unfamiliar black-box "
                "discovery qualification or an authorized external-target benchmark."
            ),
        },
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "total_seconds": total_seconds,
            "child_max_rss_kb": child_usage.ru_maxrss,
        },
        "summary": {
            "classes_total": len(combined_classes),
            "classes_exercised": sum(
                1
                for item in combined_classes
                if item["qualification_status"]
                in {"LIVE_SWEEP_CONFIRMED", "SPECIALIZED_WORKFLOW_CONFIRMED"}
            ),
            "status_counts": dict(sorted(status_counts.items())),
            "live_matrix_classes": live_matrix["classes_total"],
            "live_matrix_status_counts": dict(sorted(live_classes_status.items())),
            "live_matrix_seed_total": live_matrix["seed_total"],
            "live_matrix_seed_confirmed": live_matrix["seed_confirmed"],
            "live_matrix_control_total": live_matrix["control_total"],
            "live_matrix_controls_tested": live_matrix["controls_tested"],
            "live_matrix_controls_confirmed": live_matrix["controls_confirmed"],
            "specialized_classes": len(specialized),
            "specialized_status_counts": dict(sorted(specialized_status.items())),
            "combined_positive_total": combined_positive_total,
            "combined_positive_confirmed": combined_positive_confirmed,
            "combined_negative_total": combined_negative_total,
            "combined_controls_confirmed": combined_controls_confirmed,
            "approvals_total": approvals_total,
            "approvals_consumed": approvals_consumed,
            "evidence_records": evidence_total,
            "evidence_verified_reads": evidence_verified,
            "evidence_integrity_failures": evidence_failures,
            "browser_identity_sessions_status": browser_sessions.get("status"),
            "soak_status": soak_result.get("status"),
            "failures": failures,
        },
        "live_class_matrix": live_matrix,
        "specialized_workflows": specialized,
        "browser_identity_sessions": browser_sessions,
        "reliability_soak": soak_result,
        "classes": combined_classes,
    }
    # Fix a typo-safe verdict key explicitly (keeps machine consumers simple).
    report["verdict"]["all_53_classes_exercised"] = all_53
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(
        json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    lines: list[str] = [
        "# Zetsu Full 53-Class Operational Qualification Report",
        "",
        f"Generated: {report['generated_at']}",
        "",
        "## Executive Summary",
        "",
        f"**Verdict: {verdict_status}**",
        "",
        report["verdict"]["scope_note"],
        "",
        f"- Canonical classes exercised: **{report['summary']['classes_exercised']} / "
        f"{report['summary']['classes_total']}** (`{report['summary']['status_counts']}`)",
        f"- 42-class live matrix: **{live_matrix['classes_total']}** classes, "
        f"seeds **{live_matrix['seed_confirmed']}/{live_matrix['seed_total']}**, "
        f"controls tested **{live_matrix['controls_tested']}/{live_matrix['control_total']}**, "
        f"controls confirmed **{live_matrix['controls_confirmed']}**",
        f"- 11 specialized governed workflows: **{len(specialized)}** classes, "
        f"status `{dict(sorted(specialized_status.items()))}`",
        f"- Combined positive controls confirmed: "
        f"**{combined_positive_confirmed}/{combined_positive_total}**; "
        f"negative-control confirmations: **{combined_controls_confirmed}**",
        f"- Exact approvals created: **{approvals_total}**; approvals consumed: "
        f"**{approvals_consumed}**",
        f"- Encrypted Evidence integrity: **{evidence_verified}/{evidence_total}** verified; "
        f"failures: **{evidence_failures}**",
        f"- Multi-identity real-browser session check: "
        f"**{browser_sessions.get('status')}**",
        f"- Reliability soak: **{soak_result.get('status')}** "
        f"({soak_result.get('cycles')} cycle(s))",
        f"- Wall time: **{total_seconds}s**; child max RSS: {child_usage.ru_maxrss} KB",
        f"- Failures: **{len(failures)}**",
        "",
        "## Methodology & Reproduction",
        "",
        "Layer 1 runs the enabled 42 live classes through the real live pipeline "
        "(deep live recon → hypotheses → methodology live engine → policy gateway/"
        "permit/effect path → live-class executor → deterministic verifiers) against "
        "the 55-seed / 54-control precision lab. State-changing probes are sent only "
        "after exact operation-fingerprint approvals are decided between passes; "
        "approval reuse and missing approvals are enforced by the product path.",
        "",
        "Layer 2 exercises the 11 specialized governed workflows through their real "
        "service/CLI entry points with positive and negative controls: AUTH-05 cookie "
        "session lifecycle, INJ-03 real Playwright DOM probe, INJ-10 real Playwright "
        "client-flow probe, SRF-02 approval-bound OAST XXE body, BRW-05 native loopback "
        "CL.TE parser pair, and BL-01..BL-06 governed scenario runner.",
        "",
        "Layer 3 runs a real Playwright MCP two-identity session check and an optional "
        "local mock soak for multi-cycle reliability/growth measurement.",
        "",
        "```bash",
        "PYTHONPATH=src python3 scripts/run_full_class_qualification.py --soak-cycles 2",
        "PYTHONPATH=src python3 -m unittest tests.test_precision_matrix tests.test_scenario_runner "
        "tests.test_session_lifecycle tests.test_request_smuggling_attempt tests.test_oast_body_probe "
        "tests.test_browser_dom_attempt tests.test_client_flow_attempt -v",
        "```",
        "",
        "## Live 42-Class Matrix",
        "",
        f"- Status: **{live_matrix['status']}**; duration: {live_matrix['duration_seconds']}s; "
        f"approval-loop passes: {live_matrix['approval_loop_passes']}",
        f"- Seeds confirmed: **{live_matrix['seed_confirmed']}/{live_matrix['seed_total']}**; "
        f"controls tested: **{live_matrix['controls_tested']}/{live_matrix['control_total']}**; "
        f"controls confirmed: **{live_matrix['controls_confirmed']}**",
        f"- Attempt results: `{live_matrix['attempt_results']}`",
        f"- Approvals: `{live_matrix['approvals']['states']}`; effect authorisations: "
        f"{live_matrix['operations']['effect_authorisations']}; operations: "
        f"{live_matrix['operations']['total']} `{live_matrix['operations']['by_class']}` "
        f"`{live_matrix['operations']['by_policy_outcome']}` `{live_matrix['operations']['by_status']}`",
        f"- Evidence: {live_matrix['evidence_integrity']['verified_reads']}/"
        f"{live_matrix['evidence_integrity']['evidence_records']} verified, "
        f"{len(live_matrix['evidence_integrity']['failures'])} failure(s)",
        "",
        "| Subclass | Positive seed paths | Negative control paths | Seed confirmed | Control failures | Approval-bound |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for subclass in sorted(live_classes):
        result = live_classes[subclass]
        lines.append(
            f"| {subclass} | {', '.join(f'`{item['path']}`' for item in result['positive_controls'])} | "
            f"{', '.join(f'`{item['path']}`' for item in result['negative_controls'])} | "
            f"{result['positive_confirmed']}/{result['positive_count']} | "
            f"{len(result['false_positives'])} | {result['approval_bound']} |"
        )
    lines.extend(
        [
            "",
            "## Specialized 11-Class Workflows",
            "",
            "| Subclass | Workflow | Positive verdict | Negative verdict | Approvals created/consumed | Evidence verified | Status |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for subclass in sorted(specialized):
        result = specialized[subclass]
        positive = (result.get("positive_controls") or [{}])[0]
        negative = (result.get("negative_controls") or [{}])[0]
        approvals = result.get("approvals") or {}
        integrity = result.get("evidence_integrity") or {}
        lines.append(
            f"| {subclass} | {_md(result.get('workflow_kind'))} | "
            f"{_md(positive.get('verdict'))} | {_md(negative.get('verdict'))} | "
            f"{approvals.get('total', 0)} / {approvals.get('states', {}).get('CONSUMED', 0)} | "
            f"{integrity.get('verified_reads', 0)}/{integrity.get('evidence_records', 0)} | "
            f"{_md(result.get('status'))} |"
        )
    lines.extend(
        [
            "",
            "## Combined 53-Class Coverage",
            "",
            "| Class | Family | Name | Qualification status | Workflow source | Positive | Negative |",
            "| --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in combined_classes:
        lines.append(
            f"| {item['class_id']} | {item['family']} | {_md(item['name'])} | "
            f"{item['qualification_status']} | {_md(item['source'])} | "
            f"{item['positive_confirmed']}/{item['positive_count']} | "
            f"{item['negative_not_vulnerable']}/{item['negative_count']} |"
        )
    lines.extend(
        [
            "",
            "## Multi-Identity Browser Session Evidence",
            "",
            f"- Status: **{browser_sessions.get('status')}**; adapter: "
            f"`{browser_sessions.get('browser_adapter', 'unavailable')}`",
        ]
    )
    for identity in browser_sessions.get("identities", []):
        lines.append(
            f"- Identity `{identity.get('label')}`: sees own "
            f"**{identity.get('sees_own_identity')}**, sees other "
            f"**{identity.get('sees_other_identity')}**"
            + (f", error `{identity.get('error')}`" if identity.get("error") else "")
        )
    lines.extend(["", "## Reliability Soak", ""])
    if soak_result.get("status") == "NOT_RUN":
        lines.append("- Not run for this invocation (pass `--soak-cycles 2` to include).")
    else:
        lines.append(
            f"- Status: **{soak_result.get('status')}**; cycles: "
            f"{soak_result.get('cycles')}; duration: {soak_result.get('duration_seconds')}s"
        )
        report_payload = soak_result.get("report")
        if isinstance(report_payload, dict):
            for row in report_payload.get("cycles") or []:
                lines.append(
                    f"- Cycle {row.get('cycle')}: {row.get('seconds')}s, "
                    f"{row.get('db_bytes')} bytes, {row.get('allocated_bytes')} allocated, "
                    f"RSS {row.get('max_rss_kb')} KB, findings {row.get('findings')}"
                )
            if report_payload.get("failures"):
                lines.append(f"- Failure(s): {report_payload.get('failures')}")
    lines.extend(
        [
            "",
            "## Failures & Honest Scope Limits",
            "",
        ]
    )
    if failures:
        for failure in failures:
            lines.append(f"- FAILURE: {failure}")
    else:
        lines.append("- No qualification failures recorded in either layer.")
    lines.extend(
        [
            "",
            "This full-class qualification runs only against ephemeral loopback labs. "
            "External-target benchmarking and direct five-system competitor execution "
            "remain dependency- and authorization-gated (no authorized external target "
            "was supplied; competitor provider/LLM keys, Docker/graph stack, generated "
            "build assets and runtime credentials are not configured). Direct "
            "report submission and unrestricted active browser/DAST behavior remain "
            "intentional governance restrictions, not defects.",
            "",
        ]
    )
    output_md.parent.mkdir(parents=True, exist_ok=True)
    output_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output-json",
        type=Path,
        default=ROOT / "reports" / "full-class-qualification-results.json",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=ROOT / "docs" / "architecture" / "full-class-qualification-report.md",
    )
    parser.add_argument(
        "--soak-cycles",
        type=int,
        default=0,
        help="also run the local mock soak with N cycles (2+ evaluates growth)",
    )
    args = parser.parse_args(argv)
    report = run_full_qualification(
        args.output_json,
        args.output_md,
        soak_cycles=max(0, int(args.soak_cycles)),
    )
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    complete = report["verdict"]["status"] == "FULL 53-CLASS CONTROLLED QUALIFICATION COMPLETE"
    return 0 if complete else 2


if __name__ == "__main__":
    raise SystemExit(main())
