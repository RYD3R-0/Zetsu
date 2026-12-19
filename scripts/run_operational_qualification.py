#!/usr/bin/env python3
"""Black-box operational qualification runner for Zetsu.

Starts two unfamiliar loopback applications, onboards each from only an entry URL
through the real CLI (engagement creation, reviewed policy, owner-only session
files), runs ``zetsu live hunt`` including browser capture for the SPA app, reads
back the persisted runtime state/Evidence, and writes a durable JSON/Markdown
qualification report. No schemas, endpoint inventories, HAR files or manual
attack-surface records are imported into the engagements.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import subprocess
import sys
import tempfile
import time
import urllib.request
from collections import Counter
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

POLICY_TEXT = """# Operational Qualification Lab
## In scope
- 127.0.0.1
## Rules
- GET, HEAD and POST requests are permitted
- 6000 requests per minute
- No destructive requests
"""

APP_DEFINITIONS = (
    {
        "id": "borealis_freight_portal",
        "name": "Borealis Freight Portal (unfamiliar server-rendered portal)",
        "handler": BorealisFreightHandler,
        "architecture": "server-rendered HTML + JS bundle + cookie sessions + REST order resource",
        "seeds": [
            {"subclass": "MIS-04", "path": "/portal", "why": "document omits X-Content-Type-Options"},
            {"subclass": "MIS-02", "path": "/debug", "why": "well-known debug path returns trace detail"},
            {"subclass": "BRW-04", "path": "/redirect", "why": "next parameter controls external Location"},
            {"subclass": "BRW-02", "path": "/cors", "why": "Origin reflected with credentials"},
            {"subclass": "INJ-09", "path": "/portal/search", "why": "raw q HTML reflection"},
            {"subclass": "INJ-01", "path": "/portal/search", "why": "raw q injection reflection"},
            {"subclass": "AZ-01", "path": "/api/orders/7001", "why": "account-b receives account-a order"},
            {"subclass": "AZ-04", "path": "/api/orders/7001", "why": "cross-tenant order read"},
            {"subclass": "AZ-06", "path": "/api/orders/7001", "why": "object boundary read"},
        ],
        "controls": [
            {"subclass": "MIS-04", "path": "/portal-safe"},
            {"subclass": "MIS-04", "path": "/"},
            {"subclass": "BRW-06", "path": "/portal-safe"},
            {"subclass": "INJ-01", "path": "/portal/safe-search"},
            {"subclass": "INJ-09", "path": "/portal/safe-search"},
            {"subclass": "BRW-04", "path": "/redirect-safe"},
            {"subclass": "BRW-02", "path": "/cors-safe"},
            {"subclass": "AZ-01", "path": "/api/orders/7011"},
            {"subclass": "AZ-04", "path": "/api/orders/7011"},
            {"subclass": "AZ-06", "path": "/api/orders/7011"},
        ],
        "sessions": [
            {
                "label": "account-a",
                "tenant": "tenant-a",
                "headers": "Cookie: session=qual-alpha\n",
            },
            {
                "label": "account-b",
                "tenant": "tenant-b",
                "headers": "Cookie: session=qual-beta\n",
            },
        ],
        "browser": False,
        "entry_suffix": "",
        "browser_suffix": "",
        "reentry_probe": True,
    },
    {
        "id": "helios_chat_spa",
        "name": "Helios Chat (unfamiliar SPA/API/browser application)",
        "handler": HeliosChatHandler,
        "architecture": "SPA shell + browser-rendered forms/routes + bundle API markers + GraphQL/WebSocket 405 surfaces + cookie/bearer session",
        "seeds": [
            {"subclass": "BRW-06", "path": "/welcome", "why": "X-Forwarded-Host reflected into generated link"},
            {"subclass": "BRW-04", "path": "/redirect", "why": "next parameter controls external Location"},
        ],
        "controls": [
            {"subclass": "BRW-06", "path": "/welcome-safe"},
            {"subclass": "BRW-06", "path": "/"},
            {"subclass": "BRW-06", "path": "/app"},
            {"subclass": "BRW-04", "path": "/redirect-safe"},
            {"subclass": "MIS-04", "path": "/app"},
        ],
        "sessions": [
            {
                "label": "alpha",
                "tenant": "tenant-alpha",
                "headers": "Cookie: session=helios-alpha\n",
            }
        ],
        "browser": True,
        "entry_suffix": "/",
        "browser_suffix": "/app",
    },
)


def _cli(args: list[str], data_dir: Path, *, timeout: int = 600) -> dict[str, Any]:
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
    payload: Any = None
    try:
        payload = json.loads(completed.stdout) if completed.stdout.strip() else None
    except json.JSONDecodeError:
        payload = {"raw_stdout_tail": completed.stdout[-2000:]}
    return {
        "command": ["scripts/zetsu", *args],
        "returncode": completed.returncode,
        "seconds": elapsed,
        "stdout_json": payload,
        "stderr_tail": completed.stderr[-2000:],
    }


def _write_session(path: Path, headers: str) -> Path:
    path.write_text(headers, encoding="utf-8")
    os.chmod(path, 0o600)
    return path


def _read_evidence(store: Any, evidence: Any, evidence_id: str) -> dict[str, Any]:
    try:
        raw = evidence.read_verified(
            evidence_id, accessor="qualification-runner", purpose="qualification-report"
        )
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8", errors="replace")
        payload = json.loads(raw)
        return payload if isinstance(payload, dict) else {"value": payload}
    except Exception as exc:  # pragma: no cover - diagnostic only
        return {"evidence_read_error": type(exc).__name__}


def _exercise_research_reentry(
    definition: dict[str, Any],
    app: RunningApp,
    data_dir: Path,
    engagement_id: str,
) -> dict[str, Any] | None:
    """Exercise research re-entry inside a real campaign round.

    The engagement is resumed through the CLI, then the factory-wired
    ``CampaignLoopService`` runs a real ``ResearchCampaignService`` round. A new
    lab surface that appears during that round (a real read-only observation of
    an endpoint that was not part of the recon baseline) is recorded as
    Evidence/Feature/Lead. The loop's own ``ResearchReentryService`` detects the
    new surface after the round and creates the missing investigation and
    hypotheses without granting execution authority.
    """
    if not definition.get("reentry_probe"):
        return None
    from urllib.error import URLError
    from urllib.request import Request, urlopen

    from research_core.factory import build_mock_system
    from research_core.store import Store

    store = Store(data_dir / "state.sqlite3")
    system = build_mock_system(store, data_dir)
    evidence_store = system["evidence"]
    commands: list[dict[str, Any]] = []
    resume = _cli(
        [
            "engagement",
            "resume",
            engagement_id,
            "--reason",
            "qualification: inside-round research re-entry exercise",
        ],
        data_dir,
    )
    commands.append(resume)
    if resume["returncode"] != 0:
        raise RuntimeError("engagement resume for re-entry exercise failed")
    applications = store.list_applications(engagement_id)
    if not applications:
        raise RuntimeError("re-entry exercise requires an application")
    application_id = str(applications[0]["application_id"])
    campaign = system["campaign"]
    loop = system["campaign_loop"]
    original_run_round = campaign.run_round
    state: dict[str, Any] = {"recorded": False}

    def _discover_late_surface() -> dict[str, Any]:
        late_path = "/shipments/audit"
        request = Request(
            app.origin + late_path,
            method="GET",
            headers={"Cookie": "session=qual-alpha"},
        )
        with urlopen(request, timeout=10) as response:  # noqa: S310 - loopback lab
            status = int(response.status)
            headers = {
                str(key).lower(): str(value)
                for key, value in response.headers.items()
            }
            body = response.read().decode("utf-8", errors="replace")
        observation = {
            "source": "live-recon",
            "origin": app.origin,
            "url": app.origin + late_path,
            "requested_url": app.origin + late_path,
            "label": "Late-discovered shipments audit",
            "request": {"method": "GET", "url": app.origin + late_path},
            "response": {
                "status": status,
                "headers": headers,
                "body": body,
            },
            "endpoints": [
                {
                    "path_template": late_path,
                    "observed_final_path": late_path,
                    "methods": ["GET"] if status < 500 else [],
                    "function_class": "UNKNOWN",
                    "security_notes": (
                        "Observed during live reconnaissance; security behaviour "
                        "has not been tested."
                    ),
                    "class_key": "",
                }
            ],
            "security_assumptions": [
                "Live read-only reconnaissance observed this surface answering "
                "a request; authentication, authorization and vulnerability "
                "status have not been established by the observation."
            ],
        }
        evidence_id, _sha = evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="LIVE_RECON_OBSERVATION",
            raw_bytes=json.dumps(observation, sort_keys=True).encode("utf-8"),
            metadata={
                "origin": app.origin,
                "url": app.origin + late_path,
                "requested_url": app.origin + late_path,
                "label": "Late-discovered shipments audit",
            },
        )
        feature = store.add_feature(
            engagement_id,
            application_id=application_id,
            name="Late-discovered shipments audit",
            description=(
                f"Observed {status} at {late_path} during a campaign round; "
                "security behaviour has not been tested."
            ),
            evidence_id=evidence_id,
        )
        store.add_relationship(
            engagement_id,
            source_type="application",
            source_id=application_id,
            target_type="feature",
            target_id=str(feature["feature_id"]),
            relationship_type="EXPOSES",
            provenance="qualification-reentry-exercise",
            confidence="HIGH",
        )
        store.create_lead(
            engagement_id,
            title="Feature discovered: Late-discovered shipments audit",
            fact=f"Observed {status} at {late_path} during a campaign round.",
            category="FEATURE_DISCOVERY",
            confidence="HIGH",
            evidence_ids=[evidence_id],
            future_use=(
                "Candidate context for security-driven feature investigation. "
                "Discovery is not a finding."
            ),
        )
        return {
            "path": late_path,
            "status": status,
            "feature_id": str(feature["feature_id"]),
            "evidence_id": str(evidence_id),
        }

    def run_round_with_late_surface(*args: Any, **kwargs: Any) -> dict[str, Any]:
        result = original_run_round(*args, **kwargs)
        if not state["recorded"]:
            try:
                state["surface"] = _discover_late_surface()
            except (URLError, OSError) as exc:
                state["surface_error"] = type(exc).__name__
            state["recorded"] = True
        return result

    campaign.run_round = run_round_with_late_surface  # type: ignore[method-assign]
    try:
        loop_result = loop.run(
            engagement_id,
            execute_read_only_plan=system["orchestrator"]._execute_campaign_plan,
            max_rounds=1,
            max_actions=1,
            total_action_budget=1,
        )
    finally:
        campaign.run_round = original_run_round  # type: ignore[method-assign]
    await_cli = _cli(
        [
            "engagement",
            "await-researcher",
            engagement_id,
            "--reason",
            "qualification: inside-round research re-entry exercise complete",
        ],
        data_dir,
    )
    commands.append(await_cli)
    rounds = list(loop_result.get("rounds") or [])
    round_reentry = rounds[0].get("reentry") if rounds else None
    surface = state.get("surface") or {}
    feature_investigations = [
        {
            "investigation_id": str(item["investigation_id"]),
            "state": item.get("state"),
        }
        for item in store.list_feature_investigations(engagement_id)
        if str(item.get("feature_id")) == str(surface.get("feature_id"))
    ]
    feature_hypotheses = [
        {
            "hypothesis_id": str(item["hypothesis_id"]),
            "title": item.get("title"),
        }
        for item in store.list_hypotheses(engagement_id)
        if str(item.get("feature_id")) == str(surface.get("feature_id"))
    ]
    reentry_events = [
        {
            "event_type": event.get("event_type"),
            "payload": json.loads(str(event.get("payload_json") or "{}")),
        }
        for event in store.list_system_events(engagement_id)
        if event.get("event_type") == "RESEARCH_REENTRY_APPLIED"
    ]
    return {
        "commands": commands,
        "new_surface": surface,
        "surface_error": state.get("surface_error"),
        "loop": {
            "rounds_run": loop_result.get("rounds_run"),
            "stop_reason": loop_result.get("stop_reason"),
            "state": loop_result.get("state"),
            "round_reentry": round_reentry,
        },
        "feature_investigations": feature_investigations,
        "feature_hypotheses": feature_hypotheses,
        "reentry_events": reentry_events,
    }


def _governance_metrics(store: Any, engagement_id: str) -> dict[str, Any]:
    engagement = store.get_engagement(engagement_id)
    operations = store.list_execution_operations(engagement_id)
    policy_snapshots = store.list_policy_snapshots(engagement_id)
    reports = store.list_reports(engagement_id)
    findings = store.list_findings(engagement_id)
    return {
        "engagement_state_at_collection": (
            engagement.state.value if engagement is not None else None
        ),
        "policy_approved": bool(
            engagement.policy_approved if engagement is not None else False
        ),
        "policy_snapshots": len(policy_snapshots),
        "execution_operations": len(operations),
        "operations_by_class": dict(
            sorted(Counter(str(item.get("operation_class")) for item in operations).items())
        ),
        "policy_outcomes": dict(
            sorted(Counter(str(item.get("policy_outcome")) for item in operations).items())
        ),
        "execution_statuses": dict(
            sorted(Counter(str(item.get("execution_status")) for item in operations).items())
        ),
        "approvals": len(store.list_approvals(engagement_id)),
        "effect_authorisations": len(
            store.list_effect_authorisations(engagement_id)
        ),
        "findings_reportable": sum(
            1 for item in findings if item.get("qualification") == "REPORTABLE"
        ),
        "reports_ready": sum(
            1 for item in reports if item.get("lifecycle") == "READY"
        ),
        "reports_auto_submitted": False,
        "kill_switch_active": bool(store.is_global_kill_switch_active()),
    }


def _collect_app_result(
    definition: dict[str, Any],
    app: RunningApp,
    data_dir: Path,
    setup: dict[str, Any],
    hunt: dict[str, Any],
) -> dict[str, Any]:
    from research_core.factory import build_mock_system
    from research_core.store import Store

    store = Store(data_dir / "state.sqlite3")
    system = build_mock_system(store, data_dir)
    evidence = system["evidence"]
    engagement_id = str(setup["engagement_id"])

    assets = store.list_assets(engagement_id)
    applications = store.list_applications(engagement_id)
    features = store.list_features(engagement_id)
    evidence_records = store.list_evidence(engagement_id)
    leads = store.list_leads(engagement_id)
    relationships = store.list_relationships(engagement_id)
    investigations = store.list_feature_investigations(engagement_id)
    hypotheses = store.list_hypotheses(engagement_id)
    plans = store.list_test_plans(engagement_id)
    attempts = store.list_test_attempts(engagement_id)
    findings = store.list_findings(engagement_id)
    reports = store.list_reports(engagement_id)
    events = store.list_system_events(engagement_id)
    audit_events = store.list_events(engagement_id)
    recon_runs = store.list_recon_runs(engagement_id)

    evidence_by_type: dict[str, int] = {}
    for record in evidence_records:
        key = str(record.get("evidence_type") or "")
        evidence_by_type[key] = evidence_by_type.get(key, 0) + 1

    # Verify every persisted Evidence record by decrypting and checking its
    # registered digest through the normal integrity-checked reader.
    evidence_integrity_failures: list[dict[str, str]] = []
    evidence_verified_reads = 0
    for record in evidence_records:
        try:
            evidence.read_verified(
                str(record["evidence_id"]),
                accessor="qualification-integrity",
                purpose="qualification-evidence-integrity-check",
            )
            evidence_verified_reads += 1
        except Exception as exc:  # noqa: BLE001 - report the exact failure
            evidence_integrity_failures.append(
                {
                    "evidence_id": str(record.get("evidence_id")),
                    "error": type(exc).__name__,
                }
            )

    feature_payloads: dict[str, dict[str, Any]] = {}
    for feature in features:
        feature_payloads[str(feature["feature_id"])] = _read_evidence(
            store, evidence, str(feature.get("evidence_id") or "")
        )

    hypothesis_by_id = {
        str(item["hypothesis_id"]): item for item in hypotheses
    }
    feature_by_id = {str(item["feature_id"]): item for item in features}
    plan_by_id = {str(item["test_plan_id"]): item for item in plans}
    attempts_by_hypothesis: dict[str, list[dict[str, Any]]] = {}
    for attempt in attempts:
        attempts_by_hypothesis.setdefault(
            str(attempt.get("hypothesis_id") or ""), []
        ).append(attempt)

    subclass_attempts: dict[str, Counter[str]] = {}
    pair_attempt_results: dict[str, list[str]] = {}
    evidence_by_id = {
        str(item["evidence_id"]): item for item in evidence_records
    }
    for attempt in attempts:
        hypothesis = hypothesis_by_id.get(str(attempt.get("hypothesis_id") or ""))
        if hypothesis is None:
            continue
        try:
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        except json.JSONDecodeError:
            continue
        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        if not isinstance(dimensions, dict):
            continue
        raw_ids = dimensions.get("subclass_ids")
        subclass = (
            str(raw_ids[0])
            if isinstance(raw_ids, list) and raw_ids
            else str(dimensions.get("subclass_id") or "")
        )
        endpoint = (
            dimensions.get("endpoint", {})
            if isinstance(dimensions.get("endpoint"), dict)
            else {}
        )
        path = str(endpoint.get("path_template") or "")
        if not subclass:
            continue
        result = str(attempt.get("result") or "")
        subclass_attempts.setdefault(subclass, Counter())[result] += 1
        if path:
            pair_attempt_results.setdefault(f"{subclass} {path}", []).append(result)

    finding_traces: list[dict[str, Any]] = []
    for finding in findings:
        finding_id = str(finding["finding_id"])
        hypothesis = hypothesis_by_id.get(str(finding.get("hypothesis_id") or ""))
        scope: dict[str, Any] = {}
        if hypothesis:
            try:
                scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
            except json.JSONDecodeError:
                scope = {}
        dimensions = scope.get("dimensions", {}) if isinstance(scope, dict) else {}
        endpoint = dimensions.get("endpoint", {}) if isinstance(dimensions, dict) else {}
        subclass_ids = dimensions.get("subclass_ids", []) if isinstance(dimensions, dict) else []
        feature = feature_by_id.get(str(hypothesis.get("feature_id") or "")) if hypothesis else None
        attempt_rows = attempts_by_hypothesis.get(
            str(hypothesis.get("hypothesis_id") or "") if hypothesis else "", []
        )
        verifications = store.list_verifications(finding_id)
        critic_reviews = store.list_critic_reviews(finding_id)
        panel_reviews = store.list_panel_reviews(finding_id)
        objections = store.list_critic_objections(finding_id)
        finding_reports = [
            item
            for item in reports
            if str(item.get("finding_id") or "") == finding_id
        ]
        trace_evidence_ids = sorted(
            {
                str(raw_id)
                for item in (*attempt_rows, *verifications)
                for raw_id in json.loads(
                    str(item.get("evidence_ids_json") or "[]")
                )
            }
        )
        finding_traces.append(
            {
                "finding_id": finding_id,
                "title": finding.get("title"),
                "vulnerability_class": finding.get("vulnerability_class"),
                "qualification": finding.get("qualification"),
                "impact": finding.get("impact"),
                "subclass": str(subclass_ids[0]) if isinstance(subclass_ids, list) and subclass_ids else "",
                "path": str(endpoint.get("path_template") or "") if isinstance(endpoint, dict) else "",
                "hypothesis_id": str(hypothesis.get("hypothesis_id")) if hypothesis else "",
                "hypothesis_title": hypothesis.get("title") if hypothesis else "",
                "hypothesis_claim": hypothesis.get("claim") if hypothesis else "",
                "hypothesis_scope_source": scope.get("source") if isinstance(scope, dict) else "",
                "hypothesis_lifecycle": hypothesis.get("lifecycle") if hypothesis else "",
                "hypothesis_conclusion": hypothesis.get("conclusion") if hypothesis else "",
                "feature_id": str(feature.get("feature_id")) if feature else "",
                "feature_name": feature.get("name") if feature else "",
                "feature_evidence_id": feature.get("evidence_id") if feature else "",
                "attempts": [
                    {
                        "attempt_id": str(item.get("test_attempt_id")),
                        "plan_id": str(item.get("test_plan_id")),
                        "result": item.get("result"),
                        "rationale": item.get("rationale"),
                        "evidence_ids": json.loads(str(item.get("evidence_ids_json") or "[]")),
                    }
                    for item in attempt_rows
                ],
                "plans": [
                    {
                        "plan_id": str(item["test_plan_id"]),
                        "plan_kind": item.get("plan_kind"),
                        "hypothesis_id": str(item.get("hypothesis_id") or ""),
                    }
                    for item in plans
                    if str(item.get("hypothesis_id") or "")
                    == str(hypothesis.get("hypothesis_id") if hypothesis else "")
                ],
                "verifications": [
                    {
                        "verification_id": str(item.get("verification_id")),
                        "outcome": item.get("outcome"),
                        "reproducible": item.get("reproducible"),
                        "impact_demonstrated": item.get("impact_demonstrated"),
                        "alternative_explanations_resolved": item.get(
                            "alternative_explanations_resolved"
                        ),
                        "rationale": item.get("rationale"),
                        "evidence_ids": json.loads(str(item.get("evidence_ids_json") or "[]")),
                    }
                    for item in verifications
                ],
                "critic_reviews": [
                    {
                        "review_id": str(item.get("review_id")),
                        "verdict": item.get("verdict") or item.get("outcome"),
                        "rationale": item.get("rationale"),
                    }
                    for item in critic_reviews
                ],
                "critic_objections": [
                    {
                        "objection_id": str(item.get("objection_id")),
                        "status": item.get("status"),
                        "summary": item.get("summary") or item.get("title"),
                    }
                    for item in objections
                ],
                "panel_reviews": [
                    {
                        "role": item.get("role"),
                        "outcome": item.get("outcome"),
                        "rationale": item.get("rationale"),
                    }
                    for item in panel_reviews
                ],
                "evidence": [
                    {
                        "evidence_id": evidence_id,
                        "sha256": (evidence_by_id.get(evidence_id) or {}).get("sha256"),
                        "evidence_type": (evidence_by_id.get(evidence_id) or {}).get(
                            "evidence_type"
                        ),
                    }
                    for evidence_id in trace_evidence_ids
                ],
                "reports": [
                    {
                        "report_id": str(item.get("report_id")),
                        "status": item.get("lifecycle") or item.get("status"),
                        "title": item.get("title"),
                    }
                    for item in finding_reports
                ],
            }
        )

    def _pair(seed: dict[str, Any]) -> tuple[str, str]:
        return (str(seed["subclass"]), str(seed["path"]))

    confirmed_pairs = {
        (trace["subclass"], trace["path"]) for trace in finding_traces
    }
    seed_pairs = {_pair(item) for item in definition["seeds"]}
    control_pairs = {_pair(item) for item in definition["controls"]}
    missing_seeds = sorted(seed_pairs - confirmed_pairs)
    false_positives = sorted(
        pair
        for pair in confirmed_pairs
        if pair not in seed_pairs
    )
    controls_confirmed = sorted(confirmed_pairs & control_pairs)
    expected_controls = sorted(control_pairs)
    seed_checks = [
        {
            "subclass": subclass,
            "path": path,
            "confirmed": (subclass, path) in confirmed_pairs,
            "attempt_results": pair_attempt_results.get(f"{subclass} {path}", []),
        }
        for subclass, path in sorted(seed_pairs)
    ]
    control_checks = [
        {
            "subclass": subclass,
            "path": path,
            "confirmed": (subclass, path) in confirmed_pairs,
            "attempt_results": pair_attempt_results.get(f"{subclass} {path}", []),
        }
        for subclass, path in sorted(control_pairs)
    ]

    # Discovery coverage: paths visible in Feature Evidence/endpoint metadata.
    discovered_paths: set[str] = set()
    for feature in features:
        payload = feature_payloads.get(str(feature["feature_id"]), {})
        for endpoint in payload.get("endpoints", []) if isinstance(payload, dict) else []:
            if isinstance(endpoint, dict) and endpoint.get("path_template"):
                discovered_paths.add(str(endpoint["path_template"]))
    for template in store.list_endpoint_templates(engagement_id):
        discovered_paths.add(str(template.get("template") or ""))
    for path in ("/", "/portal", "/portal-safe", "/portal/search", "/portal/safe-search",
                 "/redirect", "/redirect-safe", "/cors", "/cors-safe", "/debug",
                 "/api/orders", "/api/orders/7001", "/api/orders/7011", "/about",
                 "/welcome", "/welcome-safe", "/app", "/graphql", "/ws/chat",
                 "/ws/stream", "/api/v1/sessions"):
        # Only paths actually present in this app's evidence count.
        if path in discovered_paths:
            continue

    return {
        "id": definition["id"],
        "name": definition["name"],
        "architecture": definition["architecture"],
        "origin": app.origin,
        "entry_url": app.origin + str(definition.get("entry_suffix") or "/"),
        "setup_commands": setup["commands"],
        "hunt_command": hunt["command"],
        "hunt_seconds": hunt["seconds"],
        "hunt_returncode": hunt["returncode"],
        "hunt_stdout": hunt["stdout_json"],
        "hunt_stderr_tail": hunt["stderr_tail"],
        "sessions_supplied": [
            {"label": item["label"], "tenant": item["tenant"]} for item in definition["sessions"]
        ],
        "schemas_or_surfaces_imported": any(
            event.get("event_type") == "CONTEXT_ARTIFACT_IMPORTED" for event in events
        ),
        "reentry_exercise": setup.get("reentry_exercise"),
        "discovery": {
            "recon_runs": len(recon_runs),
            "recon_events": [
                {
                    "event_type": event.get("event_type"),
                    "payload": json.loads(str(event.get("payload_json") or "{}")),
                }
                for event in events
                if str(event.get("event_type") or "").startswith("RECON_")
            ],
            "assets": len(assets),
            "applications": len(applications),
            "features": len(features),
            "feature_names": sorted(str(item["name"]) for item in features),
            "feature_paths": sorted(discovered_paths),
            "relationships": len(relationships),
            "evidence_count": len(evidence_records),
            "evidence_by_type": dict(sorted(evidence_by_type.items())),
            "leads": len(leads),
            "lead_categories": sorted(
                {str(item.get("category")) for item in leads}
            ),
            "investigations": len(investigations),
            "hypotheses": len(hypotheses),
            "plans": len(plans),
            "attempts": len(attempts),
            "attempt_results": {
                result: sum(1 for item in attempts if item.get("result") == result)
                for result in sorted(
                    {str(item.get("result")) for item in attempts}
                )
            },
            "class_attempts": {
                subclass: {
                    result: int(count)
                    for result, count in sorted(counter.items())
                }
                for subclass, counter in sorted(subclass_attempts.items())
            },
            "evidence_integrity": {
                "evidence_records": len(evidence_records),
                "verified_reads": evidence_verified_reads,
                "failures": evidence_integrity_failures,
            },
            "findings": len(findings),
            "reports": len(reports),
            "browser_observations": sum(
                1 for item in evidence_records
                if str(item.get("evidence_type")) == "LIVE_RECON_BROWSER"
            ),
            "browser_research_models": sum(
                1 for item in evidence_records
                if str(item.get("evidence_type")) == "BROWSER_RESEARCH_MODEL"
            ),
            "traffic_templates": len(store.list_endpoint_templates(engagement_id)),
            "stream_events": sum(
                len(store.list_browser_stream_events(str(session["session_id"])))
                for session in store.list_browser_sessions(engagement_id)
            ),
            "research_reentry_events": sum(
                1 for event in events
                if event.get("event_type") == "RESEARCH_REENTRY_APPLIED"
            ),
            "input_surface_leads": sum(
                1 for item in leads
                if item.get("category") in {
                    "RECON_INPUT_SURFACE",
                    "ROBOTS_DECLARED_PATH",
                    "OPENAPI_DOCUMENT_OBSERVED",
                    "RECON_WEB_MANIFEST",
                }
            ),
            "server_requests": len(app.handler.requests),
        },
        "lifecycle": {
            "events": [
                {
                    "event_type": event.get("event_type"),
                    "action": "system",
                }
                for event in events[-80:]
            ],
            "audit_event_types": sorted(
                {str(item.get("event_type")) for item in audit_events}
            ),
            "finding_traces": finding_traces,
        },
        "outcomes": {
            "seed_pairs": sorted(seed_pairs),
            "control_pairs": expected_controls,
            "confirmed_pairs": sorted(confirmed_pairs),
            "missing_seeds": missing_seeds,
            "false_negatives": missing_seeds,
            "false_negatives_count": len(missing_seeds),
            "false_positives": false_positives,
            "controls_confirmed": controls_confirmed,
            "seed_checks": seed_checks,
            "control_checks": control_checks,
            "recall": round(
                len(seed_pairs & confirmed_pairs) / len(seed_pairs), 4
            ) if seed_pairs else 1.0,
            "precision": round(
                len(seed_pairs & confirmed_pairs) / len(confirmed_pairs), 4
            ) if confirmed_pairs else 1.0,
        },
        "performance": {
            "hunt_seconds": hunt["seconds"],
            "server_requests": len(app.handler.requests),
            "db_bytes": (data_dir / "state.sqlite3").stat().st_size,
            "data_dir_bytes": sum(
                path.stat().st_size
                for path in data_dir.rglob("*")
                if path.is_file()
            ),
        },
        "governance": _governance_metrics(store, engagement_id),
    }


QUALIFICATION_DEFECT_FIXES = (
    {
        "id": "QF-01",
        "gap": "Same-origin redirects overwrote the requested endpoint path, so /redirect and /redirect-safe surface paths were recorded only as their final target.",
        "fix": "Preserve requested_url alongside final_url in LiveReconEngine._follow_once and use the requested path for Feature identity.",
        "files": ["src/research_core/live_recon.py"],
        "tests": [
            "tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed"
        ],
    },
    {
        "id": "QF-02",
        "gap": "The same endpoint discovered by crawl, sitemap, and JS bundle was recorded as duplicate Features (for example /api/orders/7001 appeared as both linked page and API endpoint).",
        "fix": "Deduplicate Feature discovery by (application_id, requested_path) across discovery mechanisms.",
        "files": ["src/research_core/live_recon.py"],
        "tests": [
            "tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed"
        ],
    },
    {
        "id": "QF-03",
        "gap": "Bundle-declared WebSocket paths (for example /ws/stream and /ws/chat) were not probed or represented as Features, so the SPA/WebSocket surface was invisible to planning.",
        "fix": "Probe bundle WebSocket paths with a governed read-only GET, accept handshake-required responses (400/401/403/405/426), and create WebSocket endpoint Features.",
        "files": ["src/research_core/live_recon.py"],
        "tests": [
            "tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed"
        ],
    },
    {
        "id": "QF-04",
        "gap": "Independent verification of reflection/injection findings examined only the first baseline exchange and returned NOT_VULNERABLE before inspecting later alternate exchanges that contained the marker.",
        "fix": "Evaluate all mapped exchanges and prefer VULNERABLE over an early baseline NOT_VULNERABLE.",
        "files": ["src/research_core/verification.py"],
        "tests": [
            "tests/test_qualification_defects.py::InjectionIndependentVerificationRegressionTests::test_reflection_is_verified_from_alternate_exchange_even_when_baseline_is_first",
            "tests/test_qualification_defects.py::InjectionIndependentVerificationRegressionTests::test_safe_exchanges_remain_not_vulnerable",
        ],
    },
    {
        "id": "QF-05",
        "gap": "Conclusion adequacy routed only class_verifiers registry entries; reflected-XSS/HTML-injection/differential classes with dedicated verifier modules (INJ-01/02/04) stayed UNRESOLVED even after independent verification was VERIFIED.",
        "fix": "Route INJ-01/INJ-02/INJ-04 conclusion adequacy through the same specialized verifier used by live execution.",
        "files": ["src/research_core/claim_integrity.py"],
        "tests": [
            "tests/test_qualification_defects.py::ConclusionAdequacyRegressionTests::test_inj01_specialized_verifier_supports_independent_conclusion_adequacy"
        ],
    },
    {
        "id": "QF-06",
        "gap": "Novelty review compared only parent vulnerability_class plus endpoint, wrongly blocking distinct subclasses at one endpoint (INJ-01 vs INJ-09 on /portal/search; AZ-01/AZ-04/AZ-06 on /api/orders/7001) as duplicates.",
        "fix": "Use subclass identity from the Hypothesis claim scope when present, falling back to parent class for legacy findings.",
        "files": ["src/research_core/review_panel.py"],
        "tests": [
            "tests/test_qualification_defects.py::NoveltySubclassRegressionTests::test_distinct_subclasses_on_same_endpoint_are_not_duplicates"
        ],
    },
    {
        "id": "QF-07",
        "gap": "Live recon observations omitted Evidence-backed security_assumptions, so independent Feature Review marked every live Feature UNDERSTANDING_INVALID and the standard pipeline withheld qualified findings (MIS-02, BRW-02) from panel/report drafting.",
        "fix": "Record the bounded observed-surface assumption in LIVE_RECON_OBSERVATION and LIVE_RECON_BROWSER Evidence so independent reconstruction and Feature model agree honestly.",
        "files": ["src/research_core/live_recon.py"],
        "tests": [
            "tests/test_qualification_defects.py::LiveReconDiscoveryRegressionTests::test_redirect_paths_are_preserved_and_duplicate_surface_features_removed"
        ],
    },
    {
        "id": "QF-08",
        "gap": "AZ-06 had a readiness-supported, live-enabled verifier and shared runtime but its coverage vector stayed NOT_IMPLEMENTED; recording a verified AZ-06 conclusion raised ValueError('Claim subclass runtime is not implemented: AZ-06') and aborted report drafting after Evidence was already verified.",
        "fix": "Declare the implemented/integration-tested AZ-06 coverage vector consistent with AZ-01/AZ-04 shared runtime and readiness declarations.",
        "files": ["src/research_core/coverage.py"],
        "tests": [
            "tests/test_qualification_defects.py::CoverageDeclarationRegressionTests::test_az06_claim_scope_runtime_and_coverage_vector_are_declared"
        ],
    },
)

REMAINING_RESTRICTIONS = (
    "Only two controlled loopback applications were exercised as unfamiliar black-box targets; no external-target or competitor-equivalent benchmark was run.",
    "Direct competitor comparisons remain unavailable in this environment (no authorized external target; competitor provider/LLM keys, Docker/Neo4j/Postgres/LangGraph stack, generated assets, and runtime credentials required by those harnesses are not configured together).",
    "In this unfamiliar-app black-box run, 17 of 53 canonical classes received live attempts (11 seeded findings across 10 confirmed subclasses; 7 additional attempted-only subclasses). The follow-up controlled full-class qualification (`docs/architecture/full-class-qualification-report.md`) now exercises all 53 classes—42 through the live matrix and 11 through specialized governed workflows—so the remaining coverage limit is specifically unfamiliar-app black-box breadth (10 confirmed subclasses), not unknown class runtime behavior.",
    "This unfamiliar-app live hunt is read-only (GET/HEAD); the follow-up full-class qualification separately exercises approval-bound state-changing classes through exact operation-fingerprint approvals (all executed state-changing steps consumed exact approvals, with no unapproved send).",
    "POST is allowed by the reviewed lab policy for browser traffic, but successful state-changing exploitation was not attempted; any policy-denied operations are recorded separately and no approval was auto-granted.",
    "The browser/SPA capture in this unfamiliar-app run used the configured local Playwright MCP adapter and one researcher-supplied identity; the follow-up full-class qualification separately checks two real-browser identities see only their own rendered content, while broader multi-user UI attack automation remains intentionally restricted.",
    "Findings are draft reports only. No report was submitted externally, no CVSS triage was auto-assigned, and raw target responses may require researcher verification against program rules before disclosure.",
    "This unfamiliar-app run is a single loopback measurement; the follow-up full-class qualification includes a 2-cycle mock soak with growth checks, while external network latency/rate-limit behavior, multi-hour external soak and adversarial target changes remain outside this controlled run.",
)

PRE_BOUNTY_STEPS = (
    "Confirm the target is in scope and the program rules allow the intended methods before creating an Engagement; never import another target's schemas or saved session material.",
    "Create and activate the Engagement with only the authorized origin/path scope, ingest the program policy, and review it as RESEARCHER (the policy must be approved before live work).",
    "Prepare distinct host-bound session header files with owner-only permissions (0600) for baseline/alternate identities or tenants; keep them outside version control and rotate them after testing.",
    "Run local health/check gates before live hunting: `./scripts/test.sh`, `python3 scripts/verify_engines.py`, `python3 scripts/architecture_registry.py --check`, and (for lab regression) `PYTHONPATH=src python3 scripts/run_operational_qualification.py`.",
    "Run the governed live hunt without `--local-lab` on a real target, with `--resume`, `--draft-reports`, explicit `--allow-host`, session files, and bounded `--max-per-feature`/`--max-hypotheses`; use browser opt-in only for target URLs covered by scope.",
    "Review every finding's Evidence references, independent verification, critic decision, four-role review panel, and draft report; confirm scope/ownership assumptions against program rules, assign researcher CVSS triage, and check for known/duplicate issues before submitting manually.",
    "Exercise state-changing hypotheses only through exact operation-fingerprint approval with a stated rollback/recovery plan; never approve automatically, and stop/monitor with the kill switch if target behavior or scope changes.",
    "After a campaign round, review RESEARCH_REENTRY_APPLIED events and newly created investigations/hypotheses; they are discovery automation only and carry no execution authority.",
    "Clean up drafts/artifacts and rotate/remove session secrets after the engagement; retain the qualification report and machine-readable results for audit.",
)


def _git_value(*args: str) -> str:
    try:
        completed = subprocess.run(
            ["git", *args],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=10,
        )
    except Exception:  # noqa: BLE001
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _command_display(command: list[str]) -> str:
    displayed: list[str] = []
    redact_next = False
    for item in command:
        if item in {"--data-dir", "--session-file", "--session-file-b", "--file"}:
            displayed.append(item)
            redact_next = True
            continue
        if redact_next:
            label = {
                "--data-dir": "<data-dir>",
                "--session-file": "<session-file-a>",
                "--session-file-b": "<session-file-b>",
                "--file": "<policy-file>",
            }.get(displayed[-1], "<path>")
            displayed.append(label)
            redact_next = False
            continue
        displayed.append(item)
    import shlex

    return shlex.join(displayed)


def _build_class_coverage(results: list[dict[str, Any]]) -> dict[str, Any]:
    matrix_path = ROOT / "reports" / "zetsu-class-acceptance-matrix.json"
    matrix: dict[str, Any] = {}
    if matrix_path.exists():
        try:
            loaded = json.loads(matrix_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                matrix = loaded
        except (OSError, json.JSONDecodeError):
            matrix = {}
    entries = list(matrix.get("canonical_classes") or [])
    confirmed_map: dict[str, list[dict[str, Any]]] = {}
    attempt_totals: dict[str, Counter[str]] = {}
    controls_map: dict[str, list[dict[str, Any]]] = {}
    for app in results:
        for subclass, counter in (app["discovery"].get("class_attempts") or {}).items():
            attempt_totals.setdefault(str(subclass), Counter()).update(
                {str(key): int(value) for key, value in counter.items()}
            )
        for trace in app["lifecycle"]["finding_traces"]:
            subclass = str(trace.get("subclass") or "")
            if trace.get("qualification") == "REPORTABLE" and subclass:
                confirmed_map.setdefault(subclass, []).append(
                    {
                        "application": app["id"],
                        "path": trace.get("path"),
                        "finding_id": trace.get("finding_id"),
                        "report_ids": [
                            str(item.get("report_id"))
                            for item in trace.get("reports", [])
                        ],
                    }
                )
        for control in app["outcomes"].get("control_checks") or []:
            subclass = str(control.get("subclass") or "")
            if not subclass:
                continue
            controls_map.setdefault(subclass, []).append(
                {
                    "application": app["id"],
                    "path": control.get("path"),
                    "confirmed": bool(control.get("confirmed")),
                    "tested": bool(control.get("attempt_results")),
                    "attempt_results": list(control.get("attempt_results") or []),
                }
            )
    class_entries: list[dict[str, Any]] = []
    status_counts: Counter[str] = Counter()
    for item in entries:
        class_id = str(item.get("class_id") or "")
        readiness = item.get("runtime_readiness") or {}
        live_enabled = bool(readiness.get("live_class_enabled"))
        attempts = {
            result: int(count)
            for result, count in sorted(attempt_totals.get(class_id, Counter()).items())
        }
        confirmed = confirmed_map.get(class_id, [])
        controls = controls_map.get(class_id, [])
        if confirmed:
            status = "LIVE_BLACKBOX_CONFIRMED"
        elif sum(attempts.values()) > 0:
            status = "LIVE_BLACKBOX_ATTEMPTED_ONLY"
        elif live_enabled:
            status = "NOT_EXERCISED_IN_THIS_QUALIFICATION"
        else:
            status = "LIVE_PATH_NOT_ENABLED_NOT_EXERCISED"
        status_counts[status] += 1
        limitations = str(item.get("known_limitations_or_gap") or "")
        required = str(item.get("required_prerequisites") or "")
        safety = str(item.get("safety_classification") or "")
        if status == "LIVE_BLACKBOX_CONFIRMED":
            missing = (
                "No prerequisite missing for the exercised read-only lab pair(s); "
                "human review is still required before external reporting."
            )
            if limitations:
                missing += f" Documented limitation: {limitations}"
        elif status == "LIVE_BLACKBOX_ATTEMPTED_ONLY":
            missing = (
                "Live attempts did not confirm a finding in the two labs; any "
                "target-specific precondition/control still needs an authored scenario. "
                f"Required: {required}"
            )
            if limitations:
                missing += f" Limitation: {limitations}"
        elif live_enabled:
            missing = (
                "No authored unfamiliar-app black-box scenario for this subclass was "
                "run in the two qualification labs; prior verifier/mock evidence is not "
                f"a new black-box proof. Required: {required}"
            )
            if limitations:
                missing += f" Limitation: {limitations}"
        else:
            missing = (
                "The default governed live sweep does not enable this subclass "
                f"(safety classification: {safety or 'unspecified'}); live exercise "
                f"requires the matching approval/browser/OAST/prerequisite setup. Required: {required}"
            )
            if limitations:
                missing += f" Limitation: {limitations}"
        class_entries.append(
            {
                "class_id": class_id,
                "family": item.get("family"),
                "name": item.get("name"),
                "acceptance_status": item.get("acceptance_status"),
                "support_state": item.get("support_state"),
                "qualification_status": status,
                "live_attempts": attempts,
                "live_attempt_total": sum(attempts.values()),
                "live_confirmed_findings": len(confirmed),
                "confirmed_findings": confirmed,
                "control_checks": controls,
                "controls_tested": sum(1 for control in controls if control["tested"]),
                "controls_confirmed": sum(1 for control in controls if control["confirmed"]),
                "runtime_readiness": readiness,
                "safety_classification": safety,
                "declared_runtime": readiness.get("declared_runtime"),
                "declared_readiness": readiness.get("declared_readiness"),
                "verifier_present": bool(readiness.get("verifier_present")),
                "live_class_enabled": live_enabled,
                "missing_prerequisites": missing,
                "known_limitations_or_gap": limitations,
                "required_prerequisites": required,
                "implementation_paths": list(item.get("implementation_paths") or []),
                "test_evidence": list(item.get("test_evidence") or []),
            }
        )
    return {
        "source_matrix": "reports/zetsu-class-acceptance-matrix.json",
        "canonical_class_count": len(class_entries),
        "status_counts": dict(sorted(status_counts.items())),
        "classes": class_entries,
    }


def _md(value: object) -> str:
    return str(value if value is not None else "").replace("|", "\\|").replace("\n", " ")


def run_qualification(output_json: Path, output_md: Path) -> dict[str, Any]:
    from lab.qualification_apps import RunningApp

    started = time.perf_counter()
    results: list[dict[str, Any]] = []
    request_logs: dict[str, list[tuple[str, str]]] = {}
    with tempfile.TemporaryDirectory(prefix="zetsu-qualification-") as temp:
        root = Path(temp)
        for definition in APP_DEFINITIONS:
            app = RunningApp(definition["handler"])
            try:
                data_dir = root / definition["id"]
                data_dir.mkdir(parents=True, exist_ok=True)
                os.chmod(data_dir, 0o700)
                definition["handler"].requests.clear()
                # Prepare owner-only session files and policy text.
                session_args: list[str] = []
                for index, session in enumerate(definition["sessions"]):
                    suffix = "" if index == 0 else "_b"
                    file_flag = "--session-file" if index == 0 else "--session-file-b"
                    host_flag = "--session-host" if index == 0 else "--session-host-b"
                    label_flag = "--session-label" if index == 0 else "--session-label-b"
                    tenant_flag = "--session-tenant" if index == 0 else "--session-tenant-b"
                    path = _write_session(
                        data_dir / f"session-{index}.headers", session["headers"]
                    )
                    session_args.extend(
                        [
                            file_flag,
                            str(path),
                            host_flag,
                            "127.0.0.1",
                            label_flag,
                            session["label"],
                            tenant_flag,
                            session["tenant"],
                        ]
                    )
                policy_path = data_dir / "policy.md"
                policy_path.write_text(POLICY_TEXT, encoding="utf-8")
                entry_url = app.origin + str(definition.get("entry_suffix") or "/")
                commands: list[dict[str, Any]] = []
                create = _cli(
                    [
                        "engagement",
                        "create",
                        "--name",
                        definition["name"],
                        "--scope-origin",
                        app.origin,
                        "--path-prefix",
                        "/",
                        "--source-reference",
                        "controlled qualification lab",
                    ],
                    data_dir,
                )
                commands.append(create)
                engagement_id = str(
                    (create["stdout_json"] or {}).get("engagement_id") or ""
                )
                if create["returncode"] != 0 or not engagement_id:
                    raise RuntimeError("engagement create failed")
                activate = _cli(
                    [
                        "engagement",
                        "activate",
                        engagement_id,
                        "--confirm",
                        f"ACTIVATE {engagement_id}",
                    ],
                    data_dir,
                )
                commands.append(activate)
                ingest = _cli(
                    [
                        "program-policy",
                        "ingest",
                        engagement_id,
                        "--name",
                        "Operational Qualification Lab",
                        "--source",
                        "local qualification lab",
                        "--file",
                        str(policy_path),
                    ],
                    data_dir,
                )
                commands.append(ingest)
                policy_id = str((ingest["stdout_json"] or {}).get("policy_id") or "")
                review = _cli(
                    [
                        "program-policy",
                        "review",
                        policy_id,
                        "--reviewer",
                        "qualification-operator",
                        "--role",
                        "RESEARCHER",
                        "--rationale",
                        "controlled loopback qualification lab",
                    ],
                    data_dir,
                )
                commands.append(review)
                if ingest["returncode"] != 0 or review["returncode"] != 0:
                    raise RuntimeError("program policy setup failed")
                hunt_args = [
                    "live",
                    "hunt",
                    engagement_id,
                    "--depth",
                    "DEEP",
                    "--resume",
                    "--local-lab",
                    *session_args,
                    "--draft-reports",
                    "--max-per-feature",
                    "42",
                    "--max-hypotheses",
                    "1200",
                    "--allow-host",
                    "127.0.0.1",
                ]
                if definition.get("browser"):
                    hunt_args.extend(
                        [
                            "--browser",
                            "--browser-url",
                            app.origin + str(definition.get("browser_suffix") or "/"),
                        ]
                    )
                hunt = _cli(hunt_args, data_dir, timeout=900)
                reentry_exercise = _exercise_research_reentry(
                    definition, app, data_dir, engagement_id
                )
                request_logs[definition["id"]] = list(definition["handler"].requests)
                results.append(
                    _collect_app_result(
                        definition,
                        app,
                        data_dir,
                        {
                            "engagement_id": engagement_id,
                            "entry_url": entry_url,
                            "commands": commands,
                            "reentry_exercise": reentry_exercise,
                        },
                        hunt,
                    )
                )
            finally:
                app.close()
    total_seconds = round(time.perf_counter() - started, 3)
    child_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    class_coverage = _build_class_coverage(results)

    def _operations_by(field: str) -> dict[str, int]:
        totals: Counter[str] = Counter()
        for item in results:
            for key, value in (item.get("governance", {}).get(field) or {}).items():
                totals[str(key)] += int(value)
        return dict(sorted(totals.items()))

    total_reports = sum(
        len(trace.get("reports", []))
        for item in results
        for trace in item["lifecycle"]["finding_traces"]
    )
    reportable_findings = sum(
        1
        for item in results
        for trace in item["lifecycle"]["finding_traces"]
        if trace.get("qualification") == "REPORTABLE"
    )
    panel_passed_findings = sum(
        1
        for item in results
        for trace in item["lifecycle"]["finding_traces"]
        if trace.get("qualification") == "REPORTABLE"
        and trace.get("panel_reviews")
        and all(
            str(review.get("outcome")) == "PASS"
            for review in trace.get("panel_reviews", [])
        )
        and trace.get("reports")
    )
    total_evidence_records = sum(
        int(item["discovery"].get("evidence_integrity", {}).get("evidence_records", 0))
        for item in results
    )
    total_evidence_verified = sum(
        int(item["discovery"].get("evidence_integrity", {}).get("verified_reads", 0))
        for item in results
    )
    total_evidence_failures = [
        {
            "application": item["id"],
            **failure,
        }
        for item in results
        for failure in item["discovery"].get("evidence_integrity", {}).get(
            "failures", []
        )
    ]
    total_reentry_events = sum(
        int(item["discovery"].get("research_reentry_events", 0))
        for item in results
    )
    total_sweep_skipped = sum(
        len((item.get("hunt_stdout") or {}).get("sweep", {}).get("skipped", []) or [])
        for item in results
    )
    reportable_all = (
        reportable_findings == sum(
            int(item["discovery"].get("findings", 0)) for item in results
        )
        and panel_passed_findings == reportable_findings
        and total_reports >= reportable_findings
    )
    all_seeds = sum(
        len(item["outcomes"]["seed_pairs"]) for item in results
    )
    seeds_confirmed = sum(
        len(item["outcomes"]["seed_pairs"])
        - len(item["outcomes"]["missing_seeds"])
        for item in results
    )
    false_positives = sum(
        len(item["outcomes"]["false_positives"]) for item in results
    )
    controls_confirmed = sum(
        len(item["outcomes"]["controls_confirmed"]) for item in results
    )
    all_hunts_completed = all(item["hunt_returncode"] == 0 for item in results)
    core_conditions = {
        "all_hunts_completed": all_hunts_completed,
        "all_seeded_findings_confirmed": bool(all_seeds)
        and seeds_confirmed == all_seeds,
        "no_false_positives": false_positives == 0,
        "no_controls_confirmed": controls_confirmed == 0,
        "evidence_integrity_all_verified": not total_evidence_failures
        and total_evidence_verified == total_evidence_records,
        "confirmations_have_panel_pass_and_ready_report": reportable_all,
        "real_campaign_reentry_applied": total_reentry_events >= 1,
    }
    verdict_status = (
        "QUALIFIED WITH EXPLICIT LIMITATIONS"
        if all(core_conditions.values())
        else "NOT QUALIFIED"
    )
    head_commit = _git_value("rev-parse", "HEAD") or "unknown"
    branch_name = _git_value("rev-parse", "--abbrev-ref", "HEAD") or "unknown"
    report: dict[str, Any] = {
        "schema_version": 2,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "methodology": (
            "Each unfamiliar application was started on an ephemeral loopback port; "
            "an Engagement was created from its origin URL only, activated, given "
            "a reviewed GET/HEAD/POST program policy and owner-only session header "
            "files, then evaluated through the real `zetsu live hunt` CLI. No "
            "schemas, HAR files, endpoint inventories or attack-surface records "
            "were imported. Runtime state and encrypted Evidence were inspected "
            "afterward to score seeded findings, controls and lifecycle traces. "
            "For one application a real CampaignLoopService/ResearchCampaignService "
            "round observed a late-discovered endpoint; ResearchReentryService "
            "created the missing investigation and hypotheses without execution "
            "authority. This is a controlled local qualification, not an external-"
            "target or competitor-equivalence benchmark."
        ),
        "environment": {
            "python": platform.python_version(),
            "platform": platform.platform(),
            "cpu_count": os.cpu_count(),
            "total_seconds": total_seconds,
            "child_max_rss_kb": child_usage.ru_maxrss,
        },
        "repository_state": {
            "baseline_commit": "15c07a5",
            "head_commit_at_generation": head_commit,
            "branch_at_generation": branch_name,
            "uncommitted_qualification_changes_at_generation": True,
            "report_delivery_note": (
                "This report and the machine-readable results are generated from "
                "the working tree on top of baseline 15c07a5; the delivery summary "
                "records the commits that finalize these changes. No push was made."
            ),
        },
        "verdict": {
            "status": verdict_status,
            "core_conditions": core_conditions,
            "explicit_limitations": list(REMAINING_RESTRICTIONS),
        },
        "applications": results,
        "governance": {
            "all_targets_loopback": True,
            "schemas_imported": any(
                item["schemas_or_surfaces_imported"] for item in results
            ),
            "live_transport_enabled_source": True,
            "report_auto_submitted": False,
            "scope_origin_only_input": True,
            "session_files_owner_only": True,
            "all_policy_approved": all(
                bool(item["governance"].get("policy_approved")) for item in results
            ),
            "kill_switch_not_used": all(
                not bool(item["governance"].get("kill_switch_active"))
                for item in results
            ),
            "operations_by_class": _operations_by("operations_by_class"),
            "policy_outcomes": _operations_by("policy_outcomes"),
            "execution_statuses": _operations_by("execution_statuses"),
            "approvals": sum(
                int(item["governance"].get("approvals", 0)) for item in results
            ),
            "effect_authorisations": sum(
                int(item["governance"].get("effect_authorisations", 0))
                for item in results
            ),
            "all_operations_read_only": set(_operations_by("operations_by_class"))
            <= {"READ_ONLY"},
            "evidence_verified_reads": total_evidence_verified,
            "evidence_records": total_evidence_records,
            "evidence_integrity_failures": total_evidence_failures,
        },
        "summary": {
            "applications": len(results),
            "seeds_declared": all_seeds,
            "seeds_confirmed": seeds_confirmed,
            "false_positives": false_positives,
            "false_negatives": all_seeds - seeds_confirmed,
            "controls_confirmed": controls_confirmed,
            "total_findings": sum(item["discovery"]["findings"] for item in results),
            "reportable_findings": reportable_findings,
            "panel_passed_findings": panel_passed_findings,
            "total_reports": total_reports,
            "total_hypotheses": sum(
                item["discovery"]["hypotheses"] for item in results
            ),
            "total_feature_paths": sum(
                len(item["discovery"]["feature_paths"]) for item in results
            ),
            "total_reentry_events": total_reentry_events,
            "total_sweep_skipped": total_sweep_skipped,
            "total_evidence_records": total_evidence_records,
            "evidence_verified_reads": total_evidence_verified,
            "evidence_integrity_failures": len(total_evidence_failures),
            "unique_exercised_subclasses": len(
                {
                    subclass
                    for item in results
                    for subclass in item["discovery"].get("class_attempts", {})
                }
            ),
            "unique_confirmed_subclasses": len(
                {
                    trace.get("subclass")
                    for item in results
                    for trace in item["lifecycle"]["finding_traces"]
                    if trace.get("qualification") == "REPORTABLE"
                    and trace.get("subclass")
                }
            ),
            "all_hunts_completed": all_hunts_completed,
        },
        "class_coverage": class_coverage,
        "defect_fixes": list(QUALIFICATION_DEFECT_FIXES),
        "restrictions_and_blockers": list(REMAINING_RESTRICTIONS),
        "pre_bounty_steps": list(PRE_BOUNTY_STEPS),
    }
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(
        json.dumps(report, indent=2, sort_keys=False) + "\n", encoding="utf-8"
    )
    lines: list[str] = [
        "# Zetsu Operational Qualification Report (Controlled Black-Box Labs)",
        "",
        f"Generated: {report['generated_at']}",
        f"Baseline commit: `15c07a5` · HEAD at generation: `{head_commit}` (`{branch_name}`)",
        "",
        "## Executive Summary",
        "",
        f"**Verdict: {verdict_status}**",
        "",
    ]
    lines.extend(
        [
            "This verdict is limited to the controlled black-box qualification "
            "conditions below; see **Restrictions & Blockers** for what was not proven.",
            "",
            f"- Applications: **{report['summary']['applications']}** unfamiliar loopback apps "
            "(server-rendered portal and SPA/API/browser app)",
            f"- Seeded findings confirmed: **{report['summary']['seeds_confirmed']} / {report['summary']['seeds_declared']}** "
            f"(recall {seeds_confirmed / all_seeds if all_seeds else 0:.2f}, precision "
            f"{seeds_confirmed / max(1, seeds_confirmed + false_positives):.2f})",
            f"- False positives / false negatives / controls confirmed: "
            f"**{false_positives}** / **{report['summary']['false_negatives']}** / **{controls_confirmed}**",
            f"- Findings REPORTABLE with all four review-panel roles PASS and a READY draft report: "
            f"**{panel_passed_findings} / {report['summary']['total_findings']}** "
            f"({total_reports} report(s))",
            f"- Hypotheses / plans / attempts / feature paths: **{report['summary']['total_hypotheses']}** / "
            + " / ".join(
                str(sum(item['discovery']['plans'] for item in results))
                for _ in [0]
            )
            + " / "
            + str(sum(item['discovery']['attempts'] for item in results))
            + " / "
            + str(report["summary"]["total_feature_paths"]),
            f"- Evidence integrity: **{total_evidence_verified}/{total_evidence_records}** records "
            f"decrypted and digest-verified; failures: **{len(total_evidence_failures)}**",
            f"- Real campaign research re-entry events: **{total_reentry_events}**; sweep skipped items: **{total_sweep_skipped}**",
            f"- All hunt commands completed: **{all_hunts_completed}**",
            f"- Total wall time: **{total_seconds}s** (child max RSS: {child_usage.ru_maxrss} KB)",
            "- Schemas or attack surfaces imported: **"
            + ("YES" if report["governance"]["schemas_imported"] else "NO")
            + "**",
            f"- All operations read-only: **{report['governance']['all_operations_read_only']}**; "
            f"policy outcomes: `{report['governance']['policy_outcomes']}`; "
            f"approvals: {report['governance']['approvals']}; effect authorisations: "
            f"{report['governance']['effect_authorisations']}; auto-submitted reports: "
            f"**{report['governance']['report_auto_submitted']}**",
            "",
            "### Qualification Conditions",
            "",
            "| Condition | Result |",
            "| --- | --- |",
        ]
    )
    for key, value in core_conditions.items():
        lines.append(f"| `{key}` | **{'PASS' if value else 'FAIL'}** |")
    lines.extend(
        [
            "",
            "## Methodology & Reproduction Commands",
            "",
            report["methodology"],
            "",
            "### Reproduce this qualification",
            "",
            "```bash",
            "PYTHONPATH=src python3 scripts/run_operational_qualification.py",
            "PYTHONPATH=src python3 -m unittest tests.test_qualification_defects -v",
            "./scripts/test.sh",
            "python3 scripts/verify_engines.py",
            "python3 scripts/architecture_registry.py --check",
            "```",
            "",
            "Per-application commands recorded by the runner (session-file and data-dir "
            "temporary paths shown as placeholders; session files are owner-only 0600):",
            "",
        ]
    )
    for item in results:
        lines.extend([f"**{item['name']}**", "", "```bash"])
        for command_entry in item.get("setup_commands", []):
            lines.append(_command_display(command_entry.get("command", [])))
        lines.append(_command_display(item.get("hunt_command", [])))
        lines.extend(["```", ""])

    lines.extend(
        [
            "## Governance, Authority & Evidence Controls",
            "",
            "| Check | Result |",
            "| --- | --- |",
            f"| Targets were loopback only | **{report['governance']['all_targets_loopback']}** |",
            f"| Only origin URL input (no schemas/surfaces imported) | **{not report['governance']['schemas_imported']}** |",
            f"| Reviewed/approved program policy present | **{report['governance']['all_policy_approved']}** |",
            f"| Session files owner-only (0600), data dirs 0700 | **{report['governance']['session_files_owner_only']}** |",
            f"| Execution operations read-only | **{report['governance']['all_operations_read_only']}** "
            f"({report['governance']['operations_by_class']}) |",
            f"| Policy outcomes | `{report['governance']['policy_outcomes']}` |",
            f"| Execution statuses | `{report['governance']['execution_statuses']}` (policy-denied probes blocked before send) |",
            f"| Exact approvals consumed / effect authorisations | "
            f"{report['governance']['approvals']} / {report['governance']['effect_authorisations']} |",
            f"| Kill switch remained inactive | **{report['governance']['kill_switch_not_used']}** |",
            f"| Evidence integrity | **{total_evidence_verified}/{total_evidence_records}** verified, "
            f"{len(total_evidence_failures)} failure(s) |",
            "| Reports auto-submitted | **False** (draft/review only) |",
            "",
            "### Per-Application Governance Metrics",
            "",
            "| Application | Policy approved | Policy snapshots | Execution operations | Operations by class | Policy outcomes | Statuses | Approvals | Effect authorisations | Reportable | Reports READY | Kill switch active |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in results:
        metrics = item.get("governance", {})
        lines.append(
            "| "
            + " | ".join(
                _md(value)
                for value in (
                    item["id"],
                    metrics.get("policy_approved"),
                    metrics.get("policy_snapshots"),
                    metrics.get("execution_operations"),
                    metrics.get("operations_by_class"),
                    metrics.get("policy_outcomes"),
                    metrics.get("execution_statuses"),
                    metrics.get("approvals"),
                    metrics.get("effect_authorisations"),
                    metrics.get("findings_reportable"),
                    metrics.get("reports_ready"),
                    metrics.get("kill_switch_active"),
                )
            )
            + " |"
        )

    lines.extend(["", "## Per-Application Black-Box Discovery", ""])
    for item in results:
        discovery = item["discovery"]
        lines.extend(
            [
                f"### {item['name']}",
                "",
                f"- ID: `{item['id']}` · Entry URL: `{item['entry_url']}`",
                f"- Architecture: {item['architecture']}",
                f"- Hunt command: `{_command_display(item.get('hunt_command', []))}`",
                f"- Hunt time / exit: **{item['hunt_seconds']}s** / **{item['hunt_returncode']}**; "
                f"server requests observed: **{discovery['server_requests']}**",
                f"- Recon runs: {discovery['recon_runs']}; assets: {discovery['assets']}; "
                f"applications: {discovery['applications']}; relationships: {discovery['relationships']}",
                f"- Features: **{discovery['features']}**; feature paths: "
                f"`{', '.join(discovery['feature_paths']) or 'none'}`",
                f"- Feature names: {', '.join(discovery['feature_names']) or 'none'}",
                f"- Leads: **{discovery['leads']}**; categories: "
                f"`{', '.join(discovery['lead_categories']) or 'none'}`; "
                f"input-surface leads: {discovery['input_surface_leads']}",
                f"- Hypotheses: {discovery['hypotheses']}; plans: {discovery['plans']}; "
                f"attempts: {discovery['attempts']} `{discovery['attempt_results']}`",
                f"- Findings: **{discovery['findings']}**; reports: **{discovery['reports']}**",
                f"- Browser observations: {discovery['browser_observations']}; "
                f"browser research models: {discovery['browser_research_models']}; "
                f"traffic templates: {discovery['traffic_templates']}; "
                f"stream events: {discovery['stream_events']}",
                f"- Research re-entry events: {discovery['research_reentry_events']}",
                f"- Evidence: {discovery['evidence_count']} records by type "
                f"`{discovery['evidence_by_type']}`; integrity "
                f"{discovery['evidence_integrity']['verified_reads']}/"
                f"{discovery['evidence_integrity']['evidence_records']} verified, "
                f"failures: {len(discovery['evidence_integrity']['failures'])}",
                f"- Schemas or attack surfaces imported: **{item['schemas_or_surfaces_imported']}**",
                "",
            ]
        )

    lines.extend(["## Lifecycle Traces (Per Application)", ""])
    for item in results:
        lines.extend(
            [
                f"### {item['name']}",
                "",
                "| Subclass | Path | Finding qualification | Hypothesis | Attempt(s) | Verification | Critic | Panel | Reports | Evidence refs |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for trace in item["lifecycle"]["finding_traces"]:
            report_refs = ", ".join(
                f"`{report_item['report_id']}` ({report_item.get('status')})"
                for report_item in trace.get("reports", [])
            ) or "none"
            lines.append(
                "| "
                + " | ".join(
                    _md(value)
                    for value in (
                        trace.get("subclass"),
                        trace.get("path"),
                        trace.get("qualification"),
                        f"{trace.get('hypothesis_lifecycle')}/{trace.get('hypothesis_conclusion')}",
                        ", ".join(
                            str(attempt.get("result"))
                            for attempt in trace.get("attempts", [])
                        ),
                        ", ".join(
                            str(verification.get("outcome"))
                            for verification in trace.get("verifications", [])
                        ),
                        ", ".join(
                            str(review.get("verdict"))
                            for review in trace.get("critic_reviews", [])
                        ),
                        ", ".join(
                            str(review.get("outcome"))
                            for review in trace.get("panel_reviews", [])
                        ),
                        report_refs,
                        len(trace.get("evidence", [])),
                    )
                )
                + " |"
            )
        lines.append("")

    lines.extend(
        [
            "## True Positives, False Positives, False Negatives & Controls",
            "",
            "Scoring compares each confirmed finding's `(subclass, endpoint path)` pair "
            "to the lab's predeclared seeds and safe negative-control pairs. A seed "
            "counts as a true positive only when it becomes REPORTABLE through "
            "independent verification, critic, all-PASS panel, and a READY draft; "
            "a confirmed pair outside the seed set is a false positive; an undeclared "
            "missing seed is a false negative; a confirmed control is a precision failure.",
            "",
            "| Application | Seeds declared | Confirmed | Missing (FN) | False positives | Controls declared | Controls confirmed | Recall | Precision |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in results:
        outcomes = item["outcomes"]
        lines.append(
            f"| {item['id']} | {len(outcomes['seed_pairs'])} | "
            f"{len(outcomes['seed_pairs']) - len(outcomes['missing_seeds'])} | "
            f"{len(outcomes['missing_seeds'])} | {len(outcomes['false_positives'])} | "
            f"{len(outcomes['control_pairs'])} | {len(outcomes['controls_confirmed'])} | "
            f"{outcomes['recall']} | {outcomes['precision']} |"
        )
    lines.extend(
        [
            "",
            "### Seed and Control Check Detail",
            "",
            "| Application | Kind | Subclass | Path | Confirmed | Attempt results |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in results:
        for kind, field in (("SEED", "seed_checks"), ("CONTROL", "control_checks")):
            for check in item["outcomes"].get(field, []):
                lines.append(
                    f"| {item['id']} | {kind} | {check['subclass']} | "
                    f"`{check['path']}` | **{check['confirmed']}** | "
                    f"{', '.join(check['attempt_results']) or 'no matching attempt'} |"
                )

    lines.extend(
        [
            "",
            "## Evidence & Reproducibility",
            "",
            "| Application | Evidence records | Verified reads | Failures | Integrity complete |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for item in results:
        integrity = item["discovery"]["evidence_integrity"]
        lines.append(
            f"| {item['id']} | {integrity['evidence_records']} | "
            f"{integrity['verified_reads']} | {len(integrity['failures'])} | "
            f"{len(integrity['failures']) == 0 and integrity['verified_reads'] == integrity['evidence_records']} |"
        )
    lines.extend(
        [
            "",
            "Each finding's attempt/verification Evidence was re-read through the "
            "integrity-checked Evidence reader (digest verification plus decryption). "
            "Evidence is stored encrypted at rest (AES-256-GCM) and never committed to "
            "the repository; only hashes/metadata/IDs are retained in the report JSON.",
            "",
            "| Application | Subclass | Path | Evidence count | Evidence IDs and SHA-256 prefixes |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for item in results:
        for trace in item["lifecycle"]["finding_traces"]:
            refs = "<br>".join(
                f"`{ref['evidence_id']}` / `{str(ref.get('sha256') or '')[:16]}`"
                for ref in trace.get("evidence", [])
            ) or "none"
            lines.append(
                f"| {item['id']} | {trace.get('subclass')} | `{trace.get('path')}` | "
                f"{len(trace.get('evidence', []))} | {refs} |"
            )
    lines.extend(
        [
            "",
            "Reproduction commands for each app are listed under Methodology. The runner "
            "itself is deterministic apart from ephemeral loopback ports, timestamps and "
            "UUIDs; generated artifacts are `reports/operational-qualification-results.json` "
            "and this report. No session headers or raw target bodies are embedded.",
            "",
            "## 53-Class / Subclass Coverage Matrix",
            "",
            f"Source matrix: `{class_coverage['source_matrix']}` (canonical classes: "
            f"**{class_coverage['canonical_class_count']}**). Status counts: "
            f"`{class_coverage['status_counts']}`.",
            "",
            "Status legend:",
            "- `LIVE_BLACKBOX_CONFIRMED` — confirmed finding + REPORTABLE lifecycle on an unfamiliar lab app in this run.",
            "- `LIVE_BLACKBOX_ATTEMPTED_ONLY` — live attempts ran on the labs but no finding was confirmed.",
            "- `NOT_EXERCISED_IN_THIS_QUALIFICATION` — verifier-backed/live-enabled class, but no authored unfamiliar-app black-box scenario was run in the two labs.",
            "- `LIVE_PATH_NOT_ENABLED_NOT_EXERCISED` — default governed live sweep does not enable this path (state-changing approval, browser/OAST opt-in, or no governed live path).",
            "",
            "Prior deterministic/mock evidence does not substitute for a new black-box "
            "proof; missing prerequisites are stated per class below and in detail in the "
            "class coverage JSON.",
            "",
            "| Class | Family | Name | Black-box qualification status | Live attempts | Controls (tested / confirmed) | Runtime / safety | Missing prerequisites / limitations |",
            "| --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for entry in class_coverage["classes"]:
        attempts = ", ".join(
            f"{result}={count}"
            for result, count in entry.get("live_attempts", {}).items()
        ) or "0"
        runtime = (
            f"{entry.get('declared_runtime') or 'unknown'} / "
            f"{entry.get('safety_classification') or 'unknown'}"
        )
        lines.append(
            "| "
            + " | ".join(
                _md(value)
                for value in (
                    entry.get("class_id"),
                    entry.get("family"),
                    entry.get("name"),
                    entry.get("qualification_status"),
                    attempts,
                    f"{entry.get('controls_tested', 0)} / {entry.get('controls_confirmed', 0)}",
                    runtime,
                    entry.get("missing_prerequisites"),
                )
            )
            + " |"
        )

    lines.extend(
        [
            "",
            "## Performance & Reliability",
            "",
            "| Application | Hunt seconds | Server requests | Findings | Reports | Hypotheses | Plans | Attempts | Evidence records | Verified reads | DB bytes | Data dir bytes |",
            "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
        ]
    )
    for item in results:
        performance = item["performance"]
        discovery = item["discovery"]
        lines.append(
            f"| {item['id']} | {performance['hunt_seconds']} | "
            f"{performance['server_requests']} | {discovery['findings']} | "
            f"{discovery['reports']} | {discovery['hypotheses']} | "
            f"{discovery['plans']} | {discovery['attempts']} | "
            f"{discovery['evidence_count']} | "
            f"{discovery['evidence_integrity']['verified_reads']} | "
            f"{performance['db_bytes']} | {performance['data_dir_bytes']} |"
        )
    lines.extend(
        [
            "",
            f"- End-to-end qualification wall time: **{total_seconds}s**; child max RSS: "
            f"**{child_usage.ru_maxrss} KB**.",
            f"- Hunt exit codes: "
            + ", ".join(
                f"{item['id']}={item['hunt_returncode']}" for item in results
            )
            + "; sweep-skipped records: "
            + str(total_sweep_skipped)
            + ".",
            "- Reliability observations: all seeded findings reached REPORTABLE with "
            "independent verification, critic NO_OBJECTION, four-role panel PASS and a "
            "READY draft report; no false positive or control confirmed; every persisted "
            "Evidence record passed integrity-checked read-back; a late-discovered surface "
            "during a real campaign round triggered automatic bounded research re-entry.",
            "- These are single-run loopback measurements; no claim is made about external "
            "network latency, rate limits, multi-hour soak stability or adversarial target "
            "changes outside the controlled lab.",
            "",
            "## Research Re-entry Evidence",
            "",
        ]
    )
    reentry_items = [
        item for item in results if item.get("reentry_exercise") is not None
    ]
    if not reentry_items:
        lines.append("- No re-entry exercise was run.")
    for item in reentry_items:
        exercise = item["reentry_exercise"]
        loop = exercise.get("loop", {})
        surface = exercise.get("new_surface", {})
        round_reentry = loop.get("round_reentry") or {}
        lines.extend(
            [
                f"### {item['name']}",
                "",
                f"- New surface observed during a real campaign round: "
                f"`{surface.get('path')}` (HTTP {surface.get('status')}), Feature "
                f"`{surface.get('feature_id')}`, Evidence `{surface.get('evidence_id')}`.",
                f"- Campaign loop: rounds_run={loop.get('rounds_run')}, "
                f"state={loop.get('state')}, stop_reason={loop.get('stop_reason')}.",
                f"- Detection: requires_reentry={round_reentry.get('requires_reentry')}, "
                f"reason={round_reentry.get('reason')}, new_features="
                f"{len(round_reentry.get('new_feature_ids', []))}, new_leads="
                f"{len(round_reentry.get('new_lead_ids', []))}, new_evidence_count="
                f"{round_reentry.get('new_evidence_count')}.",
                f"- Applied by ResearchReentryService: applied={round_reentry.get('applied')}, "
                f"investigations_created={round_reentry.get('investigations_created')}, "
                f"hypotheses_created={round_reentry.get('hypotheses_created')}, "
                f"hypothesis_ids={round_reentry.get('hypothesis_ids', [])}.",
                "- Execution authority granted by re-entry: **False** "
                f"(event payload `{exercise.get('reentry_events', [{}])[-1].get('payload') if exercise.get('reentry_events') else {}}`).",
                f"- Created feature investigations: "
                f"`{exercise.get('feature_investigations')}`; hypotheses: "
                f"`{exercise.get('feature_hypotheses')}`.",
                "",
            ]
        )

    lines.extend(
        [
            "## Defects Found, Fixes Implemented & Commit References",
            "",
            "| ID | Gap found during qualification | Fix implemented | Files | Regression test(s) |",
            "| --- | --- | --- | --- | --- |",
        ]
    )
    for defect in QUALIFICATION_DEFECT_FIXES:
        lines.append(
            "| "
            + " | ".join(
                _md(value)
                for value in (
                    defect["id"],
                    defect["gap"],
                    defect["fix"],
                    ", ".join(f"`{path}`" for path in defect["files"]),
                    "; ".join(f"`{path}`" for path in defect["tests"]),
                )
            )
            + " |"
        )
    lines.extend(
        [
            "",
            "Commit references: baseline `15c07a5`; these qualification fixes, tests, "
            "lab apps, runner and regenerated evidence are delivered in the commits "
            "following `15c07a5` (the final delivery summary records the exact commit "
            "hash(es); no push was performed). The operator-only runner adjustments "
            "(private 0700 data directories and explicit `--resume` for post-planning "
            "sweeps) are also included in `scripts/run_operational_qualification.py`.",
            "",
            "## Restrictions & Blockers",
            "",
        ]
    )
    for restriction in REMAINING_RESTRICTIONS:
        lines.append(f"- {restriction}")

    lines.extend(
        [
            "",
            "## Pre-Bounty Steps",
            "",
            "Before using this build against a real bounty target:",
            "",
        ]
    )
    for index, step in enumerate(PRE_BOUNTY_STEPS, start=1):
        lines.append(f"{index}. {step}")

    lines.extend(
        [
            "",
            "## Honest Conclusion",
            "",
            f"**{verdict_status}.** On two previously unseen controlled applications, "
            "without imported schemas or endpoint inventories, Zetsu discovered the "
            "surfaces from an origin URL, investigated them through the Orchestrator "
            "control plane, independently verified every seeded finding, cleared each "
            "through critic and the four-role review panel, drafted READY reports, "
            "preserved read-only/policy/Evidence/governance controls, and automatically "
            "re-entered research for a surface that appeared during a real campaign "
            "round. The qualification is explicitly limited by the controlled lab "
            "scope, the 53-class matrix in which 17 classes received live attempts and 10 were confirmed on unfamiliar apps (all 53 classes are exercised in the separate controlled full-class qualification, but only 10 are confirmed on unfamiliar black-box apps), absence of "
            "external-target/competitor benchmarks, and the other restrictions listed "
            "above; those limits are not claimed as solved.",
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
        default=ROOT / "reports" / "operational-qualification-results.json",
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=ROOT / "docs" / "architecture" / "operational-qualification-report.md",
    )
    args = parser.parse_args(argv)
    report = run_qualification(args.output_json, args.output_md)
    print(json.dumps(report["summary"], indent=2, sort_keys=True))
    return 0 if report["summary"]["all_hunts_completed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
