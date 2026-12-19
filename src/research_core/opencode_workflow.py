"""Backend service bridge for the native OpenCode Primary Agent.

This module composes existing Zetsu services and persisted state into typed
JSON-safe views for additional OpenCode plugin tools. It does not implement a
second execution path: all execution, policy, approval, Evidence, verification,
critic, review-panel and reporting behavior stays in the established services.
"""
from __future__ import annotations

import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

DASHBOARD_STATE_FILE = "opencode-dashboard-state.json"
DASHBOARD_LOG_FILE = "opencode-dashboard.log"
CONSOLE_LINK_FILE = "console-link.txt"
_DASHBOARD_PROCESSES: dict[int, subprocess.Popen[bytes]] = {}


class WorkflowError(ValueError):
    """A safe, user-visible refusal or invalid request from a workflow action."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _require(payload: dict[str, Any], key: str) -> str:
    value = str(payload.get(key) or "").strip()
    if not value:
        raise WorkflowError(f"{key} is required")
    return value


def _json_load_list(value: object) -> list[Any]:
    if isinstance(value, list):
        return value
    try:
        parsed = json.loads(str(value or "[]"))
    except (TypeError, ValueError):
        return []
    return parsed if isinstance(parsed, list) else []


def _json_load_dict(value: object) -> dict[str, Any]:
    if isinstance(value, dict):
        return value
    try:
        parsed = json.loads(str(value or "{}"))
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _safe_record(record: dict[str, Any]) -> dict[str, Any]:
    blocked = {
        "credential",
        "credential_hash",
        "password",
        "password_hash",
        "secret",
        "cookie",
        "authorization",
        "headers",
        "raw_values",
    }
    result: dict[str, Any] = {}
    for key, value in record.items():
        lowered = str(key).lower()
        if lowered in blocked or any(token in lowered for token in ("cookie_value", "raw_header")):
            continue
        if isinstance(value, (dict, list)):
            result[str(key)] = value
        else:
            result[str(key)] = value
    return result


def _require_engagement(store: Store, engagement_id: str) -> Any:
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise WorkflowError("Engagement does not exist")
    return engagement


def _policy_summary(policy: dict[str, Any]) -> dict[str, Any]:
    entries = [
        item for item in (policy.get("entries") or []) if isinstance(item, dict)
    ]
    by_kind: dict[str, list[dict[str, Any]]] = {}
    for item in entries:
        kind = str(item.get("kind") or "UNKNOWN")
        by_kind.setdefault(kind, []).append(
            {
                "value": str(item.get("value") or ""),
                "path": str(item.get("path") or ""),
                "source_line": item.get("source_line"),
                "source_text": str(item.get("source_text") or ""),
                "confident": bool(item.get("confident", True)),
                "note": str(item.get("note") or ""),
            }
        )
    return {
        "policy_id": policy.get("policy_id"),
        "engagement_id": policy.get("engagement_id"),
        "program_name": policy.get("program_name"),
        "source_reference": policy.get("source_reference"),
        "state": policy.get("state"),
        "document_sha256": policy.get("document_sha256"),
        "created_at": policy.get("created_at"),
        "reviewed_at": policy.get("reviewed_at"),
        "reviewer": policy.get("reviewer"),
        "review_rationale": policy.get("review_rationale"),
        "resolutions": policy.get("resolutions") or [],
        "contradictions": list(policy.get("contradictions") or []),
        "ambiguities": list(policy.get("ambiguities") or []),
        "entries_by_kind": by_kind,
        "entry_count": len(entries),
        "in_scope_assets": by_kind.get("IN_SCOPE_ASSET", []),
        "excluded_assets": by_kind.get("EXCLUDED_ASSET", []),
        "required_headers": by_kind.get("REQUIRED_HEADER", []),
        "rate_limits": by_kind.get("RATE_LIMIT", []),
        "method_limits": by_kind.get("METHOD_LIMIT", []),
        "prohibitions": by_kind.get("PROHIBITION", []),
        "ambiguous_entries": by_kind.get("AMBIGUOUS", []),
        "review_required": bool(
            policy.get("ambiguities") or policy.get("contradictions") or policy.get("state") != "REVIEWED"
        ),
    }


def _policy_ingest(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    program_name = _require(payload, "program_name")
    source_reference = _require(payload, "source_reference")
    text = str(payload.get("text") or "")
    file_value = str(payload.get("file") or "").strip()
    if file_value and not text:
        path = Path(file_value).expanduser()
        if path.is_symlink() or not path.is_file():
            raise WorkflowError("policy file does not exist or is not a regular file")
        if path.stat().st_size > 2 * 1024 * 1024:
            raise WorkflowError("policy file exceeds 2 MiB")
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            raise WorkflowError(f"policy file could not be read: {type(exc).__name__}") from exc
    if not text.strip():
        raise WorkflowError("policy text or file is required")
    ingestor = ProgramPolicyIngestor(store)
    policy = ingestor.ingest(
        engagement_id=engagement_id,
        program_name=program_name,
        source_reference=source_reference,
        text=text,
    )
    return {
        "status": "DRAFT_CREATED",
        "policy_id": policy["policy_id"],
        "state": policy["state"],
        "summary": _policy_summary(policy),
        "source_text_returned": False,
    }


def _policy_list(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = str(payload.get("engagement_id") or "").strip()
    query = (
        "SELECT policy_id, engagement_id, program_name, source_reference, "
        "document_sha256, state, reviewer, reviewed_at, created_at "
        "FROM program_policies"
    )
    params: tuple[object, ...] = ()
    if engagement_id:
        query += " WHERE engagement_id = ?"
        params = (engagement_id,)
    query += " ORDER BY created_at, policy_id"
    with store._connect() as connection:
        rows = [dict(row) for row in connection.execute(query, params).fetchall()]
    return {"engagement_id": engagement_id or None, "count": len(rows), "policies": rows}


def _policy_analyze(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    ingestor = ProgramPolicyIngestor(store)
    policy_id = str(payload.get("policy_id") or "").strip()
    engagement_id = str(payload.get("engagement_id") or "").strip()
    if not policy_id and not engagement_id:
        raise WorkflowError("policy_id or engagement_id is required")
    policy = (
        ingestor.get(policy_id)
        if policy_id
        else ingestor.active_policy(engagement_id)
    )
    if policy is None:
        raise WorkflowError("Program policy does not exist or no reviewed policy is active")
    return {
        "summary": _policy_summary(policy),
        "effective_active_policy": bool(
            policy.get("state") == "REVIEWED" and not policy_id
        ),
    }


def _engagement_config(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = _require(payload, "engagement_id")
    engagement = _require_engagement(store, engagement_id)
    rules = store.get_scope_rules(engagement_id)
    active_rules = store.get_active_scope_rules(engagement_id)
    policy = ProgramPolicyIngestor(store).active_policy(engagement_id)
    assets = store.list_assets(engagement_id)
    applications = store.list_applications(engagement_id)
    sessions = store.list_account_sessions(engagement_id)
    bindings = store.list_runtime_bindings(engagement_id)
    issues: list[str] = []
    if not rules:
        issues.append("Engagement has no explicit scope rules")
    if not active_rules:
        issues.append("Engagement has no active scope snapshot")
    if policy is None:
        issues.append("No reviewed program policy is active for this Engagement")
    if not engagement.policy_approved:
        issues.append("Engagement policy is not marked approved")
    if engagement.state.value != "ACTIVE":
        issues.append(f"Engagement state is {engagement.state.value}, not ACTIVE")
    return {
        "engagement_id": engagement.engagement_id,
        "name": engagement.name,
        "state": engagement.state.value,
        "policy_version": engagement.policy_version,
        "policy_approved": engagement.policy_approved,
        "scope_rules": [
            {
                "rule_id": rule.rule_id,
                "scheme": rule.scheme,
                "host": rule.host,
                "port": rule.port,
                "path_prefix": rule.path_prefix,
                "source_reference": rule.source_reference,
            }
            for rule in rules
        ],
        "active_scope_rules": [
            {
                "rule_id": rule.rule_id,
                "scheme": rule.scheme,
                "host": rule.host,
                "port": rule.port,
                "path_prefix": rule.path_prefix,
            }
            for rule in active_rules
        ],
        "active_policy": _policy_summary(policy) if policy else None,
        "policy_snapshots": store.list_policy_snapshots(engagement_id),
        "assets": assets,
        "applications": applications,
        "account_sessions": [_safe_record(item) for item in sessions],
        "bindings": bindings,
        "valid_for_live_execution": not issues,
        "issues": issues,
    }


def _engagement_validate_scope(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    config = _engagement_config(store, payload)
    ingestor = ProgramPolicyIngestor(store)
    checks = []
    for rule in store.get_scope_rules(str(config["engagement_id"])):
        host = rule.host
        permitted, reason = ingestor.permits(
            str(config["engagement_id"]),
            host=host,
            method="GET",
            path=rule.path_prefix or "/",
        )
        checks.append(
            {
                "host": host,
                "path": rule.path_prefix or "/",
                "method": "GET",
                "policy_permitted": permitted,
                "reason": reason,
            }
        )
    issues = list(config["issues"])
    if not checks:
        issues.append("No scope rules could be validated")
    if any(not item["policy_permitted"] for item in checks):
        issues.append("One or more scope origins are not permitted by the active program policy")
    return {
        "engagement_id": config["engagement_id"],
        "state": config["state"],
        "policy_approved": config["policy_approved"],
        "scope_rules": config["scope_rules"],
        "checks": checks,
        "valid": not issues,
        "issues": issues,
    }


def _header_names_only(path: Path) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise WorkflowError("session header file does not exist or is not a regular file")
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        raise WorkflowError("session header file must be owner-only (chmod 600)")
    names: list[str] = []
    forbidden = {"host", "content-length", "transfer-encoding", "connection"}
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        name, separator, _value = line.partition(":")
        name = name.strip()
        if not separator or not name:
            raise WorkflowError(f"session header line {number} is not 'Name: value'")
        if name.lower() in forbidden:
            raise WorkflowError(f"session header line {number} sets a forbidden framing header")
        names.append(name)
    if not names:
        raise WorkflowError("session header file contains no headers")
    return {
        "path": str(path),
        "permissions": f"0{mode:o}",
        "header_names": names,
        "header_count": len(names),
        "raw_values_returned": False,
    }


def _session_profile_inspect(payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.session_profile import parse_session_profile

    path = Path(_require(payload, "profile_file")).expanduser()
    if path.is_symlink() or not path.is_file():
        raise WorkflowError("session profile does not exist or is not a regular file")
    if path.stat().st_size > 64 * 1024:
        raise WorkflowError("session profile exceeds 64 KiB")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise WorkflowError("session profile is not valid JSON") from exc
    specs = parse_session_profile(document)
    sessions = []
    base = path.resolve().parent
    for spec in specs:
        headers_path = Path(str(spec["headers_file"])).expanduser()
        if not headers_path.is_absolute():
            headers_path = base / headers_path
        info = _header_names_only(headers_path)
        sessions.append(
            {
                "account_context": spec["account_context"],
                "label": spec["label"],
                "role": spec["role"],
                "tenant": spec["tenant"],
                "hosts": list(spec["hosts"]),
                "headers_file": str(headers_path),
                "header_names": info["header_names"],
                "header_count": info["header_count"],
                "raw_values_returned": False,
            }
        )
    return {
        "profile_file": str(path),
        "session_count": len(sessions),
        "sessions": sessions,
        "raw_values_returned": False,
        "note": "Profile and owner-only header files validated; header values are never returned.",
    }


def _session_import(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.domain import parse_target_url
    from research_core.session_import import import_cookies_to_header_file, normalise_cookie_host

    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    origin = _require(payload, "origin")
    target = parse_target_url(origin)
    rules = store.get_active_scope_rules(engagement_id)
    if not rules:
        raise WorkflowError("Engagement has no active scope rules")
    if not any(rule.matches(target) for rule in rules):
        raise WorkflowError("origin is outside the Engagement's active scope")
    host = normalise_cookie_host(target.host)
    if not host:
        raise WorkflowError("origin hostname is not a supported bare host")
    summary = import_cookies_to_header_file(
        Path(_require(payload, "export_path")),
        output_path=Path(_require(payload, "output_path")),
        host=host,
        label=str(payload.get("label") or ""),
    )
    return summary


def _session_list(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    sessions = store.list_account_sessions(engagement_id)
    browser_sessions = [
        {
            "session_id": item.get("session_id"),
            "label": item.get("label"),
            "created_at": item.get("created_at"),
            "state": item.get("state") or item.get("status"),
        }
        for item in store.list_browser_sessions(engagement_id)
    ]
    return {
        "engagement_id": engagement_id,
        "account_sessions": sessions,
        "browser_sessions": browser_sessions,
        "runtime_bindings": store.list_runtime_bindings(engagement_id),
        "raw_values_returned": False,
    }


def _session_register(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    label = _require(payload, "label")
    role = str(payload.get("role") or "USER").strip()
    tenant = str(payload.get("tenant") or "researcher-supplied").strip()
    if len(label) > 80 or len(role) > 40 or len(tenant) > 64:
        raise WorkflowError("session identity label, role or tenant is too long")
    existing = next(
        (
            item
            for item in store.list_account_sessions(engagement_id)
            if str(item.get("label")) == label
        ),
        None,
    )
    if existing is not None:
        return {
            "created": False,
            "duplicate": True,
            "account_session": existing,
            "raw_values_returned": False,
        }
    session = store.create_account_session(
        engagement_id,
        label=label,
        role=role,
        tenant=tenant,
        auth_state=str(payload.get("auth_state") or "RESEARCHER_SUPPLIED"),
    )
    return {
        "created": True,
        "duplicate": False,
        "account_session": session,
        "raw_values_returned": False,
        "note": "Identity metadata registered only; credentials stay in owner-only header files outside the store.",
    }


def _research_state(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    kind = str(payload.get("kind") or "overview").strip().lower()
    limit = int(payload.get("limit") or 200)
    limit = max(1, min(limit, 1000))
    if kind in {"overview", "counts"}:
        return {
            "engagement_id": engagement_id,
            "counts": {
                "assets": len(store.list_assets(engagement_id)),
                "applications": len(store.list_applications(engagement_id)),
                "features": len(store.list_features(engagement_id)),
                "investigations": len(store.list_feature_investigations(engagement_id)),
                "hypotheses": len(store.list_hypotheses(engagement_id)),
                "leads": len(store.list_leads(engagement_id)),
                "test_plans": len(store.list_test_plans(engagement_id)),
                "test_attempts": len(store.list_test_attempts(engagement_id)),
                "findings": len(store.list_findings(engagement_id)),
                "evidence": len(store.list_evidence(engagement_id)),
                "reports": len(store.list_reports(engagement_id)),
                "pending_approvals": len(
                    [x for x in store.list_approvals(engagement_id) if x.get("state") == "PENDING"]
                ),
                "recon_runs": len(store.list_recon_runs(engagement_id)),
                "endpoint_templates": len(store.list_endpoint_templates(engagement_id)),
            },
        }
    if kind == "agents":
        from collections import Counter

        from research_core.agent_ecosystem import AgentEcosystem
        from research_core.agent_models import AgentModelAssigner
        from research_core.specialists import SpecialistOrchestrationService

        ecosystem = AgentEcosystem(store, assigner=AgentModelAssigner(store))
        specialists = SpecialistOrchestrationService(store)
        assignments = specialists.list_assignments(engagement_id)
        products = specialists.list_work_products(engagement_id)
        active_assignments = Counter(
            str(item["specialist_id"])
            for item in assignments
            if str(item.get("state")) == "ACTIVE"
        )
        product_states = Counter(
            (str(item["specialist_id"]), str(item.get("state")))
            for item in products
        )
        definitions = []
        for definition in specialists.definitions():
            specialist_id = str(definition["specialist_id"])
            definitions.append(
                {
                    **definition,
                    "active_assignment_count": active_assignments.get(
                        specialist_id, 0
                    ),
                    "produced_count": product_states.get(
                        (specialist_id, "PRODUCED"), 0
                    ),
                    "consumed_count": product_states.get(
                        (specialist_id, "CONSUMED"), 0
                    ),
                }
            )
        product_summaries = []
        for item in products[-limit:]:
            payload = item.get("payload") if isinstance(item.get("payload"), dict) else {}
            product_summaries.append(
                {
                    "product_id": item.get("product_id"),
                    "assignment_id": item.get("assignment_id"),
                    "feature_id": item.get("feature_id"),
                    "specialist_id": item.get("specialist_id"),
                    "product_type": item.get("product_type"),
                    "state": item.get("state"),
                    "follow_up_action_id": item.get("follow_up_action_id"),
                    "evidence_reference": payload.get("evidence_reference"),
                    "insufficient_context": bool(
                        payload.get("insufficient_context", False)
                    ),
                    "observed_endpoints": [
                        {
                            "path": endpoint.get("path"),
                            "methods": endpoint.get("methods", []),
                            "function_class": endpoint.get("function_class"),
                        }
                        for endpoint in (payload.get("observed_endpoints") or [])
                        if isinstance(endpoint, dict)
                    ],
                    "unknowns": list(payload.get("unknowns") or []),
                    "hypothesis_proposals": list(
                        payload.get("hypothesis_proposals") or []
                    ),
                    "execution_authorized": bool(
                        payload.get("execution_authorized", False)
                    ),
                }
            )
        methodology_findings = [
            {
                "finding_id": item.get("finding_id"),
                "investigation_id": item.get("investigation_id"),
                "hypothesis_id": item.get("hypothesis_id"),
                "feature_id": item.get("feature_id"),
                "vulnerability_class": item.get("vulnerability_class"),
                "methodology": item.get("methodology"),
                "potential_test_path": item.get("potential_test_path"),
                "source_quality": item.get("source_quality"),
                "external_access": bool(item.get("external_access", False)),
            }
            for item in store.list_methodology_research_findings(engagement_id)[-limit:]
        ]
        blind_spot_findings = [
            {
                "finding_id": item.get("finding_id"),
                "feature_id": item.get("feature_id"),
                "opportunity": item.get("opportunity"),
                "proposed_test_direction": item.get("proposed_test_direction"),
                "source_quality": item.get("source_quality"),
                "external_access": bool(item.get("external_access", False)),
            }
            for item in store.list_blind_spot_findings(engagement_id)[-limit:]
        ]
        synthesis_reports = []
        for item in store.list_synthesis_reports(engagement_id)[-limit:]:
            report = _json_load_dict(item.get("report_json"))
            synthesis_reports.append(
                {
                    "report_id": item.get("report_id"),
                    "created_at": item.get("created_at"),
                    "advisory_only": bool(report.get("advisory_only", False)),
                    "contradictions": report.get("contradictions", []),
                    "duplicates": report.get("duplicates", []),
                    "missing_tests": report.get("missing_tests", []),
                    "potential_chains": report.get("potential_chains", []),
                }
            )
        return {
            "engagement_id": engagement_id,
            "kind": kind,
            "specialist_contracts": [
                item.to_dict() for item in ecosystem.snapshots(engagement_id)
            ],
            "delegation_edges": ecosystem.delegation_edges(engagement_id),
            "ra17_roster": definitions,
            "ra17_assignments": assignments[-limit:],
            "ra17_work_products": product_summaries,
            "methodology_findings": methodology_findings,
            "blind_spot_findings": blind_spot_findings,
            "synthesis_reports": synthesis_reports,
            "note": (
                "Read-only view of the orchestrator task/contract projection, the "
                "RA17 specialist roster assignments and work products, and advisory "
                "research/synthesis outputs. Specialists hold no execution authority."
            ),
        }
    if kind == "features":
        items = store.list_features(engagement_id)
    elif kind == "findings":
        findings = store.list_findings(engagement_id)
        from research_core.risk import finding_subclass, risk_band_for_finding

        items = []
        for item in findings:
            hypothesis = (
                store.get_hypothesis(str(item.get("hypothesis_id")))
                if item.get("hypothesis_id")
                else None
            )
            items.append(
                {
                    **item,
                    "subclass_id": finding_subclass(item, hypothesis),
                    "risk_band": risk_band_for_finding(item, hypothesis),
                }
            )
    elif kind == "leads":
        items = [
            {
                **item,
                "hypothesis_ids": [
                    link["hypothesis_id"]
                    for link in store.list_lead_hypotheses(str(item["lead_id"]))
                ],
            }
            for item in store.list_leads(engagement_id)
        ]
    elif kind == "hypotheses":
        items = [
            {
                **item,
                "evidence_ids": _json_load_list(item.get("evidence_ids_json")),
                "claim_scope": _json_load_dict(item.get("claim_scope_json")),
            }
            for item in store.list_hypotheses(engagement_id)
        ]
    elif kind == "investigations":
        items = [
            {
                **item,
                "feature_model": _json_load_dict(item.get("feature_model_json")),
            }
            for item in store.list_feature_investigations(engagement_id)
        ]
    elif kind == "plans":
        items = store.list_test_plans(engagement_id)
    elif kind == "attempts":
        items = store.list_test_attempts(engagement_id)
    elif kind == "lineage":
        items = store.list_hypothesis_lineage(engagement_id)
    elif kind == "relationships":
        entity_id = str(payload.get("entity_id") or "").strip()
        items = store.list_relationships(engagement_id)
        if entity_id:
            items = [
                item
                for item in items
                if entity_id in {str(item.get("source_id")), str(item.get("target_id"))}
            ]
    elif kind == "learning":
        items = [
            {
                **item,
                "feedback": [
                    entry
                    for entry in store.list_engagement_knowledge_feedback(engagement_id)
                    if str(entry.get("knowledge_id")) == str(item.get("knowledge_id"))
                ],
            }
            for item in store.list_knowledge_items(engagement_id)
        ]
    elif kind == "recon":
        items = {
            "assets": store.list_assets(engagement_id),
            "applications": store.list_applications(engagement_id),
            "discovery_records": store.list_discovery_records(engagement_id),
            "endpoint_templates": store.list_endpoint_templates(engagement_id),
            "recon_runs": store.list_recon_runs(engagement_id),
            "features": store.list_features(engagement_id),
        }
        return {"engagement_id": engagement_id, "kind": kind, "recon": items}
    elif kind == "search":
        query = _require(payload, "query")
        return {
            "engagement_id": engagement_id,
            "query": query,
            "results": store.search_research(engagement_id, query),
        }
    elif kind == "handoff":
        from research_core.factory import build_mock_system

        system = build_mock_system(store, Path(payload.get("_data_dir") or "."))
        return {
            "engagement_id": engagement_id,
            "researcher_handoff": system["researcher_handoff"].build(engagement_id),
        }
    elif kind == "reentry":
        events = [
            {
                "event_type": event.get("event_type"),
                "occurred_at": event.get("occurred_at"),
                "payload": _json_load_dict(event.get("payload_json")),
            }
            for event in store.list_system_events(engagement_id)
            if str(event.get("event_type")) == "RESEARCH_REENTRY_APPLIED"
        ]
        return {"engagement_id": engagement_id, "reentry_events": events[-limit:]}
    else:
        raise WorkflowError(
            "unknown research_state kind; use overview/agents/features/leads/"
            "hypotheses/investigations/plans/attempts/lineage/relationships/"
            "learning/recon/search/handoff/reentry"
        )
    items = items[-limit:]
    return {
        "engagement_id": engagement_id,
        "kind": kind,
        "count": len(items),
        "items": [_safe_record(item) if isinstance(item, dict) else item for item in items],
    }


def _research_reentry_trigger(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.factory import build_mock_system

    engagement_id = _require(payload, "engagement_id")
    engagement = _require_engagement(store, engagement_id)
    if engagement.state.value != "ACTIVE" or not engagement.policy_approved:
        raise WorkflowError("Research re-entry requires an ACTIVE engagement with an approved policy")
    if store.is_global_kill_switch_active():
        raise WorkflowError("Global kill switch is active")
    max_features = int(payload.get("max_features") or 10)
    system = build_mock_system(store, data_dir)
    service = system.get("research_reentry")
    if service is None:
        raise WorkflowError("Research re-entry service is not composed")
    # Explicit trigger treats currently uninvestigated Features as the new
    # surface; ResearchReentryService itself skips any Feature that already has
    # an investigation, so the operation remains idempotent.
    baseline = {"feature_ids": [], "lead_ids": [], "evidence_ids": []}
    # Exclude already-investigated features by treating only uninvestigated ones
    # as the new surface for this explicit trigger.
    all_features = {str(item["feature_id"]) for item in store.list_features(engagement_id)}
    investigated = {
        str(item.get("feature_id"))
        for item in store.list_feature_investigations(engagement_id)
    }
    already = investigated & all_features
    # The service only creates investigations for features not in baseline; using
    # current snapshot as baseline would detect nothing. A bounded explicit
    # trigger therefore targets uninvestigated features by filtering afterwards
    # through its normal apply() path with an empty baseline and relies on
    # start_feature_investigation idempotence.
    result = service.apply(
        engagement_id,
        baseline,
        reason=str(payload.get("reason") or "Explicit researcher research re-entry trigger"),
        max_features=max_features,
    )
    return {
        "engagement_id": engagement_id,
        "already_investigated_count": len(already),
        "result": result,
    }


def _execution_capabilities(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.capability_router import default_execution_capabilities

    browser_proposal = None
    try:
        from research_core.opencode_expanded import _browser_candidate

        browser_proposal = _browser_candidate(store)
    except Exception:
        browser_proposal = None
    browser_configured = bool(
        browser_proposal and browser_proposal.get("command")
    )
    oast_configured = bool(
        payload.get("oast_configured") is True
        or str(os.environ.get("ZETSU_OAST_BASE_URL") or "").strip()
    )
    profiles = default_execution_capabilities(
        browser_configured=browser_configured,
        oast_configured=oast_configured,
        parser_pair_configured=True,
        mock_configured=True,
    )
    return {
        "capabilities": [profile.as_dict() for profile in profiles],
        "host_browser": {
            "configured": browser_configured,
            "server": (browser_proposal or {}).get("server"),
            "command_present": bool((browser_proposal or {}).get("command")),
        },
        "oast_receiver_configured": oast_configured,
        "external_mcp_tools": "DISABLED_BY_POLICY",
        "note": "Capability profiles are advisory; each real operation still requires policy, permits and approvals.",
    }


def _execution_verifiers(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.class_readiness import ClassReadinessRegistry

    registry = ClassReadinessRegistry(store)
    subclass_ids = [str(item).strip().upper() for item in (payload.get("subclass_ids") or []) if str(item).strip()]
    hypothesis_id = str(payload.get("hypothesis_id") or "").strip()
    hypothesis = None
    if hypothesis_id:
        hypothesis = store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise WorkflowError("Hypothesis does not exist")
        scope = _json_load_dict(hypothesis.get("claim_scope_json"))
        dimensions = scope.get("dimensions") if isinstance(scope, dict) else {}
        ids = dimensions.get("subclass_ids") if isinstance(dimensions, dict) else []
        if isinstance(ids, list):
            subclass_ids.extend(str(item).strip().upper() for item in ids if str(item).strip())
    subclass_ids = sorted(set(subclass_ids))
    statuses = []
    for subclass_id in subclass_ids:
        try:
            statuses.append(registry.status(subclass_id))
        except Exception as exc:  # noqa: BLE001 - report per-class status honestly
            statuses.append({"subclass_id": subclass_id, "error": type(exc).__name__})
    return {
        "hypothesis_id": hypothesis_id or None,
        "subclass_ids": subclass_ids,
        "verifier_readiness": statuses,
        "note": "Readiness describes supported deterministic verification paths; execution still follows governed live/plan workflows.",
    }


def _operations_list(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = str(payload.get("engagement_id") or "").strip() or None
    operations = store.list_execution_operations(engagement_id)
    limit = max(1, min(int(payload.get("limit") or 100), 500))
    return {"engagement_id": engagement_id, "count": len(operations), "operations": operations[-limit:]}


def _operation_show(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    operation_id = _require(payload, "operation_id")
    operation = store.get_execution_operation(operation_id)
    if operation is None:
        raise WorkflowError("Execution operation does not exist")
    return {
        "operation": operation,
        "events": store.get_execution_events(operation_id),
        "effect_authorisations": [
            item
            for item in store.list_effect_authorisations(str(operation.get("engagement_id") or ""))
            if str(item.get("operation_id")) == operation_id
        ],
    }


def _recovery_run(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.recovery import RecoveryService

    engagement_id = str(payload.get("engagement_id") or "").strip() or None
    if engagement_id:
        _require_engagement(store, engagement_id)
    report = RecoveryService(store).recover_started_operations(engagement_id)
    return {
        "engagement_id": engagement_id,
        "scanned": report.scanned,
        "marked_recovery_required": list(report.marked),
        "replayed": False,
    }


def _approval_history(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.approval_center import ApprovalCenter
    from research_core.identity import ApprovalIdentityService
    from research_core.identity import LocalIdentityAuthority

    root = Path(payload.get("_data_dir") or ".")
    center = ApprovalCenter(
        store,
        ApprovalIdentityService(store, LocalIdentityAuthority(root / "keys")),
    )
    engagement_id = str(payload.get("engagement_id") or "").strip()
    if not engagement_id:
        raise WorkflowError("engagement_id is required")
    _require_engagement(store, engagement_id)
    history = center.history(engagement_id)
    state_filter = str(payload.get("state") or "").strip().upper()
    if state_filter:
        history = [item for item in history if str(item.get("state")) == state_filter]
    pending = [item for item in history if str(item.get("state")) == "PENDING"]
    return {
        "engagement_id": engagement_id,
        "count": len(history),
        "pending_count": len(pending),
        "approvals": history,
        "note": "Approval history includes request context and decision/consumption state; it grants no execution permission.",
    }


def _approval_detail(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.approval_center import ApprovalCenter
    from research_core.identity import ApprovalIdentityService, LocalIdentityAuthority

    approval_id = _require(payload, "approval_id")
    root = Path(payload.get("_data_dir") or ".")
    center = ApprovalCenter(
        store,
        ApprovalIdentityService(store, LocalIdentityAuthority(root / "keys")),
    )
    context = center.context(approval_id)
    expired = False
    try:
        expired = datetime.fromisoformat(str(context.get("expires_at"))).timestamp() < time.time()
    except (TypeError, ValueError):
        expired = False
    request = context.get("request") or {}
    classification = {}
    try:
        from research_core.effect_authorisation import classify_effect

        method = str(request.get("method") or "")
        resource = str(request.get("url") or request.get("resource") or "")
        if method:
            classification = classify_effect(
                method=method,
                resource=resource,
                declared_intent=str(request.get("purpose") or ""),
                rollback_plan=str(request.get("rollback_plan") or ""),
            ).to_dict()
    except Exception:
        classification = {}
    return {
        "approval": context,
        "expired": expired,
        "consumed": bool(context.get("consumed_at")),
        "risk_classification": classification,
        "note": "This is approval context only; approval and execution remain separate governed steps.",
    }


def _finding_detail(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    finding_id = _require(payload, "finding_id")
    finding = store.get_finding(finding_id)
    if finding is None:
        raise WorkflowError("Finding does not exist")
    hypothesis = (
        store.get_hypothesis(str(finding.get("hypothesis_id")))
        if finding.get("hypothesis_id")
        else None
    )
    verifications = []
    for item in store.list_verifications(finding_id):
        verifications.append(
            {
                **item,
                "evidence_ids": _json_load_list(item.get("evidence_ids_json")),
            }
        )
    critic_reviews = store.list_critic_reviews(finding_id)
    objections = store.list_critic_objections(finding_id)
    panel_reviews = store.list_panel_reviews(finding_id)
    from research_core.review_panel import ReviewPanel

    panel = ReviewPanel(store)
    try:
        current_panel = panel.current_pass(finding_id)
    except Exception:
        current_panel = {}
    from research_core.risk import finding_subclass, risk_band_for_finding

    reports = [
        {
            "report_id": item.get("report_id"),
            "title": item.get("title"),
            "lifecycle": item.get("lifecycle"),
            "profile": item.get("profile"),
        }
        for item in store.list_reports(str(finding.get("engagement_id")))
        if str(item.get("finding_id")) == finding_id
    ]
    return {
        "finding": finding,
        "hypothesis": hypothesis,
        "subclass_id": finding_subclass(finding, hypothesis),
        "risk_band": risk_band_for_finding(finding, hypothesis),
        "verifications": verifications,
        "critic_reviews": critic_reviews,
        "critic_objections": objections,
        "panel_reviews": panel_reviews,
        "panel_current_pass": current_panel,
        "triage": store.get_finding_triage(finding_id),
        "reports": reports,
    }


def _finding_critic(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.critic_evidence import derive_critic_review
    from research_core.factory import build_mock_system

    finding_id = _require(payload, "finding_id")
    finding = store.get_finding(finding_id)
    if finding is None:
        raise WorkflowError("Finding does not exist")
    evidence_ids = [str(item) for item in (payload.get("evidence_ids") or [])]
    if not evidence_ids:
        verifications = store.list_verifications(finding_id)
        if verifications:
            evidence_ids = _json_load_list(verifications[-1].get("evidence_ids_json"))
    if not evidence_ids:
        raise WorkflowError("No Evidence IDs are available for a critic review")
    system = build_mock_system(store, data_dir)
    derived = derive_critic_review(
        store, system["evidence"], finding_id, evidence_ids
    )
    if bool(payload.get("record", False)):
        review = system["critic"].review(
            finding_id,
            evidence_ids=evidence_ids,
            material_objection=bool(derived.get("material_objection")),
            objection=str(derived.get("objection") or ""),
        )
        return {
            "recorded": True,
            "derived": derived,
            "critic_review": review,
        }
    return {"recorded": False, "derived": derived}


def _finding_panel(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.review_panel import ReviewPanel

    finding_id = _require(payload, "finding_id")
    if store.get_finding(finding_id) is None:
        raise WorkflowError("Finding does not exist")
    panel = ReviewPanel(store)
    if bool(payload.get("record", False)):
        result = panel.record(finding_id)
        return {"recorded": True, "review": result, "current_pass": panel.current_pass(finding_id)}
    return {"recorded": False, "review": panel.review(finding_id), "current_pass": panel.current_pass(finding_id)}


def _report_draft(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.factory import build_mock_system

    finding_id = _require(payload, "finding_id")
    if store.get_finding(finding_id) is None:
        raise WorkflowError("Finding does not exist")
    system = build_mock_system(store, data_dir)
    reporter = system["reporting"]
    report = reporter.draft(
        finding_id,
        profile=str(payload.get("profile") or "default"),
        live=bool(payload.get("live", True)),
        target_label=str(payload.get("target_label") or ""),
        reference_research=bool(payload.get("reference_research", False)),
    )
    return {
        "report": report,
        "status": reporter.status(str(report["report_id"])),
        "draft_only": True,
        "submitted": False,
    }


def _report_status(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.factory import build_mock_system

    report_id = _require(payload, "report_id")
    if store.get_report(report_id) is None:
        raise WorkflowError("Report does not exist")
    system = build_mock_system(store, data_dir)
    return system["reporting"].status(report_id)


def _campaign_state(store: Store, engagement_id: str) -> dict[str, Any]:
    from research_core.factory import build_mock_system

    system = build_mock_system(store, Path("/nonexistent"))
    # Use services bound to the existing store without relying on filesystem.
    campaign = system.get("campaign")
    # factory build needs real data_dir only for Evidence; campaign list can be
    # obtained below directly from the store-backed campaign service when present.
    return {}


def _campaign_start_background(
    store: Store, data_dir: Path, payload: dict[str, Any], session_id: str = ""
) -> dict[str, Any]:
    from research_core.factory import build_mock_system

    engagement_id = _require(payload, "engagement_id")
    engagement = _require_engagement(store, engagement_id)
    if engagement.state.value != "ACTIVE" or not engagement.policy_approved:
        raise WorkflowError("Campaign start requires an ACTIVE engagement with an approved policy")
    if store.is_global_kill_switch_active():
        raise WorkflowError("Global kill switch is active")
    max_rounds = int(payload.get("max_rounds", 3))
    max_actions = int(payload.get("max_actions", 5))
    total_budget = int(payload.get("total_action_budget", 15))
    if not 1 <= max_rounds <= 10:
        raise WorkflowError("max_rounds must be between 1 and 10")
    if not 1 <= max_actions <= 50:
        raise WorkflowError("max_actions must be between 1 and 50")
    if total_budget <= 0 or total_budget > 500:
        raise WorkflowError("total_action_budget must be positive and <= 500")
    jobs = store.list_scheduler_jobs(engagement_id)
    active_jobs = [item for item in jobs if item.get("state") in {"READY", "LEASED"}]
    if active_jobs:
        return {
            "status": "ALREADY_SCHEDULED",
            "engagement_id": engagement_id,
            "job": active_jobs[-1],
            "scheduler_jobs": jobs[-10:],
            "note": "An active READY/LEASED campaign scheduler job already exists; no duplicate worker was started.",
        }
    system = build_mock_system(store, data_dir)
    scheduler = system["scheduler"]
    dedup_key = str(payload.get("dedup_key") or f"opencode-campaign:{engagement_id}:{int(time.time() // 5)}")
    job = scheduler.enqueue_campaign(
        engagement_id,
        max_rounds=max_rounds,
        max_actions=max_actions,
        total_action_budget=total_budget,
        dedup_key=dedup_key,
    )
    log_path = data_dir / "opencode-campaign-worker.log"
    env = dict(os.environ)
    package_parent = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = package_parent + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    owner = f"opencode-{str(session_id or 'researcher')[:48]}"
    with log_path.open("ab") as log_stream:
        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "research_core",
                    "scheduler",
                    "run-once",
                    "--owner",
                    owner,
                    "--lease-seconds",
                    "120",
                    "--data-dir",
                    str(data_dir),
                ],
                cwd=str(data_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            try:
                store.request_scheduler_job_cancellation(
                    str(job["job_id"]), requested_by="opencode", reason="worker spawn failed"
                )
            except Exception:
                pass
            raise WorkflowError(f"campaign worker could not start: {type(exc).__name__}") from exc
    time.sleep(0.5)
    refreshed = {item["job_id"]: item for item in store.list_scheduler_jobs(engagement_id)}.get(str(job["job_id"]), job)
    if refreshed.get("state") in {"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"}:
        status = refreshed.get("state")
    else:
        status = "STARTED"
    return {
        "status": status,
        "engagement_id": engagement_id,
        "job": refreshed,
        "worker_pid": process.pid,
        "log_path": str(log_path),
        "progress_poll": "Use campaign_manage status/list or scheduler status to monitor; do not duplicate while READY/LEASED.",
        "long_running_detached": True,
    }


def _campaign_pending(store: Store, payload: dict[str, Any]) -> dict[str, Any]:
    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    loop = store.latest_campaign_loop(engagement_id)
    campaigns = store.list_campaigns(engagement_id)
    decisions = (
        store.campaign_decisions(str(campaigns[-1]["campaign_id"]))
        if campaigns
        else []
    )
    pending_approvals = [
        item
        for item in store.list_approvals(engagement_id)
        if str(item.get("state")) == "PENDING"
    ]
    jobs = store.list_scheduler_jobs(engagement_id)
    tasks = store.list_agent_tasks(engagement_id)
    notifications = store.list_notifications(engagement_id)
    return {
        "engagement_id": engagement_id,
        "latest_campaign_loop": loop,
        "campaigns": campaigns[-20:],
        "latest_campaign_decisions": decisions[-50:],
        "in_flight_operations": store.list_in_flight_operations(engagement_id),
        "pending_approvals": pending_approvals,
        "scheduler_jobs": jobs[-20:],
        "active_scheduler_jobs": [
            item for item in jobs if item.get("state") in {"READY", "LEASED"}
        ],
        "agent_tasks": [
            {
                "task_id": item.get("task_id"),
                "task_type": item.get("task_type"),
                "state": item.get("state"),
                "role": item.get("role"),
            }
            for item in tasks[-30:]
        ],
        "notifications": notifications[-20:],
    }


def _campaign_recover(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    from research_core.factory import build_mock_system

    engagement_id = _require(payload, "engagement_id")
    _require_engagement(store, engagement_id)
    system = build_mock_system(store, data_dir)
    reconciled = system["campaign_loop"].reconcile_in_flight(engagement_id)
    loop = store.latest_campaign_loop(engagement_id)
    jobs = store.list_scheduler_jobs(engagement_id)
    stale_jobs = []
    for job in jobs:
        if job.get("state") == "LEASED":
            # Leave active leases to scheduler; stale recovery is exposed by status.
            stale_jobs.append(job)
    return {
        "engagement_id": engagement_id,
        "reconciled_in_flight": reconciled,
        "replayed_operations": False,
        "latest_campaign_loop": loop,
        "leased_jobs": stale_jobs,
    }


def _dashboard_state_path(data_dir: Path) -> Path:
    return Path(data_dir) / DASHBOARD_STATE_FILE


def _read_dashboard_state(data_dir: Path) -> dict[str, Any]:
    path = _dashboard_state_path(data_dir)
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_dashboard_state(data_dir: Path, value: dict[str, Any]) -> None:
    path = _dashboard_state_path(data_dir)
    temp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temp.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temp, 0o600)
    os.replace(temp, path)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _dashboard_process_matches(pid: int, data_dir: Path) -> bool:
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace")
    except OSError:
        return False
    return "research_core" in raw and "web" in raw and "serve" in raw and str(Path(data_dir)) in raw


def _dashboard_health(port: int) -> dict[str, Any]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    started = time.monotonic()
    try:
        with opener.open(f"http://127.0.0.1:{port}/health", timeout=2.0) as response:
            raw = response.read().decode("utf-8", "replace")
            data = json.loads(raw) if raw.strip() else {}
            return {
                "reachable": True,
                "healthy": int(response.status) == 200 and str(data.get("status", "")) in {"PASS", "WARN"},
                "http_status": int(response.status),
                "health": data,
                "latency_ms": round((time.monotonic() - started) * 1000, 1),
            }
    except Exception as exc:  # noqa: BLE001 - health reports failure honestly
        return {
            "reachable": False,
            "healthy": False,
            "error": type(exc).__name__,
            "latency_ms": round((time.monotonic() - started) * 1000, 1),
        }


def _read_console_link(data_dir: Path, *, since: float | None = None) -> str:
    path = Path(data_dir) / CONSOLE_LINK_FILE
    try:
        if since is not None and path.stat().st_mtime + 2.0 < since:
            return ""
        text = path.read_text(encoding="utf-8").strip()
    except OSError:
        return ""
    if not text.startswith(("http://127.0.0.1:", "http://localhost:")):
        return ""
    return text


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _dashboard_status(store: Store, data_dir: Path) -> dict[str, Any]:
    state = _read_dashboard_state(data_dir)
    pid = int(state.get("pid") or 0)
    port = int(state.get("port") or 0)
    running = bool(pid and port and _pid_alive(pid) and _dashboard_process_matches(pid, data_dir))
    health = _dashboard_health(port) if running and port else {
        "reachable": False,
        "healthy": False,
        "error": "not running",
    }
    link = _read_console_link(data_dir) if running else ""
    stale = bool(state and not running)
    return {
        "running": running,
        "healthy": bool(health.get("healthy")),
        "stale_state": stale,
        "pid": pid if running else None,
        "port": port if running else None,
        "base_url": f"http://127.0.0.1:{port}" if running and port else "",
        "url": link,
        "clickable_url_available": bool(link),
        "health": health,
        "engagement_id": state.get("engagement_id") if running or stale else None,
        "started_at": state.get("started_at") if state else None,
        "state_file": str(_dashboard_state_path(data_dir)),
        "log_file": str(Path(data_dir) / DASHBOARD_LOG_FILE),
        "loopback_only": True,
        "authentication_required": True,
    }


def _reap_dashboard_process(pid: int) -> None:
    process = _DASHBOARD_PROCESSES.pop(int(pid or 0), None)
    if process is not None:
        try:
            process.wait(timeout=2.0)
        except Exception:
            try:
                process.poll()
            except Exception:
                pass


def _dashboard_stop(store: Store, data_dir: Path) -> dict[str, Any]:
    state = _read_dashboard_state(data_dir)
    pid = int(state.get("pid") or 0)
    if not pid or not _pid_alive(pid):
        _reap_dashboard_process(pid)
        if state:
            _write_dashboard_state(data_dir, {**state, "state": "STOPPED", "stopped_at": _now()})
        return {"stopped": False, "already_stopped": True, "pid": None, "state": "STOPPED"}
    if not _dashboard_process_matches(pid, data_dir):
        raise WorkflowError("Dashboard state PID does not match a tracked Zetsu web server; refusing to kill it")
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError as exc:
        raise WorkflowError(f"Dashboard stop failed: {type(exc).__name__}") from exc
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not _pid_alive(pid):
            break
        time.sleep(0.1)
    if _pid_alive(pid):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        time.sleep(0.2)
    link_path = Path(data_dir) / CONSOLE_LINK_FILE
    try:
        if link_path.exists():
            link_path.unlink()
    except OSError:
        pass
    _reap_dashboard_process(pid)
    _write_dashboard_state(data_dir, {**state, "state": "STOPPED", "stopped_at": _now()})
    return {
        "stopped": True,
        "was_running": True,
        "pid": pid,
        "state": "STOPPED",
        "health_endpoint_unreachable": not _dashboard_health(int(state.get("port") or 0)).get("reachable"),
    }


def _dashboard_start(
    store: Store, data_dir: Path, payload: dict[str, Any], *, restart: bool = False
) -> dict[str, Any]:
    existing = _dashboard_status(store, data_dir)
    if existing["running"] and existing["healthy"] and not restart:
        return {
            **existing,
            "already_running": True,
            "started": False,
            "open_supported_by_opencode": False,
            "handoff": "Open the clickable loopback URL in a browser; it signs in with a bounded-use link.",
        }
    if existing["running"] and not existing["healthy"] and not restart:
        raise WorkflowError(
            "Dashboard process is running but unhealthy; use restart/stop to avoid a duplicate server"
        )
    if restart and existing["running"]:
        _dashboard_stop(store, data_dir)
    if existing["stale_state"]:
        # Clear stale PID state before launching a single replacement process.
        _write_dashboard_state(data_dir, {**(_read_dashboard_state(data_dir)), "state": "STALE_CLEARED"})
    engagement_id = str(payload.get("engagement_id") or "").strip() or str(existing.get("engagement_id") or "")
    if engagement_id:
        _require_engagement(store, engagement_id)
    else:
        active = [
            item for item in store.list_engagements()
            if item.state.value in {"ACTIVE", "AWAITING_RESEARCHER", "PAUSED"}
        ]
        if not active:
            raise WorkflowError("No Engagement to serve; create or activate one or pass engagement_id")
        engagement_id = active[0].engagement_id
    requested_port = payload.get("port")
    if requested_port is not None:
        port = int(requested_port)
        if not 1 <= port <= 65535:
            raise WorkflowError("port must be between 1 and 65535")
        if _dashboard_health(port).get("reachable"):
            raise WorkflowError("Requested Dashboard port is already in use by another responder")
    else:
        port = _free_loopback_port()
    link_path = Path(data_dir) / CONSOLE_LINK_FILE
    try:
        link_path.unlink(missing_ok=True)
    except OSError:
        pass
    log_path = Path(data_dir) / DASHBOARD_LOG_FILE
    env = dict(os.environ)
    package_parent = str(Path(__file__).resolve().parent.parent)
    env["PYTHONPATH"] = package_parent + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    started_epoch = time.time()
    with log_path.open("ab") as log_stream:
        try:
            process = subprocess.Popen(
                [
                    sys.executable,
                    "-m",
                    "research_core",
                    "web",
                    "serve",
                    "--port",
                    str(port),
                    "--engagement",
                    engagement_id,
                    "--data-dir",
                    str(data_dir),
                ],
                cwd=str(data_dir),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=log_stream,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            raise WorkflowError(f"Dashboard could not start: {type(exc).__name__}") from exc
    deadline = time.monotonic() + 10.0
    health: dict[str, Any] = {"reachable": False, "healthy": False}
    link = ""
    while time.monotonic() < deadline:
        if process.poll() is not None:
            break
        health = _dashboard_health(port)
        link = _read_console_link(data_dir, since=started_epoch)
        if health.get("healthy") and link:
            break
        time.sleep(0.15)
    if not health.get("healthy") or not link or process.poll() is not None:
        if process.poll() is None:
            try:
                os.kill(process.pid, signal.SIGTERM)
            except OSError:
                pass
        _reap_dashboard_process(process.pid)
        raise WorkflowError("Dashboard did not become healthy or did not publish a loopback launch URL")
    _DASHBOARD_PROCESSES[process.pid] = process
    state = {
        "schema_version": "1.0",
        "pid": process.pid,
        "port": port,
        "engagement_id": engagement_id,
        "base_url": f"http://127.0.0.1:{port}",
        "state": "RUNNING",
        "started_at": _now(),
        "log_file": str(log_path),
        "link_file": str(link_path),
    }
    _write_dashboard_state(data_dir, state)
    return {
        **_dashboard_status(store, data_dir),
        "started": True,
        "already_running": False,
        "restarted": bool(restart),
        "open_supported_by_opencode": False,
        "handoff": "Open the clickable loopback URL in a browser; it signs in with a bounded-use link.",
    }


def _dashboard_action(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action") or "status").strip().lower()
    if action == "status":
        return _dashboard_status(store, data_dir)
    if action == "health":
        status = _dashboard_status(store, data_dir)
        return {
            "running": status["running"],
            "healthy": status["healthy"],
            "health": status["health"],
            "base_url": status["base_url"],
        }
    if action == "start":
        return _dashboard_start(store, data_dir, payload)
    if action == "restart":
        return _dashboard_start(store, data_dir, payload, restart=True)
    if action == "stop":
        return _dashboard_stop(store, data_dir)
    if action in {"url", "open"}:
        status = _dashboard_status(store, data_dir)
        if not status["running"] or not status["healthy"]:
            started = _dashboard_start(store, data_dir, payload)
            return {
                **started,
                "action": action,
                "present_url": started.get("url") or started.get("base_url"),
            }
        if not status.get("url"):
            # Existing server's link expired/removed; a safe restart refreshes it.
            refreshed = _dashboard_start(store, data_dir, payload, restart=True)
            return {
                **refreshed,
                "action": action,
                "present_url": refreshed.get("url") or refreshed.get("base_url"),
            }
        return {
            **status,
            "action": action,
            "already_running": True,
            "started": False,
            "open_supported_by_opencode": False,
            "present_url": status.get("url"),
            "handoff": "Open the clickable loopback URL in a browser; automatic host browser opening is not exposed by this OpenCode API.",
        }
    if action == "recover":
        status = _dashboard_status(store, data_dir)
        if status["running"] and status["healthy"]:
            return {**status, "recovered": False, "already_running": True}
        if status.get("stale_state"):
            payload = {**payload, "engagement_id": payload.get("engagement_id") or status.get("engagement_id")}
        started = _dashboard_start(store, data_dir, payload)
        return {**started, "recovered": True}
    raise WorkflowError("unknown dashboard action; use status/health/start/restart/stop/url/open/recover")


def _diagnostics(store: Store, data_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action") or "doctor").strip().lower()
    if action in {"doctor", "platform_health"}:
        from research_core.platform_health import platform_health_report

        return platform_health_report(store, data_dir)
    if action == "adapters":
        from research_core.factory import build_mock_system

        system = build_mock_system(store, data_dir)
        adapters = system["adapters"]
        return {
            "health": adapters.health(),
            "boundary": adapters.assert_mock_only(),
        }
    if action == "recovery":
        return _recovery_run(store, payload)
    if action == "environment":
        from research_core.environment_discovery import HostFacts, HostInterface, probe_environment
        from research_core.opencode_expanded import _opencode_mcp_servers

        servers = _opencode_mcp_servers(store)
        report = probe_environment(
            HostFacts(
                interface=HostInterface.OPENCODE,
                executable="opencode",
                available_binaries=(),
                mcp_servers=[
                    {
                        "name": item.get("name"),
                        "tools": list(item.get("tools") or ["browser_navigate"])
                        if any(hint in str(item.get("name") or "").lower() for hint in ("browser", "playwright", "puppeteer"))
                        else list(item.get("tools") or []),
                        "command": list(item.get("command") or []),
                    }
                    for item in servers
                ],
                can_spawn_subprocess=True,
            )
        )
        result = report.to_dict()
        result["declared_mcp_servers"] = [
            {"name": item.get("name"), "command_declared": bool(item.get("command")), "type": item.get("type")}
            for item in servers
        ]
        return result
    raise WorkflowError("unknown diagnostics action; use doctor/adapters/recovery/environment")


def dispatch_operation(
    store: Store,
    data_dir: Path,
    action: str,
    payload: dict[str, Any] | None = None,
    *,
    session_id: str = "",
) -> dict[str, Any]:
    """Dispatch one validated workflow action to real Zetsu services."""
    if not isinstance(payload, dict):
        raise WorkflowError("payload must be a JSON object")
    data = dict(payload)
    data["_data_dir"] = str(Path(data_dir))
    normalized = str(action or "").strip()
    from research_core import opencode_expanded as expanded

    handlers = {
        "program_extract": lambda: expanded.program_extract(store, data),
        "browser_capture": lambda: expanded.browser_capture(store, data),
        "program_discover": lambda: expanded.program_discover(store, data),
        "public_research": lambda: expanded.public_research(store, data, session_id=session_id),
        "methodology_research": lambda: expanded.methodology_research(store, Path(data_dir), data),
        "methodology_hypotheses": lambda: expanded.methodology_hypotheses(store, Path(data_dir), data),
        "methodology_refine": lambda: expanded.methodology_refine(store, Path(data_dir), data),
        "blindspot_review": lambda: expanded.blindspot_review(store, data),
        "blindspot_hypotheses": lambda: expanded.blindspot_hypotheses(store, data),
        "research_record_knowledge": lambda: expanded.research_record_knowledge(store, data),
        "specialist_manage": lambda: expanded.specialist_manage(store, Path(data_dir), data),
        "researcher_manage": lambda: expanded.researcher_manage(
            store, Path(data_dir), data, session_id=session_id
        ),
        "policy_ingest": lambda: _policy_ingest(store, data),
        "policy_list": lambda: _policy_list(store, data),
        "policy_analyze": lambda: _policy_analyze(store, data),
        "engagement_config": lambda: _engagement_config(store, data),
        "engagement_validate_scope": lambda: _engagement_validate_scope(store, data),
        "session_profile_inspect": lambda: _session_profile_inspect(data),
        "session_header_inspect": lambda: _header_names_only(
            Path(str(data.get("header_file") or "")).expanduser()
        ),
        "session_import": lambda: _session_import(store, data),
        "session_list": lambda: _session_list(store, data),
        "session_register": lambda: _session_register(store, data),
        "research_state": lambda: _research_state(store, data),
        "research_reentry_trigger": lambda: _research_reentry_trigger(store, Path(data_dir), data),
        "execution_capabilities": lambda: _execution_capabilities(store, Path(data_dir), data),
        "execution_verifiers": lambda: _execution_verifiers(store, data),
        "operations_list": lambda: _operations_list(store, data),
        "operation_show": lambda: _operation_show(store, data),
        "recovery_run": lambda: _recovery_run(store, data),
        "approval_history": lambda: _approval_history(store, data),
        "approval_detail": lambda: _approval_detail(store, data),
        "finding_detail": lambda: _finding_detail(store, data),
        "finding_critic": lambda: _finding_critic(store, Path(data_dir), data),
        "finding_panel": lambda: _finding_panel(store, data),
        "report_draft": lambda: _report_draft(store, Path(data_dir), data),
        "report_status": lambda: _report_status(store, Path(data_dir), data),
        "campaign_start_background": lambda: _campaign_start_background(
            store, Path(data_dir), data, session_id
        ),
        "campaign_pending": lambda: _campaign_pending(store, data),
        "campaign_recover": lambda: _campaign_recover(store, Path(data_dir), data),
        "dashboard": lambda: _dashboard_action(store, Path(data_dir), data),
        "diagnostics": lambda: _diagnostics(store, Path(data_dir), data),
    }
    handler = handlers.get(normalized)
    if handler is None:
        raise WorkflowError(f"unknown workflow action: {normalized}")
    return handler()


__all__ = ["WorkflowError", "dispatch_operation"]
