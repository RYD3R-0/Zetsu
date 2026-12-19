"""Host-facing OpenCode integration services used by the Zetsu plugin and CLI.

This module is deliberately thin: it composes existing Zetsu services (the
Engagement/Store lifecycle, the OpenCode session binder, the model catalogue and
the specialist model assigner) into JSON-safe views that the OpenCode plugin can
call through fixed ``zetsu`` CLI commands. It never performs a network request,
never creates an alternative execution path, and never returns credential
values: provider credentials are reported by environment-variable *name* and
presence only.

The plugin is a control surface, not an executor. Every governed operation it
initiates is delegated back to the established Zetsu CLI/runtime path, so the
policy gateway, scope/allowlist validation, permit issuer, effect authoriser,
operation-bound approvals, Evidence store and kill switch remain the only
authorities.
"""
from __future__ import annotations

import os
import platform
import sys
from pathlib import Path
from typing import Any

from research_core.agent_models import AgentModelAssigner
from research_core.model_catalogue import ModelCatalogue
from research_core.opencode_bridge import (
    OpenCodeSessionClient,
    OpenCodeUnavailable,
    SessionBinder,
)
from research_core.provider_readiness import SPECIALIST_ROSTER
from research_core.store import Store


def _client(client: OpenCodeSessionClient | None = None) -> OpenCodeSessionClient:
    return client or OpenCodeSessionClient()


def opencode_service_info(
    client: OpenCodeSessionClient | None = None,
) -> dict[str, Any]:
    """Report whether the host OpenCode service answers the documented API."""
    session_client = _client(client)
    try:
        available = session_client.available()
    except OpenCodeUnavailable as exc:
        return {"reachable": False, "version": "", "error": str(exc)}
    if not available:
        return {
            "reachable": False,
            "version": "",
            "error": "the opencode service is not reachable",
        }
    try:
        info = session_client.info()
    except OpenCodeUnavailable as exc:
        return {"reachable": True, "version": "", "error": str(exc)}
    return {
        "reachable": True,
        "version": str(info.get("version") or ""),
        "hostname": str(info.get("hostname") or ""),
        "error": "",
    }


def status(store: Store, data_dir: Path) -> dict[str, Any]:
    """Runtime readiness summary for researchers and plugin diagnostics."""
    from research_core import live_transport
    from research_core.health import SystemHealthService

    root = Path(data_dir)
    local_health = SystemHealthService(store, root).summary()
    engagements = [
        {
            "engagement_id": item.engagement_id,
            "name": item.name,
            "state": item.state.value,
            "policy_version": item.policy_version,
            "policy_approved": item.policy_approved,
        }
        for item in store.list_engagements()
    ]
    launch_session = SessionBinder.launch_session_id()
    session_binding = (
        session_binding_for(store, launch_session) if launch_session else None
    )
    catalogue = ModelCatalogue(store)
    providers = catalogue.providers()
    models = catalogue.models()
    host = opencode_service_info()
    live_enabled = getattr(live_transport, "LIVE_TRANSPORT_ENABLED", False) is True
    return {
        "schema_version": "1.0",
        "runtime": {
            "python": platform.python_version(),
            "executable": sys.executable,
            "platform": platform.platform(),
            "data_dir": str(root),
            "local_health": local_health,
            "kill_switch_active": store.is_global_kill_switch_active(),
            "live_transport": {
                "enabled": live_enabled,
                "read_only_methods": ["GET", "HEAD"],
                "state_changing_methods": ["DELETE", "PATCH", "POST", "PUT"],
                "activation_requires_explicit_token": True,
            },
        },
        "engagements": engagements,
        "session": {
            "launch_session_id": launch_session,
            "binding": session_binding,
        },
        "models": {
            "provider_count": len(providers),
            "model_count": len(models),
            "available_model_count": sum(
                1 for model in models if model.credential_present
            ),
            "external_model_execution": "DISABLED_BY_POLICY",
        },
        "opencode": host,
        "ready": bool(host["reachable"]) and local_health.get("status") != "FAIL",
    }


def bind_session(
    store: Store,
    engagement_id: str,
    *,
    session_id: str = "",
    client: OpenCodeSessionClient | None = None,
) -> dict[str, Any]:
    """Bind an OpenCode session to an Engagement after host confirmation."""
    if store.get_engagement(engagement_id) is None:
        raise KeyError("Engagement does not exist")
    binder = SessionBinder(store, _client(client))
    normalized = str(session_id or "").strip()
    if normalized:
        bound = binder.bind_explicit(normalized, engagement_id)
        return bound.to_dict()
    bound = binder.bind_launch_session(engagement_id)
    if bound is None:
        raise ValueError(
            "Cannot bind: no session id was supplied and the environment does not "
            "declare a launching OpenCode session the host confirms"
        )
    return bound.to_dict()


def session_binding_for(store: Store, session_id: str) -> dict[str, Any]:
    """Return the stored binding for one host session, if one exists."""
    normalized = str(session_id or "").strip()
    if not normalized:
        raise ValueError("A session id is required")
    record = store.get_runtime_binding(normalized)
    if record is None:
        return {
            "session_id": normalized,
            "bound": False,
            "engagement_id": None,
            "engagement": None,
        }
    engagement = store.get_engagement(str(record["engagement_id"]))
    return {
        "session_id": normalized,
        "bound": True,
        "engagement_id": str(record["engagement_id"]),
        "engagement": (
            {
                "engagement_id": engagement.engagement_id,
                "name": engagement.name,
                "state": engagement.state.value,
                "policy_version": engagement.policy_version,
                "policy_approved": engagement.policy_approved,
            }
            if engagement is not None
            else None
        ),
        "directory": str(record.get("directory") or ""),
        "agent": str(record.get("agent") or ""),
        "title": str(record.get("title") or ""),
        "bound_at": str(record.get("bound_at") or ""),
        "confirmed_at": str(record.get("confirmed_at") or ""),
    }


def list_bindings(
    store: Store,
    engagement_id: str,
    *,
    client: OpenCodeSessionClient | None = None,
) -> dict[str, Any]:
    """List engagement bindings with their current host confirmation state."""
    if store.get_engagement(engagement_id) is None:
        raise KeyError("Engagement does not exist")
    binder = SessionBinder(store, _client(client))
    states = binder.states(engagement_id)
    return {
        "engagement_id": engagement_id,
        "bindings": [item.to_dict() for item in states],
        "confirmed": sum(1 for item in states if item.state == "CONFIRMED"),
        "stale": sum(1 for item in states if item.state == "STALE"),
        "unconfirmed": sum(1 for item in states if item.state == "UNCONFIRMED"),
    }


def summary(store: Store, engagement_id: str, *, limit: int = 50) -> dict[str, Any]:
    """Concise engagement context for OpenCode commands and tools."""
    engagement = store.get_engagement(engagement_id)
    if engagement is None:
        raise KeyError("Engagement does not exist")
    findings = store.list_findings(engagement_id)
    reports = store.list_reports(engagement_id)
    evidence = store.list_evidence(engagement_id)
    approvals = store.list_approvals(engagement_id)
    pending = [item for item in approvals if str(item.get("state")) == "PENDING"]
    recent_limit = max(1, min(int(limit), 200))
    return {
        "engagement": {
            "engagement_id": engagement.engagement_id,
            "name": engagement.name,
            "state": engagement.state.value,
            "policy_version": engagement.policy_version,
            "policy_approved": engagement.policy_approved,
        },
        "counts": {
            "findings": len(findings),
            "reports": len(reports),
            "evidence": len(evidence),
            "pending_approvals": len(pending),
            "bindings": len(store.list_runtime_bindings(engagement_id)),
        },
        "findings": [
            {
                "finding_id": item.get("finding_id"),
                "title": item.get("title"),
                "vulnerability_class": item.get("vulnerability_class"),
                "qualification": item.get("qualification"),
                "lifecycle": item.get("lifecycle"),
                "created_at": item.get("created_at"),
            }
            for item in findings[-recent_limit:]
        ],
        "reports": [
            {
                "report_id": item.get("report_id"),
                "finding_id": item.get("finding_id"),
                "title": item.get("title"),
                "lifecycle": item.get("lifecycle"),
                "profile": item.get("profile"),
                "updated_at": item.get("updated_at"),
            }
            for item in reports[-recent_limit:]
        ],
        "evidence": [
            {
                "evidence_id": item.get("evidence_id"),
                "evidence_type": item.get("evidence_type"),
                "sha256": item.get("sha256"),
                "created_at": item.get("created_at"),
            }
            for item in evidence[-recent_limit:]
        ],
        "pending_approvals": [
            {
                "approval_id": item.get("approval_id"),
                "operation_id": item.get("operation_id"),
                "operation_fingerprint": item.get("operation_fingerprint"),
                "state": item.get("state"),
                "requested_at": item.get("requested_at"),
                "expires_at": item.get("expires_at"),
            }
            for item in pending
        ],
        "bindings": [
            {
                "session_id": item.get("session_id"),
                "engagement_id": item.get("engagement_id"),
                "directory": item.get("directory"),
                "agent": item.get("agent"),
                "title": item.get("title"),
                "bound_at": item.get("bound_at"),
                "confirmed_at": item.get("confirmed_at"),
            }
            for item in store.list_runtime_bindings(engagement_id)
        ],
    }


def model_catalogue_view(store: Store) -> dict[str, Any]:
    """Providers/models configured through OpenCode plus per-agent assignments."""
    catalogue = ModelCatalogue(store)
    assigner = AgentModelAssigner(store, catalogue)
    document = catalogue.opencode_document()
    default_model = str(document.get("model") or "").strip()
    specialists = []
    for contract in SPECIALIST_ROSTER:
        effective = assigner.effective(
            contract.specialist_id, task_type=contract.task_type
        )
        specialists.append(
            {
                "specialist_id": contract.specialist_id,
                "task_type": contract.task_type,
                "advisory_only": contract.advisory_only,
                "execution_authority": contract.execution_authority,
                "uses_model_provider": contract.uses_model_provider,
                "context_keys": list(contract.context_keys),
                "effective_model": effective.to_dict(),
            }
        )
    return {
        "opencode_default_model": default_model,
        "external_model_execution": "DISABLED_BY_POLICY",
        "local_execution_provider": "local-deterministic",
        "providers": assigner.providers(),
        "models": assigner.catalogue(),
        "assignments": assigner.assignments(),
        "specialists": specialists,
        "note": (
            "Provider credentials are referenced by environment-variable name and "
            "presence only; values are never read or returned. Agent model "
            "assignments select the configured reasoning model for that specialist "
            "and never grant execution authority or enable external retrieval."
        ),
    }


def assign_model(
    store: Store,
    specialist_id: str,
    *,
    model_id: str,
    assigned_by: str,
    rationale: str,
) -> dict[str, Any]:
    """Apply a validated per-agent model assignment through the catalogue."""
    assigner = AgentModelAssigner(store)
    record = assigner.assign(
        specialist_id,
        model_id=model_id,
        assigned_by=assigned_by,
        rationale=rationale,
    )
    contract = next(
        (
            item
            for item in SPECIALIST_ROSTER
            if item.specialist_id == str(specialist_id).strip()
        ),
        None,
    )
    effective = assigner.effective(
        str(specialist_id).strip(),
        task_type=contract.task_type if contract is not None else "",
    )
    return {
        "assignment": record,
        "effective_model": effective.to_dict(),
    }


def clear_model(
    store: Store,
    specialist_id: str,
    *,
    cleared_by: str,
    rationale: str,
) -> dict[str, Any]:
    """Remove a per-agent model override so the default layer applies again."""
    assigner = AgentModelAssigner(store)
    cleared = assigner.clear(
        specialist_id, cleared_by=cleared_by, rationale=rationale
    )
    contract = next(
        (
            item
            for item in SPECIALIST_ROSTER
            if item.specialist_id == str(specialist_id).strip()
        ),
        None,
    )
    effective = assigner.effective(
        str(specialist_id).strip(),
        task_type=contract.task_type if contract is not None else "",
    )
    return {
        "cleared": bool(cleared),
        "specialist_id": str(specialist_id).strip(),
        "effective_model": effective.to_dict(),
    }


__all__ = [
    "assign_model",
    "bind_session",
    "clear_model",
    "list_bindings",
    "model_catalogue_view",
    "opencode_service_info",
    "session_binding_for",
    "status",
    "summary",
]
