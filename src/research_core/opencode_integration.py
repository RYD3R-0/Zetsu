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

import base64
import hashlib
import json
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
    from research_core.health import authoritative_health_summary

    root = Path(data_dir)
    # Use the same authoritative health contract as `zetsu health`; a partial
    # SystemHealthService without the runtime adapter registry would falsely
    # report WARN on a healthy fresh runtime.
    local_health = authoritative_health_summary(store, root)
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
        "health_contract": "zetsu.local-health.v1",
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


MODEL_CATALOGUE_CONTRACT = "zetsu.model-catalogue.v1"
MODEL_PAGE_DEFAULT_LIMIT = 25
MODEL_PAGE_MAX_LIMIT = 100
_MODEL_SEARCH_MAX_CHARS = 200
_MODEL_INVOCATION_NOTE = (
    "Listing a model describes configured provider/model metadata and specialist "
    "assignment availability only. It does not enable external model-provider "
    "execution inside Zetsu; Zetsu's local deterministic provider remains the "
    "execution authority and OpenCode host model invocation is a separate "
    "integration. Credentials are reported by environment-variable name and "
    "presence only; values are never read or returned."
)


class ModelCatalogueQueryError(ValueError):
    """Raised when a model-catalogue pagination/filter/detail query is invalid."""


def _provider_availability(provider: object) -> tuple[str, str]:
    models = tuple(getattr(provider, "models", ()) or ())
    if not models:
        return "NO_MODELS", "provider declares no models"
    if getattr(provider, "credential_present", False):
        return "AVAILABLE", "credential environment variable present"
    env = tuple(getattr(provider, "credential_env", ()) or ())
    if env:
        return "MISSING_CREDENTIAL", "credential not present: " + ", ".join(env)
    return "CREDENTIAL_NOT_DECLARED", "provider declares no credential environment variable"


def _model_availability_reason(model: object) -> str:
    if getattr(model, "credential_present", False):
        return "AVAILABLE"
    env = tuple(getattr(model, "credential_env", ()) or ())
    if env:
        return "MISSING_CREDENTIAL: " + ", ".join(env)
    return "CREDENTIAL_NOT_DECLARED"


def _provider_summary(provider: object) -> dict[str, Any]:
    availability, reason = _provider_availability(provider)
    models = tuple(getattr(provider, "models", ()) or ())
    return {
        "provider_id": str(getattr(provider, "provider_id", "")),
        "name": str(getattr(provider, "name", "")),
        "base_url": str(getattr(provider, "base_url", "")),
        "source": str(getattr(provider, "source", "OPENCODE")),
        "credential_env": list(getattr(provider, "credential_env", ()) or ()),
        "credential_present": bool(getattr(provider, "credential_present", False)),
        "model_count": len(models),
        "available_model_count": sum(
            1 for model in models if getattr(model, "credential_present", False)
        ),
        "availability": availability,
        "unavailable_reason": "" if availability == "AVAILABLE" else reason,
    }


def _model_summary(model: object) -> dict[str, Any]:
    available = bool(getattr(model, "credential_present", False))
    reason = _model_availability_reason(model)
    return {
        "model_key": str(getattr(model, "model_key", "")),
        "provider_id": str(getattr(model, "provider_id", "")),
        "provider_name": str(getattr(model, "provider_name", "")),
        "model_id": str(getattr(model, "model_id", "")),
        "display_name": str(getattr(model, "display_name", "")),
        "tools": bool(getattr(model, "tools", False)),
        "reasoning": bool(getattr(model, "reasoning", False)),
        "input_modalities": list(getattr(model, "input_modalities", ()) or ()),
        "output_modalities": list(getattr(model, "output_modalities", ()) or ()),
        "context_limit": getattr(model, "context_limit", None),
        "cost_input": float(getattr(model, "cost_input", 0.0) or 0.0),
        "cost_output": float(getattr(model, "cost_output", 0.0) or 0.0),
        "source": str(getattr(model, "source", "OPENCODE")),
        "credential_env": list(getattr(model, "credential_env", ()) or ()),
        "credential_present": available,
        "available": available,
        "available_for_assignment": available,
        "catalogue_present": True,
        "execution_enabled": False,
        "availability_reason": reason,
    }


def _filter_fingerprint(provider: str, search: str) -> str:
    return hashlib.sha256(
        json.dumps(
            {"provider": provider, "search": search},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()[:16]


_CURSOR_TAG_DOMAIN = b"zetsu.model-catalogue.cursor.v1:"


def _cursor_tag(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(_CURSOR_TAG_DOMAIN + raw).hexdigest()[:16]


def _encode_model_cursor(offset: int, *, provider: str, search: str) -> str:
    payload: dict[str, Any] = {
        "v": 1,
        "offset": int(offset),
        "filters": _filter_fingerprint(provider, search),
    }
    payload["tag"] = _cursor_tag(payload)
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


_CURSOR_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"
)


def _decode_model_cursor(
    cursor: str, *, provider: str, search: str, total: int
) -> int:
    if not isinstance(cursor, str) or not cursor.strip():
        raise ModelCatalogueQueryError("cursor must be a non-empty string")
    token = cursor.strip()
    if any(character not in _CURSOR_ALPHABET for character in token):
        raise ModelCatalogueQueryError("invalid cursor")
    padded = token + "=" * ((4 - len(token) % 4) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
        # Accept only canonical server-generated cursors, not malleable base64
        # variants that happen to decode to the same JSON payload.
        if base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != token:
            raise ValueError("non-canonical cursor")
        payload = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - malformed cursor is a query error
        raise ModelCatalogueQueryError("invalid cursor") from exc
    if not isinstance(payload, dict):
        raise ModelCatalogueQueryError("invalid cursor")
    if payload.get("v") != 1:
        raise ModelCatalogueQueryError("unsupported cursor version")
    if set(payload) != {"v", "offset", "filters", "tag"}:
        raise ModelCatalogueQueryError("invalid cursor")
    body = {
        "v": payload.get("v"),
        "offset": payload.get("offset"),
        "filters": payload.get("filters"),
    }
    if not isinstance(payload.get("tag"), str) or payload.get("tag") != _cursor_tag(body):
        raise ModelCatalogueQueryError("invalid cursor integrity tag")
    offset = payload.get("offset")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset <= 0:
        raise ModelCatalogueQueryError("invalid cursor offset")
    if payload.get("filters") != _filter_fingerprint(provider, search):
        raise ModelCatalogueQueryError(
            "cursor does not match the current provider/search filters"
        )
    if offset >= total:
        raise ModelCatalogueQueryError("cursor offset is outside the current result set")
    return offset


def _validate_page_limit(limit: object) -> int:
    if isinstance(limit, bool):
        raise ModelCatalogueQueryError("limit must be an integer between 1 and 100")
    if isinstance(limit, int):
        value = limit
    else:
        try:
            text = str(limit).strip()
            if not text or not text.lstrip("-").isdigit():
                raise ValueError
            value = int(text, 10)
        except (TypeError, ValueError) as exc:
            raise ModelCatalogueQueryError(
                "limit must be an integer between 1 and 100"
            ) from exc
    if value < 1 or value > MODEL_PAGE_MAX_LIMIT:
        raise ModelCatalogueQueryError(
            f"limit must be between 1 and {MODEL_PAGE_MAX_LIMIT}"
        )
    return value


def model_catalogue_view(
    store: Store,
    *,
    cursor: str | None = None,
    limit: int = MODEL_PAGE_DEFAULT_LIMIT,
    provider: str | None = None,
    search: str | None = None,
    detail_model: str | None = None,
) -> dict[str, Any]:
    """Stable, bounded, machine-readable model catalogue contract.

    The full catalogue is retrievable through deterministic pagination cursors,
    provider/search filters and exact model detail lookup. Ordering is stable
    (provider id, model id, model key). Pages never silently truncate fields;
    invalid filters/cursors/detail identifiers raise ``ModelCatalogueQueryError``.
    Credential values are never read; only environment-variable names and
    presence booleans are returned.
    """
    catalogue = ModelCatalogue(store)
    providers_sorted = sorted(catalogue.providers(), key=lambda item: item.provider_id)
    all_models = sorted(
        (model for item in providers_sorted for model in item.models),
        key=lambda item: (item.provider_id, item.model_id, item.model_key),
    )
    provider_ids = {item.provider_id for item in providers_sorted}
    provider_filter = str(provider).strip() if provider is not None else ""
    search_filter = str(search).strip() if search is not None else ""
    if provider_filter and provider_filter not in provider_ids:
        raise ModelCatalogueQueryError(
            f"unknown provider_id: {provider_filter}"
        )
    if len(search_filter) > _MODEL_SEARCH_MAX_CHARS:
        raise ModelCatalogueQueryError(
            f"search filter is too long (max {_MODEL_SEARCH_MAX_CHARS} characters)"
        )
    effective_limit = _validate_page_limit(limit)
    detail_key = str(detail_model).strip() if detail_model is not None else ""
    if detail_key:
        if cursor is not None:
            raise ModelCatalogueQueryError(
                "cursor cannot be combined with detail_model"
            )
        if provider_filter or search_filter:
            raise ModelCatalogueQueryError(
                "provider/search filters cannot be combined with detail_model"
            )
        matches = [item for item in all_models if item.model_key == detail_key]
        if not matches:
            raise ModelCatalogueQueryError(
                f"unknown model_key: {detail_key}; pass a provider/model key from the catalogue"
            )
        selected = matches[0]
        assigner = AgentModelAssigner(store, catalogue)
        providers_map = {item.provider_id: item for item in providers_sorted}
        provider_entry = providers_map.get(selected.provider_id)
        provider_payload = _provider_summary(provider_entry) if provider_entry else None
        assignments = [
            item
            for item in assigner.assignments()
            if str(item.get("model_id") or "") == selected.model_key
        ]
        matching_specialists = []
        for contract in SPECIALIST_ROSTER:
            if not contract.uses_model_provider:
                continue
            effective = assigner.effective(
                contract.specialist_id, task_type=contract.task_type
            )
            if (
                str(effective.model_id) == selected.model_key
                or (
                    str(effective.provider) == selected.provider_id
                    and str(effective.model_id) in {selected.model_key, selected.model_id}
                )
            ):
                matching_specialists.append(
                    {
                        "specialist_id": contract.specialist_id,
                        "task_type": contract.task_type,
                        "effective_model": effective.to_dict(),
                    }
                )
        detail = {
            **_model_summary(selected),
            "provider": provider_payload,
            "assignments": assignments,
            "effective_specialists": matching_specialists,
        }
        return {
            "schema_version": "1.0",
            "contract": MODEL_CATALOGUE_CONTRACT,
            "opencode_default_model": str(
                catalogue.opencode_document().get("model") or ""
            ).strip(),
            "external_model_execution": "DISABLED_BY_POLICY",
            "local_execution_provider": "local-deterministic",
            "note": _MODEL_INVOCATION_NOTE,
            "provider_count": len(providers_sorted),
            "model_count": len(all_models),
            "available_model_count": sum(
                1 for item in all_models if item.credential_present
            ),
            "detail": detail,
            "assignments": assignments,
            "specialists": matching_specialists,
        }
    filtered = [
        item
        for item in all_models
        if (not provider_filter or item.provider_id == provider_filter)
        and (
            not search_filter
            or search_filter.casefold()
            in " ".join(
                (
                    item.provider_id,
                    item.provider_name,
                    item.model_id,
                    item.display_name,
                    item.model_key,
                )
            ).casefold()
        )
    ]
    total = len(filtered)
    offset = 0
    if cursor is not None and str(cursor).strip():
        offset = _decode_model_cursor(
            str(cursor),
            provider=provider_filter,
            search=search_filter,
            total=total,
        )
    page_models = filtered[offset : offset + effective_limit]
    next_offset = offset + len(page_models)
    next_cursor = (
        _encode_model_cursor(next_offset, provider=provider_filter, search=search_filter)
        if next_offset < total
        else None
    )
    assigner = AgentModelAssigner(store, catalogue)
    specialists = []
    for contract in SPECIALIST_ROSTER:
        if contract.uses_model_provider:
            effective = assigner.effective(
                contract.specialist_id, task_type=contract.task_type
            )
            effective_payload = effective.to_dict()
        else:
            effective_payload = {
                "specialist_id": contract.specialist_id,
                "model_id": "",
                "provider": "",
                "source": "NO_MODEL_PROVIDER",
                "available": False,
                "task_type": contract.task_type,
            }
        specialists.append(
            {
                "specialist_id": contract.specialist_id,
                "task_type": contract.task_type,
                "advisory_only": contract.advisory_only,
                "execution_authority": contract.execution_authority,
                "uses_model_provider": contract.uses_model_provider,
                "context_keys": list(contract.context_keys),
                "control_plane": contract.control_plane,
                "effective_model": effective_payload,
            }
        )
    provider_summaries = [_provider_summary(item) for item in providers_sorted]
    return {
        "schema_version": "1.0",
        "contract": MODEL_CATALOGUE_CONTRACT,
        "opencode_default_model": str(
            catalogue.opencode_document().get("model") or ""
        ).strip(),
        "external_model_execution": "DISABLED_BY_POLICY",
        "local_execution_provider": "local-deterministic",
        "note": _MODEL_INVOCATION_NOTE,
        "provider_count": len(providers_sorted),
        "model_count": len(all_models),
        "available_model_count": sum(
            1 for item in all_models if item.credential_present
        ),
        "total": total,
        "returned": len(page_models),
        "filters": {
            "provider": provider_filter or None,
            "search": search_filter or None,
        },
        "page": {
            "limit": effective_limit,
            "offset": offset,
            "cursor": str(cursor).strip() if cursor is not None and str(cursor).strip() else None,
            "next_cursor": next_cursor,
            "has_more": next_cursor is not None,
        },
        "providers": provider_summaries,
        "models": [_model_summary(item) for item in page_models],
        "assignments": assigner.assignments(),
        "specialists": specialists,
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
    "MODEL_CATALOGUE_CONTRACT",
    "MODEL_PAGE_DEFAULT_LIMIT",
    "MODEL_PAGE_MAX_LIMIT",
    "ModelCatalogueQueryError",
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
