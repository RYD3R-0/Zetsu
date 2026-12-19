"""Governed traffic replay and differential behavior analysis.

Captured browser traffic supplies a sanitized baseline; replay is executed only
through ``live_request.execute_live_request`` so the existing Engagement state,
scope, program policy, single-use permit, effect authoriser, kill switch and
state-changing approval path remain the sole execution boundary. Captured
credential headers are never replayed automatically: session headers are
supplied in memory by the caller. Evidence stores hashes, lengths, header and
parameter names, and status/content-type metadata; raw request/response values
are not persisted in the differential record.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Callable

from research_core.response_differential import introduced_content_diff
from research_core.store import EvidenceStore, Store
from research_core.traffic_analysis import normalize_endpoint

_HEADER_NAME = re.compile(r"^\s*([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:")
_JSON_KEY_CAP = 40
_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "set-cookie",
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "www-authenticate",
    }
)


def _safe_template(url: str) -> str:
    """An origin-free parameter template for evidence; never raw query values."""
    try:
        template = normalize_endpoint(str(url or ""))
    except Exception:
        template = str(url or "").split("?", 1)[0]
    if not template.startswith("/"):
        template = "/" + template
    return template[:2048]


def _safe_origin(url: str) -> str:
    from urllib.parse import urlsplit

    try:
        split = urlsplit(str(url or ""))
    except ValueError:
        return ""
    if split.scheme not in {"http", "https"} or not split.netloc:
        return ""
    return f"{split.scheme}://{split.netloc}"


def _header_names_from(value: object) -> list[str]:
    names: list[str] = []
    if isinstance(value, dict):
        for key in value:
            name = str(key).strip().lower()
            if name and name not in _SENSITIVE_HEADER_NAMES and name not in names:
                names.append(name)
        return sorted(names)[:80]
    if isinstance(value, list):
        for item in value[:160]:
            if isinstance(item, (list, tuple)) and item:
                name = str(item[0]).strip().lower()
                if name and name not in _SENSITIVE_HEADER_NAMES and name not in names:
                    names.append(name)
            elif isinstance(item, dict) and item.get("name"):
                name = str(item["name"]).strip().lower()
                if name and name not in _SENSITIVE_HEADER_NAMES and name not in names:
                    names.append(name)
        return sorted(names)[:80]
    for line in str(value or "").splitlines():
        match = _HEADER_NAME.match(line)
        if match:
            name = match.group(1).lower()
            if name not in _SENSITIVE_HEADER_NAMES and name not in names:
                names.append(name)
    return sorted(names)[:80]


def _content_type_from(headers: object, explicit: object = "") -> str:
    if explicit:
        return str(explicit).split(";", 1)[0].strip().lower()[:120]
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                return str(value).split(";", 1)[0].strip().lower()[:120]
        return ""
    if isinstance(headers, list):
        for item in headers:
            if isinstance(item, (list, tuple)) and len(item) >= 2 and str(item[0]).lower() == "content-type":
                return str(item[1]).split(";", 1)[0].strip().lower()[:120]
            if isinstance(item, dict) and str(item.get("name") or "").lower() == "content-type":
                return str(item.get("value") or "").split(";", 1)[0].strip().lower()[:120]
        return ""
    for line in str(headers or "").splitlines():
        match = _HEADER_NAME.match(line)
        if match and match.group(1).lower() == "content-type":
            value = line.split(":", 1)[1]
            return value.split(";", 1)[0].strip().lower()[:120]
    return ""


def _body_info(response: dict) -> tuple[int, str, list[str]]:
    body = response.get("body")
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        text = raw.decode("utf-8", errors="replace")
    elif isinstance(body, str):
        text = body
        raw = body.encode("utf-8", errors="replace")
    else:
        raw = b""
        text = ""
    if not raw:
        declared = response.get("content_length")
        try:
            length = int(declared) if declared is not None else 0
        except (TypeError, ValueError):
            length = 0
        return max(0, length), "", []
    keys: list[str] = []
    if text.strip().startswith("{"):
        try:
            parsed = json.loads(text)
        except (TypeError, ValueError, json.JSONDecodeError):
            parsed = None
        if isinstance(parsed, dict):
            keys = sorted(str(key)[:80] for key in list(parsed)[:_JSON_KEY_CAP])
    return len(raw), hashlib.sha256(raw).hexdigest(), keys


def response_summary(response: object) -> dict[str, object]:
    """Credential-safe response summary (no values, headers' values, or body)."""
    if not isinstance(response, dict):
        response = {}
    headers = response.get("headers")
    try:
        status = int(response.get("status") or 0)
    except (TypeError, ValueError):
        status = 0
    length, digest, json_keys = _body_info(response)
    return {
        "status": status,
        "content_type": _content_type_from(headers, response.get("content_type")),
        "header_names": _header_names_from(headers),
        "body_length": length,
        "body_sha256": digest,
        "json_keys": json_keys,
        "has_location": bool(
            response.get("location")
            or (
                isinstance(headers, dict)
                and any(str(key).lower() == "location" for key in headers)
            )
            or (
                isinstance(headers, str)
                and re.search(r"(?im)^\s*location\s*:", headers)
            )
        ),
    }


def request_summary(method: str, url: str, request: object = None) -> dict[str, object]:
    """Credential-safe request summary; values never enter the summary."""
    request = request if isinstance(request, dict) else {}
    parameter_names: list[str] = []
    raw_url = str(url or "")
    if "?" in raw_url:
        for pair in raw_url.split("?", 1)[1].split("&"):
            name = pair.split("=", 1)[0].strip()
            if name and name not in parameter_names:
                parameter_names.append(name[:80])
    for key in ("params", "parameters", "form_fields", "body_keys"):
        raw = request.get(key)
        if isinstance(raw, dict):
            for name in raw:
                token = str(name)[:80]
                if token and token not in parameter_names:
                    parameter_names.append(token)
        elif isinstance(raw, list):
            for item in raw:
                token = str(item.get("name") if isinstance(item, dict) else item)[:80]
                if token and token not in parameter_names:
                    parameter_names.append(token)
    header_names = _header_names_from(request.get("headers"))
    return {
        "method": str(method or "").strip().upper()[:16],
        "origin": _safe_origin(raw_url),
        "url_template": _safe_template(raw_url),
        "parameter_names": sorted(parameter_names)[:80],
        "header_names": header_names,
        "body_present": bool(request.get("body") or request.get("body_length")),
    }


def baseline_from_event(event: dict[str, object]) -> dict[str, object]:
    try:
        request_json = json.loads(str(event.get("request_json") or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        request_json = {}
    try:
        response_json = json.loads(str(event.get("response_json") or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        response_json = {}
    if not isinstance(request_json, dict):
        request_json = {}
    if not isinstance(response_json, dict):
        response_json = {}
    response = response_summary(response_json)
    if not response["status"]:
        try:
            response["status"] = int(event.get("status") or 0)
        except (TypeError, ValueError):
            response["status"] = 0
    return {
        "event_id": str(event.get("event_id") or ""),
        "session_id": str(event.get("session_id") or ""),
        "captured_at": str(event.get("captured_at") or ""),
        "page_url_template": _safe_template(str(event.get("page_url") or "")),
        "request": request_summary(
            str(event.get("request_method") or ""),
            str(event.get("request_url") or ""),
            request_json,
        ),
        "response": response,
        "auth_header_present": bool(
            re.search(
                r"(?im)^\s*(?:authorization|cookie|x-api-key|x-auth-token)\s*:",
                str(request_json.get("headers") or ""),
            )
        ),
    }


def compare_responses(
    baseline: dict[str, object], observed: dict[str, object]
) -> dict[str, object]:
    base = baseline if isinstance(baseline, dict) else {}
    replay = observed if isinstance(observed, dict) else {}
    base_status = int(base.get("status") or 0)
    replay_status = int(replay.get("status") or 0)
    base_type = str(base.get("content_type") or "")
    replay_type = str(replay.get("content_type") or "")
    base_length = int(base.get("body_length") or 0)
    replay_length = int(replay.get("body_length") or 0)
    base_sha = str(base.get("body_sha256") or "")
    replay_sha = str(replay.get("body_sha256") or "")
    base_headers = set(str(item) for item in base.get("header_names") or [])
    replay_headers = set(str(item) for item in replay.get("header_names") or [])
    base_keys = set(str(item) for item in base.get("json_keys") or [])
    replay_keys = set(str(item) for item in replay.get("json_keys") or [])
    status_changed = bool(base_status and replay_status and base_status != replay_status)
    content_type_changed = bool(base_type and replay_type and base_type != replay_type)
    body_length_delta = replay_length - base_length
    body_hash_comparable = bool(base_sha and replay_sha)
    body_hash_changed = bool(
        body_hash_comparable and base_sha != replay_sha
    )
    header_names_added = sorted(replay_headers - base_headers)
    header_names_removed = sorted(base_headers - replay_headers)
    json_keys_added = sorted(replay_keys - base_keys)
    json_keys_removed = sorted(base_keys - replay_keys)
    behavior_changed = bool(
        status_changed
        or content_type_changed
        or body_hash_changed
        or (base_length and replay_length and body_length_delta != 0)
        or json_keys_added
        or json_keys_removed
    )
    return {
        "status_changed": status_changed,
        "baseline_status": base_status,
        "replay_status": replay_status,
        "content_type_changed": content_type_changed,
        "baseline_content_type": base_type,
        "replay_content_type": replay_type,
        "body_length_delta": body_length_delta,
        "body_hash_comparable": body_hash_comparable,
        "body_hash_changed": body_hash_changed,
        "header_names_added": header_names_added[:80],
        "header_names_removed": header_names_removed[:80],
        "json_keys_added": json_keys_added[:40],
        "json_keys_removed": json_keys_removed[:40],
        "behavior_changed": behavior_changed,
        "advisory_only": True,
    }


def compare_requests(
    baseline: dict[str, object], replay: dict[str, object]
) -> dict[str, object]:
    base = baseline if isinstance(baseline, dict) else {}
    replay_request = replay if isinstance(replay, dict) else {}
    base_params = set(str(item) for item in base.get("parameter_names") or [])
    replay_params = set(str(item) for item in replay_request.get("parameter_names") or [])
    return {
        "method_changed": str(base.get("method") or "") != str(replay_request.get("method") or ""),
        "origin_changed": str(base.get("origin") or "") != str(replay_request.get("origin") or ""),
        "url_template_changed": str(base.get("url_template") or "") != str(replay_request.get("url_template") or ""),
        "parameters_added": sorted(replay_params - base_params)[:40],
        "parameters_removed": sorted(base_params - replay_params)[:40],
    }


def _find_event(
    store: Store, engagement_id: str, event_id: str
) -> dict[str, object]:
    for session in store.list_browser_sessions(engagement_id):
        for event in store.list_browser_traffic(str(session["session_id"])):
            if str(event.get("event_id")) == str(event_id):
                enriched = dict(event)
                enriched.setdefault("session_id", str(session["session_id"]))
                return enriched
    raise KeyError("Captured traffic event does not exist in this Engagement")


def _existing_diff_titles(store: Store, engagement_id: str) -> set[str]:
    return {
        str(item.get("title") or "")
        for item in store.list_leads(engagement_id)
        if str(item.get("category") or "") == "TRAFFIC_BEHAVIOR_DIFF"
    }


def replay_traffic_event(
    *,
    store: Store,
    evidence_store: EvidenceStore,
    engagement_id: str,
    event_id: str,
    purpose: str,
    method: str = "",
    url: str = "",
    headers: tuple[tuple[str, str], ...] = (),
    body: bytes = b"",
    rollback_plan: str = "",
    approval_id: str | None = None,
    allow_hosts: tuple[str, ...] = (),
    local_lab: bool = False,
    executor: Callable[..., dict[str, object]] | None = None,
) -> dict[str, object]:
    """Replay one captured exchange through the shared governed live request path."""
    if store.get_engagement(engagement_id) is None:
        raise ValueError("Traffic replay requires an existing Engagement")
    event = _find_event(store, engagement_id, event_id)
    baseline = baseline_from_event(event)
    baseline_request = baseline["request"]
    assert isinstance(baseline_request, dict)
    chosen_method = str(method or baseline_request.get("method") or "").strip().upper()
    if not chosen_method:
        raise ValueError("Traffic replay requires a method")
    chosen_url = str(url or "").strip()
    if not chosen_url:
        # Refuse a redacted capture URL: replaying a placeholder would send a
        # fabricated value or the literal redaction marker.
        stored_url = event.get("request_url")
        if "[redacted]" in str(stored_url or "") or "{value}" in str(stored_url or ""):
            raise ValueError(
                "Captured URL contains redacted placeholders; supply an explicit "
                "replay URL"
            )
        chosen_url = str(stored_url or "")
    if not chosen_url:
        raise ValueError("Traffic replay requires a destination URL")
    if not str(purpose or "").strip():
        raise ValueError("Traffic replay requires a purpose")
    if not isinstance(body, (bytes, bytearray)):
        raise ValueError("Replay body must be bytes")
    body_bytes = bytes(body)
    if chosen_method in {"GET", "HEAD"} and body_bytes:
        raise ValueError("GET/HEAD replay must not carry a body")
    if chosen_method in {"POST", "PUT", "PATCH", "DELETE"} and not str(
        rollback_plan or ""
    ).strip():
        raise ValueError(
            "a recovery plan is required for state-changing replay"
        )
    # Caller-supplied session headers stay in memory only; Evidence stores names.
    replay_request = request_summary(
        chosen_method,
        chosen_url,
        {
            "headers": {
                str(name): "" for name, _ in headers if str(name).strip()
            }
        },
    )
    live = executor
    if live is None:
        from research_core.live_request import execute_live_request

        live = execute_live_request
    result = live(
        store=store,
        evidence_store=evidence_store,
        engagement_id=engagement_id,
        method=chosen_method,
        url=chosen_url,
        purpose=str(purpose),
        headers=tuple(headers),
        body=body_bytes,
        rollback_plan=str(rollback_plan or ""),
        approval_id=approval_id,
        allow_hosts=tuple(allow_hosts),
        local_lab=bool(local_lab),
    )
    payload: dict[str, object] = {
        "engagement_id": engagement_id,
        "event_id": str(event_id),
        "baseline": baseline,
        "replay_request": replay_request,
        "request_diff": compare_requests(baseline_request, replay_request),
        "live_result": {
            key: result.get(key)
            for key in (
                "status",
                "operation_id",
                "operation_class",
                "evidence_id",
                "evidence_sha256",
                "approval_id",
                "message",
                "network_request_sent",
            )
            if key in result
        },
        "network_request_sent": bool(result.get("network_request_sent")),
        "advisory_only": True,
    }
    if str(result.get("status")) != "COMPLETED" or not result.get("evidence_id"):
        # No completed exchange means no differential exists. Return the exact
        # governed refusal/approval state instead of inventing a comparison.
        payload["diff"] = None
        payload["diff_evidence_id"] = None
        payload["lead_created"] = False
        return payload
    raw_exchange = evidence_store.read_verified(
        str(result["evidence_id"]),
        accessor="traffic-replay",
        purpose="replay-differential",
    )
    try:
        exchange = json.loads(raw_exchange)
    except (TypeError, ValueError, json.JSONDecodeError):
        exchange = {}
    replay_response = response_summary(
        exchange.get("response") if isinstance(exchange, dict) else {}
    )
    replay_response["status"] = int(
        replay_response.get("status")
        or int(result.get("status_code") or 0)
        or 0
    )
    base_response = baseline.get("response")
    diff = compare_responses(
        base_response if isinstance(base_response, dict) else {},
        replay_response,
    )
    # Introduced-content token multiset: advisory, hash-only comparison against
    # the captured baseline body. Shared wrapper/menu tokens are excluded, so a
    # behavior diff is not driven solely by common framing content.
    try:
        captured_baseline_response = json.loads(
            str(event.get("response_json") or "{}")
        )
    except (TypeError, ValueError, json.JSONDecodeError):
        captured_baseline_response = {}
    if not isinstance(captured_baseline_response, dict):
        captured_baseline_response = {}
    raw_replay_response = (
        exchange.get("response") if isinstance(exchange, dict) else {}
    )
    introduced = introduced_content_diff(
        [captured_baseline_response],
        raw_replay_response if isinstance(raw_replay_response, dict) else {},
    )
    diff["introduced_content"] = {
        key: value
        for key, value in introduced.items()
        if key
        in {
            "status",
            "baseline_count",
            "baseline_vocabulary_size",
            "baseline_token_total",
            "observed_token_total",
            "introduced_token_count",
            "introduced_token_ratio",
            "introduced_token_hashes",
            "advisory_only",
            "values_retained",
        }
    }
    evidence_payload = {
        "source": "traffic-replay",
        "engagement_id": engagement_id,
        "event_id": str(event_id),
        "baseline": baseline,
        "replay_request": replay_request,
        "replay_response": replay_response,
        "diff": diff,
        "request_diff": payload["request_diff"],
        "replay_evidence_id": str(result["evidence_id"]),
        "network_request_sent": True,
        "state_changing": chosen_method in {"POST", "PUT", "PATCH", "DELETE"},
        "security_notes": (
            "Replay was executed through the shared governed live request path. "
            "Captured credentials were not replayed; caller session headers stayed "
            "in memory and only header/parameter names, statuses, content types, "
            "lengths and hashes are stored."
        ),
    }
    diff_evidence_id, _sha = evidence_store.save(
        engagement_id=engagement_id,
        evidence_type="TRAFFIC_REPLAY_DIFF",
        raw_bytes=json.dumps(evidence_payload, sort_keys=True).encode("utf-8"),
        metadata={
            "event_id": str(event_id),
            "replay_evidence_id": str(result["evidence_id"]),
            "behavior_changed": bool(diff.get("behavior_changed")),
            "source": "traffic-replay",
        },
    )
    lead_created = False
    if bool(diff.get("behavior_changed")):
        template = str(replay_request.get("url_template") or "/")
        title = f"Traffic behavior differential: {chosen_method} {template}"
        if title not in _existing_diff_titles(store, engagement_id):
            store.create_lead(
                engagement_id,
                title=title,
                fact=(
                    f"Governed replay of captured {chosen_method} {template} produced a "
                    "response differing from the captured baseline "
                    f"(status_changed={bool(diff.get('status_changed'))}, "
                    f"content_type_changed={bool(diff.get('content_type_changed'))}, "
                    f"body_length_delta={int(diff.get('body_length_delta') or 0)}). "
                    "A behavioral differential is a lead, not a vulnerability."
                ),
                category="TRAFFIC_BEHAVIOR_DIFF",
                confidence="MEDIUM",
                evidence_ids=[diff_evidence_id, str(result["evidence_id"])],
                future_use=(
                    "Review whether the observed variation indicates an authorization, "
                    "state, input validation, or caching boundary."
                ),
            )
            lead_created = True
    store.publish_event(
        engagement_id,
        event_type="TRAFFIC_REPLAY_COMPLETED",
        aggregate_type="browser_session",
        aggregate_id=str(event.get("session_id") or engagement_id),
        payload={
            "event_id": str(event_id),
            "diff_evidence_id": diff_evidence_id,
            "replay_evidence_id": str(result["evidence_id"]),
            "behavior_changed": bool(diff.get("behavior_changed")),
            "lead_created": lead_created,
            "method": chosen_method,
        },
    )
    payload.update(
        {
            "replay_response": replay_response,
            "diff": diff,
            "diff_evidence_id": diff_evidence_id,
            "lead_created": lead_created,
        }
    )
    return payload


__all__ = [
    "baseline_from_event",
    "compare_requests",
    "compare_responses",
    "replay_traffic_event",
    "request_summary",
    "response_summary",
]
