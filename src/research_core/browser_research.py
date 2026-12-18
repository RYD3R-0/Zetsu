"""Passive browser research modeling from rendered observations and traffic.

Consumes a sanitized browser observation (rendered pages, links, forms, input
metadata, console/network text, captured traffic) and produces a bounded model of
navigation, forms, input surfaces, dynamic routes, API calls, and multi-step
workflows. It never executes target code, never submits a form, never invents a
request, and never stores input values. Active browser testing remains governed
by the existing read-only/approval-bound execution paths.
"""
from __future__ import annotations

import hashlib
import json
import re
from urllib.parse import urljoin, urlsplit

from research_core.traffic_analysis import normalize_endpoint

MAX_PAGES = 40
MAX_FORMS = 60
MAX_INPUTS = 240
MAX_ROUTES = 120
MAX_API_CALLS = 120
MAX_WORKFLOW_STEPS = 120
MAX_LINKS = 120
STATIC_SUFFIXES = frozenset(
    {
        ".css",
        ".js",
        ".mjs",
        ".map",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
        ".avif",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".otf",
        ".eot",
        ".mp4",
        ".webm",
        ".mp3",
        ".pdf",
        ".zip",
        ".gz",
    }
)
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CSRF_NAME = re.compile(r"(?i)(csrf|xsrf|authenticity|_token|requestverification)")
_PASSWORD_TYPE = re.compile(r"(?i)^password$")
_FILE_TYPE = re.compile(r"(?i)^file$")
_SENSITIVE_VALUE_KEY = re.compile(r"(?i)^(value|defaultvalue|content|text|innertext|token|cookie)$")
_VALID_METHOD = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})


def _clean(value: object, *, limit: int = 160) -> str:
    return "".join(
        character
        for character in str(value or "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )[:limit]


def _same_origin_path(url: object, origin: str, base_url: str = "") -> str:
    """Return a same-origin path (query stripped) or empty for off-origin URLs."""
    raw = _clean(url, limit=2048)
    if not raw or raw == "external-origin-action":
        return ""
    target = urljoin(base_url or origin + "/", raw) if raw.startswith(("//", "/", "./", "../")) else raw
    try:
        split = urlsplit(target)
    except ValueError:
        return ""
    if split.scheme not in {"http", "https"}:
        if raw.startswith("/") and not raw.startswith("//"):
            return raw.split("?", 1)[0].split("#", 1)[0][:1024] or "/"
        return ""
    origin_split = urlsplit(origin)
    if (split.hostname or "").lower() != (origin_split.hostname or "").lower():
        return ""
    if split.port != origin_split.port:
        return ""
    return (split.path or "/")[:1024]


def _input_entry(raw: object) -> dict[str, object] | None:
    if isinstance(raw, str):
        name = _clean(raw, limit=80)
        return {"name": name, "type": "text", "required": False} if name else None
    if not isinstance(raw, dict):
        return None
    name = _clean(raw.get("name") or raw.get("id"), limit=80)
    if not name:
        return None
    input_type = _clean(raw.get("type") or "text", limit=24).lower() or "text"
    entry: dict[str, object] = {
        "name": name,
        "type": input_type[:24],
        "required": bool(raw.get("required")),
    }
    autocomplete = _clean(raw.get("autocomplete"), limit=32).lower()
    if autocomplete and autocomplete != "off":
        entry["autocomplete"] = autocomplete
    return entry


def _form_entry(
    raw: object,
    *,
    origin: str,
    base_url: str,
    inputs_seen: dict[tuple[str, str], dict[str, object]],
) -> dict[str, object] | None:
    if not isinstance(raw, dict):
        return None
    action_raw = str(raw.get("action") or raw.get("action_url") or "")
    action_path = (
        _same_origin_path(action_raw, origin, base_url=base_url)
        if action_raw
        else base_url.split("?", 1)[0]
    )
    off_origin = bool(action_raw) and not action_path
    if not action_path and not off_origin:
        action_path = (urlsplit(base_url).path if base_url else "/") or "/"
    if off_origin:
        action_path = ""
    method = _clean(raw.get("method") or "GET", limit=12).upper() or "GET"
    if method not in _VALID_METHOD:
        method = "GET"
    raw_inputs = raw.get("inputs") if isinstance(raw.get("inputs"), list) else raw.get("fields") or []
    inputs: list[dict[str, object]] = []
    password_input = False
    file_input = False
    csrf_candidate = False
    for raw_input in raw_inputs[:60]:
        entry = _input_entry(raw_input)
        if entry is None:
            continue
        name = str(entry["name"])
        input_type = str(entry["type"])
        if _PASSWORD_TYPE.match(input_type):
            password_input = True
        if _FILE_TYPE.match(input_type):
            file_input = True
        if _CSRF_NAME.search(name):
            csrf_candidate = True
        inputs.append(entry)
        key = (name.lower(), input_type)
        if key not in inputs_seen and len(inputs_seen) < MAX_INPUTS:
            inputs_seen[key] = {
                "name": name,
                "type": input_type,
                "required": bool(entry.get("required")),
                "sources": ["form"],
            }
        elif key in inputs_seen and "form" not in inputs_seen[key]["sources"]:
            inputs_seen[key]["sources"].append("form")
    state_changing = method in _STATE_CHANGING
    risks: list[str] = []
    if state_changing:
        risks.append("state_changing_form")
    if password_input:
        risks.append("password_form")
    if file_input:
        risks.append("file_upload_form")
    if off_origin:
        risks.append("cross_origin_action")
    if state_changing and not csrf_candidate:
        risks.append("no_csrf_token_candidate")
    if method == "GET" and password_input:
        risks.append("password_get_form")
    return {
        "action_path": action_path,
        "off_origin_action": off_origin,
        "method": method,
        "state_changing_method": state_changing,
        "input_names": [str(entry["name"]) for entry in inputs][:60],
        "inputs": inputs,
        "risk_indicators": sorted(risks),
    }


def analyze_browser_observation(
    payload: dict[str, object], *, origin: str
) -> dict[str, object]:
    """Build a bounded passive browser research model from captured fields."""
    if not isinstance(payload, dict):
        payload = {}
    origin = str(origin or "").rstrip("/")
    pages_raw = payload.get("pages")
    if not isinstance(pages_raw, list) or not pages_raw:
        pages_raw = [
            {
                "url": payload.get("url") or "/",
                "title": payload.get("title") or "",
                "text": payload.get("text") or "",
                "snapshot": payload.get("snapshot") or "",
                "links": payload.get("links") or [],
                "forms": payload.get("forms") or [],
                "inputs": payload.get("inputs") or [],
            }
        ]
    pages: list[dict[str, object]] = []
    forms: list[dict[str, object]] = []
    inputs_seen: dict[tuple[str, str], dict[str, object]] = {}
    routes: dict[str, list[str]] = {}
    links_seen: set[str] = set()
    for raw_page in pages_raw[:MAX_PAGES]:
        if not isinstance(raw_page, dict):
            continue
        page_url = _same_origin_path(
            raw_page.get("url") or payload.get("url") or "/", origin
        ) or "/"
        page = {
            "path": page_url,
            "title": _clean(raw_page.get("title"), limit=120),
            "text_length": len(str(raw_page.get("text") or "")),
            "link_count": 0,
            "form_count": 0,
            "input_count": 0,
        }
        raw_links = raw_page.get("links") if isinstance(raw_page.get("links"), list) else []
        page_links: list[str] = []
        for raw_link in raw_links[:MAX_LINKS]:
            link_path = _same_origin_path(
                raw_link.get("href") if isinstance(raw_link, dict) else raw_link,
                origin,
                base_url=origin + page_url,
            )
            if not link_path:
                continue
            if any(link_path.lower().endswith(suffix) for suffix in STATIC_SUFFIXES):
                continue
            if link_path not in page_links:
                page_links.append(link_path)
            if link_path not in routes:
                routes[link_path] = ["link"]
            elif "link" not in routes[link_path]:
                routes[link_path].append("link")
            if link_path not in links_seen and len(links_seen) < MAX_LINKS:
                links_seen.add(link_path)
        page["link_count"] = len(page_links)
        raw_forms = raw_page.get("forms") if isinstance(raw_page.get("forms"), list) else []
        for raw_form in raw_forms[:MAX_FORMS]:
            if len(forms) >= MAX_FORMS:
                break
            form = _form_entry(
                raw_form,
                origin=origin,
                base_url=origin + page_url,
                inputs_seen=inputs_seen,
            )
            if form is None:
                continue
            forms.append(form)
            page["form_count"] = int(page["form_count"]) + 1
            action_path = str(form["action_path"])
            if action_path:
                if action_path not in routes:
                    routes[action_path] = ["form_action"]
                elif "form_action" not in routes[action_path]:
                    routes[action_path].append("form_action")
        raw_inputs = raw_page.get("inputs") if isinstance(raw_page.get("inputs"), list) else []
        for raw_input in raw_inputs[:MAX_INPUTS]:
            entry = _input_entry(raw_input)
            if entry is None:
                continue
            key = (str(entry["name"]).lower(), str(entry["type"]))
            if key not in inputs_seen and len(inputs_seen) < MAX_INPUTS:
                inputs_seen[key] = {
                    "name": str(entry["name"]),
                    "type": str(entry["type"]),
                    "required": bool(entry.get("required")),
                    "sources": ["page"],
                }
            elif key in inputs_seen and "page" not in inputs_seen[key]["sources"]:
                inputs_seen[key]["sources"].append("page")
            page["input_count"] = int(page["input_count"]) + 1
        if page_url not in routes:
            routes[page_url] = ["page"]
        elif "page" not in routes[page_url]:
            routes[page_url].append("page")
        pages.append(page)
    api_calls: list[dict[str, object]] = []
    api_seen: dict[tuple[str, str], dict[str, object]] = {}
    workflow_steps: list[dict[str, object]] = []
    raw_traffic = payload.get("traffic") if isinstance(payload.get("traffic"), list) else []
    state_changing_observed = 0
    for item in raw_traffic[:MAX_WORKFLOW_STEPS]:
        if not isinstance(item, dict):
            continue
        method = _clean(item.get("method") or "GET", limit=12).upper() or "GET"
        if method not in _VALID_METHOD:
            continue
        target_raw = str(item.get("url") or "")
        base_url = str(
            payload.get("url")
            or (pages[0]["path"] if pages else "/")
            or "/"
        )
        if base_url.startswith("/"):
            base_url = origin + base_url
        path = _same_origin_path(target_raw, origin, base_url=base_url)
        if not path:
            continue
        try:
            status = int(item.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        template = normalize_endpoint(
            origin + path
            + (f"?{urlsplit(target_raw).query}" if "?" in target_raw else "")
        )
        state_changing = method in _STATE_CHANGING
        if state_changing:
            state_changing_observed += 1
        key = (method, template)
        entry = api_seen.get(key)
        if entry is None and len(api_calls) < MAX_API_CALLS:
            entry = {
                "method": method,
                "template": template,
                "statuses": [],
                "state_changing": state_changing,
                "count": 0,
            }
            api_seen[key] = entry
            api_calls.append(entry)
        if entry is not None:
            entry["count"] = int(entry["count"]) + 1
            if status and status not in entry["statuses"]:  # type: ignore[operator]
                entry["statuses"].append(status)  # type: ignore[union-attr]
        if len(workflow_steps) < MAX_WORKFLOW_STEPS:
            workflow_steps.append(
                {
                    "order": len(workflow_steps) + 1,
                    "method": method,
                    "template": template,
                    "status": status,
                    "state_changing_method": state_changing,
                    "initiator": _clean(item.get("initiator") or "browser", limit=32),
                }
            )
    observed_routes = sorted(routes)
    form_actions = sorted(
        {str(form["action_path"]) for form in forms if form.get("action_path")}
    )
    state_changing_forms = [form for form in forms if form["state_changing_method"]]
    workflows = [
        {
            "kind": "OBSERVED_BROWSER_SESSION",
            "pages": [str(page["path"]) for page in pages][:MAX_PAGES],
            "form_actions": form_actions[:MAX_FORMS],
            "traffic_steps": workflow_steps[:MAX_WORKFLOW_STEPS],
            "observed_state_changing_requests": state_changing_observed,
            "multi_step": len(workflow_steps) >= 2 or len(pages) >= 2,
        }
    ] if (pages or workflow_steps or forms) else []
    model: dict[str, object] = {
        "schema_version": 1,
        "source": "browser-research-model",
        "origin": origin,
        "pages": pages,
        "forms": forms,
        "input_surfaces": [inputs_seen[key] for key in sorted(inputs_seen)],
        "dynamic_routes": [
            {"path": path, "sources": sorted(routes[path])}
            for path in observed_routes[:MAX_ROUTES]
        ],
        "api_calls": api_calls,
        "workflows": workflows,
        "summary": {
            "pages": len(pages),
            "forms": len(forms),
            "state_changing_forms": len(state_changing_forms),
            "input_surfaces": len(inputs_seen),
            "dynamic_routes": len(observed_routes),
            "api_calls": len(api_calls),
            "workflows": len(workflows),
            "observed_state_changing_requests": state_changing_observed,
        },
        "limitations": [
            "Passive rendered observation: forms were not submitted and active "
            "client-side testing requires the governed approval-bound path.",
            "Input values and response bodies are never stored in the model.",
        ],
    }
    digest = hashlib.sha256(
        json.dumps(
            {
                "origin": origin,
                "pages": pages,
                "forms": forms,
                "inputs": model["input_surfaces"],
                "routes": model["dynamic_routes"],
                "api_calls": api_calls,
                "workflows": workflows,
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    model["model_sha256"] = digest
    return model


def record_browser_research(
    store: object,
    evidence_store: object,
    engagement_id: str,
    model: dict[str, object],
    *,
    browser_evidence_id: str,
) -> dict[str, object]:
    """Persist browser research Evidence and discovery Leads (no findings)."""
    raw = json.dumps(model, sort_keys=True).encode("utf-8")
    model_evidence_id, _sha = evidence_store.save(  # type: ignore[attr-defined]
        engagement_id=engagement_id,
        evidence_type="BROWSER_RESEARCH_MODEL",
        raw_bytes=raw,
        metadata={
            "origin": str(model.get("origin") or ""),
            "model_sha256": str(model.get("model_sha256") or ""),
            "source": "browser-research",
        },
    )
    existing_titles = {
        str(item.get("title") or "") for item in store.list_leads(engagement_id)  # type: ignore[attr-defined]
    }
    evidence_ids = list(
        dict.fromkeys([str(browser_evidence_id), model_evidence_id])
    )
    created = 0

    def push(title: str, fact: str, category: str, confidence: str, future_use: str) -> None:
        nonlocal created
        if title in existing_titles or created >= 30:
            return
        store.create_lead(  # type: ignore[attr-defined]
            engagement_id,
            title=title[:160],
            fact=fact[:1500],
            category=category,
            confidence=confidence,
            evidence_ids=evidence_ids,
            future_use=future_use[:500],
        )
        existing_titles.add(title)
        created += 1

    summary = model.get("summary") if isinstance(model.get("summary"), dict) else {}
    forms = model.get("forms") if isinstance(model.get("forms"), list) else []
    stateful_forms = [
        form for form in forms if isinstance(form, dict) and form.get("state_changing_method")
    ]
    if forms:
        push(
            f"Browser research lead: form surfaces ({int(summary.get('forms') or 0)})",
            (
                f"Rendered browser observation recorded {int(summary.get('forms') or 0)} "
                f"form(s), including {int(summary.get('state_changing_forms') or 0)} "
                "state-changing form(s) and "
                f"{int(summary.get('input_surfaces') or 0)} input surface(s). "
                "No form was submitted."
            ),
            "BROWSER_FORM_SURFACE",
            "MEDIUM" if stateful_forms else "LOW",
            "Model multi-step form workflows and test CSRF/input boundaries under approval.",
        )
    routes = model.get("dynamic_routes") if isinstance(model.get("dynamic_routes"), list) else []
    if routes:
        push(
            f"Browser research lead: dynamic routes ({len(routes)})",
            (
                f"Rendered browser observation discovered {len(routes)} same-origin "
                "route/form action path(s) from links, pages, and form metadata."
            ),
            "BROWSER_DYNAMIC_ROUTE",
            "LOW",
            "Investigate dynamic client routes and their backing API calls through the Feature lifecycle.",
        )
    api_calls = model.get("api_calls") if isinstance(model.get("api_calls"), list) else []
    if api_calls:
        push(
            f"Browser research lead: browser API calls ({len(api_calls)})",
            (
                f"Browser session captured {len(api_calls)} API endpoint template(s); "
                f"{int(summary.get('observed_state_changing_requests') or 0)} "
                "state-changing request(s) were observed during normal browser activity."
            ),
            "BROWSER_API_DISCOVERY",
            "MEDIUM" if int(summary.get("observed_state_changing_requests") or 0) else "LOW",
            "Feed browser-observed API templates into API schema correlation and investigation.",
        )
    workflows = model.get("workflows") if isinstance(model.get("workflows"), list) else []
    if workflows:
        push(
            f"Browser research lead: multi-step workflows ({len(workflows)})",
            (
                "Browser research modeled the observed navigation and request sequence "
                "as a reproducible workflow with page, form, and API steps."
            ),
            "BROWSER_WORKFLOW",
            "LOW",
            "Use the workflow model to select stateful, CSRF, and cross-step authorization hypotheses.",
        )
    return {
        "model_evidence_id": model_evidence_id,
        "leads_created": created,
        "evidence_ids": evidence_ids,
        "model_sha256": str(model.get("model_sha256") or ""),
        "summary": summary,
    }


__all__ = [
    "analyze_browser_observation",
    "record_browser_research",
]
