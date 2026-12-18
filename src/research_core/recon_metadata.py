"""Bounded metadata, robots, manifest, and input-surface analysis for Recon.

This module parses already-observed HTTP response bodies locally. It never
issues a request, never submits a form, and records only names, types, methods,
same-origin paths, and counts -- never input values, form values, cookies, or
response secrets.
"""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

MAX_METADATA_BODY_CHARS = 200_000
MAX_ITEMS = 80
MAX_FORMS = 30
MAX_ROBOTS_LINES = 120
MAX_MANIFEST_ROUTES = 30
_SENSITIVE_DISALLOW = re.compile(
    r"(?i)(admin|backup|internal|debug|private|config|secret|token|api|"
    r"credentials|dump|export|staff|manage|console)"
)
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_VALID_METHOD = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"})
_CSRF_NAME = re.compile(r"(?i)(csrf|xsrf|authenticity|_token|requestverification)")


def _clean(value: object, *, limit: int = 120) -> str:
    return "".join(
        character
        for character in str(value or "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )[:limit]


def _same_origin_path(value: object, origin: str, base_url: str = "") -> str:
    raw = _clean(value, limit=2048)
    if not raw:
        return ""
    try:
        target = urljoin(base_url or origin + "/", raw)
        split = urlsplit(target)
    except ValueError:
        return ""
    if split.scheme not in {"http", "https"}:
        return ""
    origin_split = urlsplit(origin)
    if (split.hostname or "").lower() != (origin_split.hostname or "").lower():
        return ""
    if split.port != origin_split.port:
        return ""
    return (split.path or "/")[:1024]


class _ReconHtmlParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, object]] = []
        self.inputs: list[dict[str, object]] = []
        self.links: list[str] = []
        self.scripts: list[str] = []
        self.meta_names: list[str] = []
        self.generator = ""
        self.manifest_path = ""
        self.base_path = ""
        self._current_form: dict[str, object] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = str(tag or "").lower()
        mapping = {str(key).lower(): (value or "") for key, value in attrs}
        if name == "form":
            action = mapping.get("action", "")
            method = _clean(mapping.get("method") or "GET", limit=12).upper() or "GET"
            if method not in _VALID_METHOD:
                method = "GET"
            self._current_form = {
                "action": action,
                "method": method,
                "inputs": [],
            }
            if len(self.forms) < MAX_FORMS:
                self.forms.append(self._current_form)
        elif name in {"input", "select", "textarea", "button"}:
            field_name = _clean(mapping.get("name") or mapping.get("id"), limit=80)
            input_type = _clean(
                mapping.get("type") or ("textarea" if name == "textarea" else name),
                limit=24,
            ).lower()
            if field_name:
                entry = {
                    "name": field_name,
                    "type": input_type,
                    "required": "required" in mapping,
                }
                if len(self.inputs) < MAX_ITEMS:
                    self.inputs.append(entry)
                if self._current_form is not None:
                    form_inputs = self._current_form["inputs"]
                    assert isinstance(form_inputs, list)
                    if len(form_inputs) < 60:
                        form_inputs.append(entry)
        elif name == "a" or name == "area":
            href = mapping.get("href", "")
            if href and len(self.links) < MAX_ITEMS:
                self.links.append(href)
        elif name == "link":
            rel = mapping.get("rel", "").lower()
            href = mapping.get("href", "")
            if href and len(self.links) < MAX_ITEMS:
                self.links.append(href)
            if "manifest" in rel.split() and not self.manifest_path:
                self.manifest_path = href
        elif name == "script":
            src = mapping.get("src", "")
            if src and len(self.scripts) < MAX_ITEMS:
                self.scripts.append(src)
        elif name == "meta":
            meta_name = _clean(mapping.get("name") or mapping.get("property"), limit=60).lower()
            if meta_name and meta_name not in self.meta_names and len(self.meta_names) < MAX_ITEMS:
                self.meta_names.append(meta_name)
            if meta_name == "generator":
                self.generator = _clean(mapping.get("content"), limit=80)
        elif name == "base":
            href = mapping.get("href", "")
            if href:
                self.base_path = href

    def handle_endtag(self, tag: str) -> None:
        if str(tag or "").lower() == "form":
            self._current_form = None


def _analyze_html(text: str, *, origin: str, url: str) -> dict[str, object]:
    parser = _ReconHtmlParser()
    try:
        parser.feed(text[:MAX_METADATA_BODY_CHARS])
        parser.close()
    except Exception:
        pass
    forms: list[dict[str, object]] = []
    for raw_form in parser.forms[:MAX_FORMS]:
        action_raw = str(raw_form.get("action") or "")
        action_path = (
            _same_origin_path(action_raw, origin, base_url=url) if action_raw else urlsplit(url).path or "/"
        )
        off_origin = bool(action_raw) and not action_path
        method = str(raw_form.get("method") or "GET")
        inputs = list(raw_form.get("inputs") or [])[:60]
        input_names = [str(item["name"]) for item in inputs]
        state_changing = method in _STATE_CHANGING
        risks: list[str] = []
        if state_changing:
            risks.append("state_changing_form")
        if any(str(item["type"]) == "password" for item in inputs):
            risks.append("password_form")
        if any(str(item["type"]) == "file" for item in inputs):
            risks.append("file_upload_form")
        if off_origin:
            risks.append("cross_origin_action")
        if state_changing and not any(_CSRF_NAME.search(name) for name in input_names):
            risks.append("no_csrf_token_candidate")
        if method == "GET" and "password_form" in risks:
            risks.append("password_get_form")
        forms.append(
            {
                "action_path": action_path,
                "off_origin_action": off_origin,
                "method": method,
                "state_changing_method": state_changing,
                "input_names": input_names,
                "risk_indicators": sorted(risks),
            }
        )
    links: list[str] = []
    for raw_link in parser.links:
        path = _same_origin_path(raw_link, origin, base_url=url)
        if path and path not in links and len(links) < MAX_ITEMS:
            links.append(path)
    inputs: list[dict[str, object]] = []
    seen_inputs: set[tuple[str, str]] = set()
    for item in parser.inputs[:MAX_ITEMS]:
        key = (str(item["name"]).lower(), str(item["type"]))
        if key in seen_inputs:
            continue
        seen_inputs.add(key)
        inputs.append(item)
    return {
        "kind": "html",
        "forms": forms,
        "inputs": inputs,
        "links": links,
        "scripts": [
            path
            for raw in parser.scripts[:MAX_ITEMS]
            if (path := _same_origin_path(raw, origin, base_url=url))
        ][:MAX_ITEMS],
        "meta_names": parser.meta_names[:MAX_ITEMS],
        "generator": parser.generator,
        "manifest_path": _same_origin_path(
            parser.manifest_path, origin, base_url=url
        )
        if parser.manifest_path
        else "",
        "base_path": _same_origin_path(parser.base_path, origin, base_url=url)
        if parser.base_path
        else "",
        "summary": {
            "form_count": len(forms),
            "state_changing_form_count": sum(
                1 for form in forms if form["state_changing_method"]
            ),
            "input_count": len(inputs),
            "link_count": len(links),
            "script_count": len(parser.scripts),
            "has_password_form": any(
                "password_form" in form["risk_indicators"] for form in forms
            ),
            "has_file_form": any(
                "file_upload_form" in form["risk_indicators"] for form in forms
            ),
            "has_cross_origin_form": any(
                "cross_origin_action" in form["risk_indicators"] for form in forms
            ),
        },
    }


def _analyze_robots(text: str) -> dict[str, object]:
    allow: list[str] = []
    disallow: list[str] = []
    sitemaps: list[str] = []
    crawl_delay = ""
    user_agents: list[str] = []
    for raw_line in text.splitlines()[:MAX_ROBOTS_LINES]:
        line = raw_line.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        value = _clean(value, limit=512)
        if not value:
            continue
        if key == "disallow":
            if value not in disallow and len(disallow) < MAX_ITEMS:
                disallow.append(value)
        elif key == "allow":
            if value not in allow and len(allow) < MAX_ITEMS:
                allow.append(value)
        elif key == "sitemap":
            safe = value if value.startswith(("http://", "https://")) else "/" + value.lstrip("/")
            if safe not in sitemaps and len(sitemaps) < 20:
                sitemaps.append(safe[:512])
        elif key == "crawl-delay":
            crawl_delay = value[:16]
        elif key == "user-agent":
            if value not in user_agents and len(user_agents) < 20:
                user_agents.append(value)
    sensitive_disallow = [
        path for path in disallow if _SENSITIVE_DISALLOW.search(path)
    ]
    return {
        "kind": "robots",
        "allow": allow,
        "disallow": disallow,
        "sitemaps": sitemaps,
        "crawl_delay": crawl_delay,
        "user_agents": user_agents,
        "sensitive_disallow": sensitive_disallow[:40],
        "summary": {
            "allow_count": len(allow),
            "disallow_count": len(disallow),
            "sitemap_count": len(sitemaps),
            "sensitive_disallow_count": len(sensitive_disallow),
        },
    }


def _analyze_manifest(document: dict, *, origin: str, url: str) -> dict[str, object]:
    routes: list[str] = []

    def add_route(value: object) -> None:
        if not isinstance(value, str) or len(routes) >= MAX_MANIFEST_ROUTES:
            return
        path = _same_origin_path(value, origin, base_url=url)
        if path and path not in routes:
            routes.append(path)

    add_route(document.get("start_url"))
    add_route(document.get("scope"))
    icons = document.get("icons")
    shortcuts = document.get("shortcuts")
    shortcut_urls: list[str] = []
    if isinstance(shortcuts, list):
        for shortcut in shortcuts[:20]:
            if isinstance(shortcut, dict) and isinstance(shortcut.get("url"), str):
                path = _same_origin_path(shortcut["url"], origin, base_url=url)
                if path:
                    shortcut_urls.append(path)
                    add_route(path)
    return {
        "kind": "manifest",
        "name": _clean(document.get("name") or document.get("short_name"), limit=120),
        "display": _clean(document.get("display"), limit=32),
        "start_url_path": _same_origin_path(
            document.get("start_url"), origin, base_url=url
        )
        if isinstance(document.get("start_url"), str)
        else "",
        "scope_path": _same_origin_path(
            document.get("scope"), origin, base_url=url
        )
        if isinstance(document.get("scope"), str)
        else "",
        "icon_count": len(icons) if isinstance(icons, list) else 0,
        "shortcut_urls": shortcut_urls[:20],
        "routes": routes,
        "summary": {
            "routes": len(routes),
            "icons": len(icons) if isinstance(icons, list) else 0,
            "shortcuts": len(shortcuts) if isinstance(shortcuts, list) else 0,
        },
    }


def _analyze_openapi_document(document: dict, *, origin: str, url: str) -> dict[str, object]:
    from research_core.api_intelligence import ApiSchemaError, analyze_openapi_schema

    try:
        analysis = analyze_openapi_schema(document, base_url="")
    except ApiSchemaError:
        return {}
    except Exception:
        return {}
    if origin and not analysis.get("base_url"):
        analysis["base_url"] = origin
    return {
        "kind": "openapi_document",
        "title": analysis.get("title", ""),
        "api_version": analysis.get("api_version", ""),
        "spec_version": analysis.get("spec_version", ""),
        "operation_count": analysis.get("operation_count", 0),
        "summary": analysis.get("summary", {}),
        "operations": analysis.get("operations", [])[:100],
        "security_schemes": analysis.get("security_schemes", {}),
        "resource_relationships": analysis.get("resource_relationships", [])[:60],
        "servers": analysis.get("servers", [])[:10],
    }


def analyze_recon_metadata(
    response: dict, *, url: str = "", origin: str = ""
) -> dict[str, object]:
    """Classify and summarize response metadata without retaining secret values."""
    if not isinstance(response, dict):
        return {}
    body = response.get("body")
    if isinstance(body, bytes):
        text = body[:MAX_METADATA_BODY_CHARS].decode("utf-8", errors="replace")
    elif isinstance(body, str):
        text = body[:MAX_METADATA_BODY_CHARS]
    else:
        text = ""
    if not text.strip():
        return {}
    headers = response.get("headers")
    content_type = ""
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                content_type = str(value).split(";", 1)[0].strip().lower()
                break
    path = urlsplit(url or "").path or "/"
    stripped = text.lstrip()
    lowered = stripped[:4096].lower()
    if path.endswith("/robots.txt") or lowered.startswith(("user-agent:", "disallow:", "allow:")):
        return _analyze_robots(text)
    if stripped.startswith("{"):
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            document = None
        if isinstance(document, dict):
            if path.endswith("openapi.json") or path.endswith("swagger.json") or (
                isinstance(document.get("paths"), dict)
                and any(key in document for key in ("openapi", "swagger", "paths"))
            ):
                analyzed = _analyze_openapi_document(document, origin=origin, url=url)
                if analyzed:
                    return analyzed
            if (
                path.endswith("manifest.json")
                or content_type == "application/manifest+json"
                or "start_url" in document
                and ("icons" in document or "display" in document)
            ):
                return _analyze_manifest(document, origin=origin, url=url)
    if lowered.startswith(("<!doctype html", "<html", "<form", "<head")) or (
        "<html" in lowered[:1024] or "<form" in lowered[:1024]
    ):
        return _analyze_html(text, origin=origin, url=url)
    return {}


def record_recon_metadata(
    store: object,
    engagement_id: str,
    metadata: dict[str, object],
    *,
    evidence_id: str,
    url: str,
) -> dict[str, int]:
    """Create bounded discovery Leads from metadata without claiming findings."""
    if not isinstance(metadata, dict):
        return {"leads_created": 0}
    existing_titles = {
        str(item.get("title") or "") for item in store.list_leads(engagement_id)  # type: ignore[attr-defined]
    }
    created = 0

    def push(title: str, fact: str, category: str, future_use: str) -> None:
        nonlocal created
        if title in existing_titles or created >= 20:
            return
        store.create_lead(  # type: ignore[attr-defined]
            engagement_id,
            title=title[:160],
            fact=fact[:1500],
            category=category,
            confidence="LOW",
            evidence_ids=[evidence_id],
            future_use=future_use[:500],
        )
        existing_titles.add(title)
        created += 1

    kind = str(metadata.get("kind") or "")
    summary = metadata.get("summary") if isinstance(metadata.get("summary"), dict) else {}
    if kind == "html":
        forms = metadata.get("forms") if isinstance(metadata.get("forms"), list) else []
        if forms:
            push(
                f"Input surface observed: {int(summary.get('form_count') or len(forms))} form(s) at {urlsplit(url).path or '/'}",
                (
                    f"Observed {int(summary.get('form_count') or len(forms))} HTML form(s), "
                    f"{int(summary.get('state_changing_form_count') or 0)} state-changing, "
                    f"and {int(summary.get('input_count') or 0)} input(s). Forms were not submitted; values were not retained."
                ),
                "RECON_INPUT_SURFACE",
                "Model input parameters and state-changing workflow controls through the Feature lifecycle.",
            )
        manifest_path = str(metadata.get("manifest_path") or "")
        if manifest_path:
            push(
                f"Web manifest referenced: {manifest_path}",
                f"The page references a same-origin web manifest at {manifest_path}; the manifest was not automatically fetched.",
                "RECON_WEB_MANIFEST",
                "Review manifest-declared routes and application metadata during discovery.",
            )
    elif kind == "robots":
        for path in (metadata.get("sensitive_disallow") or [])[:8]:
            push(
                f"Robots policy declares sensitive-looking path: {path}",
                (
                    f"robots.txt declares Disallow: {path}. This is the target's published policy, "
                    "not an observed endpoint and not a vulnerability."
                ),
                "ROBOTS_DECLARED_PATH",
                "Consider whether this declared path is in scope and worth read-only discovery.",
            )
    elif kind == "manifest":
        for path in (metadata.get("routes") or [])[:10]:
            push(
                f"Web manifest declares route: {path}",
                f"manifest.json declares same-origin route {path}; it has not been fetched.",
                "WEB_MANIFEST_ROUTE",
                "Treat as a candidate route for bounded discovery.",
            )
    elif kind == "openapi_document":
        push(
            f"OpenAPI document observed: {str(metadata.get('title') or 'schema')}",
            (
                f"An OpenAPI document was observed with {int(metadata.get('operation_count') or 0)} "
                "documented operation(s). Operations are documentation, not tested endpoints."
            ),
            "OPENAPI_DOCUMENT_OBSERVED",
            "Import or review the schema operations through API intelligence.",
        )
    return {"leads_created": created}


__all__ = ["analyze_recon_metadata", "record_recon_metadata"]
