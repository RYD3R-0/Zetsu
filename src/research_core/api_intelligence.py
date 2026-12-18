"""Evidence-backed API intelligence for offline schemas and observed traffic.

This module turns OpenAPI/Swagger and GraphQL schema artefacts into a bounded
operation/security/relationship model, correlates that model with observed
endpoint templates/traffic, persists scrubbed Evidence, creates discovery
Leads and edges, and exposes testable hypothesis candidates to the existing
HypothesisEngine. It never performs network I/O and never executes schema
content. All parsing is local and bounded; secret-shaped server credentials
and schema sample values are not retained.

Live execution (including authorized GraphQL introspection) still goes through
the single Execution Authority and policy/approval path. This module only
analyses artifacts the researcher supplied or responses already captured.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from research_core.domain import ScopeStatus, parse_target_url
from research_core.entities import AssetEligibility, AssetKind, AssetScopeStatus
from research_core.policy import classify_scope_status
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import EvidenceStore, Store

API_INTELLIGENCE_SCHEMA_VERSION = 1
MAX_SCHEMA_BYTES = 5 * 1024 * 1024
MAX_OPERATIONS = 400
MAX_GRAPHQL_TYPES = 250
MAX_FIELDS_PER_TYPE = 80
MAX_PARAMETERS = 64
MAX_SERVERS = 20
MAX_RESPONSE_CODES = 12
MAX_RELATIONSHIPS = 120
MAX_DIFFERENTIALS = 120
MAX_API_LEADS = 60

_OPENAPI_METHODS = (
    "get",
    "head",
    "post",
    "put",
    "patch",
    "delete",
    "options",
    "trace",
)
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_AUTH_PARAM_NAMES = frozenset(
    {
        "token",
        "access_token",
        "accesstoken",
        "api_key",
        "apikey",
        "api-key",
        "key",
        "secret",
        "client_secret",
        "password",
        "sig",
        "signature",
        "auth",
        "authorization",
        "x-api-key",
        "session",
        "session_id",
        "jwt",
    }
)
_SENSITIVE_FIELD = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|ssn|social_security|"
    r"credit[_-]?card|card[_-]?number|cvv|cvc|private[_-]?key|session[_-]?id|"
    r"cookie|hash|salt|otp|mfa[_-]?code|recovery[_-]?code)"
)
_PRIVILEGED_FIELD = re.compile(
    r"(?i)^(?:role|roles|is_admin|isadmin|admin|owner_id|owner|tenant_id|tenant|"
    r"permissions|privileges|verified|email_verified|is_verified|balance|credits|"
    r"status|active|plan|price|amount|discount|approved|is_staff|superuser)$"
)
_REDIRECT_PARAM = re.compile(
    r"(?i)^(?:next|redirect(?:_?(?:uri|url))?|return(?:_?(?:to|url))?|"
    r"callback(?:_?(?:url|uri))?|continue|destination|target|fetch|proxy|"
    r"webhook|(?:avatar|image|file|source|url|uri)(?:_?(?:url|uri))?)$"
)
_FILE_PARAM = re.compile(
    r"(?i)^(?:file|files|upload|uploads|attachment|attachments|image|avatar|"
    r"document|media|import|backup|archive)$"
)
_ENV_HINT = re.compile(
    r"(?i)(prod|production|stage|staging|preprod|dev|development|test|qa|uat|"
    r"local|sandbox|demo)"
)
_PATH_PARAM = re.compile(r"\{([^{}]{1,80})\}")
_VERSION_SEGMENT = re.compile(r"(?i)^v\d+(?:\.\d+)?$")
_GRAPHQL_AUTH_DIRECTIVE = re.compile(
    r"(?i)(auth|role|permission|require|scope|admin|private|logged|allowed|"
    r"policy|guard|public)"
)
_GRAPHQL_SDL_MARKER = re.compile(
    r"(?m)^\s*(?:schema\s*\{|(?:extend\s+)?(?:type|interface|input|enum|"
    r"scalar|union|directive)\b)"
)
_GRAPHQL_DIRECTIVE_DEF_MARKER = re.compile(r"(?m)^\s*directive\s+@")
_OPENAPI_MARKERS = ("openapi", "swagger", "paths")


class ApiSchemaError(ValueError):
    """Raised when an API schema artefact cannot be safely analysed."""


def _clean(value: object, *, limit: int = 160) -> str:
    text = "".join(
        character
        for character in str(value or "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )
    return text[:limit]


def _safe_url(value: object, *, limit: int = 512) -> str:
    """Keep scheme/host/path only: drop userinfo, query, and fragment."""
    text = _clean(value, limit=2048)
    if not text:
        return ""
    try:
        split = urlsplit(text)
    except ValueError:
        return ""
    host = split.hostname or ""
    if split.scheme in {"http", "https", "ws", "wss"}:
        netloc = host
        if split.port:
            netloc = f"{host}:{split.port}"
        if ":" in host and not host.startswith("["):
            netloc = f"[{host}]" + (f":{split.port}" if split.port else "")
        return f"{split.scheme}://{netloc}{split.path or '/'}"[:limit]
    if text.startswith("/"):
        return text.split("?", 1)[0].split("#", 1)[0][:limit]
    return ""


def _safe_path(value: object, *, limit: int = 2048) -> str:
    raw = _clean(value, limit=limit)
    if not raw:
        return "/"
    raw = raw.split("?", 1)[0].split("#", 1)[0].strip()
    if not raw.startswith("/"):
        raw = "/" + raw
    return raw[:limit]


def _load_json_bytes(data: bytes) -> object:
    try:
        return json.loads(bytes(data).decode("utf-8", errors="strict"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ApiSchemaError("API schema JSON could not be parsed") from exc


def detect_schema_kind(data: bytes | str, *, name: str = "") -> str:
    """Classify an offline artefact without executing or dereferencing it."""
    if isinstance(data, bytes):
        if len(data) > MAX_SCHEMA_BYTES:
            raise ApiSchemaError("schema artefact exceeds the analysis limit")
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return ""
    else:
        if len(str(data)) > MAX_SCHEMA_BYTES:
            raise ApiSchemaError("schema artefact exceeds the analysis limit")
        text = str(data)
    stripped = text.lstrip()
    suffix = Path(str(name)).suffix.lower()
    if stripped.startswith("{"):
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            return ""
        if not isinstance(document, dict):
            return ""
        if isinstance(document.get("paths"), dict) and any(
            marker in document for marker in _OPENAPI_MARKERS
        ):
            return "openapi"
        if isinstance(document.get("__schema"), dict) or (
            isinstance(document.get("data"), dict)
            and isinstance(document["data"].get("__schema"), dict)
        ):
            return "graphql_introspection"
        return ""
    if suffix in {".yaml", ".yml"}:
        return ""
    if stripped.startswith(("type ", "schema ", "extend ", "directive ", "interface ", "input ", "enum ")):
        if _GRAPHQL_SDL_MARKER.search(stripped) or _GRAPHQL_DIRECTIVE_DEF_MARKER.search(
            stripped
        ):
            return "graphql_sdl"
    return ""


# ---------------------------------------------------------------------------
# OpenAPI / Swagger analysis
# ---------------------------------------------------------------------------


def _pointer(document: object, ref: str) -> object:
    if not ref.startswith("#/"):
        return {}
    current: object = document
    for raw_part in ref[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            return {}
    return current


def _resolve_node(
    node: object,
    root: dict,
    *,
    seen: frozenset[str] = frozenset(),
    depth: int = 0,
) -> dict:
    if not isinstance(node, dict) or depth > 5:
        return {}
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        if ref in seen:
            return {}
        resolved = _resolve_node(
            _pointer(root, ref), root, seen=seen | {ref}, depth=depth + 1
        )
        return resolved if isinstance(resolved, dict) else {}
    all_of = node.get("allOf")
    if isinstance(all_of, list):
        merged: dict[str, object] = {
            "type": node.get("type") or "object",
            "properties": {},
            "required": [],
        }
        properties = merged["properties"]
        required = merged["required"]
        assert isinstance(properties, dict) and isinstance(required, list)
        for part in all_of[:16]:
            resolved_part = _resolve_node(part, root, seen=seen, depth=depth + 1)
            if isinstance(resolved_part.get("properties"), dict):
                properties.update(resolved_part["properties"])
            for name in resolved_part.get("required") or []:
                if str(name) not in required:
                    required.append(str(name))
        if isinstance(node.get("properties"), dict):
            properties.update(node["properties"])
        for name in node.get("required") or []:
            if str(name) not in required:
                required.append(str(name))
        return merged
    return node


def _type_label(schema: dict, root: dict) -> str:
    resolved = _resolve_node(schema, root)
    if not isinstance(resolved, dict):
        return "unknown"
    if "allOf" in resolved or isinstance(resolved.get("properties"), dict):
        return "object"
    schema_type = str(resolved.get("type") or "").strip().lower()
    if isinstance(resolved.get("type"), list):
        schema_type = str(resolved["type"][0] or "").strip().lower()
    if schema_type == "array":
        item = resolved.get("items")
        item_type = _type_label(item, root) if isinstance(item, dict) else "unknown"
        return f"array<{item_type}>"
    if schema_type:
        return schema_type
    if resolved.get("items"):
        return f"array<{_type_label(resolved.get('items'), root)}>"
    return "unknown"


def _collect_schema_fields(
    schema: object,
    root: dict,
    *,
    prefix: str = "",
    depth: int = 0,
    limit: int = 60,
) -> list[dict[str, object]]:
    if not isinstance(schema, dict) or depth > 3 or limit <= 0:
        return []
    resolved = _resolve_node(schema, root)
    if not isinstance(resolved, dict):
        return []
    if resolved.get("type") == "array" or isinstance(resolved.get("items"), dict):
        if isinstance(resolved.get("items"), dict):
            return _collect_schema_fields(
                resolved["items"],
                root,
                prefix=prefix,
                depth=depth + 1,
                limit=limit,
            )
    properties = resolved.get("properties")
    if not isinstance(properties, dict):
        return []
    required_raw = resolved.get("required")
    required = (
        {str(name) for name in required_raw}
        if isinstance(required_raw, list)
        else set()
    )
    fields: list[dict[str, object]] = []
    for raw_name, raw_property in properties.items():
        if len(fields) >= limit:
            break
        name = _clean(raw_name, limit=80)
        if not name or any(character in name for character in "/\\"):
            continue
        prop_resolved = _resolve_node(raw_property, root)
        if not isinstance(prop_resolved, dict):
            prop_resolved = {}
        entry: dict[str, object] = {
            "name": prefix + name,
            "type": _type_label(prop_resolved, root),
            "format": _clean(prop_resolved.get("format"), limit=32).lower(),
            "required": raw_name in required,
        }
        enum = prop_resolved.get("enum")
        if isinstance(enum, list) and enum:
            entry["enum_count"] = min(len(enum), 100)
        fields.append(entry)
        nested = False
        if isinstance(prop_resolved.get("properties"), dict):
            nested = True
            child_schema = prop_resolved
            child_prefix = prefix + name + "."
        elif isinstance(prop_resolved.get("items"), dict) and isinstance(
            prop_resolved["items"].get("properties"), dict
        ):
            nested = True
            child_schema = prop_resolved["items"]
            child_prefix = prefix + name + "[]."
        if nested:
            remaining = limit - len(fields)
            fields.extend(
                _collect_schema_fields(
                    child_schema,
                    root,
                    prefix=child_prefix,
                    depth=depth + 1,
                    limit=max(0, remaining),
                )
            )
    return fields


def _schema_shape(schema: object, root: dict) -> dict[str, object]:
    resolved = _resolve_node(schema, root)
    fields = _collect_schema_fields(schema, root)
    return {
        "type": _type_label(resolved if isinstance(resolved, dict) else {}, root),
        "fields": fields,
        "field_count": len(fields),
        "additional_properties": bool(
            isinstance(resolved, dict)
            and (
                resolved.get("additionalProperties") is True
                or isinstance(resolved.get("additionalProperties"), dict)
            )
        ),
    }


def _normalise_parameters(
    parameters: object,
    root: dict,
    *,
    swagger2: bool = False,
    limit: int = MAX_PARAMETERS,
) -> list[dict[str, object]]:
    entries: list[dict[str, object]] = []
    seen: set[tuple[str, str]] = set()
    if not isinstance(parameters, list):
        return entries
    for item in parameters[:limit * 2]:
        if len(entries) >= limit:
            break
        parameter = _resolve_node(item, root)
        if not isinstance(parameter, dict):
            continue
        name = _clean(parameter.get("name"), limit=80)
        if not name:
            continue
        location = _clean(parameter.get("in") or "query", limit=16).lower()
        if location not in {"query", "path", "header", "cookie", "body", "formdata"}:
            location = "query"
        key = (name.lower(), location)
        if key in seen:
            continue
        seen.add(key)
        schema = parameter.get("schema")
        source = schema if isinstance(schema, dict) and not swagger2 else parameter
        resolved_source = _resolve_node(source, root) if isinstance(source, dict) else {}
        entry: dict[str, object] = {
            "name": name,
            "location": location,
            "required": bool(parameter.get("required")) or location == "path",
            "type": _type_label(resolved_source, root)
            if isinstance(resolved_source, dict)
            else "",
            "format": _clean(
                (resolved_source or {}).get("format")
                if isinstance(resolved_source, dict)
                else "",
                limit=32,
            ).lower(),
        }
        enum = (
            (resolved_source or {}).get("enum")
            if isinstance(resolved_source, dict)
            else None
        )
        if isinstance(enum, list) and enum:
            entry["enum_count"] = min(len(enum), 100)
        entries.append(entry)
    return entries


def _normalise_security_requirements(value: object) -> list[list[str]]:
    requirements: list[list[str]] = []
    if not isinstance(value, list):
        return requirements
    for item in value[:12]:
        if not isinstance(item, dict):
            continue
        names = sorted(
            _clean(name, limit=60)
            for name in item
            if _clean(name, limit=60)
        )
        requirements.append(names)
    return requirements


def _normalise_security_schemes(
    schemes: object, root: dict
) -> dict[str, dict[str, object]]:
    result: dict[str, dict[str, object]] = {}
    if not isinstance(schemes, dict):
        return result
    for raw_name, raw_scheme in list(schemes.items())[:30]:
        name = _clean(raw_name, limit=60)
        if not name:
            continue
        scheme = _resolve_node(raw_scheme, root)
        if not isinstance(scheme, dict):
            continue
        entry: dict[str, object] = {
            "type": _clean(scheme.get("type"), limit=32).lower(),
            "in": _clean(scheme.get("in"), limit=16).lower(),
            "scheme": _clean(scheme.get("scheme"), limit=32).lower(),
            "name": _clean(scheme.get("name"), limit=80),
            "bearer_format": _clean(scheme.get("bearerFormat"), limit=32),
        }
        if str(entry["type"]) == "oauth2" or str(entry["type"]) == "openIdConnect":
            entry["flow_count"] = len(scheme.get("flows") or {}) if isinstance(
                scheme.get("flows"), dict
            ) else 0
        result[name] = entry
    return result


def _openapi_base_path(spec: dict, base_url: str) -> str:
    if str(base_url or "").strip():
        try:
            parsed = parse_target_url(str(base_url))
        except ValueError:
            return ""
        return parsed.path if parsed.path and parsed.path != "/" else ""
    servers = spec.get("servers")
    if isinstance(servers, list):
        for server in servers:
            if not isinstance(server, dict):
                continue
            url = _clean(server.get("url"), limit=1024)
            if not url or "{" in url:
                continue
            parsed = urlsplit(url)
            path = parsed.path if parsed.path and parsed.path != "/" else ""
            return path.rstrip("/")
    base_path = _clean(spec.get("basePath"), limit=512)
    return base_path.rstrip("/") if base_path and base_path != "/" else ""


def _servers_and_environments(spec: dict) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    servers: list[dict[str, object]] = []
    environments: list[dict[str, object]] = []
    raw_servers = spec.get("servers")
    if isinstance(raw_servers, list):
        for server in raw_servers[:MAX_SERVERS]:
            if not isinstance(server, dict):
                continue
            raw_url = _clean(server.get("url"), limit=1024)
            url = _safe_url(raw_url) if raw_url.startswith(("http://", "https://")) else _safe_path(raw_url)
            description = _clean(server.get("description"), limit=120)
            variables = server.get("variables")
            variable_names = (
                sorted(_clean(key, limit=40) for key in variables)[:12]
                if isinstance(variables, dict)
                else []
            )
            if url:
                servers.append(
                    {
                        "url": url,
                        "description": description,
                        "variables": variable_names,
                    }
                )
    elif spec.get("host"):
        schemes = spec.get("schemes")
        scheme = "https"
        if isinstance(schemes, list) and schemes:
            scheme = _clean(schemes[0], limit=10) or "https"
        base = _clean(spec.get("basePath"), limit=512)
        url = _safe_url(f"{scheme}://{spec.get('host')}{base if base.startswith('/') else '/' + base if base else ''}")
        if url:
            servers.append({"url": url, "description": "Swagger 2 host", "variables": []})
    for server in servers[:MAX_SERVERS]:
        url = str(server["url"])
        hint_match = _ENV_HINT.search(url) or _ENV_HINT.search(str(server["description"]))
        environments.append(
            {
                "url": url,
                "environment_hint": hint_match.group(1).lower() if hint_match else "unspecified",
                "description": str(server["description"]),
            }
        )
    return servers, environments


def _resource_relationships(
    full_path: str, path_parameters: list[str]
) -> list[dict[str, object]]:
    segments = [segment for segment in full_path.split("/") if segment]
    resources: list[tuple[str, int]] = []
    for index, segment in enumerate(segments):
        match = re.fullmatch(r"\{([^{}]+)\}", segment)
        if match:
            continue
        if _VERSION_SEGMENT.fullmatch(segment) or segment.lower() == "api":
            continue
        token = _clean(segment, limit=60)
        if token and re.fullmatch(r"[A-Za-z0-9_.-]{1,60}", token):
            resources.append((token, index))
    relationships: list[dict[str, object]] = []
    for index in range(1, min(len(resources), 6)):
        parent, parent_index = resources[index - 1]
        child, child_index = resources[index]
        between = segments[parent_index + 1 : child_index]
        between_params = []
        for part in between:
            match = re.fullmatch(r"\{([^{}]+)\}", part)
            if match:
                between_params.append(_clean(match.group(1), limit=60))
        relationships.append(
            {
                "parent_resource": parent,
                "child_resource": child,
                "relation": "NESTED_RESOURCE",
                "path_template": full_path,
                "via_parameters": sorted(set(between_params)),
            }
        )
    return relationships[:8]


def _openapi_responses(
    operation: dict, spec: dict, root: dict
) -> list[dict[str, object]]:
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return []
    produces = operation.get("produces") or spec.get("produces")
    default_media = ""
    if isinstance(produces, list) and produces:
        default_media = _clean(produces[0], limit=64).split(";", 1)[0].lower()
    items: list[dict[str, object]] = []
    for raw_code, raw_response in list(responses.items())[:MAX_RESPONSE_CODES]:
        response = _resolve_node(raw_response, root)
        if not isinstance(response, dict):
            response = {}
        content = response.get("content")
        media_types: list[str] = []
        fields: list[dict[str, object]] = []
        if isinstance(content, dict):
            for media_name, media in list(content.items())[:4]:
                media_types.append(_clean(media_name, limit=64).lower())
                if isinstance(media, dict):
                    for field in _collect_schema_fields(media.get("schema"), root, limit=40):
                        if all(existing["name"] != field["name"] for existing in fields):
                            fields.append(field)
        elif default_media:
            media_types.append(default_media)
            schema = response.get("schema")
            if isinstance(schema, dict):
                fields = _collect_schema_fields(schema, root, limit=40)
        code = _clean(raw_code, limit=16)
        items.append(
            {
                "status": code,
                "content_types": sorted(set(media_types))[:6],
                "fields": fields,
                "has_description": bool(response.get("description")),
            }
        )
    return items


def analyze_openapi_schema(document: dict, *, base_url: str = "") -> dict[str, object]:
    if not isinstance(document, dict) or not isinstance(document.get("paths"), dict):
        raise ApiSchemaError("OpenAPI document must contain a paths object")
    spec_version = _clean(document.get("openapi") or document.get("swagger"), limit=24)
    info = document.get("info") if isinstance(document.get("info"), dict) else {}
    title = _clean(info.get("title"), limit=120)
    api_version = _clean(info.get("version"), limit=40)
    swagger2 = not bool(document.get("openapi"))
    components = document.get("components") if isinstance(document.get("components"), dict) else {}
    raw_schemes = components.get("securitySchemes") if isinstance(components, dict) else None
    if swagger2:
        raw_schemes = document.get("securityDefinitions")
    security_schemes = _normalise_security_schemes(raw_schemes, document)
    global_security = _normalise_security_requirements(document.get("security"))
    servers, environments = _servers_and_environments(document)
    base_path = _openapi_base_path(document, base_url)
    base_path = "/" + base_path.strip("/") if base_path and base_path != "/" else ""
    version_hints: set[str] = set()
    if re.search(r"v\d+", api_version, re.IGNORECASE):
        version_hints.add(api_version)
    if base_path:
        for segment in base_path.split("/"):
            if _VERSION_SEGMENT.fullmatch(segment):
                version_hints.add(segment.lower())
    operations: list[dict[str, object]] = []
    relationships: list[dict[str, object]] = []
    risk_counts: Counter[str] = Counter()
    method_counts: Counter[str] = Counter()
    for raw_path, raw_item in list(document.get("paths", {}).items())[:MAX_OPERATIONS * 2]:
        if len(operations) >= MAX_OPERATIONS:
            break
        if not isinstance(raw_path, str) or not isinstance(raw_item, dict):
            continue
        spec_path = _safe_path(raw_path)
        item = _resolve_node(raw_item, document)
        if not isinstance(item, dict):
            item = raw_item
        full_path = (
            base_path.rstrip("/") + "/" + spec_path.lstrip("/")
            if base_path
            else spec_path
        )
        full_path = _safe_path(full_path)
        for segment in full_path.split("/"):
            if _VERSION_SEGMENT.fullmatch(segment):
                version_hints.add(segment.lower())
        item_parameters = _normalise_parameters(
            item.get("parameters"), document, swagger2=swagger2
        )
        for raw_method in _OPENAPI_METHODS:
            if len(operations) >= MAX_OPERATIONS:
                break
            operation = item.get(raw_method)
            if not isinstance(operation, dict):
                continue
            method = raw_method.upper()
            operation_parameters = _normalise_parameters(
                operation.get("parameters"), document, swagger2=swagger2
            )
            parameters_by_key = {
                (str(entry["name"]).lower(), str(entry["location"])): entry
                for entry in item_parameters
            }
            for entry in operation_parameters:
                parameters_by_key[(str(entry["name"]).lower(), str(entry["location"]))] = entry
            request_body = _resolve_node(operation.get("requestBody"), document)
            request_types: list[str] = []
            request_fields: list[dict[str, object]] = []
            body_required = False
            if isinstance(request_body, dict) and request_body:
                body_required = bool(request_body.get("required"))
                content = request_body.get("content")
                if isinstance(content, dict):
                    for media_name, media in list(content.items())[:5]:
                        request_types.append(_clean(media_name, limit=64).lower())
                        if isinstance(media, dict):
                            for field in _collect_schema_fields(
                                media.get("schema"), document, limit=60
                            ):
                                if all(
                                    existing["name"] != field["name"]
                                    for existing in request_fields
                                ):
                                    request_fields.append(field)
                elif isinstance(request_body.get("schema"), dict):
                    request_fields = _collect_schema_fields(
                        request_body.get("schema"), document, limit=60
                    )
            for entry in list(parameters_by_key.values()):
                location = str(entry["location"])
                if location == "body":
                    request_types.append("application/json")
                    if entry.get("name") == "body":
                        body_schema: object = {}
                        for raw_parameter in operation.get("parameters") or []:
                            if (
                                isinstance(raw_parameter, dict)
                                and raw_parameter.get("in") == "body"
                            ):
                                body_schema = raw_parameter.get("schema") or {}
                                break
                        schema = _resolve_node(body_schema, document)
                        if isinstance(schema, dict) and schema.get("properties"):
                            for field in _collect_schema_fields(
                                schema, document, limit=60
                            ):
                                if all(
                                    existing["name"] != field["name"]
                                    for existing in request_fields
                                ):
                                    request_fields.append(field)
                elif location == "formdata":
                    if "multipart/form-data" not in request_types:
                        request_types.append("multipart/form-data")
                    request_fields.append(
                        {
                            "name": str(entry["name"]),
                            "type": str(entry.get("type") or "string"),
                            "format": str(entry.get("format") or ""),
                            "required": bool(entry.get("required")),
                        }
                    )
            parameters = sorted(
                parameters_by_key.values(),
                key=lambda item: (str(item["location"]), str(item["name"]).lower()),
            )[:MAX_PARAMETERS]
            parameter_names = [str(item["name"]) for item in parameters]
            operation_path_parameters = [
                _clean(match.group(1), limit=80)
                for match in _PATH_PARAM.finditer(full_path)
            ]
            for name in operation_path_parameters:
                if name and name not in parameter_names:
                    parameters.append(
                        {
                            "name": name,
                            "location": "path",
                            "required": True,
                            "type": "string",
                            "format": "",
                        }
                    )
                    parameter_names.append(name)
            op_security_present = "security" in operation
            op_security = _normalise_security_requirements(operation.get("security"))
            if op_security_present:
                if not op_security or any(not item for item in op_security):
                    auth_requirement = "EXPLICIT_PUBLIC"
                    appears_public = True
                else:
                    auth_requirement = "OPERATION_SECURITY"
                    appears_public = False
            elif global_security:
                auth_requirement = "INHERITS_GLOBAL"
                appears_public = False
            else:
                auth_requirement = "UNDECLARED"
                appears_public = True
            auth_in_query = sorted(
                str(item["name"])
                for item in parameters
                if str(item["location"]) in {"query", "path"}
                and str(item["name"]).lower() in _AUTH_PARAM_NAMES
            )
            auth_in_header = sorted(
                str(item["name"])
                for item in parameters
                if str(item["location"]) == "header"
                and str(item["name"]).lower() in _AUTH_PARAM_NAMES
            )
            if auth_in_query or auth_in_header:
                appears_public = False
                if auth_requirement == "UNDECLARED":
                    auth_requirement = "PARAMETER_AUTH"
            response_items = _openapi_responses(operation, document, document)
            response_fields: list[str] = []
            for response_item in response_items:
                for field in response_item.get("fields") or []:
                    name = str(field.get("name") or "")
                    if name and name not in response_fields:
                        response_fields.append(name)
            request_types = sorted(set(request_types))[:8]
            request_field_names = [str(field["name"]) for field in request_fields]
            all_input_names = sorted(
                set(parameter_names)
                | {name.split(".", 1)[0] for name in request_field_names}
                | set(operation_path_parameters)
            )
            privileged_fields = sorted(
                name
                for name in request_field_names
                if _PRIVILEGED_FIELD.search(name.split(".")[-1].split("[]", 1)[0])
            )
            sensitive_response_fields = sorted(
                name
                for name in response_fields
                if _SENSITIVE_FIELD.search(name.split(".")[-1].split("[]", 1)[0])
            )
            redirect_parameters = sorted(
                name
                for name in (
                    parameter_names
                    + [field.split(".", 1)[0] for field in request_field_names]
                )
                if _REDIRECT_PARAM.search(name)
            )
            file_upload = bool(
                any("multipart/form-data" in value for value in request_types)
                or any(
                    str(field.get("format") or "") in {"binary", "base64"}
                    for field in request_fields
                )
                or any(_FILE_PARAM.search(field.split(".", 1)[0]) for field in request_field_names)
            )
            risk_indicators: list[str] = []
            risk_details: dict[str, object] = {}
            if appears_public and method in _STATE_CHANGING_METHODS:
                risk_indicators.append("public_state_change")
            if operation.get("deprecated"):
                risk_indicators.append("deprecated_operation")
            if auth_in_query:
                risk_indicators.append("auth_in_query")
                risk_details["auth_in_query_parameters"] = auth_in_query[:12]
            if privileged_fields:
                risk_indicators.append("mass_assignment_fields")
                risk_details["privileged_fields"] = privileged_fields[:20]
            if sensitive_response_fields:
                risk_indicators.append("sensitive_response_fields")
                risk_details["sensitive_response_fields"] = sensitive_response_fields[:20]
            if redirect_parameters:
                risk_indicators.append("redirect_parameter")
                risk_details["redirect_parameters"] = redirect_parameters[:12]
            if file_upload:
                risk_indicators.append("file_upload")
            if operation_path_parameters:
                risk_indicators.append("object_parameter")
            for indicator in risk_indicators:
                risk_counts[indicator] += 1
            method_counts[method] += 1
            tags = [
                _clean(tag, limit=40)
                for tag in (operation.get("tags") or [])[:10]
                if _clean(tag, limit=40)
            ]
            resource_rels = _resource_relationships(full_path, operation_path_parameters)
            for relationship in resource_rels:
                if len(relationships) < MAX_RELATIONSHIPS:
                    relationships.append(
                        {
                            **relationship,
                            "operation_key": f"{method} {full_path}",
                        }
                    )
            operation_payload: dict[str, object] = {
                "operation_key": f"{method} {full_path}",
                "method": method,
                "path": full_path,
                "documented_path": spec_path,
                "operation_id": _clean(operation.get("operationId"), limit=100),
                "summary": _clean(operation.get("summary"), limit=160),
                "tags": tags,
                "deprecated": bool(operation.get("deprecated")),
                "operation_class": (
                    "STATE_CHANGING"
                    if method in _STATE_CHANGING_METHODS
                    else "READ_ONLY"
                ),
                "parameters": parameters,
                "request_body": {
                    "required": body_required,
                    "content_types": request_types,
                    "fields": request_fields,
                },
                "responses": response_items,
                "security": op_security
                if op_security_present
                else (global_security if global_security else []),
                "auth_requirement": auth_requirement,
                "appears_public": appears_public,
                "auth_schemes": sorted(
                    {
                        name
                        for requirement in (
                            op_security if op_security_present else global_security
                        )
                        for name in requirement
                    }
                )[:12],
                "path_parameters": operation_path_parameters,
                "parameter_names": sorted(set(parameter_names)),
                "input_names": all_input_names[:100],
                "risk_indicators": sorted(set(risk_indicators)),
                "risk_details": risk_details,
            }
            operations.append(operation_payload)
    public_operations = sum(1 for item in operations if item["appears_public"])
    summary = {
        "methods": dict(sorted(method_counts.items())),
        "operation_count": len(operations),
        "public_operations": public_operations,
        "protected_operations": len(operations) - public_operations,
        "deprecated_operations": sum(
            1 for item in operations if item.get("deprecated")
        ),
        "risk_indicator_counts": dict(sorted(risk_counts.items())),
        "version_hints": sorted(version_hints)[:20],
    }
    return {
        "schema_version": API_INTELLIGENCE_SCHEMA_VERSION,
        "kind": "openapi",
        "format": "openapi",
        "spec_version": spec_version,
        "title": title,
        "api_version": api_version,
        "base_url": _safe_url(base_url) if str(base_url or "").startswith(("http://", "https://")) else "",
        "servers": servers,
        "environments": environments[:MAX_SERVERS],
        "security_schemes": security_schemes,
        "global_security": global_security,
        "version_hints": sorted(version_hints)[:20],
        "operation_count": len(operations),
        "operations": operations,
        "resource_relationships": relationships[:MAX_RELATIONSHIPS],
        "summary": summary,
        "analysis_basis": "documented-schema",
    }


# ---------------------------------------------------------------------------
# GraphQL SDL / introspection analysis
# ---------------------------------------------------------------------------


class _GraphQLTokens:
    def __init__(self, text: str):
        self.tokens: list[tuple[str, str]] = []
        index = 0
        length = len(text)
        while index < length:
            char = text[index]
            if char in " \t\r\n,\ufeff":
                index += 1
                continue
            if char == "#":
                newline = text.find("\n", index)
                index = length if newline < 0 else newline + 1
                continue
            if text.startswith('"""', index):
                end = text.find('"""', index + 3)
                if end < 0:
                    raise ApiSchemaError("unterminated GraphQL block string")
                self.tokens.append(("STRING", ""))
                index = end + 3
                continue
            if char == '"':
                cursor = index + 1
                escaped = False
                while cursor < length:
                    current = text[cursor]
                    if escaped:
                        escaped = False
                    elif current == "\\":
                        escaped = True
                    elif current == '"':
                        break
                    cursor += 1
                if cursor >= length:
                    raise ApiSchemaError("unterminated GraphQL string")
                self.tokens.append(("STRING", ""))
                index = cursor + 1
                continue
            if text.startswith("...", index):
                self.tokens.append(("SPREAD", "..."))
                index += 3
                continue
            if char.isalpha() or char == "_":
                cursor = index + 1
                while cursor < length and (
                    text[cursor].isalnum() or text[cursor] == "_"
                ):
                    cursor += 1
                self.tokens.append(("NAME", text[index:cursor]))
                index = cursor
                continue
            if char.isdigit() or (
                char == "-" and index + 1 < length and text[index + 1].isdigit()
            ):
                cursor = index + 1
                while cursor < length and (
                    text[cursor].isdigit() or text[cursor] in ".eE+-"
                ):
                    cursor += 1
                self.tokens.append(("NUMBER", text[index:cursor]))
                index = cursor
                continue
            if char in "{}()[]:!=@&|$":
                self.tokens.append(("PUNCT", char))
                index += 1
                continue
            # Unknown characters are skipped rather than interpreted.
            index += 1
        self.position = 0

    def peek(self) -> tuple[str, str] | None:
        if self.position >= len(self.tokens):
            return None
        return self.tokens[self.position]

    def take(self) -> tuple[str, str] | None:
        token = self.peek()
        if token is None:
            return None
        self.position += 1
        return token

    def at(self, value: str) -> bool:
        token = self.peek()
        return token is not None and token[1] == value

    def skip_balanced(self, opening: str, closing: str) -> None:
        if not self.at(opening):
            return
        depth = 0
        while self.position < len(self.tokens):
            token = self.take()
            if token is None:
                return
            if token[1] == opening:
                depth += 1
            elif token[1] == closing:
                depth -= 1
                if depth <= 0:
                    return

    def skip_value(self) -> None:
        token = self.peek()
        if token is None:
            return
        if token[1] in "[{(":
            closing = {"[": "]", "{": "}", "(": ")"}[token[1]]
            self.skip_balanced(token[1], closing)
            return
        self.take()


def _strip_type_ref(value: str) -> str:
    return str(value or "").replace("[", "").replace("]", "").replace("!", "").strip()


def _graphql_directive_names(directives: list[dict[str, object]]) -> list[str]:
    return [str(item.get("name")) for item in directives if item.get("name")]


def _graphql_auth_directives(directives: list[dict[str, object]]) -> list[str]:
    names = []
    for name in _graphql_directive_names(directives):
        if _GRAPHQL_AUTH_DIRECTIVE.search(name):
            names.append(name)
    return sorted(set(names))


def _parse_graphql_sdl(text: str) -> tuple[dict[str, dict[str, object]], dict[str, str], list[str]]:
    stream = _GraphQLTokens(text)
    types: dict[str, dict[str, object]] = {}
    schema_roots: dict[str, str] = {}
    directives_seen: list[str] = []

    def parse_directives() -> list[dict[str, object]]:
        directives: list[dict[str, object]] = []
        while stream.at("@"):
            stream.take()
            token = stream.take()
            if token is None or token[0] != "NAME":
                break
            directives.append({"name": token[1]})
            if stream.at("("):
                stream.skip_balanced("(", ")")
            if len(directives) >= 20:
                break
        return directives

    def parse_type_ref() -> str:
        if stream.at("["):
            stream.take()
            inner = parse_type_ref()
            if stream.at("]"):
                stream.take()
            rendered = f"[{inner}]"
        else:
            token = stream.take()
            rendered = token[1] if token is not None and token[0] == "NAME" else "Unknown"
        if stream.at("!"):
            stream.take()
            rendered += "!"
        return rendered

    def parse_arguments() -> list[dict[str, object]]:
        arguments: list[dict[str, object]] = []
        if not stream.at("("):
            return arguments
        stream.take()
        while stream.peek() is not None and not stream.at(")") and len(arguments) < 32:
            if stream.peek()[0] == "STRING":
                stream.take()
                continue
            token = stream.take()
            if token is None or token[0] != "NAME":
                continue
            name = token[1]
            if not stream.at(":"):
                continue
            stream.take()
            type_name = parse_type_ref()
            if stream.at("="):
                stream.take()
                stream.skip_value()
            dirs = parse_directives()
            arguments.append(
                {
                    "name": _clean(name, limit=80),
                    "type": type_name,
                    "required": type_name.endswith("!"),
                    "directives": _graphql_directive_names(dirs),
                }
            )
        if stream.at(")"):
            stream.take()
        return arguments

    def parse_fields() -> list[dict[str, object]]:
        fields: list[dict[str, object]] = []
        if not stream.at("{"):
            return fields
        stream.take()
        while stream.peek() is not None and not stream.at("}") and len(fields) < MAX_FIELDS_PER_TYPE:
            if stream.peek()[0] == "STRING":
                stream.take()
                continue
            token = stream.take()
            if token is None:
                break
            if token[1] == "}":
                break
            if token[0] != "NAME":
                continue
            name = token[1]
            args = parse_arguments() if stream.at("(") else []
            if not stream.at(":"):
                continue
            stream.take()
            type_name = parse_type_ref()
            dirs = parse_directives()
            directive_names = _graphql_directive_names(dirs)
            fields.append(
                {
                    "name": _clean(name, limit=80),
                    "type": type_name,
                    "required": type_name.endswith("!"),
                    "args": args,
                    "directives": directive_names,
                    "deprecated": "deprecated" in directive_names,
                }
            )
        if stream.at("}"):
            stream.take()
        return fields

    while stream.peek() is not None:
        token = stream.peek()
        if token is not None and token[0] == "STRING":
            stream.take()
            continue
        if token is not None and token[1] == "extend":
            stream.take()
            continue
        if token is None or token[0] != "NAME":
            stream.take()
            continue
        keyword = token[1]
        if keyword == "schema":
            stream.take()
            parse_directives()
            if stream.at("{"):
                stream.take()
                while stream.peek() is not None and not stream.at("}"):
                    role = stream.take()
                    if role is None:
                        break
                    if role[0] != "NAME":
                        continue
                    if not stream.at(":"):
                        continue
                    stream.take()
                    target = stream.take()
                    if target is not None and target[0] == "NAME":
                        schema_roots[role[1]] = target[1]
                if stream.at("}"):
                    stream.take()
            continue
        if keyword in {"type", "interface", "input"}:
            stream.take()
            name_token = stream.take()
            if name_token is None or name_token[0] != "NAME":
                continue
            name = name_token[1]
            while stream.peek() is not None and not stream.at("{") and stream.peek()[1] != "type":
                stream.take()
            parse_directives()
            fields = parse_fields() if stream.at("{") else []
            if len(types) < MAX_GRAPHQL_TYPES and name not in types:
                types[name] = {
                    "kind": {
                        "type": "OBJECT",
                        "interface": "INTERFACE",
                        "input": "INPUT_OBJECT",
                    }[keyword],
                    "name": name,
                    "fields": fields,
                }
            continue
        if keyword == "enum":
            stream.take()
            name_token = stream.take()
            if name_token is None or name_token[0] != "NAME":
                continue
            name = name_token[1]
            parse_directives()
            values: list[str] = []
            if stream.at("{"):
                stream.take()
                while stream.peek() is not None and not stream.at("}"):
                    token = stream.take()
                    if token is None:
                        break
                    if token[0] == "NAME":
                        values.append(token[1])
                    parse_directives()
                if stream.at("}"):
                    stream.take()
            if len(types) < MAX_GRAPHQL_TYPES and name not in types:
                types[name] = {
                    "kind": "ENUM",
                    "name": name,
                    "fields": [],
                    "enum_values": values[:50],
                }
            continue
        if keyword == "scalar":
            stream.take()
            name_token = stream.take()
            if name_token is not None and name_token[0] == "NAME" and len(types) < MAX_GRAPHQL_TYPES:
                types.setdefault(
                    name_token[1],
                    {"kind": "SCALAR", "name": name_token[1], "fields": []},
                )
            parse_directives()
            continue
        if keyword == "union":
            stream.take()
            name_token = stream.take()
            if name_token is None or name_token[0] != "NAME":
                continue
            members: list[str] = []
            if stream.at("="):
                stream.take()
            while stream.peek() is not None and stream.peek()[1] != "type":
                token = stream.take()
                if token is None:
                    break
                if token[0] == "NAME":
                    members.append(token[1])
            if len(types) < MAX_GRAPHQL_TYPES and name_token[1] not in types:
                types[name_token[1]] = {
                    "kind": "UNION",
                    "name": name_token[1],
                    "fields": [],
                    "members": members[:30],
                }
            continue
        if keyword == "directive":
            stream.take()
            if stream.at("@"):
                stream.take()
            name_token = stream.take()
            if name_token is not None and name_token[0] == "NAME":
                directives_seen.append(name_token[1])
                if stream.at("("):
                    stream.skip_balanced("(", ")")
            # Skip `repeatable on LOCATION | LOCATION` until the next declaration.
            while stream.peek() is not None:
                nxt = stream.peek()
                if nxt is not None and nxt[0] == "NAME" and nxt[1] in {
                    "schema",
                    "type",
                    "interface",
                    "input",
                    "enum",
                    "scalar",
                    "union",
                    "directive",
                }:
                    break
                stream.skip_value()
            continue
        stream.take()
    return types, schema_roots, sorted(set(directives_seen))


def _introspection_type_ref(node: object) -> str:
    if not isinstance(node, dict):
        return "Unknown"
    kind = str(node.get("kind") or "").upper()
    if kind == "NON_NULL":
        return _introspection_type_ref(node.get("ofType")) + "!"
    if kind == "LIST":
        return f"[{_introspection_type_ref(node.get('ofType'))}]"
    return _clean(node.get("name") or kind or "Unknown", limit=80) or "Unknown"


def _normalise_introspection_directives(field: dict) -> list[dict[str, object]]:
    directives = field.get("directives")
    if not isinstance(directives, list):
        return []
    result = []
    for item in directives[:20]:
        if isinstance(item, dict) and item.get("name"):
            result.append({"name": _clean(item.get("name"), limit=60)})
    return result


def _parse_graphql_introspection(document: dict) -> tuple[dict[str, dict[str, object]], dict[str, str], list[str]]:
    schema = document.get("__schema")
    if not isinstance(schema, dict) and isinstance(document.get("data"), dict):
        schema = document["data"].get("__schema")
    if not isinstance(schema, dict):
        raise ApiSchemaError("GraphQL introspection document lacks data.__schema")
    types: dict[str, dict[str, object]] = {}
    for raw_type in (schema.get("types") or [])[:MAX_GRAPHQL_TYPES]:
        if not isinstance(raw_type, dict):
            continue
        name = _clean(raw_type.get("name"), limit=80)
        if not name:
            continue
        kind = _clean(raw_type.get("kind"), limit=24).upper()
        fields: list[dict[str, object]] = []
        for raw_field in (raw_type.get("fields") or [])[:MAX_FIELDS_PER_TYPE]:
            if not isinstance(raw_field, dict):
                continue
            field_name = _clean(raw_field.get("name"), limit=80)
            if not field_name:
                continue
            dirs = _normalise_introspection_directives(raw_field)
            args = [
                {
                    "name": _clean(arg.get("name"), limit=80),
                    "type": _introspection_type_ref(arg.get("type")),
                    "required": _introspection_type_ref(arg.get("type")).endswith("!"),
                    "directives": _graphql_directive_names(
                        _normalise_introspection_directives(arg)
                    ),
                }
                for arg in (raw_field.get("args") or [])[:32]
                if isinstance(arg, dict) and arg.get("name")
            ]
            fields.append(
                {
                    "name": field_name,
                    "type": _introspection_type_ref(raw_field.get("type")),
                    "required": _introspection_type_ref(raw_field.get("type")).endswith("!"),
                    "args": args,
                    "directives": _graphql_directive_names(dirs),
                    "deprecated": bool(
                        raw_field.get("isDeprecated")
                        or raw_field.get("deprecationReason")
                    ),
                }
            )
        enum_values = [
            _clean(item.get("name"), limit=80)
            for item in (raw_type.get("enumValues") or [])[:50]
            if isinstance(item, dict) and item.get("name")
        ]
        input_fields = [
            {
                "name": _clean(item.get("name"), limit=80),
                "type": _introspection_type_ref(item.get("type")),
                "required": _introspection_type_ref(item.get("type")).endswith("!"),
                "args": [],
                "directives": _graphql_directive_names(
                    _normalise_introspection_directives(item)
                ),
            }
            for item in (raw_type.get("inputFields") or [])[:MAX_FIELDS_PER_TYPE]
            if isinstance(item, dict) and item.get("name")
        ]
        if fields:
            pass
        elif kind == "INPUT_OBJECT":
            fields = input_fields
        types[name] = {
            "kind": kind,
            "name": name,
            "fields": fields,
            "enum_values": enum_values,
            "description_present": bool(raw_type.get("description")),
        }
    roots: dict[str, str] = {}
    for role in ("query", "mutation", "subscription"):
        raw_root = schema.get(f"{role}Type")
        if isinstance(raw_root, dict) and raw_root.get("name"):
            roots[role] = str(raw_root["name"])
    directive_names = sorted(
        {
            _clean(item.get("name"), limit=60)
            for item in (schema.get("directives") or [])
            if isinstance(item, dict) and _clean(item.get("name"), limit=60)
        }
    )
    return types, roots, directive_names


def _graphql_analysis(
    types: dict[str, dict[str, object]],
    roots: dict[str, str],
    directive_names: list[str],
    *,
    mode: str,
    endpoint_path: str = "/graphql",
) -> dict[str, object]:
    if not roots:
        default_roots = {
            "query": "Query" if "Query" in types else "",
            "mutation": "Mutation" if "Mutation" in types else "",
            "subscription": "Subscription" if "Subscription" in types else "",
        }
        roots = {key: value for key, value in default_roots.items() if value}
    root_type_names = set(roots.values())

    def return_fields_for(type_ref: str) -> list[dict[str, object]]:
        base = _strip_type_ref(type_ref)
        target = types.get(base)
        if not target:
            return []
        fields: list[dict[str, object]] = []
        for field in (target.get("fields") or [])[:50]:
            if not isinstance(field, dict):
                continue
            fields.append(
                {
                    "name": str(field.get("name") or ""),
                    "type": str(field.get("type") or ""),
                    "deprecated": bool(field.get("deprecated")),
                }
            )
        return fields

    operations: list[dict[str, object]] = []
    risk_counts: Counter[str] = Counter()
    for kind in ("query", "mutation", "subscription"):
        root_name = roots.get(kind)
        target = types.get(str(root_name or ""))
        if not target:
            continue
        for field in (target.get("fields") or [])[:MAX_OPERATIONS]:
            if len(operations) >= MAX_OPERATIONS or not isinstance(field, dict):
                break
            name = _clean(field.get("name"), limit=100)
            if not name:
                continue
            args = [
                {
                    "name": _clean(arg.get("name"), limit=80),
                    "type": str(arg.get("type") or ""),
                    "required": bool(arg.get("required")),
                    "directives": list(arg.get("directives") or []),
                }
                for arg in (field.get("args") or [])[:32]
                if isinstance(arg, dict)
            ]
            directives = [
                {"name": name}
                for name in field.get("directives") or []
            ]
            auth_directives = _graphql_auth_directives(directives)
            return_type = str(field.get("type") or "Unknown")
            return_fields = return_fields_for(return_type)
            sensitive_fields = sorted(
                item["name"]
                for item in return_fields
                if _SENSITIVE_FIELD.search(str(item["name"]))
            )
            sink_arguments = sorted(
                arg["name"]
                for arg in args
                if _REDIRECT_PARAM.search(arg["name"])
                or _FILE_PARAM.search(arg["name"])
                or arg["name"].lower() in {"url", "uri", "callback", "webhook", "file"}
            )
            pagination_arguments = sorted(
                arg["name"]
                for arg in args
                if arg["name"].lower() in {"first", "last", "limit", "offset", "after", "before", "page", "cursor"}
            )
            risk_indicators: list[str] = []
            risk_details: dict[str, object] = {}
            if kind == "mutation" and not auth_directives:
                risk_indicators.append("mutation_without_auth_directive")
            if kind == "subscription" and not auth_directives:
                risk_indicators.append("subscription_without_auth_directive")
            if field.get("deprecated"):
                risk_indicators.append("deprecated_operation")
            if sensitive_fields:
                risk_indicators.append("sensitive_return_fields")
                risk_details["sensitive_return_fields"] = sensitive_fields[:20]
            if sink_arguments:
                risk_indicators.append("argument_sink_candidate")
                risk_details["sink_arguments"] = sink_arguments[:12]
            if pagination_arguments:
                risk_indicators.append("pagination_arguments")
                risk_details["pagination_arguments"] = pagination_arguments[:12]
            for indicator in risk_indicators:
                risk_counts[indicator] += 1
            operations.append(
                {
                    "operation_key": f"{kind}:{name}",
                    "kind": kind,
                    "name": name,
                    "args": args,
                    "arg_count": len(args),
                    "return_type": return_type,
                    "return_fields": return_fields,
                    "field_count": len(return_fields),
                    "deprecated": bool(field.get("deprecated")),
                    "operation_class": "STATE_CHANGING" if kind == "mutation" else "READ_ONLY",
                    "auth_directives": auth_directives,
                    "auth_requirement": "DECLARED_AUTH" if auth_directives else "UNDECLARED",
                    "appears_protected": bool(auth_directives),
                    "risk_indicators": sorted(set(risk_indicators)),
                    "risk_details": risk_details,
                }
            )
    relationships: list[dict[str, object]] = []
    for source_name, source_type in types.items():
        if len(relationships) >= MAX_RELATIONSHIPS:
            break
        if str(source_type.get("kind")) not in {"OBJECT", "INTERFACE"}:
            continue
        for field in source_type.get("fields") or []:
            target_name = _strip_type_ref(str(field.get("type") or ""))
            target_type = types.get(target_name)
            if target_type and str(target_type.get("kind")) in {"OBJECT", "INTERFACE", "UNION"}:
                relationships.append(
                    {
                        "source_type": source_name,
                        "field": str(field.get("name") or ""),
                        "target_type": target_name,
                        "relation": "OBJECT_FIELD",
                    }
                )
                if len(relationships) >= MAX_RELATIONSHIPS:
                    break
    type_kinds = Counter(str(item.get("kind")) for item in types.values())
    summary = {
        "operation_count": len(operations),
        "query_count": sum(1 for item in operations if item["kind"] == "query"),
        "mutation_count": sum(1 for item in operations if item["kind"] == "mutation"),
        "subscription_count": sum(1 for item in operations if item["kind"] == "subscription"),
        "type_count": len(types),
        "type_kinds": dict(sorted(type_kinds.items())),
        "risk_indicator_counts": dict(sorted(risk_counts.items())),
        "relationship_count": len(relationships),
    }
    return {
        "schema_version": API_INTELLIGENCE_SCHEMA_VERSION,
        "kind": "graphql",
        "format": mode,
        "endpoint_path": _safe_path(endpoint_path),
        "introspection_available": mode == "graphql_introspection",
        "directives": directive_names[:60],
        "root_types": dict(sorted(roots.items())),
        "operation_count": len(operations),
        "operations": operations,
        "types": {
            name: {
                "kind": item.get("kind"),
                "field_count": len(item.get("fields") or []),
                "enum_count": len(item.get("enum_values") or []),
            }
            for name, item in list(types.items())[:MAX_GRAPHQL_TYPES]
        },
        "resource_relationships": relationships,
        "summary": summary,
        "analysis_basis": "documented-schema",
    }


def analyze_graphql_sdl(text: str, *, endpoint_path: str = "/graphql") -> dict[str, object]:
    if not isinstance(text, str) or not text.strip():
        raise ApiSchemaError("GraphQL SDL schema is empty")
    if len(text) > MAX_SCHEMA_BYTES:
        raise ApiSchemaError("GraphQL SDL schema exceeds the analysis limit")
    types, roots, directives = _parse_graphql_sdl(text)
    if not types:
        raise ApiSchemaError("GraphQL SDL schema contains no type definitions")
    result = _graphql_analysis(
        types, roots, directives, mode="graphql_sdl", endpoint_path=endpoint_path
    )
    result["title"] = "GraphQL SDL schema"
    result["api_version"] = ""
    return result


def analyze_graphql_introspection(
    document: dict, *, endpoint_path: str = "/graphql"
) -> dict[str, object]:
    if not isinstance(document, dict):
        raise ApiSchemaError("GraphQL introspection document must be a JSON object")
    types, roots, directives = _parse_graphql_introspection(document)
    if not types:
        raise ApiSchemaError("GraphQL introspection document contains no types")
    result = _graphql_analysis(
        types, roots, directives, mode="graphql_introspection", endpoint_path=endpoint_path
    )
    result["title"] = "GraphQL introspection schema"
    result["api_version"] = ""
    return result


def analyze_schema_bytes(
    data: bytes | str,
    *,
    name: str = "",
    base_url: str = "",
    endpoint_path: str = "/graphql",
) -> dict[str, object]:
    """Detect and analyse OpenAPI/Swagger or GraphQL schema content."""
    if isinstance(data, bytes):
        if len(data) > MAX_SCHEMA_BYTES:
            raise ApiSchemaError("schema artefact exceeds the analysis limit")
        try:
            text = data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ApiSchemaError("schema artefact must be UTF-8") from exc
    else:
        text = str(data)
    kind = detect_schema_kind(data, name=name)
    if kind == "openapi":
        document = _load_json_bytes(text.encode("utf-8"))
        if not isinstance(document, dict):
            raise ApiSchemaError("OpenAPI document root must be a JSON object")
        return analyze_openapi_schema(document, base_url=base_url)
    if kind == "graphql_introspection":
        document = _load_json_bytes(text.encode("utf-8"))
        if not isinstance(document, dict):
            raise ApiSchemaError("GraphQL introspection root must be a JSON object")
        return analyze_graphql_introspection(document, endpoint_path=endpoint_path)
    if kind == "graphql_sdl":
        return analyze_graphql_sdl(text, endpoint_path=endpoint_path)
    raise ApiSchemaError("unsupported API schema artefact")


# ---------------------------------------------------------------------------
# Documented vs observed correlation and hypothesis generation
# ---------------------------------------------------------------------------


_CONCRETE_PATH = re.compile(r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|/\d+|/[A-Za-z0-9_-]{16,}")
_QUERY_TEMPLATE = re.compile(r"\{[^{}]+\}")


def _canonical_path(path: str) -> str:
    cleaned = _safe_path(path)
    canonical = _QUERY_TEMPLATE.sub("{}", cleaned)
    if len(canonical) > 1 and canonical.endswith("/"):
        canonical = canonical.rstrip("/")
    return canonical


def _path_without_query(template: str) -> str:
    return template.split("?", 1)[0]


def _query_parameter_names(template: str) -> list[str]:
    names: list[str] = []
    if "?" not in template:
        return names
    for pair in template.split("?", 1)[1].split("&"):
        key = pair.split("=", 1)[0].strip()
        if key and key not in names:
            names.append(key)
    return names


def _event_parameters(event: dict) -> tuple[list[str], bool, dict[str, object], dict[str, object]]:
    try:
        request = json.loads(str(event.get("request_json") or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        request = {}
    try:
        response = json.loads(str(event.get("response_json") or "{}"))
    except (TypeError, ValueError, json.JSONDecodeError):
        response = {}
    if not isinstance(request, dict):
        request = {}
    if not isinstance(response, dict):
        response = {}
    names: list[str] = []
    try:
        split = urlsplit(str(event.get("request_url") or ""))
        for name, _value in parse_qsl(split.query, keep_blank_values=True):
            if name and name not in names:
                names.append(name)
    except ValueError:
        pass
    for key in ("params", "parameters", "body_keys", "form_fields"):
        raw = request.get(key)
        if isinstance(raw, dict):
            for name in raw:
                text = _clean(name, limit=80)
                if text and text not in names:
                    names.append(text)
        elif isinstance(raw, list):
            for item in raw:
                if isinstance(item, dict) and item.get("name"):
                    text = _clean(item.get("name"), limit=80)
                    if text and text not in names:
                        names.append(text)
                elif isinstance(item, str) and _clean(item, limit=80) not in names:
                    names.append(_clean(item, limit=80))
    header_text = request.get("headers")
    if isinstance(header_text, dict):
        header_text = "\n".join(f"{key}: {value}" for key, value in header_text.items())
    auth_present = bool(
        re.search(
            r"(?im)^\s*(?:authorization|cookie|x-api-key|x-auth-token|x-session-token|x-csrf-token)\s*:",
            str(header_text or ""),
        )
    )
    return names[:MAX_PARAMETERS], auth_present, request, response


def correlate_observed(
    analysis: dict[str, object],
    *,
    endpoint_templates: list[dict[str, object]] | None = None,
    traffic_events: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    """Compare documented operations with captured endpoint templates/traffic.

    Only names, statuses, content types, and booleans are returned; request/
    response values never enter the differential report.
    """
    operations = analysis.get("operations") if isinstance(analysis, dict) else []
    if not isinstance(operations, list):
        operations = []
    documented: dict[tuple[str, str], dict[str, object]] = {}
    for operation in operations:
        if not isinstance(operation, dict):
            continue
        method = str(operation.get("method") or "").upper()
        path = str(operation.get("path") or "")
        if analysis.get("kind") == "graphql":
            method = "POST"
            path = str(analysis.get("endpoint_path") or "/graphql")
            key = (method, _canonical_path(path))
            documented.setdefault(
                key,
                {
                    "operations": [],
                    "parameters": [],
                    "appears_public": False,
                    "auth_requirement": "UNDECLARED",
                    "responses": [],
                },
            )
            documented[key]["operations"].append(  # type: ignore[union-attr]
                str(operation.get("operation_key") or "")
            )
            continue
        if not method or not path:
            continue
        key = (method, _canonical_path(path))
        entry = documented.setdefault(
            key,
            {
                "operations": [],
                "parameters": [],
                "appears_public": False,
                "auth_requirement": "UNDECLARED",
                "responses": [],
                "path": path,
                "method": method,
            },
        )
        entry["operations"].append(str(operation.get("operation_key") or ""))  # type: ignore[union-attr]
        entry["appears_public"] = bool(entry["appears_public"]) or bool(
            operation.get("appears_public")
        )
        entry["auth_requirement"] = operation.get("auth_requirement") or entry[
            "auth_requirement"
        ]
        for name in operation.get("parameter_names") or []:
            if name not in entry["parameters"]:  # type: ignore[operator]
                entry["parameters"].append(name)  # type: ignore[union-attr]
        for name in operation.get("input_names") or []:
            if name not in entry["parameters"]:  # type: ignore[operator]
                entry["parameters"].append(name)  # type: ignore[union-attr]
        for response in operation.get("responses") or []:
            if not isinstance(response, dict):
                continue
            entry["responses"].append(  # type: ignore[union-attr]
                {
                    "status": str(response.get("status") or ""),
                    "content_types": list(response.get("content_types") or []),
                    "fields": [
                        str(field.get("name") or "")
                        for field in response.get("fields") or []
                        if isinstance(field, dict)
                    ],
                }
            )
    observed: dict[tuple[str, str], dict[str, object]] = {}
    for template in endpoint_templates or []:
        if not isinstance(template, dict):
            continue
        method = str(template.get("method") or "").upper()
        raw_template = str(template.get("template") or "")
        if not method or not raw_template:
            continue
        path = _canonical_path(_path_without_query(raw_template))
        key = (method, path)
        entry = observed.setdefault(
            key,
            {
                "method": method,
                "path": path,
                "parameters": [],
                "statuses": [],
                "content_types": [],
                "response_fields": [],
                "auth_observed": False,
                "occurrences": 0,
                "sample_url": str(template.get("sample_url") or ""),
            },
        )
        entry["occurrences"] = int(entry["occurrences"]) + int(template.get("occurrences") or 0)
        for name in _query_parameter_names(raw_template):
            if name not in entry["parameters"]:  # type: ignore[operator]
                entry["parameters"].append(name)  # type: ignore[union-attr]
    for event in traffic_events or []:
        if not isinstance(event, dict):
            continue
        method = str(event.get("request_method") or "").upper()
        raw_url = str(event.get("request_url") or "")
        if not method or not raw_url:
            continue
        try:
            split = urlsplit(raw_url)
        except ValueError:
            continue
        from research_core.traffic_analysis import normalize_endpoint

        template = normalize_endpoint(raw_url)
        path = _canonical_path(template)
        key = (method, path)
        entry = observed.setdefault(
            key,
            {
                "method": method,
                "path": path,
                "parameters": [],
                "statuses": [],
                "content_types": [],
                "response_fields": [],
                "auth_observed": False,
                "occurrences": 0,
                "sample_url": f"{split.scheme}://{split.netloc}{path}" if split.scheme and split.netloc else path,
            },
        )
        parameters, auth_present, request, response = _event_parameters(event)
        entry["auth_observed"] = bool(entry["auth_observed"]) or auth_present
        for name in parameters:
            if name not in entry["parameters"]:  # type: ignore[operator]
                entry["parameters"].append(name)  # type: ignore[union-attr]
        try:
            status = int(event.get("status") or response.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        if status and status not in entry["statuses"]:  # type: ignore[operator]
            entry["statuses"].append(status)  # type: ignore[union-attr]
        content_type = ""
        headers = response.get("headers")
        if isinstance(headers, dict):
            for key_name, value in headers.items():
                if str(key_name).lower() == "content-type":
                    content_type = _clean(str(value), limit=80).split(";", 1)[0].lower()
                    break
        if not content_type and isinstance(headers, str):
            match = re.search(
                r"(?im)^\s*content-type\s*:\s*([^\r\n;]+)", headers
            )
            if match:
                content_type = _clean(match.group(1), limit=80).lower()
        if not content_type:
            content_type = _clean(str(response.get("content_type") or ""), limit=80).split(";", 1)[0].lower()
        if content_type and content_type not in entry["content_types"]:  # type: ignore[operator]
            entry["content_types"].append(content_type)  # type: ignore[union-attr]
        body = response.get("body")
        if isinstance(body, str) and body.strip().startswith("{"):
            try:
                parsed_body = json.loads(body)
            except json.JSONDecodeError:
                parsed_body = None
            if isinstance(parsed_body, dict):
                for name in list(parsed_body)[:80]:
                    token = _clean(name, limit=80)
                    if token and token not in entry["response_fields"]:  # type: ignore[operator]
                        entry["response_fields"].append(token)  # type: ignore[union-attr]
    undocumented: list[dict[str, object]] = []
    documented_unobserved: list[dict[str, object]] = []
    method_mismatches: list[dict[str, object]] = []
    parameter_mismatches: list[dict[str, object]] = []
    auth_mismatches: list[dict[str, object]] = []
    response_mismatches: list[dict[str, object]] = []
    matched: list[dict[str, object]] = []
    for key, item in sorted(observed.items()):
        method, path = key
        doc = documented.get(key)
        if doc is None:
            same_path_methods = sorted(
                documented_key[0]
                for documented_key in documented
                if documented_key[1] == path
            )
            if same_path_methods:
                method_mismatches.append(
                    {
                        "kind": "observed_method_not_documented",
                        "method": method,
                        "path": path,
                        "documented_methods": same_path_methods,
                        "parameters": sorted(item["parameters"])[:30],
                        "occurrences": int(item["occurrences"]),
                    }
                )
            undocumented.append(
                {
                    "kind": "undocumented_observed_endpoint",
                    "method": method,
                    "path": path,
                    "parameters": sorted(item["parameters"])[:40],
                    "statuses": sorted(int(value) for value in item["statuses"])[:12],
                    "content_types": sorted(item["content_types"])[:8],
                    "auth_observed": bool(item["auth_observed"]),
                    "occurrences": int(item["occurrences"]),
                    "sample_url": str(item["sample_url"]),
                }
            )
            continue
        matched.append(item)
        doc_params = {str(name).lower() for name in doc.get("parameters") or []}
        observed_params = {str(name).lower() for name in item.get("parameters") or []}
        undocumented_params = sorted(observed_params - doc_params)
        if undocumented_params:
            parameter_mismatches.append(
                {
                    "kind": "undocumented_observed_parameters",
                    "method": method,
                    "path": path,
                    "parameters": undocumented_params[:40],
                    "documented_parameters": sorted(doc_params)[:40],
                }
            )
        if bool(doc.get("appears_public")) and bool(item.get("auth_observed")):
            auth_mismatches.append(
                {
                    "kind": "documented_public_but_auth_observed",
                    "method": method,
                    "path": path,
                    "auth_requirement": str(doc.get("auth_requirement") or ""),
                }
            )
        documented_statuses = {
            str(response.get("status") or "")
            for response in doc.get("responses") or []
            if isinstance(response, dict) and str(response.get("status") or "")
        }
        if documented_statuses:
            observed_statuses = {
                str(status)
                for status in item.get("statuses") or []
                if str(status)
            }
            extra_statuses = sorted(observed_statuses - documented_statuses)
            if extra_statuses:
                response_mismatches.append(
                    {
                        "kind": "observed_status_not_documented",
                        "method": method,
                        "path": path,
                        "observed_statuses": extra_statuses[:12],
                        "documented_statuses": sorted(documented_statuses)[:12],
                    }
                )
        documented_types = {
            str(value)
            for response in doc.get("responses") or []
            if isinstance(response, dict)
            for value in response.get("content_types") or []
            if str(value)
        }
        if documented_types:
            extra_types = sorted(
                {
                    str(value)
                    for value in item.get("content_types") or []
                    if str(value) and str(value) not in documented_types
                }
            )
            if extra_types:
                response_mismatches.append(
                    {
                        "kind": "observed_content_type_mismatch",
                        "method": method,
                        "path": path,
                        "observed_content_types": extra_types[:8],
                        "documented_content_types": sorted(documented_types)[:8],
                    }
                )
        documented_response_fields = {
            str(name)
            for response in doc.get("responses") or []
            if isinstance(response, dict)
            for name in response.get("fields") or []
            if str(name)
        }
        if documented_response_fields and item.get("response_fields"):
            extra_fields = sorted(
                {
                    str(name)
                    for name in item["response_fields"]
                    if str(name) not in documented_response_fields
                }
            )
            if extra_fields:
                response_mismatches.append(
                    {
                        "kind": "undocumented_response_fields",
                        "method": method,
                        "path": path,
                        "response_fields": extra_fields[:40],
                    }
                )
    for key, doc in sorted(documented.items()):
        if key not in observed:
            documented_unobserved.append(
                {
                    "kind": "documented_unobserved_endpoint",
                    "method": key[0],
                    "path": key[1],
                    "operations": list(doc.get("operations") or [])[:10],
                    "appears_public": bool(doc.get("appears_public")),
                }
            )
    differentials = (
        undocumented
        + method_mismatches
        + parameter_mismatches
        + auth_mismatches
        + response_mismatches
    )
    counts = Counter(str(item.get("kind")) for item in differentials)
    counts["documented_unobserved_endpoint"] = len(documented_unobserved)
    return {
        "schema_version": API_INTELLIGENCE_SCHEMA_VERSION,
        "analysis_kind": analysis.get("kind") if isinstance(analysis, dict) else "",
        "documented_operation_count": len(operations),
        "observed_endpoint_count": len(observed),
        "matched_endpoint_count": len(matched),
        "undocumented_endpoint_count": len(undocumented),
        "differential_count": len(differentials),
        "differential_counts": dict(sorted(counts.items())),
        "differentials": differentials[:MAX_DIFFERENTIALS],
        "undocumented_observed": undocumented[:MAX_DIFFERENTIALS],
        "method_mismatches": method_mismatches[:MAX_DIFFERENTIALS],
        "parameter_mismatches": parameter_mismatches[:MAX_DIFFERENTIALS],
        "auth_mismatches": auth_mismatches[:MAX_DIFFERENTIALS],
        "response_mismatches": response_mismatches[:MAX_DIFFERENTIALS],
        "documented_unobserved": documented_unobserved[:MAX_DIFFERENTIALS],
        "observed_endpoints": [
            {
                "method": item["method"],
                "path": item["path"],
                "parameters": sorted(item["parameters"])[:40],
                "statuses": sorted(int(value) for value in item["statuses"])[:12],
                "content_types": sorted(item["content_types"])[:8],
                "auth_observed": bool(item["auth_observed"]),
                "occurrences": int(item["occurrences"]),
                "sample_url": str(item["sample_url"]),
            }
            for item in observed.values()
        ][:MAX_DIFFERENTIALS],
    }


def _api_scope(
    *,
    feature_name: str,
    endpoint: str,
    method: str,
    vulnerability_class: str,
    source: str,
    subclass_ids: list[str],
    risk: str,
    details: dict[str, object] | None = None,
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "vulnerability_class": vulnerability_class,
        "dimensions": {
            "feature": feature_name,
            "endpoint": endpoint,
            "method": method.upper(),
            "subclass_ids": subclass_ids,
            "api_intelligence_source": source,
            "risk_indicator": risk,
            "details": details or {},
        },
        "required_dimensions": [
            "feature",
            "endpoint",
            "operation",
            "owner_context",
            "principal_context",
        ],
        "coverage": {"endpoints": []},
        "conclusion_conditions": {},
        "unresolved_cases": [
            "documented/observed authentication context",
            "authorized owner and alternate principal contexts",
            "runtime response behavior",
        ],
        "source": source,
    }


def api_hypothesis_candidates(
    feature_payload: dict[str, object],
    *,
    feature_name: str,
    owner: str = "account-a",
    principal: str = "account-b",
) -> list[dict[str, object]]:
    """Turn API intelligence stored in Feature Evidence into NEEDS_CONTEXT hypotheses."""
    if not isinstance(feature_payload, dict):
        return []
    block = feature_payload.get("api_intelligence")
    if not isinstance(block, dict):
        return []
    kind = str(block.get("kind") or "")
    candidates: list[dict[str, object]] = []
    if kind == "graphql_operation":
        operation = block.get("operation")
        if not isinstance(operation, dict):
            return []
        op_kind = str(operation.get("kind") or "")
        name = str(operation.get("name") or "")
        endpoint = _safe_path(
            feature_payload.get("graphql_endpoint_path")
            or block.get("endpoint_path")
            or "/graphql"
        )
        args = [str(item.get("name") or "") for item in operation.get("args") or [] if isinstance(item, dict)]
        base_scope = _api_scope(
            feature_name=feature_name,
            endpoint=endpoint,
            method="POST",
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            source="api-intelligence-graphql",
            subclass_ids=["AZ-01", "AZ-02"] if op_kind == "query" else ["AZ-02", "AUTH-01"],
            risk="graphql_operation",
            details={
                "operation_kind": op_kind,
                "operation_name": name,
                "arg_names": args[:30],
                "return_type": str(operation.get("return_type") or "")[:80],
                "auth_requirement": str(operation.get("auth_requirement") or ""),
            },
        )
        candidates.append(
            {
                "mode": "EVIDENCE",
                "title": f"GraphQL {op_kind} authorization: {name}",
                "claim": (
                    f"GraphQL {op_kind} {name} at {endpoint} in {feature_name} must enforce "
                    f"the documented resolver authorization and input boundaries between "
                    f"{owner} and {principal}."
                ),
                "confidence": "MEDIUM" if op_kind == "mutation" else "LOW",
                "rationale": (
                    "GraphQL schema intelligence identifies this operation and its "
                    "arguments; the schema alone does not prove resolver authorization."
                ),
                "claim_scope": base_scope,
                "initial_lifecycle": "NEEDS_CONTEXT",
                "lead_category": "GRAPHQL_OPERATION",
            }
        )
        if op_kind == "mutation" and "mutation_without_auth_directive" in (
            operation.get("risk_indicators") or []
        ):
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"GraphQL mutation protection: {name}",
                    "claim": (
                        f"GraphQL mutation {name} at {endpoint} in {feature_name} must "
                        "reject unauthenticated or under-privileged execution even though "
                        "the schema declares no authorization directive for it."
                    ),
                    "confidence": "LOW",
                    "rationale": (
                        "Schema introspection/SDL shows a mutation without an explicit "
                        "authorization directive; absence of a directive is not proof."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=endpoint,
                        method="POST",
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="api-intelligence-graphql-risk",
                        subclass_ids=["AZ-02", "AUTH-01"],
                        risk="mutation_without_auth_directive",
                        details={"operation_name": name, "arg_names": args[:30]},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "GRAPHQL_UNPROTECTED_MUTATION",
                }
            )
        sensitive = operation.get("risk_details", {}).get("sensitive_return_fields") if isinstance(operation.get("risk_details"), dict) else None
        if isinstance(sensitive, list) and sensitive:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"GraphQL sensitive return fields: {name}",
                    "claim": (
                        f"GraphQL {op_kind} {name} in {feature_name} must not return "
                        "sensitive fields to a caller who lacks field-level authorization: "
                        + ", ".join(str(item) for item in sensitive[:12])
                        + "."
                    ),
                    "confidence": "LOW",
                    "rationale": (
                        "Schema return fields include credential/data-sensitive names; "
                        "field exposure requires authorized response validation."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=endpoint,
                        method="POST",
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="api-intelligence-graphql-fields",
                        subclass_ids=["AZ-01", "AZ-06"],
                        risk="sensitive_return_fields",
                        details={"operation_name": name, "fields": sensitive[:20]},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "GRAPHQL_SENSITIVE_FIELD",
                }
            )
        return candidates
    if kind == "openapi_operation":
        operation = block.get("operation")
        if not isinstance(operation, dict):
            return []
        method = str(operation.get("method") or "").upper()
        path = str(operation.get("path") or "")
        parameter_names = list(operation.get("parameter_names") or [])[:30]
        input_names = list(operation.get("input_names") or [])[:40]
        risk_indicators = list(operation.get("risk_indicators") or [])
        base_scope = _api_scope(
            feature_name=feature_name,
            endpoint=path,
            method=method,
            vulnerability_class="BROKEN_ACCESS_CONTROL",
            source="api-intelligence-openapi",
            subclass_ids=["AZ-01", "AZ-02"],
            risk="documented_operation",
            details={
                "operation_id": str(operation.get("operation_id") or "")[:80],
                "parameter_names": parameter_names,
                "input_names": input_names,
                "auth_requirement": str(operation.get("auth_requirement") or ""),
                "operation_class": str(operation.get("operation_class") or ""),
                "risk_indicators": risk_indicators,
            },
        )
        candidates.append(
            {
                "mode": "EVIDENCE",
                "title": f"API operation authorization: {method} {path}",
                "claim": (
                    f"{method} {path} in {feature_name} must enforce the documented "
                    f"authentication, object/function authorization, and input boundaries "
                    f"between {owner} and {principal}."
                ),
                "confidence": "MEDIUM" if method in _STATE_CHANGING_METHODS else "LOW",
                "rationale": (
                    "OpenAPI/Swagger operation intelligence identifies this endpoint, its "
                    "inputs, and its declared security metadata; documentation is not proof."
                ),
                "claim_scope": base_scope,
                "initial_lifecycle": "NEEDS_CONTEXT",
                "lead_category": "API_OPERATION",
            }
        )
        if "public_state_change" in risk_indicators:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"API public state-changing operation: {method} {path}",
                    "claim": (
                        f"{method} {path} in {feature_name} is documented as a public "
                        "state-changing operation and must still reject unauthenticated, "
                        "cross-origin, and cross-tenant state changes."
                    ),
                    "confidence": "MEDIUM",
                    "rationale": (
                        "Schema declares a public state-changing operation; actual "
                        "enforcement requires an approval-bound runtime exchange."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="api-intelligence-openapi-risk",
                        subclass_ids=["AZ-02", "BRW-01"],
                        risk="public_state_change",
                        details={"input_names": input_names},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "API_PUBLIC_STATE_CHANGE",
                }
            )
        privileged = (
            operation.get("risk_details", {}).get("privileged_fields")
            if isinstance(operation.get("risk_details"), dict)
            else None
        )
        if isinstance(privileged, list) and privileged:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"API property authorization: {method} {path}",
                    "claim": (
                        f"{method} {path} in {feature_name} must not accept privileged "
                        "request properties from an unprivileged caller: "
                        + ", ".join(str(item) for item in privileged[:15])
                        + "."
                    ),
                    "confidence": "MEDIUM",
                    "rationale": (
                        "Request schema includes privileged-looking properties; runtime "
                        "property authorization needs a controlled state-changing test."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="api-intelligence-openapi-properties",
                        subclass_ids=["AZ-05"],
                        risk="mass_assignment_fields",
                        details={"privileged_fields": privileged[:20]},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "API_MASS_ASSIGNMENT",
                }
            )
        if "auth_in_query" in risk_indicators:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"API credential in query: {method} {path}",
                    "claim": (
                        f"{method} {path} in {feature_name} must not expose authentication "
                        "secrets in URL query or path parameters that leak through logs, "
                        "referrers, or caches."
                    ),
                    "confidence": "MEDIUM",
                    "rationale": (
                        "Schema documents credential-shaped query parameters; exposure "
                        "depends on observed transport and caching behavior."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="MISCONFIGURATION",
                        source="api-intelligence-openapi-auth-query",
                        subclass_ids=["MIS-01"],
                        risk="auth_in_query",
                        details=(
                            operation.get("risk_details", {})
                            if isinstance(operation.get("risk_details"), dict)
                            else {}
                        ),
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "API_AUTH_IN_QUERY",
                }
            )
        if "redirect_parameter" in risk_indicators or "file_upload" in risk_indicators:
            risk = "file_upload" if "file_upload" in risk_indicators else "redirect_parameter"
            sink_lead_category = (
                "API_FILE_UPLOAD" if risk == "file_upload" else "API_REDIRECT_PARAMETER"
            )
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"API input sink: {risk} on {method} {path}",
                    "claim": (
                        f"{method} {path} in {feature_name} must validate the documented "
                        f"{risk.replace('_', ' ')} input against unsafe destinations or content."
                    ),
                    "confidence": "LOW",
                    "rationale": (
                        "Schema exposes an input sink shape; exploitation requires runtime "
                        "validation against the application's actual handling."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="SSRF" if risk == "redirect_parameter" else "FILE_HANDLING",
                        source="api-intelligence-openapi-input-sink",
                        subclass_ids=["SRF-01"] if risk == "redirect_parameter" else ["SRF-04"],
                        risk=risk,
                        details=(
                            operation.get("risk_details", {})
                            if isinstance(operation.get("risk_details"), dict)
                            else {}
                        ),
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": sink_lead_category,
                }
            )
        return candidates
    if kind == "observed_endpoint":
        method = str(block.get("method") or "GET").upper()
        path = str(block.get("path_template") or "/")
        parameters = list(block.get("parameters") or [])
        candidates.append(
            {
                "mode": "EVIDENCE",
                "title": f"Undocumented observed endpoint: {method} {path}",
                "claim": (
                    f"{method} {path} in {feature_name} was observed without appearing in "
                    "the documented API schema and must still enforce authentication, "
                    "object/function authorization, and parameter boundaries."
                ),
                "confidence": "LOW",
                "rationale": (
                    "Traffic endpoint-template analysis found a live shape not present in "
                    "the imported schema; runtime behavior has not been tested."
                ),
                "claim_scope": _api_scope(
                    feature_name=feature_name,
                    endpoint=path,
                    method=method,
                    vulnerability_class="BROKEN_ACCESS_CONTROL",
                    source="api-intelligence-observed-endpoint",
                    subclass_ids=["AZ-01", "AZ-02"],
                    risk="undocumented_observed_endpoint",
                    details={"parameter_names": parameters[:30]},
                ),
                "initial_lifecycle": "NEEDS_CONTEXT",
                "lead_category": "API_UNDOCUMENTED_ENDPOINT",
            }
        )
        return candidates
    return candidates


def browser_research_candidates(  # pragma: no cover - small shared helper
    model: dict[str, object], *, feature_name: str
) -> list[dict[str, object]]:
    """Turn a browser research model into advisory NEEDS_CONTEXT hypotheses."""
    if not isinstance(model, dict):
        return []
    candidates: list[dict[str, object]] = []
    forms = model.get("forms") if isinstance(model.get("forms"), list) else []
    inputs = model.get("input_surfaces") if isinstance(model.get("input_surfaces"), list) else []
    routes = model.get("dynamic_routes") if isinstance(model.get("dynamic_routes"), list) else []
    workflows = model.get("workflows") if isinstance(model.get("workflows"), list) else []
    stateful_forms = [
        form
        for form in forms
        if isinstance(form, dict) and form.get("state_changing_method")
    ]
    if stateful_forms or forms:
        candidates.append(
            {
                "mode": "EVIDENCE",
                "title": f"Browser form and workflow boundary: {feature_name}",
                "claim": (
                    f"Browser-observed forms in {feature_name} must enforce CSRF/origin, "
                    "field authorization, and state-transition controls before accepting input."
                ),
                "confidence": "MEDIUM" if stateful_forms else "LOW",
                "rationale": (
                    "Rendered browser observation recorded form/input surfaces without "
                    "submitting them; active testing requires approval-bound execution."
                ),
                "claim_scope": _api_scope(
                    feature_name=feature_name,
                    endpoint="/",
                    method="POST" if stateful_forms else "GET",
                    vulnerability_class="BROWSER_SECURITY",
                    source="browser-research",
                    subclass_ids=["BRW-01", "INJ-09"],
                    risk="browser_form_surface",
                    details={
                        "form_count": len(forms),
                        "state_changing_form_count": len(stateful_forms),
                        "input_count": len(inputs),
                    },
                ),
                "initial_lifecycle": "NEEDS_CONTEXT",
                "lead_category": "BROWSER_FORM_SURFACE",
            }
        )
    if routes or workflows:
        candidates.append(
            {
                "mode": "RELATIONSHIP",
                "title": f"Browser dynamic route and workflow model: {feature_name}",
                "claim": (
                    f"Dynamic routes/workflows observed through the browser in {feature_name} "
                    "must enforce the same authentication and object authorization as the "
                    "server-rendered surface."
                ),
                "confidence": "LOW",
                "rationale": (
                    "Client-side navigation/routes and multi-step workflows were modeled "
                    "from rendered observations and captured network traffic."
                ),
                "claim_scope": _api_scope(
                    feature_name=feature_name,
                    endpoint="/",
                    method="GET",
                    vulnerability_class="BROKEN_ACCESS_CONTROL",
                    source="browser-research-routes",
                    subclass_ids=["AZ-01", "AZ-07"],
                    risk="browser_dynamic_routes",
                    details={
                        "route_count": len(routes),
                        "workflow_count": len(workflows),
                    },
                ),
                "initial_lifecycle": "NEEDS_CONTEXT",
                "lead_category": "BROWSER_DYNAMIC_ROUTE",
            }
        )
    return candidates


# ---------------------------------------------------------------------------
# Service: persistence, leads, correlation, reporting
# ---------------------------------------------------------------------------


class ApiIntelligenceService:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    # -- discovery helpers --------------------------------------------------
    def _existing_lead_titles(self, engagement_id: str) -> set[str]:
        return {str(item.get("title") or "") for item in self.store.list_leads(engagement_id)}

    def _create_lead(
        self,
        engagement_id: str,
        *,
        title: str,
        fact: str,
        category: str,
        confidence: str,
        evidence_ids: list[str],
        future_use: str,
        existing_titles: set[str],
    ) -> bool:
        if title in existing_titles:
            return False
        if len(existing_titles) > 10000:
            return False
        self.store.create_lead(
            engagement_id,
            title=title[:160],
            fact=fact[:1500],
            category=category,
            confidence=confidence,
            evidence_ids=evidence_ids,
            future_use=future_use[:500],
        )
        existing_titles.add(title)
        return True

    def save_schema_summary(
        self,
        engagement_id: str,
        analysis: dict[str, object],
        *,
        label: str,
        digest: str,
        metadata: dict[str, object] | None = None,
    ) -> str:
        payload = {
            "source": "api-intelligence",
            "schema_version": API_INTELLIGENCE_SCHEMA_VERSION,
            "label": _clean(label, limit=160) or "schema",
            "sha256": digest,
            "analysis": analysis,
            "security_notes": (
                "Operator-supplied or captured API schema analysis; shapes and "
                "names only. Request/response values and credentials were not retained."
            ),
        }
        evidence_id, _sha = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="API_SCHEMA_SUMMARY",
            raw_bytes=json.dumps(payload, sort_keys=True).encode("utf-8"),
            metadata={
                "label": payload["label"],
                "digest": digest,
                "schema_kind": str(analysis.get("kind") or ""),
                "source": "api-intelligence",
                **(metadata or {}),
            },
        )
        return evidence_id

    def _record_operation_leads(
        self,
        engagement_id: str,
        analysis: dict[str, object],
        *,
        schema_evidence_id: str,
        operation_evidence_ids: dict[str, str],
        existing_titles: set[str],
    ) -> int:
        created = 0
        kind = str(analysis.get("kind") or "")
        operations = analysis.get("operations") if isinstance(analysis.get("operations"), list) else []
        for operation in operations:
            if created >= MAX_API_LEADS or not isinstance(operation, dict):
                break
            if kind == "openapi":
                op_key = str(operation.get("operation_key") or "")
                evidence_id = operation_evidence_ids.get(op_key, schema_evidence_id)
                method = str(operation.get("method") or "")
                path = str(operation.get("path") or "")
                risks = [str(item) for item in operation.get("risk_indicators") or []]
                for indicator in risks:
                    if created >= MAX_API_LEADS:
                        break
                    category = {
                        "public_state_change": "API_PUBLIC_STATE_CHANGE",
                        "mass_assignment_fields": "API_MASS_ASSIGNMENT",
                        "auth_in_query": "API_AUTH_IN_QUERY",
                        "sensitive_response_fields": "API_SENSITIVE_FIELD",
                        "file_upload": "API_FILE_UPLOAD",
                        "redirect_parameter": "API_REDIRECT_PARAMETER",
                        "deprecated_operation": "API_DEPRECATED_OPERATION",
                        "object_parameter": "API_OBJECT_PARAMETER",
                    }.get(indicator, "API_SCHEMA_RISK")
                    detail = ""
                    if indicator in operation.get("risk_details", {}):
                        detail = ": " + ", ".join(
                            str(item)
                            for item in (
                                operation["risk_details"][indicator]  # type: ignore[index]
                                if isinstance(operation.get("risk_details"), dict)
                                and isinstance(operation["risk_details"].get(indicator), list)
                                else []
                            )[:8]
                        )
                    fact = (
                        f"The API schema declares {method} {path} with indicator "
                        f"{indicator}{detail}. This is schema documentation, not an observed vulnerability."
                    )
                    title = f"API schema lead: {category}: {method} {path} [{indicator}]"
                    if self._create_lead(
                        engagement_id,
                        title=title,
                        fact=fact,
                        category=category,
                        confidence="LOW",
                        evidence_ids=list(dict.fromkeys([schema_evidence_id, evidence_id])),
                        future_use="Generate an API-intelligence hypothesis and validate through the governed execution path.",
                        existing_titles=existing_titles,
                    ):
                        created += 1
            elif kind == "graphql":
                op_key = str(operation.get("operation_key") or "")
                evidence_id = operation_evidence_ids.get(op_key, schema_evidence_id)
                risks = [str(item) for item in operation.get("risk_indicators") or []]
                for indicator in risks:
                    if created >= MAX_API_LEADS:
                        break
                    category = {
                        "mutation_without_auth_directive": "GRAPHQL_UNPROTECTED_MUTATION",
                        "subscription_without_auth_directive": "GRAPHQL_UNPROTECTED_SUBSCRIPTION",
                        "sensitive_return_fields": "GRAPHQL_SENSITIVE_FIELD",
                        "deprecated_operation": "GRAPHQL_DEPRECATED_OPERATION",
                        "argument_sink_candidate": "GRAPHQL_ARGUMENT_SINK",
                        "pagination_arguments": "GRAPHQL_PAGINATION",
                    }.get(indicator, "GRAPHQL_SCHEMA_RISK")
                    details = ""
                    if isinstance(operation.get("risk_details"), dict):
                        for key_name, value in operation["risk_details"].items():
                            if isinstance(value, list) and value:
                                details = ": " + ", ".join(str(item) for item in value[:8])
                                break
                    fact = (
                        f"The GraphQL schema declares {operation.get('kind')} "
                        f"{operation.get('name')} with indicator {indicator}{details}. "
                        "This is schema documentation, not an observed vulnerability."
                    )
                    title = (
                        f"GraphQL schema lead: {category}: "
                        f"{operation.get('kind')}:{operation.get('name')} [{indicator}]"
                    )
                    if self._create_lead(
                        engagement_id,
                        title=title,
                        fact=fact,
                        category=category,
                        confidence="LOW",
                        evidence_ids=list(dict.fromkeys([schema_evidence_id, evidence_id])),
                        future_use="Inspect the operation through an approved hypothesis and governed runtime context.",
                        existing_titles=existing_titles,
                    ):
                        created += 1
        return created

    def correlate_and_record(
        self,
        engagement_id: str,
        *,
        analysis: dict[str, object],
        schema_evidence_id: str,
        label: str = "",
        digest: str = "",
        existing_titles: set[str] | None = None,
    ) -> dict[str, object]:
        templates = self.store.list_endpoint_templates(engagement_id)
        events: list[dict[str, object]] = []
        for session in self.store.list_browser_sessions(engagement_id):
            for event in self.store.list_browser_traffic(str(session["session_id"])):
                events.append(event)
        correlation = correlate_observed(
            analysis,
            endpoint_templates=templates,
            traffic_events=events,
        )
        payload = {
            "source": "api-intelligence-correlation",
            "label": _clean(label, limit=160) or "schema",
            "sha256": digest,
            "schema_evidence_id": schema_evidence_id,
            "correlation": correlation,
            "security_notes": (
                "Documented-vs-observed correlation derived from schema names and "
                "already-redacted traffic captures; no request/response values retained."
            ),
        }
        correlation_evidence_id, _sha = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="API_BEHAVIOR_CORRELATION",
            raw_bytes=json.dumps(payload, sort_keys=True).encode("utf-8"),
            metadata={
                "label": payload["label"],
                "digest": digest,
                "schema_evidence_id": schema_evidence_id,
                "source": "api-intelligence-correlation",
            },
        )
        if existing_titles is None:
            existing_titles = self._existing_lead_titles(engagement_id)
        leads_created = 0
        evidence_ids = [schema_evidence_id, correlation_evidence_id]
        category_map = {
            "observed_method_not_documented": "API_UNDOCUMENTED_METHOD",
            "undocumented_observed_parameters": "API_UNDOCUMENTED_PARAMETER",
            "documented_public_but_auth_observed": "API_AUTH_DOC_MISMATCH",
            "observed_status_not_documented": "API_RESPONSE_STATUS_MISMATCH",
            "observed_content_type_mismatch": "API_RESPONSE_TYPE_MISMATCH",
            "undocumented_response_fields": "API_UNDOCUMENTED_RESPONSE_FIELD",
        }
        for differential in correlation.get("differentials", []):
            if leads_created >= MAX_API_LEADS or not isinstance(differential, dict):
                break
            if str(differential.get("kind")) == "undocumented_observed_endpoint":
                continue
            category = category_map.get(str(differential.get("kind")), "")
            if not category:
                continue
            method = str(differential.get("method") or "")
            path = str(differential.get("path") or "")
            detail = ""
            for key_name in (
                "parameters",
                "observed_statuses",
                "observed_content_types",
                "response_fields",
                "documented_methods",
            ):
                value = differential.get(key_name)
                if isinstance(value, list) and value:
                    detail = ", ".join(str(item) for item in value[:10])
                    break
            fact = (
                f"Documented-vs-observed API comparison for {method} {path} recorded "
                f"{differential.get('kind')} ({detail}). Traffic-derived observation is not a vulnerability."
            )
            title = f"API correlation lead: {category}: {method} {path}"
            if self._create_lead(
                engagement_id,
                title=title,
                fact=fact,
                category=category,
                confidence="MEDIUM" if differential.get("kind") == "documented_public_but_auth_observed" else "LOW",
                evidence_ids=evidence_ids,
                future_use="Review the API behavior differential and create an authorized test hypothesis.",
                existing_titles=existing_titles,
            ):
                leads_created += 1
        # Traffic-derived features for undocumented observed endpoints acquire
        # Evidence and feed the same Feature/Investigation lifecycle.
        features_created = 0
        apps_by_origin = self._applications_by_origin(engagement_id)
        for item in correlation.get("undocumented_observed", [])[:15]:
            if not isinstance(item, dict) or features_created >= 15:
                break
            if str(item.get("method") or "") not in {
                "GET",
                "HEAD",
                "POST",
                "PUT",
                "PATCH",
                "DELETE",
            }:
                continue
            sample_url = str(item.get("sample_url") or "")
            origin = self._origin_of(sample_url)
            application = apps_by_origin.get(origin)
            if application is None:
                continue
            method = str(item.get("method") or "GET")
            path = str(item.get("path") or "/")
            parameters = list(item.get("parameters") or [])[:50]
            observation = {
                "source": "api-intelligence-traffic",
                "provenance": {"observed_by_zetsu": True, "basis": "captured-traffic"},
                "origin": origin,
                "url": origin + path,
                "request": {"method": method, "url": origin + path},
                "response": {
                    "status": int(item["statuses"][0]) if item.get("statuses") else 0,
                    "headers": {},
                    "body": "",
                },
                "endpoints": [
                    {
                        "path_template": path,
                        "methods": [method],
                        "function_class": "REST_API",
                        "parameters": parameters,
                        "security_notes": (
                            "Observed in captured browser traffic; not documented in "
                            "the imported API schema and not tested."
                        ),
                    }
                ],
                "api_intelligence": {
                    "kind": "observed_endpoint",
                    "schema_evidence_id": schema_evidence_id,
                    "method": method,
                    "path_template": path,
                    "parameters": parameters,
                    "statuses": list(item.get("statuses") or []),
                    "content_types": list(item.get("content_types") or []),
                    "auth_observed": bool(item.get("auth_observed")),
                    "documented": False,
                },
                "security_assumptions": [
                    "The endpoint exists because traffic referenced it; its security "
                    "behavior is untested."
                ],
            }
            evidence_id, _sha = self.evidence_store.save(
                engagement_id=engagement_id,
                evidence_type="API_OBSERVED_ENDPOINT",
                raw_bytes=json.dumps(observation, sort_keys=True).encode("utf-8"),
                metadata={
                    "origin": origin,
                    "method": method,
                    "path": path,
                    "source": "api-intelligence-traffic",
                },
            )
            feature_name = f"{method} {path}"
            feature = self.store.add_feature(
                engagement_id,
                application_id=str(application["application_id"]),
                name=feature_name,
                description=(
                    f"Undocumented endpoint {feature_name} observed in captured traffic; "
                    "not present in the imported API schema and not tested."
                ),
                evidence_id=evidence_id,
            )
            self.store.add_relationship(
                engagement_id,
                source_type="application",
                source_id=str(application["application_id"]),
                target_type="feature",
                target_id=str(feature["feature_id"]),
                relationship_type="EXPOSES",
                provenance=f"api_intelligence:{correlation_evidence_id[:12]}",
                confidence="MEDIUM",
            )
            features_created += 1
            title = f"API correlation lead: API_UNDOCUMENTED_ENDPOINT: {method} {path}"
            if self._create_lead(
                engagement_id,
                title=title,
                fact=(
                    f"Browser traffic observed {method} {path} ({', '.join(str(p) for p in parameters[:10]) or 'no parameters'}) "
                    "which is absent from the imported API schema. Discovery is not a vulnerability."
                ),
                category="API_UNDOCUMENTED_ENDPOINT",
                confidence="LOW",
                evidence_ids=list(dict.fromkeys([evidence_id, correlation_evidence_id])),
                future_use="Investigate the undocumented endpoint through the normal Feature lifecycle.",
                existing_titles=existing_titles,
            ):
                leads_created += 1
        self.store.publish_event(
            engagement_id,
            event_type="API_BEHAVIOR_CORRELATED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "schema_evidence_id": schema_evidence_id,
                "correlation_evidence_id": correlation_evidence_id,
                "differential_count": int(correlation.get("differential_count") or 0),
                "undocumented_endpoint_count": int(correlation.get("undocumented_endpoint_count") or 0),
                "features_created": features_created,
                "leads_created": leads_created,
            },
        )
        return {
            "correlation_evidence_id": correlation_evidence_id,
            "correlation": correlation,
            "leads_created": leads_created,
            "features_created": features_created,
        }

    def _applications_by_origin(self, engagement_id: str) -> dict[str, dict[str, Any]]:
        assets = {str(item["asset_id"]): item for item in self.store.list_assets(engagement_id)}
        result: dict[str, dict[str, Any]] = {}
        for application in self.store.list_applications(engagement_id):
            asset = assets.get(str(application.get("asset_id") or ""))
            if asset and asset.get("origin"):
                result[str(asset["origin"]).rstrip("/")] = application
        return result

    @staticmethod
    def _origin_of(value: str) -> str:
        try:
            split = urlsplit(value)
        except ValueError:
            return ""
        if split.scheme not in {"http", "https"} or not split.netloc:
            return ""
        return f"{split.scheme}://{split.netloc}"

    def record_mapped_schema(
        self,
        engagement_id: str,
        *,
        analysis: dict[str, object],
        schema_evidence_id: str,
        operation_evidence_ids: dict[str, str],
        label: str,
        digest: str,
        existing_titles: set[str] | None = None,
    ) -> dict[str, object]:
        titles = existing_titles if existing_titles is not None else self._existing_lead_titles(engagement_id)
        leads_created = self._record_operation_leads(
            engagement_id,
            analysis,
            schema_evidence_id=schema_evidence_id,
            operation_evidence_ids=operation_evidence_ids,
            existing_titles=titles,
        )
        correlation = self.correlate_and_record(
            engagement_id,
            analysis=analysis,
            schema_evidence_id=schema_evidence_id,
            label=label,
            digest=digest,
            existing_titles=titles,
        )
        return {
            "leads_created": leads_created + int(correlation.get("leads_created") or 0),
            "correlation": correlation["correlation"],
            "correlation_evidence_id": correlation["correlation_evidence_id"],
            "features_created": int(correlation.get("features_created") or 0),
        }

    def _record_relationships(
        self, engagement_id: str, analysis: dict[str, object], *, provenance: str
    ) -> int:
        count = 0
        for relationship in analysis.get("resource_relationships") or []:
            if count >= 80 or not isinstance(relationship, dict):
                break
            source = str(
                relationship.get("source_type")
                or relationship.get("parent_resource")
                or ""
            ).strip()
            target = str(
                relationship.get("target_type")
                or relationship.get("child_resource")
                or ""
            ).strip()
            if not source or not target:
                continue
            self.store.add_relationship(
                engagement_id,
                source_type="api_resource" if "source_type" not in relationship else "api_type",
                source_id=source[:120],
                target_type="api_resource" if "target_type" not in relationship else "api_type",
                target_id=target[:120],
                relationship_type=str(relationship.get("relation") or "API_RELATIONSHIP")[:40],
                provenance=provenance[:160],
                confidence="LOW",
            )
            count += 1
        return count

    def record_graphql_import(
        self,
        engagement_id: str,
        *,
        raw: bytes,
        name: str,
        base_url: str,
        label: str,
        digest: str,
        endpoint_path: str = "/graphql",
    ) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Context import requires an existing Engagement")
        rules = self.store.get_active_scope_rules(engagement_id)
        if not rules:
            raise PermissionError(
                "Context import requires at least one active scope rule"
            )
        if not str(base_url or "").strip():
            raise ValueError(
                "GraphQL schema import needs a base URL: supply --base-url or an endpoint URL"
            )
        try:
            parsed_base = parse_target_url(str(base_url))
        except ValueError as exc:
            raise ValueError(f"invalid GraphQL base URL: {exc}") from exc
        origin = f"{parsed_base.scheme}://{parsed_base.host}"
        if parsed_base.port not in {80, 443}:
            origin += f":{parsed_base.port}"
        status = classify_scope_status(rules, parsed_base)
        if status is not ScopeStatus.IN_SCOPE:
            raise PermissionError(
                "GraphQL schema endpoint is outside the Engagement scope"
            )
        analysis = analyze_schema_bytes(
            raw,
            name=name,
            base_url="",
            endpoint_path=endpoint_path,
        )
        policy = ProgramPolicyIngestor(self.store)
        has_policy = policy.active_policy(engagement_id) is not None
        permitted, _reason = (True, "")
        if has_policy:
            permitted, _reason = policy.permits(
                engagement_id,
                host=parsed_base.host,
                method="POST",
                path=endpoint_path,
            )
        existing_titles = self._existing_lead_titles(engagement_id)
        schema_evidence_id = self.save_schema_summary(
            engagement_id,
            analysis,
            label=label,
            digest=digest,
            metadata={"origin": origin, "endpoint_path": endpoint_path},
        )
        asset = self.store.add_asset(
            engagement_id,
            origin=origin,
            kind=AssetKind.API.value,
            scope_status=AssetScopeStatus.IN_SCOPE.value,
            eligibility=AssetEligibility.ELIGIBLE.value,
            source_reference=f"context-import:graphql:{digest[:12]}",
        )
        asset_id = str(asset["asset_id"])
        applications_by_asset = {
            str(item["asset_id"]): item
            for item in self.store.list_applications(engagement_id)
        }
        application = applications_by_asset.get(asset_id)
        if application is None:
            application = self.store.add_application(
                engagement_id,
                asset_id=asset_id,
                name=parsed_base.host,
                technology="GraphQL",
                evidence_id=schema_evidence_id,
            )
            self.store.add_relationship(
                engagement_id,
                source_type="asset",
                source_id=asset_id,
                target_type="application",
                target_id=str(application["application_id"]),
                relationship_type="HOSTS",
                provenance=f"context_import:{digest[:12]}",
                confidence="HIGH",
            )
        application_id = str(application["application_id"])
        operation_evidence_ids: dict[str, str] = {}
        features_mapped = 0
        skipped_policy = 0
        for operation in analysis.get("operations") or []:
            if not isinstance(operation, dict):
                continue
            if not permitted:
                skipped_policy += 1
                continue
            op_kind = str(operation.get("kind") or "query")
            op_name = str(operation.get("name") or "")
            if not op_name:
                continue
            op_key = str(operation.get("operation_key") or f"{op_kind}:{op_name}")
            args = [
                str(item.get("name") or "")
                for item in operation.get("args") or []
                if isinstance(item, dict) and item.get("name")
            ]
            observation = {
                "source": "api-intelligence-graphql",
                "provenance": {"observed_by_zetsu": False, "basis": "documented"},
                "origin": origin,
                "url": origin + endpoint_path,
                "request": {"method": "POST", "url": origin + endpoint_path},
                "response": {"status": 0, "headers": {}, "body": ""},
                "endpoints": [
                    {
                        "path_template": endpoint_path,
                        "methods": ["POST"],
                        "function_class": "GRAPHQL",
                        "parameters": args[:50],
                        "security_notes": (
                            f"GraphQL {op_kind} {op_name} documented in schema; not tested."
                        ),
                    }
                ],
                "api_intelligence": {
                    "kind": "graphql_operation",
                    "schema_evidence_id": schema_evidence_id,
                    "endpoint_path": endpoint_path,
                    "operation": operation,
                },
                "graphql_endpoint_path": endpoint_path,
                "security_assumptions": [
                    "Schema documentation describes operation shape; resolver behavior "
                    "is untested until authorized inspection."
                ],
            }
            evidence_id, _sha = self.evidence_store.save(
                engagement_id=engagement_id,
                evidence_type="API_OPERATION_OBSERVATION",
                raw_bytes=json.dumps(observation, sort_keys=True).encode("utf-8"),
                metadata={
                    "origin": origin,
                    "operation_key": op_key,
                    "source": "api-intelligence-graphql",
                    "label": _clean(label, limit=160),
                },
            )
            operation_evidence_ids[op_key] = evidence_id
            feature_name = f"GraphQL {op_kind} {op_name}"
            feature = self.store.add_feature(
                engagement_id,
                application_id=application_id,
                name=feature_name,
                description=(
                    f"Documented GraphQL {op_kind} {op_name} imported from schema "
                    f"{_clean(label, limit=120) or 'artifact'}; not tested."
                ),
                evidence_id=evidence_id,
            )
            self.store.add_relationship(
                engagement_id,
                source_type="application",
                source_id=application_id,
                target_type="feature",
                target_id=str(feature["feature_id"]),
                relationship_type="EXPOSES",
                provenance=f"context_import:{digest[:12]}",
                confidence="MEDIUM",
            )
            features_mapped += 1
        relationships = self._record_relationships(
            engagement_id, analysis, provenance=f"context_import:graphql:{digest[:12]}"
        )
        results = self.record_mapped_schema(
            engagement_id,
            analysis=analysis,
            schema_evidence_id=schema_evidence_id,
            operation_evidence_ids=operation_evidence_ids,
            label=label,
            digest=digest,
            existing_titles=existing_titles,
        )
        summary = {
            "engagement_id": engagement_id,
            "artifact_label": _clean(label, limit=160) or Path(str(name or "schema")).name,
            "formats": ["graphql"],
            "sha256": digest,
            "entries_seen": len(analysis.get("operations") or []),
            "endpoints_parsed": len(analysis.get("operations") or []),
            "endpoints_imported": len(analysis.get("operations") or []),
            "features_mapped": features_mapped,
            "assets": [asset_id],
            "applications": [application_id],
            "skipped": {
                "out_of_scope": 0,
                "policy_refused": skipped_policy,
                "static_assets": 0,
                "sensitive_paths": 0,
                "truncated_endpoints": 0,
                "invalid": 0,
                "unresolved": 0,
            },
            "credentials_withheld": 0,
            "notes": [],
            "network_request_sent": False,
            "api_intelligence": {
                "schema_kind": "graphql",
                "format": analysis.get("format"),
                "introspection_available": bool(analysis.get("introspection_available")),
                "operation_count": int(analysis.get("operation_count") or 0),
                "summary": analysis.get("summary"),
                "schema_evidence_id": schema_evidence_id,
                "relationships_recorded": relationships,
                "leads_created": results["leads_created"],
                "correlation": {
                    key: value
                    for key, value in (results["correlation"] or {}).items()
                    if key
                    in {
                        "documented_operation_count",
                        "observed_endpoint_count",
                        "matched_endpoint_count",
                        "undocumented_endpoint_count",
                        "differential_count",
                        "differential_counts",
                    }
                },
                "correlation_evidence_id": results["correlation_evidence_id"],
                "features_created_from_traffic": results["features_created"],
            },
        }
        self.store.publish_event(
            engagement_id,
            event_type="CONTEXT_ARTIFACT_IMPORTED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "formats": ["graphql"],
                "label": summary["artifact_label"],
                "digest": digest,
                "endpoints_imported": len(analysis.get("operations") or []),
                "features_mapped": features_mapped,
                "out_of_scope": 0,
                "policy_refused": skipped_policy,
                "credentials_withheld": 0,
                "sensitive_paths_skipped": 0,
                "truncated_endpoints": 0,
            },
        )
        return summary

    def ingest_artifact(
        self,
        engagement_id: str,
        *,
        path: Path | str | None = None,
        data: bytes | None = None,
        name: str = "",
        base_url: str = "",
        label: str = "",
        endpoint_path: str = "/graphql",
    ) -> dict[str, object]:
        if data is None:
            if path is None:
                raise ValueError("schema artefact path or data is required")
            source = Path(path)
            try:
                if source.stat().st_size > MAX_SCHEMA_BYTES:
                    raise ApiSchemaError("schema artefact exceeds the analysis limit")
                data = source.read_bytes()
            except OSError as exc:
                raise ValueError(f"schema artefact could not be read: {type(exc).__name__}") from exc
            name = name or source.name
        if len(data) > MAX_SCHEMA_BYTES:
            raise ApiSchemaError("schema artefact exceeds the analysis limit")
        digest = hashlib.sha256(data).hexdigest()
        kind = detect_schema_kind(data, name=name)
        if kind == "openapi":
            from research_core.surface_import import SurfaceImportService

            if path is not None:
                return SurfaceImportService(
                    self.store, self.evidence_store
                ).import_artifact(
                    engagement_id,
                    path=path,
                    base_url=base_url,
                    label=label,
                )
            temp_path = _materialise_temp(data, name)
            try:
                return SurfaceImportService(
                    self.store, self.evidence_store
                ).import_artifact(
                    engagement_id,
                    path=temp_path,
                    base_url=base_url,
                    label=label,
                )
            finally:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
        if kind.startswith("graphql"):
            return self.record_graphql_import(
                engagement_id,
                raw=data,
                name=name,
                base_url=base_url,
                label=label,
                digest=digest,
                endpoint_path=endpoint_path,
            )
        raise ApiSchemaError("unsupported API schema artefact")

    def ingest_evidence_artifact(
        self,
        engagement_id: str,
        evidence_id: str,
        *,
        base_url: str,
        label: str = "",
        endpoint_path: str = "/graphql",
    ) -> dict[str, object]:
        """Turn an approved live exchange response into GraphQL schema intelligence.

        The intended workflow is: a researcher sends an introspection request
        through the governed live-request path (so policy, scope, permits and
        approvals apply), then this method reads that encrypted RUNTIME_EXCHANGE
        Evidence and analyses only its response body. It never performs network
        I/O itself and refuses non-exchange Evidence.
        """
        record = self.store.get_evidence(evidence_id)
        if record is None or str(record["engagement_id"]) != engagement_id:
            raise ValueError("Evidence is not in this Engagement")
        if str(record.get("evidence_type") or "") != "RUNTIME_EXCHANGE":
            raise ValueError(
                "API introspection import requires a RUNTIME_EXCHANGE Evidence record"
            )
        raw = self.evidence_store.read_verified(
            evidence_id,
            accessor="api-intelligence",
            purpose="evidence-schema-import",
        )
        try:
            payload = json.loads(raw)
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise ValueError("Evidence payload is not valid exchange JSON") from exc
        response = payload.get("response") if isinstance(payload, dict) else None
        if not isinstance(response, dict):
            raise ValueError("Evidence has no response object")
        body = response.get("body")
        if isinstance(body, (bytes, bytearray)):
            body_text = bytes(body).decode("utf-8", errors="strict")
        elif isinstance(body, str):
            body_text = body
        else:
            raise ValueError("Evidence response has no textual body")
        if not body_text.strip():
            raise ValueError("Evidence response body is empty")
        body_bytes = body_text.encode("utf-8")
        if detect_schema_kind(body_bytes, name="introspection.json") != "graphql_introspection":
            raise ValueError(
                "Evidence response is not a GraphQL introspection document"
            )
        digest = hashlib.sha256(body_bytes).hexdigest()
        summary = self.record_graphql_import(
            engagement_id,
            raw=body_bytes,
            name=f"evidence-{evidence_id[:8]}.json",
            base_url=base_url,
            label=label or "live-introspection",
            digest=digest,
            endpoint_path=endpoint_path,
        )
        intelligence = summary.get("api_intelligence")
        if isinstance(intelligence, dict):
            intelligence["source_evidence_id"] = evidence_id
        self.store.publish_event(
            engagement_id,
            event_type="API_INTROSPECTION_IMPORTED_FROM_EVIDENCE",
            aggregate_type="evidence",
            aggregate_id=evidence_id,
            payload={
                "evidence_id": evidence_id,
                "operation_count": int(summary.get("endpoints_imported") or 0),
                "features_mapped": summary.get("features_mapped", 0),
                "source": "approved-live-exchange-evidence",
            },
        )
        return summary

    def attack_surface_report(self, engagement_id: str) -> dict[str, object]:
        """Assemble an evidence-backed map from stored schema/correlation Evidence."""
        evidence = self.store.list_evidence(engagement_id)
        schema_ids = [
            str(item["evidence_id"])
            for item in evidence
            if str(item.get("evidence_type")) == "API_SCHEMA_SUMMARY"
        ]
        correlation_ids = [
            str(item["evidence_id"])
            for item in evidence
            if str(item.get("evidence_type")) == "API_BEHAVIOR_CORRELATION"
        ]
        summaries = []
        for evidence_id in schema_ids[-10:]:
            raw = json.loads(
                self.evidence_store.read_verified(
                    evidence_id, accessor="api-intelligence", purpose="attack-surface-report"
                )
            )
            analysis = raw.get("analysis") if isinstance(raw, dict) else {}
            if not isinstance(analysis, dict):
                continue
            summaries.append(
                {
                    "evidence_id": evidence_id,
                    "kind": analysis.get("kind"),
                    "format": analysis.get("format"),
                    "title": analysis.get("title"),
                    "api_version": analysis.get("api_version"),
                    "operation_count": analysis.get("operation_count"),
                    "summary": analysis.get("summary"),
                    "environments": analysis.get("environments", [])[:10],
                    "version_hints": analysis.get("version_hints", [])[:10],
                    "security_schemes": list((analysis.get("security_schemes") or {}).keys())[:20],
                }
            )
        correlations = []
        for evidence_id in correlation_ids[-10:]:
            raw = json.loads(
                self.evidence_store.read_verified(
                    evidence_id, accessor="api-intelligence", purpose="attack-surface-report"
                )
            )
            correlation = raw.get("correlation") if isinstance(raw, dict) else {}
            if isinstance(correlation, dict):
                correlations.append(
                    {
                        "evidence_id": evidence_id,
                        "labeled_schema_evidence_id": raw.get("schema_evidence_id"),
                        **{
                            key: correlation.get(key)
                            for key in (
                                "documented_operation_count",
                                "observed_endpoint_count",
                                "matched_endpoint_count",
                                "undocumented_endpoint_count",
                                "differential_count",
                                "differential_counts",
                            )
                        },
                    }
                )
        api_leads = [
            {
                "lead_id": str(item["lead_id"]),
                "title": str(item["title"]),
                "category": str(item["category"]),
                "lead_lifecycle": str(item.get("lead_lifecycle") or ""),
                "evidence_ids": json.loads(str(item.get("evidence_ids_json") or "[]")),
            }
            for item in self.store.list_leads(engagement_id)
            if str(item.get("category") or "").startswith(("API_", "GRAPHQL_"))
        ]
        from research_core.protocol_intelligence import protocol_surface_summary

        protocol = protocol_surface_summary(
            self.store, self.evidence_store, engagement_id
        )
        return {
            "engagement_id": engagement_id,
            "schema_summaries": summaries,
            "protocol_summaries": protocol["protocol_summaries"],
            "websocket_flows": protocol["websocket_flows"],
            "correlations": correlations,
            "api_leads": api_leads[:200],
            "api_lead_count": len(api_leads),
            "relationships": [
                item
                for item in self.store.list_relationships(engagement_id)
                if str(item.get("source_type") or "") in {
                    "api_resource",
                    "api_type",
                    "proto_message",
                }
                or str(item.get("target_type") or "") in {
                    "api_resource",
                    "api_type",
                    "proto_message",
                }
            ][:200],
            "network_request_sent": False,
        }


def _materialise_temp(data: bytes, name: str) -> Path:  # pragma: no cover
    import tempfile

    handle = tempfile.NamedTemporaryFile(
        prefix="zetsu-schema-", suffix=Path(str(name or "schema.json")).suffix, delete=False
    )
    try:
        handle.write(data)
        handle.close()
        return Path(handle.name)
    except Exception:
        handle.close()
        raise


__all__ = [
    "API_INTELLIGENCE_SCHEMA_VERSION",
    "MAX_SCHEMA_BYTES",
    "ApiIntelligenceService",
    "ApiSchemaError",
    "analyze_graphql_introspection",
    "analyze_graphql_sdl",
    "analyze_openapi_schema",
    "analyze_schema_bytes",
    "api_hypothesis_candidates",
    "browser_research_candidates",
    "correlate_observed",
    "detect_schema_kind",
]
