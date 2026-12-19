"""Import operator-supplied HTTP artefacts into the application map.

Real engagements rarely start from an unauthenticated crawl. A researcher already
has a logged-in browser session, a HAR capture, an OpenAPI description or a
Postman collection. This module turns those offline artefacts into Zetsu's own
Asset -> Application -> Feature -> Evidence model so hypotheses and live probes
can target the real endpoint surface instead of rediscovering it.

Security boundaries:

* No network request is made. Import is a local parse of a supplied file.
* Endpoints are imported only when the Engagement's active scope rules allow
  them, and when a reviewed program policy does not prohibit the host, method or
  path. Out-of-scope and policy-refused entries are counted, never mapped.
* Request headers, cookies, bodies and authentication values are never stored.
  The importer records only endpoint shapes (method, normalised path, parameter
  names, bounded response metadata) and reports how many credential-bearing
  entries were withheld. Supplying a session remains a separate, host-bound
  researcher action.
* Imported Evidence is marked as an operator-supplied context observation, not
  as an exchange made through Zetsu's transport. A feature's existence is not a
  finding and no claim is verified by importing it.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import xml.etree.ElementTree as ET
import xml.parsers.expat as expat
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from research_core.domain import ScopeStatus, parse_target_url
from research_core.entities import AssetEligibility, AssetKind, AssetScopeStatus
from research_core.policy import classify_scope_status
from research_core.parameter_intel import classify_parameter
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import EvidenceStore, Store

MAX_ARTIFACT_BYTES = 20 * 1024 * 1024
MAX_ENDPOINTS = 500
MAX_HAR_ENTRIES = 20000
MAX_PARAMS = 64
MAX_PATH_CHARS = 2048
MAX_LABEL_CHARS = 160
MAX_BODY_INSPECT_BYTES = 256 * 1024
MAX_VARIABLES_BYTES = 256 * 1024
MAX_VARIABLES = 200

_STATIC_EXTENSIONS = (
    ".css",
    ".js",
    ".mjs",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".webp",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".map",
    ".mp4",
    ".webm",
    ".mp3",
    ".avif",
    ".bmp",
)

_HTTP_METHODS = {
    "GET",
    "HEAD",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "OPTIONS",
    "TRACE",
    "CONNECT",
}

_METHOD_RE = re.compile(r"^[A-Z][A-Z0-9_-]{0,15}$")

_AUTH_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "authentication",
        "x-api-key",
        "api-key",
        "apikey",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "csrf-token",
        "x-session",
        "x-session-id",
        "x-session-token",
        "x-id-token",
        "x-jwt",
        "x-amz-security-token",
        "x-goog-api-key",
    }
)


@dataclass(frozen=True)
class SurfaceEndpoint:
    """One normalised endpoint shape recovered from an offline artefact."""

    source: str
    origin: str
    method: str
    path: str
    params: tuple[str, ...] = ()
    status: int = 0
    content_type: str = ""
    basis: str = "documented"
    parameter_types: tuple[tuple[str, str], ...] = ()

    @property
    def url(self) -> str:
        return self.origin + self.path

    @property
    def key(self) -> tuple[str, str, str]:
        return (self.origin, self.method, self.path)


@dataclass
class ParsedSurface:
    endpoints: list[SurfaceEndpoint] = field(default_factory=list)
    formats: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(
        default_factory=lambda: {
            "entries_seen": 0,
            "invalid": 0,
            "static_skipped": 0,
            "unresolved": 0,
            "auth_material_withheld": 0,
            "sensitive_path_skipped": 0,
            "truncated": 0,
        }
    )


def _clean_token(value: object, *, limit: int = 64) -> str:
    text = "".join(
        character
        for character in str(value or "").strip()
        if ord(character) >= 32 and ord(character) != 127
    )
    return text[:limit]


def _valid_method(value: object) -> str:
    method = str(value or "GET").strip().upper() or "GET"
    if not _METHOD_RE.fullmatch(method):
        return ""
    return method


def _origin_for(scheme: str, host: str, port: int) -> str:
    literal = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    return f"{scheme}://{literal}" if int(port) == default else f"{scheme}://{literal}:{int(port)}"


def _normalise_path(path: str) -> str:
    raw = str(path or "/").strip()
    if not raw:
        return "/"
    if not raw.startswith("/"):
        raw = "/" + raw
    if len(raw) > MAX_PATH_CHARS:
        raise ValueError("path exceeds the import limit")
    if "\\" in raw or "//" in raw or "?" in raw or "#" in raw:
        raise ValueError("path contains an ambiguous delimiter")
    if any(character.isspace() or ord(character) < 32 for character in raw):
        raise ValueError("path contains whitespace or control characters")
    return raw


def _merge_endpoint(
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint],
    endpoint: SurfaceEndpoint,
) -> None:
    existing = accumulator.get(endpoint.key)
    if existing is None:
        accumulator[endpoint.key] = endpoint
        return
    params = list(existing.params)
    for name in endpoint.params:
        if name not in params and len(params) < MAX_PARAMS:
            params.append(name)
    accumulator[endpoint.key] = SurfaceEndpoint(
        source=existing.source,
        origin=existing.origin,
        method=existing.method,
        path=existing.path,
        params=tuple(sorted(params)),
        status=endpoint.status or existing.status,
        content_type=endpoint.content_type or existing.content_type,
        basis=existing.basis,
        parameter_types=_merge_parameter_types(
            existing.parameter_types, endpoint.parameter_types
        ),
    )


def _endpoint_from_url(
    *,
    source: str,
    method: str,
    raw_url: str,
    params: list[str] | tuple[str, ...] = (),
    status: int = 0,
    content_type: str = "",
    basis: str = "documented",
    parameter_types: tuple[tuple[str, str], ...] = (),
) -> SurfaceEndpoint:
    parsed = parse_target_url(raw_url)
    path = _normalise_path(parsed.path or "/")
    origin = _origin_for(parsed.scheme, parsed.host, parsed.port)
    return _dedupe_params(
        SurfaceEndpoint(
            source=source,
            origin=origin,
            method=method,
            path=path,
            params=tuple(params),
            status=status,
            content_type=content_type,
            basis=basis,
            parameter_types=parameter_types,
        )
    )


def _dedupe_params(endpoint: SurfaceEndpoint) -> SurfaceEndpoint:
    cleaned: list[str] = []
    for name in endpoint.params:
        token = _clean_token(name, limit=64)
        if token and token not in cleaned:
            cleaned.append(token)
        if len(cleaned) >= MAX_PARAMS:
            break
    cleaned.sort()
    supplied = {
        _clean_token(name, limit=64): _clean_token(type_name, limit=32).lower()
        for name, type_name in endpoint.parameter_types
        if _clean_token(name, limit=64)
    }
    derived: list[tuple[str, str]] = []
    for name in cleaned:
        type_name = supplied.get(name)
        if not type_name:
            type_name = str(classify_parameter(name, "")["type"])
        derived.append((name, type_name or "string"))
    return SurfaceEndpoint(
        source=endpoint.source,
        origin=endpoint.origin,
        method=endpoint.method,
        path=endpoint.path,
        params=tuple(cleaned),
        status=endpoint.status,
        content_type=endpoint.content_type,
        basis=endpoint.basis,
        parameter_types=tuple(derived),
    )


def _is_static_asset(path: str) -> bool:
    lowered = path.lower()
    return any(lowered.endswith(extension) for extension in _STATIC_EXTENSIONS)


_UUID_SEGMENT = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_OPAQUE_SEGMENT = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX_SEGMENT = re.compile(r"^[A-Fa-f0-9]{32,}$")


def _is_sensitive_path(path: str) -> bool:
    """Whether a path contains a segment that looks like an embedded secret.

    Paths are real attack surface, so they cannot simply be thrown away. But a
    HAR path can also carry a bot token, signed reset token or opaque API key in
    a segment. Such endpoints are refused with a count rather than copied into
    Evidence under a promise that credentials are never stored. Common UUIDs and
    ordinary path words remain importable.
    """
    for segment in str(path or "").split("/"):
        if not segment or segment.startswith("{"):
            continue
        if _UUID_SEGMENT.fullmatch(segment):
            continue
        if _HEX_SEGMENT.fullmatch(segment):
            return True
        if ":" in segment and len(segment) >= 24:
            return True
        if (
            len(segment) >= 32
            and _OPAQUE_SEGMENT.fullmatch(segment)
            and any(character.isdigit() for character in segment)
            and any(character.isalpha() for character in segment)
        ):
            return True
        if (
            len(segment) >= 40
            and any(character.isdigit() for character in segment)
            and any(character.isalpha() for character in segment)
        ):
            return True
    return False


def _clean_media_type(value: object) -> str:
    return _clean_token(
        str(value or "").split(";", 1)[0], limit=120
    ).strip().lower()


def _merge_parameter_types(
    first: tuple[tuple[str, str], ...],
    second: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    merged: dict[str, str] = {}
    for group in (first, second):
        for name, type_name in group:
            key = _clean_token(name, limit=64)
            value = _clean_token(type_name, limit=32).lower() or "string"
            if not key:
                continue
            if key not in merged:
                merged[key] = value
            elif merged[key] != value:
                merged[key] = "mixed"
    return tuple(sorted(merged.items())[:MAX_PARAMS])


def _parameter_types_from_pairs(
    pairs: list[tuple[object, object]],
) -> tuple[tuple[str, str], ...]:
    """Classify parameter values into type names, never retaining values."""
    collected: list[tuple[str, str]] = []
    for name, value in pairs:
        key = _clean_token(name, limit=64)
        if not key:
            continue
        text = str(value if value is not None else "")[:256]
        entry = classify_parameter(key, text)
        collected.append((key, str(entry["type"])))
    return _merge_parameter_types((), tuple(collected))


def _url_param_pairs(raw_url: str) -> list[tuple[str, str]]:
    split = urlsplit(raw_url)
    return [
        (name, value)
        for name, value in parse_qsl(split.query, keep_blank_values=True)
    ]


def _json_body_pairs(text: object) -> list[tuple[str, object]]:
    if not isinstance(text, str) or not text.strip():
        return []
    if len(text.encode("utf-8", errors="ignore")) > MAX_BODY_INSPECT_BYTES:
        return []
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        return []
    if not isinstance(parsed, dict):
        return []
    pairs: list[tuple[str, object]] = []
    for key, value in parsed.items():
        token = _clean_token(key)
        if token:
            pairs.append((token, value))
        if len(pairs) >= MAX_PARAMS:
            break
    return pairs


def _header_pairs(value: object) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(value, dict):
        for key, item in value.items():
            pairs.append((str(key), str(item)))
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict) and "name" in item:
                pairs.append((str(item.get("name") or ""), str(item.get("value") or "")))
            elif isinstance(item, (list, tuple)) and len(item) >= 2:
                pairs.append((str(item[0]), str(item[1])))
    return pairs


def _has_auth_material(headers: object, cookies: object = None) -> bool:
    for name, value in _header_pairs(headers):
        if name.strip().lower() in _AUTH_HEADER_NAMES and value.strip():
            return True
    if isinstance(cookies, list):
        for item in cookies:
            if isinstance(item, dict):
                name = str(item.get("name") or "").strip()
                value = str(item.get("value") or "").strip()
                if name and value:
                    return True
    return False


def _json_body_keys(text: object) -> list[str]:
    return [name for name, _value in _json_body_pairs(text)]


def _content_type_from_headers(headers: object) -> str:
    for name, value in _header_pairs(headers):
        if name.strip().lower() == "content-type":
            return _clean_media_type(value)
    return ""


def _parse_har(log: object, parsed: ParsedSurface) -> None:
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list):
        raise ValueError("HAR log.entries must be a list")
    if not entries:
        raise ValueError("HAR contains no entries")
    if len(entries) > MAX_HAR_ENTRIES:
        parsed.notes.append(
            f"HAR entry count is {len(entries)}; only the first {MAX_HAR_ENTRIES} were inspected."
        )
    parsed.formats.append("har")
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}
    for entry in entries[:MAX_HAR_ENTRIES]:
        parsed.counts["entries_seen"] += 1
        if not isinstance(entry, dict):
            parsed.counts["invalid"] += 1
            continue
        request = entry.get("request")
        if not isinstance(request, dict):
            parsed.counts["invalid"] += 1
            continue
        raw_url = str(request.get("url") or "").strip()
        if not raw_url:
            parsed.counts["invalid"] += 1
            continue
        method = _valid_method(request.get("method"))
        if not method:
            parsed.counts["invalid"] += 1
            continue
        if _has_auth_material(request.get("headers"), request.get("cookies")):
            parsed.counts["auth_material_withheld"] += 1
        try:
            parsed_target = parse_target_url(raw_url)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        path = _normalise_path(parsed_target.path or "/")
        if _is_static_asset(path):
            parsed.counts["static_skipped"] += 1
            continue
        if _is_sensitive_path(path):
            parsed.counts["sensitive_path_skipped"] += 1
            continue
        param_pairs: list[tuple[object, object]] = list(
            _url_param_pairs(raw_url)
        )
        query_string = request.get("queryString")
        if isinstance(query_string, list):
            for item in query_string:
                if isinstance(item, dict):
                    param_pairs.append(
                        (str(item.get("name") or ""), item.get("value", ""))
                    )
        post_data = request.get("postData")
        if isinstance(post_data, dict):
            post_params = post_data.get("params")
            if isinstance(post_params, list):
                for item in post_params:
                    if isinstance(item, dict):
                        param_pairs.append(
                            (str(item.get("name") or ""), item.get("value", ""))
                        )
            param_pairs.extend(_json_body_pairs(post_data.get("text")))
        params = [str(name) for name, _value in param_pairs if str(name).strip()]
        parameter_types = _parameter_types_from_pairs(param_pairs)
        response = entry.get("response")
        status = 0
        content_type = ""
        if isinstance(response, dict):
            try:
                status = int(response.get("status") or 0)
            except (TypeError, ValueError):
                status = 0
            content = response.get("content")
            if isinstance(content, dict):
                content_type = _clean_media_type(content.get("mimeType"))
            if not content_type:
                content_type = _content_type_from_headers(response.get("headers"))
        try:
            endpoint = _endpoint_from_url(
                source="har",
                method=method,
                raw_url=_origin_for(
                    parsed_target.scheme, parsed_target.host, parsed_target.port
                )
                + path,
                params=params,
                status=status,
                content_type=content_type,
                basis="captured",
                parameter_types=parameter_types,
            )
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
            parsed.counts["truncated"] += 1
            continue
        _merge_endpoint(accumulator, endpoint)
    parsed.endpoints.extend(accumulator.values())


def _openapi_base(spec: dict, base_url: str) -> tuple[str, str]:
    """Return (origin, base_path) for an OpenAPI document."""
    explicit = str(base_url or "").strip()
    if explicit:
        try:
            parsed = parse_target_url(explicit)
        except ValueError as exc:
            raise ValueError(f"invalid --base-url: {exc}") from exc
        split = urlsplit(explicit)
        if split.query or split.fragment:
            raise ValueError("--base-url must not include a query or fragment")
        base_path = parsed.path if parsed.path and parsed.path != "/" else ""
        return _origin_for(parsed.scheme, parsed.host, parsed.port), base_path
    servers = spec.get("servers")
    candidate = ""
    if isinstance(servers, list):
        for server in servers:
            if isinstance(server, dict):
                url = str(server.get("url") or "").strip()
                if url and "{" not in url:
                    candidate = url
                    break
    if not candidate and spec.get("host"):
        schemes = spec.get("schemes")
        scheme = ""
        if isinstance(schemes, list) and schemes:
            scheme = str(schemes[0] or "").strip().lower()
        candidate = f"{scheme or 'https'}://{spec.get('host')}"
        base_path = str(spec.get("basePath") or "").strip()
        if base_path and base_path != "/":
            candidate = candidate.rstrip("/") + "/" + base_path.lstrip("/")
    if not candidate:
        raise ValueError(
            "OpenAPI import needs a base URL: supply --base-url or an absolute server URL"
        )
    try:
        parsed = parse_target_url(candidate)
    except ValueError as exc:
        raise ValueError(
            f"OpenAPI base URL must be absolute HTTP(S): {exc}"
        ) from exc
    split = urlsplit(candidate)
    if split.query or split.fragment:
        raise ValueError("OpenAPI base URL must not include a query or fragment")
    base_path = parsed.path if parsed.path and parsed.path != "/" else ""
    return _origin_for(parsed.scheme, parsed.host, parsed.port), base_path


def _schema_value_type(schema: object) -> str:
    if not isinstance(schema, dict):
        return ""
    schema_type = str(schema.get("type") or "").strip().lower()
    fmt = str(schema.get("format") or "").strip().lower()
    if schema_type == "integer":
        return "integer"
    if schema_type == "number":
        return "number"
    if schema_type == "boolean":
        return "boolean"
    if schema_type == "object":
        return "json"
    if schema_type == "array":
        return "string"
    if schema_type == "string":
        if fmt == "uuid":
            return "uuid"
        if fmt == "email":
            return "email"
        if fmt in {"uri", "url", "uri-reference"}:
            return "url"
        if fmt in {"date", "date-time"}:
            return "date"
        if schema.get("enum"):
            return "enum"
        return "string"
    return ""


def _schema_property_entries(schema: object) -> list[tuple[str, str]]:
    if not isinstance(schema, dict):
        return []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    entries: list[tuple[str, str]] = []
    for key, prop_schema in properties.items():
        token = _clean_token(key)
        if not token:
            continue
        explicit = _schema_value_type(prop_schema)
        if not explicit:
            explicit = str(classify_parameter(token, "")["type"])
        entries.append((token, explicit))
        if len(entries) >= MAX_PARAMS:
            break
    return entries


def _schema_properties(schema: object) -> list[str]:
    return [name for name, _type in _schema_property_entries(schema)]


def _parameter_entries(parameters: object) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    seen: set[str] = set()
    if not isinstance(parameters, list):
        return entries
    for parameter in parameters:
        if not isinstance(parameter, dict):
            continue
        token = _clean_token(parameter.get("name"))
        schema = parameter.get("schema")
        explicit = _schema_value_type(schema if isinstance(schema, dict) else parameter)
        if token:
            if token not in seen:
                if not explicit:
                    explicit = str(classify_parameter(token, "")["type"])
                entries.append((token, explicit))
                seen.add(token)
        else:
            for property_name, property_type in _schema_property_entries(schema):
                if property_name not in seen:
                    entries.append((property_name, property_type))
                    seen.add(property_name)
        if len(entries) >= MAX_PARAMS:
            break
    return entries[:MAX_PARAMS]


def _parameter_names(parameters: object) -> list[str]:
    return [name for name, _type in _parameter_entries(parameters)]


def _openapi_response(operation: dict, spec: dict) -> tuple[int, str]:
    responses = operation.get("responses")
    if not isinstance(responses, dict):
        return 0, ""
    preferred = [
        key
        for key in ("200", "201", "202", "204")
        if isinstance(responses.get(key), dict)
    ]
    keys = preferred or [
        key for key in responses if isinstance(responses.get(key), dict)
    ]
    if not keys:
        return 0, ""
    key = str(keys[0])
    status = int(key) if key.isdigit() else 0
    response = responses.get(key)
    content_type = ""
    if isinstance(response, dict):
        content = response.get("content")
        if isinstance(content, dict) and content:
            content_type = _clean_media_type(next(iter(content)))
        produces = operation.get("produces") or spec.get("produces")
        if not content_type and isinstance(produces, list) and produces:
            content_type = _clean_media_type(produces[0])
    return status, content_type


def _parse_openapi(spec: dict, parsed: ParsedSurface, base_url: str) -> None:
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        raise ValueError("OpenAPI document must contain a paths object")
    origin, base_path = _openapi_base(spec, base_url)
    parsed.formats.append("openapi")
    servers = spec.get("servers")
    if (
        not str(base_url or "").strip()
        and isinstance(servers, list)
        and len(servers) > 1
    ):
        parsed.notes.append(
            "OpenAPI lists multiple servers; only the first resolvable server URL was used."
        )
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}
    for raw_path, path_item in spec.get("paths", {}).items():
        if not isinstance(raw_path, str) or not isinstance(path_item, dict):
            continue
        parsed.counts["entries_seen"] += 1
        try:
            spec_path = _normalise_path(raw_path)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if base_path:
            full_path = base_path.rstrip("/") + "/" + spec_path.lstrip("/")
        else:
            full_path = spec_path
        full_path = _normalise_path(full_path)
        if _is_sensitive_path(full_path):
            parsed.counts["sensitive_path_skipped"] += 1
            continue
        path_parameters = _parameter_entries(path_item.get("parameters"))
        for raw_method, operation in path_item.items():
            method = str(raw_method or "").strip().upper()
            if method.lower() not in {"get", "head", "post", "put", "patch", "delete", "options", "trace"}:
                continue
            if not isinstance(operation, dict):
                continue
            method = _valid_method(method)
            if not method:
                continue
            entries = list(path_parameters)
            entry_names = {name for name, _type in entries}
            for name, type_name in _parameter_entries(operation.get("parameters")):
                if name not in entry_names:
                    entries.append((name, type_name))
                    entry_names.add(name)
            request_body = operation.get("requestBody")
            if isinstance(request_body, dict):
                content = request_body.get("content")
                if isinstance(content, dict):
                    for media in content.values():
                        if isinstance(media, dict):
                            for name, type_name in _schema_property_entries(
                                media.get("schema")
                            ):
                                if name not in entry_names:
                                    entries.append((name, type_name))
                                    entry_names.add(name)
            params = [name for name, _type in entries][:MAX_PARAMS]
            status, content_type = _openapi_response(operation, spec)
            try:
                endpoint = _endpoint_from_url(
                    source="openapi",
                    method=method,
                    raw_url=origin + full_path,
                    params=params,
                    status=status,
                    content_type=content_type,
                    parameter_types=tuple(entries[:MAX_PARAMS]),
                )
            except ValueError:
                parsed.counts["invalid"] += 1
                continue
            if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
                parsed.counts["truncated"] += 1
                continue
            _merge_endpoint(accumulator, endpoint)
    parsed.endpoints.extend(accumulator.values())


def _postman_url(value: object) -> str:
    if isinstance(value, str):
        return value.strip()
    if not isinstance(value, dict):
        return ""
    raw = str(value.get("raw") or "").strip()
    if raw:
        return raw
    protocol = str(value.get("protocol") or "https").strip()
    host = value.get("host")
    path = value.get("path")
    if isinstance(host, list):
        host_text = ".".join(str(item) for item in host if str(item).strip())
    else:
        host_text = str(host or "").strip()
    if isinstance(path, list):
        path_text = "/".join(str(item) for item in path if str(item).strip())
    else:
        path_text = str(path or "").strip()
    if not host_text:
        return ""
    return f"{protocol}://{host_text}" + (f"/{path_text}" if path_text else "")


_POSTMAN_VARIABLE = re.compile(r"\{\{\s*([^{}]{1,120}?)\s*\}\}")


def _resolve_postman_variables(value: str, variables: dict[str, str]) -> str:
    if not variables or "{{" not in value:
        return value
    return _POSTMAN_VARIABLE.sub(
        lambda match: variables.get(match.group(1).strip(), match.group(0)),
        value,
    )


def _postman_body_pairs(body: object) -> list[tuple[str, object]]:
    if not isinstance(body, dict):
        return []
    mode = str(body.get("mode") or "").strip().lower()
    if mode == "urlencoded":
        entries = body.get("urlencoded")
        if isinstance(entries, list):
            pairs: list[tuple[str, object]] = []
            for item in entries:
                if not isinstance(item, dict):
                    continue
                key = _clean_token(item.get("key"))
                if key:
                    pairs.append((key, item.get("value", "")))
                if len(pairs) >= MAX_PARAMS:
                    break
            return pairs
    raw = body.get("raw")
    if isinstance(raw, str) and mode == "raw":
        return _json_body_pairs(raw)
    return []


def _postman_body_params(body: object) -> list[str]:
    if not isinstance(body, dict):
        return []
    mode = str(body.get("mode") or "").strip().lower()
    if mode == "urlencoded":
        entries = body.get("urlencoded")
        if isinstance(entries, list):
            return [
                _clean_token(item.get("key"))
                for item in entries
                if isinstance(item, dict) and _clean_token(item.get("key"))
            ]
    raw = body.get("raw")
    if isinstance(raw, str):
        return _json_body_keys(raw) if mode == "raw" else []
    return []


def _parse_postman(
    collection: dict,
    parsed: ParsedSurface,
    base_url: str,
    variables: dict[str, str] | None = None,
) -> None:
    variables = variables or {}
    items = collection.get("item")
    if not isinstance(items, list):
        raise ValueError("Postman collection must contain an item array")
    parsed.formats.append("postman")
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}

    def visit(nodes: list, depth: int = 0) -> None:
        if depth > 16:
            parsed.notes.append("Postman nesting exceeded 16 levels; deeper folders were ignored.")
            return
        for node in nodes:
            if len(accumulator) > MAX_ENDPOINTS:
                parsed.notes.append(
                    f"Endpoint count exceeded {MAX_ENDPOINTS}; remaining endpoints were ignored."
                )
                return
            if not isinstance(node, dict):
                parsed.counts["invalid"] += 1
                continue
            children = node.get("item")
            if isinstance(children, list):
                visit(children, depth + 1)
                continue
            request = node.get("request")
            parsed.counts["entries_seen"] += 1
            if isinstance(request, str):
                request = {"method": "GET", "url": request}
            if not isinstance(request, dict):
                parsed.counts["invalid"] += 1
                continue
            method = _valid_method(request.get("method"))
            if not method:
                parsed.counts["invalid"] += 1
                continue
            headers = request.get("header")
            if _has_auth_material(headers) or isinstance(request.get("auth"), dict):
                parsed.counts["auth_material_withheld"] += 1
            raw_url = _postman_url(request.get("url"))
            if not raw_url:
                parsed.counts["invalid"] += 1
                continue
            raw_url = _resolve_postman_variables(raw_url, variables)
            if "{{" in raw_url or "}}" in raw_url:
                parsed.counts["unresolved"] += 1
                continue
            if raw_url.startswith("//"):
                # Protocol-relative references are resolved before scope
                # classification; never let a path concatenation turn another
                # host into an allowed base URL.
                parsed.counts["invalid"] += 1
                continue
            if raw_url.startswith("/"):
                if not base_url.strip():
                    parsed.counts["unresolved"] += 1
                    continue
                raw_url = base_url.strip().rstrip("/") + raw_url
            if not urlsplit(raw_url).scheme:
                if not base_url.strip():
                    parsed.counts["unresolved"] += 1
                    continue
                raw_url = base_url.strip().rstrip("/") + "/" + raw_url.lstrip("/")
            try:
                parsed_target = parse_target_url(raw_url)
            except ValueError:
                parsed.counts["invalid"] += 1
                continue
            path = _normalise_path(parsed_target.path or "/")
            if _is_static_asset(path):
                parsed.counts["static_skipped"] += 1
                continue
            if _is_sensitive_path(path):
                parsed.counts["sensitive_path_skipped"] += 1
                continue
            param_pairs: list[tuple[object, object]] = list(
                _url_param_pairs(raw_url)
            )
            param_pairs.extend(_postman_body_pairs(request.get("body")))
            params = [
                str(name) for name, _value in param_pairs if str(name).strip()
            ]
            parameter_types = _parameter_types_from_pairs(param_pairs)
            try:
                endpoint = _endpoint_from_url(
                    source="postman",
                    method=method,
                    raw_url=_origin_for(
                        parsed_target.scheme,
                        parsed_target.host,
                        parsed_target.port,
                    )
                    + path,
                    params=params,
                    parameter_types=parameter_types,
                )
            except ValueError:
                parsed.counts["invalid"] += 1
                continue
            if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
                parsed.counts["truncated"] += 1
                continue
            _merge_endpoint(accumulator, endpoint)

    visit(items)
    parsed.endpoints.extend(accumulator.values())


def _query_param_names(raw_url: str) -> list[str]:
    split = urlsplit(raw_url)
    return [name for name, _value in parse_qsl(split.query, keep_blank_values=True)]


def _parse_xml_root(data: bytes) -> ET.Element:
    if data[:4] in {b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff"}:
        raise ValueError("UTF-16/UTF-32 XML is not supported; export UTF-8 XML")
    if b"\x00" in data[:4096]:
        raise ValueError("XML contains NUL bytes; export UTF-8 XML")
    try:
        probe = expat.ParserCreate()
        probe.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

        def refuse(*_args: object) -> None:
            raise ValueError(
                "XML with a DTD or entity declaration is not supported"
            )

        probe.StartDoctypeDeclHandler = refuse
        probe.EntityDeclHandler = refuse
        probe.UnparsedEntityDeclHandler = refuse
        probe.ExternalEntityRefHandler = refuse
        probe.Parse(bytes(data), True)
    except expat.ExpatError as exc:
        raise ValueError("artefact is not valid XML") from exc
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ValueError("artefact is not valid XML") from exc


def _local_tag(value: object) -> str:
    return str(value or "").rsplit("}", 1)[-1].lower()


def _parse_burp_xml_root(root: ET.Element, parsed: ParsedSurface) -> None:
    items = [node for node in root.iter() if _local_tag(node.tag) == "item"]
    if not items:
        raise ValueError("Burp XML contains no item elements")
    parsed.formats.append("burp-xml")
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}
    for node in items:
        parsed.counts["entries_seen"] += 1
        fields = {
            _local_tag(child.tag): str(child.text or "").strip()
            for child in list(node)
        }
        raw_url = fields.get("url", "")
        if not raw_url and fields.get("host"):
            scheme = fields.get("protocol", "https").lower()
            host = fields.get("host", "")
            port = fields.get("port", "")
            if port and f":{port}" not in host:
                host = f"{host}:{port}"
            path = fields.get("path", "/") or "/"
            raw_url = f"{scheme}://{host}{path}"
        method = _valid_method(fields.get("method", "GET"))
        if not raw_url or not method:
            parsed.counts["invalid"] += 1
            continue
        try:
            parsed_target = parse_target_url(raw_url)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        path = _normalise_path(parsed_target.path or "/")
        if _is_static_asset(path):
            parsed.counts["static_skipped"] += 1
            continue
        if _is_sensitive_path(path):
            parsed.counts["sensitive_path_skipped"] += 1
            continue
        param_pairs = _url_param_pairs(raw_url)
        params = [name for name, _value in param_pairs]
        parameter_types = _parameter_types_from_pairs(param_pairs)
        try:
            endpoint = _endpoint_from_url(
                source="burp-xml",
                method=method,
                raw_url=_origin_for(
                    parsed_target.scheme, parsed_target.host, parsed_target.port
                )
                + path,
                params=params,
                basis="documented",
                parameter_types=parameter_types,
            )
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
            parsed.counts["truncated"] += 1
            continue
        _merge_endpoint(accumulator, endpoint)
    parsed.endpoints.extend(accumulator.values())


def _parse_wsdl_root(root: ET.Element, parsed: ParsedSurface) -> None:
    locations: list[str] = []
    for element in root.iter():
        tag = _local_tag(element.tag)
        candidate = ""
        if tag == "address":
            candidate = str(element.attrib.get("location") or "").strip()
        elif tag == "endpoint":
            candidate = str(element.attrib.get("address") or "").strip()
        if candidate and candidate not in locations:
            locations.append(candidate)
    if not locations:
        raise ValueError("WSDL contains no service address")
    parsed.formats.append("wsdl")
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}
    for location in locations:
        parsed.counts["entries_seen"] += 1
        try:
            parsed_target = parse_target_url(location)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        path = _normalise_path(parsed_target.path or "/")
        if _is_static_asset(path):
            parsed.counts["static_skipped"] += 1
            continue
        if _is_sensitive_path(path):
            parsed.counts["sensitive_path_skipped"] += 1
            continue
        try:
            endpoint = _endpoint_from_url(
                source="wsdl",
                method="POST",
                raw_url=_origin_for(
                    parsed_target.scheme, parsed_target.host, parsed_target.port
                )
                + path,
                params=(),
                content_type="text/xml",
                basis="documented",
            )
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
            parsed.counts["truncated"] += 1
            continue
        _merge_endpoint(accumulator, endpoint)
    parsed.endpoints.extend(accumulator.values())


def _parse_burp_xml(data: bytes, parsed: ParsedSurface) -> None:
    _parse_burp_xml_root(_parse_xml_root(data), parsed)


def _url_list_lines(text: str) -> list[str]:
    return [
        line.strip()
        for line in text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]


def _parse_url_list(text: str, parsed: ParsedSurface) -> None:
    lines = _url_list_lines(text)
    if not lines:
        raise ValueError("URL list contains no URLs")
    parsed.formats.append("url-list")
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}
    for line in lines:
        parsed.counts["entries_seen"] += 1
        try:
            parsed_target = parse_target_url(line)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        path = _normalise_path(parsed_target.path or "/")
        if _is_static_asset(path):
            parsed.counts["static_skipped"] += 1
            continue
        if _is_sensitive_path(path):
            parsed.counts["sensitive_path_skipped"] += 1
            continue
        param_pairs = _url_param_pairs(line)
        params = [name for name, _value in param_pairs]
        parameter_types = _parameter_types_from_pairs(param_pairs)
        try:
            endpoint = _endpoint_from_url(
                source="url-list",
                method="GET",
                raw_url=_origin_for(
                    parsed_target.scheme, parsed_target.host, parsed_target.port
                )
                + path,
                params=params,
                basis="documented",
                parameter_types=parameter_types,
            )
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
            parsed.counts["truncated"] += 1
            continue
        _merge_endpoint(accumulator, endpoint)
    parsed.endpoints.extend(accumulator.values())


def _curl_data_param_pairs(
    data: str, content_type: str
) -> list[tuple[str, object]]:
    if "@" in data and not data.startswith("{"):
        return []
    media = content_type.split(";", 1)[0].strip().lower()
    if "json" in media or data.lstrip().startswith("{"):
        return _json_body_pairs(data)
    if "application/x-www-form-urlencoded" in media or "=" in data:
        return [
            (name, value)
            for name, value in parse_qsl(data, keep_blank_values=True)
        ]
    return []


def _curl_data_param_names(data: str, content_type: str) -> list[str]:
    return [name for name, _value in _curl_data_param_pairs(data, content_type)]


_CURL_NO_VALUE = frozenset(
    {
        "-s", "-S", "-k", "-i", "-I", "-L", "-v", "-f",
        "--silent", "--show-error", "--insecure", "--include", "--head",
        "--location", "--fail", "--fail-with-body", "--compressed",
        "--path-as-is", "--raw", "--http1.0", "--http1.1", "--http2",
        "--http2-prior-knowledge", "--http3", "--tlsv1.0", "--tlsv1.1",
        "--tlsv1.2", "--tlsv1.3",
    }
)
_CURL_AUTH_VALUE = frozenset(
    {
        "-b", "--cookie", "-u", "--user", "--oauth2-bearer",
        "--proxy-user", "--proxy-basic", "--proxy-digest",
    }
)
_CURL_DATA_VALUE = frozenset(
    {
        "-d", "--data", "--data-raw", "--data-binary",
        "--data-urlencode", "--data-ascii", "--json",
    }
)
_CURL_HEADER_VALUE = frozenset({"-H", "--header"})
_CURL_URL_VALUE = frozenset({"--url"})
_CURL_IGNORE_VALUE = frozenset(
    {
        "-A", "--user-agent", "-e", "--referer", "-o", "--output",
        "-w", "--write-out", "-c", "--cookie-jar", "-x", "--proxy",
        "--cert", "--key", "--cacert", "--capath", "--key-type",
        "--cert-type", "--pass", "--ciphers", "--tls-max", "--pinnedpubkey",
        "--resolve", "--connect-to", "--url-query", "-m", "--max-time",
        "--connect-timeout", "--retry", "--retry-delay", "--retry-max-time",
        "--interface", "--dns-servers", "--limit-rate", "--max-filesize",
        "--unix-socket", "--abstract-unix-socket", "--socks5",
        "--socks5-hostname", "--preproxy", "--proxy-header",
        "-D", "--dump-header", "-T", "--upload-file", "-F", "--form",
        "--form-string", "-K", "--config", "--trace", "--trace-ascii",
        "--stderr", "--variable", "--expand-url", "--aws-sigv4",
    }
)
_CURL_VALUE_OPTIONS = (
    _CURL_AUTH_VALUE
    | _CURL_DATA_VALUE
    | _CURL_HEADER_VALUE
    | _CURL_URL_VALUE
    | _CURL_IGNORE_VALUE
)


def _parse_curl(text: str, parsed: ParsedSurface) -> None:
    normalized = text.replace("\\\r\n", " ").replace("\\\n", " ")
    commands: list[str] = []
    for line in normalized.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("$ "):
            stripped = stripped[2:].strip()
        if stripped.lower() == "curl" or stripped.lower().startswith("curl "):
            commands.append(stripped)
        else:
            parsed.counts["invalid"] += 1
    if not commands:
        raise ValueError("cURL artefact contains no curl command")
    parsed.formats.append("curl")
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}
    for command in commands:
        parsed.counts["entries_seen"] += 1
        try:
            tokens = shlex.split(command, posix=True)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if not tokens or tokens[0].lower() != "curl":
            parsed.counts["invalid"] += 1
            continue
        method = ""
        url = ""
        headers: list[tuple[str, str]] = []
        data_parts: list[str] = []
        get_mode = False
        auth_seen = False
        invalid_command = False
        options_done = False

        def apply_value(option: str, value: str) -> None:
            nonlocal method, url, auth_seen, get_mode
            if option in {"-X", "--request"}:
                method = value
            elif option in _CURL_AUTH_VALUE:
                auth_seen = True
            elif option in _CURL_DATA_VALUE:
                data_parts.append(value)
            elif option in _CURL_HEADER_VALUE:
                headers.append((value, ""))
            elif option in _CURL_URL_VALUE:
                url = value
            elif option == "-G" or option == "--get":
                get_mode = True
            # Every other known value-taking option is intentionally ignored:
            # proxy, TLS, output, timing and upload flags are not target URLs
            # and their values are never stored.

        index = 1
        while index < len(tokens):
            token = tokens[index]
            lowered = token.lower() if token.startswith("--") else token
            if token == "--" and not options_done:
                options_done = True
                index += 1
                continue
            if not options_done and token.startswith("-"):
                if token in {"-G", "--get"}:
                    get_mode = True
                    index += 1
                    continue
                if token in {"-I", "--head"}:
                    method = method or "HEAD"
                    index += 1
                    continue
                if lowered in _CURL_NO_VALUE:
                    index += 1
                    continue
                if token.startswith("--") and "=" in token:
                    option, value = token.split("=", 1)
                    lowered_option = option.lower()
                    if lowered_option in _CURL_VALUE_OPTIONS:
                        apply_value(lowered_option, value)
                        index += 1
                        continue
                    invalid_command = True
                    break
                if token in {"-X", "--request"}:
                    if index + 1 >= len(tokens):
                        invalid_command = True
                        break
                    apply_value(lowered, tokens[index + 1])
                    index += 2
                    continue
                if lowered in _CURL_VALUE_OPTIONS:
                    if index + 1 >= len(tokens):
                        invalid_command = True
                        break
                    apply_value(lowered, tokens[index + 1])
                    index += 2
                    continue
                if token.startswith("-") and not token.startswith("--") and len(token) > 2:
                    head = token[:2].lower()
                    if head in _CURL_VALUE_OPTIONS:
                        apply_value(head, token[2:])
                        index += 1
                        continue
                    if all(("-" + char) in _CURL_NO_VALUE for char in token[1:]):
                        if "I" in token[1:]:
                            method = method or "HEAD"
                        index += 1
                        continue
                # Unknown or malformed option: fail closed for this command rather
                # than treating an option value (for example a proxy URL) as the
                # target URL.
                invalid_command = True
                break
            if not url:
                url = token
            index += 1
        if invalid_command:
            parsed.counts["invalid"] += 1
            continue
        if auth_seen:
            parsed.counts["auth_material_withheld"] += 1
        header_names = [name.split(":", 1)[0] for name, _value in headers]
        if any(name.strip().lower() in _AUTH_HEADER_NAMES for name in header_names):
            parsed.counts["auth_material_withheld"] += 1
        content_type = ""
        for header in headers:
            name, separator, value = header[0].partition(":")
            if separator and name.strip().lower() == "content-type":
                content_type = _clean_media_type(value)
        if not url:
            parsed.counts["invalid"] += 1
            continue
        if "{{" in url or "}}" in url:
            parsed.counts["unresolved"] += 1
            continue
        method = _valid_method(method or ("POST" if data_parts and not get_mode else "GET"))
        if not method:
            parsed.counts["invalid"] += 1
            continue
        try:
            parsed_target = parse_target_url(url)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        path = _normalise_path(parsed_target.path or "/")
        if _is_static_asset(path):
            parsed.counts["static_skipped"] += 1
            continue
        if _is_sensitive_path(path):
            parsed.counts["sensitive_path_skipped"] += 1
            continue
        param_pairs: list[tuple[object, object]] = list(_url_param_pairs(url))
        for data in data_parts:
            param_pairs.extend(_curl_data_param_pairs(data, content_type))
        params = [str(name) for name, _value in param_pairs if str(name).strip()]
        parameter_types = _parameter_types_from_pairs(param_pairs)
        try:
            endpoint = _endpoint_from_url(
                source="curl",
                method=method,
                raw_url=_origin_for(
                    parsed_target.scheme, parsed_target.host, parsed_target.port
                )
                + path,
                params=params,
                content_type=content_type,
                basis="documented",
                parameter_types=parameter_types,
            )
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
            parsed.counts["truncated"] += 1
            continue
        _merge_endpoint(accumulator, endpoint)
    parsed.endpoints.extend(accumulator.values())


def _raw_request_blocks(text: str) -> list[str]:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")
    blocks: list[list[str]] = []
    current: list[str] = []
    request_line = re.compile(r"^[A-Z][A-Z0-9_-]{0,15}\s+\S+\s+HTTP/\d(?:\.\d)?\s*$")
    saw_headers = False
    for line in lines:
        if request_line.match(line.strip()):
            if current and (saw_headers or any(item.strip() for item in current)):
                blocks.append(current)
                current = []
            current.append(line)
            saw_headers = False
            continue
        current.append(line)
        if line.strip() and ":" in line and request_line.match(current[0].strip() if current else ""):
            saw_headers = True
    if current and any(item.strip() for item in current):
        blocks.append(current)
    return ["\n".join(block).strip() for block in blocks if any(item.strip() for item in block)]


def _parse_burp_raw(text: str, parsed: ParsedSurface, base_url: str) -> None:
    blocks = _raw_request_blocks(text)
    if not blocks:
        raise ValueError("raw HTTP artefact contains no request")
    base_parsed = None
    if str(base_url or "").strip():
        try:
            base_parsed = parse_target_url(str(base_url).strip())
        except ValueError as exc:
            raise ValueError(f"invalid --base-url: {exc}") from exc
        base_split = urlsplit(str(base_url).strip())
        if base_split.query or base_split.fragment or (base_split.path not in ("", "/")):
            raise ValueError("--base-url for a raw request must be an origin")
    parsed.formats.append("burp-raw")
    accumulator: dict[tuple[str, str, str], SurfaceEndpoint] = {}
    request_line_re = re.compile(
        r"^([A-Z][A-Z0-9_-]{0,15})\s+(\S+)\s+HTTP/\d(?:\.\d)?\s*$"
    )
    for block in blocks:
        parsed.counts["entries_seen"] += 1
        lines = block.split("\n")
        if not lines:
            parsed.counts["invalid"] += 1
            continue
        match = request_line_re.match(lines[0].strip())
        if not match:
            parsed.counts["invalid"] += 1
            continue
        method = _valid_method(match.group(1))
        target = match.group(2).strip()
        if not method or not target:
            parsed.counts["invalid"] += 1
            continue
        headers: list[tuple[str, str]] = []
        body_lines: list[str] = []
        in_body = False
        for line in lines[1:]:
            if not in_body and not line.strip():
                in_body = True
                continue
            if in_body:
                body_lines.append(line)
            else:
                name, separator, value = line.partition(":")
                if separator:
                    headers.append((name.strip(), value.strip()))
        header_map = {name.lower(): value for name, value in headers}
        if _has_auth_material(headers):
            parsed.counts["auth_material_withheld"] += 1
        if target.startswith(("http://", "https://")):
            raw_url = target
        else:
            if not target.startswith("/"):
                parsed.counts["invalid"] += 1
                continue
            if base_parsed is not None:
                origin = _origin_for(
                    base_parsed.scheme, base_parsed.host, base_parsed.port
                )
            else:
                host_header = header_map.get("host", "").strip()
                if not host_header:
                    parsed.counts["unresolved"] += 1
                    continue
                scheme = "http" if host_header.endswith(":80") else "https"
                origin = f"{scheme}://{host_header}"
            raw_url = origin.rstrip("/") + target
        try:
            parsed_target = parse_target_url(raw_url)
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        path = _normalise_path(parsed_target.path or "/")
        if _is_static_asset(path):
            parsed.counts["static_skipped"] += 1
            continue
        if _is_sensitive_path(path):
            parsed.counts["sensitive_path_skipped"] += 1
            continue
        param_pairs: list[tuple[object, object]] = list(
            _url_param_pairs(raw_url)
        )
        content_type = _clean_media_type(header_map.get("content-type", ""))
        body_text = "\n".join(body_lines)
        if body_text.strip():
            param_pairs.extend(
                _curl_data_param_pairs(body_text.strip(), content_type)
            )
        params = [str(name) for name, _value in param_pairs if str(name).strip()]
        parameter_types = _parameter_types_from_pairs(param_pairs)
        try:
            endpoint = _endpoint_from_url(
                source="burp-raw",
                method=method,
                raw_url=_origin_for(
                    parsed_target.scheme, parsed_target.host, parsed_target.port
                )
                + path,
                params=params,
                content_type=content_type,
                basis="documented",
                parameter_types=parameter_types,
            )
        except ValueError:
            parsed.counts["invalid"] += 1
            continue
        if endpoint.key not in accumulator and len(accumulator) >= MAX_ENDPOINTS:
            parsed.counts["truncated"] += 1
            continue
        _merge_endpoint(accumulator, endpoint)
    parsed.endpoints.extend(accumulator.values())


def load_variables_file(path: Path | str) -> dict[str, str]:
    """Load bounded string substitution variables for Postman collections.

    Only values used to resolve URL placeholders are kept in memory for the
    import; they are never written to Evidence or returned in the summary.
    """
    variable_path = Path(path).expanduser()
    if variable_path.is_symlink():
        raise PermissionError("variables file must not be a symlink")
    if not variable_path.is_file():
        raise ValueError("variables file does not exist or is not a regular file")
    if variable_path.stat().st_size > MAX_VARIABLES_BYTES:
        raise ValueError(
            f"variables file exceeds the {MAX_VARIABLES_BYTES}-byte limit"
        )
    try:
        document = json.loads(variable_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"variables file is not valid JSON ({type(exc).__name__})"
        ) from exc
    if not isinstance(document, dict) or not document:
        raise ValueError("variables file must be a non-empty JSON object")
    if len(document) > MAX_VARIABLES:
        raise ValueError(
            f"variables file exceeds the {MAX_VARIABLES}-variable limit"
        )
    values: dict[str, str] = {}
    for key, value in document.items():
        name = str(key or "").strip()
        if not name or len(name) > 128 or any(ord(c) < 32 for c in name):
            raise ValueError("variables file contains an invalid variable name")
        if not isinstance(value, str) or len(value) > 2048:
            raise ValueError(
                f"variable {name!r} must be a string of at most 2048 characters"
            )
        values[name] = value
    return values


def parse_surface_artifact(
    data: bytes,
    *,
    base_url: str = "",
    name: str = "",
    variables: dict[str, str] | None = None,
) -> ParsedSurface:
    """Parse an offline surface artefact into endpoint shapes.

    Supported formats: HAR, OpenAPI JSON, Postman collection JSON, Burp Suite
    XML export, WSDL/SOAP XML, raw HTTP request text, cURL command text, and
    line-delimited URL lists. The parser never follows a URL, executes a shell
    token or dereferences a schema reference.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("artefact content must be bytes")
    if len(data) > MAX_ARTIFACT_BYTES:
        raise ValueError(
            f"artefact exceeds the {MAX_ARTIFACT_BYTES}-byte import limit"
        )
    try:
        text = bytes(data).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError("artefact must be UTF-8 text") from exc
    stripped = text.strip()
    suffix = Path(str(name)).suffix.lower()
    parsed = ParsedSurface()
    if stripped.startswith("{"):
        try:
            document = json.loads(text)
        except json.JSONDecodeError as exc:
            if suffix in {".yaml", ".yml"}:
                raise ValueError(
                    "YAML artefacts are not parsed; export OpenAPI as JSON"
                ) from exc
            raise ValueError("artefact is not valid JSON") from exc
        if not isinstance(document, dict):
            raise ValueError("artefact root must be a JSON object")
        if isinstance(document.get("log"), dict):
            _parse_har(document["log"], parsed)
        elif isinstance(document.get("paths"), dict) and (
            "openapi" in document or "swagger" in document or "paths" in document
        ):
            _parse_openapi(document, parsed, base_url)
        elif isinstance(document.get("item"), list) and isinstance(
            document.get("info"), dict
        ):
            _parse_postman(document, parsed, base_url, variables)
        else:
            raise ValueError(
                "unsupported JSON artefact: expected HAR (log.entries), OpenAPI "
                "(paths) or a Postman collection (info + item)"
            )
    elif stripped.startswith("<"):
        root = _parse_xml_root(bytes(data))
        if _local_tag(root.tag) == "definitions":
            _parse_wsdl_root(root, parsed)
        else:
            _parse_burp_xml_root(root, parsed)
    else:
        lines = _url_list_lines(stripped)
        lowered = stripped[:4096].lower()
        if suffix in {".yaml", ".yml"} or (
            "openapi" in lowered or "swagger" in lowered or "paths:" in lowered
        ):
            raise ValueError(
                "YAML artefacts are not parsed; export OpenAPI as JSON"
            )
        if any(
            line.lower().startswith("curl ") or line.lower().startswith("$ curl ")
            for line in lines
        ):
            _parse_curl(stripped, parsed)
        elif lines and re.match(
            r"^[A-Z][A-Z0-9_-]{0,15}\s+\S+\s+HTTP/\d(?:\.\d)?\s*$",
            lines[0],
        ):
            _parse_burp_raw(stripped, parsed, base_url)
        elif lines and all(
            line.startswith(("http://", "https://")) for line in lines
        ):
            _parse_url_list(stripped, parsed)
        else:
            raise ValueError(
                "unsupported artefact: expected HAR, OpenAPI JSON, Postman JSON, "
                "Burp XML, WSDL XML, raw HTTP request, cURL command or URL list"
            )
    if int(parsed.counts.get("truncated", 0)) > 0:
        parsed.notes.append(
            f"{parsed.counts['truncated']} endpoint(s) beyond the "
            f"{MAX_ENDPOINTS} import cap were not retained."
        )
    return parsed

class SurfaceImportService:
    """Persist parsed artefacts into the Engagement's application map."""

    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def import_artifact(
        self,
        engagement_id: str,
        *,
        path: Path | str,
        base_url: str = "",
        label: str = "",
        variables: dict[str, str] | None = None,
    ) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Context import requires an existing Engagement")
        rules = self.store.get_active_scope_rules(engagement_id)
        if not rules:
            raise PermissionError(
                "Context import requires at least one active scope rule"
            )
        source_path = Path(path)
        try:
            size = source_path.stat().st_size
        except OSError as exc:
            raise ValueError(
                f"artefact could not be read: {type(exc).__name__}"
            ) from exc
        if size > MAX_ARTIFACT_BYTES:
            raise ValueError(
                f"artefact exceeds the {MAX_ARTIFACT_BYTES}-byte import limit"
            )
        try:
            raw = source_path.read_bytes()
        except OSError as exc:
            raise ValueError(
                f"artefact could not be read: {type(exc).__name__}"
            ) from exc
        artifact_label = _clean_token(
            str(label or source_path.name or "artifact"), limit=MAX_LABEL_CHARS
        ) or "artifact"
        digest = hashlib.sha256(raw).hexdigest()
        from research_core.protocol_intelligence import (
            ProtocolIntelligenceService,
            detect_protocol_kind,
        )

        protocol_kind = detect_protocol_kind(raw, name=source_path.name)
        if protocol_kind in {"proto", "protobuf_descriptor_set"}:
            return ProtocolIntelligenceService(
                self.store, self.evidence_store
            ).record_proto_import(
                engagement_id,
                raw=raw,
                name=source_path.name,
                base_url=base_url,
                label=artifact_label,
                digest=digest,
            )
        if protocol_kind == "websocket_transcript":
            return ProtocolIntelligenceService(
                self.store, self.evidence_store
            ).record_websocket_import(
                engagement_id,
                raw=raw,
                name=source_path.name,
                base_url=base_url,
                label=artifact_label,
                digest=digest,
            )
        from research_core.api_intelligence import (
            ApiIntelligenceService,
            ApiSchemaError,
            analyze_schema_bytes,
            detect_schema_kind,
        )

        schema_kind = detect_schema_kind(raw, name=source_path.name)
        if schema_kind.startswith("graphql"):
            return ApiIntelligenceService(
                self.store, self.evidence_store
            ).record_graphql_import(
                engagement_id,
                raw=raw,
                name=source_path.name,
                base_url=base_url,
                label=artifact_label,
                digest=digest,
            )
        from research_core.recon_inventory import (
            ReconInventoryService,
            detect_inventory_kind,
        )

        inventory_kind = detect_inventory_kind(raw, name=source_path.name)
        if inventory_kind and not schema_kind:
            return ReconInventoryService(
                self.store, self.evidence_store
            ).import_artifact(
                engagement_id,
                path=source_path,
                label=artifact_label,
            )
        schema_analysis: dict[str, object] | None = None
        schema_evidence_id = ""
        if schema_kind == "openapi":
            try:
                schema_analysis = analyze_schema_bytes(
                    raw,
                    name=source_path.name,
                    base_url=base_url,
                )
            except ApiSchemaError as exc:
                parsed = parse_surface_artifact(
                    raw,
                    base_url=base_url,
                    name=source_path.name,
                    variables=variables,
                )
                parsed.notes.append(
                    f"API schema analysis unavailable: {exc}"
                )
            else:
                parsed = parse_surface_artifact(
                    raw,
                    base_url=base_url,
                    name=source_path.name,
                    variables=variables,
                )
        else:
            parsed = parse_surface_artifact(
                raw,
                base_url=base_url,
                name=source_path.name,
                variables=variables,
            )
        policy = ProgramPolicyIngestor(self.store)
        has_policy = policy.active_policy(engagement_id) is not None
        in_scope: list[SurfaceEndpoint] = []
        out_of_scope = 0
        policy_refused = 0
        invalid = 0
        for endpoint in parsed.endpoints:
            try:
                target = parse_target_url(endpoint.url)
            except ValueError:
                invalid += 1
                continue
            status = classify_scope_status(rules, target)
            if status is not ScopeStatus.IN_SCOPE:
                out_of_scope += 1
                continue
            if has_policy:
                permitted, _reason = policy.permits(
                    engagement_id,
                    host=target.host,
                    method=endpoint.method,
                    path=target.path,
                )
                if not permitted:
                    policy_refused += 1
                    continue
            in_scope.append(endpoint)
        by_origin: dict[str, list[SurfaceEndpoint]] = defaultdict(list)
        for endpoint in in_scope:
            by_origin[endpoint.origin].append(endpoint)
        features_mapped = 0
        assets_touched: list[str] = []
        applications_touched: list[str] = []
        existing_applications = {
            str(item["asset_id"]): item
            for item in self.store.list_applications(engagement_id)
        }
        api_service = ApiIntelligenceService(self.store, self.evidence_store)
        operation_map: dict[tuple[str, str], dict[str, object]] = {}
        operation_evidence_ids: dict[str, str] = {}
        existing_lead_titles = (
            api_service._existing_lead_titles(engagement_id)
            if schema_analysis is not None
            else set()
        )
        if schema_analysis is not None:
            operation_map = {
                (
                    str(operation.get("method") or "").upper(),
                    str(operation.get("path") or ""),
                ): operation
                for operation in schema_analysis.get("operations") or []
                if isinstance(operation, dict)
            }
        if schema_analysis is not None and by_origin:
            first_origin = sorted(by_origin)[0]
            schema_evidence_id = api_service.save_schema_summary(
                engagement_id,
                schema_analysis,
                label=artifact_label,
                digest=digest,
                metadata={"origin": first_origin},
            )
        for origin, endpoints in sorted(by_origin.items()):
            targets = [parse_target_url(item.url) for item in endpoints]
            host = targets[0].host
            kind = (
                AssetKind.API.value
                if all(item.source == "openapi" for item in endpoints)
                else AssetKind.WEB_APP.value
            )
            asset = self.store.add_asset(
                engagement_id,
                origin=origin,
                kind=kind,
                scope_status=AssetScopeStatus.IN_SCOPE.value,
                eligibility=AssetEligibility.ELIGIBLE.value,
                source_reference=(
                    f"context-import:{parsed.formats[0]}:{digest[:12]}"
                ),
            )
            asset_id = str(asset["asset_id"])
            assets_touched.append(asset_id)
            summary_payload = {
                "source": "context-artifact",
                "artifact": {
                    "formats": list(parsed.formats),
                    "label": artifact_label,
                    "sha256": digest,
                },
                "origin": origin,
                "endpoints": [
                    {
                        "method": item.method,
                        "path_template": item.path,
                        "status": item.status,
                        "content_type": item.content_type,
                        "basis": item.basis,
                        "parameters": list(item.params),
                        "parameter_types": dict(item.parameter_types),
                    }
                    for item in endpoints
                ],
                "security_notes": (
                    "Operator-supplied offline artefact; endpoint shapes only. "
                    "Request headers, cookies, bodies and query values were "
                    "withheld; secret-shaped path segments were skipped."
                ),
            }
            summary_evidence_id, _summary_sha = self.evidence_store.save(
                engagement_id=engagement_id,
                evidence_type="CONTEXT_ARTIFACT_SUMMARY",
                raw_bytes=json.dumps(
                    summary_payload, sort_keys=True
                ).encode("utf-8"),
                metadata={
                    "origin": origin,
                    "label": artifact_label,
                    "digest": digest,
                    "source": "context-import",
                },
            )
            application = existing_applications.get(asset_id)
            if application is None:
                application = self.store.add_application(
                    engagement_id,
                    asset_id=asset_id,
                    name=host,
                    technology="",
                    evidence_id=summary_evidence_id,
                )
                existing_applications[asset_id] = application
            application_id = str(application["application_id"])
            applications_touched.append(application_id)
            for endpoint in sorted(endpoints, key=lambda item: item.key):
                captured = endpoint.basis == "captured"
                observation_payload = {
                    "source": "context-artifact",
                    "artifact": {
                        "format": endpoint.source,
                        "label": artifact_label,
                        "sha256": digest,
                    },
                    "provenance": {
                        "observed_by_zetsu": False,
                        "basis": endpoint.basis,
                    },
                    "origin": endpoint.origin,
                    "url": endpoint.url,
                    "path": endpoint.path,
                    "request": {
                        "method": endpoint.method,
                        "url": endpoint.url,
                    },
                    "response": {
                        "status": endpoint.status if captured else 0,
                        "headers": (
                            {"content-type": endpoint.content_type}
                            if captured and endpoint.content_type
                            else {}
                        ),
                        "body": "",
                    },
                    "documented_response": (
                        {
                            "status": endpoint.status,
                            "content_type": endpoint.content_type,
                        }
                        if not captured
                        else {"status": 0, "content_type": ""}
                    ),
                    "endpoints": [
                        {
                            "path_template": endpoint.path,
                            "methods": [endpoint.method],
                            "function_class": "UNKNOWN",
                            "security_notes": (
                                "Imported from an operator-supplied context "
                                "artefact; not observed through Zetsu transport."
                            ),
                            "parameters": list(endpoint.params),
                            "parameter_types": dict(
                                endpoint.parameter_types
                            ),
                        }
                    ],
                    "security_notes": (
                        "Endpoint shape only; request credentials, bodies and "
                        "query values were not retained."
                    ),
                }
                api_operation = operation_map.get(
                    (endpoint.method.upper(), endpoint.path)
                )
                if api_operation is not None:
                    observation_payload["api_intelligence"] = {
                        "kind": "openapi_operation",
                        "schema_evidence_id": schema_evidence_id,
                        "operation": api_operation,
                    }
                    observation_payload["endpoints"][0]["function_class"] = "REST_API"
                    observation_payload["endpoints"][0]["parameter_types"] = dict(
                        endpoint.parameter_types
                    )
                evidence_id, _sha = self.evidence_store.save(
                    engagement_id=engagement_id,
                    evidence_type="CONTEXT_ARTIFACT_OBSERVATION",
                    raw_bytes=json.dumps(
                        observation_payload, sort_keys=True
                    ).encode("utf-8"),
                    metadata={
                        "origin": endpoint.origin,
                        "label": artifact_label,
                        "digest": digest,
                        "source": endpoint.source,
                    },
                )
                if api_operation is not None:
                    operation_evidence_ids[
                        str(api_operation.get("operation_key") or "")
                    ] = evidence_id
                feature = self.store.add_feature(
                    engagement_id,
                    application_id=application_id,
                    name=f"{endpoint.method} {endpoint.path}",
                    description=(
                        f"Imported from {endpoint.source} artefact "
                        f"{artifact_label}; endpoint shape only, not tested."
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
        api_intelligence_summary: dict[str, object] | None = None
        if schema_analysis is not None:
            results = api_service.record_mapped_schema(
                engagement_id,
                analysis=schema_analysis,
                schema_evidence_id=schema_evidence_id,
                operation_evidence_ids=operation_evidence_ids,
                label=artifact_label,
                digest=digest,
                existing_titles=existing_lead_titles,
            )
            api_intelligence_summary = {
                "schema_kind": str(schema_analysis.get("kind") or "openapi"),
                "format": str(schema_analysis.get("format") or "openapi"),
                "title": str(schema_analysis.get("title") or ""),
                "api_version": str(schema_analysis.get("api_version") or ""),
                "operation_count": int(schema_analysis.get("operation_count") or 0),
                "summary": schema_analysis.get("summary"),
                "environments": list(schema_analysis.get("environments") or [])[:10],
                "version_hints": list(schema_analysis.get("version_hints") or [])[:10],
                "security_schemes": sorted(
                    (schema_analysis.get("security_schemes") or {}).keys()
                )[:20],
                "schema_evidence_id": schema_evidence_id,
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
            }
        summary: dict[str, object] = {
            "engagement_id": engagement_id,
            "artifact_label": artifact_label,
            "formats": list(parsed.formats),
            "sha256": digest,
            "entries_seen": int(parsed.counts.get("entries_seen", 0)),
            "endpoints_parsed": len(parsed.endpoints),
            "endpoints_imported": len(in_scope),
            "features_mapped": features_mapped,
            "assets": sorted(set(assets_touched)),
            "applications": sorted(set(applications_touched)),
            "skipped": {
                "out_of_scope": out_of_scope,
                "policy_refused": policy_refused,
                "static_assets": int(parsed.counts.get("static_skipped", 0)),
                "sensitive_paths": int(
                    parsed.counts.get("sensitive_path_skipped", 0)
                ),
                "truncated_endpoints": int(parsed.counts.get("truncated", 0)),
                "invalid": invalid + int(parsed.counts.get("invalid", 0)),
                "unresolved": int(parsed.counts.get("unresolved", 0)),
            },
            "credentials_withheld": int(
                parsed.counts.get("auth_material_withheld", 0)
            ),
            "notes": list(parsed.notes),
            "network_request_sent": False,
        }
        if api_intelligence_summary is not None:
            summary["api_intelligence"] = api_intelligence_summary
        self.store.publish_event(
            engagement_id,
            event_type="CONTEXT_ARTIFACT_IMPORTED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "formats": list(parsed.formats),
                "label": artifact_label,
                "digest": digest,
                "endpoints_imported": len(in_scope),
                "features_mapped": features_mapped,
                "out_of_scope": out_of_scope,
                "policy_refused": policy_refused,
                "credentials_withheld": int(
                    parsed.counts.get("auth_material_withheld", 0)
                ),
                "sensitive_paths_skipped": int(
                    parsed.counts.get("sensitive_path_skipped", 0)
                ),
                "truncated_endpoints": int(parsed.counts.get("truncated", 0)),
            },
        )
        return summary


__all__ = [
    "MAX_ARTIFACT_BYTES",
    "MAX_VARIABLES",
    "MAX_VARIABLES_BYTES",
    "ParsedSurface",
    "SurfaceEndpoint",
    "SurfaceImportService",
    "load_variables_file",
    "parse_surface_artifact",
]
