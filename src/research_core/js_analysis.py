"""Bounded static analysis of application JavaScript bundles.

The analyzer never executes bundle code and never stores bundle bodies. It
extracts declared route strings, GraphQL operation names, WebSocket endpoints,
source-map declarations, modern API-shaped path literals, and counts of
potential secret indicators (categories only, never values). Results are plain
facts for Recon leads and Evidence summaries.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

MAX_JS_CHARS = 2_000_000
MAX_PATHS = 100
MAX_OPERATIONS = 40
MAX_WEBSOCKETS = 20
MAX_SOURCE_MAPS = 20

_API_STRING = re.compile(
    r"""["'`](/(?:api|graphql)[A-Za-z0-9_./%?=&{}-]*)["'`]"""
)
_MODERN_PATH = re.compile(
    r"""["'`](/(?:rest|v\d+|rpc|gql|graphql|api)(?:/[A-Za-z0-9_./%-]*)?)["'`]"""
)
_GRAPHQL_OPERATION = re.compile(
    r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{0,80})\b"
)
_WEBSOCKET_LITERAL = re.compile(
    r"""["'`]((?:wss?|/)(?:[^"'`\s]*?(?:ws|websocket|socket\.io|sockjs|events|socket)(?:/[A-Za-z0-9_.-]*)?)(?:\?[^"'`\s]*)?)["'`]""",
    re.IGNORECASE,
)
_WEBSOCKET_PATH = re.compile(
    r"""^(?:wss?://[^/\s]+)?(/(?:[^?\s]*?(?:ws|websocket|socket\.io|sockjs|events|socket)(?:/[A-Za-z0-9_.-]*)?)?)(?:\?[^\s]*)?$""",
    re.IGNORECASE,
)
_SOURCE_MAP = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"`]+)")
_SECRET_INDICATORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("stripe_key", re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
)


@dataclass(frozen=True)
class JsAnalysis:
    api_paths: tuple[str, ...]
    modern_paths: tuple[str, ...]
    graphql_operations: tuple[dict[str, str], ...]
    websocket_paths: tuple[str, ...]
    source_map_paths: tuple[str, ...]
    secret_indicator_counts: dict[str, int]

    def as_dict(self) -> dict[str, object]:
        return {
            "api_paths": list(self.api_paths),
            "modern_paths": list(self.modern_paths),
            "graphql_operations": [dict(item) for item in self.graphql_operations],
            "websocket_paths": list(self.websocket_paths),
            "source_map_paths": list(self.source_map_paths),
            "secret_indicator_counts": dict(self.secret_indicator_counts),
        }


def _normalize_url_path(raw: str, *, base_url: str = "") -> str:
    text = str(raw or "").strip()
    if not text:
        return ""
    if not text.startswith(("http://", "https://", "ws://", "wss://")):
        if base_url:
            from urllib.parse import urljoin, urlsplit as _split

            joined = urljoin(base_url, text)
            return (_split(joined).path or "/")[:256]
        if text.startswith(("/", "./", "../")) and not text.startswith("//"):
            return text.split("?", 1)[0][:256]
    if text.startswith(("http://", "https://", "ws://", "wss://")):
        split = urlsplit(text)
        netloc = split.netloc.rsplit("@", 1)[-1]
        return urlunsplit((split.scheme, netloc, split.path or "/", "", ""))[:512]
    return text.split("?", 1)[0][:256]


def analyze_js_bundle(
    text: object,
    *,
    base_url: str = "",
    max_api_paths: int = MAX_PATHS,
    max_operations: int = MAX_OPERATIONS,
) -> JsAnalysis:
    """Return bounded static facts from a JavaScript bundle body."""
    if not isinstance(text, str) or not text:
        return JsAnalysis((), (), (), (), (), {})
    body = text[:MAX_JS_CHARS]
    api_paths: list[str] = []
    seen_api: set[str] = set()
    for match in _API_STRING.finditer(body):
        value = match.group(1)
        if value in seen_api:
            continue
        seen_api.add(value)
        api_paths.append(value)
        if len(api_paths) >= max_api_paths:
            break

    modern_paths: list[str] = []
    seen_modern = set(seen_api)
    for match in _MODERN_PATH.finditer(body):
        value = match.group(1)
        if value in seen_modern:
            continue
        seen_modern.add(value)
        modern_paths.append(value)
        if len(modern_paths) >= max_paths:
            break

    operations: list[dict[str, str]] = []
    seen_operations: set[tuple[str, str]] = set()
    for match in _GRAPHQL_OPERATION.finditer(body):
        key = (match.group(1).lower(), match.group(2))
        if key in seen_operations:
            continue
        seen_operations.add(key)
        operations.append({"type": key[0], "name": key[1]})
        if len(operations) >= max_operations:
            break

    websocket_paths: list[str] = []
    seen_websocket: set[str] = set()
    for match in _WEBSOCKET_LITERAL.finditer(body):
        raw = match.group(1)
        path_match = _WEBSOCKET_PATH.match(raw)
        candidate = path_match.group(1) if path_match and path_match.group(1) else raw
        normalized = _normalize_url_path(candidate, base_url=base_url)
        if not normalized or normalized in seen_websocket:
            continue
        seen_websocket.add(normalized)
        websocket_paths.append(normalized)
        if len(websocket_paths) >= MAX_WEBSOCKETS:
            break

    source_maps: list[str] = []
    seen_maps: set[str] = set()
    for match in _SOURCE_MAP.finditer(body):
        normalized = _normalize_url_path(match.group(1), base_url=base_url)
        if not normalized or normalized in seen_maps:
            continue
        seen_maps.add(normalized)
        source_maps.append(normalized)
        if len(source_maps) >= MAX_SOURCE_MAPS:
            break

    counts: dict[str, int] = {}
    for category, pattern in _SECRET_INDICATORS:
        count = len(pattern.findall(body))
        if count:
            counts[category] = min(count, 100)
    return JsAnalysis(
        api_paths=tuple(api_paths),
        modern_paths=tuple(modern_paths),
        graphql_operations=tuple(operations),
        websocket_paths=tuple(websocket_paths),
        source_map_paths=tuple(source_maps),
        secret_indicator_counts=counts,
    )


__all__ = ["JsAnalysis", "analyze_js_bundle"]
