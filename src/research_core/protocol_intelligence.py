"""Native protocol intelligence for gRPC/Protobuf and WebSocket transcripts.

Parses offline `.proto` schemas and WebSocket/stream message transcripts locally
without executing target code, opening sockets, or dereferencing imports. The
resulting bounded model contains operation/service/message relationships, input
and output field shapes, streaming and HTTP transcoding facts, and risk
indicators. Payload values, field values, credentials, URLs' query values and
message contents are never retained.

Results feed Evidence, Features, Leads and NEEDS_CONTEXT hypotheses through the
same integration points as OpenAPI/GraphQL analysis; this module grants no
execution authority.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from research_core.api_intelligence import (
    API_INTELLIGENCE_SCHEMA_VERSION,
    _api_scope,
    _clean,
    _safe_path,
    _safe_url,
)
from research_core.domain import ScopeStatus, parse_target_url
from research_core.entities import AssetEligibility, AssetKind, AssetScopeStatus
from research_core.policy import classify_scope_status
from research_core.program_policy import ProgramPolicyIngestor
from research_core.protobuf_descriptor import (
    DescriptorError,
    descriptor_set_to_proto_source,
    looks_like_descriptor_set,
)
from research_core.store import EvidenceStore, Store

MAX_PROTO_BYTES = 2 * 1024 * 1024
MAX_PROTO_MESSAGES = 250
MAX_PROTO_FIELDS = 120
MAX_PROTO_SERVICES = 60
MAX_PROTO_RPCS = 300
MAX_WEBSOCKET_BYTES = 4 * 1024 * 1024
MAX_WEBSOCKET_MESSAGES = 250
MAX_MESSAGE_FIELDS = 80
MAX_PROTO_LEADS = 60

_MUTATING_RPC_WORDS = re.compile(
    r"(?i)(?:^|_)(?:create|update|delete|remove|set|put|patch|write|add|modify|"
    r"reset|revoke|approve|reject|cancel|transfer|assign|bind|unbind|import|"
    r"upload|execute|run|submit|publish|enable|disable|deactivate|activate|"
    r"promote|demote|change|edit|save|send|invite|grant|register|deregister)(?:_|$)"
)
_READ_RPC_WORDS = re.compile(
    r"(?i)(?:^|_)(?:get|list|search|lookup|read|fetch|query|find|describe|"
    r"retrieve|export|download|view|watch|stream|count|check|validate|verify|"
    r"resolve|preview|render|status|health)(?:_|$)"
)
_SENSITIVE_FIELD = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|token|api[_-]?key|ssn|social_security|"
    r"credit[_-]?card|card[_-]?number|cvv|cvc|private[_-]?key|session[_-]?id|"
    r"cookie|hash|salt|otp|mfa[_-]?code|recovery[_-]?code)"
)
_PRIVILEGED_FIELD = re.compile(
    r"(?i)^(?:role|roles|is_admin|isadmin|admin|owner_id|tenant_id|permissions|"
    r"privileges|verified|email_verified|is_verified|balance|credits|status|"
    r"active|plan|price|amount|discount|approved|is_staff|superuser)$"
)
_SINK_FIELD = re.compile(
    r"(?i)^(?:url|uri|redirect(?:_?(?:url|uri))?|callback(?:_?(?:url|uri))?|"
    r"webhook|file|filename|path|source|endpoint|host|target|fetch|proxy|"
    r"(?:avatar|image|attachment|file|source|profile)(?:_?url)?)$"
)
_WS_ACTION = re.compile(
    r"(?i)^(?:create|update|delete|remove|set|put|patch|add|modify|reset|revoke|"
    r"approve|cancel|transfer|assign|submit|publish|execute|send|enable|disable|"
    r"subscribe|unsubscribe|join|leave|admin|role)(?:[A-Za-z0-9_.:-].*)?$"
)
_SAFE_TYPE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]{0,120}$")
def _snake_words(value: str) -> str:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", str(value or ""))
    return text.lower()


def _is_mutating_rpc(*candidates: object) -> bool:
    for candidate in candidates:
        snake = _snake_words(str(candidate or ""))
        if _MUTATING_RPC_WORDS.search(snake):
            return True
    return False


def _is_read_rpc(*candidates: object) -> bool:
    for candidate in candidates:
        snake = _snake_words(str(candidate or ""))
        if _READ_RPC_WORDS.search(snake):
            return True
    return False


_HTTP_BINDING = re.compile(
    r"(?i)^(get|post|put|patch|delete)\s*:\s*\"([^\"]{1,1024})\""
)
_OPTION_STRING = re.compile(r'"(?:\\.|[^"\\])*"')

_PUNCTUATION = frozenset("{}()[]<>=;,:.@-+")
_PROTO_KEYWORDS = frozenset(
    {
        "syntax",
        "edition",
        "package",
        "import",
        "option",
        "message",
        "service",
        "rpc",
        "returns",
        "stream",
        "enum",
        "oneof",
        "map",
        "reserved",
        "extensions",
        "extend",
        "group",
        "optional",
        "required",
        "repeated",
        "public",
        "weak",
    }
)


class ProtocolSchemaError(ValueError):
    """Raised when a protocol artefact cannot be safely analysed."""


def _decode_text(data: bytes | str) -> str:
    if isinstance(data, bytes):
        if len(data) > MAX_WEBSOCKET_BYTES:
            raise ProtocolSchemaError("protocol artefact exceeds the analysis limit")
        try:
            return data.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise ProtocolSchemaError("protocol artefact must be UTF-8") from exc
    text = str(data)
    if len(text) > MAX_WEBSOCKET_BYTES:
        raise ProtocolSchemaError("protocol artefact exceeds the analysis limit")
    return text


def detect_protocol_kind(data: bytes | str, *, name: str = "") -> str:
    """Detect `.proto`, binary FileDescriptorSet, or WebSocket transcript JSON."""
    if isinstance(data, bytes) and len(data) > MAX_WEBSOCKET_BYTES:
        raise ProtocolSchemaError("protocol artefact exceeds the analysis limit")
    if isinstance(data, str) and len(data) > MAX_WEBSOCKET_BYTES:
        raise ProtocolSchemaError("protocol artefact exceeds the analysis limit")
    suffix = Path(str(name)).suffix.lower()
    if isinstance(data, bytes):
        descriptor_suffix = suffix in {".pb", ".desc", ".protoset", ".descriptor", ".pbset"}
        binary_looking = b"\x00" in data[:4096]
        if descriptor_suffix or binary_looking:
            if looks_like_descriptor_set(bytes(data)):
                return "protobuf_descriptor_set"
    try:
        text = _decode_text(data)
    except ProtocolSchemaError:
        if isinstance(data, bytes) and looks_like_descriptor_set(bytes(data)):
            return "protobuf_descriptor_set"
        return ""
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            document = json.loads(text)
        except json.JSONDecodeError:
            return ""
        if not isinstance(document, dict):
            return ""
        endpoint = str(
            document.get("endpoint")
            or document.get("url")
            or document.get("websocket_url")
            or ""
        ).strip().lower()
        has_messages = any(
            isinstance(document.get(key), list)
            for key in ("messages", "frames", "events", "stream_events")
        )
        if has_messages and (
            endpoint.startswith(("ws://", "wss://"))
            or str(document).find("websocket") >= 0
            or str(document.get("transport") or "").lower() in {"websocket", "ws"}
        ):
            return "websocket_transcript"
        return ""
    if suffix == ".proto" or _might_be_proto(stripped):
        if re.search(r"(?m)^\s*(?:service|message)\s+[A-Za-z_]", stripped):
            return "proto"
    return ""


def _might_be_proto(text: str) -> bool:
    return bool(
        re.search(
            r"(?m)^\s*(?:syntax\s*=|edition\s*=|package\s+|import\s+|service\s+|message\s+)",
            text[:8192],
        )
    )


# ---------------------------------------------------------------------------
# Protobuf / gRPC analysis
# ---------------------------------------------------------------------------


class _ProtoTokens:
    def __init__(self, text: str):
        self.tokens: list[tuple[str, str]] = []
        index = 0
        length = len(text)
        while index < length:
            char = text[index]
            if char in " \t\r\n\ufeff":
                index += 1
                continue
            if text.startswith("//", index):
                newline = text.find("\n", index)
                index = length if newline < 0 else newline + 1
                continue
            if text.startswith("/*", index):
                end = text.find("*/", index + 2)
                if end < 0:
                    raise ProtocolSchemaError("unterminated proto block comment")
                index = end + 2
                continue
            if char in {'"', "'"}:
                quote = char
                cursor = index + 1
                escaped = False
                while cursor < length:
                    current = text[cursor]
                    if escaped:
                        escaped = False
                    elif current == "\\":
                        escaped = True
                    elif current == quote:
                        break
                    cursor += 1
                if cursor >= length:
                    raise ProtocolSchemaError("unterminated proto string literal")
                self.tokens.append(("STRING", text[index : cursor + 1]))
                index = cursor + 1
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
            if char.isdigit() or (char == "-" and index + 1 < length and text[index + 1].isdigit()):
                cursor = index + 1
                while cursor < length and (
                    text[cursor].isalnum() or text[cursor] in ".+-"
                ):
                    cursor += 1
                self.tokens.append(("NUMBER", text[index:cursor]))
                index = cursor
                continue
            if char in _PUNCTUATION:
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

    def expect(self, value: str) -> None:
        token = self.take()
        if token is None or token[1] != value:
            raise ProtocolSchemaError(f"expected {value!r} in proto schema")

    def expect_name(self) -> str:
        token = self.take()
        if token is None or token[0] != "NAME":
            raise ProtocolSchemaError("expected a name in proto schema")
        return token[1]

    def skip_statement(self) -> None:
        depth = 0
        while self.peek() is not None:
            token = self.take()
            if token is None:
                return
            if token[1] in "{[<(":
                depth += 1
            elif token[1] in "}]>)":
                depth = max(0, depth - 1)
            elif token[1] == ";" and depth == 0:
                return

    def skip_block(self) -> None:
        if not self.at("{"):
            self.skip_statement()
            return
        depth = 0
        while self.peek() is not None:
            token = self.take()
            if token is None:
                return
            if token[1] == "{":
                depth += 1
            elif token[1] == "}":
                depth -= 1
                if depth <= 0:
                    return

    def consume_option_tokens(self) -> list[tuple[str, str]]:
        """Consume an option statement up to ';' and return its tokens."""
        tokens: list[tuple[str, str]] = []
        depth = 0
        while self.peek() is not None:
            token = self.take()
            if token is None:
                break
            if token[1] in "{[<(":
                depth += 1
            elif token[1] in "}]>)":
                depth = max(0, depth - 1)
            if token[1] == ";" and depth == 0:
                break
            tokens.append(token)
            if len(tokens) >= 400:
                break
        return tokens


def _proto_type_ref(stream: _ProtoTokens) -> str:
    parts: list[str] = []
    if stream.at("."):
        stream.take()
        parts.append(".")
    while True:
        token = stream.take()
        if token is None or token[0] != "NAME":
            break
        parts.append(token[1])
        if stream.at("."):
            stream.take()
            continue
        break
    rendered = "".join(parts)
    if not rendered or not _SAFE_TYPE_NAME.fullmatch(rendered.replace(".", "_")) and not re.fullmatch(
        r"\.?[A-Za-z_][A-Za-z0-9_.]{0,120}", rendered
    ):
        return "Unknown"
    return rendered


def _proto_field_entry(
    name: str,
    type_name: str,
    *,
    qualifier: str = "",
    map_key_type: str = "",
    map_value_type: str = "",
    oneof: str = "",
) -> dict[str, object]:
    clean_name = _clean(name, limit=80)
    clean_type = _clean(type_name, limit=120) or "Unknown"
    entry: dict[str, object] = {
        "name": clean_name,
        "type": clean_type,
        "repeated": qualifier.lower() == "repeated",
        "optional": qualifier.lower() == "optional",
        "required": qualifier.lower() == "required",
        "map": bool(map_key_type),
        "oneof": oneof,
    }
    if map_key_type:
        entry["map_key_type"] = _clean(map_key_type, limit=40)
        entry["map_value_type"] = _clean(map_value_type, limit=80)
    return entry


def _parse_proto_options(
    tokens: list[tuple[str, str]],
) -> tuple[list[dict[str, str]], bool]:
    """Extract only bounded google.api.http bindings and deprecated flag."""
    bindings: list[dict[str, str]] = []
    deprecated = False
    text = "".join(
        token[1] if token[0] != "STRING" else token[1] for token in tokens
    )
    if "deprecated" in text.lower():
        for index, token in enumerate(tokens[:-2]):
            if token[0] == "NAME" and token[1].lower() == "deprecated":
                if tokens[index + 1][1] == "=" and tokens[index + 2][1].lower() in {
                    "true",
                    "1",
                }:
                    deprecated = True
                    break
    # HTTP bindings can contain nested selectors; inspect string literals only.
    joined = " ".join(
        f"{token[1]}" if token[0] == "STRING" else token[1] for token in tokens
    )
    if "google.api.http" in joined or any(
        token[0] == "NAME" and token[1].lower() in {"get", "post", "put", "patch", "delete"}
        for token in tokens
    ):
        for index, token in enumerate(tokens):
            if token[0] != "NAME":
                continue
            verb = token[1].lower()
            if verb not in {"get", "post", "put", "patch", "delete"}:
                continue
            if index + 2 >= len(tokens):
                continue
            if tokens[index + 1][1] != ":" or tokens[index + 2][0] != "STRING":
                continue
            raw_path = tokens[index + 2][1].strip("\"'")
            path = _safe_path(raw_path)
            if path and all(existing["path"] != path for existing in bindings):
                bindings.append({"method": verb.upper(), "path": path})
            if len(bindings) >= 8:
                break
    return bindings, deprecated


def analyze_proto_schema(text: str | bytes) -> dict[str, object]:
    """Parse a bounded `.proto` schema into services, messages and RPC operations."""
    source = _decode_text(text)
    stream = _ProtoTokens(source)
    package = ""
    syntax = "proto2"
    imports: list[str] = []
    messages: dict[str, list[dict[str, object]]] = {}
    enums: dict[str, int] = {}
    services: dict[str, list[dict[str, object]]] = {}
    message_depth_hits = 0

    def skip_bounded_block() -> None:
        stream.skip_block()

    def parse_message(parent: str = "", depth: int = 0) -> None:
        nonlocal message_depth_hits
        if depth > 6 or len(messages) >= MAX_PROTO_MESSAGES:
            message_depth_hits += 1
            if stream.at("{"):
                skip_bounded_block()
            return
        token = stream.take()
        if token is None or token[0] != "NAME":
            return
        name = _clean(token[1], limit=80)
        qualified = f"{parent}.{name}" if parent else name
        if stream.at("{"):
            stream.take()
        fields: list[dict[str, object]] = []
        messages.setdefault(qualified, fields)
        while stream.peek() is not None and not stream.at("}"):
            if len(fields) >= MAX_PROTO_FIELDS:
                stream.skip_statement()
                continue
            current = stream.peek()
            if current is None:
                break
            if current[0] == "STRING":
                stream.take()
                continue
            if current[1] == "}":
                break
            if current[1] == ";":
                stream.take()
                continue
            keyword = current[1] if current[0] == "NAME" else ""
            if keyword in {"message", "enum", "extend"}:
                if keyword == "message":
                    stream.take()
                    parse_message(qualified, depth + 1)
                elif keyword == "enum":
                    stream.take()
                    enum_token = stream.take()
                    if enum_token is not None and enum_token[0] == "NAME":
                        enum_name = (
                            f"{qualified}.{enum_token[1]}"
                            if parent or qualified
                            else enum_token[1]
                        )
                        if stream.at("{"):
                            skip_bounded_block()
                        if len(enums) < MAX_PROTO_MESSAGES:
                            enums[_clean(enum_name, limit=120)] = 0
                    else:
                        if stream.at("{"):
                            skip_bounded_block()
                else:
                    stream.take()
                    stream.skip_statement()
                continue
            if keyword == "oneof":
                stream.take()
                oneof_token = stream.take()
                oneof_name = (
                    _clean(oneof_token[1], limit=60)
                    if oneof_token is not None and oneof_token[0] == "NAME"
                    else ""
                )
                if stream.at("{"):
                    stream.take()
                    while stream.peek() is not None and not stream.at("}") and len(fields) < MAX_PROTO_FIELDS:
                        if stream.at("option"):
                            stream.take()
                            stream.skip_statement()
                            continue
                        if stream.at(";"):
                            stream.take()
                            continue
                        field = _parse_proto_field(oneof=oneof_name)
                        if field is not None:
                            fields.append(field)
                    if stream.at("}"):
                        stream.take()
                continue
            if keyword in {"option", "reserved", "extensions"}:
                stream.take()
                stream.skip_statement()
                continue
            field = _parse_proto_field()
            if field is not None and len(fields) < MAX_PROTO_FIELDS:
                fields.append(field)
            elif stream.peek() is not None and not stream.at("}") and not stream.at(";"):
                stream.skip_statement()
        if stream.at("}"):
            stream.take()

    def _parse_proto_field(oneof: str = "") -> dict[str, object] | None:
        # Parse a field declaration whose leading tokens have not been consumed.
        qualifier = ""
        token = stream.peek()
        if token is not None and token[0] == "NAME" and token[1] in {
            "optional",
            "required",
            "repeated",
        }:
            qualifier = stream.take()[1]  # type: ignore[index]
        if stream.at("map"):
            stream.take()
            if not stream.at("<"):
                stream.skip_statement()
                return None
            stream.take()
            key_type = _proto_type_ref(stream)
            if stream.at(","):
                stream.take()
            value_type = _proto_type_ref(stream)
            if stream.at(">"):
                stream.take()
            name_token = stream.take()
            if name_token is None or name_token[0] != "NAME":
                stream.skip_statement()
                return None
            # Skip `= number [options];`
            while stream.peek() is not None and not stream.at(";"):
                token = stream.take()
                if token is None:
                    break
                if token[1] == "{":
                    stream.skip_block()
            if stream.at(";"):
                stream.take()
            return _proto_field_entry(
                name_token[1],
                f"map<{key_type},{value_type}>",
                qualifier=qualifier,
                map_key_type=key_type,
                map_value_type=value_type,
                oneof=oneof,
            )
        if stream.at("."):
            stream.take()
            type_token = stream.take()
            type_name = (
                "." + type_token[1]
                if type_token is not None and type_token[0] == "NAME"
                else "Unknown"
            )
            while stream.at("."):
                stream.take()
                next_token = stream.take()
                if next_token is not None and next_token[0] == "NAME":
                    type_name += "." + next_token[1]
        else:
            type_token = stream.take()
            if type_token is None:
                return None
            if type_token[0] != "NAME":
                return None
            type_name = type_token[1]
            while stream.at("."):
                stream.take()
                next_token = stream.take()
                if next_token is not None and next_token[0] == "NAME":
                    type_name += "." + next_token[1]
        if stream.at("group"):
            stream.take()
            skip_name = stream.take()
            stream.skip_statement()
            if stream.at("{"):
                stream.skip_block()
            return None
        name_token = stream.take()
        if name_token is None or name_token[0] != "NAME":
            stream.skip_statement()
            return None
        # Skip `= number [options];`
        while stream.peek() is not None and not stream.at(";"):
            token = stream.take()
            if token is None:
                break
            if token[1] == "{":
                stream.skip_block()
        if stream.at(";"):
            stream.take()
        return _proto_field_entry(
            name_token[1],
            type_name,
            qualifier=qualifier,
            oneof=oneof,
        )

    def parse_service() -> None:
        token = stream.take()
        if token is None or token[0] != "NAME":
            if stream.at("{"):
                skip_bounded_block()
            return
        service_name = _clean(token[1], limit=80)
        if not stream.at("{"):
            stream.skip_statement()
            return
        stream.take()
        rpcs: list[dict[str, object]] = []
        services.setdefault(service_name, rpcs)
        while stream.peek() is not None and not stream.at("}"):
            current = stream.peek()
            if current is None:
                break
            if current[0] == "STRING":
                stream.take()
                continue
            if current[1] == ";":
                stream.take()
                continue
            if current[1] == "option":
                stream.take()
                stream.skip_statement()
                continue
            if current[1] != "rpc":
                stream.skip_statement()
                continue
            stream.take()
            if len(rpcs) >= MAX_PROTO_RPCS:
                stream.skip_statement()
                continue
            rpc_token = stream.take()
            if rpc_token is None or rpc_token[0] != "NAME":
                stream.skip_statement()
                continue
            rpc_name = _clean(rpc_token[1], limit=100)
            if not stream.at("("):
                stream.skip_statement()
                continue
            stream.take()
            client_streaming = False
            if stream.at("stream"):
                stream.take()
                client_streaming = True
            request_type = _proto_type_ref(stream)
            if not stream.at(")"):
                stream.skip_statement()
                continue
            stream.take()
            if not stream.at("returns"):
                stream.skip_statement()
                continue
            stream.take()
            if not stream.at("("):
                stream.skip_statement()
                continue
            stream.take()
            server_streaming = False
            if stream.at("stream"):
                stream.take()
                server_streaming = True
            response_type = _proto_type_ref(stream)
            if stream.at(")"):
                stream.take()
            bindings: list[dict[str, str]] = []
            deprecated = False
            if stream.at("{"):
                stream.take()
                option_tokens: list[tuple[str, str]] = []
                while stream.peek() is not None and not stream.at("}"):
                    if stream.at("option"):
                        stream.take()
                        option_tokens.extend(stream.consume_option_tokens())
                    elif stream.at(";"):
                        stream.take()
                    else:
                        token = stream.take()
                        if token is None:
                            break
                if stream.at("}"):
                    stream.take()
                bindings, deprecated = _parse_proto_options(option_tokens)
            elif stream.at(";"):
                stream.take()
            rpcs.append(
                {
                    "name": rpc_name,
                    "request_type": request_type,
                    "response_type": response_type,
                    "client_streaming": client_streaming,
                    "server_streaming": server_streaming,
                    "http_bindings": bindings,
                    "deprecated": deprecated,
                }
            )
        if stream.at("}"):
            stream.take()

    while stream.peek() is not None:
        current = stream.peek()
        if current is None:
            break
        if current[0] == "STRING":
            stream.take()
            continue
        if current[1] == ";":
            stream.take()
            continue
        if current[0] != "NAME":
            stream.take()
            continue
        keyword = current[1]
        if keyword == "syntax":
            stream.take()
            if stream.at("="):
                stream.take()
            value = stream.take()
            if value is not None and value[0] == "STRING":
                syntax = _clean(value[1].strip("\"'"), limit=24) or "proto2"
            stream.skip_statement()
            continue
        if keyword == "edition":
            stream.take()
            stream.skip_statement()
            continue
        if keyword == "package":
            stream.take()
            parts: list[str] = []
            while stream.peek() is not None and not stream.at(";"):
                token = stream.take()
                if token is not None and token[0] == "NAME":
                    parts.append(token[1])
                elif token is not None and token[1] != ".":
                    break
            if stream.at(";"):
                stream.take()
            package = _clean(".".join(parts), limit=120)
            continue
        if keyword == "import":
            stream.take()
            if stream.at("public") or stream.at("weak"):
                stream.take()
            token = stream.take()
            if token is not None and token[0] == "STRING":
                path = _safe_path(token[1].strip("\"'"))
                if path != "/" and path not in imports and len(imports) < 20:
                    imports.append(path)
            stream.skip_statement()
            continue
        if keyword == "message":
            stream.take()
            parse_message("", 0)
            continue
        if keyword == "service":
            stream.take()
            parse_service()
            continue
        if keyword == "enum":
            stream.take()
            name_token = stream.take()
            if name_token is not None and name_token[0] == "NAME":
                if stream.at("{"):
                    depth = 0
                    value_count = 0
                    while stream.peek() is not None:
                        token = stream.take()
                        if token is None:
                            break
                        if token[1] == "{":
                            depth += 1
                        elif token[1] == "}":
                            depth -= 1
                            if depth <= 0:
                                break
                        elif depth == 1 and token[0] == "NAME":
                            value_count += 1
                    if len(enums) < MAX_PROTO_MESSAGES:
                        enums[_clean(name_token[1], limit=120)] = value_count
                else:
                    stream.skip_statement()
            else:
                stream.skip_statement()
            continue
        if keyword == "extend":
            stream.take()
            stream.skip_statement()
            if stream.at("{"):
                stream.skip_block()
            continue
        if keyword == "option":
            stream.take()
            stream.skip_statement()
            continue
        stream.take()
        stream.skip_statement()

    # Resolve message fields and operations.
    def base_type(type_name: str) -> str:
        cleaned = str(type_name or "").lstrip(".")
        if cleaned.startswith("map<"):
            return "map"
        return cleaned

    def flatten_fields(
        type_name: str,
        *,
        prefix: str = "",
        depth: int = 0,
        seen: frozenset[str] = frozenset(),
        limit: int = 80,
    ) -> list[dict[str, object]]:
        cleaned = base_type(type_name)
        fields = messages.get(cleaned)
        if fields is None or depth > 2 or cleaned in seen or len(fields) == 0:
            return []
        output: list[dict[str, object]] = []
        seen_next = seen | {cleaned}
        for field in fields:
            if len(output) >= limit:
                break
            entry = dict(field)
            entry["name"] = prefix + str(field["name"])
            entry["type"] = str(field.get("type") or "").lstrip(".")
            output.append(entry)
            target = base_type(str(field.get("type") or ""))
            if (
                isinstance(target, str)
                and target in messages
                and depth < 2
                and target not in seen_next
            ):
                nested = flatten_fields(
                    target,
                    prefix=str(entry["name"]) + ".",
                    depth=depth + 1,
                    seen=seen_next,
                    limit=limit - len(output),
                )
                output.extend(nested)
        return output[:limit]

    operations: list[dict[str, object]] = []
    relationships: list[dict[str, object]] = []
    risk_counts: Counter[str] = Counter()
    for service_name in sorted(services):
        for rpc in services[service_name]:
            if len(operations) >= MAX_PROTO_RPCS:
                break
            rpc_name = str(rpc["name"])
            request_type = str(rpc["request_type"])
            response_type = str(rpc["response_type"])
            bindings = list(rpc.get("http_bindings") or [])
            if bindings:
                method = str(bindings[0]["method"])
                path = str(bindings[0]["path"])
            else:
                method = "POST"
                prefix = f"/{package}.{service_name}" if package else f"/{service_name}"
                path = _safe_path(f"{prefix}/{rpc_name}")
            input_fields = flatten_fields(request_type)
            output_fields = flatten_fields(response_type)
            input_names = [str(item["name"]) for item in input_fields]
            output_names = [str(item["name"]) for item in output_fields]
            privileged_fields = sorted(
                str(item["name"])
                for item in input_fields
                if _PRIVILEGED_FIELD.search(
                    str(item["name"]).split(".")[-1].split("[]", 1)[0]
                )
            )
            sensitive_outputs = sorted(
                str(item["name"])
                for item in output_fields
                if _SENSITIVE_FIELD.search(
                    str(item["name"]).split(".")[-1].split("[]", 1)[0]
                )
            )
            sink_inputs = sorted(
                str(item["name"])
                for item in input_fields
                if _SINK_FIELD.search(str(item["name"]).split(".")[-1])
            )
            semantic_channels: list[str] = []
            if _is_mutating_rpc(rpc_name, path.rsplit("/", 1)[-1]):
                semantic_channels.append("STATE_CHANGING")
            elif _is_read_rpc(rpc_name, path.rsplit("/", 1)[-1]):
                semantic_channels.append("READ_ONLY")
            if any(binding.get("method") in {"PUT", "PATCH", "DELETE"} for binding in bindings):
                semantic_channels.append("STATE_CHANGING")
            if any(binding.get("method") in {"GET", "HEAD"} for binding in bindings) and len(bindings) == 1:
                semantic_channels.append("READ_ONLY")
            operation_class = (
                "STATE_CHANGING"
                if "STATE_CHANGING" in semantic_channels
                else ("READ_ONLY" if "READ_ONLY" in semantic_channels else "UNKNOWN")
            )
            streaming = bool(rpc.get("client_streaming") or rpc.get("server_streaming"))
            risk_indicators: list[str] = []
            risk_details: dict[str, object] = {}
            if rpc.get("client_streaming") and rpc.get("server_streaming"):
                risk_indicators.append("bidirectional_streaming")
            elif rpc.get("client_streaming"):
                risk_indicators.append("client_streaming")
            elif rpc.get("server_streaming"):
                risk_indicators.append("server_streaming")
            if operation_class == "STATE_CHANGING":
                risk_indicators.append("state_changing_rpc")
            if bindings:
                risk_indicators.append("http_transcoding_binding")
                risk_details["http_bindings"] = [
                    {
                        "method": str(item.get("method") or ""),
                        "path": str(item.get("path") or ""),
                    }
                    for item in bindings[:8]
                ]
            if privileged_fields:
                risk_indicators.append("mass_assignment_fields")
                risk_details["privileged_fields"] = privileged_fields[:20]
            if sensitive_outputs:
                risk_indicators.append("sensitive_response_fields")
                risk_details["sensitive_response_fields"] = sensitive_outputs[:20]
            if sink_inputs:
                risk_indicators.append("argument_sink_candidate")
                risk_details["sink_arguments"] = sink_inputs[:12]
            if rpc.get("deprecated"):
                risk_indicators.append("deprecated_operation")
            if request_type and response_type:
                for field in messages.get(base_type(request_type), [])[:MAX_PROTO_FIELDS]:
                    target = base_type(str(field.get("type") or ""))
                    if target in messages and len(relationships) < 120:
                        relationship = {
                            "source_type": base_type(request_type),
                            "field": str(field.get("name") or ""),
                            "target_type": target,
                            "relation": "MESSAGE_FIELD",
                        }
                        if relationship not in relationships:
                            relationships.append(relationship)
                for field in messages.get(base_type(response_type), [])[:MAX_PROTO_FIELDS]:
                    target = base_type(str(field.get("type") or ""))
                    if target in messages and len(relationships) < 120:
                        relationship = {
                            "source_type": base_type(response_type),
                            "field": str(field.get("name") or ""),
                            "target_type": target,
                            "relation": "MESSAGE_FIELD",
                        }
                        if relationship not in relationships:
                            relationships.append(relationship)
            for indicator in risk_indicators:
                risk_counts[indicator] += 1
            operations.append(
                {
                    "operation_key": f"{service_name}.{rpc_name}",
                    "service": service_name,
                    "name": rpc_name,
                    "full_name": (
                        f"{package}.{service_name}.{rpc_name}"
                        if package
                        else f"{service_name}.{rpc_name}"
                    ),
                    "method": method,
                    "path": path,
                    "http_bindings": bindings,
                    "request_type": base_type(request_type),
                    "response_type": base_type(response_type),
                    "client_streaming": bool(rpc.get("client_streaming")),
                    "server_streaming": bool(rpc.get("server_streaming")),
                    "streaming": streaming,
                    "deprecated": bool(rpc.get("deprecated")),
                    "operation_class": operation_class,
                    "wire_protocol": "grpc",
                    "appears_public": False,
                    "auth_requirement": "UNDECLARED",
                    "parameter_names": input_names[:80],
                    "input_names": input_names[:80],
                    "input_fields": input_fields[:80],
                    "output_fields": output_fields[:80],
                    "privileged_fields": privileged_fields[:20],
                    "sensitive_output_fields": sensitive_outputs[:20],
                    "sink_inputs": sink_inputs[:12],
                    "risk_indicators": sorted(set(risk_indicators)),
                    "risk_details": risk_details,
                    "responses": [],
                }
            )
    message_summaries = {
        name: {
            "field_count": len(fields),
            "field_names": [str(field["name"]) for field in fields[:40]],
            "field_types": {
                str(field["name"]): str(field["type"]) for field in fields[:40]
            },
        }
        for name, fields in list(sorted(messages.items()))[:MAX_PROTO_MESSAGES]
    }
    summary = {
        "operation_count": len(operations),
        "service_count": len(services),
        "message_count": len(messages),
        "enum_count": len(enums),
        "streaming_operation_count": sum(
            1 for item in operations if item["streaming"]
        ),
        "state_changing_operation_count": sum(
            1 for item in operations if item["operation_class"] == "STATE_CHANGING"
        ),
        "http_binding_count": sum(
            len(item["http_bindings"]) for item in operations
        ),
        "truncated_messages": message_depth_hits,
        "risk_indicator_counts": dict(sorted(risk_counts.items())),
    }
    return {
        "schema_version": API_INTELLIGENCE_SCHEMA_VERSION,
        "kind": "proto",
        "format": "protobuf",
        "syntax": syntax,
        "package": package,
        "imports": imports,
        "services": sorted(services),
        "operations": operations,
        "messages": message_summaries,
        "enums": dict(sorted(enums.items())[:MAX_PROTO_MESSAGES]),
        "resource_relationships": relationships,
        "summary": summary,
        "analysis_basis": "documented-schema",
        "title": f"Protobuf schema {package}".strip(),
        "api_version": "",
        "operation_count": len(operations),
    }


def analyze_proto_descriptor_set(data: bytes) -> dict[str, object]:
    """Decode a binary FileDescriptorSet and analyze it with the native proto parser."""
    if not isinstance(data, (bytes, bytearray)):
        raise ProtocolSchemaError("FileDescriptorSet must be binary bytes")
    raw = bytes(data)
    if not raw:
        raise ProtocolSchemaError("FileDescriptorSet is empty")
    try:
        source, metadata = descriptor_set_to_proto_source(raw)
    except DescriptorError as exc:
        raise ProtocolSchemaError(str(exc)) from exc
    analysis = analyze_proto_schema(source)
    analysis["artifact_format"] = "protobuf-descriptor-set"
    analysis["descriptor_set"] = metadata
    package = str(analysis.get("package") or "")
    analysis["title"] = (
        f"Protobuf descriptor set {package}".strip()
        if package
        else "Protobuf descriptor set"
    )
    return analysis


# ---------------------------------------------------------------------------
# WebSocket / stream message-flow analysis
# ---------------------------------------------------------------------------


def _normalise_direction(value: object) -> str:
    text = str(value or "").strip().lower()
    if text in {"client", "sent", "outbound", "send", "request", "to_server", "c2s"}:
        return "CLIENT"
    if text in {"server", "received", "inbound", "recv", "response", "from_server", "s2c"}:
        return "SERVER"
    return "UNKNOWN"


def _safe_message_type(value: object) -> str:
    text = _clean(value, limit=80)
    if not text:
        return ""
    if re.fullmatch(r"[A-Za-z0-9_.:/-]{1,80}", text):
        return text
    return ""


def _shape_from_payload(payload: object, *, depth: int = 0) -> dict[str, object]:
    """Return field names/types only; never payload values."""
    fields: list[dict[str, object]] = []
    sensitive: list[str] = []
    action_state_changing = False
    message_type = ""
    keys: list[str] = []
    if isinstance(payload, (bytes, bytearray)):
        payload = bytes(payload).decode("utf-8", errors="replace")
    if isinstance(payload, str):
        stripped = payload.strip()
        if stripped.startswith(("{", "[")):
            try:
                payload = json.loads(stripped)
            except json.JSONDecodeError:
                return {
                    "fields": [],
                    "field_names": [],
                    "sensitive_fields": [],
                    "message_type": "",
                    "action_state_changing": False,
                    "payload_kind": "text",
                }
        else:
            return {
                "fields": [],
                "field_names": [],
                "sensitive_fields": [],
                "message_type": "",
                "action_state_changing": False,
                "payload_kind": "text",
            }
    if isinstance(payload, list):
        return {
            "fields": [],
            "field_names": [],
            "sensitive_fields": [],
            "message_type": "",
            "action_state_changing": False,
            "payload_kind": "array",
        }
    if not isinstance(payload, dict):
        return {
            "fields": [],
            "field_names": [],
            "sensitive_fields": [],
            "message_type": "",
            "action_state_changing": False,
            "payload_kind": "empty",
        }
    keys = list(payload)[:MAX_MESSAGE_FIELDS]
    for raw_key in keys:
        name = _clean(raw_key, limit=80)
        if not name:
            continue
        value = payload[raw_key]
        if isinstance(value, bool):
            value_type = "boolean"
        elif isinstance(value, int):
            value_type = "integer"
        elif isinstance(value, float):
            value_type = "number"
        elif isinstance(value, str):
            value_type = "string"
        elif isinstance(value, list):
            value_type = "array"
        elif isinstance(value, dict):
            value_type = "object"
        else:
            value_type = "null"
        fields.append({"name": name, "type": value_type})
        if _SENSITIVE_FIELD.search(name):
            sensitive.append(name)
        if name.lower() in {"type", "event", "action", "op", "method", "command"} and isinstance(
            value, str
        ):
            token = _safe_message_type(value)
            if token:
                if name.lower() != "type" or not message_type:
                    message_type = token
                if _WS_ACTION.match(token):
                    action_state_changing = True
        if (
            isinstance(value, str)
            and _WS_ACTION.match(value)
            and name.lower() in {"action", "event", "command", "op", "method"}
        ):
            action_state_changing = True
        if isinstance(value, dict) and depth < 2 and len(fields) < MAX_MESSAGE_FIELDS:
            nested = _shape_from_payload(value, depth=depth + 1)
            for entry in nested["fields"]:
                if len(fields) >= MAX_MESSAGE_FIELDS:
                    break
                nested_name = f"{name}.{entry['name']}"
                fields.append({"name": nested_name, "type": entry["type"]})
            for entry_name in nested["sensitive_fields"]:
                qualified = f"{name}.{entry_name}"
                if qualified not in sensitive:
                    sensitive.append(qualified)
            if nested["action_state_changing"]:
                action_state_changing = True
            if not message_type and nested["message_type"]:
                message_type = str(nested["message_type"])
    return {
        "fields": fields,
        "field_names": [str(item["name"]) for item in fields],
        "sensitive_fields": sorted(set(sensitive))[:40],
        "message_type": message_type,
        "action_state_changing": action_state_changing,
        "payload_kind": "object",
    }


def _safe_ws_endpoint(value: object, *, origin: str = "") -> tuple[str, str, list[str], bool]:
    raw = _clean(value, limit=2048)
    params: list[str] = []
    if not raw:
        return _safe_path(str(origin) + "/ws"), "", params, False
    try:
        split = urlsplit(raw)
    except ValueError:
        raise ProtocolSchemaError("WebSocket endpoint is not a valid URL")
    scheme = split.scheme.lower()
    if scheme in {"ws", "wss"}:
        netloc = split.hostname or ""
        if split.port:
            netloc = f"{netloc}:{split.port}"
        endpoint = f"{scheme}://{netloc}{split.path or '/'}"
    elif scheme in {"http", "https"}:
        endpoint = raw.split("?", 1)[0].split("#", 1)[0][:512]
    elif raw.startswith("/"):
        endpoint = raw.split("?", 1)[0].split("#", 1)[0][:512]
        scheme = ""
    else:
        raise ProtocolSchemaError("WebSocket endpoint must be ws(s), http(s) or an absolute path")
    path = _safe_path(split.path or "/")
    try:
        pairs = parse_qsl(split.query, keep_blank_values=True)
    except ValueError:
        pairs = []
    query_auth = False
    for key, _value in pairs[:40]:
        name = _clean(key, limit=80)
        if name and name not in params:
            params.append(name)
        if _SENSITIVE_FIELD.search(name):
            query_auth = True
    return path, endpoint, params, query_auth


def analyze_websocket_transcript(
    document: dict, *, origin: str = "", endpoint_path: str = ""
) -> dict[str, object]:
    """Analyse a bounded WebSocket/stream transcript without retaining values."""
    if not isinstance(document, dict):
        raise ProtocolSchemaError("WebSocket transcript must be a JSON object")
    raw_endpoint = (
        document.get("endpoint")
        or document.get("url")
        or document.get("websocket_url")
        or document.get("stream_url")
        or ""
    )
    path, endpoint, query_params, query_auth = _safe_ws_endpoint(
        raw_endpoint, origin=origin
    )
    if endpoint_path:
        path = _safe_path(endpoint_path)
    raw_messages = None
    for key in ("messages", "frames", "events", "stream_events"):
        if isinstance(document.get(key), list):
            raw_messages = document[key]
            break
    if not isinstance(raw_messages, list) or not raw_messages:
        raise ProtocolSchemaError("WebSocket transcript requires a non-empty messages list")
    handshake = document.get("handshake") if isinstance(document.get("handshake"), dict) else {}
    raw_headers = handshake.get("headers") if isinstance(handshake, dict) else None
    header_names: list[str] = []
    if isinstance(raw_headers, dict):
        header_names = sorted(
            _clean(name, limit=80).lower() for name in raw_headers if _clean(name, limit=80)
        )[:80]
    elif isinstance(raw_headers, list):
        for item in raw_headers[:80]:
            if isinstance(item, str):
                name = item.split(":", 1)[0]
                token = _clean(name, limit=80).lower()
                if token and token not in header_names:
                    header_names.append(token)
            elif isinstance(item, dict) and item.get("name"):
                token = _clean(item.get("name"), limit=80).lower()
                if token and token not in header_names:
                    header_names.append(token)
    handshake_declared = bool(handshake) or bool(header_names)
    authorization_present = "authorization" in header_names or any(
        name in {"cookie", "x-api-key", "x-auth-token", "sec-websocket-protocol"}
        for name in header_names
    )
    cookie_present = "cookie" in header_names
    steps: list[dict[str, object]] = []
    type_info: dict[str, dict[str, object]] = {}
    transitions: Counter[tuple[str, str]] = Counter()
    transitions_with_direction: dict[tuple[str, str], tuple[str, str]] = {}
    sensitive_fields_all: set[str] = set()
    client_state_changing: set[str] = set()
    correlation_ids = 0
    previous_type = ""
    previous_direction = ""
    for raw_message in raw_messages[:MAX_WEBSOCKET_MESSAGES]:
        if not isinstance(raw_message, dict):
            continue
        direction = _normalise_direction(
            raw_message.get("direction")
            or raw_message.get("from")
            or raw_message.get("source")
            or (
                "client"
                if str(raw_message.get("stream_kind") or "").upper() == "WEBSOCKET"
                and raw_message.get("direction") in {"SENT", "OPEN"}
                else raw_message.get("direction")
            )
        )
        payload = (
            raw_message.get("payload")
            if "payload" in raw_message
            else raw_message.get("data")
            if "data" in raw_message
            else raw_message.get("message")
            if "message" in raw_message
            else raw_message.get("text")
        )
        shape = _shape_from_payload(payload)
        message_type = (
            _safe_message_type(
                raw_message.get("message_type")
                or raw_message.get("event")
                or raw_message.get("action")
                or raw_message.get("type")
            )
            or str(shape["message_type"])
            or "unclassified"
        )
        correlation_present = any(
            key in raw_message
            for key in ("id", "request_id", "requestId", "correlation_id", "correlationId")
        ) or any(
            isinstance(payload, dict)
            and key in payload
            for key in ("id", "request_id", "requestId", "correlation_id")
        )
        if correlation_present:
            correlation_ids += 1
        state_changing = bool(shape["action_state_changing"]) or bool(
            _WS_ACTION.match(message_type)
            and not re.match(r"(?i)^(?:get|list|search|lookup|read|fetch|query|ping|pong|heartbeat|ack|subscribe|unsubscribe)$", message_type)
        )
        sensitive_fields = list(shape["sensitive_fields"])
        sensitive_fields_all.update(sensitive_fields)
        step = {
            "order": len(steps) + 1,
            "direction": direction,
            "message_type": message_type,
            "field_names": list(shape["field_names"]),
            "sensitive_fields": sensitive_fields,
            "state_changing": state_changing,
            "correlation_id_present": correlation_present,
            "payload_kind": str(shape["payload_kind"]),
        }
        steps.append(step)
        info = type_info.setdefault(
            message_type,
            {
                "message_type": message_type,
                "directions": [],
                "count": 0,
                "field_names": [],
                "sensitive_fields": [],
                "state_changing": False,
            },
        )
        info["count"] = int(info["count"]) + 1
        directions = info["directions"]
        assert isinstance(directions, list)
        if direction not in directions:
            directions.append(direction)
        for name in shape["field_names"]:
            if name not in info["field_names"]:  # type: ignore[operator]
                info["field_names"].append(name)  # type: ignore[union-attr]
        for name in sensitive_fields:
            if name not in info["sensitive_fields"]:  # type: ignore[operator]
                info["sensitive_fields"].append(name)  # type: ignore[union-attr]
        if state_changing:
            info["state_changing"] = True
            if direction == "CLIENT":
                client_state_changing.add(message_type)
        if previous_type:
            transitions[(previous_type, message_type)] += 1
            transitions_with_direction.setdefault(
                (previous_type, message_type),
                (previous_direction, direction),
            )
        previous_type = message_type
        previous_direction = direction
    if not steps:
        raise ProtocolSchemaError("WebSocket transcript contains no usable messages")
    risk_indicators: list[str] = []
    risk_details: dict[str, object] = {}
    if client_state_changing:
        risk_indicators.append("state_changing_client_message")
        risk_details["state_changing_client_types"] = sorted(client_state_changing)[:20]
    if sensitive_fields_all:
        risk_indicators.append("sensitive_fields")
        risk_details["sensitive_fields"] = sorted(sensitive_fields_all)[:30]
    if query_auth:
        risk_indicators.append("query_credential_in_endpoint")
        risk_details["query_parameter_names"] = query_params[:20]
    if handshake_declared and not authorization_present and not query_auth:
        risk_indicators.append("handshake_without_declared_auth")
    if len(steps) >= 2:
        risk_indicators.append("multi_message_flow")
    result: dict[str, object] = {
        "schema_version": API_INTELLIGENCE_SCHEMA_VERSION,
        "kind": "websocket",
        "format": "websocket_transcript",
        "endpoint": endpoint,
        "endpoint_path": path,
        "query_parameter_names": query_params[:40],
        "handshake": {
            "declared": handshake_declared,
            "header_names": header_names,
            "authorization_present": authorization_present,
            "cookie_present": cookie_present,
        },
        "messages": steps,
        "message_types": [
            type_info[name] for name in sorted(type_info)
        ],
        "transitions": [
            {
                "from_type": source,
                "to_type": target,
                "direction_pair": (
                    f"{transitions_with_direction.get((source, target), ('', ''))[0]}"
                    f"->{transitions_with_direction.get((source, target), ('', ''))[1]}"
                ),
                "count": count,
            }
            for (source, target), count in sorted(transitions.items())
        ][:120],
        "sensitive_fields": sorted(sensitive_fields_all)[:40],
        "state_changing_client_types": sorted(client_state_changing)[:20],
        "risk_indicators": sorted(risk_indicators),
        "risk_details": risk_details,
        "summary": {
            "message_count": len(steps),
            "client_messages": sum(1 for item in steps if item["direction"] == "CLIENT"),
            "server_messages": sum(1 for item in steps if item["direction"] == "SERVER"),
            "unknown_direction_messages": sum(
                1 for item in steps if item["direction"] == "UNKNOWN"
            ),
            "message_type_count": len(type_info),
            "transition_count": sum(transitions.values()),
            "sensitive_field_count": len(sensitive_fields_all),
            "state_changing_client_type_count": len(client_state_changing),
            "correlation_id_messages": correlation_ids,
            "handshake_auth_observed": authorization_present or query_auth,
        },
        "analysis_basis": "captured-transcript",
        "continuous": False,
    }
    digest = hashlib.sha256(
        json.dumps(
            {
                "endpoint_path": path,
                "messages": steps,
                "handshake": result["handshake"],
                "query_parameter_names": result["query_parameter_names"],
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()
    result["flow_sha256"] = digest
    return result


def websocket_transcript_from_stream_events(
    events: list[dict[str, object]], *, endpoint: str = ""
) -> dict[str, object]:
    """Adapt persisted browser_stream_events into a transcript without values."""
    messages: list[dict[str, object]] = []
    resolved_endpoint = endpoint
    for event in events[:MAX_WEBSOCKET_MESSAGES]:
        if not isinstance(event, dict):
            continue
        kind = str(event.get("stream_kind") or "").upper()
        if kind not in {"WEBSOCKET", "SSE"}:
            continue
        if not resolved_endpoint:
            resolved_endpoint = str(event.get("stream_url") or "")
        payload = (
            event.get("payload")
            if "payload" in event
            else event.get("payload_json")
        )
        if isinstance(payload, str):
            try:
                payload = json.loads(payload)
            except json.JSONDecodeError:
                payload = {"text_present": True}
        if not isinstance(payload, dict) and not isinstance(payload, list):
            payload = {}
        direction = str(event.get("direction") or "").upper()
        if direction in {"SENT", "OPEN", "CLIENT"}:
            direction = "client"
        elif direction in {"RECEIVED", "SERVER"}:
            direction = "server"
        elif direction == "CLOSE":
            direction = "server"
        entry: dict[str, object] = {
            "direction": direction.lower() or "unknown",
            "payload": payload,
        }
        if isinstance(payload, dict):
            for key in ("type", "event", "action", "op", "method"):
                if isinstance(payload.get(key), str):
                    entry["message_type"] = payload[key]
                    break
        messages.append(entry)
    return {
        "endpoint": resolved_endpoint or "/ws",
        "transport": "websocket",
        "messages": messages,
    }


# ---------------------------------------------------------------------------
# Hypothesis integration
# ---------------------------------------------------------------------------


def protocol_hypothesis_candidates(
    feature_payload: dict[str, object],
    *,
    feature_name: str,
    owner: str = "account-a",
    principal: str = "account-b",
) -> list[dict[str, object]]:
    """Translate protocol metadata in Feature Evidence into NEEDS_CONTEXT hypotheses."""
    if not isinstance(feature_payload, dict):
        return []
    block = feature_payload.get("api_intelligence")
    if not isinstance(block, dict):
        return []
    kind = str(block.get("kind") or "")
    candidates: list[dict[str, object]] = []
    if kind == "proto_operation":
        operation = block.get("operation")
        if not isinstance(operation, dict):
            return []
        service = str(operation.get("service") or "")
        name = str(operation.get("name") or "")
        full_name = str(operation.get("full_name") or f"{service}.{name}")
        method = str(operation.get("method") or "POST")
        path = str(operation.get("path") or "/")
        input_names = [str(item.get("name") or "") for item in operation.get("input_fields") or [] if isinstance(item, dict)]
        risks = list(operation.get("risk_indicators") or [])
        candidates.append(
            {
                "mode": "EVIDENCE",
                "title": f"gRPC RPC authorization: {full_name}",
                "claim": (
                    f"gRPC RPC {full_name} at {path} in {feature_name} must enforce "
                    "authentication, method/object authorization, and input validation "
                    f"between {owner} and {principal}."
                ),
                "confidence": "MEDIUM" if operation.get("operation_class") == "STATE_CHANGING" else "LOW",
                "rationale": (
                    "Protobuf/gRPC schema intelligence identifies the service, RPC, "
                    "streaming flags, HTTP binding, and message field shapes; the schema "
                    "does not prove runtime authorization."
                ),
                "claim_scope": _api_scope(
                    feature_name=feature_name,
                    endpoint=path,
                    method=method,
                    vulnerability_class="BROKEN_ACCESS_CONTROL",
                    source="protocol-intelligence-grpc",
                    subclass_ids=["AZ-01", "AZ-02"],
                    risk="grpc_operation",
                    details={
                        "service": service,
                        "rpc": name,
                        "full_name": full_name,
                        "operation_class": str(operation.get("operation_class") or ""),
                        "client_streaming": bool(operation.get("client_streaming")),
                        "server_streaming": bool(operation.get("server_streaming")),
                        "input_names": input_names[:40],
                        "risk_indicators": risks[:20],
                    },
                ),
                "initial_lifecycle": "NEEDS_CONTEXT",
                "lead_category": "GRPC_OPERATION",
            }
        )
        if "state_changing_rpc" in risks:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"gRPC state-changing RPC: {full_name}",
                    "claim": (
                        f"State-changing gRPC RPC {full_name} in {feature_name} must reject "
                        "unauthenticated, cross-tenant, and under-privileged state changes."
                    ),
                    "confidence": "MEDIUM",
                    "rationale": (
                        "RPC name or HTTP transcoding indicates a state-changing operation; "
                        "runtime enforcement requires an authorized call context."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="protocol-intelligence-grpc-state",
                        subclass_ids=["AZ-02", "BRW-01"],
                        risk="state_changing_rpc",
                        details={"service": service, "rpc": name, "full_name": full_name},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "GRPC_STATE_CHANGING_RPC",
                }
            )
        if operation.get("streaming"):
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"gRPC streaming authorization and resource bounds: {full_name}",
                    "claim": (
                        f"Streaming gRPC RPC {full_name} in {feature_name} must enforce "
                        "per-message authorization, tenant isolation, and bounded resource "
                        "consumption for client and server streams."
                    ),
                    "confidence": "LOW",
                    "rationale": (
                        "Schema declares a streaming RPC; stream-frame authorization and "
                        "resource limits need controlled runtime observation."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="protocol-intelligence-grpc-streaming",
                        subclass_ids=["AZ-01", "AZ-04", "BL-03"],
                        risk="streaming_rpc",
                        details={
                            "service": service,
                            "rpc": name,
                            "client_streaming": bool(operation.get("client_streaming")),
                            "server_streaming": bool(operation.get("server_streaming")),
                        },
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "GRPC_STREAMING_RPC",
                }
            )
        privileged = operation.get("privileged_fields") if isinstance(operation.get("privileged_fields"), list) else []
        if privileged:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"gRPC privileged input fields: {full_name}",
                    "claim": (
                        f"gRPC RPC {full_name} in {feature_name} must not accept privileged "
                        "message fields from an under-privileged caller: "
                        + ", ".join(str(item) for item in privileged[:12])
                        + "."
                    ),
                    "confidence": "MEDIUM",
                    "rationale": (
                        "Request message fields include privileged-looking names; runtime "
                        "method authorization requires a controlled approval-bound call."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="protocol-intelligence-grpc-fields",
                        subclass_ids=["AZ-05"],
                        risk="mass_assignment_fields",
                        details={"privileged_fields": privileged[:20], "rpc": name},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "GRPC_PRIVILEGED_INPUT",
                }
            )
        sensitive = operation.get("sensitive_output_fields") if isinstance(operation.get("sensitive_output_fields"), list) else []
        if sensitive:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"gRPC sensitive response fields: {full_name}",
                    "claim": (
                        f"gRPC RPC {full_name} in {feature_name} must not return sensitive "
                        "response fields to an unauthorized caller: "
                        + ", ".join(str(item) for item in sensitive[:12])
                        + "."
                    ),
                    "confidence": "LOW",
                    "rationale": (
                        "Response message schema contains sensitive-shaped field names; "
                        "field-level exposure needs runtime validation."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="protocol-intelligence-grpc-outputs",
                        subclass_ids=["AZ-01", "MIS-01"],
                        risk="sensitive_response_fields",
                        details={"fields": sensitive[:20], "rpc": name},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "GRPC_SENSITIVE_FIELD",
                }
            )
        sinks = operation.get("sink_inputs") if isinstance(operation.get("sink_inputs"), list) else []
        if sinks:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"gRPC input sink candidate: {full_name}",
                    "claim": (
                        f"gRPC RPC {full_name} in {feature_name} must validate sink-shaped "
                        "message inputs against unsafe destinations or file content: "
                        + ", ".join(str(item) for item in sinks[:12])
                        + "."
                    ),
                    "confidence": "LOW",
                    "rationale": (
                        "Request message includes URL/file/path-shaped arguments; runtime "
                        "handling requires validation."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method=method,
                        vulnerability_class="SSRF",
                        source="protocol-intelligence-grpc-sink",
                        subclass_ids=["SRF-01", "SRF-04"],
                        risk="argument_sink_candidate",
                        details={"sink_inputs": sinks[:12], "rpc": name},
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "GRPC_ARGUMENT_SINK",
                }
            )
        return candidates
    if kind == "websocket_flow":
        flow = block.get("flow")
        if not isinstance(flow, dict):
            return []
        path = _safe_path(str(flow.get("endpoint_path") or block.get("endpoint_path") or "/ws"))
        summary = flow.get("summary") if isinstance(flow.get("summary"), dict) else {}
        risks = list(flow.get("risk_indicators") or [])
        message_types = [
            str(item.get("message_type") or "")
            for item in flow.get("message_types") or []
            if isinstance(item, dict) and item.get("message_type")
        ]
        candidates.append(
            {
                "mode": "EVIDENCE",
                "title": f"WebSocket message-flow authorization: {path}",
                "claim": (
                    f"WebSocket endpoint {path} in {feature_name} must enforce handshake "
                    "origin/authentication and per-message authorization across observed "
                    f"message types ({', '.join(message_types[:12]) or 'unclassified'})."
                ),
                "confidence": "MEDIUM",
                "rationale": (
                    "Captured WebSocket message-flow intelligence identifies directions, "
                    "message types, field shapes, and state-changing actions; transcripts "
                    "are observation, not exploitation."
                ),
                "claim_scope": _api_scope(
                    feature_name=feature_name,
                    endpoint=path,
                    method="GET",
                    vulnerability_class="BROKEN_ACCESS_CONTROL",
                    source="protocol-intelligence-websocket",
                    subclass_ids=["AZ-01", "AZ-02", "BRW-09"],
                    risk="websocket_flow",
                    details={
                        "message_types": message_types[:40],
                        "state_changing_client_types": list(
                            flow.get("state_changing_client_types") or []
                        )[:20],
                        "sensitive_fields": list(flow.get("sensitive_fields") or [])[:20],
                        "handshake_auth_observed": bool(
                            summary.get("handshake_auth_observed")
                        ),
                    },
                ),
                "initial_lifecycle": "NEEDS_CONTEXT",
                "lead_category": "WEBSOCKET_FLOW_MODEL",
            }
        )
        if flow.get("state_changing_client_types"):
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"WebSocket state-changing client messages: {path}",
                    "claim": (
                        f"WebSocket client message types in {feature_name} must not allow "
                        "unauthenticated or cross-tenant state changes without origin/CSRF "
                        "and per-message authorization checks."
                    ),
                    "confidence": "MEDIUM",
                    "rationale": (
                        "Transcript contains state-changing client message types; runtime "
                        "enforcement needs an authorized test context."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method="GET",
                        vulnerability_class="BROWSER_SECURITY",
                        source="protocol-intelligence-websocket-state",
                        subclass_ids=["BRW-01", "AZ-02"],
                        risk="state_changing_client_message",
                        details={
                            "types": list(flow.get("state_changing_client_types") or [])[:20]
                        },
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "WEBSOCKET_STATE_CHANGING_MESSAGE",
                }
            )
        if flow.get("sensitive_fields"):
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"WebSocket sensitive message fields: {path}",
                    "claim": (
                        f"WebSocket messages in {feature_name} must not disclose sensitive "
                        "fields to an unauthorized subscriber or cross-tenant client: "
                        + ", ".join(str(item) for item in flow.get("sensitive_fields")[:12])  # type: ignore[index]
                        + "."
                    ),
                    "confidence": "LOW",
                    "rationale": (
                        "Observed message schemas contain sensitive field names; field "
                        "disclosure requires runtime authorization validation."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method="GET",
                        vulnerability_class="BROKEN_ACCESS_CONTROL",
                        source="protocol-intelligence-websocket-fields",
                        subclass_ids=["AZ-01", "MIS-01"],
                        risk="sensitive_fields",
                        details={
                            "fields": list(flow.get("sensitive_fields") or [])[:20]
                        },
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "WEBSOCKET_SENSITIVE_FIELD",
                }
            )
        if "query_credential_in_endpoint" in risks:
            candidates.append(
                {
                    "mode": "PATTERN",
                    "title": f"WebSocket credential query parameter: {path}",
                    "claim": (
                        f"WebSocket endpoint {path} in {feature_name} must not rely on "
                        "credential query parameters that leak through logs, proxies, or "
                        "browser history."
                    ),
                    "confidence": "MEDIUM",
                    "rationale": (
                        "Transcript endpoint query names include a credential-shaped "
                        "parameter; values were not stored."
                    ),
                    "claim_scope": _api_scope(
                        feature_name=feature_name,
                        endpoint=path,
                        method="GET",
                        vulnerability_class="MISCONFIGURATION",
                        source="protocol-intelligence-websocket-query",
                        subclass_ids=["MIS-01"],
                        risk="query_credential_in_endpoint",
                        details={
                            "query_parameter_names": list(
                                flow.get("query_parameter_names") or []
                            )[:20]
                        },
                    ),
                    "initial_lifecycle": "NEEDS_CONTEXT",
                    "lead_category": "WEBSOCKET_QUERY_CREDENTIAL",
                }
            )
        return candidates
    return candidates


# ---------------------------------------------------------------------------
# Service: persistence, leads, correlation, reporting
# ---------------------------------------------------------------------------


class ProtocolIntelligenceService:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def _scope_origin(
        self, engagement_id: str, base_url: str, *, artifact: str
    ) -> str:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Context import requires an existing Engagement")
        rules = self.store.get_active_scope_rules(engagement_id)
        if not rules:
            raise PermissionError(
                "Context import requires at least one active scope rule"
            )
        if not str(base_url or "").strip():
            raise ValueError(f"{artifact} import needs a base URL: supply --base-url")
        try:
            parsed = parse_target_url(str(base_url))
        except ValueError as exc:
            raise ValueError(f"invalid {artifact} base URL: {exc}") from exc
        origin = f"{parsed.scheme}://{parsed.host}"
        if parsed.port not in {80, 443}:
            origin += f":{parsed.port}"
        if classify_scope_status(rules, parsed) is not ScopeStatus.IN_SCOPE:
            raise PermissionError(f"{artifact} endpoint is outside the Engagement scope")
        return origin

    @staticmethod
    def _extract_host_origin(base_url: str) -> tuple[str, str]:
        parsed = parse_target_url(str(base_url))
        host = parsed.host
        origin = f"{parsed.scheme}://{host}"
        if parsed.port not in {80, 443}:
            origin += f":{parsed.port}"
        return host, origin

    def _existing_titles(self, engagement_id: str) -> set[str]:
        return {
            str(item.get("title") or "")
            for item in self.store.list_leads(engagement_id)
        }

    def _create_lead(
        self,
        engagement_id: str,
        *,
        title: str,
        fact: str,
        category: str,
        evidence_ids: list[str],
        future_use: str,
        titles: set[str],
        confidence: str = "LOW",
    ) -> bool:
        if title in titles or len(titles) > 12000:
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
        titles.add(title)
        return True

    def _record_proto_leads(
        self,
        engagement_id: str,
        analysis: dict[str, object],
        *,
        schema_evidence_id: str,
        operation_evidence_ids: dict[str, str],
        titles: set[str],
    ) -> int:
        created = 0
        mapping = {
            "state_changing_rpc": ("GRPC_STATE_CHANGING_RPC", "RPC semantic name or HTTP binding indicates a state change."),
            "client_streaming": ("GRPC_STREAMING_RPC", "RPC accepts a client stream."),
            "server_streaming": ("GRPC_STREAMING_RPC", "RPC returns a server stream."),
            "bidirectional_streaming": ("GRPC_STREAMING_RPC", "RPC is bi-directionally streaming."),
            "mass_assignment_fields": ("GRPC_PRIVILEGED_INPUT", "Request message includes privileged-looking fields."),
            "sensitive_response_fields": ("GRPC_SENSITIVE_FIELD", "Response message includes sensitive-looking fields."),
            "argument_sink_candidate": ("GRPC_ARGUMENT_SINK", "Request message includes URL/file/path-shaped fields."),
            "http_transcoding_binding": ("GRPC_HTTP_TRANSCODING", "RPC declares a google.api.http transcoding binding."),
            "deprecated_operation": ("GRPC_DEPRECATED_RPC", "RPC is marked deprecated."),
        }
        for operation in analysis.get("operations") or []:
            if created >= MAX_PROTO_LEADS or not isinstance(operation, dict):
                break
            op_key = str(operation.get("operation_key") or "")
            evidence_ids = list(
                dict.fromkeys(
                    [schema_evidence_id, operation_evidence_ids.get(op_key, schema_evidence_id)]
                )
            )
            for indicator in operation.get("risk_indicators") or []:
                if created >= MAX_PROTO_LEADS:
                    break
                category, description = mapping.get(
                    str(indicator), ("GRPC_SCHEMA_RISK", "Protobuf schema risk indicator.")
                )
                if indicator in {"client_streaming", "server_streaming", "bidirectional_streaming"} and any(
                    existing.startswith(
                        f"gRPC schema lead: GRPC_STREAMING_RPC: {op_key} ["
                    )
                    for existing in titles
                ):
                    continue
                if indicator == "deprecated_operation" and any(
                    existing.startswith(f"gRPC schema lead: GRPC_DEPRECATED_RPC: {op_key} [")
                    for existing in titles
                ):
                    continue
                title = f"gRPC schema lead: {category}: {op_key} [{indicator}]"
                detail = ""
                if isinstance(operation.get("risk_details"), dict):
                    for key_name, value in operation["risk_details"].items():
                        if isinstance(value, list) and value:
                            detail = ": " + ", ".join(str(item) for item in value[:6])
                            break
                fact = (
                    f"Protobuf schema declares {operation.get('full_name')} with indicator "
                    f"{indicator} ({description}){detail}. Schema documentation is not an observed vulnerability."
                )
                if self._create_lead(
                    engagement_id,
                    title=title,
                    fact=fact,
                    category=category,
                    evidence_ids=evidence_ids,
                    future_use="Inspect the RPC through a governed hypothesis and authorized runtime context.",
                    titles=titles,
                ):
                    created += 1
        return created

    def _record_proto_correlation(
        self,
        engagement_id: str,
        *,
        analysis: dict[str, object],
        schema_evidence_id: str,
        label: str,
        digest: str,
        titles: set[str],
    ) -> dict[str, object]:
        from research_core.api_intelligence import ApiIntelligenceService

        service = ApiIntelligenceService(self.store, self.evidence_store)
        correlation = service.correlate_and_record(
            engagement_id,
            analysis=analysis,
            schema_evidence_id=schema_evidence_id,
            label=label,
            digest=digest,
            existing_titles=titles,
        )
        return correlation

    def record_proto_import(
        self,
        engagement_id: str,
        *,
        raw: bytes,
        name: str,
        base_url: str,
        label: str,
        digest: str,
    ) -> dict[str, object]:
        origin = self._scope_origin(engagement_id, base_url, artifact="Protobuf schema")
        host, _origin_check = self._extract_host_origin(base_url)
        protocol_kind = detect_protocol_kind(raw, name=name)
        if protocol_kind == "protobuf_descriptor_set":
            analysis = analyze_proto_descriptor_set(raw)
            artifact_format = "protobuf-descriptor-set"
        else:
            analysis = analyze_proto_schema(raw)
            artifact_format = "proto"
        schema_evidence_id = self._save_schema_evidence(
            engagement_id,
            analysis,
            evidence_type="PROTO_SCHEMA_SUMMARY",
            label=label,
            digest=digest,
            metadata={"origin": origin, "name": _clean(name, limit=120)},
        )
        policy = ProgramPolicyIngestor(self.store)
        has_policy = policy.active_policy(engagement_id) is not None
        asset = self.store.add_asset(
            engagement_id,
            origin=origin,
            kind=AssetKind.API.value,
            scope_status=AssetScopeStatus.IN_SCOPE.value,
            eligibility=AssetEligibility.ELIGIBLE.value,
            source_reference=f"context-import:proto:{digest[:12]}",
        )
        asset_id = str(asset["asset_id"])
        applications = {
            str(item["asset_id"]): item
            for item in self.store.list_applications(engagement_id)
        }
        application = applications.get(asset_id)
        if application is None:
            application = self.store.add_application(
                engagement_id,
                asset_id=asset_id,
                name=host,
                technology="gRPC/Protobuf",
                evidence_id=schema_evidence_id,
            )
            self.store.add_relationship(
                engagement_id,
                source_type="asset",
                source_id=asset_id,
                target_type="application",
                target_id=str(application["application_id"]),
                relationship_type="HOSTS",
                provenance=f"context_import:proto:{digest[:12]}",
                confidence="HIGH",
            )
        application_id = str(application["application_id"])
        titles = self._existing_titles(engagement_id)
        operation_evidence_ids: dict[str, str] = {}
        features_mapped = 0
        policy_refused = 0
        for operation in analysis.get("operations") or []:
            if not isinstance(operation, dict):
                continue
            method = str(operation.get("method") or "POST").upper()
            path = str(operation.get("path") or "/")
            if has_policy:
                permitted, _reason = policy.permits(
                    engagement_id, host=host, method=method, path=path
                )
                if not permitted:
                    policy_refused += 1
                    continue
            op_key = str(operation.get("operation_key") or "")
            input_fields = list(operation.get("input_fields") or [])
            observation = {
                "source": "protocol-intelligence-grpc",
                "provenance": {"observed_by_zetsu": False, "basis": "documented"},
                "origin": origin,
                "url": origin + path,
                "request": {"method": method, "url": origin + path},
                "response": {"status": 0, "headers": {}, "body": ""},
                "endpoints": [
                    {
                        "path_template": path,
                        "methods": [method],
                        "function_class": "GRPC",
                        "parameters": [
                            str(item.get("name") or "")
                            for item in input_fields[:60]
                            if isinstance(item, dict) and item.get("name")
                        ],
                        "security_notes": (
                            f"gRPC RPC {operation.get('full_name')} documented in Protobuf schema; not tested."
                        ),
                    }
                ],
                "api_intelligence": {
                    "kind": "proto_operation",
                    "schema_evidence_id": schema_evidence_id,
                    "operation": operation,
                },
                "protocol": {
                    "transport": "grpc",
                    "service": str(operation.get("service") or ""),
                    "rpc": str(operation.get("name") or ""),
                    "wire_protocol": "grpc",
                },
                "security_assumptions": [
                    "Protobuf schema describes operation/message shape; runtime authorization "
                    "is untested until an authorized observation/call is conducted."
                ],
            }
            evidence_id, _sha = self.evidence_store.save(
                engagement_id=engagement_id,
                evidence_type="PROTO_OPERATION_OBSERVATION",
                raw_bytes=json.dumps(observation, sort_keys=True).encode("utf-8"),
                metadata={
                    "origin": origin,
                    "operation_key": op_key,
                    "source": "protocol-intelligence-grpc",
                    "label": _clean(label, limit=160),
                },
            )
            operation_evidence_ids[op_key] = evidence_id
            feature = self.store.add_feature(
                engagement_id,
                application_id=application_id,
                name=f"gRPC {op_key}",
                description=(
                    f"Documented gRPC RPC {operation.get('full_name')} imported from "
                    f"Protobuf schema {_clean(label, limit=120) or 'artifact'}; not tested."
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
                provenance=f"context_import:proto:{digest[:12]}",
                confidence="MEDIUM",
            )
            features_mapped += 1
        leads_created = self._record_proto_leads(
            engagement_id,
            analysis,
            schema_evidence_id=schema_evidence_id,
            operation_evidence_ids=operation_evidence_ids,
            titles=titles,
        )
        relationships_recorded = self._record_proto_relationships(
            engagement_id, analysis, provenance=f"context_import:proto:{digest[:12]}"
        )
        correlation = self._record_proto_correlation(
            engagement_id,
            analysis=analysis,
            schema_evidence_id=schema_evidence_id,
            label=label,
            digest=digest,
            titles=titles,
        )
        leads_created += int(correlation.get("leads_created") or 0)
        summary = {
            "engagement_id": engagement_id,
            "artifact_label": _clean(label, limit=160) or Path(str(name or "schema.proto")).name,
            "formats": [artifact_format],
            "sha256": digest,
            "entries_seen": len(analysis.get("operations") or []),
            "endpoints_parsed": len(analysis.get("operations") or []),
            "endpoints_imported": len(analysis.get("operations") or []),
            "features_mapped": features_mapped,
            "assets": [asset_id],
            "applications": [application_id],
            "skipped": {
                "out_of_scope": 0,
                "policy_refused": policy_refused,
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
                "schema_kind": artifact_format,
                "format": "protobuf",
                "title": str(analysis.get("title") or ""),
                "api_version": "",
                "operation_count": int(analysis.get("operation_count") or 0),
                "summary": analysis.get("summary"),
                "schema_evidence_id": schema_evidence_id,
                "relationships_recorded": relationships_recorded,
                "leads_created": leads_created,
                "correlation": {
                    key: value
                    for key, value in (correlation.get("correlation") or {}).items()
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
                "correlation_evidence_id": correlation.get("correlation_evidence_id"),
                "features_created_from_traffic": int(
                    correlation.get("features_created") or 0
                ),
            },
        }
        self.store.publish_event(
            engagement_id,
            event_type="CONTEXT_ARTIFACT_IMPORTED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "formats": [artifact_format],
                "label": summary["artifact_label"],
                "digest": digest,
                "endpoints_imported": len(analysis.get("operations") or []),
                "features_mapped": features_mapped,
                "out_of_scope": 0,
                "policy_refused": policy_refused,
                "credentials_withheld": 0,
                "sensitive_paths_skipped": 0,
                "truncated_endpoints": 0,
            },
        )
        return summary

    def _record_proto_relationships(
        self, engagement_id: str, analysis: dict[str, object], *, provenance: str
    ) -> int:
        count = 0
        for relationship in analysis.get("resource_relationships") or []:
            if count >= 80 or not isinstance(relationship, dict):
                break
            source = str(relationship.get("source_type") or "").strip()
            target = str(relationship.get("target_type") or "").strip()
            if not source or not target:
                continue
            self.store.add_relationship(
                engagement_id,
                source_type="proto_message",
                source_id=source[:120],
                target_type="proto_message",
                target_id=target[:120],
                relationship_type="MESSAGE_FIELD",
                provenance=provenance[:160],
                confidence="LOW",
            )
            count += 1
        return count

    def _save_schema_evidence(
        self,
        engagement_id: str,
        analysis: dict[str, object],
        *,
        evidence_type: str,
        label: str,
        digest: str,
        metadata: dict[str, object] | None = None,
    ) -> str:
        payload = {
            "source": "protocol-intelligence",
            "schema_version": API_INTELLIGENCE_SCHEMA_VERSION,
            "label": _clean(label, limit=160) or "protocol-schema",
            "sha256": digest,
            "analysis": analysis,
            "security_notes": (
                "Protocol schema/transcript analysis; names, shapes, and counts only. "
                "Message values, field values, credentials, and query values were not retained."
            ),
        }
        evidence_id, _sha = self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type=evidence_type,
            raw_bytes=json.dumps(payload, sort_keys=True).encode("utf-8"),
            metadata={
                "label": payload["label"],
                "digest": digest,
                "schema_kind": str(analysis.get("kind") or ""),
                "source": "protocol-intelligence",
                **(metadata or {}),
            },
        )
        return evidence_id

    def record_websocket_import(
        self,
        engagement_id: str,
        *,
        raw: bytes,
        name: str,
        base_url: str,
        label: str,
        digest: str,
        endpoint_path: str = "",
    ) -> dict[str, object]:
        origin = self._scope_origin(
            engagement_id, base_url, artifact="WebSocket transcript"
        )
        host, _origin_check = self._extract_host_origin(base_url)
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ProtocolSchemaError("WebSocket transcript must be valid JSON") from exc
        if not isinstance(document, dict):
            raise ProtocolSchemaError("WebSocket transcript root must be a JSON object")
        analysis = analyze_websocket_transcript(
            document, origin=origin, endpoint_path=endpoint_path
        )
        path = str(analysis.get("endpoint_path") or "/ws")
        schema_evidence_id = self._save_schema_evidence(
            engagement_id,
            analysis,
            evidence_type="WEBSOCKET_FLOW_MODEL",
            label=label,
            digest=digest,
            metadata={"origin": origin, "endpoint_path": path},
        )
        policy = ProgramPolicyIngestor(self.store)
        has_policy = policy.active_policy(engagement_id) is not None
        permitted = True
        if has_policy:
            permitted, _reason = policy.permits(
                engagement_id, host=host, method="GET", path=path
            )
        asset = self.store.add_asset(
            engagement_id,
            origin=origin,
            kind=AssetKind.API.value,
            scope_status=AssetScopeStatus.IN_SCOPE.value,
            eligibility=AssetEligibility.ELIGIBLE.value,
            source_reference=f"context-import:websocket:{digest[:12]}",
        )
        asset_id = str(asset["asset_id"])
        applications = {
            str(item["asset_id"]): item
            for item in self.store.list_applications(engagement_id)
        }
        application = applications.get(asset_id)
        if application is None:
            application = self.store.add_application(
                engagement_id,
                asset_id=asset_id,
                name=host,
                technology="WebSocket",
                evidence_id=schema_evidence_id,
            )
            self.store.add_relationship(
                engagement_id,
                source_type="asset",
                source_id=asset_id,
                target_type="application",
                target_id=str(application["application_id"]),
                relationship_type="HOSTS",
                provenance=f"context_import:websocket:{digest[:12]}",
                confidence="HIGH",
            )
        application_id = str(application["application_id"])
        titles = self._existing_titles(engagement_id)
        features_mapped = 0
        operation_evidence_ids: dict[str, str] = {}
        if permitted:
            observation = {
                "source": "protocol-intelligence-websocket",
                "provenance": {"observed_by_zetsu": False, "basis": "captured-transcript"},
                "origin": origin,
                "url": origin + path,
                "request": {"method": "GET", "url": origin + path},
                "response": {"status": 0, "headers": {}, "body": ""},
                "endpoints": [
                    {
                        "path_template": path,
                        "methods": ["GET"],
                        "function_class": "REALTIME",
                        "parameters": list(analysis.get("query_parameter_names") or [])[:40],
                        "security_notes": (
                            f"WebSocket endpoint {path} analyzed from a captured message flow; "
                            "no handshake or message was sent by Zetsu during import."
                        ),
                    }
                ],
                "api_intelligence": {
                    "kind": "websocket_flow",
                    "schema_evidence_id": schema_evidence_id,
                    "endpoint_path": path,
                    "flow": analysis,
                },
                "protocol": {
                    "transport": "websocket",
                    "endpoint_path": path,
                    "flow_sha256": str(analysis.get("flow_sha256") or ""),
                },
                "security_assumptions": [
                    "Transcript is observation of prior traffic; message authorization "
                    "and origin enforcement remain untested until a governed probe."
                ],
            }
            evidence_id, _sha = self.evidence_store.save(
                engagement_id=engagement_id,
                evidence_type="WEBSOCKET_FLOW_OBSERVATION",
                raw_bytes=json.dumps(observation, sort_keys=True).encode("utf-8"),
                metadata={
                    "origin": origin,
                    "endpoint_path": path,
                    "source": "protocol-intelligence-websocket",
                    "label": _clean(label, limit=160),
                },
            )
            operation_evidence_ids["websocket"] = evidence_id
            feature = self.store.add_feature(
                engagement_id,
                application_id=application_id,
                name=f"WebSocket {path}",
                description=(
                    f"WebSocket endpoint {path} modelled from captured message flow "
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
                provenance=f"context_import:websocket:{digest[:12]}",
                confidence="MEDIUM",
            )
            features_mapped += 1
        leads_created = self._record_websocket_leads(
            engagement_id,
            analysis,
            schema_evidence_id=schema_evidence_id,
            observation_evidence_id=operation_evidence_ids.get("websocket", ""),
            titles=titles,
        )
        if not permitted:
            leads_created += int(
                self._create_lead(
                    engagement_id,
                    title=f"WebSocket schema lead skipped by policy: {path}",
                    fact=(
                        f"A captured WebSocket flow for {path} was analysed offline but the "
                        "active program policy does not permit a GET handshake to that path; "
                        "no Feature was mapped."
                    ),
                    category="WEBSOCKET_POLICY_REFUSED",
                    evidence_ids=[schema_evidence_id],
                    future_use="Review program policy if this path is in scope and permitted.",
                    titles=titles,
                )
            )
        summary = {
            "engagement_id": engagement_id,
            "artifact_label": _clean(label, limit=160)
            or Path(str(name or "websocket.json")).name,
            "formats": ["websocket"],
            "sha256": digest,
            "entries_seen": len(analysis.get("messages") or []),
            "endpoints_parsed": 1,
            "endpoints_imported": 1,
            "features_mapped": features_mapped,
            "assets": [asset_id],
            "applications": [application_id],
            "skipped": {
                "out_of_scope": 0,
                "policy_refused": 0 if permitted else 1,
                "static_assets": 0,
                "sensitive_paths": 0,
                "truncated_endpoints": 0,
                "invalid": 0,
                "unresolved": 0,
            },
            "credentials_withheld": 1,
            "notes": [],
            "network_request_sent": False,
            "api_intelligence": {
                "schema_kind": "websocket",
                "format": "websocket_transcript",
                "title": f"WebSocket flow {path}",
                "api_version": "",
                "operation_count": 1,
                "summary": analysis.get("summary"),
                "endpoint_path": path,
                "flow_sha256": analysis.get("flow_sha256"),
                "risk_indicators": analysis.get("risk_indicators"),
                "schema_evidence_id": schema_evidence_id,
                "leads_created": leads_created,
                "correlation": {},
                "correlation_evidence_id": None,
                "features_created_from_traffic": 0,
            },
        }
        self.store.publish_event(
            engagement_id,
            event_type="CONTEXT_ARTIFACT_IMPORTED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "formats": ["websocket"],
                "label": summary["artifact_label"],
                "digest": digest,
                "endpoints_imported": 1,
                "features_mapped": features_mapped,
                "out_of_scope": 0,
                "policy_refused": 0 if permitted else 1,
                "credentials_withheld": 1,
                "sensitive_paths_skipped": 0,
                "truncated_endpoints": 0,
            },
        )
        return summary

    def _record_websocket_leads(
        self,
        engagement_id: str,
        analysis: dict[str, object],
        *,
        schema_evidence_id: str,
        observation_evidence_id: str,
        titles: set[str],
    ) -> int:
        created = 0
        path = str(analysis.get("endpoint_path") or "/ws")
        evidence_ids = list(
            dict.fromkeys(
                item
                for item in (schema_evidence_id, observation_evidence_id)
                if item
            )
        )
        summary = analysis.get("summary") if isinstance(analysis.get("summary"), dict) else {}
        if self._create_lead(
            engagement_id,
            title=f"WebSocket flow lead: WEBSOCKET_FLOW_MODEL: {path}",
            fact=(
                f"Captured WebSocket transcript for {path} contains "
                f"{int(summary.get('message_count') or 0)} message(s), "
                f"{int(summary.get('message_type_count') or 0)} message type(s), and "
                f"{int(summary.get('transition_count') or 0)} transition(s). "
                "Observed flow is not a vulnerability."
            ),
            category="WEBSOCKET_FLOW_MODEL",
            evidence_ids=evidence_ids,
            future_use="Use the message-flow model to select realtime authorization and origin hypotheses.",
            titles=titles,
        ):
            created += 1
        if analysis.get("state_changing_client_types"):
            if self._create_lead(
                engagement_id,
                title=f"WebSocket flow lead: WEBSOCKET_STATE_CHANGING_MESSAGE: {path}",
                fact=(
                    "Client WebSocket message types include state-changing actions: "
                    + ", ".join(str(item) for item in analysis["state_changing_client_types"][:12])  # type: ignore[index]
                    + ". This is transcript evidence, not proof of missing authorization."
                ),
                category="WEBSOCKET_STATE_CHANGING_MESSAGE",
                evidence_ids=evidence_ids,
                future_use="Evaluate per-message authorization, origin/CSRF, and tenant boundaries with governed tests.",
                titles=titles,
                confidence="MEDIUM",
            ):
                created += 1
        if analysis.get("sensitive_fields"):
            if self._create_lead(
                engagement_id,
                title=f"WebSocket flow lead: WEBSOCKET_SENSITIVE_FIELD: {path}",
                fact=(
                    "Observed WebSocket message field names include sensitive-shaped fields: "
                    + ", ".join(str(item) for item in analysis["sensitive_fields"][:12])  # type: ignore[index]
                    + ". Values were not retained."
                ),
                category="WEBSOCKET_SENSITIVE_FIELD",
                evidence_ids=evidence_ids,
                future_use="Verify field-level authorization and cross-tenant subscription boundaries.",
                titles=titles,
            ):
                created += 1
        if "query_credential_in_endpoint" in (analysis.get("risk_indicators") or []):
            if self._create_lead(
                engagement_id,
                title=f"WebSocket flow lead: WEBSOCKET_QUERY_CREDENTIAL: {path}",
                fact=(
                    "WebSocket endpoint query parameter names include a credential-shaped "
                    "name; the value was withheld."
                ),
                category="WEBSOCKET_QUERY_CREDENTIAL",
                evidence_ids=evidence_ids,
                future_use="Assess credential exposure through logs, proxies, referrers, and cache layers.",
                titles=titles,
                confidence="MEDIUM",
            ):
                created += 1
        if "handshake_without_declared_auth" in (analysis.get("risk_indicators") or []):
            if self._create_lead(
                engagement_id,
                title=f"WebSocket flow lead: WEBSOCKET_HANDSHAKE_OBSERVATION: {path}",
                fact=(
                    "Transcript handshake metadata declares no credential header and no "
                    "credential query parameter; the exact deployment auth model is unverified."
                ),
                category="WEBSOCKET_HANDSHAKE_OBSERVATION",
                evidence_ids=evidence_ids,
                future_use="Confirm handshake authentication and origin validation before testing message authorization.",
                titles=titles,
            ):
                created += 1
        return created

    def ingest_stream_events(
        self,
        engagement_id: str,
        session_id: str,
        *,
        base_url: str,
        label: str = "",
        endpoint_path: str = "",
    ) -> dict[str, object]:
        """Analyse persisted browser_stream_events for a session into protocol Evidence."""
        sessions = {
            str(item["session_id"]): item
            for item in self.store.list_browser_sessions(engagement_id)
        }
        if session_id not in sessions:
            raise ValueError("Browser session is not in this Engagement")
        events = self.store.list_browser_stream_events(session_id)
        if not events:
            raise ValueError("Browser session has no stream events")
        transcript = websocket_transcript_from_stream_events(events)
        raw = json.dumps(transcript, sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(raw).hexdigest()
        return self.record_websocket_import(
            engagement_id,
            raw=raw,
            name=f"session-{session_id[:8]}.json",
            base_url=base_url,
            label=label or f"browser-stream-{session_id[:8]}",
            digest=digest,
            endpoint_path=endpoint_path,
        )

    def ingest_artifact(
        self,
        engagement_id: str,
        *,
        path: Path | str | None = None,
        data: bytes | None = None,
        name: str = "",
        base_url: str = "",
        label: str = "",
        endpoint_path: str = "",
    ) -> dict[str, object]:
        if data is None:
            if path is None:
                raise ValueError("protocol artefact path or data is required")
            source = Path(path)
            try:
                data = source.read_bytes()
            except OSError as exc:
                raise ValueError(
                    f"protocol artefact could not be read: {type(exc).__name__}"
                ) from exc
            name = name or source.name
        if len(data) > MAX_WEBSOCKET_BYTES:
            raise ProtocolSchemaError("protocol artefact exceeds the analysis limit")
        digest = hashlib.sha256(data).hexdigest()
        kind = detect_protocol_kind(data, name=name)
        if kind == "proto":
            return self.record_proto_import(
                engagement_id,
                raw=data,
                name=name,
                base_url=base_url,
                label=label,
                digest=digest,
            )
        if kind == "websocket_transcript":
            return self.record_websocket_import(
                engagement_id,
                raw=data,
                name=name,
                base_url=base_url,
                label=label,
                digest=digest,
                endpoint_path=endpoint_path,
            )
        raise ProtocolSchemaError("unsupported protocol artefact")


def protocol_surface_summary(store: Store, evidence_store: EvidenceStore, engagement_id: str) -> dict[str, object]:
    """Read stored protocol schema/flow Evidence for reporting/lookup."""
    summaries: list[dict[str, object]] = []
    flows: list[dict[str, object]] = []
    for record in store.list_evidence(engagement_id):
        evidence_type = str(record.get("evidence_type") or "")
        if evidence_type not in {"PROTO_SCHEMA_SUMMARY", "WEBSOCKET_FLOW_MODEL"}:
            continue
        try:
            payload = json.loads(
                evidence_store.read_verified(
                    str(record["evidence_id"]),
                    accessor="protocol-intelligence",
                    purpose="protocol-surface-report",
                )
            )
        except Exception:
            continue
        analysis = payload.get("analysis") if isinstance(payload, dict) else {}
        if not isinstance(analysis, dict):
            continue
        entry = {
            "evidence_id": str(record["evidence_id"]),
            "evidence_type": evidence_type,
            "kind": analysis.get("kind"),
            "format": analysis.get("format"),
            "title": analysis.get("title"),
            "summary": analysis.get("summary"),
            "operation_count": analysis.get("operation_count"),
            "risk_indicators": analysis.get("risk_indicators", []),
        }
        if evidence_type == "PROTO_SCHEMA_SUMMARY":
            entry["package"] = analysis.get("package", "")
            entry["syntax"] = analysis.get("syntax", "")
            entry["services"] = analysis.get("services", [])
            summaries.append(entry)
        else:
            entry["endpoint_path"] = analysis.get("endpoint_path", "/ws")
            entry["flow_sha256"] = analysis.get("flow_sha256", "")
            entry["message_types"] = [
                str(item.get("message_type") or "")
                for item in analysis.get("message_types") or []
                if isinstance(item, dict)
            ][:40]
            flows.append(entry)
    return {
        "protocol_summaries": summaries,
        "websocket_flows": flows,
    }


__all__ = [
    "MAX_PROTO_BYTES",
    "MAX_WEBSOCKET_BYTES",
    "ProtocolIntelligenceService",
    "ProtocolSchemaError",
    "analyze_proto_descriptor_set",
    "analyze_proto_schema",
    "analyze_websocket_transcript",
    "detect_protocol_kind",
    "protocol_hypothesis_candidates",
    "protocol_surface_summary",
    "websocket_transcript_from_stream_events",
]
