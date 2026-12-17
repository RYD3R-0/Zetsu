"""Semantic classification of observed API parameters.

Adapted from the value-aware mutation idea in modern scanners: before deciding
how a parameter can be varied, understand what kind of value it carries. Zetsu
uses this output only as **advisory planning metadata**. It never returns raw
parameter values, never executes a probe and never grants execution authority:
the test-plan/policy pipeline still decides whether any request may run.

The classifier is deterministic, bounded, and works offline on request shapes
captured by recon, browser traffic or imported artefacts.
"""
from __future__ import annotations

import re
from typing import Iterable

_UUID = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
    r"[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_EMAIL = re.compile(r"^[^\s@]+@[^\s@]+\.[^\s@]{2,}$")
_URL = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://\S+$")
_IPV4 = re.compile(
    r"^(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}$"
)
_INTEGER = re.compile(r"^-?\d{1,20}$")
_FLOAT = re.compile(r"^-?\d+\.\d+$")
_JWT = re.compile(r"^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}$")
_HEX = re.compile(r"^[0-9a-fA-F]{16,}$")
_DATE = re.compile(
    r"^(?:\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?)?|\d{1,2}/\d{1,2}/\d{2,4})$"
)
_BOOLEAN = frozenset({"true", "false", "yes", "no", "on", "off"})

_SECRET_NAMES = frozenset(
    {
        "password", "passwd", "pwd", "secret", "token", "jwt", "cookie",
        "session", "sessionid", "session_id", "authorization", "auth",
        "api_key", "apikey", "key", "csrf", "xsrf", "otp", "code", "credential",
    }
)
_ID_NAMES = frozenset(
    {"id", "uid", "uuid", "guid", "account", "user", "user_id", "account_id", "order_id"}
)
_URL_NAMES = frozenset(
    {"url", "uri", "next", "redirect", "redirect_uri", "return", "return_to",
     "return_url", "callback", "callback_url", "target", "dest", "destination",
     "image", "image_url", "avatar", "webhook", "endpoint", "link", "domain", "host"}
)
_EMAIL_NAMES = frozenset({"email", "e-mail", "mail", "email_address"})
_INT_NAMES = frozenset(
    {"page", "limit", "offset", "count", "size", "qty", "quantity", "price",
     "amount", "total", "number", "num", "index", "start", "end", "year",
     "month", "day", "age", "port", "version"}
)
_DATE_NAMES = frozenset(
    {"date", "from", "to", "since", "until", "start_date", "end_date",
     "created_at", "updated_at", "timestamp", "time", "when", "expires"}
)
_BOOL_NAMES = frozenset(
    {"active", "enabled", "disabled", "is_admin", "is_active", "verified",
     "approved", "published", "public", "private", "remember", "debug"}
)
_ENUM_VALUE_LIMIT = 48


def _name_tokens(name: str) -> set[str]:
    lowered = str(name or "").strip().lower()
    tokens = {lowered}
    for part in re.split(r"[^a-z0-9]+|(?<=[a-z0-9])(?=[A-Z])", str(name or "")):
        text = part.lower()
        if text:
            tokens.add(text)
    if lowered.startswith("is_") or lowered.startswith("has_") or lowered.endswith("_id"):
        tokens.add(lowered)
    return tokens


def name_type_hint(name: str) -> str:
    """Classify a parameter by its name alone (never by its value)."""
    tokens = _name_tokens(name)
    lowered = str(name or "").strip().lower()
    if tokens & _SECRET_NAMES or any(token in lowered for token in ("token", "secret", "password", "passwd", "cookie", "session", "csrf")):
        return "secret"
    if tokens & _EMAIL_NAMES:
        return "email"
    if tokens & _URL_NAMES or lowered.endswith(("_url", "_uri", "_next", "_redirect")):
        return "url"
    if tokens & _BOOL_NAMES or lowered.startswith(("is_", "has_", "enable_", "disable_")):
        return "boolean"
    if tokens & _DATE_NAMES or lowered.endswith(("_at", "_date", "_time")):
        return "date"
    if lowered in _ID_NAMES or lowered.endswith("_id") or lowered.endswith("id") and len(lowered) > 2:
        if lowered.endswith(("_id", "id")) and not lowered.endswith(("valid", "paid", "void")):
            return "identifier"
    if tokens & _INT_NAMES:
        return "number"
    return ""


def _value_type(value: object) -> str:
    text = str(value if value is not None else "")
    stripped = text.strip()
    if stripped == "":
        return "empty"
    if _JWT.fullmatch(stripped):
        return "jwt"
    if _UUID.fullmatch(stripped):
        return "uuid"
    if _EMAIL.fullmatch(stripped):
        return "email"
    if _URL.fullmatch(stripped):
        return "url"
    if _IPV4.fullmatch(stripped):
        return "ip"
    if _DATE.fullmatch(stripped):
        return "date"
    if stripped.lower() in _BOOLEAN:
        return "boolean"
    if _INTEGER.fullmatch(stripped):
        return "integer"
    if _FLOAT.fullmatch(stripped):
        return "number"
    if _HEX.fullmatch(stripped):
        return "hex"
    if len(stripped) <= _ENUM_VALUE_LIMIT and (
        stripped.isalpha() or re.fullmatch(r"[A-Za-z0-9_.-]+", stripped)
    ) and (stripped.islower() or stripped.isupper() or "-" in stripped or "_" in stripped):
        return "enum"
    if stripped.startswith(("{", "[")):
        return "json"
    if len(stripped) >= 24 and re.fullmatch(r"[A-Za-z0-9_+/=-]+", stripped):
        return "opaque"
    return "string"


def _length_bucket(length: int) -> str:
    if length <= 0:
        return "empty"
    if length <= 8:
        return "short"
    if length <= 32:
        return "medium"
    if length <= 128:
        return "long"
    return "very-long"


def classify_parameter(name: str, value: object = "") -> dict[str, object]:
    """Classify one parameter without retaining its raw value."""
    text = str(value if value is not None else "")
    hint = name_type_hint(name)
    value_type = _value_type(text)
    parameter_type = value_type
    if hint == "secret":
        parameter_type = "secret"
    elif hint == "email" and value_type in {"string", "empty"}:
        parameter_type = "email"
    elif hint == "url" and value_type in {"string", "empty"}:
        parameter_type = "url"
    elif hint == "identifier" and value_type in {"string", "empty"}:
        parameter_type = "uuid" if value_type == "uuid" else "identifier"
    elif hint == "number" and value_type in {"string", "empty"}:
        parameter_type = "number"
    elif hint == "boolean" and value_type in {"string", "integer", "empty"}:
        parameter_type = "boolean"
    elif hint == "date" and value_type in {"string", "integer", "empty"}:
        parameter_type = "date"
    return {
        "name": str(name or ""),
        "type": parameter_type,
        "value_type": "secret" if hint == "secret" else value_type,
        "name_hint": hint or "unknown",
        "length_bucket": _length_bucket(len(text)),
        "value_present": bool(text),
        "value_retained": False,
    }


def analyze_parameters(
    pairs: Iterable[tuple[str, object]] | dict[str, object],
) -> list[dict[str, object]]:
    """Return sorted advisory types for a parameter collection."""
    items = pairs.items() if isinstance(pairs, dict) else pairs
    seen: dict[str, dict[str, object]] = {}
    for name, value in items:
        key = str(name or "").strip()
        if not key:
            continue
        entry = classify_parameter(key, value)
        if key not in seen or (
            entry["value_present"] and not seen[key]["value_present"]
        ):
            seen[key] = entry
    return [seen[key] for key in sorted(seen)]


def probe_suggestions(parameter_type: str) -> list[dict[str, object]]:
    """Advisory read-only variation ideas for a parameter type.

    These are strategy names for a human or the test-plan builder, not payloads
    and not execution instructions. Every entry is explicitly advisory.
    """
    table = {
        "integer": ["increment", "zero", "negative", "boundary"],
        "number": ["increment", "zero", "negative", "precision"],
        "uuid": ["neighbor-id", "cross-owner-id", "malformed-id"],
        "identifier": ["neighbor-id", "cross-owner-id", "malformed-id"],
        "email": ["alternate-domain", "case-variant", "duplicate-at"],
        "url": ["external-host", "alternate-scheme", "loopback-marker"],
        "boolean": ["invert", "omit"],
        "date": ["past-date", "future-date", "malformed-date"],
        "enum": ["alternate-member", "case-variant", "unknown-member"],
        "json": ["empty-object", "wrong-type"],
        "hex": ["malformed-hex", "neighbor-value"],
        "opaque": ["reuse-other-context", "truncate"],
        "jwt": ["none", "wrong-signature"],
        "secret": ["none-credential-value"],
        "empty": ["non-empty-marker"],
        "string": ["marker-value", "duplicate-value"],
    }
    return [
        {
            "strategy": strategy,
            "advisory_only": True,
            "execution_authorized": False,
            "read_only_hint": True,
        }
        for strategy in table.get(str(parameter_type), ["marker-value"])
    ]


__all__ = [
    "analyze_parameters",
    "classify_parameter",
    "name_type_hint",
    "probe_suggestions",
]
