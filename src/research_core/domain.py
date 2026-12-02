"""Explicit domain types for the safe first Zetsu vertical slice."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import unquote, urlsplit


class EngagementState(StrEnum):
    DRAFT = "DRAFT"
    ACTIVE = "ACTIVE"
    PAUSED = "PAUSED"
    AWAITING_RESEARCHER = "AWAITING_RESEARCHER"
    COMPLETED = "COMPLETED"


class ScopeStatus(StrEnum):
    IN_SCOPE = "IN_SCOPE"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"
    SCOPE_UNRESOLVED = "SCOPE_UNRESOLVED"


class TestingEligibility(StrEnum):
    ELIGIBLE_FOR_ACTIVE_TESTING = "ELIGIBLE_FOR_ACTIVE_TESTING"
    NOT_ELIGIBLE_FOR_ACTIVE_TESTING = "NOT_ELIGIBLE_FOR_ACTIVE_TESTING"


class PolicyOutcome(StrEnum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class OperationClass(StrEnum):
    READ_ONLY = "READ_ONLY"
    STATE_CHANGING = "STATE_CHANGING"


class ExecutionStatus(StrEnum):
    PREPARED = "PREPARED"
    STARTED = "STARTED"
    COMPLETED = "COMPLETED"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTION_ERROR = "EXECUTION_ERROR"
    EVIDENCE_CAPTURE_FAILED = "EVIDENCE_CAPTURE_FAILED"
    RECOVERY_REQUIRED = "RECOVERY_REQUIRED"
    CANCELLED = "CANCELLED"
    DUPLICATE_SUPPRESSED = "DUPLICATE_SUPPRESSED"


@dataclass(frozen=True)
class Engagement:
    engagement_id: str
    name: str
    state: EngagementState
    policy_version: int
    policy_approved: bool


@dataclass(frozen=True)
class ScopeRule:
    rule_id: str
    scheme: str
    host: str
    port: int
    path_prefix: str
    source_reference: str
    host_pattern: str = ""
    cidr: str = ""
    excluded: bool = False

    @classmethod
    def from_origin(
        cls,
        origin: str,
        *,
        source_reference: str,
        path_prefix: str = "/",
    ) -> ScopeRule:
        parsed = _parse_target_url(origin)
        parts = urlsplit(origin)
        if parts.path not in ("", "/") or parts.query or "#" in origin:
            raise ValueError("A scope origin must not include a path, query, or fragment")
        if not source_reference.strip():
            raise ValueError("Scope provenance is required")
        normalized_prefix = _normalize_path(path_prefix)
        return cls(
            rule_id="",
            scheme=parsed.scheme,
            host=parsed.host,
            port=parsed.port,
            path_prefix=normalized_prefix,
            source_reference=source_reference.strip(),
        )

    @classmethod
    def wildcard(
        cls,
        domain: str,
        *,
        source_reference: str,
        scheme: str = "https",
        port: int | None = None,
        path_prefix: str = "/",
    ) -> "ScopeRule":
        normalized = domain.strip().lower()
        if not normalized.startswith("*.") or normalized.count("*") != 1:
            raise ValueError("A wildcard scope must be written as *.example.com")
        base = normalized[2:]
        if not base or "." not in base or any(not part for part in base.split(".")):
            raise ValueError("Wildcard scope requires a valid base domain")
        if not source_reference.strip():
            raise ValueError("Scope provenance is required")
        return cls(
            rule_id="",
            scheme=scheme,
            host=base,
            port=port if port is not None else (443 if scheme == "https" else 80),
            path_prefix=_normalize_path(path_prefix),
            source_reference=source_reference.strip(),
            host_pattern=normalized,
        )

    @classmethod
    def from_cidr(
        cls,
        cidr: str,
        *,
        source_reference: str,
        scheme: str = "https",
        port: int | None = None,
        path_prefix: str = "/",
    ) -> "ScopeRule":
        import ipaddress

        network = ipaddress.ip_network(cidr.strip(), strict=True)
        if not source_reference.strip():
            raise ValueError("Scope provenance is required")
        return cls(
            rule_id="",
            scheme=scheme,
            host=str(network.network_address),
            port=port if port is not None else (443 if scheme == "https" else 80),
            path_prefix=_normalize_path(path_prefix),
            source_reference=source_reference.strip(),
            cidr=str(network),
        )

    def as_exclusion(self) -> "ScopeRule":
        return ScopeRule(
            rule_id=self.rule_id,
            scheme=self.scheme,
            host=self.host,
            port=self.port,
            path_prefix=self.path_prefix,
            source_reference=self.source_reference,
            host_pattern=self.host_pattern,
            cidr=self.cidr,
            excluded=True,
        )

    def _path_matches(self, target: ParsedTarget) -> bool:
        if self.path_prefix == "/":
            return True
        if target.path == self.path_prefix:
            return True
        if self.path_prefix.endswith("/"):
            return target.path.startswith(self.path_prefix)
        return target.path.startswith(self.path_prefix + "/")

    def matches(self, target: ParsedTarget) -> bool:
        if self.scheme != target.scheme or self.port != target.port:
            return False
        if self.cidr:
            import ipaddress

            try:
                address = ipaddress.ip_address(target.host)
            except ValueError:
                return False
            if address not in ipaddress.ip_network(self.cidr):
                return False
        elif self.host_pattern:
            suffix = self.host_pattern[2:]
            if not target.host.endswith("." + suffix):
                return False
            if target.host == suffix:
                # A wildcard never implies the apex domain.
                return False
        elif self.host != target.host:
            return False
        return self._path_matches(target)


@dataclass(frozen=True)
class ParsedTarget:
    scheme: str
    host: str
    port: int
    path: str


@dataclass(frozen=True)
class OperationIntent:
    engagement_id: str
    method: str
    url: str
    operation_class: OperationClass
    purpose: str
    account_context: str = "anonymous"
    variation: str = "baseline"
    session_id: str | None = None
    agent_role: str | None = None
    idempotency_key: str | None = None
    request_headers: tuple[tuple[str, str], ...] = ()
    protocol: str = ""


@dataclass(frozen=True)
class PolicyDecision:
    outcome: PolicyOutcome
    reason: str
    scope_status: ScopeStatus
    testing_eligibility: TestingEligibility
    policy_version: int | None
    policy_snapshot_id: str | None = None


@dataclass(frozen=True)
class ExecutionResult:
    operation_id: str
    status: ExecutionStatus
    policy_decision: PolicyDecision
    evidence_id: str | None
    evidence_sha256: str | None
    message: str


def parse_target_url(value: str) -> ParsedTarget:
    """Public URL parser used by policy code; intentionally performs no DNS."""
    return _parse_target_url(value)


def redact_url_for_metadata(value: str) -> str:
    """Return a destination origin only; never expose path/query in metadata."""
    try:
        target = parse_target_url(value)
    except (TypeError, ValueError):
        return "[invalid-or-ambiguous-destination]"
    host = f"[{target.host}]" if ":" in target.host else target.host
    return f"{target.scheme}://{host}:{target.port}/[redacted]"


def _parse_target_url(value: str) -> ParsedTarget:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Target URL is empty or contains surrounding whitespace")
    if any(
        character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
        for character in value
    ):
        raise ValueError("Whitespace and control characters are not supported in target URLs")
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("Only absolute HTTP(S) URLs are supported")
        if parts.username is not None or parts.password is not None:
            raise ValueError("User information in target URLs is not supported")
        if "#" in value:
            raise ValueError("URL fragments are not valid request destinations")
        if "?" in value and not parts.query:
            raise ValueError("An empty query delimiter is ambiguous")
        raw_host = parts.hostname
        if not raw_host or "%" in raw_host:
            raise ValueError("Target host is missing or malformed")
        trailing_dots = len(raw_host) - len(raw_host.rstrip("."))
        if trailing_dots > 1:
            raise ValueError("Multiple trailing hostname dots are ambiguous")
        host_source = raw_host[:-1] if trailing_dots == 1 else raw_host
        host = host_source.encode("idna").decode("ascii").lower()
        if not host or "*" in host:
            raise ValueError("Wildcard or empty hosts are not supported")
        if ":" not in host and any(not label for label in host.split(".")):
            raise ValueError("Empty hostname labels are not supported")
        if parts.netloc.endswith(":"):
            raise ValueError("An explicit empty port is ambiguous")
        _validate_percent_escapes(parts.query, "query")
        port = parts.port
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"Invalid target URL: {exc}") from exc

    if port is None:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise ValueError("Target port is outside the valid range")

    path = _normalize_path(parts.path or "/")
    return ParsedTarget(scheme=scheme, host=host, port=port, path=path)


def _normalize_path(path: str) -> str:
    if not path.startswith("/") or "\\" in path or "//" in path:
        raise ValueError("Ambiguous URL paths are not supported")
    _validate_percent_escapes(path, "path")
    lowered = path.lower()
    if "%2f" in lowered or "%5c" in lowered or "%25" in lowered:
        raise ValueError("Encoded separators or nested path encodings are not supported")
    try:
        decoded = unquote(path, errors="strict")
    except UnicodeError as exc:
        raise ValueError("Invalid UTF-8 percent encoding in URL path") from exc
    if "\\" in decoded:
        raise ValueError("Backslashes in URL paths are not supported")
    if any(segment in {".", ".."} for segment in decoded.split("/")):
        raise ValueError("Dot segments in URL paths are not supported")
    return path


def _validate_percent_escapes(value: str, component: str) -> None:
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise ValueError(f"Malformed percent encoding in URL {component}")
