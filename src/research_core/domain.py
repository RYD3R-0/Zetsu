"""Explicit domain types for the safe first Zetsu vertical slice."""

from __future__ import annotations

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
    COMPLETED = "COMPLETED"
    BLOCKED_BY_POLICY = "BLOCKED_BY_POLICY"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    EXECUTION_ERROR = "EXECUTION_ERROR"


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
        if parts.path not in ("", "/") or parts.query or parts.fragment:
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

    def matches(self, target: ParsedTarget) -> bool:
        if (self.scheme, self.host, self.port) != (
            target.scheme,
            target.host,
            target.port,
        ):
            return False
        if self.path_prefix == "/":
            return True
        if target.path == self.path_prefix:
            return True
        if self.path_prefix.endswith("/"):
            return target.path.startswith(self.path_prefix)
        return target.path.startswith(self.path_prefix + "/")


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


@dataclass(frozen=True)
class PolicyDecision:
    outcome: PolicyOutcome
    reason: str
    scope_status: ScopeStatus
    testing_eligibility: TestingEligibility
    policy_version: int | None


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


def _parse_target_url(value: str) -> ParsedTarget:
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("Target URL is empty or contains surrounding whitespace")
    try:
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        if scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("Only absolute HTTP(S) URLs are supported")
        if parts.username is not None or parts.password is not None:
            raise ValueError("User information in target URLs is not supported")
        if parts.fragment:
            raise ValueError("URL fragments are not valid request destinations")
        raw_host = parts.hostname
        if not raw_host or "%" in raw_host:
            raise ValueError("Target host is missing or malformed")
        host = raw_host.rstrip(".").encode("idna").decode("ascii").lower()
        if not host or "*" in host:
            raise ValueError("Wildcard or empty hosts are not supported")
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
    lowered = path.lower()
    if "%2f" in lowered or "%5c" in lowered:
        raise ValueError("Encoded path separators are not supported")
    decoded = unquote(path)
    if "\\" in decoded:
        raise ValueError("Backslashes in URL paths are not supported")
    if any(segment in {".", ".."} for segment in decoded.split("/")):
        raise ValueError("Dot segments in URL paths are not supported")
    return path
