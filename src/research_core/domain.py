"""Explicit domain types for the safe first Zetsu vertical slice."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import unquote, urlsplit


_DEFAULT_PORT_BY_SCHEME = {"http": 80, "https": 443}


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
    # The recovery plan a state-changing operation must state before it can be
    # approved (DDR-07). It lives on the intent because the effect classification
    # happens at the permit boundary, which only sees the intent — without this
    # the live path could never approve a state change even when the researcher
    # had described how to undo it.
    rollback_plan: str = ""
    # Bounded request body for state-changing live methods. Read-only GET/HEAD
    # operations must not carry a body; the transport refuses one if supplied.
    # The body is part of the operation fingerprint (by SHA-256), so approval of
    # one exact request cannot authorise a different payload.
    request_body: bytes = b""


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


def scope_ambiguities(origin: str) -> list[str]:
    """Return human-readable reasons this origin is ambiguous for scope use.

    This is an advisory pre-flight check: it never raises and never normalizes
    the input. An empty list means the origin is expressed in one canonical
    form, not that it is authorized. Enforcement is deliberately separate from
    scope matching so existing rules and fixtures keep their behaviour.
    """
    if not isinstance(origin, str):
        return ["Scope origin must be a string; received a non-string value."]
    if not origin.strip():
        return [
            "Scope origin is empty or whitespace-only; provide an absolute "
            "origin such as https://example.com."
        ]

    reasons: list[str] = []
    if origin != origin.strip():
        reasons.append(
            "Scope origin has surrounding whitespace; remove leading or "
            "trailing whitespace before using it as a scope rule."
        )
    value = origin.strip()
    try:
        reasons.extend(_origin_ambiguities(value))
    except Exception as exc:  # Defensive: this helper must never raise.
        reasons.append(
            "Scope origin could not be analysed safely "
            f"({type(exc).__name__}); rewrite it as a plain "
            "https://host[:port] origin."
        )
    return reasons


def require_unambiguous_origin(origin: str) -> ParsedTarget:
    """Parse an origin, raising ValueError with all ambiguity reasons.

    Ambiguity reasons are reported together so a researcher can fix the input
    in one pass. An unambiguous spelling that still cannot be parsed (for
    example a wildcard, which ``ParsedTarget`` cannot express) defers to the
    existing parser and re-raises its message with the scope-origin prefix.
    """
    reasons = scope_ambiguities(origin)
    if reasons:
        raise ValueError("Ambiguous scope origin: " + "; ".join(reasons))
    try:
        return parse_target_url(origin)
    except ValueError as exc:
        raise ValueError(f"Unsupported scope origin: {exc}") from exc


def _origin_ambiguities(value: str) -> list[str]:
    """Collect ambiguity reasons for an already non-empty, stripped origin."""
    reasons: list[str] = []
    if any(
        character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
        for character in value
    ):
        reasons.append(
            "Scope origin contains interior whitespace or control characters; "
            "origins must be a single unbroken token."
        )

    try:
        parts = urlsplit(value)
    except ValueError as exc:
        # urlsplit validates bracketed IPv6 syntax eagerly; report that as a
        # specific reason rather than falling back to the generic failure.
        reasons.append(
            "Scope origin has a malformed IPv6 literal or authority "
            f"({exc}); write it as https://[address]:port."
        )
        return reasons
    has_scheme_delimiter = "://" in value
    scheme = parts.scheme.lower()
    if not has_scheme_delimiter:
        if scheme in _DEFAULT_PORT_BY_SCHEME:
            reasons.append(
                f"Scope origin scheme '{scheme}' is missing the '//' "
                f"authority delimiter; write it as {scheme}://host."
            )
        elif parts.scheme and "." not in parts.scheme and "/" not in parts.scheme:
            reasons.append(
                f"Scope origin uses unsupported scheme '{parts.scheme}'; "
                "only http and https origins can be scoped."
            )
        else:
            reasons.append(
                "Scope origin has no scheme; write an absolute origin "
                "beginning with http:// or https://."
            )
    elif scheme not in _DEFAULT_PORT_BY_SCHEME:
        shown = scheme or "(missing)"
        reasons.append(
            f"Scope origin uses unsupported scheme '{shown}'; only http and "
            "https origins can be scoped."
        )
    else:
        raw_scheme = value.split("://", 1)[0]
        if raw_scheme != scheme:
            reasons.append(
                f"Scope origin scheme '{raw_scheme}' is not lowercase; write "
                f"'{scheme}://' for deterministic matching."
            )

    authority = parts.netloc
    if has_scheme_delimiter and not authority:
        reasons.append(
            "Scope origin has no host; include a hostname or IP literal after "
            "the scheme."
        )

    if "@" in authority or parts.username is not None or parts.password is not None:
        reasons.append(
            "Scope origin contains a userinfo component ('user:pass@host'); "
            "credentials must never be embedded in a scope origin."
        )

    if authority:
        raw_authority = authority.rsplit("@", 1)[-1]
        raw_host, raw_port, authority_issue = _split_authority(raw_authority)
        if authority_issue is not None:
            reasons.append(authority_issue)
        if raw_port is not None:
            reasons.extend(_port_ambiguities(raw_port, scheme))
        if raw_host:
            reasons.extend(_host_ambiguities(raw_host))
        elif has_scheme_delimiter and not authority_issue:
            reasons.append(
                "Scope origin has no host; include a hostname or IP literal "
                "before the port."
            )

    if has_scheme_delimiter:
        # Without a scheme delimiter urlsplit treats the whole input as a
        # path, so component checks would only restate the missing scheme.
        if parts.path not in ("", "/"):
            reasons.append(
                "Scope origin includes a path; scope rules take a separate "
                "path prefix, so supply only scheme, host, and optional port."
            )
        if parts.query or "?" in value:
            reasons.append(
                "Scope origin includes a query string; queries belong to "
                "target URLs, not to scope origins."
            )
        if parts.fragment or "#" in value:
            reasons.append(
                "Scope origin includes a fragment; fragments are never sent "
                "to a server and are not valid in a scope origin."
            )
    return reasons


def _split_authority(authority: str) -> tuple[str, str | None, str | None]:
    """Split an authority into raw host text, raw port text, and any issue."""
    if authority.startswith("["):
        closing = authority.find("]")
        if closing == -1:
            return (
                authority,
                None,
                "Scope origin has an unterminated IPv6 bracket; write the "
                "literal as https://[address]:port.",
            )
        host = authority[: closing + 1]
        remainder = authority[closing + 1 :]
        if not remainder:
            return host, None, None
        if not remainder.startswith(":"):
            return (
                host,
                None,
                "Scope origin has unexpected characters after the IPv6 "
                "literal; only an optional ':port' may follow.",
            )
        return host, remainder[1:], None
    if authority.count(":") > 1:
        return (
            authority,
            None,
            "Scope origin contains multiple ':' separators in the authority; "
            "include at most one numeric port and write IPv6 literals as "
            "https://[address]:port.",
        )
    if ":" in authority:
        host, _, port = authority.rpartition(":")
        return host, port, None
    return authority, None, None


def _port_ambiguities(raw_port: str, scheme: str) -> list[str]:
    """Return reasons an explicitly written port is ambiguous."""
    if raw_port == "":
        return [
            "Scope origin has an explicit empty port ('host:'); omit the port "
            "or write a numeric port."
        ]
    if not raw_port.isdigit():
        return [
            f"Scope origin has a non-numeric port '{raw_port}'; use a numeric "
            "port or omit it."
        ]
    if len(raw_port) > 1 and raw_port.startswith("0"):
        return [
            f"Scope origin port '{raw_port}' has leading zeros; write the "
            "canonical number without leading zeros."
        ]
    port = int(raw_port)
    if not 1 <= port <= 65535:
        return [
            f"Scope origin port '{raw_port}' is outside the valid range "
            "1-65535."
        ]
    default_port = _DEFAULT_PORT_BY_SCHEME.get(scheme)
    if default_port is not None and port == default_port:
        return [
            f"Scope origin writes the default {scheme} port explicitly "
            f"(':{port}'); remove it so the origin matches the canonical bare "
            "form and cannot be confused with a separate rule."
        ]
    return []


def _host_ambiguities(raw_host: str) -> list[str]:
    """Return reasons a raw host spelling is ambiguous for scope use."""
    reasons: list[str] = []
    bracketed = raw_host.startswith("[") and raw_host.endswith("]")
    display_host = raw_host[1:-1] if bracketed else raw_host
    hostname = display_host.lower()

    if any(character.isupper() for character in display_host):
        reasons.append(
            f"Scope origin host '{raw_host}' contains uppercase characters; "
            "write the host in lowercase for deterministic matching."
        )
    if raw_host.endswith("."):
        reasons.append(
            f"Scope origin host '{raw_host}' has a trailing dot; remove it so "
            "the origin matches the canonical hostname form."
        )
    if not hostname.strip("."):
        reasons.append(
            f"Scope origin host '{raw_host}' has no hostname label; provide a "
            "hostname or IP literal."
        )
    elif (
        not bracketed
        and not raw_host.endswith(".")
        and any(not label for label in hostname.split("."))
    ):
        reasons.append(
            f"Scope origin host '{hostname}' has an empty hostname label; "
            "remove repeated or leading dots."
        )
    if "_" in hostname:
        reasons.append(
            f"Scope origin host '{hostname}' contains an underscore; "
            "underscores are not valid in DNS hostnames and are ambiguous "
            "across resolvers."
        )
    if any(ord(character) > 0x7F for character in display_host):
        reasons.append(
            f"Scope origin host '{raw_host}' contains non-ASCII (IDN) "
            "characters; provide the punycode ('xn--') form explicitly so "
            "normalization is deterministic."
        )
    if "%" in hostname:
        reasons.append(
            f"Scope origin host '{hostname}' contains a percent sign; zone "
            "identifiers and percent escapes are not supported in scope hosts."
        )

    if "*" in hostname:
        if not hostname.startswith("*.") or hostname.count("*") != 1:
            reasons.append(
                f"Scope origin wildcard '{hostname}' is not a single leftmost "
                "label; write it as https://*.example.com."
            )
        else:
            base = hostname[2:]
            try:
                import ipaddress

                ipaddress.ip_address(base)
            except ValueError:
                pass
            else:
                reasons.append(
                    f"Scope origin wildcard '{hostname}' applies to an IP "
                    "literal; wildcards are only meaningful for DNS names, so "
                    "use an exact host or a CIDR rule."
                )
    return reasons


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
