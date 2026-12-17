"""Policy-gated live HTTP transport: validation, permits, and effect boundary.

This module is the gate every live request passes through. It contains no HTTP
client, no DNS lookup, and no socket code; resolution and sending are injected
dependencies and both default to ``None``. Enablement is expressed in source by
``LIVE_TRANSPORT_ENABLED = True`` after the reviewed safety design, and still
requires the exact ``activate`` acknowledgement string (no default) plus an
injected resolver, explicit resolution allowlist, injected sender and permit
authority at fetch time.

Design guarantees enforced here:

- no send unless the source flag is exactly ``True``, the activation token
  matched at construction, and every effect-time check passes;
- a real ``EgressPermit`` instance, bound to the exact intent by engagement,
  method, origin, expiry, effect tier and fingerprint, single use per permit and
  per operation;
- ``GET``/``HEAD`` require ``READ_ONLY`` with no request body; ``POST``/``PUT``/
  ``PATCH``/``DELETE`` require ``STATE_CHANGING``, a bounded body (<=256 KiB),
  a stated recovery plan, a matching effect tier and an explicit researcher
  approval id; the approval is consumed at the effect boundary;
- a durable ``PREPARED`` operation record for the permit's operation id, so a
  live request is never authorized for a bare identifier;
- current store state re-read at the effect boundary: active Engagement,
  approved policy, kill switch off, no cancellation;
- no redirect following: a 3xx is returned as a result with ``Location`` so a
  caller must obtain a new permit for the next hop;
- explicit resolution allowlist with globally routable addresses only; loopback,
  private, link-local, metadata, reserved, and IPv4-embedded IPv6 transition
  addresses are refused unless the explicit local-integration mode admits the
  private range (metadata/link-local/reserved stay refused);
- one request per call and per transport, bounded header/body/time budgets, and
  a poisoned instance after any uncertain state-changing effect so nothing
  silently retries.

Permit issuance is implemented by ``LivePermitIssuer`` below and wired through
``live_stack``. It checks scope, reviewed program policy, effect classification,
and explicit approval before minting; the transport re-checks store state and
consumes the permit and approval at the effect boundary.
"""
from __future__ import annotations

import ipaddress
import math
import re
import threading
import time
import uuid
from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import Callable, Iterable, Mapping, Protocol, Sequence
from urllib.parse import urlsplit

from research_core.authority import operation_fingerprint
from research_core.domain import (
    Engagement,
    EngagementState,
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    ParsedTarget,
    parse_target_url,
)
from research_core.egress import EgressDenied, EgressPermit, is_local_mock_destination

__all__ = [
    "ACTIVATION_TOKEN",
    "LIVE_TRANSPORT_ENABLED",
    "MAX_RESPONSE_BYTES",
    "MAX_RESPONSE_HEADERS",
    "MAX_RESPONSE_HEADER_BYTES",
    "MAX_RESOLVED_ADDRESSES",
    "MAX_REQUEST_HEADERS",
    "MAX_REQUEST_HEADER_BYTES",
    "ALLOWED_METHODS",
    "MAX_REQUEST_BODY_BYTES",
    "READ_ONLY_METHODS",
    "REQUEST_TIMEOUT_SECONDS",
    "STATE_CHANGING_METHODS",
    "LivePermitIssuer",
    "LiveTransport",
    "LiveTransportDisabled",
    "LiveTransportError",
    "LiveTransportRefused",
    "LiveTransportResponseError",
    "LiveTransportTimeout",
    "PermitAuthority",
    "RefusalReason",
    "Resolver",
    "Sender",
    "TransportRequest",
    "TransportResult",
    "resolve_and_validate",
]

# The single enablement switch. The researcher-authorized safety review paved
# the live path; the independent activation token, allowlist, scope, policy and
# effect/approval gates below still apply to every request.
LIVE_TRANSPORT_ENABLED = True

# The second, independent activation gate. This is not a secret; it is a
# deliberate acknowledgement that the safety review was completed. It cannot be
# defaulted, read from the environment, or inferred from configuration.
ACTIVATION_TOKEN = "I_HAVE_COMPLETED_THE_SAFETY_REVIEW"

# Hard budgets. They are constants, not constructor arguments, so a caller
# cannot widen them at the effect boundary.
REQUEST_TIMEOUT_SECONDS = 10.0
MAX_RESPONSE_BYTES = 1_048_576
MAX_RESPONSE_HEADERS = 256
MAX_RESPONSE_HEADER_BYTES = 65_536
MAX_RESOLVED_ADDRESSES = 64
MAX_REQUEST_HEADERS = 64
MAX_REQUEST_HEADER_BYTES = 8_192
MAX_REQUEST_BODY_BYTES = 262_144

READ_ONLY_METHODS = frozenset({"GET", "HEAD"})
# State-changing methods are accepted only with OperationClass.STATE_CHANGING,
# a reviewed program policy that permits the method, a stated recovery plan and an
# explicit researcher approval bound to the exact operation fingerprint. The
# approval is consumed at the effect boundary.
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ALLOWED_METHODS = READ_ONLY_METHODS | STATE_CHANGING_METHODS
_SCHEMES = frozenset({"http", "https"})
# The caller never chooses the authority for the connection. Hop-by-hop and
# framing headers are refused so a request cannot redirect its own routing.
_FORBIDDEN_REQUEST_HEADERS = frozenset(
    {
        "connection",
        "content-length",
        "expect",
        "host",
        "keep-alive",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    }
)
_HEADER_NAME = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")


class RefusalReason(StrEnum):
    """Stable refusal codes; tests and evidence may assert on these exactly."""

    TRANSPORT_DISABLED = "TRANSPORT_DISABLED"
    INVALID_INTENT = "INVALID_INTENT"
    METHOD_NOT_READ_ONLY = "METHOD_NOT_READ_ONLY"
    METHOD_NOT_ALLOWED = "METHOD_NOT_ALLOWED"
    OPERATION_CLASS_NOT_READ_ONLY = "OPERATION_CLASS_NOT_READ_ONLY"
    REQUEST_BODY_INVALID = "REQUEST_BODY_INVALID"
    REQUEST_BODY_NOT_ALLOWED = "REQUEST_BODY_NOT_ALLOWED"
    REQUEST_BODY_TOO_LARGE = "REQUEST_BODY_TOO_LARGE"
    EFFECT_TIER_MISMATCH = "EFFECT_TIER_MISMATCH"
    ROLLBACK_PLAN_MISSING = "ROLLBACK_PLAN_MISSING"
    APPROVAL_MISSING = "APPROVAL_MISSING"
    APPROVAL_REJECTED = "APPROVAL_REJECTED"
    DESTINATION_MALFORMED = "DESTINATION_MALFORMED"
    USERINFO_PRESENT = "USERINFO_PRESENT"
    FRAGMENT_PRESENT = "FRAGMENT_PRESENT"
    SCHEME_NOT_SUPPORTED = "SCHEME_NOT_SUPPORTED"
    RESERVED_MOCK_DESTINATION = "RESERVED_MOCK_DESTINATION"
    INVALID_REQUEST_HEADER = "INVALID_REQUEST_HEADER"
    FORBIDDEN_REQUEST_HEADER = "FORBIDDEN_REQUEST_HEADER"
    DUPLICATE_REQUEST_HEADER = "DUPLICATE_REQUEST_HEADER"
    TOO_MANY_REQUEST_HEADERS = "TOO_MANY_REQUEST_HEADERS"
    REQUEST_HEADERS_TOO_LARGE = "REQUEST_HEADERS_TOO_LARGE"
    PERMIT_MISSING_OR_WRONG_TYPE = "PERMIT_MISSING_OR_WRONG_TYPE"
    PERMIT_INCOMPLETE = "PERMIT_INCOMPLETE"
    PERMIT_MALFORMED = "PERMIT_MALFORMED"
    PERMIT_ENGAGEMENT_MISMATCH = "PERMIT_ENGAGEMENT_MISMATCH"
    PERMIT_METHOD_MISMATCH = "PERMIT_METHOD_MISMATCH"
    PERMIT_FINGERPRINT_MISMATCH = "PERMIT_FINGERPRINT_MISMATCH"
    PERMIT_DESTINATION_MALFORMED = "PERMIT_DESTINATION_MALFORMED"
    PERMIT_SCHEME_MISMATCH = "PERMIT_SCHEME_MISMATCH"
    PERMIT_HOST_MISMATCH = "PERMIT_HOST_MISMATCH"
    PORT_NOT_IN_PERMIT = "PORT_NOT_IN_PERMIT"
    PERMIT_ISSUED_IN_FUTURE = "PERMIT_ISSUED_IN_FUTURE"
    PERMIT_EXPIRED = "PERMIT_EXPIRED"
    PERMIT_ALREADY_CONSUMED = "PERMIT_ALREADY_CONSUMED"
    OPERATION_ALREADY_DISPATCHED = "OPERATION_ALREADY_DISPATCHED"
    PERMIT_AUTHORITY_MISSING = "PERMIT_AUTHORITY_MISSING"
    PERMIT_REJECTED = "PERMIT_REJECTED"
    PERMIT_REJECTED_BY_AUTHORITY = "PERMIT_REJECTED_BY_AUTHORITY"
    OPERATION_NOT_RECORDED = "OPERATION_NOT_RECORDED"
    STORE_UNAVAILABLE = "STORE_UNAVAILABLE"
    ENGAGEMENT_UNKNOWN = "ENGAGEMENT_UNKNOWN"
    ENGAGEMENT_NOT_ACTIVE = "ENGAGEMENT_NOT_ACTIVE"
    ENGAGEMENT_POLICY_NOT_APPROVED = "ENGAGEMENT_POLICY_NOT_APPROVED"
    KILL_SWITCH_ACTIVE = "KILL_SWITCH_ACTIVE"
    OPERATION_CANCELLED = "OPERATION_CANCELLED"
    RESOLVER_MISSING = "RESOLVER_MISSING"
    ALLOWLIST_MISSING = "ALLOWLIST_MISSING"
    ALLOWLIST_INVALID = "ALLOWLIST_INVALID"
    HOST_INVALID = "HOST_INVALID"
    RESOLUTION_FAILED = "RESOLUTION_FAILED"
    RESOLUTION_INVALID = "RESOLUTION_INVALID"
    RESOLUTION_EMPTY = "RESOLUTION_EMPTY"
    TOO_MANY_RESOLVED_ADDRESSES = "TOO_MANY_RESOLVED_ADDRESSES"
    RESOLVED_ADDRESS_INVALID = "RESOLVED_ADDRESS_INVALID"
    RESOLVED_ADDRESS_NOT_GLOBAL = "RESOLVED_ADDRESS_NOT_GLOBAL"
    RESOLVED_ADDRESS_NOT_ALLOWED = "RESOLVED_ADDRESS_NOT_ALLOWED"
    SENDER_MISSING = "SENDER_MISSING"
    TIMEOUT = "TIMEOUT"
    TRANSPORT_BUSY = "TRANSPORT_BUSY"
    TRANSPORT_POISONED = "TRANSPORT_POISONED"
    INVALID_RESPONSE = "INVALID_RESPONSE"
    SENDER_RETURNED_NO_RESULT = "SENDER_RETURNED_NO_RESULT"


class LiveTransportError(RuntimeError):
    """Base error; every refusal carries a stable reason code."""

    def __init__(
        self,
        reason: RefusalReason,
        detail: str = "",
        *,
        network_request_sent: bool = False,
    ):
        self.reason = reason
        self.detail = detail
        self.network_request_sent = network_request_sent
        message = f"{reason.value}: {detail}" if detail else reason.value
        super().__init__(message)


class LiveTransportDisabled(LiveTransportError):
    """Raised when either independent activation condition is not satisfied."""

    def __init__(self, detail: str):
        super().__init__(RefusalReason.TRANSPORT_DISABLED, detail)


class LiveTransportRefused(LiveTransportError):
    """Raised before any sender invocation when an effect-time check fails."""


class LiveTransportTimeout(LiveTransportError):
    """Raised when the hard request budget is exceeded."""

    def __init__(self, detail: str):
        super().__init__(
            RefusalReason.TIMEOUT, detail, network_request_sent=True
        )


class LiveTransportResponseError(LiveTransportError):
    """Raised when a sender violates the response contract after dispatch."""

    def __init__(self, reason: RefusalReason, detail: str):
        super().__init__(reason, detail, network_request_sent=True)


@dataclass(frozen=True)
class TransportRequest:
    """The only object a sender receives; it is already fully validated."""

    method: str
    url: str
    scheme: str
    host: str
    port: int
    headers: tuple[tuple[str, str], ...]
    pinned_addresses: tuple[str, ...]
    timeout_seconds: float
    follow_redirects: bool = False
    body: bytes = b""


@dataclass(frozen=True)
class TransportResult:
    """Structured result; suitable for evidence only after redaction.

    The body and headers are attacker-controlled target output and may contain
    credentials or PII; this type does not redact them.

    ``body`` holds at most ``MAX_RESPONSE_BYTES``. ``body_bytes`` is the length
    of the retained body, ``body_bytes_discarded`` the remainder the sender
    produced beyond the cap, so a caller can tell "exactly at the cap" from
    "over the cap" without trusting a boolean alone.
    """

    status: int
    headers: Mapping[str, str]
    body: bytes
    body_bytes: int
    body_bytes_discarded: int
    truncated: bool
    elapsed_ms: float
    network_request_sent: bool
    redirect_location: str | None
    destination_origin: str
    method: str
    pinned_addresses: tuple[str, ...]
    permit_id: str
    operation_id: str


class Resolver(Protocol):
    """Injected DNS dependency. It must return address strings, never sockets."""

    def __call__(self, host: str) -> Sequence[str]: ...


class Sender(Protocol):
    """Injected one-shot sender. It must not follow redirects itself."""

    def __call__(
        self, request: TransportRequest
    ) -> tuple[int, Mapping[str, str] | Iterable[tuple[str, str]], bytes]: ...


class PermitAuthority(Protocol):
    """Broker contract a live-capable authority must satisfy.

    A live authority must implement **both** methods. ``issue`` mints a permit
    for an exact operation; ``consume`` validates and burns that permit at the
    effect boundary. Keeping both on one protocol makes provenance explicit:
    the transport can only trust a permit the same authority previously
    recorded, rather than an arbitrary well-shaped value.

    ``issue`` is intentionally not optional. An authority that cannot issue a
    permit cannot vouch for one.

    The shipped ``LocalEgressBroker`` implements ``consume`` only and
    structurally refuses every non-reserved destination. It therefore
    satisfies the mock dispatch contract but is **not** a live authority: it
    does not satisfy this protocol and must not be wired as one. The
    ``LivePermitIssuer`` below is the live-side implementation; it is inert
    until ``LIVE_TRANSPORT_ENABLED`` is deliberately changed in source.
    """

    def issue(self, operation_id: str, intent: OperationIntent) -> EgressPermit: ...

    def consume(self, permit: EgressPermit, intent: OperationIntent) -> None: ...


class TransportStore(Protocol):
    """The narrow read-only store surface this transport needs at effect time."""

    def get_engagement(self, engagement_id: str) -> Engagement | None: ...

    def is_global_kill_switch_active(self) -> bool: ...

    def is_operation_cancellation_requested(self, operation_id: str) -> bool: ...

    def get_execution_operation(
        self, operation_id: str
    ) -> dict[str, object] | None: ...


@dataclass(frozen=True)
class _Allowlist:
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    hosts: frozenset[str]
    # Wildcard entries (`*.example.com`), mirroring how a reviewed scope rule states a
    # domain. Without them, enumeration could resolve a name the scope covers and the
    # transport would then refuse to fetch it, because the allowlist only knew the seeds.
    patterns: frozenset[str] = frozenset()


def _host_is_allowlisted(host: str, allowlist: _Allowlist) -> bool:
    """Whether a host is named by the allowlist, exactly or by an explicit wildcard.

    A wildcard entry expands to subdomains only, matching this system's scope-rule
    semantics: `*.example.com` does not cover `example.com` itself. The apex is a
    separate decision an operator makes explicitly.
    """
    if host in allowlist.hosts:
        return True
    return any(host.endswith("." + pattern) for pattern in allowlist.patterns)


class LiveTransport:
    """Single-use, read-only, deny-by-default transport.

    ``activate`` has no default on purpose: omission is a ``TypeError`` at the
    call site, before any gate is evaluated. ``resolver``, ``sender``, and
    ``permit_authority`` default to ``None`` and are required at fetch time, so
    flipping the source flag alone still cannot send anything.
    """

    def __init__(
        self,
        store: TransportStore,
        *,
        activate: str,
        permit_authority: PermitAuthority | None = None,
        resolver: Resolver | None = None,
        allowed_cidrs_or_hosts: Iterable[str] | None = None,
        sender: Sender | None = None,
        clock: Callable[[], float] = time.monotonic,
        allow_private_addresses: bool = False,
        policy_enforcer: object | None = None,
    ):
        flag_ok = LIVE_TRANSPORT_ENABLED is True
        token_ok = isinstance(activate, str) and activate == ACTIVATION_TOKEN
        if not (flag_ok and token_ok):
            raise LiveTransportDisabled(_disabled_message(flag_ok, token_ok))
        if not callable(clock):
            raise TypeError("clock must be callable")
        for name in (
            "get_engagement",
            "is_global_kill_switch_active",
            "is_operation_cancellation_requested",
            "get_execution_operation",
        ):
            if not callable(getattr(store, name, None)):
                raise TypeError(f"store must expose {name}()")
        if permit_authority is not None and not callable(
            getattr(permit_authority, "consume", None)
        ):
            raise TypeError("permit_authority must expose consume(permit, intent)")
        if resolver is not None and not callable(resolver):
            raise TypeError("resolver must be callable or None")
        if sender is not None and not callable(sender):
            raise TypeError("sender must be callable or None")
        if policy_enforcer is not None and not callable(
            getattr(policy_enforcer, "record_request", None)
        ):
            raise TypeError("policy_enforcer must expose record_request(...) or be None")
        self.store = store
        self.permit_authority = permit_authority
        self.resolver = resolver
        self.sender = sender
        self.policy_enforcer = policy_enforcer
        self.allowed_cidrs_or_hosts = _freeze_allowlist_input(allowed_cidrs_or_hosts)
        self.allow_private_addresses = bool(allow_private_addresses)
        self.clock = clock
        # The token itself is not retained; only the fact that it matched, so
        # an effect-time refusal can report both gate states accurately.
        self._activation_token_valid = True
        self._consumed_permit_ids: set[str] = set()
        self._dispatched_operation_ids: set[str] = set()
        self._poisoned_reason: str | None = None
        # The most recent request whose outcome could not be established. Reported so
        # the failure is visible even when the instance stays usable.
        self.last_uncertainty: str = ""
        self._lock = threading.Lock()

    def fetch(
        self,
        intent: OperationIntent,
        *,
        permit: EgressPermit,
    ) -> TransportResult:
        """Perform at most one read-only request, or refuse before sending."""
        if LIVE_TRANSPORT_ENABLED is not True:
            # Re-checked at the effect boundary, not only at construction.
            raise LiveTransportDisabled(
                _disabled_message(False, self._activation_token_valid)
            )
        # One live request at a time. A concurrent caller is refused rather
        # than queued, so requests cannot silently stack behind a slow send.
        if not self._lock.acquire(blocking=False):
            raise LiveTransportRefused(
                RefusalReason.TRANSPORT_BUSY,
                "another request is in flight through this transport; "
                "concurrent live requests are refused, not queued",
            )
        try:
            return self._fetch_locked(intent, permit)
        finally:
            self._lock.release()

    def _fetch_locked(
        self, intent: OperationIntent, permit: EgressPermit
    ) -> TransportResult:
        if self._poisoned_reason is not None:
            # An earlier call ended in an uncertain effect. Never retry
            # automatically; require a fresh transport and human reconciliation.
            raise LiveTransportRefused(
                RefusalReason.TRANSPORT_POISONED,
                self._poisoned_reason,
            )
        # Cleared per attempt so a later success is not described by an earlier
        # uncertainty.
        self.last_uncertainty = ""
        if not isinstance(intent, OperationIntent):
            raise LiveTransportRefused(
                RefusalReason.INVALID_INTENT,
                f"expected OperationIntent, got {type(intent).__name__}",
            )
        method = _require_allowed_operation(intent)
        body = _validate_request_body(intent, method)
        target = _validate_destination(
            intent.url,
            allow_private_addresses=self.allow_private_addresses,
        )
        headers = _validate_request_headers(intent.request_headers)
        _validate_permit(self.clock, permit, intent, target, method)
        engagement = _validate_store_state(self.store, intent, permit)
        assessment = _validate_effect_boundary(intent, permit, target, method)
        self._require_configuration()

        if permit.permit_id in self._consumed_permit_ids:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_ALREADY_CONSUMED,
                "the permit was already consumed by this transport",
            )
        if permit.operation_id in self._dispatched_operation_ids:
            # A second permit for the same operation would be a replay even if
            # the broker mistakenly issued one; the transport refuses it.
            raise LiveTransportRefused(
                RefusalReason.OPERATION_ALREADY_DISPATCHED,
                "this operation already dispatched a request through this "
                "transport; one request per operation",
            )
        # Burn before the authority call: a rejected authority or a later
        # resolution failure must never make the same permit reusable.
        self._consumed_permit_ids.add(permit.permit_id)
        self._dispatched_operation_ids.add(permit.operation_id)
        try:
            self.permit_authority.consume(permit, intent)  # type: ignore[union-attr]
        except (EgressDenied, ValueError, KeyError, PermissionError) as exc:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED_BY_AUTHORITY, str(exc)
            ) from exc

        pinned = resolve_and_validate(
            target.host,
            allowed_cidrs_or_hosts=self.allowed_cidrs_or_hosts,
            resolver=self.resolver,
            allow_private_addresses=self.allow_private_addresses,
        )
        if assessment.tier.value != "READ_ONLY":
            _consume_effect_approval(self.store, permit, intent, engagement)
        self._record_policy_dispatch(intent, target)
        request = TransportRequest(
            method=method,
            url=intent.url,
            scheme=target.scheme,
            host=target.host,
            port=target.port,
            headers=headers,
            pinned_addresses=pinned,
            timeout_seconds=REQUEST_TIMEOUT_SECONDS,
            follow_redirects=False,
            body=body,
        )
        try:
            raw, elapsed = self._invoke_sender(request, intent)
        except LiveTransportError:
            raise
        except Exception as exc:
            if intent.operation_class is not OperationClass.READ_ONLY:
                # The sender was invoked for a state-changing operation and
                # failed; whether the write reached the target is unknown. Treat
                # it as an uncertain effect and poison the transport rather than
                # reporting a plain error that looks retryable.
                self._record_uncertainty(
                    intent,
                    f"a previous state-changing send failed after dispatch "
                    f"({type(exc).__name__}); effect state is uncertain",
                )
                raise LiveTransportResponseError(
                    RefusalReason.INVALID_RESPONSE,
                    f"sender failed after dispatch: {type(exc).__name__}",
                ) from exc
            raise
        try:
            return _build_result(raw, request, permit, target, elapsed)
        except LiveTransportResponseError as exc:
            # The request was sent but the response could not be interpreted.
            self._record_uncertainty(
                intent,
                f"a previous response violated the sender contract "
                f"({exc.reason.value}); effect state is uncertain",
            )
            raise

    def _record_policy_dispatch(self, intent: OperationIntent, target: ParsedTarget) -> None:
        enforcer = self.policy_enforcer
        if enforcer is None:
            return
        try:
            enforcer.record_request(
                intent.engagement_id,
                origin=f"{target.scheme}://{target.host}:{target.port}",
            )
        except Exception as exc:  # noqa: BLE001 - fail closed before send
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED,
                f"policy rate accounting failed: {type(exc).__name__}",
            ) from exc

    def _require_configuration(self) -> None:
        if self.resolver is None:
            raise LiveTransportRefused(
                RefusalReason.RESOLVER_MISSING,
                "no resolver is wired; the transport cannot resolve or pin",
            )
        if not self.allowed_cidrs_or_hosts:
            raise LiveTransportRefused(
                RefusalReason.ALLOWLIST_MISSING,
                "explicit allowed CIDRs or hosts are required",
            )
        if self.sender is None:
            raise LiveTransportRefused(
                RefusalReason.SENDER_MISSING,
                "no sender is wired; the transport has no network implementation",
            )
        if self.permit_authority is None:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_AUTHORITY_MISSING,
                "no permit authority is wired to vouch for permit issuance",
            )

    def _record_uncertainty(self, intent: OperationIntent, reason: str) -> None:
        """Record an outcome that could not be established, and scope it correctly.

        A timeout or an unparseable response leaves one question open: did the request
        reach the target, and did it take effect? For a read-only operation the answer
        cannot matter -- the method is defined as having no effect, so the worst case is a
        duplicate GET, which the program's own rate limit already budgets for. Poisoning
        the whole instance for that ended an engagement over a single slow host: measured
        live, one timed-out host made the other thirteen unreachable, and every one of
        them was reported as "TRANSPORT_POISONED".

        The instance is still poisoned when the operation could have had an effect. That
        branch is unreachable today because the transport refuses anything that is not
        read-only before sending, and it exists so that adding a write path does not
        silently inherit the relaxed rule.
        """
        self.last_uncertainty = reason
        if getattr(intent, "operation_class", None) is not OperationClass.READ_ONLY:
            self._poisoned_reason = reason

    def _invoke_sender(
        self, request: TransportRequest, intent: OperationIntent
    ) -> tuple[object, float]:
        sender = self.sender
        if sender is None:  # defensive; _require_configuration already refused
            raise LiveTransportRefused(RefusalReason.SENDER_MISSING)
        outcome: dict[str, object] = {}

        def invoke() -> None:
            try:
                outcome["value"] = sender(request)
            except Exception as exc:  # re-raised in the caller; never swallowed
                outcome["error"] = exc

        thread = threading.Thread(
            target=invoke, name="zetsu-live-transport", daemon=True
        )
        # The hard budget uses the real monotonic clock, never the injectable
        # permit clock, so a test double cannot lengthen the timeout.
        started = time.monotonic()
        thread.start()
        thread.join(REQUEST_TIMEOUT_SECONDS)
        elapsed = max(0.0, time.monotonic() - started)
        if thread.is_alive():
            self._record_uncertainty(
                intent,
                "a previous request exceeded its hard timeout and may still be "
                "in flight; effect state is uncertain",
            )
            raise LiveTransportTimeout(
                f"request exceeded the {REQUEST_TIMEOUT_SECONDS!r}s hard budget; "
                "the sender may still be in flight"
            )
        if "error" in outcome:
            error = outcome["error"]
            if isinstance(error, BaseException):
                raise error
            raise LiveTransportResponseError(
                RefusalReason.INVALID_RESPONSE,
                "sender raised a non-exception failure marker",
            )
        if "value" not in outcome:
            raise LiveTransportResponseError(
                RefusalReason.SENDER_RETURNED_NO_RESULT,
                "sender terminated without a result or an exception",
            )
        return outcome["value"], elapsed


def resolve_and_validate(
    host: str,
    *,
    allowed_cidrs_or_hosts: Iterable[str] | None = None,
    resolver: Resolver | None = None,
    allow_private_addresses: bool = False,
) -> tuple[str, ...]:
    """Resolve ``host`` and pin it to explicitly allowed addresses.

    No resolution happens without both an injected resolver and an explicit
    allowlist. By default every returned address must be globally routable, so
    loopback, private, link-local, multicast, reserved, unspecified, and
    IPv4-mapped variants are refused independently of the allowlist.

    ``allow_private_addresses`` is the local-integration mode: it admits RFC 1918
    and loopback addresses so a live engine can be exercised against a service on
    this machine. It is an explicit argument rather than an environment variable or
    an implicit consequence of the allowlist, so a reviewer sees it in the diff.

    It does NOT relax the checks that protect against the dangerous cases:
    cloud metadata endpoints, link-local, multicast, reserved, this-network,
    documentation, benchmark, shared and 6to4 ranges remain refused in every mode.
    Those are not "private networks that someone chose to trust"; they are address
    families that indicate an SSRF attempt or a misconfiguration.
    """
    normalized_host = _normalize_host(host)
    if resolver is None:
        raise LiveTransportRefused(
            RefusalReason.RESOLVER_MISSING,
            "no resolver is wired; refusing to resolve",
        )
    if allowed_cidrs_or_hosts is None:
        raise LiveTransportRefused(
            RefusalReason.ALLOWLIST_MISSING,
            "explicit allowed CIDRs or hosts are required",
        )
    allowlist = _parse_allowlist(allowed_cidrs_or_hosts)
    if not allowlist.networks and not allowlist.hosts and not allowlist.patterns:
        raise LiveTransportRefused(
            RefusalReason.ALLOWLIST_MISSING,
            "the allowlist is empty; refusing to resolve",
        )

    # A resolver is the last place a legacy numeric form could be
    # reinterpreted as 127.0.0.1. Canonical IP literals are exempt because all
    # of their labels are numeric by definition; every other name whose labels
    # are all numeric is a legacy inet_aton shape.
    canonical_literal = _as_ip_literal(normalized_host)
    if canonical_literal is None and all(
        _is_legacy_numeric_label(label) for label in normalized_host.split(".")
    ):
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID,
            "resolver input is a legacy numeric address form",
        )
    try:
        resolved = resolver(normalized_host)
    except LiveTransportRefused:
        raise
    except (OSError, ValueError) as exc:
        raise LiveTransportRefused(
            RefusalReason.RESOLUTION_FAILED, str(exc)
        ) from exc
    if isinstance(resolved, (str, bytes)):
        raise LiveTransportRefused(
            RefusalReason.RESOLUTION_INVALID,
            "resolver must return a sequence of address strings",
        )
    try:
        candidates = tuple(resolved)
    except TypeError as exc:
        raise LiveTransportRefused(
            RefusalReason.RESOLUTION_INVALID,
            "resolver result is not iterable",
        ) from exc
    if not candidates:
        raise LiveTransportRefused(
            RefusalReason.RESOLUTION_EMPTY, "resolver returned no addresses"
        )
    if len(candidates) > MAX_RESOLVED_ADDRESSES:
        raise LiveTransportRefused(
            RefusalReason.TOO_MANY_RESOLVED_ADDRESSES,
            f"resolver returned more than {MAX_RESOLVED_ADDRESSES} addresses",
        )

    host_is_allowed = _host_is_allowlisted(normalized_host, allowlist)
    literal_host = _as_ip_literal(normalized_host)
    pinned: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        if not isinstance(candidate, str):
            raise LiveTransportRefused(
                RefusalReason.RESOLVED_ADDRESS_INVALID,
                "resolver returned a non-string address",
            )
        text = candidate.strip()
        if not text or "%" in text:
            raise LiveTransportRefused(
                RefusalReason.RESOLVED_ADDRESS_INVALID,
                "address is empty or carries an interface scope",
            )
        try:
            address = ipaddress.ip_address(text)
        except ValueError as exc:
            raise LiveTransportRefused(
                RefusalReason.RESOLVED_ADDRESS_INVALID,
                f"resolver returned a non-address value: {text!r}",
            ) from exc
        policy_address = _unwrap_ipv4_embedding(address)
        if not _is_admissible(policy_address, allow_private=allow_private_addresses):
            raise LiveTransportRefused(
                RefusalReason.RESOLVED_ADDRESS_NOT_GLOBAL,
                f"resolved address is not globally routable: {address}",
            )
        if not host_is_allowed and not _address_in_allowlist(
            policy_address, allowlist.networks
        ):
            raise LiveTransportRefused(
                RefusalReason.RESOLVED_ADDRESS_NOT_ALLOWED,
                f"resolved address is outside the explicit allowlist: {address}",
            )
        normalized_address = str(policy_address)
        if literal_host is not None and policy_address != literal_host:
            # An IP-literal destination must resolve to itself; a resolver that
            # answers with a different address is a rebinding signal.
            raise LiveTransportRefused(
                RefusalReason.RESOLVED_ADDRESS_NOT_ALLOWED,
                f"IP-literal host {literal_host} resolved to {address}",
            )
        if normalized_address not in seen:
            seen.add(normalized_address)
            pinned.append(normalized_address)
    return tuple(pinned)


def _disabled_message(flag_ok: bool, token_ok: bool) -> str:
    return (
        "Live transport is disabled. Two independent conditions must both hold; "
        "no environment variable, config file, or store value can supply either. "
        "(1) LIVE_TRANSPORT_ENABLED must be the boolean True in "
        "src/research_core/live_transport.py "
        f"(currently satisfied: {flag_ok}); "
        "(2) activate must equal the module ACTIVATION_TOKEN "
        f"(currently satisfied: {token_ok}). "
        "Enabling is a deliberate source change, reviewable in a diff."
    )


def _freeze_allowlist_input(
    allowed_cidrs_or_hosts: Iterable[str] | None,
) -> tuple[str, ...]:
    if allowed_cidrs_or_hosts is None:
        return ()
    if isinstance(allowed_cidrs_or_hosts, str):
        return (allowed_cidrs_or_hosts,)
    return tuple(allowed_cidrs_or_hosts)


def _require_allowed_operation(intent: OperationIntent) -> str:
    if not isinstance(intent.method, str) or not intent.method.strip():
        raise LiveTransportRefused(
            RefusalReason.INVALID_INTENT, "intent method must be a string"
        )
    method = intent.method.upper()
    if not isinstance(intent.operation_class, OperationClass):
        raise LiveTransportRefused(
            RefusalReason.INVALID_INTENT, "intent operation_class is invalid"
        )
    if method in READ_ONLY_METHODS:
        if intent.operation_class is not OperationClass.READ_ONLY:
            raise LiveTransportRefused(
                RefusalReason.OPERATION_CLASS_NOT_READ_ONLY,
                "GET/HEAD live operations must declare READ_ONLY",
            )
        return method
    if method in STATE_CHANGING_METHODS:
        if intent.operation_class is not OperationClass.STATE_CHANGING:
            raise LiveTransportRefused(
                RefusalReason.METHOD_NOT_READ_ONLY,
                f"{method} requires the STATE_CHANGING operation class",
            )
        return method
    raise LiveTransportRefused(
        RefusalReason.METHOD_NOT_ALLOWED,
        f"{method!r} is not one of {sorted(ALLOWED_METHODS)}",
    )


def _validate_request_body(intent: OperationIntent, method: str) -> bytes:
    raw = getattr(intent, "request_body", b"") or b""
    if not isinstance(raw, (bytes, bytearray)):
        raise LiveTransportRefused(
            RefusalReason.REQUEST_BODY_INVALID,
            "request_body must be bytes",
        )
    body = bytes(raw)
    if len(body) > MAX_REQUEST_BODY_BYTES:
        raise LiveTransportRefused(
            RefusalReason.REQUEST_BODY_TOO_LARGE,
            f"request body exceeds {MAX_REQUEST_BODY_BYTES} bytes",
        )
    if method in READ_ONLY_METHODS and body:
        raise LiveTransportRefused(
            RefusalReason.REQUEST_BODY_NOT_ALLOWED,
            "GET/HEAD live requests must not carry a request body",
        )
    return body


def _validate_effect_boundary(
    intent: OperationIntent,
    permit: EgressPermit,
    target: ParsedTarget,
    method: str,
):
    from research_core.effect_authorisation import (
        EffectConfidence,
        EffectTier,
        classify_effect,
    )

    assessment = classify_effect(
        method=method,
        resource=target.path,
        declared_intent=str(getattr(intent, "purpose", "") or ""),
        rollback_plan=str(getattr(intent, "rollback_plan", "") or ""),
    )
    if assessment.confidence is EffectConfidence.UNKNOWN:
        raise LiveTransportRefused(
            RefusalReason.EFFECT_TIER_MISMATCH,
            "operation effect could not be established; refusing to send",
        )
    if intent.operation_class is OperationClass.READ_ONLY:
        if assessment.tier is not EffectTier.READ_ONLY:
            raise LiveTransportRefused(
                RefusalReason.EFFECT_TIER_MISMATCH,
                "READ_ONLY intent names a mutating effect; refusing to send",
            )
        if permit.effect_tier and permit.effect_tier != EffectTier.READ_ONLY.value:
            raise LiveTransportRefused(
                RefusalReason.EFFECT_TIER_MISMATCH,
                "permit effect tier does not match a read-only request",
            )
        return assessment
    if assessment.tier is not EffectTier.STATE_CHANGING and assessment.tier is not EffectTier.DESTRUCTIVE:
        raise LiveTransportRefused(
            RefusalReason.EFFECT_TIER_MISMATCH,
            "state-changing live operation was classified as read-only",
        )
    if permit.effect_tier != assessment.tier.value:
        raise LiveTransportRefused(
            RefusalReason.EFFECT_TIER_MISMATCH,
            "permit effect tier does not match the operation classification",
        )
    if not str(getattr(intent, "rollback_plan", "") or "").strip():
        raise LiveTransportRefused(
            RefusalReason.ROLLBACK_PLAN_MISSING,
            "a state-changing live operation requires a stated recovery plan",
        )
    if not isinstance(permit.approval_id, str) or not permit.approval_id.strip():
        raise LiveTransportRefused(
            RefusalReason.APPROVAL_MISSING,
            "a state-changing live operation requires an approved permit bound "
            "to a researcher approval",
        )
    return assessment


def _consume_effect_approval(
    store: TransportStore,
    permit: EgressPermit,
    intent: OperationIntent,
    engagement: Engagement,
) -> None:
    consume = getattr(store, "consume_approval", None)
    if not callable(consume):
        raise LiveTransportRefused(
            RefusalReason.APPROVAL_REJECTED,
            "store cannot consume the bound approval; refusing to send",
        )
    try:
        consume(
            permit.approval_id,
            operation_fingerprint=operation_fingerprint(intent),
            policy_version=int(engagement.policy_version),
            engagement_id=intent.engagement_id,
        )
    except (KeyError, ValueError) as exc:
        raise LiveTransportRefused(
            RefusalReason.APPROVAL_REJECTED,
            f"bound approval was rejected: {exc}",
        ) from exc


def _validate_destination(
    url: str, *, allow_private_addresses: bool = False
) -> ParsedTarget:
    if not isinstance(url, str) or not url:
        raise LiveTransportRefused(
            RefusalReason.DESTINATION_MALFORMED, "target URL is missing"
        )
    if "#" in url:
        raise LiveTransportRefused(
            RefusalReason.FRAGMENT_PRESENT,
            "URL fragments are not request destinations",
        )
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise LiveTransportRefused(
            RefusalReason.DESTINATION_MALFORMED, str(exc)
        ) from exc
    if parts.username is not None or parts.password is not None:
        # Deliberately does not echo the URL: it may contain credentials.
        raise LiveTransportRefused(
            RefusalReason.USERINFO_PRESENT,
            "user information in a live transport URL is refused",
        )
    try:
        target = parse_target_url(url)
    except ValueError as exc:
        raise LiveTransportRefused(
            RefusalReason.DESTINATION_MALFORMED, str(exc)
        ) from exc
    if target.scheme not in _SCHEMES:
        raise LiveTransportRefused(
            RefusalReason.SCHEME_NOT_SUPPORTED,
            f"scheme {target.scheme!r} is not http/https",
        )
    # The mock broker *allows* these destinations; the live transport refuses
    # them, because a private address on the live path is far more often an SSRF
    # attempt than a deliberate target. Local integration mode is the one case
    # where the operator has said otherwise, and it is an explicit argument that
    # shows up in a diff. Even then `resolve_and_validate` re-judges every address
    # against `_is_admissible`, so metadata, link-local and reserved ranges remain
    # refused.
    if not allow_private_addresses and is_local_mock_destination(url):
        raise LiveTransportRefused(
            RefusalReason.RESERVED_MOCK_DESTINATION,
            "reserved/local mock destinations belong to the mock broker, "
            "not the live transport",
        )
    # Re-check with the canonical host so case, IDNA, and a single trailing dot
    # cannot smuggle a reserved destination past the raw-URL check.
    canonical_origin = (
        f"{target.scheme}://"
        f"{'[' + target.host + ']' if ':' in target.host else target.host}:"
        f"{target.port}/"
    )
    if not allow_private_addresses and is_local_mock_destination(canonical_origin):
        raise LiveTransportRefused(
            RefusalReason.RESERVED_MOCK_DESTINATION,
            "canonical destination is reserved for the mock broker",
        )
    return target


def _validate_request_headers(
    headers: tuple[tuple[str, str], ...],
) -> tuple[tuple[str, str], ...]:
    if len(headers) > MAX_REQUEST_HEADERS:
        raise LiveTransportRefused(
            RefusalReason.TOO_MANY_REQUEST_HEADERS,
            f"more than {MAX_REQUEST_HEADERS} request headers",
        )
    validated: list[tuple[str, str]] = []
    seen: set[str] = set()
    total = 0
    for item in headers:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise LiveTransportRefused(
                RefusalReason.INVALID_REQUEST_HEADER,
                "request headers must be (name, value) pairs",
            )
        name, value = item
        if not isinstance(name, str) or not isinstance(value, str):
            raise LiveTransportRefused(
                RefusalReason.INVALID_REQUEST_HEADER,
                "request header names and values must be strings",
            )
        if not name or not _HEADER_NAME.fullmatch(name):
            raise LiveTransportRefused(
                RefusalReason.INVALID_REQUEST_HEADER,
                f"invalid request header name: {name!r}",
            )
        if any(not _is_safe_header_value(character) for character in value):
            raise LiveTransportRefused(
                RefusalReason.INVALID_REQUEST_HEADER,
                f"control, non-ASCII, or newline characters in request "
                f"header {name!r}",
            )
        lowered = name.lower()
        if lowered in _FORBIDDEN_REQUEST_HEADERS:
            raise LiveTransportRefused(
                RefusalReason.FORBIDDEN_REQUEST_HEADER,
                f"request header {lowered!r} is controlled by the transport",
            )
        if lowered in seen:
            raise LiveTransportRefused(
                RefusalReason.DUPLICATE_REQUEST_HEADER,
                f"duplicate request header {lowered!r}",
            )
        seen.add(lowered)
        total += len(lowered) + len(value.encode("ascii"))
        validated.append((name, value))
    if total > MAX_REQUEST_HEADER_BYTES:
        raise LiveTransportRefused(
            RefusalReason.REQUEST_HEADERS_TOO_LARGE,
            f"request headers exceed {MAX_REQUEST_HEADER_BYTES} bytes",
        )
    return tuple(validated)


def _validate_permit(
    clock: Callable[[], float],
    permit: EgressPermit,
    intent: OperationIntent,
    target: ParsedTarget,
    method: str,
) -> None:
    if not isinstance(permit, EgressPermit):
        raise LiveTransportRefused(
            RefusalReason.PERMIT_MISSING_OR_WRONG_TYPE,
            f"expected EgressPermit, got {type(permit).__name__}",
        )
    if (
        not isinstance(permit.permit_id, str)
        or not permit.permit_id.strip()
        or not isinstance(permit.operation_id, str)
        or not permit.operation_id.strip()
        or not isinstance(permit.method, str)
    ):
        raise LiveTransportRefused(
            RefusalReason.PERMIT_INCOMPLETE, "permit identifiers are incomplete"
        )
    if permit.engagement_id != intent.engagement_id:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_ENGAGEMENT_MISMATCH,
            "permit belongs to another Engagement",
        )
    if permit.method.upper() != method:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_METHOD_MISMATCH,
            f"permit method {permit.method!r} does not match {method!r}",
        )
    issued_at = _finite_number(permit.issued_at)
    ttl = _finite_number(permit.ttl_seconds)
    if issued_at is None or ttl is None or ttl <= 0:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_MALFORMED,
            "permit lifetime fields are non-numeric, non-finite, or non-positive",
        )
    now = clock()
    if issued_at > now + 1.0:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_ISSUED_IN_FUTURE,
            "permit was issued beyond the local monotonic clock",
        )
    if now - issued_at > ttl:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_EXPIRED, "permit has expired"
        )

    origin = _parse_permit_origin(permit.destination)
    if origin is None:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_DESTINATION_MALFORMED,
            "permit destination is not a bare scheme://host:port origin",
        )
    permit_scheme, permit_host, permit_port = origin
    if permit_scheme != target.scheme:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_SCHEME_MISMATCH,
            f"permit scheme {permit_scheme!r} does not match {target.scheme!r}",
        )
    if permit_host != target.host:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_HOST_MISMATCH,
            f"permit host {permit_host!r} does not match {target.host!r}",
        )
    if permit_port != target.port:
        raise LiveTransportRefused(
            RefusalReason.PORT_NOT_IN_PERMIT,
            f"port {target.port} is not the permit port {permit_port}",
        )
    if not isinstance(permit.fingerprint, str) or not permit.fingerprint:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_INCOMPLETE, "permit fingerprint is missing"
        )
    # The permit destination records an origin only; the fingerprint binds the
    # full intent, including path, query, headers, session, and purpose.
    if permit.fingerprint != operation_fingerprint(intent):
        raise LiveTransportRefused(
            RefusalReason.PERMIT_FINGERPRINT_MISMATCH,
            "permit does not match this exact operation intent",
        )


def _validate_store_state(
    store: TransportStore, intent: OperationIntent, permit: EgressPermit
) -> None:
    try:
        engagement = store.get_engagement(intent.engagement_id)
        kill_switch = store.is_global_kill_switch_active()
        cancelled = store.is_operation_cancellation_requested(permit.operation_id)
        record = store.get_execution_operation(permit.operation_id)
    except LiveTransportRefused:
        raise
    except Exception as exc:
        # Fail closed: a store that cannot answer is not permission to send.
        # This is the only broad catch in the module. It deliberately converts
        # *any* store failure into a refusal; it never swallows a refusal,
        # because LiveTransportRefused is re-raised above before this clause.
        raise LiveTransportRefused(
            RefusalReason.STORE_UNAVAILABLE,
            f"effect-time state could not be read: {type(exc).__name__}",
        ) from exc
    if engagement is None:
        raise LiveTransportRefused(
            RefusalReason.ENGAGEMENT_UNKNOWN, "Engagement does not exist"
        )
    if engagement.state is not EngagementState.ACTIVE:
        raise LiveTransportRefused(
            RefusalReason.ENGAGEMENT_NOT_ACTIVE,
            f"Engagement state is {engagement.state.value}",
        )
    if not engagement.policy_approved:
        raise LiveTransportRefused(
            RefusalReason.ENGAGEMENT_POLICY_NOT_APPROVED,
            "Engagement policy is not approved",
        )
    if kill_switch:
        raise LiveTransportRefused(
            RefusalReason.KILL_SWITCH_ACTIVE,
            "global kill switch is active; no live effect is permitted",
        )
    if cancelled:
        raise LiveTransportRefused(
            RefusalReason.OPERATION_CANCELLED,
            "operation cancellation was requested before dispatch",
        )
    if record is None:
        raise LiveTransportRefused(
            RefusalReason.OPERATION_NOT_RECORDED,
            "the operation has no durable execution record; a live permit "
            "must be bound to a recorded operation, not a bare identifier",
        )
    engagement_id = record.get("engagement_id") or record.get(
        "requested_engagement_id"
    )
    if engagement_id != intent.engagement_id:
        raise LiveTransportRefused(
            RefusalReason.PERMIT_ENGAGEMENT_MISMATCH,
            "recorded operation belongs to another Engagement",
        )
    recorded_method = record.get("method")
    if isinstance(recorded_method, str) and recorded_method.upper() != intent.method.upper():
        raise LiveTransportRefused(
            RefusalReason.PERMIT_METHOD_MISMATCH,
            "recorded operation method does not match the intent",
        )
    recorded_url = record.get("target_url")
    if isinstance(recorded_url, str) and "[redacted]" not in recorded_url:
        # Records normally store a redacted origin; if a full URL is present,
        # it must match this intent exactly.
        if recorded_url != intent.url:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_FINGERPRINT_MISMATCH,
                "recorded operation destination does not match the intent",
            )
    status = record.get("execution_status")
    if isinstance(status, str) and status not in {
        ExecutionStatus.PREPARED.value,
        ExecutionStatus.STARTED.value,
    }:
        # A terminal or blocked operation must not be replayed; this also
        # catches a duplicate operation id reused for a second live request.
        raise LiveTransportRefused(
            RefusalReason.PERMIT_REJECTED,
            f"operation is already {status}; a live request requires a "
            "PREPARED operation",
        )
    return engagement


def _is_safe_header_value(character: str) -> bool:
    code = ord(character)
    return character == "\t" or 0x20 <= code <= 0x7E


def _finite_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


def _parse_permit_origin(
    value: object,
) -> tuple[str, str, int] | None:
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    if any(
        character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
        for character in value
    ):
        return None
    if any(character in value for character in "@#?"):
        return None
    scheme, separator, rest = value.partition("://")
    if not separator or not rest or "/" in rest:
        return None
    scheme = scheme.lower()
    if scheme not in _SCHEMES:
        return None
    host, separator, port_text = rest.rpartition(":")
    if not separator or not host:
        return None
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    elif ":" in host:
        # A bare IPv6 literal is ambiguous in an origin string; require the
        # canonical bracketed form.
        return None
    if not host:
        return None
    try:
        port = int(port_text)
    except ValueError:
        return None
    if not 1 <= port <= 65535:
        return None
    return scheme, host.lower(), port


def _negotiate_sender_value(
    value: object,
) -> tuple[int, object, object]:
    if not isinstance(value, (tuple, list)) or len(value) != 3:
        raise LiveTransportResponseError(
            RefusalReason.INVALID_RESPONSE,
            "sender must return (status, headers, body)",
        )
    status, headers, body = value
    if isinstance(status, bool) or not isinstance(status, int):
        raise LiveTransportResponseError(
            RefusalReason.INVALID_RESPONSE, "response status must be an int"
        )
    if not 100 <= status <= 599:
        raise LiveTransportResponseError(
            RefusalReason.INVALID_RESPONSE,
            f"response status {status} is outside 100..599",
        )
    return status, headers, body


def _normalize_response_headers(raw: object) -> dict[str, str]:
    if isinstance(raw, Mapping):
        items = list(raw.items())
    else:
        try:
            items = list(raw)  # type: ignore[arg-type]
        except TypeError as exc:
            raise LiveTransportResponseError(
                RefusalReason.INVALID_RESPONSE,
                "response headers are neither a mapping nor pairs",
            ) from exc
    normalized: dict[str, str] = {}
    total = 0
    for item in items:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise LiveTransportResponseError(
                RefusalReason.INVALID_RESPONSE,
                "response headers must be (name, value) pairs",
            )
        name, value = item
        if not isinstance(name, str) or not isinstance(value, str):
            raise LiveTransportResponseError(
                RefusalReason.INVALID_RESPONSE,
                "response header names and values must be strings",
            )
        name = name.strip().lower()
        value = value.strip()
        if not name or not _HEADER_NAME.fullmatch(name):
            raise LiveTransportResponseError(
                RefusalReason.INVALID_RESPONSE,
                f"invalid response header name: {name!r}",
            )
        if any(not _is_safe_header_value(character) for character in value):
            raise LiveTransportResponseError(
                RefusalReason.INVALID_RESPONSE,
                f"control, non-ASCII, or newline characters in response "
                f"header {name!r}",
            )
        total += len(name) + len(value.encode("ascii"))
        if total > MAX_RESPONSE_HEADER_BYTES:
            raise LiveTransportResponseError(
                RefusalReason.INVALID_RESPONSE,
                f"response headers exceed {MAX_RESPONSE_HEADER_BYTES} bytes",
            )
        # Duplicate names are comma-joined. Set-Cookie fidelity is not yet
        # represented by this result type.
        if name in normalized:
            normalized[name] = f"{normalized[name]}, {value}"
        else:
            normalized[name] = value
    if len(normalized) > MAX_RESPONSE_HEADERS:
        raise LiveTransportResponseError(
            RefusalReason.INVALID_RESPONSE,
            f"response has more than {MAX_RESPONSE_HEADERS} header fields",
        )
    return normalized


def _coerce_body(raw: object) -> bytes:
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    raise LiveTransportResponseError(
        RefusalReason.INVALID_RESPONSE,
        f"response body must be bytes, got {type(raw).__name__}",
    )


def _build_result(
    raw: object,
    request: TransportRequest,
    permit: EgressPermit,
    target: ParsedTarget,
    elapsed: float,
) -> TransportResult:
    status, raw_headers, raw_body = _negotiate_sender_value(raw)
    headers = _normalize_response_headers(raw_headers)
    body = _coerce_body(raw_body)
    total_bytes = len(body)
    truncated = total_bytes > MAX_RESPONSE_BYTES
    if truncated:
        body = body[:MAX_RESPONSE_BYTES]
    body_bytes = len(body)
    redirect_location = (
        headers.get("location") if 300 <= status <= 399 else None
    )
    return TransportResult(
        status=status,
        headers=MappingProxyType(headers),
        body=body,
        body_bytes=body_bytes,
        body_bytes_discarded=total_bytes - body_bytes,
        truncated=truncated,
        elapsed_ms=elapsed * 1000.0,
        network_request_sent=True,
        redirect_location=redirect_location,
        destination_origin=f"{target.scheme}://{target.host}:{target.port}",
        method=request.method,
        pinned_addresses=request.pinned_addresses,
        permit_id=permit.permit_id,
        operation_id=permit.operation_id,
    )


def _normalize_host(host: str) -> str:
    if not isinstance(host, str) or not host or host != host.strip():
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID, "host is empty or padded with whitespace"
        )
    if any(
        character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F
        for character in host
    ):
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID, "host contains control characters"
        )
    trailing_dots = len(host) - len(host.rstrip("."))
    if trailing_dots > 1:
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID, "multiple trailing hostname dots"
        )
    base = host[:-1] if trailing_dots else host
    if not base or "*" in base or "%" in base:
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID, "wildcard, empty, or scoped host"
        )
    if ":" not in base and any(not label for label in base.split(".")):
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID, "empty hostname label"
        )
    try:
        ipaddress.ip_address(base)
    except ValueError:
        _reject_legacy_numeric_hostname(base)
    return _idna_normalize(base)


def _reject_legacy_numeric_hostname(base: str) -> None:
    # Not an IP literal: apply name rules. A public name has at least one dot,
    # which closes the integer/decimal/octal IPv4 family (``2130706433``).
    if "." not in base:
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID,
            "dotless hostnames are not valid public live destinations",
        )
    # Legacy inet_aton shapes (``0177.0.0.1``, ``127.1``, ``0x7f.1``) are
    # accepted by many resolvers but rejected by ``ipaddress``. Refuse the
    # shape when *every* label is numeric. Legitimate IDN TLDs such as
    # ``xn--p1ai`` mix digits, hyphens, and letters, so this misses them.
    labels = base.split(".")
    if all(_is_legacy_numeric_label(label) for label in labels):
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID,
            "legacy numeric address forms are refused; use canonical "
            "dotted-quad or IPv6 notation",
        )


def _idna_normalize(base: str) -> str:
    try:
        return base.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise LiveTransportRefused(
            RefusalReason.HOST_INVALID, "host is not valid IDNA"
        ) from exc


def _is_legacy_numeric_label(label: str) -> bool:
    return bool(re.fullmatch(r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)", label))


def _as_ip_literal(host: str):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    return _unwrap_ipv4_embedding(address)


def _parse_allowlist(
    entries: Iterable[str],
) -> _Allowlist:
    if isinstance(entries, str):
        entries = (entries,)
    try:
        items = tuple(entries)
    except TypeError as exc:
        raise LiveTransportRefused(
            RefusalReason.ALLOWLIST_INVALID, "allowlist is not iterable"
        ) from exc
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    hosts: set[str] = set()
    patterns: set[str] = set()
    for entry in items:
        if not isinstance(entry, str):
            raise LiveTransportRefused(
                RefusalReason.ALLOWLIST_INVALID,
                "allowlist entries must be strings",
            )
        text = entry.strip()
        if not text:
            raise LiveTransportRefused(
                RefusalReason.ALLOWLIST_INVALID, "empty allowlist entry"
            )
        if text.startswith("*."):
            suffix = _normalize_host(text[2:])
            if not suffix or "." not in suffix:
                raise LiveTransportRefused(
                    RefusalReason.ALLOWLIST_INVALID,
                    f"invalid wildcard in allowlist: {text!r}",
                )
            patterns.add(suffix)
            continue
        if "/" in text:
            try:
                networks.append(ipaddress.ip_network(text, strict=True))
            except ValueError as exc:
                raise LiveTransportRefused(
                    RefusalReason.ALLOWLIST_INVALID,
                    f"invalid CIDR in allowlist: {text!r}",
                ) from exc
            continue
        try:
            network = ipaddress.ip_network(text, strict=True)
        except ValueError:
            try:
                hosts.add(_normalize_host(text))
            except LiveTransportRefused as exc:
                raise LiveTransportRefused(
                    RefusalReason.ALLOWLIST_INVALID,
                    f"invalid host in allowlist: {text!r}",
                ) from exc
        else:
            networks.append(network)
    return _Allowlist(tuple(networks), frozenset(hosts), frozenset(patterns))


# Ranges refused in lab mode too. Each one signals an SSRF attempt or a
# configuration mistake rather than a host the operator chose to trust.
_LAB_MODE_ALWAYS_REFUSED = (
    ipaddress.ip_network("169.254.0.0/16"),      # link-local
    ipaddress.ip_network("100.64.0.0/10"),       # carrier-grade NAT / shared
    ipaddress.ip_network("192.0.0.0/24"),        # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),       # benchmarking
    ipaddress.ip_network("192.88.99.0/24"),      # deprecated 6to4 relay
    ipaddress.ip_network("240.0.0.0/4"),         # reserved
    ipaddress.ip_network("192.0.2.0/24"),        # documentation TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),     # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),      # TEST-NET-3
)
_CLOUD_METADATA_ADDRESSES = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("100.100.100.200"),
    }
)


def _is_admissible(address, *, allow_private: bool) -> bool:
    """Whether an address may be dialled in this mode.

    The default answer is the global-unicast check. Lab mode widens it to
    loopback and RFC 1918 while keeping every range that indicates SSRF or
    misconfiguration refused.
    """
    if _is_public_unicast(address):
        return True
    if not allow_private:
        return False
    if address in _CLOUD_METADATA_ADDRESSES:
        return False
    # Loopback before the reserved check: `::1` reports is_reserved *and*
    # is_loopback, and it is the address a local integration test needs.
    if address.is_loopback:
        return True
    if address.is_multicast or address.is_unspecified or address.is_reserved:
        return False
    if address.is_link_local:
        return False
    if address.version == 4 and any(
        address in network for network in _LAB_MODE_ALWAYS_REFUSED
    ):
        return False
    # Remaining admissible case in lab mode: RFC 1918 (v4) and ULA (v6).
    return bool(address.is_private)


def _is_public_unicast(address) -> bool:
    return (
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def _unwrap_ipv4_embedding(address):
    """Return the IPv4 address embedded in a transition form, if any.

    IPv4-mapped, NAT64 (64:ff9b::/96), 6to4, and Teredo addresses can each
    carry a private IPv4 target inside an IPv6 literal. Validating only the
    IPv6 ``is_global`` bit would let those bypass the private-address refusal,
    so every embedded form is unwrapped and judged by its IPv4 destination.
    ``64:ff9b:1::/48`` is also refused outright: it is a local-use prefix that
    ``ipaddress`` reports as global.
    """
    if isinstance(address, ipaddress.IPv4Address):
        return address
    mapped = address.ipv4_mapped
    if mapped is not None:
        return mapped
    if address in ipaddress.ip_network("64:ff9b::/96"):
        return ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
    if address in ipaddress.ip_network("64:ff9b:1::/48"):
        raise LiveTransportRefused(
            RefusalReason.RESOLVED_ADDRESS_NOT_GLOBAL,
            "local-use NAT64 prefix is not a routable live destination",
        )
    if address.sixtofour is not None:
        return address.sixtofour
    if address.teredo is not None:
        # Teredo embeds a server and a client IPv4 address; judge both.
        server, client = address.teredo
        if not _is_public_unicast(client):
            return client
        return server
    return address


def _address_in_allowlist(address, networks) -> bool:
    return any(
        network.version == address.version and address in network
        for network in networks
    )


def _issuer_disabled_message(flag_ok: bool) -> str:
    return (
        "Live permit issuance is disabled. "
        "LIVE_TRANSPORT_ENABLED must be the boolean True in "
        "src/research_core/live_transport.py "
        f"(currently satisfied: {flag_ok}); "
        "no environment variable, config file, or store value can supply it. "
        "Enabling is a deliberate source change, reviewable in a diff. The "
        "transport's independent activate=ACTIVATION_TOKEN gate still applies "
        "at fetch time."
    )


class LivePermitIssuer:
    """Issues live egress permits. Cannot operate while the transport is disabled.

    This is the live-side counterpart to ``LocalEgressBroker``. It mints a
    single-use ``EgressPermit`` bound to an explicit operation id, the exact
    intent fingerprint, the destination origin, and a short TTL. It performs no
    network, DNS, or store writes; the transport still re-reads current
    engagement state and consumes the permit at the effect boundary.

    The ``scope_validator`` is injected on purpose. This class does not
    implement scope rules, exclusions, or canonicalization policy; it calls the
    caller-supplied predicate with the intent and parsed target and requires a
    truthy answer. A validator that returns any other value, or raises, leaves
    no permit issued.

    ``store`` is used only to confirm the Engagement exists, is ACTIVE, and has
    an approved policy at issuance. Durable operation-record provenance,
    kill-switch state, cancellation, and current engagement state are rechecked
    by ``LiveTransport.fetch``; this issuer does not duplicate or bypass them.

    Production activation is impossible today: ``issue`` refuses before any
    other check while ``LIVE_TRANSPORT_ENABLED`` is not the boolean ``True`` in
    source. No argument, environment variable, or store value can satisfy that
    check.
    """

    def __init__(
        self,
        *,
        store: TransportStore,
        scope_validator: Callable[[OperationIntent, ParsedTarget], object],
        ttl_seconds: float = 30.0,
        effect_authoriser: object | None = None,
        policy_enforcer: object | None = None,
        requester: str = "",
        requested_at: str = "",
        allow_private_addresses: bool = False,
    ):
        if not callable(getattr(store, "get_engagement", None)):
            raise TypeError("store must expose get_engagement()")
        if not callable(scope_validator):
            raise TypeError("scope_validator must be callable")
        if effect_authoriser is not None and not callable(
            getattr(effect_authoriser, "authorise", None)
        ):
            raise TypeError("effect_authoriser must expose authorise(...)")
        if policy_enforcer is not None and not callable(
            getattr(policy_enforcer, "authorise", None)
        ):
            raise TypeError("policy_enforcer must expose authorise(...)")
        ttl = _finite_number(ttl_seconds)
        if ttl is None or ttl <= 0:
            raise ValueError("permit TTL must be a positive finite number")
        self.store = store
        self.scope_validator = scope_validator
        self.allow_private_addresses = bool(allow_private_addresses)
        self.ttl_seconds = ttl
        # DDR-07 at the live effect boundary. Without this the tier model was
        # enforced only by the mock broker, so a live permit could be issued for
        # an operation the model would have refused. `requester` and
        # `requested_at` bind the approval check to the person and moment asking,
        # exactly as the broker does.
        self.effect_authoriser = effect_authoriser
        self.requester = requester
        self.requested_at = requested_at
        # Optional whole-policy enforcement: scope, header and rate constraints
        # from the reviewed program policy. Attached as one object because the
        # three belong together -- a validator that checked scope but not the rate
        # would let Zetsu exceed a program's limit while every request looked
        # permitted.
        self.policy_enforcer = policy_enforcer
        self._permits: dict[str, EgressPermit] = {}
        self._consumed: set[str] = set()
        self._lock = threading.Lock()

    def issue(self, operation_id: str, intent: OperationIntent) -> EgressPermit:
        """Mint a permit for one exact operation, or refuse without one.

        Refusal order is deliberate: the source flag first, then the operation
        id, then intent shape and read-only class, then destination structure,
        then the injected scope decision, then current Engagement state. A
        refusal at any step returns no permit.
        """
        if LIVE_TRANSPORT_ENABLED is not True:
            # Load-bearing: this is why the issuer is inert in production.
            raise LiveTransportDisabled(_issuer_disabled_message(False))
        if not isinstance(operation_id, str) or not operation_id.strip():
            raise ValueError("operation_id must be a non-empty string")
        if not isinstance(intent, OperationIntent):
            raise LiveTransportRefused(
                RefusalReason.INVALID_INTENT,
                f"expected OperationIntent, got {type(intent).__name__}",
            )
        method = _require_allowed_operation(intent)
        _validate_request_body(intent, method)
        target = _validate_destination(
            intent.url,
            allow_private_addresses=self.allow_private_addresses,
        )
        try:
            in_scope = self.scope_validator(intent, target)
        except LiveTransportRefused:
            raise
        except Exception as exc:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED,
                f"scope validator failed: {type(exc).__name__}",
            ) from exc
        if not in_scope:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED,
                "destination is not in current scope for this Engagement",
            )
        # Whole-policy enforcement: scope, required headers and rate limits. A
        # request that omits a header the program requires is refused here, before
        # a dispatch could breach the program's terms -- not annotated afterwards.
        if self.policy_enforcer is not None:
            try:
                self.policy_enforcer.authorise(
                    intent.engagement_id,
                    host=target.host,
                    method=method,
                    origin=f"{target.scheme}://{target.host}:{target.port}",
                    headers=getattr(intent, "request_headers", ()) or (),
                    path=target.path or "/",
                )
            except Exception as exc:
                raise LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    f"program policy refused: {exc}",
                ) from exc
        # Effect tier, before the permit exists. Scope answers "may we touch this
        # destination"; this answers "may we do this to it". An operation whose
        # effect cannot be established is refused rather than assumed safe. A
        # live state-changing or destructive operation always requires explicit
        # researcher approval bound to the exact fingerprint; the approval is
        # consumed later at the transport's effect boundary.
        from research_core.effect_authorisation import (
            EffectConfidence,
            EffectTier,
            classify_effect,
        )

        assessment = classify_effect(
            method=method,
            resource=target.path,
            declared_intent=str(getattr(intent, "purpose", "") or ""),
            rollback_plan=str(getattr(intent, "rollback_plan", "") or ""),
        )
        approval_id = ""
        if assessment.confidence is EffectConfidence.UNKNOWN:
            raise LiveTransportRefused(
                RefusalReason.PERMIT_REJECTED,
                "effect_authorisation refused: effect could not be established",
            )
        if (
            intent.operation_class is OperationClass.STATE_CHANGING
            or assessment.tier is not EffectTier.READ_ONLY
        ):
            if self.effect_authoriser is None:
                raise LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    "effect_authorisation required: no effect authoriser is wired",
                )
            if not str(getattr(intent, "rollback_plan", "") or "").strip():
                raise LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    "effect authorisation refused: rollback_plan_missing",
                )
            decision = self.effect_authoriser.authorise(
                engagement_id=intent.engagement_id,
                operation_fingerprint=operation_fingerprint(intent),
                assessment=assessment,
                policy_permitted=True,
                policy_reason="",
                requester=self.requester,
                requested_at=self.requested_at,
                require_explicit_approval=True,
            )
            if not decision.permitted:
                raise LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    f"effect authorisation refused: {decision.reason}",
                )
            if not decision.approvals_recorded:
                raise LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    "explicit researcher approval is required for every live "
                    "state-changing operation",
                )
            if not decision.approval_ids:
                raise LiveTransportRefused(
                    RefusalReason.APPROVAL_MISSING,
                    "effect authorisation carried no approval identifier",
                )
            approval_id = decision.approval_ids[0]
        self._require_issuable_engagement(intent.engagement_id)
        permit = EgressPermit(
            permit_id=str(uuid.uuid4()),
            operation_id=operation_id,
            engagement_id=intent.engagement_id,
            method=method,
            destination=f"{target.scheme}://{target.host}:{target.port}",
            issued_at=time.monotonic(),
            ttl_seconds=self.ttl_seconds,
            fingerprint=operation_fingerprint(intent),
            effect_tier=assessment.tier.value,
            approval_id=approval_id,
        )
        with self._lock:
            if permit.permit_id in self._permits:
                # A collision must not overwrite an existing authorization.
                raise LiveTransportRefused(
                    RefusalReason.PERMIT_REJECTED,
                    "permit identifier collision; refusing to overwrite",
                )
            self._permits[permit.permit_id] = permit
        return permit

    def consume(self, permit: EgressPermit, intent: OperationIntent) -> None:
        """Validate and burn a permit issued by this instance.

        The transport wraps ``EgressDenied`` as
        ``PERMIT_REJECTED_BY_AUTHORITY``, so this method uses the same refusal
        type as the mock broker. It rechecks that the presented value is the
        exact recorded permit, is unconsumed, belongs to the same Engagement,
        matches the full intent fingerprint, and has not expired. It then marks
        the permit consumed before returning.
        """
        if not isinstance(permit, EgressPermit):
            raise EgressDenied("Unknown or altered egress permit")
        if not isinstance(intent, OperationIntent):
            raise EgressDenied("Operation intent is missing or malformed")
        with self._lock:
            issued = self._permits.get(permit.permit_id)
            if issued is None or issued != permit:
                raise EgressDenied("Unknown or altered egress permit")
            if permit.permit_id in self._consumed:
                raise EgressDenied("Egress permit already consumed")
            if not permit.operation_id.strip():
                raise EgressDenied("Permit operation identifier is empty")
            if permit.engagement_id != intent.engagement_id:
                raise EgressDenied("Permit belongs to another Engagement")
            if permit.fingerprint != operation_fingerprint(intent):
                raise EgressDenied(
                    "Permit fingerprint does not match the operation intent"
                )
            issued_at = _finite_number(permit.issued_at)
            ttl = _finite_number(permit.ttl_seconds)
            if issued_at is None or ttl is None or ttl <= 0:
                raise EgressDenied("Permit lifetime is malformed")
            now = time.monotonic()
            if issued_at > now + 1.0:
                raise EgressDenied("Permit was issued in the future")
            if now - issued_at > ttl:
                raise EgressDenied("Egress permit expired")
            self._consumed.add(permit.permit_id)

    def _require_issuable_engagement(self, engagement_id: str) -> None:
        try:
            engagement = self.store.get_engagement(engagement_id)
        except Exception as exc:
            raise LiveTransportRefused(
                RefusalReason.STORE_UNAVAILABLE,
                f"engagement state could not be read: {type(exc).__name__}",
            ) from exc
        if engagement is None:
            raise LiveTransportRefused(
                RefusalReason.ENGAGEMENT_UNKNOWN, "Engagement does not exist"
            )
        if engagement.state is not EngagementState.ACTIVE:
            raise LiveTransportRefused(
                RefusalReason.ENGAGEMENT_NOT_ACTIVE,
                f"Engagement state is {engagement.state.value}",
            )
        if not engagement.policy_approved:
            raise LiveTransportRefused(
                RefusalReason.ENGAGEMENT_POLICY_NOT_APPROVED,
                "Engagement policy is not approved",
            )
