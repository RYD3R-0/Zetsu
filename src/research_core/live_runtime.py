"""Execution-runtime adapter over the deny-by-default live transport.

This module is the *only* thing that turns the inert ``LiveTransport`` seam into
an ``ExecutionRuntime``. It adds no capability of its own: it does not resolve,
does not connect, does not authorize, and does not decide scope. Every one of
those refusals stays in ``live_transport`` and in the permit authority. The
adapter's whole job is to move a permit and a ``TransportResult`` across the
runtime boundary without weakening either.

Deliberate properties, each enforced below rather than documented only:

- a dispatch grant is required before anything else, exactly as the mock
  runtimes require it; the adapter never reads an operation id first;
- the operation identity is read from the engine's ``ContextVar`` and is never
  invented. A missing identity is a refusal, not a generated uuid. Forging one
  would produce a permit the store cannot verify, which is worse than failing;
- issuance happens here, consumption does not. ``LiveTransport.fetch`` burns the
  permit at the effect boundary (``PERMIT_ALREADY_CONSUMED`` /
  ``PERMIT_REJECTED_BY_AUTHORITY``). Consuming here as well would move the
  authoritative check away from the moment of effect and would make the
  transport's own single-use bookkeeping unreachable;
- failures propagate as ``LiveRuntimeRefused``. Nothing is retried, nothing is
  converted into a response, and no failure can be read as an HTTP status;
- a 3xx is returned as a result with ``redirect_location`` populated. The
  adapter never issues a follow-up fetch, because the next hop needs its own
  permit;
- redaction is caller-supplied and opt-in. Without a redactor the response is
  explicitly marked ``unredacted_target_output=True`` so no downstream consumer
  can mistake raw target output for sanitized evidence.

What this module does NOT provide, and must not be read as providing: DNS
resolution or IP pinning (the resolver is still an injected interface), TLS
verification policy, OS-level isolation, the state-changing approval model,
uncertain-effect reconciliation (``RECOVERY_REQUIRED``), or durable evidence
binding of the permit id. It also does not create the durable ``PREPARED``
operation record the transport requires; that is written by
``ExecutionEngine._execute_allowed`` before dispatch, and a caller that invokes
this runtime outside the engine will still be refused by the transport at
``OPERATION_NOT_RECORDED``.

The live transport is enabled in source after the reviewed safety design. This
adapter still requires a dispatch grant, operation identity, the permit issuer's
scope/policy/effect checks and the transport's effect-boundary checks; disabling
the source flag still refuses issuance and fetch.
"""
from __future__ import annotations

import hashlib
from typing import Callable

from research_core.dispatch import current_operation_id, require_dispatch_grant
from research_core.domain import OperationClass, OperationIntent
from research_core.egress import EgressPermit
from research_core.execution import ExecutionRuntime, RuntimeExchange
from research_core.live_transport import RefusalReason, TransportResult

__all__ = [
    "LiveClassRuntime",
    "LiveHttpRuntime",
    "LiveRuntimeRefused",
    "ObservingLiveRuntime",
]

# Redactors receive one string and return one string. They are applied to the
# response body and to every header value.
Redactor = Callable[[str], str]


class LiveRuntimeRefused(RuntimeError):
    """Raised when the live runtime refuses or cannot complete an operation.

    This is never an HTTP outcome. A caller must not treat it as a status, a
    retry signal, or an empty response.
    """


class LiveHttpRuntime(ExecutionRuntime):
    """Adapt ``LiveTransport`` to the ``ExecutionRuntime`` contract.

    ``is_mock`` is ``False`` on purpose: this runtime is not a fixture, and the
    engine must not label its evidence as mock output.
    """

    is_mock = False

    def __init__(
        self,
        transport: object,
        *,
        permit_authority: object,
        redactor: Redactor | None = None,
    ):
        if not callable(getattr(transport, "fetch", None)):
            raise TypeError("transport must expose fetch(intent, *, permit)")
        if not callable(getattr(permit_authority, "issue", None)):
            # ``consume`` is deliberately not required here. The transport owns
            # the effect-boundary check and validates its own authority; this
            # adapter must not be the thing that decides what a live authority
            # is allowed to omit.
            raise TypeError("permit_authority must expose issue(operation_id, intent)")
        if redactor is not None and not callable(redactor):
            raise TypeError("redactor must be callable or None")
        self.transport = transport
        self.permit_authority = permit_authority
        self.redactor = redactor

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        # Order matters. The grant is checked first, like every mock runtime, so
        # a direct call cannot probe operation identity.
        require_dispatch_grant()

        operation_id = current_operation_id()
        if operation_id is None:
            # Never synthesize an identity here: a permit bound to an unrecorded
            # id would be refused by the transport anyway, and inventing one
            # would misrepresent provenance to any later reader.
            raise LiveRuntimeRefused("no operation identity in scope")

        try:
            permit = self.permit_authority.issue(operation_id, intent)
        except Exception as exc:
            raise LiveRuntimeRefused(
                f"permit issuance failed: {_cause_label(exc)}"
            ) from exc

        # A permit for a different operation would still satisfy the transport's
        # intent/engagement/fingerprint checks if the intent were reused, so the
        # binding to *this* operation is asserted here, where the identity is
        # known. Identifiers are not echoed: the message is durable evidence.
        if getattr(permit, "operation_id", None) != operation_id:
            raise LiveRuntimeRefused(
                "permit authority returned a permit bound to a different operation"
            )

        try:
            result = self.transport.fetch(intent, permit=permit)
        except Exception as exc:
            # Includes LiveTransportDisabled / LiveTransportRefused / a sender
            # failure. All of them are terminal for this call: no retry.
            raise LiveRuntimeRefused(
                f"transport fetch failed: {_cause_label(exc)}"
            ) from exc

        if not isinstance(result, TransportResult):
            raise LiveRuntimeRefused(
                "transport returned no TransportResult: "
                f"{type(result).__name__}"
            )
        if result.operation_id != operation_id:
            # A swapped result would misattribute evidence to the wrong
            # operation, so it is refused rather than relabeled.
            raise LiveRuntimeRefused(
                "transport result is bound to a different operation"
            )

        return self._exchange(intent, result, permit, operation_id)

    def _exchange(
        self,
        intent: OperationIntent,
        result: TransportResult,
        permit: EgressPermit,
        operation_id: str,
    ) -> RuntimeExchange:
        from research_core.content_decode import decode_content_encoding

        headers = {
            str(name).lower(): str(value) for name, value in result.headers.items()
        }
        decoded = decode_content_encoding(
            headers.get("content-encoding", ""), result.body
        )
        body, replacement_happened = _decode_body(decoded.body)
        redirect_location = result.redirect_location

        # Evidence redaction remains the caller's responsibility. Supplying a
        # redactor only applies it; omitting one is recorded as
        # unredacted_target_output=True rather than silently passed off as safe.
        redacted = self.redactor is not None
        if self.redactor is not None:
            body = self.redactor(body)
            headers = {
                name: self.redactor(value) for name, value in headers.items()
            }
            # ``redirect_location`` is the ``location`` header value projected
            # into its own field, so it is redacted with the other header
            # values. Leaving it raw would defeat the redaction claim.
            if redirect_location is not None:
                redirect_location = self.redactor(redirect_location)

        request_body = bytes(getattr(intent, "request_body", b"") or b"")
        request_record: dict[str, object] = {
            "method": intent.method.upper(),
            "url": intent.url,
            "operation_id": operation_id,
            "headers": {
                str(name): str(value)
                for name, value in intent.request_headers
            },
            "network": (
                "sent"
                if result.network_request_sent
                else "capability_not_exercised"
            ),
            "request_body_sha256": hashlib.sha256(request_body).hexdigest(),
            "request_body_bytes": len(request_body),
            "rollback_plan": str(getattr(intent, "rollback_plan", "") or ""),
        }
        if b"<!ENTITY" in request_body or b"<!DOCTYPE" in request_body:
            request_record["request_body_declares_xml_entity"] = True
        return RuntimeExchange(
            request=request_record,
            response={
                "status": int(result.status),
                "headers": headers,
                # ``body`` is text for the exchange contract; ``body_bytes``
                # below still reports the retained wire length, so a redacted
                # body is not misreported as shorter evidence.
                "body": body,
                "body_encoding_replaced": replacement_happened,
                "body_bytes": int(result.body_bytes),
                "body_bytes_discarded": int(result.body_bytes_discarded),
                "content_encoding": decoded.coding,
                "content_decoded": bool(decoded.decoded),
                "content_decode_applied": list(decoded.applied),
                "content_decode_error": decoded.error_code,
                "content_decode_error_detail": decoded.error_detail,
                "decoded_body_bytes": len(decoded.body),
                "truncated": bool(result.truncated),
                "elapsed_ms": float(result.elapsed_ms),
                "network_request_sent": bool(result.network_request_sent),
                "redirect_location": redirect_location,
                "destination_origin": str(result.destination_origin),
                "pinned_addresses": list(result.pinned_addresses),
                "permit_id": str(permit.permit_id),
                "operation_id": str(result.operation_id),
                "redacted": redacted,
                "unredacted_target_output": not redacted,
            },
        )


class ObservingLiveRuntime:
    """Wrap a live runtime to expose an in-memory response observer.

    The observer is intended for the governed session-lifecycle service, which
    must read a Set-Cookie value in memory to continue a researcher-approved
    sequence. The exchange handed to the observer is never persisted; Evidence
    still goes through the engine's redaction/projection path.
    """

    def __init__(self, runtime: object, observer: Callable[[dict[str, object]], None]):
        if not callable(getattr(runtime, "execute", None)):
            raise TypeError("ObservingLiveRuntime requires an executable runtime")
        if not callable(observer):
            raise TypeError("ObservingLiveRuntime requires a callable observer")
        self.runtime = runtime
        self.observer = observer

    @property
    def is_mock(self) -> bool:
        return bool(getattr(self.runtime, "is_mock", False))

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        exchange = self.runtime.execute(intent)
        response = exchange.response if isinstance(exchange.response, dict) else {}
        self.observer(dict(response))
        return exchange


AUTH_HEADER_NAMES = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "x-api-token",
        "x-access-token",
        "x-auth",
        "x-auth-token",
        "x-authorization",
        "x-id-token",
        "x-jwt",
        "x-session-id",
        "x-session-token",
        "x-amz-security-token",
        "x-goog-api-key",
    }
)


def _authorization_request(headers: object) -> bool:
    """Whether the request carried an Authorization credential.

    Only the presence is recorded, never the value. A shared cache must not store
    a response to such a request unless the response explicitly allows it.
    """
    if not isinstance(headers, (list, tuple)):
        return False
    for item in headers:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        name, value = item
        if (
            str(name).strip().lower() == "authorization"
            and str(value).strip()
        ):
            return True
    return False


def _authenticated_request(
    headers: object,
) -> bool:
    """Whether a known session/auth header with a non-empty value was sent.

    CSRF tokens are deliberately excluded: they are sent on anonymous login
    forms and are not authentication. The header *value* is never recorded.
    """
    if not isinstance(headers, (list, tuple)):
        return False
    for item in headers:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        name, value = item
        if (
            str(name).strip().lower() in AUTH_HEADER_NAMES
            and str(value).strip()
        ):
            return True
    return False


class LiveClassRuntime:
    """Class runtime that preserves the claim's execution context.

    The transport exchange is real; this wrapper adds the account, variation, and
    tenant fields that ``map_attempt_evidence`` uses to assign baseline, alternate,
    and control roles. It adds no authority and cannot change an operation's
    class. A read-only intent passes straight through. A state-changing intent is
    refused unless it carries the stated recovery plan the approval-bound
    state-changing class probes require: by the time a state-changing intent
    reaches this runtime, the policy gateway has already validated a researcher
    approval bound to the exact operation fingerprint and the transport's effect
    boundary will consume it before the request is sent.
    """

    is_mock = False

    def __init__(self, live: object, *, tenant_resolver: object | None = None):
        if not callable(getattr(live, "execute", None)):
            raise TypeError("LiveClassRuntime requires an executable live runtime")
        if tenant_resolver is not None and not callable(tenant_resolver):
            raise TypeError("tenant_resolver must be callable or None")
        self.live = live
        self.tenant_resolver = tenant_resolver

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        if intent.operation_class is not OperationClass.READ_ONLY:
            if not str(getattr(intent, "rollback_plan", "") or "").strip():
                raise LiveRuntimeRefused(
                    "live class runtimes refuse a state-changing operation "
                    "without the stated recovery plan an approval-bound probe "
                    "requires"
                )
            if not str(getattr(intent, "request_body", b"") or b"").strip():
                raise LiveRuntimeRefused(
                    "live class runtimes refuse a state-changing operation "
                    "without the exact request body the approval covers"
                )
        exchange = self.live.execute(intent)
        request = dict(exchange.request)
        request["account_context"] = intent.account_context
        request["variation"] = intent.variation
        request["runtime_kind"] = "live-class"
        # A non-secret authentication signal for verifiers that need to know the
        # request carried a researcher session. The credential itself is never
        # recorded; this is true only for a known session/auth header, not for an
        # arbitrary probe header such as Origin or X-Forwarded-Host.
        request["authenticated"] = _authenticated_request(intent.request_headers)
        request["authorization"] = _authorization_request(
            intent.request_headers
        )
        if self.tenant_resolver is not None and request.get("authenticated"):
            # A tenant label is researcher-declared metadata attached to an
            # authenticated session. It is never sent to the target and is not
            # attached to an anonymous control request.
            tenant = self.tenant_resolver(intent)
            if tenant:
                request["tenant"] = str(tenant)
        return RuntimeExchange(request=request, response=dict(exchange.response))


def _decode_body(raw: bytes) -> tuple[str, bool]:
    """Decode target bytes for the exchange contract.

    ``body_encoding_replaced`` is computed *before* any redactor runs and
    reports only whether the decode step had to substitute characters. It is
    not a statement about redaction, and a redactor must not be able to change
    it.
    """
    text = raw.decode("utf-8", errors="replace")
    return text, text.encode("utf-8") != raw


def _cause_label(exc: BaseException) -> str:
    """Name the cause without copying attacker-controlled text into evidence.

    The engine stores the message of a runtime failure in its evidence record,
    which is not redacted. A transport error's ``detail`` can echo ITS input, so
    only the exception class and, for a transport refusal, its stable refusal
    code are included here. Free-form text stays out of the durable record.
    """
    reason = getattr(exc, "reason", None)
    if isinstance(reason, RefusalReason):
        return f"{type(exc).__name__} ({reason.value})"
    return type(exc).__name__
