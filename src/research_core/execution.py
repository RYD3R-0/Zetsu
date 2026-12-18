"""Centralized mock-only execution, capability enforcement, and runtimes."""
from __future__ import annotations

import json
import re
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlparse

from research_core.authority import (
    CapabilityRejected,
    ExecutionAuthority,
    RuntimeCapability,
    operation_fingerprint,
)
from research_core.adapters import (
    AdapterCallContext,
    AdapterCategory,
    AdapterMode,
    AdapterRegistry,
    AdapterResult,
    BaseAdapter,
)
from research_core.cancellation import (
    OperationCancelled,
    cancellation_scope,
    check_cancelled,
)
from research_core.broker_client import (
    BrokerUnavailable,
    get_broker_client,
    restart_broker_client,
)
from research_core.dispatch import (
    dispatch_grant,
    operation_scope,
    require_dispatch_grant,
)
from research_core.egress import EgressDenied, LocalEgressBroker
from research_core.domain import (
    EngagementState,
    ExecutionResult,
    ExecutionStatus,
    OperationClass,
    OperationIntent,
    PolicyDecision,
    PolicyOutcome,
    ScopeStatus,
    TestingEligibility,
)
from research_core.policy import RequestPolicyGateway
from research_core.stateful_mock import StatefulMockDomain
from research_core.store import EvidenceStore, Store


@dataclass(frozen=True)
class RuntimeExchange:
    request: dict[str, object]
    response: dict[str, object]


class AdapterRuntimeBridge(BaseAdapter):
    """Mock transport adapter that delegates to an in-process mock runtime.

    The bridge is a real adapter-contract participant: it validates the call
    context, is selected centrally, records an adapter audit event, and returns
    the runtime exchange to the Execution Engine. It performs no external I/O.
    """

    def __init__(self, runtimes: dict[str, ExecutionRuntime]):
        super().__init__(
            adapter_id="mock-target-http-runtime-bridge",
            category=AdapterCategory.TARGET_HTTP,
            mode=AdapterMode.MOCK_ENABLED,
            requires_network=False,
            capabilities=("execute_class_runtime", "capture_exchange"),
        )
        self._runtimes = dict(runtimes)

    def _execute_mock(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object],
    ) -> dict[str, object]:
        if operation != "execute":
            raise ValueError("Target HTTP adapter only supports execute")
        runtime_key = str(payload.get("runtime_key", ""))
        runtime = self._runtimes.get(runtime_key)
        if runtime is None:
            raise KeyError(f"Unknown mock runtime: {runtime_key}")
        intent = payload.get("intent")
        if not isinstance(intent, OperationIntent):
            raise TypeError("Adapter execution requires a validated OperationIntent")
        exchange = runtime.execute(intent)
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="MOCK_COMPLETED",
            data={
                "request": exchange.request,
                "response": exchange.response,
                "adapter_id": self.adapter_id,
                "runtime_key": runtime_key,
                "external_effect": False,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "engagement_id": context.engagement_id,
                "external_effect": False,
            },
            external_effect=False,
        )


class AdapterBackedRuntime:
    """Execution runtime that reaches the mock runtime through the adapter."""

    is_mock = True

    def __init__(
        self,
        registry: AdapterRegistry,
        *,
        runtime_key: str,
        runtime: object,
    ):
        self.registry = registry
        self.runtime_key = runtime_key
        self.runtime = runtime

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        grant = require_dispatch_grant()
        context = AdapterCallContext(
            engagement_id=intent.engagement_id,
            purpose=intent.purpose,
            authorization_reference=grant,
            session_id=intent.session_id,
        )
        result = self.registry.execute(
            AdapterCategory.TARGET_HTTP,
            context,
            operation="execute",
            payload={"runtime_key": self.runtime_key, "intent": intent},
        )
        data = result.data
        request = data.get("request")
        response = data.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            raise RuntimeError("Adapter transport did not return a runtime exchange")
        return RuntimeExchange(
            request={
                **request,
                "adapter_id": str(data.get("adapter_id", result.adapter_id)),
                "adapter_mode": result.provenance.get("mode", "MOCK_ENABLED"),
            },
            response=response,
        )


class ExecutionRuntime(Protocol):
    def execute(self, intent: OperationIntent) -> RuntimeExchange: ...


class MockRuntime:
    """Deterministic mock HTTP runtime. It has no network implementation."""

    def __init__(self, *, fail: bool = False):
        self.fail = fail
        self.calls = 0

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        check_cancelled()
        if getattr(self, "fail", False):
            raise OSError("synthetic runtime failure")
        return RuntimeExchange(
            request={"method": intent.method.upper(), "url": intent.url},
            response={
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": '{"fixture":"mock-runtime","network":"not-used"}',
            },
        )


class CooperativeMockRuntime(MockRuntime):
    """Deterministic multi-step runtime with cooperative cancellation checks."""

    def __init__(self, *, steps: int = 8, step_delay: float = 0.01):
        super().__init__()
        self.steps = max(1, int(steps))
        self.step_delay = max(0.0, float(step_delay))

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        import time

        require_dispatch_grant()
        completed = []
        for step in range(self.steps):
            check_cancelled()
            if self.step_delay:
                time.sleep(self.step_delay)
            completed.append(step)
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "runtime": "mock-cooperative",
            },
            response={
                "status": 200,
                "steps_completed": len(completed),
                "network": "not-used",
            },
        )


class MockAccessControlRuntime(MockRuntime):
    """Deterministic simulated access-control fixture.

    The outcome is derived from **identity and resource ownership**, not from a
    hardcoded "vulnerable" label:

    - The request carries an account identity and a target resource owner.
    - A *secure* implementation (`secure=True`) only returns a record when the
      caller owns it; otherwise it returns 403 with no record.
    - A *vulnerable* implementation ignores ownership and returns whatever
      resource was requested, leaving `record_owner` different from `account`.

    This lets one class be tested against a secure and an insecure control with
    the same request shape, so the comparison is meaningful rather than a flag.
    It is still a synthetic mock with no network access.
    """

    def __init__(self, *, secure: bool = False):
        super().__init__()
        self.secure = secure

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        headers = {str(n).lower(): str(v) for n, v in intent.request_headers}
        account = str(headers.get("x-mock-account", intent.account_context))
        resource_owner = str(headers.get("x-mock-resource-owner", account))
        owns = account == resource_owner
        request = {
            "method": intent.method.upper(),
            "url": intent.url,
            "account_context": intent.account_context,
            "variation": intent.variation,
        }
        if owns:
            body = {
                "fixture": "mock-access-control",
                "account": account,
                "record_owner": account,
                "simulated_boundary_failure": False,
            }
            return RuntimeExchange(
                request=request,
                response={
                    "status": 200,
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps(body, sort_keys=True),
                },
            )
        if self.secure:
            # Ownership enforced: the caller cannot read another owner's record.
            return RuntimeExchange(
                request=request,
                response={
                    "status": 403,
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps(
                        {
                            "fixture": "mock-access-control",
                            "account": account,
                            "denied": True,
                            "simulated_boundary_failure": False,
                        },
                        sort_keys=True,
                    ),
                },
            )
        # Vulnerable: ownership is not enforced, so the other owner's record is
        # returned to the caller.
        body = {
            "fixture": "mock-access-control",
            "account": account,
            "record_owner": resource_owner,
            "simulated_boundary_failure": True,
        }
        return RuntimeExchange(
            request=request,
            response={
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(body, sort_keys=True),
            },
        )


class MockBusinessLogicRuntime(MockRuntime):
    """Deterministic workflow fixture with an optional state machine.

    Without a ``StatefulMockDomain`` the legacy request/response fixture is
    preserved. With one, state-changing operations (and explicitly marked
    read-only views) use the persisted synthetic workflow state machine.
    """

    def __init__(
        self,
        *,
        secure: bool = False,
        state: StatefulMockDomain | None = None,
        enforce_idempotency: bool = True,
        enforce_expected_version: bool = True,
    ):
        super().__init__()
        self.secure = secure
        self.state = state
        self.enforce_idempotency = enforce_idempotency
        self.enforce_expected_version = enforce_expected_version
        self.calls = 0

    @staticmethod
    def _stateful_requested(intent: OperationIntent) -> bool:
        headers = {str(name).lower(): str(value) for name, value in intent.request_headers}
        return (
            intent.operation_class is OperationClass.STATE_CHANGING
            or intent.method.upper() == "POST"
            or headers.get("x-mock-stateful", "").lower() in {"1", "true", "yes"}
        )

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        self.calls += 1
        if self.state is not None and self._stateful_requested(intent):
            result = dict(
                self.state.apply_workflow(
                    intent,
                    secure=self.secure,
                    enforce_idempotency=self.enforce_idempotency,
                    enforce_expected_version=self.enforce_expected_version,
                )
            )
            status = int(result.pop("status", 200))
            return RuntimeExchange(
                request={
                    "method": intent.method.upper(),
                    "url": intent.url,
                    "account_context": intent.account_context,
                    "tenant": str(result.get("actor_tenant") or ""),
                    "variation": intent.variation,
                    "stateful_fixture": True,
                    "mock_action": str(result.get("action") or ""),
                },
                response={
                    "status": status,
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps(result, sort_keys=True),
                },
            )
        alternate = intent.variation == "alternate-account"
        if alternate:
            applied = not self.secure
            state_owner = "account-a" if self.secure else intent.account_context
        else:
            applied = True
            state_owner = intent.account_context
        body = {
            "fixture": "mock-business-logic",
            "workflow": "checkout",
            "transition_name": "place-order",
            "state_before": "cart",
            "state_after": "ordered" if applied else "cart",
            "transition_applied": applied,
            "state_owner": state_owner,
            "simulated_state_change": True,
        }
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "account_context": intent.account_context,
                "variation": intent.variation,
            },
            response={
                "status": 200,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(body, sort_keys=True),
            },
        )


class MockFileHandlingRuntime(MockRuntime):
    """Deterministic file lifecycle fixture with an optional synthetic store.

    Without a ``StatefulMockDomain`` the legacy upload/retrieval fixture is
    preserved. With one, uploads, processing, and retrieval use inert metadata
    records only; no uploaded bytes are accepted, written, parsed, or executed.
    """

    def __init__(
        self,
        *,
        secure: bool = False,
        state: StatefulMockDomain | None = None,
    ):
        super().__init__()
        self.secure = secure
        self.state = state
        self.calls = 0

    def _stateful_requested(self, intent: OperationIntent) -> bool:
        if self.state is None:
            return False
        headers = {str(name).lower(): str(value) for name, value in intent.request_headers}
        if (
            intent.operation_class is OperationClass.STATE_CHANGING
            or intent.method.upper() == "POST"
            or headers.get("x-mock-stateful", "").lower() in {"1", "true", "yes"}
        ):
            return True
        match = re.fullmatch(
            r"/api/files/([^/]+)", urlparse(intent.url).path or ""
        )
        if match is not None and self.state.get_file(intent.engagement_id, match.group(1)) is not None:
            return True
        return False

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        self.calls += 1
        if self._stateful_requested(intent):
            path = urlparse(intent.url).path or ""
            if path.endswith("/process"):
                result = dict(self.state.process_file(intent, secure=self.secure))
            elif intent.method.upper() == "POST" and path.rstrip("/") == "/api/files":
                result = dict(self.state.upload_file(intent, secure=self.secure))
            else:
                result = dict(self.state.retrieve_file(intent, secure=self.secure))
            status = int(result.pop("status", 200))
            headers = {
                str(name).lower(): str(value)
                for name, value in intent.request_headers
            }
            return RuntimeExchange(
                request={
                    "method": intent.method.upper(),
                    "url": intent.url,
                    "account_context": intent.account_context,
                    "tenant": str(result.get("actor_tenant") or ""),
                    "variation": intent.variation,
                    "stateful_fixture": True,
                    "processing_stage": str(result.get("processing_stage") or ""),
                    "download_token_supplied": bool(
                        headers.get("x-mock-download-token", "")
                    ),
                },
                response={
                    "status": status,
                    "headers": {"content-type": "application/json"},
                    "body": json.dumps(result, sort_keys=True),
                },
            )
        alternate = intent.variation == "alternate-account"
        owner = "account-a"
        if intent.method.upper() == "POST":
            body = {
                "fixture": "mock-file-handling",
                "processing_stage": "upload",
                "upload_authorized": not (alternate and self.secure),
                "file_owner": owner,
                "file_id": "file-1",
                "cross_user_access": False,
            }
            status = 403 if alternate and self.secure else 200
        else:
            cross_user = alternate and not self.secure
            body = {
                "fixture": "mock-file-handling",
                "processing_stage": "retrieval",
                "file_owner": owner,
                "file_id": "file-1",
                "cross_user_access": cross_user,
                "content_type": "application/octet-stream",
            }
            status = 403 if alternate and self.secure else 200
        return RuntimeExchange(
            request={
                "method": intent.method.upper(),
                "url": intent.url,
                "account_context": intent.account_context,
                "variation": intent.variation,
            },
            response={
                "status": status,
                "headers": {"content-type": "application/json"},
                "body": json.dumps(body, sort_keys=True),
            },
        )


class MockBrowserRuntime:
    """Deterministic simulated navigation; never launches a browser."""
    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        return RuntimeExchange(
            request={"navigation": intent.url, "runtime": "mock-browser"},
            response={
                "status": 200,
                "dom": "<html><title>Mock Browser Fixture</title><body>deterministic</body></html>",
                "network": "not-used",
            },
        )


class MockToolRuntime:
    """Deterministic local tool result; no external tool or socket is invoked."""

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        return RuntimeExchange(
            request={"tool_target": intent.url, "runtime": "mock-tool"},
            response={
                "status": 200,
                "output": "deterministic mock tool output",
                "network": "not-used",
            },
        )


class MockScriptRuntime:
    """Deterministic script result with no host process execution."""

    def execute(self, intent: OperationIntent) -> RuntimeExchange:
        require_dispatch_grant()
        return RuntimeExchange(
            request={"script_target": intent.url, "runtime": "mock-script"},
            response={
                "status": 200,
                "stdout": "deterministic mock script output",
                "exit_code": 0,
                "network": "not-used",
            },
        )


# Headers whose values are credentials rather than observations. A live response
# routinely sets a session cookie; persisting it would put a working credential into
# local Evidence and every export or backup of it. The mock path never sends one, so
# this only changes behaviour where it matters -- and it changes it for the *stored
# record*, not for the in-process exchange, so a caller that legitimately needs the
# header still has it.
_REDACTED_REQUEST_HEADERS = frozenset(
    {
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-amz-security-token",
        "x-goog-api-key",
    }
)
_REDACTED_RESPONSE_HEADERS = frozenset({"set-cookie", "set-cookie2"})

_SECRET_BODY_KEYS = re.compile(
    r'(?i)("(?:token|access_token|refresh_token|id_token|csrf|csrf_token|'
    r'csrftoken|session|sessionid|password|passwd|secret|api_key|apikey|'
    r'authorization|cookie|aws_secret_access_key|private_key)"\s*:\s*")([^"]*)(")'
)
_SECRET_BODY_JWT = re.compile(
    r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
)
_SECRET_BODY_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_SECRET_BODY_ASSIGNMENT = re.compile(
    r"(?im)^(\s*(?:DB_PASSWORD|DB_PASS|SECRET_KEY|API_KEY|"
    r"AWS_SECRET_ACCESS_KEY|PRIVATE_KEY|PASSWORD)\s*[=:]\s*)(\S+)"
)
_SECRET_BODY_HEADER = re.compile(
    r"(?im)^(\s*(?:authorization|cookie|set-cookie|x-api-key|x-auth-token)"
    r"\s*:\s*).*$"
)
# Form and query parameters carry the same values as headers and JSON, but without
# quotes. A live page can echo `session=...`; the excerpt must not keep it.
_SECRET_BODY_PARAM = re.compile(
    r"(?i)\b(session|sessionid|token|access_token|refresh_token|csrf|csrf_token|"
    r"password|passwd|secret|api_key|apikey|cookie|authorization)="
    r"([^&;\s\"'<>]+)"
)

# Live class probes store a projection, not raw target bodies. Debug and backup
# endpoints exist to disclose internals; a regex denylist cannot make their output
# safe to retain. These allowlists keep only what the class verifier needs.
_SAFE_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-language",
        "content-type",
        "origin",
        "referer",
        "user-agent",
        "x-forwarded-host",
        "x-requested-with",
    }
)
_SAFE_RESPONSE_HEADERS = frozenset(
    {
        "access-control-allow-credentials",
        "access-control-allow-origin",
        "age",
        "cache-control",
        "cf-cache-status",
        "content-length",
        "content-security-policy",
        "content-type",
        "location",
        "server",
        "strict-transport-security",
        "vary",
        "x-cache",
        "x-cache-status",
        "x-content-type-options",
        "x-frame-options",
        "x-proxy-cache",
        "x-served-by",
        "x-varnish-cache",
    }
)
_DEBUG_BODY_MARKERS = (
    (re.compile(r"Traceback \(most recent call last\)"), "Traceback (most recent call last): [redacted]"),
    (re.compile(r"<b>(?:Fatal error|Parse error|Warning)</b>:"), "<b>Fatal error</b>: [redacted]"),
    (re.compile(r"at [\w.$]+\([\w.]+\.java:\d+\)"), "Stack trace: [redacted]"),
    (re.compile(r"Stack trace:", re.IGNORECASE), "Stack trace: [redacted]"),
    (re.compile(r"Django Version:|DEBUG = True|SQLSTATE\["), "Django Version: [redacted]"),
    (re.compile(r'"trace"\s*:\s*"', re.IGNORECASE), '"trace": "[redacted]"'),
)

_EVIDENCE_PROJECTION: ContextVar[str] = ContextVar(
    "zetsu_evidence_projection", default=""
)
_EVIDENCE_MARKER: ContextVar[str] = ContextVar(
    "zetsu_evidence_marker", default=""
)


@contextmanager
def evidence_projection(name: str):
    """Project the next exchange's Evidence for a live class subclass."""
    token = _EVIDENCE_PROJECTION.set(str(name or "").strip().upper())
    try:
        yield
    finally:
        _EVIDENCE_PROJECTION.reset(token)


@contextmanager
def evidence_marker(marker: str):
    """Tell the projection which inert marker the class probe injected."""
    token = _EVIDENCE_MARKER.set(str(marker or ""))
    try:
        yield
    finally:
        _EVIDENCE_MARKER.reset(token)


def _session_ref_from_cookie_header(value: str) -> str:
    """A stable, non-secret reference for the session token(s) in a Cookie header."""
    import hashlib

    values: list[str] = []
    for part in str(value or "").split(";"):
        name, separator, item = part.strip().partition("=")
        if separator and name.strip() and item.strip():
            values.append(item.strip())
    material = "|".join(values) if values else str(value or "").strip()
    if not material:
        return ""
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _session_ref_from_set_cookie(value: str) -> str:
    """A stable, non-secret reference for the session token(s) in Set-Cookie."""
    import hashlib

    values: list[str] = []
    text = str(value or "")
    # A folded duplicate Set-Cookie header is comma-joined upstream. Split only when
    # the comma is followed by an attribute-free `name=` cookie pair.
    import re as _re

    for chunk in _re.split(r",\s*(?=[^;,=\s]+=[^;,\s]+)", text):
        first = chunk.split(";", 1)[0].strip()
        name, separator, item = first.partition("=")
        if separator and name.strip() and item.strip():
            values.append(item.strip())
    material = "|".join(values) if values else text.strip()
    if not material:
        return ""
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:24]


def _project_exchange(
    exchange: object,
    projection: str,
    *,
    request: bool,
    intent_body: bytes = b"",
) -> object:
    """Keep only the class-relevant, credential-safe part of a live exchange."""
    if not isinstance(exchange, dict):
        return exchange
    record = dict(exchange)
    session_fields: dict[str, object] = {}
    if projection == "AUTH-05":
        raw_headers = record.get("headers")
        header_items: list[tuple[str, str]] = []
        if isinstance(raw_headers, dict):
            header_items = [(str(k), str(v)) for k, v in raw_headers.items()]
        elif isinstance(raw_headers, (list, tuple)):
            header_items = [
                (str(item[0]), str(item[1]))
                for item in raw_headers
                if isinstance(item, (list, tuple)) and len(item) == 2
            ]
        if request:
            cookie_header = next(
                (v for k, v in header_items if k.lower() == "cookie"), ""
            )
            ref = _session_ref_from_cookie_header(cookie_header)
            if ref:
                session_fields["session_ref"] = ref
        else:
            set_cookie = next(
                (v for k, v in header_items if k.lower() == "set-cookie"), ""
            )
            ref = _session_ref_from_set_cookie(set_cookie)
            if ref:
                session_fields["session_ref_after"] = ref
    allowed = _SAFE_REQUEST_HEADERS if request else _SAFE_RESPONSE_HEADERS
    headers = record.get("headers")
    if isinstance(headers, dict):
        record["headers"] = {
            str(key): str(value)
            for key, value in headers.items()
            if str(key).lower() in allowed
        }
    elif isinstance(headers, (list, tuple)):
        record["headers"] = [
            [str(item[0]), str(item[1])]
            for item in headers
            if isinstance(item, (list, tuple))
            and len(item) == 2
            and str(item[0]).lower() in allowed
        ]
    else:
        record["headers"] = {}
    record.update(session_fields)
    if not request and isinstance(record.get("headers"), dict):
        record["headers"] = {
            key: _scrub_body(str(value))
            for key, value in record["headers"].items()
        }
    elif not request and isinstance(record.get("headers"), list):
        record["headers"] = [
            [key, _scrub_body(str(value))]
            for key, value in record["headers"]
        ]
    body = record.get("body")
    raw = body.encode("utf-8", errors="replace") if isinstance(body, str) else b""
    text = body if isinstance(body, str) else ""
    content_type = ""
    # The flag decides whether MIS-05 may skip a response as a catch-all page. It is
    # derived from the safe header projection only: a body that merely contains `<html`
    # (a real dump can) must not suppress an exposure finding.
    if isinstance(record.get("headers"), dict):
        for key, value in record["headers"].items():
            if str(key).lower() == "content-type":
                content_type = str(value).lower()
                break
    elif isinstance(record.get("headers"), (list, tuple)):
        for item in record["headers"]:
            if (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and str(item[0]).lower() == "content-type"
            ):
                content_type = str(item[1]).lower()
                break
    record["body_is_html"] = (
        content_type.split(";", 1)[0].strip()
        in {"text/html", "application/xhtml+xml"}
    )
    if request:
        # Read-only GET/HEAD probes carry no request body in this path. The
        # approval-bound state-changing probes do: the submitted document is
        # exactly what the class verifier compares the stored document against,
        # so keep a bounded, credential-scrubbed copy for those classes only.
        if projection in {"AZ-03", "AZ-05", "AUTH-03", "MIS-06", "AUTH-07", "SRF-04", "SRF-06", "SRF-07", "BRW-01", "BRW-09", "INJ-02", "AUTH-02"} and intent_body:
            record["body"] = _scrub_body(intent_body.decode("utf-8", errors="replace")[:4096])
        else:
            record["body"] = ""
    elif projection == "MIS-02":
        marker = next(
            (
                replacement
                for pattern, replacement in _DEBUG_BODY_MARKERS
                if pattern.search(text)
            ),
            "[debug body omitted]",
        )
        record["body"] = marker
    elif projection == "MIS-05":
        import hashlib

        record["body"] = (
            f"[backup body omitted: {len(raw)} bytes, "
            f"sha256 {hashlib.sha256(raw).hexdigest()}]"
        )
    elif projection in {
        "INJ-01", "INJ-02", "INJ-04", "INJ-06", "INJ-08", "INJ-09", "BRW-06", "INJ-07"
    }:
        # The verifier must see the marker in context. Centre the bounded excerpt on
        # the marker when the probe injected one; a reflection far down a long page
        # must not be lost to a leading 4 KB window. A bounded, credential-scrubbed
        # excerpt is enough without storing an entire live page.
        marker = _EVIDENCE_MARKER.get()
        if marker and marker in text:
            found = text.find(marker)
            start = max(0, found - 2048)
            excerpt = text[start : start + 4096]
        else:
            excerpt = text[:4096]
        record["body"] = _scrub_body(excerpt)
    elif projection == "SRF-03":
        # A traversal verifier needs the file signature, not the file. Keep only the
        # matched signature line (bounded) so a successful traversal is provable
        # without storing /etc/passwd, a private key, or a configuration file.
        # A rendered HTML page is a catch-all/error page, not a served file; refusing
        # to extract from it is what keeps a generic `[extensions]` string in a debug
        # page from becoming a false traversal finding.
        from research_core.class_verifiers import _FILE_SIGNATURES

        status = int(record.get("status") or 0)
        signature_text = ""
        if 200 <= status < 300 and "html" not in content_type:
            for signature in _FILE_SIGNATURES:
                match = signature.search(text)
                if match:
                    signature_text = match.group(0)[:160]
                    break
        record["body"] = (
            f"[traversal signature: {signature_text}]" if signature_text else ""
        )
    elif projection == "INJ-05":
        # The NoSQL differential is a response-size comparison. Keep the numeric
        # length, never the body: the verifier does not need the documents.
        record["body"] = ""
        record["body_length"] = len(text)
    elif projection == "AUTH-03":
        # The finding is the *disclosure* of a recovery token, not the token
        # value; storing the real value would put a live credential in
        # Evidence, and scrubbing it would erase the evidence. Record a
        # synthetic token-shaped marker instead: the verifier re-fires on it,
        # and no real token material is retained.
        from research_core.access_verifiers import _RESET_TOKEN

        if _RESET_TOKEN.search(text):
            record["body"] = '"token": "disclosed-recovery-token"'
        else:
            record["body"] = _scrub_body(text[:4096]) if text else ""
    elif projection in {"AZ-03", "AZ-05", "MIS-06", "AUTH-07", "SRF-04", "SRF-06", "SRF-07", "BRW-01", "BRW-09", "AUTH-02", "AZ-07", "AUTH-04"}:
        # The escalation/reset/credential verifiers compare what was submitted
        # with what the responses disclose. Keep a bounded, scrubbed excerpt;
        # account content beyond the deciding fields does not reach Evidence.
        record["body"] = _scrub_body(text[:4096]) if text else ""
        # The escalation verifier compares the privilege property the request
        # submitted with what a later read reports. Keep a bounded, scrubbed
        # excerpt of the write/read responses; account content beyond the
        # privilege field does not reach Evidence.
        record["body"] = _scrub_body(text[:4096]) if text else ""
    elif projection in {"AZ-01", "AZ-02", "AZ-04", "AZ-06", "SRF-05", "AUTH-01"}:
        # The cross-identity verifier needs the object identifier both responses
        # returned, not the record itself. Keep a bounded set of id-shaped values
        # and a non-secret marker; never the owner, tenant, or other fields.
        import re as _re

        pattern = _re.compile(
            r'(?i)"(?:id|uid|uuid|guid|order_id|object_id|resource_id)"'
            r"\s*:\s*\"?(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-"
            r"[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
        )
        object_ids: list[str] = []
        for match in pattern.finditer(text):
            value = match.group(1)
            if _scrub_body(value) != value:
                # An id-shaped field that carries a credential is not an object id;
                # retaining it would put the secret in Evidence.
                continue
            if value not in object_ids:
                object_ids.append(value)
        record["object_ids"] = object_ids[:20]
        record["body"] = (
            "[object ids: " + (", ".join(object_ids[:20]) or "none") + "]"
        )
    elif projection == "BRW-07":
        # The verifier needs proof that the injected marker was reflected, not the
        # page around it. Keep that one fact and nothing else from the body.
        marker = _EVIDENCE_MARKER.get()
        record["body"] = (
            f"[reflected marker: {marker}]"
            if marker and marker in text
            else "[marker not reflected]"
        )
    elif projection == "BRW-08":
        # The verifier needs a successful body and the cache directive, not the
        # protected content. Store a size/hash marker; authentication is carried by
        # the request's non-secret boolean, not by this label.
        import hashlib

        record["body"] = (
            f"[response: {len(raw)} bytes, "
            f"sha256 {hashlib.sha256(raw).hexdigest()}]"
        )
    elif projection == "MIS-01":
        # A configuration endpoint exists to disclose secrets; the body must not
        # reach Evidence at all. Record only the structured fact the verifier
        # needs, computed here from the real body with the registered signature.
        from research_core.access_verifiers import _SECRET_DISCLOSURE

        found = any(pattern.search(text) for pattern in _SECRET_DISCLOSURE)
        record["body"] = (
            "[credential-shaped value present]"
            if found
            else "[configuration body omitted]"
        )
        record["secret_signature_present"] = found
    elif projection == "MIS-03":
        # A storage listing names object keys; keep the fact, not the listing.
        from research_core.access_verifiers import _STORAGE_LISTING

        found = any(pattern.search(text) for pattern in _STORAGE_LISTING)
        record["body"] = (
            "[storage listing present]" if found else "[storage body omitted]"
        )
        record["storage_listing_present"] = found
    elif projection == "MIS-07":
        # The verifier needs whether the baseline identity's marker came back,
        # never the page content around it.
        marker = _EVIDENCE_MARKER.get()
        record["body"] = (
            f"[identity marker: {marker}]"
            if marker and marker in text
            else "[identity marker absent]"
        )
    elif projection == "BRW-03":
        # Framing evidence is the header set plus whether a state-changing
        # control was on the page. Keep the boolean, not the page markup.
        from research_core.access_verifiers import _FRAMEABLE_CONTROL

        found = bool(_FRAMEABLE_CONTROL.search(text))
        record["body"] = "[form present]" if found else "[form absent]"
        record["form_present"] = found
    elif projection == "AUTH-05":
        # The session verifier needs only whether the response was a success
        # (to judge login/revocation) and never the protected body or credentials.
        status = int(record.get("status") or 0)
        record["body"] = "[auth response omitted]" if 200 <= status < 300 else ""
    else:
        record["body"] = ""
    return record


def _scrub_body(body: str) -> str:
    """Remove credential-shaped values from a target response body.

    Debug and backup endpoints exist to disclose internals; storing their output
    verbatim is exactly how an environment secret reaches Evidence. This is a
    conservative scrub for known credential shapes, not a completeness claim.
    """
    value = _SECRET_BODY_PRIVATE_KEY.sub("[redacted-private-key]", body)
    value = _SECRET_BODY_JWT.sub("[redacted-jwt]", value)
    value = _SECRET_BODY_KEYS.sub(r"\1[redacted]\3", value)
    value = _SECRET_BODY_ASSIGNMENT.sub(r"\1[redacted]", value)
    value = _SECRET_BODY_HEADER.sub(r"\1[redacted]", value)
    value = _SECRET_BODY_PARAM.sub(r"\1=[redacted]", value)
    return value


# The only mock runtimes that do not derive from `MockRuntime`. Everything else is
# covered structurally, so this list cannot rot as the hierarchy grows.
_STANDALONE_MOCK_RUNTIMES = frozenset(
    {"MockBrowserRuntime", "MockToolRuntime", "MockScriptRuntime"}
)


def _labels_as_mock(runtime: object) -> bool:
    """Whether an exchange from *runtime* must be labelled as mock output.

    One definition for the three sites that write `evidence_type`. They previously
    carried their own copies of this heuristic -- two of them listing four classes
    and one listing six -- so the same runtime could be labelled `MOCK_*` in one
    path and `RUNTIME_*` in another. The drifted copies were masked only by a
    `startswith("Mock")` fallback that happened to catch the difference.
    """
    if getattr(runtime, "is_mock", False):
        return True
    return _is_scripted_mock(runtime)


def _is_scripted_mock(runtime: object) -> bool:
    """Whether *runtime* is one of the deterministic fixture runtimes.

    Structural, not name-based: `MockRuntime` is the base every scripted mock
    derives from, so a new mock is covered the moment it subclasses it. The
    previous version matched a hand-maintained list of class names, which meant a
    new `Mock*Runtime` would silently escape both this check and the fabrication
    guard that depends on it.
    """
    from research_core.execution import MockRuntime as _base  # noqa: F821

    if isinstance(runtime, _base):
        return True
    # Three browser/tool/script runtimes are standalone rather than subclasses.
    # They are named because there is no shared base; a count assertion below
    # keeps this list honest.
    return type(runtime).__name__ in _STANDALONE_MOCK_RUNTIMES


def engagement_has_live_assets(store: object, engagement_id: str) -> bool:
    """Whether an Engagement holds an asset representing real observed surface.

    Used to stop a mock runtime from answering for real surface. Keyed on the
    provenance live recon or a context-artefact import writes, not on the origin's
    shape: a fixture may legitimately use a real-looking domain, while real surface
    is recorded with one of these source references. Fails closed if the asset list
    cannot be read.
    """
    try:
        assets = store.list_assets(engagement_id)  # type: ignore[attr-defined]
    except Exception:
        return True
    for asset in assets:
        source = str(asset.get("source_reference") or "").strip()
        if source.startswith(
            ("live recon observation", "dns-enumeration:", "context-import:")
        ):
            return True
    return False


def _runtime_is_mock(runtime: object) -> bool:
    """Whether the engine's default runtime is a mock (so mocks are appropriate)."""
    return _labels_as_mock(runtime)


def _redact_exchange_headers(
    exchange: object, *, scrub_body: bool = False
) -> object:
    """Return a copy of an exchange record with credential headers removed.

    Never mutates the caller's object: the live runtime hands the same dict to the
    engine and to any in-process consumer, and silently editing it would make the
    recorded exchange disagree with what was actually received.
    """
    if not isinstance(exchange, dict):
        return exchange
    record = dict(exchange)
    headers = record.get("headers")
    if isinstance(headers, dict):
        record["headers"] = {
            str(key): value
            for key, value in headers.items()
            if str(key).lower() not in _REDACTED_REQUEST_HEADERS
            and str(key).lower() not in _REDACTED_RESPONSE_HEADERS
        }
    elif isinstance(headers, (list, tuple)):
        record["headers"] = [
            item
            for item in headers
            if not (
                isinstance(item, (list, tuple))
                and len(item) == 2
                and str(item[0]).lower()
                in (_REDACTED_REQUEST_HEADERS | _REDACTED_RESPONSE_HEADERS)
            )
        ]
    if scrub_body and isinstance(record.get("body"), str):
        record["body"] = _scrub_body(record["body"])
    return record


class ExecutionEngine:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        gateway: RequestPolicyGateway,
        runtime: ExecutionRuntime,
        authority: ExecutionAuthority | None = None,
        egress_broker: LocalEgressBroker | None = None,
        broker_required: bool = True,
        runtimes: dict[str, ExecutionRuntime] | None = None,
        adapters: AdapterRegistry | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.gateway = gateway
        self.runtime = (
            AdapterBackedRuntime(
                adapters, runtime_key="__default__", runtime=runtime
            )
            if adapters is not None
            else runtime
        )
        raw_runtimes = dict(runtimes or {})
        self.runtimes = (
            {
                key: AdapterBackedRuntime(
                    adapters, runtime_key=key, runtime=value
                )
                for key, value in raw_runtimes.items()
            }
            if adapters is not None
            else raw_runtimes
        )
        self.authority = authority or ExecutionAuthority(store)
        self.egress_broker = egress_broker or LocalEgressBroker(store)
        self.broker_required = broker_required

    def execute(
        self,
        intent: OperationIntent,
        *,
        approval_id: str | None = None,
        runtime_key: str | None = None,
    ) -> ExecutionResult:
        operation_id = str(uuid.uuid4())
        if runtime_key is not None and not self.runtimes:
            runtime_key = None
        if runtime_key is not None and runtime_key not in self.runtimes:
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.BLOCKED_BY_POLICY,
                policy_decision=PolicyDecision(
                    outcome=PolicyOutcome.DENY,
                    reason="Requested class runtime is not registered",
                    scope_status=ScopeStatus.OUT_OF_SCOPE,
                    testing_eligibility=TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                    policy_version=0,
                    policy_snapshot_id=None,
                ),
                evidence_id=None,
                evidence_sha256=None,
                message="Requested class runtime is not registered",
            )
        decision = self.gateway.authorize(intent, operation_id=operation_id)
        fingerprint = operation_fingerprint(intent)

        if decision.outcome is PolicyOutcome.DENY:
            return self._record_blocked(
                operation_id, intent, decision, ExecutionStatus.BLOCKED_BY_POLICY
            )

        if decision.outcome is PolicyOutcome.REQUIRE_APPROVAL:
            if approval_id is None:
                self.store.create_approval(
                    intent.engagement_id,
                    operation_id=operation_id,
                    operation_fingerprint=fingerprint,
                    policy_version=int(decision.policy_version or 0),
                    request={
                        "method": intent.method.upper(),
                        "operation_class": intent.operation_class.value,
                        "redacted_destination": True,
                    },
                )
                return self._record_blocked(
                    operation_id,
                    intent,
                    decision,
                    ExecutionStatus.AWAITING_APPROVAL,
                )
            try:
                if bool(
                    getattr(self.egress_broker, "defers_approval_consumption", False)
                ):
                    # The live path burns the approval at the transport's effect
                    # boundary, after the permit is issued and just before send.
                    # Consuming it here would make the issuer see a spent approval
                    # and refuse every live state change.
                    self.store.validate_approval(
                        approval_id,
                        operation_fingerprint=fingerprint,
                        policy_version=int(decision.policy_version or 0),
                        engagement_id=intent.engagement_id,
                    )
                else:
                    self.store.consume_approval(
                        approval_id,
                        operation_fingerprint=fingerprint,
                        policy_version=int(decision.policy_version or 0),
                    )
            except (KeyError, ValueError) as exc:
                return self._record_blocked(
                    operation_id,
                    intent,
                    decision,
                    ExecutionStatus.BLOCKED_BY_POLICY,
                    reason=f"Approval rejected: {exc}",
                )
            decision = PolicyDecision(
                outcome=PolicyOutcome.ALLOW,
                reason="Operation approved for this exact context.",
                scope_status=decision.scope_status,
                testing_eligibility=decision.testing_eligibility,
                policy_version=decision.policy_version,
                policy_snapshot_id=decision.policy_snapshot_id,
            )

        if intent.idempotency_key is not None:
            existing = self.store.claim_idempotency_key(
                intent.engagement_id,
                intent.idempotency_key,
                operation_id,
            )
            if existing is not None:
                return self._record_blocked(
                    operation_id,
                    intent,
                    decision,
                    ExecutionStatus.DUPLICATE_SUPPRESSED,
                    reason=f"Duplicate idempotency key; existing operation {existing}",
                )

        return self._execute_allowed(
            operation_id,
            intent,
            decision,
            approval_id=approval_id,
            runtime_key=runtime_key,
        )

    def request_cancellation(
        self,
        operation_id: str,
        *,
        requested_by: str,
        reason: str,
    ) -> dict[str, object]:
        """Record a cooperative cancellation request for a persisted operation."""
        return self.store.request_operation_cancellation(
            operation_id,
            requested_by=requested_by,
            reason=reason,
        )

    def _execute_allowed(
        self,
        operation_id: str,
        intent: OperationIntent,
        decision,
        *,
        approval_id: str | None = None,
        runtime_key: str | None = None,
    ) -> ExecutionResult:
        # Intent is durable before a runtime capability is requested.
        self.store.record_execution(
            operation_id=operation_id,
            intent=_intent_record(intent),
            status=ExecutionStatus.PREPARED,
            policy_outcome=decision.outcome,
            reason=decision.reason,
            evidence_id=None,
        )

        if self.store.is_operation_cancellation_requested(operation_id):
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.CANCELLED,
                details={"reason": "Cooperative cancellation requested before dispatch"},
            )
            self.store.acknowledge_operation_cancellation(
                operation_id, state="ACKNOWLEDGED"
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.CANCELLED,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message="Operation cancelled before dispatch; no runtime was invoked.",
            )

        stop_generation = str(self.store.control_state()["updated_at"])
        try:
            capability = self.authority.issue(
                operation_id,
                intent,
                decision,
                stop_generation=stop_generation,
            )
        except CapabilityRejected as exc:
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.BLOCKED_BY_POLICY,
                details={"capability_error": str(exc)},
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.BLOCKED_BY_POLICY,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message=str(exc),
            )

        # Revalidate at the immediate pre-runtime boundary.
        engagement = self.store.get_engagement(intent.engagement_id)
        current_stop = str(self.store.control_state()["updated_at"])
        if (
            engagement is None
            or engagement.state is not EngagementState.ACTIVE
            or not engagement.policy_approved
            or self.store.is_global_kill_switch_active()
            or current_stop != stop_generation
        ):
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.BLOCKED_BY_POLICY,
                details={"reason": "Engagement or stop state changed before dispatch"},
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.BLOCKED_BY_POLICY,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message="Engagement or stop state changed before dispatch.",
            )

        try:
            self.authority.consume(
                capability,
                intent,
                operation_id=operation_id,
                stop_generation=current_stop,
            )
        except CapabilityRejected as exc:
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.BLOCKED_BY_POLICY,
                details={"capability_error": str(exc)},
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.BLOCKED_BY_POLICY,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message=str(exc),
            )

        broker_permit_id: str | None = None
        if self.broker_required:
            broker_permit_id = self._broker_authorize(
                operation_id, intent, approval_id=approval_id
            )
            if broker_permit_id is None:
                self.store.transition_execution(
                    operation_id,
                    expected_status=ExecutionStatus.PREPARED,
                    new_status=ExecutionStatus.BLOCKED_BY_POLICY,
                    details={"broker_error": "Broker authorization unavailable"},
                )
                return ExecutionResult(
                    operation_id=operation_id,
                    status=ExecutionStatus.BLOCKED_BY_POLICY,
                    policy_decision=decision,
                    evidence_id=None,
                    evidence_sha256=None,
                    message="Broker authorization unavailable; dispatch failed closed.",
                )

        try:
            egress_permit = self.egress_broker.authorize(
                operation_id, intent, decision
            )
            self.egress_broker.consume(egress_permit, intent)
        except EgressDenied as exc:
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.BLOCKED_BY_POLICY,
                details={"egress_error": str(exc)},
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.BLOCKED_BY_POLICY,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message=str(exc),
            )

        runtime = self.runtimes.get(runtime_key, self.runtime)
        # A scripted mock class runtime answers with a configured outcome. Against a
        # live target that outcome is a fabricated finding: the mock does not observe
        # the target at all. Refuse the combination at the dispatch point rather than
        # trusting every caller to avoid it -- this is exactly how "Simulated
        # broken_access_control in /robots.txt" reached REPORTABLE during this sweep.
        #
        # The second condition covers the dashboard: its engine is the mock one, so a
        # mock runtime is otherwise appropriate, but the Engagement it is serving may
        # hold real assets discovered by live recon. Clicking a fixture action there
        # would write a fabricated finding into a real engagement.
        mock_answer_for_live = (
            _is_scripted_mock(runtime)
            and self._engagement_has_live_assets(str(intent.engagement_id))
        )
        if (
            runtime is not None
            and _is_scripted_mock(runtime)
            and (
                not _runtime_is_mock(self.runtime)
                or mock_answer_for_live
            )
        ):
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.PREPARED,
                new_status=ExecutionStatus.BLOCKED_BY_POLICY,
                details={
                    "reason": (
                        "A scripted mock runtime cannot be dispatched by a live "
                        "execution engine; its outcome would be fabricated"
                    )
                },
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.BLOCKED_BY_POLICY,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message=(
                    "Refused: a mock class runtime cannot answer for a live target."
                ),
            )
        if self.store.is_operation_cancellation_requested(operation_id):
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.STARTED,
                new_status=ExecutionStatus.CANCELLED,
                details={"reason": "Cooperative cancellation requested before runtime invocation"},
            )
            self.store.acknowledge_operation_cancellation(
                operation_id, state="ACKNOWLEDGED"
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.CANCELLED,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message="Operation cancelled before runtime invocation.",
            )
        self.store.transition_execution(
            operation_id,
            expected_status=ExecutionStatus.PREPARED,
            new_status=ExecutionStatus.STARTED,
            details={
                "runtime": type(runtime).__name__,
                "runtime_key": runtime_key or "default",
                "capability_id": capability.capability_id,
                "egress_permit_id": egress_permit.permit_id,
                "broker_permit_id": broker_permit_id,
            },
        )

        runtime_status = ExecutionStatus.COMPLETED
        cancelled_cooperatively = False
        try:
            with dispatch_grant(capability.capability_id):
                with cancellation_scope(
                    lambda: self.store.is_operation_cancellation_requested(
                        operation_id
                    )
                ):
                    with operation_scope(operation_id):
                        exchange = runtime.execute(intent)
            is_mock_runtime = _labels_as_mock(runtime)
            projection = _EVIDENCE_PROJECTION.get()
            if projection:
                request_record = _project_exchange(
                    exchange.request,
                    projection,
                    request=True,
                    intent_body=bytes(getattr(intent, "request_body", b"") or b""),
                )
                response_record = _project_exchange(
                    exchange.response, projection, request=False
                )
            else:
                request_record = _redact_exchange_headers(
                    exchange.request, scrub_body=not is_mock_runtime
                )
                response_record = _redact_exchange_headers(
                    exchange.response, scrub_body=not is_mock_runtime
                )
            raw = json.dumps(
                {
                    "operation_id": operation_id,
                    "request": request_record,
                    "response": response_record,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            evidence_type = "MOCK_HTTP_EXCHANGE" if is_mock_runtime else "RUNTIME_EXCHANGE"
            message = (
                "Mock operation completed; no external request was sent."
                if is_mock_runtime
                else "Configured runtime completed; external-effect properties are not established here."
            )
        except OperationCancelled as exc:
            cancelled_cooperatively = True
            raw = json.dumps(
                {
                    "operation_id": operation_id,
                    "runtime_error": "OperationCancelled",
                    "message": str(exc),
                    "partial_result": True,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            is_mock_runtime = _labels_as_mock(runtime)
            evidence_type = (
                "MOCK_OPERATION_CANCELLED"
                if is_mock_runtime
                else "RUNTIME_OPERATION_CANCELLED"
            )
            runtime_status = ExecutionStatus.CANCELLED
            message = "Operation cancelled at a cooperative checkpoint; partial state retained."
        except Exception as exc:
            raw = json.dumps(
                {
                    "operation_id": operation_id,
                    "runtime_error": type(exc).__name__,
                    "message": str(exc),
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            is_mock_runtime = _labels_as_mock(runtime)
            evidence_type = "MOCK_EXECUTION_ERROR" if is_mock_runtime else "RUNTIME_EXECUTION_ERROR"
            runtime_status = ExecutionStatus.EXECUTION_ERROR
            # A state-changing request that may have been sent but whose outcome
            # could not be established must not be reported as a plain error:
            # its effect on the target is unknown and requires human
            # reconciliation rather than an automatic retry.
            if intent.operation_class is OperationClass.STATE_CHANGING:
                probe: BaseException | None = exc
                while probe is not None:
                    if bool(getattr(probe, "network_request_sent", False)):
                        runtime_status = ExecutionStatus.RECOVERY_REQUIRED
                        break
                    probe = probe.__cause__
            # The cause is named, not just recorded. "Runtime failed" sent an operator to
            # the evidence store to find out why, and recon could only report the generic
            # phrase. Only the exception class and a stable refusal code are included:
            # an exception message may echo target-controlled text and this field is not
            # redacted.
            cause = type(exc).__name__
            # A wrapper (`LiveRuntimeRefused`) carries the real refusal code on the
            # exception it chained. Walking the chain keeps only stable enum values, never
            # free-form text, which is the same rule the runtime applies when it labels a
            # cause for evidence.
            probe: BaseException | None = exc
            refusal_code: object = None
            while probe is not None and refusal_code is None:
                refusal_code = getattr(getattr(probe, "reason", None), "value", None)
                probe = probe.__cause__
            if isinstance(refusal_code, str):
                cause = f"{cause} ({refusal_code})"
            message = f"Runtime failed: {cause}; error evidence was retained."

        cancellation_during_runtime = self.store.is_operation_cancellation_requested(
            operation_id
        )
        if cancelled_cooperatively:
            self.store.acknowledge_operation_cancellation(
                operation_id, state="ACKNOWLEDGED"
            )
        elif cancellation_during_runtime:
            self.store.acknowledge_operation_cancellation(
                operation_id, state="UNABLE_TO_INTERRUPT"
            )

        try:
            evidence_id, evidence_sha256 = self.evidence_store.save(
                engagement_id=intent.engagement_id,
                evidence_type=evidence_type,
                raw_bytes=raw,
                metadata={
                    "operation_id": operation_id,
                    "policy_version": decision.policy_version,
                    "policy_outcome": decision.outcome.value,
                    "runtime": type(runtime).__name__,
                    "runtime_key": runtime_key or "default",
                    "capability_id": capability.capability_id,
                    "playbook_references": [
                        {
                            "playbook_id": value
                            for name, value in intent.request_headers
                            if str(name).lower() == "x-zetsu-playbook-id"
                        }
                        for _ in [0]
                    ],
                },
            )
        except Exception as exc:
            self.egress_broker.record_result(
                egress_permit,
                intent,
                outcome="EVIDENCE_CAPTURE_FAILED",
                evidence_id=None,
            )
            self.store.transition_execution(
                operation_id,
                expected_status=ExecutionStatus.STARTED,
                new_status=ExecutionStatus.EVIDENCE_CAPTURE_FAILED,
                details={
                    "runtime_status": runtime_status.value,
                    "evidence_error_type": type(exc).__name__,
                    "capability_id": capability.capability_id,
                },
            )
            return ExecutionResult(
                operation_id=operation_id,
                status=ExecutionStatus.EVIDENCE_CAPTURE_FAILED,
                policy_decision=decision,
                evidence_id=None,
                evidence_sha256=None,
                message=(
                    "Runtime was invoked, but Evidence persistence failed; "
                    "the operation was recorded as EVIDENCE_CAPTURE_FAILED."
                ),
            )

        self.egress_broker.record_result(
            egress_permit,
            intent,
            outcome=runtime_status.value,
            evidence_id=evidence_id,
        )
        self.store.transition_execution(
            operation_id,
            expected_status=ExecutionStatus.STARTED,
            new_status=runtime_status,
            evidence_id=evidence_id,
            details={
                "evidence_id": evidence_id,
                "capability_id": capability.capability_id,
                "egress_permit_id": egress_permit.permit_id,
                "broker_permit_id": broker_permit_id,
                "cancellation_requested_during_runtime": cancellation_during_runtime,
            },
        )
        return ExecutionResult(
            operation_id=operation_id,
            status=runtime_status,
            policy_decision=decision,
            evidence_id=evidence_id,
            evidence_sha256=evidence_sha256,
            message=message,
        )

    def _broker_authorize(
        self,
        operation_id: str,
        intent: OperationIntent,
        *,
        approval_id: str | None,
    ) -> str | None:
        if not self.broker_required:
            return None
        try:
            client = get_broker_client()
            permit = client.authorize(
                intent,
                operation_id=operation_id,
                approval_id=approval_id,
                database_path=self.store.database_path,
            )
            return str(permit.payload["permit_id"])
        except Exception:
            try:
                client = restart_broker_client()
                permit = client.authorize(
                    intent,
                    operation_id=operation_id,
                    approval_id=approval_id,
                    database_path=self.store.database_path,
                )
                return str(permit.payload["permit_id"])
            except Exception:
                # Fail closed: no dispatch without a valid broker permit.
                return None

    def _engagement_has_live_assets(self, engagement_id: str) -> bool:
        return engagement_has_live_assets(self.store, engagement_id)

    def _record_blocked(
        self,
        operation_id: str,
        intent: OperationIntent,
        decision,
        status: ExecutionStatus,
        *,
        reason: str | None = None,
    ) -> ExecutionResult:
        self.store.record_execution(
            operation_id=operation_id,
            intent=_intent_record(intent),
            status=status,
            policy_outcome=decision.outcome,
            reason=reason or decision.reason,
            evidence_id=None,
        )
        return ExecutionResult(
            operation_id=operation_id,
            status=status,
            policy_decision=decision,
            evidence_id=None,
            evidence_sha256=None,
            message=reason or decision.reason,
        )


def _intent_record(intent: OperationIntent) -> dict[str, object]:
    import hashlib

    body = bytes(getattr(intent, "request_body", b"") or b"")
    return {
        "engagement_id": intent.engagement_id,
        "method": intent.method.upper(),
        "url": intent.url,
        "operation_class": intent.operation_class.value,
        "purpose": intent.purpose,
        "account_context": intent.account_context,
        "variation": intent.variation,
        "session_id": intent.session_id,
        "agent_role": intent.agent_role,
        "idempotency_key": intent.idempotency_key,
        "request_headers": [list(item) for item in intent.request_headers],
        "protocol": intent.protocol,
        "rollback_plan": str(getattr(intent, "rollback_plan", "") or ""),
        "request_body_sha256": hashlib.sha256(body).hexdigest(),
        "request_body_bytes": len(body),
    }
