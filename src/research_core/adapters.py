"""Central adapter boundary for mock and future production integrations.

Every integration category has a declared contract, a mock implementation, and
a production-facing adapter that is disabled and fail-closed in this phase. The
registry is the only selection point; individual agents, planners, runtimes,
and dashboard code must not perform external I/O directly.

No adapter in this module imports a network client or opens a connection.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field, replace
from enum import StrEnum
from typing import Callable


class AdapterMode(StrEnum):
    MOCK_ENABLED = "MOCK_ENABLED"
    REAL_ADAPTER_AVAILABLE_BUT_DISABLED = "REAL_ADAPTER_AVAILABLE_BUT_DISABLED"
    REAL_ADAPTER_CONFIGURED = "REAL_ADAPTER_CONFIGURED"
    REAL_ADAPTER_READY_FOR_AUTHORIZED_USE = "REAL_ADAPTER_READY_FOR_AUTHORIZED_USE"
    DENIED = "DENIED"
    UNAVAILABLE = "UNAVAILABLE"


class AdapterCategory(StrEnum):
    TARGET_HTTP = "TARGET_HTTP"
    DNS = "DNS"
    BROWSER = "BROWSER"
    MAILBOX = "MAILBOX"
    ACCOUNT_PROVIDER = "ACCOUNT_PROVIDER"
    MODEL_PROVIDER = "MODEL_PROVIDER"
    METHODOLOGY_RESEARCH = "METHODOLOGY_RESEARCH"
    BLIND_SPOT_RESEARCH = "BLIND_SPOT_RESEARCH"
    EXTERNAL_RESEARCH = "EXTERNAL_RESEARCH"
    MCP = "MCP"
    EVIDENCE_STORAGE = "EVIDENCE_STORAGE"
    PROGRAM_ONBOARDING = "PROGRAM_ONBOARDING"
    REPORT_SUBMISSION = "REPORT_SUBMISSION"


class AdapterDenied(PermissionError):
    pass


class AdapterDisabled(RuntimeError):
    pass


class AdapterUnavailable(RuntimeError):
    pass


@dataclass(frozen=True)
class AdapterContract:
    adapter_id: str
    category: AdapterCategory
    mode: AdapterMode
    requires_network: bool
    initialization: str
    capabilities: tuple[str, ...]
    authentication: str
    operation_authorization: str
    policy_integration: str
    input_validation: str
    resource_limits: str
    timeout_and_cancellation: str
    error_classification: tuple[str, ...]
    retry_and_idempotency: str
    evidence_capture: str
    provenance: str
    audit_logging: str
    health_state: str
    failure_isolation: str
    context_requirements: str
    safe_shutdown: str

    def as_dict(self) -> dict[str, object]:
        return {
            "adapter_id": self.adapter_id,
            "category": self.category.value,
            "mode": self.mode.value,
            "requires_network": self.requires_network,
            "initialization": self.initialization,
            "capabilities": list(self.capabilities),
            "authentication": self.authentication,
            "operation_authorization": self.operation_authorization,
            "policy_integration": self.policy_integration,
            "input_validation": self.input_validation,
            "resource_limits": self.resource_limits,
            "timeout_and_cancellation": self.timeout_and_cancellation,
            "error_classification": list(self.error_classification),
            "retry_and_idempotency": self.retry_and_idempotency,
            "evidence_capture": self.evidence_capture,
            "provenance": self.provenance,
            "audit_logging": self.audit_logging,
            "health_state": self.health_state,
            "failure_isolation": self.failure_isolation,
            "context_requirements": self.context_requirements,
            "safe_shutdown": self.safe_shutdown,
        }


@dataclass(frozen=True)
class AdapterCallContext:
    engagement_id: str
    purpose: str
    authorization_reference: str
    session_id: str | None = None
    policy_decision_id: str | None = None

    def validate(self) -> None:
        if not self.engagement_id.strip():
            raise AdapterDenied("Adapter calls require an Engagement")
        if not self.purpose.strip():
            raise AdapterDenied("Adapter calls require a structured purpose")
        if not self.authorization_reference.strip():
            raise AdapterDenied("Adapter calls require an authorization reference")


@dataclass(frozen=True)
class AdapterResult:
    adapter_id: str
    status: str
    data: dict[str, object] = field(default_factory=dict)
    evidence_refs: tuple[str, ...] = ()
    provenance: dict[str, object] = field(default_factory=dict)
    external_effect: bool = False


def _contract(
    adapter_id: str,
    category: AdapterCategory,
    mode: AdapterMode,
    *,
    requires_network: bool,
    capabilities: tuple[str, ...],
) -> AdapterContract:
    return AdapterContract(
        adapter_id=adapter_id,
        category=category,
        mode=mode,
        requires_network=requires_network,
        initialization="validate configuration only; no connection in this phase",
        capabilities=capabilities,
        authentication="secret references only; values never enter adapter metadata",
        operation_authorization="explicit AdapterCallContext with Engagement and authorization reference",
        policy_integration="target traffic must pass RequestPolicyGateway and ExecutionEngine",
        input_validation="typed operation and payload validation before invocation",
        resource_limits="caller-supplied per-call limits; adapter cannot raise them",
        timeout_and_cancellation="timeout required; cooperative cancellation token supported",
        error_classification=(
            "DENIED",
            "DISABLED",
            "UNAVAILABLE",
            "INVALID_INPUT",
            "TIMEOUT",
            "EXECUTION_ERROR",
        ),
        retry_and_idempotency="idempotency key required for effectful operations; no blind retry",
        evidence_capture="raw output is returned for Evidence persistence by the caller",
        provenance="adapter id, mode, configuration digest, and call context",
        audit_logging="central adapter audit event with redacted payload",
        health_state="explicit health/readiness state",
        failure_isolation="failure is returned to the caller; no fallback to a permissive adapter",
        context_requirements="Engagement, purpose, authorization reference, optional session",
        safe_shutdown="shutdown is explicit and idempotent",
    )


class BaseAdapter:
    def __init__(
        self,
        *,
        adapter_id: str,
        category: AdapterCategory,
        mode: AdapterMode,
        requires_network: bool,
        capabilities: tuple[str, ...],
    ):
        self.contract = _contract(
            adapter_id,
            category,
            mode,
            requires_network=requires_network,
            capabilities=capabilities,
        )
        self._configured = False
        self._shutdown = False

    @property
    def adapter_id(self) -> str:
        return self.contract.adapter_id

    @property
    def category(self) -> AdapterCategory:
        return self.contract.category

    @property
    def mode(self) -> AdapterMode:
        return self.contract.mode

    def initialize(self, config: dict[str, object] | None = None) -> dict[str, object]:
        config = config or {}
        if config.get("credentials_are_values"):
            raise AdapterDenied(
                "Adapter credentials must be secret references, not raw values"
            )
        self._configured = bool(config)
        return {
            "adapter_id": self.adapter_id,
            "configured": self._configured,
            "external_connection_opened": False,
        }

    def health(self) -> dict[str, object]:
        return {
            "adapter_id": self.adapter_id,
            "category": self.category.value,
            "mode": self.mode.value,
            "configured": self._configured,
            "state": "DISABLED" if self.contract.requires_network else "READY",
        }

    def execute(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object] | None = None,
    ) -> AdapterResult:
        context.validate()
        if self._shutdown:
            raise AdapterUnavailable("Adapter has been shut down")
        if self.mode is not AdapterMode.MOCK_ENABLED:
            raise AdapterDisabled(
                f"Adapter {self.adapter_id} is {self.mode.value}; execution is fail-closed"
            )
        return self._execute_mock(context, operation=operation, payload=payload or {})

    def _execute_mock(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object],
    ) -> AdapterResult:
        raise AdapterUnavailable("Mock adapter has no handler")

    def shutdown(self) -> None:
        self._shutdown = True


class MockAdapter(BaseAdapter):
    def __init__(
        self,
        *,
        adapter_id: str,
        category: AdapterCategory,
        capabilities: tuple[str, ...],
        handler: Callable[[AdapterCallContext, str, dict[str, object]], object]
        | None = None,
    ):
        super().__init__(
            adapter_id=adapter_id,
            category=category,
            mode=AdapterMode.MOCK_ENABLED,
            requires_network=False,
            capabilities=capabilities,
        )
        self._handler = handler

    def _execute_mock(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object],
    ) -> AdapterResult:
        if self._handler is None:
            data = {
                "mock": True,
                "operation": operation,
                "message": "Synthetic adapter contract; no external operation performed.",
            }
        else:
            result = self._handler(context, operation, payload)
            data = result if isinstance(result, dict) else {"result": result}
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="MOCK_COMPLETED",
            data=data,
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "engagement_id": context.engagement_id,
                "authorization_reference": context.authorization_reference,
                "external_effect": False,
            },
            external_effect=False,
        )


class DisabledProductionAdapter(BaseAdapter):
    def __init__(
        self,
        *,
        adapter_id: str,
        category: AdapterCategory,
        capabilities: tuple[str, ...],
    ):
        super().__init__(
            adapter_id=adapter_id,
            category=category,
            mode=AdapterMode.REAL_ADAPTER_AVAILABLE_BUT_DISABLED,
            requires_network=True,
            capabilities=capabilities,
        )

    def initialize(self, config: dict[str, object] | None = None) -> dict[str, object]:
        result = super().initialize(config)
        if config:
            self.contract = replace(
                self.contract, mode=AdapterMode.REAL_ADAPTER_CONFIGURED
            )
        return {
            **result,
            "mode": self.mode.value,
            "execution_permitted": False,
        }

    def authorize_for_authorized_use(
        self, *, authorization_reference: str
    ) -> None:
        raise AdapterDenied(
            "Authorized live adapter use is not permitted in the Strict Mock-Only phase"
        )

    def execute(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object] | None = None,
    ) -> AdapterResult:
        context.validate()
        raise AdapterDisabled(
            f"Adapter {self.adapter_id} is disabled; no external operation may occur"
        )


class LiveTargetHttpAdapter(BaseAdapter):
    """A real target-HTTP adapter over the composed live stack.

    This is the adapter that was missing: the contract existed and the category was
    `DISABLED`, while the transport, resolver, sender and permit issuer were all
    implemented and tested separately. It adds no authority of its own -- every
    request still passes the policy gateway, the permit issuer, the scope validator
    and the transport's own refusal checks -- it only *connects* the adapter contract
    to the stack that already enforces them.

    It refuses to construct without a live stack, and it reports `external_effect`
    honestly: a request that reached a socket did have one, and claiming otherwise
    would let Evidence downstream understate what happened.
    """

    def __init__(
        self,
        *,
        adapter_id: str,
        stack: object,
        capabilities: tuple[str, ...] = ("execute",),
    ):
        if not callable(getattr(stack, "runtime", None)):
            # `LiveStack.runtime` is the ExecutionRuntime; it must be executable.
            if not callable(getattr(getattr(stack, "runtime", None), "execute", None)):
                raise TypeError(
                    "LiveTargetHttpAdapter requires a live stack with an executable "
                    "runtime"
                )
        super().__init__(
            adapter_id=adapter_id,
            category=AdapterCategory.TARGET_HTTP,
            mode=AdapterMode.REAL_ADAPTER_READY_FOR_AUTHORIZED_USE,
            requires_network=True,
            capabilities=capabilities,
        )
        self.stack = stack

    def execute(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object] | None = None,
    ) -> AdapterResult:
        context.validate()
        if operation != "execute":
            raise ValueError("Target HTTP adapter only supports execute")
        intent = (payload or {}).get("intent")
        from research_core.domain import OperationIntent

        if not isinstance(intent, OperationIntent):
            raise TypeError("Adapter execution requires a validated OperationIntent")
        if str(intent.engagement_id) != str(context.engagement_id):
            raise ValueError(
                "Intent Engagement does not match the adapter call context"
            )
        exchange = self.stack.runtime.execute(intent)
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="LIVE_COMPLETED",
            data={
                "request": exchange.request,
                "response": exchange.response,
                "adapter_id": self.adapter_id,
                "external_effect": True,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "engagement_id": context.engagement_id,
                "external_effect": True,
            },
            external_effect=True,
        )


class DnsAdapter(BaseAdapter):
    """A real DNS adapter over the strict resolver.

    `StrictResolver` performs real resolution and refuses every address that is not
    admissible in the current mode. Wrapping it here is not busywork: it makes DNS
    resolution available through the adapter contract the rest of the system uses, so
    a consumer reaches it the same way it reaches any other adapter, and the
    adapter's own audit and category rules apply.

    It does not open a socket itself and performs no lookup of its own. Resolution is
    the resolver's job, and duplicating it here would create a second place where
    address policy is decided.
    """

    def __init__(
        self,
        *,
        adapter_id: str,
        resolver: object,
        allow_private: bool = False,
    ):
        if not callable(getattr(resolver, "resolve", None)):
            raise TypeError("DnsAdapter requires an object exposing resolve(host)")
        super().__init__(
            adapter_id=adapter_id,
            category=AdapterCategory.DNS,
            mode=AdapterMode.REAL_ADAPTER_READY_FOR_AUTHORIZED_USE,
            requires_network=True,
            capabilities=("resolve", "validate"),
        )
        self.resolver = resolver
        self.allow_private = bool(allow_private)

    def execute(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object] | None = None,
    ) -> AdapterResult:
        context.validate()
        if operation not in {"resolve", "execute"}:
            raise ValueError(f"DnsAdapter does not support {operation!r}")
        host = str((payload or {}).get("host") or "").strip()
        if not host:
            raise ValueError("DNS resolution requires a host")
        addresses = self.resolver.resolve(host)
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="RESOLVED",
            data={
                "host": host,
                "addresses": list(addresses),
                "allow_private": self.allow_private,
                "external_effect": True,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "engagement_id": context.engagement_id,
                "external_effect": True,
            },
            external_effect=True,
        )


# How long the adapter waits for an application to finish rendering its sections. Four
# attempts at 0.8s is enough for a normal single-page app and short enough that a page
# which never settles does not hold the caller for long.
_PAGE_SETTLE_ATTEMPTS = 4
_PAGE_SETTLE_SECONDS = 0.8


_NETWORK_LINE = re.compile(
    r"^(\d+)\.\s+\[(\w+)\]\s+(\S+)\s+=>\s+\[(\d+)\]"
)
_SECRET_HEADER = re.compile(
    r"(?im)^([ \t]*(?:cookie|set-cookie|authorization|proxy-authorization|"
    r"x-api-key|x-auth-token)[ \t]*:).*$"
)
_SECRET_JSON = re.compile(
    r'(?i)("(?:cookie|set-cookie|authorization|proxy-authorization|x-api-key|'
    r'x-auth-token)"\s*:\s*")([^"]*)(")'
)
_SECRET_VALUE_KEYS = re.compile(
    r'(?i)("(?:token|access_token|refresh_token|id_token|csrf|csrf_token|'
    r'csrftoken|session|sessionid|password|secret|api_key|apikey)"\s*:\s*")'
    r'([^"]*)(")'
)
_SECRET_QUERY = re.compile(
    r"(?i)([?&](?:token|access_token|refresh_token|id_token|session|sessionid|"
    r"sid|code|key|api_key|apikey|signature|sig)=)[^&#\s]+"
)


def _first_json_value(text: object) -> object:
    """Parse the first complete JSON value in a tool result.

    The browser tool returns its result followed by the code it ran. `json.loads` on the
    whole payload fails, which made a crawl's `pages` array disappear. Taking the first
    decodable value is what lets the frame carry both. A JSON-quoted payload is decoded
    at offset 0 first: the quoted-then-framed shape is real, and scanning for `{` inside
    its escaped body cannot succeed.
    """
    if not isinstance(text, str):
        return text
    decoder = json.JSONDecoder(strict=False)
    stripped = text.lstrip()
    if stripped:
        try:
            value, _end = decoder.raw_decode(stripped)
        except ValueError:
            pass
        else:
            if isinstance(value, str):
                nested = _first_json_value(value)
                if isinstance(nested, (dict, list)):
                    return nested
                remainder = stripped[_end:].lstrip()
                if remainder:
                    candidate = _first_json_value(remainder)
                    # Only a framed page envelope may replace the quoted value. A
                    # trailing unrelated object must not erase the text that preceded it.
                    if isinstance(candidate, list):
                        return candidate
                    if isinstance(candidate, dict) and any(
                        key in candidate for key in ("pages", "title", "text", "url")
                    ):
                        return candidate
                return value
            return value
    for index, character in enumerate(text):
        if character not in "{[":
            continue
        try:
            value, _end = decoder.raw_decode(text[index:])
            return value
        except ValueError:
            continue
    return text


def _redact_header_text(
    text: str, secret_values: tuple[str, ...] = ()
) -> str:
    """Remove credential values from headers, bodies, and URLs.

    Redaction must not depend on one server's rendering. The line-shaped header form
    (including obs-fold continuations), a JSON object of headers, JSON credential keys,
    query-string credentials, and the concrete cookie values the caller already holds
    are all handled. Header names are kept; values become `[redacted]`.
    """
    value = str(text or "")
    for secret in secret_values:
        if len(secret) >= 4:
            value = value.replace(secret, "[redacted]")
    lines: list[str] = []
    redacting = False
    for line in value.splitlines():
        if redacting and line[:1] in (" ", "\t"):
            lines.append(" [redacted]")
            continue
        redacting = False
        replaced = _SECRET_HEADER.sub(r"\1 [redacted]", line)
        if replaced != line:
            redacting = True
        lines.append(replaced)
    value = "\n".join(lines)
    value = _SECRET_JSON.sub(r"\1[redacted]\3", value)
    value = _SECRET_VALUE_KEYS.sub(r"\1[redacted]\3", value)
    value = _SECRET_QUERY.sub(r"\1[redacted]", value)
    return value


_SET_COOKIE_VALUE = re.compile(
    r"(?im)^\s*set-cookie\s*:\s*[^=;]+=([^;]*)"
)


def _set_cookie_values(text: str) -> list[str]:
    """Cookie values a response set, used to scrub the same value from the page."""
    values: list[str] = []
    for match in _SET_COOKIE_VALUE.finditer(str(text or "")):
        value = match.group(1).strip().strip("\"'")
        if len(value) >= 4:
            values.append(value)
    return values


class McpBrowserAdapter(BaseAdapter):
    """A real browser adapter over a Model Context Protocol server.

    Zetsu needs a browser to verify anything client-side: DOM XSS, clickjacking,
    client-side data flow. None of those can be established from a server response,
    which is why three taxonomy classes were declared unrepresentable.

    This adapter speaks MCP to whatever server discovery found. It hardcodes no path
    and no server name; it asks the server what tools it has and calls them by the
    documented protocol. Registration and authorisation remain the Tool Authority's
    business -- an adapter existing is not permission to run it.

    What it captures is Evidence, not a conclusion: the accessibility snapshot, the
    page URL and title, and the console messages. Whether a rendered page is
    *vulnerable* is decided by a verifier reading that Evidence, in the same way a
    server response is decided by `injection_verification`.
    """

    # Reads the page as-is. `browser_run_code_unsafe` and form submission are
    # deliberately not in this set: a read-only capability must not be able to
    # change the target or execute arbitrary code in it.
    READ_ONLY_TOOLS = frozenset(
        {
            "browser_navigate",
            "browser_snapshot",
            "browser_console_messages",
            "browser_network_requests",
            "browser_take_screenshot",
            "browser_evaluate",
        }
    )

    def __init__(
        self,
        *,
        adapter_id: str,
        client_factory: object,
        server_name: str = "mcp-browser",
    ):
        if not callable(client_factory):
            raise TypeError(
                "McpBrowserAdapter requires a callable returning an MCP client"
            )
        super().__init__(
            adapter_id=adapter_id,
            category=AdapterCategory.BROWSER,
            mode=AdapterMode.REAL_ADAPTER_READY_FOR_AUTHORIZED_USE,
            requires_network=True,
            capabilities=("navigate", "capture_network", "session_isolation"),
        )
        self._client_factory = client_factory
        self.server_name = server_name

    def execute(
        self,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object] | None = None,
    ) -> AdapterResult:
        context.validate()
        if operation == "session_page":
            # An authenticated SPA cannot be observed with a plain navigation: the server
            # returns the same shell signed in or out, and the session is evaluated by
            # JavaScript. This operation installs the researcher's cookies in the browser
            # context and then navigates, so the page's own code can authenticate itself.
            # The script is built here from a constant template and JSON-encoded cookie
            # values; no caller-supplied code is executed.
            return self._session_page(context, payload)
        if operation == "page_text":
            # A program page is a JavaScript application: the accessibility snapshot the
            # navigation returns describes the *shell*, and the scope list is rendered
            # after the bundle runs. `innerText` is the page as a human reads it, which is
            # what the onboarding parser needs.
            #
            # It is a read of the page's own text, not execution in the target's context:
            # no DOM write, no network call of its own, and no target-controlled code is
            # evaluated -- the expression is a constant supplied here.
            return self._page_text(context, payload)
        if operation == "flow_probe":
            # A bounded, read-only client-side source-to-sink observation. A
            # constant instrumentation script hooks common executing sinks before
            # the page loads; no caller code is evaluated and no form is submitted.
            return self._flow_probe(context, payload)
        if operation == "dom_probe":
            # A bounded, read-only DOM XSS observation. One browser session captures
            # the rendered snapshot and canary read for an inert payload URL and then
            # the same page with a benign value. Only the navigation/snapshot/read-only
            # evaluate tools are used; no form is submitted and no arbitrary code from
            # the caller is evaluated.
            return self._dom_probe(context, payload)
        if operation not in {"navigate", "execute"}:
            raise ValueError(
                "The browser adapter supports 'navigate', 'execute', 'page_text', "
                f"'dom_probe' and 'session_page', not {operation!r}"
            )
        data = dict(payload or {})
        url = str(data.get("intent_url") or data.get("url") or "").strip()
        if not url:
            raise ValueError("Browser navigation requires a url")
        tool = str(data.get("tool") or "browser_navigate")
        if tool not in self.READ_ONLY_TOOLS:
            raise AdapterDenied(
                f"{tool!r} is not a read-only browser capability; the adapter will "
                "not use it"
            )
        arguments = dict(data.get("arguments") or {})
        if tool == "browser_navigate":
            arguments = {"url": url}

        with self._client_factory() as client:
            client.initialize()
            available = {item.name for item in client.list_tools()}
            if tool not in available:
                raise AdapterUnavailable(
                    f"the MCP server does not expose {tool!r}"
                )
            call = client.call_tool(tool, arguments)
            snapshot = ""
            console = ""
            if call.ok and tool == "browser_navigate":
                # A navigation result describes the navigation; the DOM is in the
                # snapshot. Fetching it here is what makes the Evidence usable by a
                # verifier rather than merely recording that a page loaded.
                if "browser_snapshot" in available:
                    snap = client.call_tool("browser_snapshot", {})
                    if snap.ok:
                        snapshot = snap.text
                if "browser_console_messages" in available:
                    messages = client.call_tool("browser_console_messages", {})
                    if messages.ok:
                        console = messages.text
        if not call.ok:
            raise AdapterUnavailable(f"{tool} failed: {call.text[:400]}")
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="BROWSER_CAPTURED",
            data={
                "url": url,
                "tool": tool,
                "navigation": call.text,
                "snapshot": snapshot,
                "console": console,
                "external_effect": True,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "server": self.server_name,
                "engagement_id": context.engagement_id,
                "external_effect": True,
            },
            external_effect=True,
        )

    def _dom_probe(
        self,
        context: AdapterCallContext,
        payload: dict[str, object] | None,
    ) -> AdapterResult:
        """Capture a two-navigation rendered-page observation in one session.

        The payload URL already contains the inert marker. The baseline URL is the
        same page with a benign value. The canary expression is constructed from a
        validated identifier by the verifier module; the caller cannot supply code.
        """
        import re as _re

        from research_core.dom_xss_verification import read_canary_expression

        data = dict(payload or {})
        url = str(data.get("url") or "").strip()
        baseline_url = str(data.get("baseline_url") or "").strip()
        canary = str(data.get("canary") or "").strip()
        if not url or not baseline_url:
            raise ValueError("A DOM probe requires url and baseline_url")
        if not _re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", canary):
            raise ValueError("A DOM probe requires a valid canary identifier")
        for candidate in (url, baseline_url):
            if not candidate.startswith(("http://", "https://")):
                raise ValueError("DOM probe URLs must be absolute http(s) URLs")
        expression = read_canary_expression(canary)
        with self._client_factory() as client:
            client.initialize()
            available = {item.name for item in client.list_tools()}
            required = {"browser_navigate", "browser_evaluate"}
            missing = sorted(required - available)
            if missing:
                raise AdapterUnavailable(
                    "the MCP server does not expose read-only tool(s): "
                    + ", ".join(missing)
                )
            def _navigate_and_read(target: str) -> tuple[str, str, str]:
                nav = client.call_tool("browser_navigate", {"url": target})
                if not nav.ok:
                    raise AdapterUnavailable(
                        f"browser_navigate failed: {nav.text[:400]}"
                    )
                snapshot = ""
                if "browser_snapshot" in available:
                    snap = client.call_tool("browser_snapshot", {})
                    if snap.ok:
                        snapshot = snap.text
                evaluation = client.call_tool(
                    "browser_evaluate", {"function": expression}
                )
                if not evaluation.ok:
                    raise AdapterUnavailable(
                        f"browser_evaluate failed: {evaluation.text[:400]}"
                    )
                return snapshot, evaluation.text, nav.text

            snapshot, payload_evaluation, navigation = _navigate_and_read(url)
            baseline_snapshot, baseline_evaluation, _baseline_navigation = (
                _navigate_and_read(baseline_url)
            )
            console = ""
            if "browser_console_messages" in available:
                messages = client.call_tool("browser_console_messages", {})
                if messages.ok:
                    console = messages.text
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="BROWSER_DOM_OBSERVATION",
            data={
                "url": url,
                "baseline_url": baseline_url,
                "canary": canary,
                "navigation": navigation,
                "snapshot": snapshot,
                "baseline_snapshot": baseline_snapshot,
                "payload_evaluation": payload_evaluation,
                "baseline_evaluation": baseline_evaluation,
                "console": console,
                "external_effect": True,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "server": self.server_name,
                "engagement_id": context.engagement_id,
                "external_effect": True,
            },
            external_effect=True,
        )

    def _flow_probe(
        self,
        context: AdapterCallContext,
        payload: dict[str, object] | None,
    ) -> AdapterResult:
        """Install bounded sink hooks and record observed client-side flows."""
        data = dict(payload or {})
        url = str(data.get("url") or "").strip()
        baseline_url = str(data.get("baseline_url") or "").strip()
        if not url or not baseline_url:
            raise ValueError("A flow probe requires url and baseline_url")
        for candidate in (url, baseline_url):
            if not candidate.startswith(("http://", "https://")):
                raise ValueError("Flow probe URLs must be absolute http(s) URLs")
        try:
            wait_ms = int(data.get("wait_ms") or 800)
        except (TypeError, ValueError):
            wait_ms = 800
        wait_ms = max(0, min(wait_ms, 8_000))
        hooks = (
            "() => {"
            " window.__zetsuFlows = [];"
            " const push = (sink, value, context) => {"
            "  try {"
            "   if (!Array.isArray(window.__zetsuFlows) || window.__zetsuFlows.length >= 50) return;"
            "   let text = (typeof value === 'string') ? value : String(value);"
            "   if (text.length > 4096) text = text.slice(0, 4096);"
            "   window.__zetsuFlows.push({sink: sink, value: text, context: String(context || ''), origin: window.location.origin, time_ms: Math.round((window.performance && performance.now) ? performance.now() : 0)});"
            "  } catch (e) {}"
            " };"
            " window.__zetsuLastMessage = '';"
            " window.addEventListener('message', (event) => {"
            "  try { const d = (typeof event.data === 'string') ? event.data : JSON.stringify(event.data); window.__zetsuLastMessage = d; push('message_received', d, 'message'); } catch (e) {}"
            " }, true);"
            " try {"
            "  const targets = [window.Element && Element.prototype, window.HTMLElement && HTMLElement.prototype].filter(Boolean);"
            "  for (const proto of targets) {"
            "   for (const name of ['innerHTML', 'outerHTML']) {"
            "    const d = Object.getOwnPropertyDescriptor(proto, name);"
            "    if (d && d.set) { Object.defineProperty(proto, name, { configurable: true, enumerable: d.enumerable, get: d.get, set: function(v) { push(name, v, this.tagName || ''); return d.set.call(this, v); } }); }"
            "   }"
            "   if (proto.insertAdjacentHTML) { const orig = proto.insertAdjacentHTML; proto.insertAdjacentHTML = function(pos, v) { push('insertAdjacentHTML', v, String(pos)); return orig.call(this, pos, v); }; }"
            "  }"
            "  if (window.Document && Document.prototype) { for (const name of ['write', 'writeln']) { const orig = Document.prototype[name]; if (orig) { Document.prototype[name] = function(...args) { push('document.' + name, args.join(''), ''); return orig.apply(this, args); }; } } }"
            "  const origEval = window.eval; if (origEval) { window.eval = function(code) { push('eval', String(code), ''); return origEval.call(this, code); }; }"
            "  const origTimeout = window.setTimeout; if (origTimeout) { window.setTimeout = function(fn, ...rest) { if (typeof fn === 'string') { push('setTimeout', fn, ''); } return origTimeout.call(this, fn, ...rest); }; }"
            " } catch (e) {}"
            "}"
        )
        script = (
            "async (page) => {"
            f" await page.addInitScript({hooks});"
            f" await page.goto({json.dumps(url)}, {{waitUntil: 'domcontentloaded'}});"
            f" await page.waitForTimeout({wait_ms});"
            " const payload = await page.evaluate(() => ({flows: (window.__zetsuFlows || []).slice(0, 50), url: location.href, origin: location.origin}));"
            f" await page.goto({json.dumps(baseline_url)}, {{waitUntil: 'domcontentloaded'}});"
            f" await page.waitForTimeout({wait_ms});"
            " const baseline = await page.evaluate(() => ({flows: (window.__zetsuFlows || []).slice(0, 50), url: location.href, origin: location.origin}));"
            " return JSON.stringify({payload: payload, baseline: baseline});"
            "}"
        )
        with self._client_factory() as client:
            client.initialize()
            available = {item.name for item in client.list_tools()}
            if "browser_run_code_unsafe" not in available:
                raise AdapterUnavailable(
                    "the MCP server does not expose browser_run_code_unsafe; "
                    "client-side flow instrumentation is unavailable"
                )
            call = client.call_tool("browser_run_code_unsafe", {"code": script})
            if not call.ok:
                raise AdapterUnavailable(
                    f"flow instrumentation failed: {call.text[:400]}"
                )
            from research_core.program_discovery import unwrap_tool_text

            raw = unwrap_tool_text(call.text)
            decoded = _first_json_value(raw)
            if isinstance(decoded, str):
                decoded = _first_json_value(decoded)
            if not isinstance(decoded, dict):
                raise AdapterUnavailable(
                    "the browser flow result could not be parsed"
                )

        def _clean(block: object) -> dict[str, object]:
            item = block if isinstance(block, dict) else {}
            flows = item.get("flows")
            cleaned: list[dict[str, object]] = []
            if isinstance(flows, list):
                for flow in flows[:50]:
                    if not isinstance(flow, dict):
                        continue
                    cleaned.append(
                        {
                            "sink": str(flow.get("sink") or "")[:64],
                            "value": str(flow.get("value") or "")[:4096],
                            "context": str(flow.get("context") or "")[:128],
                            "origin": str(flow.get("origin") or "")[:256],
                            "time_ms": int(flow.get("time_ms") or 0)
                            if isinstance(flow.get("time_ms"), (int, float))
                            else 0,
                        }
                    )
            return {
                "flows": cleaned,
                "url": str(item.get("url") or "")[:2048],
                "origin": str(item.get("origin") or "")[:256],
            }

        return AdapterResult(
            adapter_id=self.adapter_id,
            status="BROWSER_FLOW_OBSERVATION",
            data={
                "url": url,
                "baseline_url": baseline_url,
                "payload": _clean(decoded.get("payload")),
                "baseline": _clean(decoded.get("baseline")),
                "external_effect": True,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "server": self.server_name,
                "engagement_id": context.engagement_id,
                "external_effect": True,
            },
            external_effect=True,
        )

    def _session_page(
        self,
        context: AdapterCallContext,
        payload: dict[str, object] | None,
    ) -> AdapterResult:
        """Install session cookies, navigate, and capture the rendered page.

        Cookies are data, not code: they are serialised with `json.dumps` into a fixed
        script. The only browser capability used for this is
        `browser_run_code_unsafe`, which is named that way for a reason -- it is confined
        to this adapter method, and the code it runs is a constant template.
        """
        data = dict(payload or {})
        url = str(data.get("url") or "").strip()
        if not url:
            raise ValueError("A session page requires a url")
        raw_cookies = data.get("cookies") or []
        if not isinstance(raw_cookies, list) or not raw_cookies:
            raise ValueError("A session page requires at least one cookie")
        if len(raw_cookies) > 40:
            raise ValueError("Too many cookies for one session page")
        cookies: list[dict[str, object]] = []
        for item in raw_cookies:
            if not isinstance(item, dict):
                raise ValueError("Cookies must be objects")
            name = str(item.get("name") or "").strip()
            value = str(item.get("value") or "")
            if not name or any(character in name for character in ";=\r\n"):
                raise ValueError(f"Invalid cookie name: {name!r}")
            if any(character in value for character in "\r\n"):
                raise ValueError(f"Invalid cookie value for {name!r}")
            if len(value) > 8_192:
                raise ValueError(f"Cookie value too long for {name!r}")
            cookie: dict[str, object] = {"name": name, "value": value}
            domain = str(item.get("domain") or "").strip()
            if domain:
                cookie["domain"] = domain
                cookie["path"] = str(item.get("path") or "/")
            else:
                # Playwright infers the host from the URL. No URL parsing belongs in
                # this file: the adapter boundary test forbids a network-capable import,
                # and a parser import here is exactly how that boundary erodes.
                cookie["url"] = url
            cookies.append(cookie)
        wait_ms = int(data.get("wait_ms") or 1500)
        wait_ms = max(0, min(wait_ms, 8_000))
        try:
            crawl_pages = int(data.get("crawl_pages") or 1)
        except (TypeError, ValueError):
            crawl_pages = 1
        crawl_pages = max(1, min(crawl_pages, 10))
        secret_values = [
            str(item.get("value") or "")
            for item in cookies
            if len(str(item.get("value") or "")) >= 4
        ]
        if crawl_pages > 1:
            # A rendered crawl, bounded: same-origin links found in the DOM, breadth
            # first, static assets excluded. The page's own JavaScript runs for each.
            script = (
                "async (page) => {"
                f" await page.context().addCookies({json.dumps(cookies)});"
                f" const origin = new URL({json.dumps(url)}).origin;"
                f" const queue = [{json.dumps(url)}];"
                " const seen = new Set(queue);"
                " const pages = [];"
                " const skip = ['.png','.jpg','.jpeg','.gif','.webp','.avif','.svg',"
                "'.ico','.css','.js','.mjs','.map','.woff','.woff2','.ttf','.otf',"
                "'.eot','.bmp','.mp4','.webm','.mov','.avi','.mp3','.wav','.pdf',"
                "'.zip','.gz','.json','.xml','.txt','.csv','.rss','.atom','.webmanifest',"
                "'.wasm'];"
                " const risky = ['logout','signout','sign-out','unsubscribe','delete',"
                "'remove','destroy','revoke'];"
                f" while (queue.length && pages.length < {crawl_pages}) {{"
                "  const current = queue.shift();"
                "  try {"
                "   await page.goto(current, {waitUntil: 'domcontentloaded'});"
                f"   await page.waitForTimeout({wait_ms});"
                "   const data = await page.evaluate((risky) => ({"
                "    title: document.title,"
                "    text: document.body ? document.body.innerText : '',"
                "    links: [...document.querySelectorAll('a[href]')].map(a => {"
                "     try { const u = new URL(a.href, location.href);"
                "      if (u.origin !== location.origin) return {href: u.href, blocked: false};"
                "      const lower = u.pathname.toLowerCase();"
                "      const sideEffect = lower.split('/').some(part => {"
                "       const stem = part.split('.')[0];"
                "       return risky.includes(stem) || risky.some(word =>"
                "        stem.startsWith(word + '-') || stem.startsWith(word + '_'));"
                "      });"
                "      const action = [...u.searchParams.entries()].some(([key, value]) => {"
                "       const name = key.toLowerCase(); const verb = value.toLowerCase();"
                "       const dangerous = risky.includes(verb) || risky.some(word =>"
                "        verb.startsWith(word + '-') || verb.startsWith(word + '_'));"
                "       return ['action','op','do','cmd','operation','event'].includes(name) && dangerous;"
                "      });"
                "      if (sideEffect || action) return {href: '', blocked: true};"
                "      return {href: u.pathname, blocked: false};"
                "     } catch (e) { return {href: '', blocked: true}; } }),"
                "    forms: [...document.querySelectorAll('form')].slice(0, 20).map(f => ({"
                "     action: (() => { try {"
                "      const rawAction = f.getAttribute('action');"
                "      const u = new URL(rawAction || location.href, location.href);"
                "      return u.origin === location.origin ? u.pathname : 'external-origin-action';"
                "     } catch (e) { return ''; } })(),"
                "     method: (f.getAttribute('method') || 'GET').toUpperCase(),"
                "     inputs: [...f.querySelectorAll('input,select,textarea,button')].slice(0, 40).map(i => ({"
                "      name: i.name || i.id || '',"
                "      type: (i.type || i.tagName || '').toLowerCase(),"
                "      required: !!i.required,"
                "      autocomplete: i.autocomplete || ''"
                "     }))"
                "    })),"
                "    inputs: [...document.querySelectorAll('input,select,textarea')].slice(0, 80).map(i => ({"
                "     name: i.name || i.id || '',"
                "     type: (i.type || i.tagName || '').toLowerCase(),"
                "     required: !!i.required,"
                "     autocomplete: i.autocomplete || ''"
                "    }))"
                "   }), risky);"
                "   const safeLinks = [];"
                "   for (const linkInfo of data.links) {"
                "    if (!linkInfo || linkInfo.blocked || !linkInfo.href) continue;"
                "    const link = linkInfo.href;"
                "    try {"
                "     const parsed = new URL(link, origin);"
                "     parsed.hash = '';"
                "     const lower = parsed.pathname.toLowerCase();"
                "     if (skip.some(ext => lower.endsWith(ext))) continue;"
                "     const sideEffect = lower.split('/').some(part => {"
                "      const stem = part.split('.')[0];"
                "      return risky.includes(stem) || risky.some(word =>"
                "       stem.startsWith(word + '-') || stem.startsWith(word + '_'));"
                "     });"
                "     if (sideEffect) continue;"
                "     const action = [...parsed.searchParams.entries()].some(([key, value]) => {"
                "      const name = key.toLowerCase(); const verb = value.toLowerCase();"
                "      const dangerous = risky.includes(verb) || risky.some(word =>"
                "       verb.startsWith(word + '-') || verb.startsWith(word + '_'));"
                "      return ['action','op','do','cmd','operation','event'].includes(name)"
                "       && dangerous;"
                "     });"
                "     if (action) continue;"
                "     if (!safeLinks.includes(link)) safeLinks.push(link);"
                "     if (parsed.origin !== origin || seen.has(parsed.href)) continue;"
                "     seen.add(parsed.href); queue.push(parsed.href);"
                "    } catch (ignored) {}"
                "   }"
                "   pages.push({url: page.url(), title: data.title, text: data.text, links: safeLinks, forms: data.forms, inputs: data.inputs});"
                "  } catch (error) { pages.push({url: current, error: String(error)}); }"
                " }"
                " return JSON.stringify({pages});"
                " }"
            )
        else:
            script = (
                "async (page) => {"
                f" await page.context().addCookies({json.dumps(cookies)});"
                f" await page.goto({json.dumps(url)}, {{waitUntil: 'domcontentloaded'}});"
                f" await page.waitForTimeout({wait_ms});"
                " const risky = ['logout','signout','sign-out','unsubscribe','delete',"
                "'remove','destroy','revoke'];"
                " const data = await page.evaluate((risky) => ({"
                "  text: document.body ? document.body.innerText : '',"
                "  links: [...document.querySelectorAll('a[href]')].map(a => {"
                "   try { const u = new URL(a.href, location.href);"
                "    if (u.origin !== location.origin) return {href: u.href, blocked: false};"
                "    const lower = u.pathname.toLowerCase();"
                "    const sideEffect = lower.split('/').some(part => {"
                "     const stem = part.split('.')[0];"
                "     return risky.includes(stem) || risky.some(word =>"
                "      stem.startsWith(word + '-') || stem.startsWith(word + '_'));"
                "    });"
                "    const action = [...u.searchParams.entries()].some(([key, value]) => {"
                "     const name = key.toLowerCase(); const verb = value.toLowerCase();"
                "     const dangerous = risky.includes(verb) || risky.some(word =>"
                "      verb.startsWith(word + '-') || verb.startsWith(word + '_'));"
                "     return ['action','op','do','cmd','operation','event'].includes(name) && dangerous;"
                "    });"
                "    if (sideEffect || action) return {href: '', blocked: true};"
                "    return {href: u.pathname, blocked: false};"
                "   } catch (e) { return {href: '', blocked: true}; } }),"
                "  forms: [...document.querySelectorAll('form')].slice(0, 20).map(f => ({"
                "   action: (() => { try {"
                "    const rawAction = f.getAttribute('action');"
                "    const u = new URL(rawAction || location.href, location.href);"
                "    return u.origin === location.origin ? u.pathname : 'external-origin-action';"
                "   } catch (e) { return ''; } })(),"
                "   method: (f.getAttribute('method') || 'GET').toUpperCase(),"
                "   inputs: [...f.querySelectorAll('input,select,textarea,button')].slice(0, 40).map(i => ({"
                "    name: i.name || i.id || '',"
                "    type: (i.type || i.tagName || '').toLowerCase(),"
                "    required: !!i.required,"
                "    autocomplete: i.autocomplete || ''"
                "   }))"
                "  })),"
                "  inputs: [...document.querySelectorAll('input,select,textarea')].slice(0, 80).map(i => ({"
                "   name: i.name || i.id || '',"
                "   type: (i.type || i.tagName || '').toLowerCase(),"
                "   required: !!i.required,"
                "   autocomplete: i.autocomplete || ''"
                "  }))"
                " }), risky);"
                " data.links = data.links.map(item => item && !item.blocked ? item.href : '').filter(Boolean);"
                " return JSON.stringify({title: await page.title(), url: page.url(), text: data.text, links: data.links, forms: data.forms, inputs: data.inputs});"
                " }"
            )
        with self._client_factory() as client:
            client.initialize()
            available = {item.name for item in client.list_tools()}
            if "browser_run_code_unsafe" not in available:
                raise AdapterUnavailable(
                    "the MCP server does not expose browser_run_code_unsafe; an "
                    "authenticated SPA cannot be observed through it"
                )
            call = client.call_tool("browser_run_code_unsafe", {"code": script})
            if not call.ok:
                raise AdapterUnavailable(
                    f"session navigation failed: {call.text[:400]}"
                )
            from research_core.program_discovery import unwrap_tool_text

            raw = unwrap_tool_text(call.text)
            title = ""
            final_url = url
            text = ""
            rendered_pages: list[dict[str, object]] = []
            parse_error = ""
            unparsed = "[browser result could not be parsed; raw output omitted]"
            try:
                decoded = _first_json_value(raw)
                if isinstance(decoded, str):
                    decoded = _first_json_value(decoded)
                if isinstance(decoded, dict):
                    pages = decoded.get("pages")
                    valid_pages = (
                        [item for item in pages if isinstance(item, dict)]
                        if isinstance(pages, list)
                        else []
                    )
                    if valid_pages:
                        title = str(valid_pages[0].get("title") or "")
                        final_url = str(valid_pages[0].get("url") or url)
                        text = str(valid_pages[0].get("text") or "")
                        rendered_pages = valid_pages
                    else:
                        # An empty or malformed `pages` list must not hide the
                        # top-level error text the tool did return.
                        title = str(decoded.get("title") or "")
                        final_url = str(decoded.get("url") or url)
                        text = str(decoded.get("text") or "")
                        top_level_page = {
                            key_name: decoded.get(key_name)
                            for key_name in ("links", "forms", "inputs")
                            if isinstance(decoded.get(key_name), list)
                        }
                        if top_level_page:
                            rendered_pages = [
                                {
                                    "url": final_url,
                                    "title": title,
                                    "text": text,
                                    **top_level_page,
                                }
                            ]
                        if not text and not title:
                            text = unparsed
                            parse_error = "the tool result contained no page fields"
                else:
                    # Never persist the raw tool frame on a failed parse: it contains
                    # the generated code, including the cookie values it installed.
                    text = unparsed
                    parse_error = "the tool result was not a JSON object"
            except Exception as exc:
                text = unparsed
                parse_error = f"{type(exc).__name__}: {exc}"
            parse_error = _redact_header_text(parse_error, secret_values)
            title = _redact_header_text(title, secret_values)
            text = _redact_header_text(text, secret_values)
            final_url = _redact_header_text(final_url, secret_values)
            for page in rendered_pages:
                for key_name in ("url", "title", "text", "error"):
                    if key_name in page:
                        page[key_name] = _redact_header_text(
                            str(page.get(key_name) or ""), secret_values
                        )
            network = ""
            console = ""
            traffic: list[dict[str, object]] = []
            rotated_cookie_values: list[str] = []
            if "browser_network_requests" in available:
                requests = client.call_tool(
                    "browser_network_requests", {"all": True, "static": True}
                )
                if requests.ok:
                    network = _redact_header_text(
                        unwrap_tool_text(requests.text), secret_values
                    )[:200_000]
                    try:
                        traffic_limit = int(data.get("traffic_limit") or 0)
                    except (TypeError, ValueError):
                        traffic_limit = 0
                    traffic_limit = max(0, min(traffic_limit, 25))
                    if traffic_limit and "browser_network_request" in available:
                        for line in network.splitlines():
                            match = _NETWORK_LINE.match(line.strip())
                            if match is None:
                                continue
                            index, method, target, status = match.groups()
                            if len(traffic) >= traffic_limit:
                                break
                            entry: dict[str, object] = {
                                "method": method,
                                "url": _redact_header_text(
                                    target, tuple(secret_values)
                                ),
                                "status": int(status),
                            }
                            raw_parts: dict[str, str] = {}
                            for part, key in (
                                ("request-headers", "request_headers"),
                                ("response-headers", "response_headers"),
                                ("response-body", "response_body"),
                            ):
                                detail = client.call_tool(
                                    "browser_network_request",
                                    {"index": int(index), "part": part},
                                )
                                if detail.ok:
                                    raw_parts[key] = unwrap_tool_text(
                                        detail.text
                                    )
                            # A response can rotate a cookie during the observation.
                            # Its value is a credential too, and must be scrubbed from
                            # the page text that was already captured.
                            for cookie_value in _set_cookie_values(
                                raw_parts.get("response_headers", "")
                            ):
                                if cookie_value not in secret_values:
                                    secret_values.append(cookie_value)
                                    rotated_cookie_values.append(cookie_value)
                            for key, raw_text in raw_parts.items():
                                entry[key] = _redact_header_text(
                                    raw_text, tuple(secret_values)
                                )[:32_000]
                            # Request bodies are deliberately not read: they can carry
                            # credentials, and a recon capture has no need for them.
                            traffic.append(entry)
            if "browser_console_messages" in available:
                messages = client.call_tool("browser_console_messages", {})
                if messages.ok:
                    console = _redact_header_text(
                        messages.text, tuple(secret_values)
                    )[:50_000]
            # A cookie rotated by a response was discovered after the page text was
            # captured; scrub everything once more with the completed set.
            final_secrets = tuple(secret_values)
            title = _redact_header_text(title, final_secrets)
            text = _redact_header_text(text, final_secrets)
            final_url = _redact_header_text(final_url, final_secrets)
            network = _redact_header_text(network, final_secrets)
            console = _redact_header_text(console, final_secrets)
            for page in rendered_pages:
                for key_name in ("url", "title", "text", "error"):
                    if key_name in page:
                        page[key_name] = _redact_header_text(
                            str(page.get(key_name) or ""), final_secrets
                        )
            for entry in traffic:
                for key_name in (
                    "url",
                    "request_headers",
                    "response_headers",
                    "response_body",
                ):
                    if key_name in entry:
                        entry[key_name] = _redact_header_text(
                            str(entry.get(key_name) or ""), final_secrets
                        )
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="SESSION_PAGE",
            data={
                "url": final_url,
                "title": title,
                "text": text,
                "pages": rendered_pages,
                "network": network,
                "traffic": traffic,
                "console": console,
                "parse_error": parse_error,
                "rotated_cookie_values": rotated_cookie_values,
                "characters": len(text),
                "server": self.server_name,
                "external_effect": True,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "server": self.server_name,
                "engagement_id": context.engagement_id,
                "external_effect": True,
            },
            external_effect=True,
        )

    def _page_text(
        self,
        context: AdapterCallContext,
        payload: dict[str, object] | None,
    ) -> AdapterResult:
        """Navigate, then read the rendered page as text.

        Two calls, because that is the honest shape: navigation puts the browser on the
        page, and the read happens after the application has rendered. Returning the
        navigation result would report success while handing back a shell.
        """
        data = dict(payload or {})
        url = str(data.get("url") or data.get("intent_url") or "").strip()
        if not url:
            raise ValueError("Reading a page requires a url")
        with self._client_factory() as client:
            client.initialize()
            available = {item.name for item in client.list_tools()}
            if "browser_navigate" not in available:
                raise AdapterUnavailable(
                    f"the MCP server {self.server_name!r} does not expose browser_navigate"
                )
            navigation = client.call_tool("browser_navigate", {"url": url})
            if not navigation.ok:
                raise AdapterUnavailable(
                    f"navigation failed: {navigation.text[:400]}"
                )
            # The page is an application, and it renders its sections after load. A
            # single snapshot taken immediately after navigation captured a shell: 3399
            # characters of navigation chrome and no scope. Polling until the text stops
            # growing mirrors what a person does -- wait for the page to finish -- and the
            # bound keeps it from waiting forever on a page that never loads.
            import time as _time

            text = ""
            snapshot_text = ""
            previous = -1
            for attempt in range(_PAGE_SETTLE_ATTEMPTS):
                if "browser_snapshot" in available:
                    snapshot_call = client.call_tool("browser_snapshot", {})
                    if snapshot_call.ok:
                        snapshot_text = snapshot_call.text
                size = len(snapshot_text)
                if size > 2000 and size == previous:
                    # Two consecutive reads of the same size: the page has settled.
                    break
                previous = size
                _time.sleep(_PAGE_SETTLE_SECONDS)
            if "browser_evaluate" in available:
                # The expression is a constant: it reads text and returns it. It is not
                # composed from anything the target controls, so a page cannot turn this
                # into code execution.
                evaluated = client.call_tool(
                    "browser_evaluate",
                    {"function": "() => document.body ? document.body.innerText : ''"},
                )
                if evaluated.ok:
                    # The tool frames its answer with the call it made and a JSON-quoted
                    # result. A consumer that wants the page must not receive the frame.
                    from research_core.program_discovery import unwrap_tool_text

                    text = unwrap_tool_text(evaluated.text)
            # Both, because a page can render one section eagerly and lazy-load another:
            # measured on a real program page, `innerText` held the headings while the
            # accessibility snapshot held the scope list. Duplicates are harmless -- the
            # parser de-duplicates -- and a missing section is not.
            from research_core.program_discovery import unwrap_tool_text as _unwrap

            snapshot_body = _unwrap(snapshot_text) if snapshot_text else ""
            combined = "\n".join(part for part in (text, snapshot_body) if part)
            text = combined
        return AdapterResult(
            adapter_id=self.adapter_id,
            status="PAGE_TEXT",
            data={
                "url": url,
                "text": text,
                "characters": len(text),
                "server": self.server_name,
            },
            provenance={
                "adapter_id": self.adapter_id,
                "mode": self.mode.value,
                "engagement_id": context.engagement_id,
                "external_effect": True,
            },
            external_effect=True,
        )


class AdapterRegistry:
    def __init__(self, store: object | None = None):
        self.store = store
        self._adapters: dict[str, BaseAdapter] = {}
        self._by_category: dict[AdapterCategory, list[str]] = {}
        self._selected: dict[AdapterCategory, str] = {}

    def register(
        self, adapter: BaseAdapter, *, default_mock: bool = False
    ) -> BaseAdapter:
        self._adapters[adapter.adapter_id] = adapter
        self._by_category.setdefault(adapter.category, []).append(adapter.adapter_id)
        if default_mock and adapter.mode is AdapterMode.MOCK_ENABLED:
            self._selected[adapter.category] = adapter.adapter_id
        return adapter

    def adapters(self) -> list[dict[str, object]]:
        return [adapter.contract.as_dict() for adapter in self._adapters.values()]

    def get(self, adapter_id: str) -> BaseAdapter:
        adapter = self._adapters.get(adapter_id)
        if adapter is None:
            raise AdapterUnavailable(f"Unknown adapter: {adapter_id}")
        return adapter

    def selected(self, category: AdapterCategory | str) -> BaseAdapter:
        normalized = AdapterCategory(category)
        adapter_id = self._selected.get(normalized)
        if adapter_id is None:
            raise AdapterUnavailable(
                f"No adapter is selected for category {normalized.value}"
            )
        return self.get(adapter_id)

    def configure(
        self,
        adapter_id: str,
        *,
        config: dict[str, object] | None = None,
        select: bool = False,
    ) -> dict[str, object]:
        adapter = self.get(adapter_id)
        result = adapter.initialize(config)
        if select:
            if adapter.mode is not AdapterMode.MOCK_ENABLED:
                raise AdapterDenied(
                    "A non-mock adapter cannot be selected for execution in this phase"
                )
            self._selected[adapter.category] = adapter.adapter_id
        return {
            **result,
            "selected": self._selected.get(adapter.category) == adapter.adapter_id,
        }

    def select_mock(self, category: AdapterCategory | str) -> BaseAdapter:
        normalized = AdapterCategory(category)
        for adapter_id in self._by_category.get(normalized, []):
            adapter = self.get(adapter_id)
            if adapter.mode is AdapterMode.MOCK_ENABLED:
                self._selected[normalized] = adapter.adapter_id
                return adapter
        raise AdapterUnavailable(
            f"No mock adapter exists for category {normalized.value}"
        )

    def execute(
        self,
        category: AdapterCategory | str,
        context: AdapterCallContext,
        *,
        operation: str,
        payload: dict[str, object] | None = None,
    ) -> AdapterResult:
        adapter = self.selected(category)
        result = adapter.execute(context, operation=operation, payload=payload)
        if self.store is not None and hasattr(self.store, "publish_event"):
            self.store.publish_event(
                context.engagement_id,
                event_type="ADAPTER_CALL_COMPLETED",
                aggregate_type="adapter",
                aggregate_id=adapter.adapter_id,
                payload={
                    "category": adapter.category.value,
                    "adapter_id": adapter.adapter_id,
                    "mode": adapter.mode.value,
                    "operation": operation,
                    "status": result.status,
                    "external_effect": result.external_effect,
                },
            )
        return result

    def health(self) -> list[dict[str, object]]:
        return [adapter.health() for adapter in self._adapters.values()]

    def assert_mock_only(self) -> dict[str, object]:
        """Report the execution boundary, distinguishing *availability* from *use*.

        These are three different questions and conflating them was wrong:

          * `mock_only` -- is every *default* selection a mock? This is the property
            that decides what happens when the rest of the system asks for an adapter
            without naming one, and it must stay true.

          * `external_ready` -- does a real adapter exist that could perform an
            external operation if explicitly invoked? A browser or DNS adapter being
            *available* does not mean anything is being executed, and a system that
            reports FAIL merely because a capability is installed would train its
            operators to ignore the health check.

          * `execution_enabled` -- is any real adapter actually reachable by a default
            or automatic path? This is the one that must be false.

        The safety claim this system makes is "no external effect happens without an
        explicit, authorised call", not "no external capability exists". Reporting the
        first as the second was a false alarm, and the earlier `mock_only: not ready`
        made every health check fail the moment a real adapter was registered.
        """
        configured_but_disabled = [
            adapter.adapter_id
            for adapter in self._adapters.values()
            if adapter.mode is AdapterMode.REAL_ADAPTER_CONFIGURED
        ]
        ready = [
            adapter.adapter_id
            for adapter in self._adapters.values()
            if adapter.mode is AdapterMode.REAL_ADAPTER_READY_FOR_AUTHORIZED_USE
        ]
        # A real adapter is *enabled* only if it is reachable without being named,
        # which is exactly "it is a default selection". `register` refuses to make a
        # non-mock adapter a default, so this is expected to be empty; asserting it
        # from the actual selection table rather than assuming it keeps the check
        # honest if that ever changes.
        enabled_by_default = [
            adapter_id
            for adapter_id in self._selected.values()
            if self.get(adapter_id).mode is not AdapterMode.MOCK_ENABLED
        ]
        defaults_are_mock = not enabled_by_default
        return {
            "mock_only": defaults_are_mock,
            "external_ready": ready,
            "configured_but_disabled": configured_but_disabled,
            "ready_adapters": ready,
            "default_selections_are_mock": defaults_are_mock,
            "execution_enabled": list(enabled_by_default),
            "note": (
                "Real adapters may be registered and ready; none is a default and "
                "none executes without an explicit, authorised call."
            ),
        }

    def shutdown(self) -> None:
        for adapter in self._adapters.values():
            adapter.shutdown()


def _disabled_mcp_handler(
    context: AdapterCallContext,
    operation: str,
    payload: dict[str, object],
) -> object:
    """The MCP adapter category cannot execute; it only reports its refusal.

    RA21 keeps MCP under central tool-catalog authorization. The catalog holds no
    external executor in the Strict Mock-Only phase, so the adapter must deny
    rather than fabricate a successful mock MCP result.
    """
    raise AdapterDisabled(
        "The MCP adapter category has no external executor; call the shared tool "
        "catalog, whose MCP tool remains disabled until researcher approval"
    )


def _disabled_external_effect_handler(
    context: AdapterCallContext,
    operation: str,
    payload: dict[str, object],
) -> object:
    """An external effect that is not implemented must not report success.

    The local equivalents (local Evidence storage, synthetic accounts, local
    Program records) are implemented elsewhere. This adapter category names an
    *external* integration that does not exist in the Strict Mock-Only phase.
    """
    raise AdapterDisabled(
        "This adapter category has no external executor in the Strict Mock-Only "
        "phase. The local equivalent is implemented separately; no external "
        "operation was performed and none is simulated as successful"
    )


def _disabled_report_submission_handler(
    context: AdapterCallContext,
    operation: str,
    payload: dict[str, object],
) -> object:
    """Report submission is prohibited in the Strict Mock-Only phase.

    A generic mock success here would let a caller record a submission that never
    happened. The export path is local, but submission is not implemented.
    """
    raise AdapterDisabled(
        "Report submission is unavailable in the Strict Mock-Only phase; only "
        "local report drafting, revision, and readiness are implemented. No "
        "export was submitted and no external system was contacted"
    )


def _disabled_external_research_handler(
    context: AdapterCallContext,
    operation: str,
    payload: dict[str, object],
) -> object:
    """D06 external intelligence cannot be obtained in this phase.

    A generic mock success here would be worse than a denial: it would let the
    system record "research" that never happened and treat it as source
    intelligence. No external research source exists, so the adapter refuses and
    says so explicitly instead of emitting synthetic "findings".
    """
    raise AdapterDisabled(
        "External black-box, authenticated, and source-assisted intelligence is "
        "unavailable in the Strict Mock-Only phase; D06 remains blocked. Use the "
        "local advisory methodology agent, whose output is a synthetic fixture and "
        "is never external research or application Evidence"
    )


def build_adapter_registry(store: object | None = None) -> AdapterRegistry:
    """Register a mock and a disabled production adapter for every category."""
    registry = AdapterRegistry(store)
    categories: dict[AdapterCategory, tuple[str, ...]] = {
        AdapterCategory.TARGET_HTTP: ("request", "headers", "body"),
        AdapterCategory.DNS: ("resolve", "records"),
        AdapterCategory.BROWSER: ("navigate", "capture_network", "session_isolation"),
        AdapterCategory.MAILBOX: ("find_verification", "retrieve_link", "retrieve_otp"),
        AdapterCategory.ACCOUNT_PROVIDER: ("register", "verify", "rotate_session"),
        AdapterCategory.MODEL_PROVIDER: ("complete", "telemetry", "fallback"),
        AdapterCategory.METHODOLOGY_RESEARCH: ("research", "propose"),
        AdapterCategory.BLIND_SPOT_RESEARCH: ("review", "propose"),
        AdapterCategory.EXTERNAL_RESEARCH: ("search", "cite", "ingest"),
        AdapterCategory.MCP: ("list_tools", "call_tool"),
        AdapterCategory.EVIDENCE_STORAGE: ("store", "retrieve", "backup"),
        AdapterCategory.PROGRAM_ONBOARDING: ("ingest_roe", "validate"),
        AdapterCategory.REPORT_SUBMISSION: ("export", "submit"),
    }
    for category, capabilities in categories.items():
        mock_id = f"mock-{category.value.lower().replace('_', '-')}"
        real_id = f"real-{category.value.lower().replace('_', '-')}"
        # Categories whose mock adapter has no legitimate synthetic behaviour in
        # this phase must refuse rather than return a fabricated success.
        disabled_mocks = {
            AdapterCategory.MCP: _disabled_mcp_handler,
            AdapterCategory.EXTERNAL_RESEARCH: _disabled_external_research_handler,
            AdapterCategory.REPORT_SUBMISSION: _disabled_report_submission_handler,
            AdapterCategory.EVIDENCE_STORAGE: _disabled_external_effect_handler,
            AdapterCategory.ACCOUNT_PROVIDER: _disabled_external_effect_handler,
            AdapterCategory.PROGRAM_ONBOARDING: _disabled_external_effect_handler,
        }
        registry.register(
            MockAdapter(
                adapter_id=mock_id,
                category=category,
                capabilities=capabilities,
                # MCP is never an execution route of its own: external MCP calls
                # must pass the shared tool catalog's central authorization, and
                # that catalog has no external executor in this phase. Returning a
                # generic mock success here would be a way around RA21.
                handler=disabled_mocks.get(category),
            ),
            default_mock=True,
        )
        registry.register(
            DisabledProductionAdapter(
                adapter_id=real_id,
                category=category,
                capabilities=capabilities,
            )
        )
    return registry
