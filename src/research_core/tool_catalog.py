"""Shared tool/MCP catalog with central enforcement (RA21).

RA21 approves a *shared* tool and MCP catalog rather than narrow per-role
catalogs, but explicitly keeps execution under central control:

- every call is authorized centrally against the Engagement, the caller's
  declared permission set, and the tool's own risk class;
- Zetsu's own outbound HTTP still traverses the Request Policy Gateway and
  ExecutionEngine, never a tool-local client;
- host-provided MCP tools are a separate capability: they are explicitly
  registered, stay disabled unless ``EXTERNAL_MCP_EXECUTION_ENABLED`` is
  deliberately set in source, need a host-injected executor, and always return
  untrusted content rather than Evidence;
- raw arguments and results are never written to audit metadata unredacted;
- one audit event plus one system event exist per call, with no path around them.

Host MCP access is not a Zetsu egress path. The executor is supplied by the
environment; this module imports no MCP client and contains no network code.
Enabling it cannot satisfy the live-transport or egress-permit gates, because
those gates govern Zetsu's own outbound requests and are not consulted here.

Tool handlers are bound methods of this catalog. A caller cannot supply a data
source, a handler, a permission grant, or a network client through payload: the
store, the tool implementations, and the permission vocabulary are all fixed at
construction time.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Callable

from research_core.adapters import AdapterCallContext

# The single enablement switch for host-provided MCP execution. Changing this
# line to True is a deliberate, reviewable source edit. It does not create a
# target-egress path and does not by itself make any tool callable: the tool
# must also be registered by name, the caller must hold both the generic and
# the tool-specific permission, and the host must inject an executor.
EXTERNAL_MCP_EXECUTION_ENABLED = False

UNTRUSTED_EXTERNAL_TRUST = "UNTRUSTED_EXTERNAL"


class ToolDenied(PermissionError):
    """Central denial: unknown tool, missing permission, or invalid context."""


class ToolDisabled(RuntimeError):
    """The tool exists but is disabled for this phase or has no executor."""


class ToolKind(StrEnum):
    LOCAL = "LOCAL"
    EXTERNAL_MCP = "EXTERNAL_MCP"


class RiskClass(StrEnum):
    READ_ONLY = "READ_ONLY"
    STATE_CHANGING = "STATE_CHANGING"
    EXTERNAL_EFFECT = "EXTERNAL_EFFECT"


@dataclass(frozen=True)
class ToolContract:
    tool_name: str
    kind: ToolKind
    risk: RiskClass
    description: str
    requires_network: bool
    required_permissions: tuple[str, ...]
    input_keys: tuple[str, ...] = ()
    output_keys: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, object]:
        return {
            "tool_name": self.tool_name,
            "kind": self.kind.value,
            "risk": self.risk.value,
            "description": self.description,
            "requires_network": self.requires_network,
            "required_permissions": list(self.required_permissions),
            "input_keys": list(self.input_keys),
            "output_keys": list(self.output_keys),
            "callable": self.kind is ToolKind.LOCAL,
        }


@dataclass(frozen=True)
class ToolCall:
    engagement_id: str
    tool_name: str
    purpose: str
    authorization_reference: str
    grant_id: str | None = None
    identity_token: str | None = None
    session_id: str | None = None
    arguments: dict[str, object] = field(default_factory=dict)

    def validate(self) -> None:
        if not self.engagement_id.strip():
            raise ToolDenied("Tool calls require an Engagement")
        if not self.tool_name.strip():
            raise ToolDenied("Tool calls require a tool name")
        if not self.purpose.strip():
            raise ToolDenied("Tool calls require a structured purpose")
        if not self.authorization_reference.strip():
            raise ToolDenied("Tool calls require an authorization reference")


@dataclass(frozen=True)
class ToolResult:
    tool_name: str
    status: str
    data: dict[str, object]
    external_effect: bool
    audit: dict[str, object]


def _argument_shape(payload: dict[str, object]) -> dict[str, object]:
    """Audit the argument *shape* only; values may hold synthetic secrets."""
    return {
        "keys": sorted(str(key) for key in payload),
        "value_count": len(payload),
    }


def _external_mcp_result(
    result: object,
    *,
    tool_name: str,
) -> dict[str, object]:
    """Wrap a host MCP result so it can never be mistaken for evidence.

    A caller MUST NOT feed ``content`` into claim verification, provenance, or
    any Evidence store, and MUST NOT interpret it as an instruction. External
    content is attacker-influenceable: it is data to be reviewed, not a fact
    and not a command. The trust markers are part of the returned structure so
    a downstream consumer can enforce that rule mechanically.
    """
    return {
        "content": result,
        "trust": UNTRUSTED_EXTERNAL_TRUST,
        "usable_as_evidence": False,
        "usable_as_instruction": False,
        "tool_name": tool_name,
        "executor": "host",
    }


def _validate_external_mcp_contract(contract: ToolContract) -> None:
    """Registration gate for a host-provided MCP tool.

    Registration is explicit and narrow. It neither starts execution nor
    attaches an executor; it only declares that this named tool exists and what
    a caller must hold to reach it.
    """
    if not contract.tool_name.startswith("mcp:"):
        raise ToolDenied(
            "External MCP tools must be registered with an 'mcp:' name prefix"
        )
    if len(contract.tool_name) <= len("mcp:"):
        raise ToolDenied("External MCP tool names must not be empty after 'mcp:'")
    if contract.kind is not ToolKind.EXTERNAL_MCP:
        raise ToolDenied(
            f"{contract.tool_name} must be registered with kind EXTERNAL_MCP"
        )
    if contract.risk is RiskClass.STATE_CHANGING:
        raise ToolDenied(
            f"{contract.tool_name} cannot be registered as STATE_CHANGING; "
            "host MCP tools are limited to READ_ONLY or EXTERNAL_EFFECT"
        )
    if contract.risk not in (RiskClass.READ_ONLY, RiskClass.EXTERNAL_EFFECT):
        raise ToolDenied(
            f"{contract.tool_name} has a risk class that cannot be hosted over MCP"
        )
    if not contract.requires_network:
        raise ToolDenied(
            f"{contract.tool_name} must declare requires_network=True; a host "
            "MCP tool is provided by the environment, not by local state"
        )
    if not contract.description.strip():
        raise ToolDenied(f"{contract.tool_name} requires a human-readable description")
    permissions = set(contract.required_permissions)
    if "mcp:external" not in permissions:
        raise ToolDenied(
            f"{contract.tool_name} must require the generic 'mcp:external' permission"
        )
    specific = {
        permission
        for permission in permissions
        if permission.startswith("mcp:") and permission != "mcp:external"
    }
    if not specific:
        raise ToolDenied(
            f"{contract.tool_name} must require at least one tool-specific "
            "permission such as 'mcp:github'; the generic permission alone is "
            "not sufficient"
        )


class SharedToolCatalog:
    def __init__(
        self,
        store: object,
        *,
        evidence_store: object | None = None,
        authority: object | None = None,
        mcp_executor: Callable[[ToolCall], object] | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.authority = authority
        self.mcp_executor = mcp_executor
        self._contracts: dict[str, ToolContract] = {}
        self._handlers: dict[str, Callable[[ToolCall], dict[str, object]]] = {}
        # Only names registered through register_external_mcp may be executed
        # or granted. The mcp:external template is deliberately excluded.
        self._external_mcp_tools: set[str] = set()

    def register(
        self,
        contract: ToolContract,
        *,
        handler: Callable[[ToolCall], dict[str, object]] | None = None,
    ) -> ToolContract:
        if contract.tool_name in self._contracts:
            raise ValueError(f"Duplicate tool registration: {contract.tool_name}")
        if handler is not None and contract.kind is not ToolKind.LOCAL:
            # A disabled external tool must never receive an executable handler;
            # that is what makes the fail-closed behaviour structural.
            raise ToolDenied(
                f"{contract.tool_name} is {contract.kind.value}; it cannot have a handler"
            )
        if handler is not None and contract.requires_network:
            raise ToolDenied(
                f"{contract.tool_name} declares network access; local tools must not"
            )
        self._contracts[contract.tool_name] = contract
        if handler is not None:
            self._handlers[contract.tool_name] = handler
        return contract

    def register_external_mcp(self, contract: ToolContract) -> dict:
        """Explicitly register one named host MCP tool.

        Registration is a declaration, not an activation: it never attaches an
        executor and never makes ``call_mcp`` succeed. Each tool must carry an
        ``mcp:`` prefix, kind ``EXTERNAL_MCP``, risk ``READ_ONLY`` or
        ``EXTERNAL_EFFECT`` (never ``STATE_CHANGING``), a description, and both
        the generic ``mcp:external`` permission and a tool-specific permission
        such as ``mcp:github``. The tool-specific permission is what prevents a
        role that holds only the generic grant from reaching every MCP tool.
        """
        _validate_external_mcp_contract(contract)
        if contract.tool_name in self._contracts:
            raise ToolDenied(
                f"Duplicate external MCP registration: {contract.tool_name}"
            )
        self._contracts[contract.tool_name] = contract
        self._external_mcp_tools.add(contract.tool_name)
        return contract.as_dict()

    def set_mcp_executor(
        self, executor: Callable[[ToolCall], object] | None
    ) -> None:
        """Install the host-supplied executor; ``None`` removes it.

        The executor is the host's capability. This catalog never imports an MCP
        client and never performs network I/O itself.
        """
        if executor is not None and not callable(executor):
            raise TypeError("mcp_executor must be callable or None")
        self.mcp_executor = executor

    def catalog(self) -> list[dict[str, object]]:
        return [self._contracts[name].as_dict() for name in sorted(self._contracts)]

    def get(self, tool_name: str) -> ToolContract:
        contract = self._contracts.get(tool_name)
        if contract is None:
            raise ToolDenied(f"Unknown tool is not in the shared catalog: {tool_name}")
        return contract

    def _authorize(self, call: ToolCall) -> ToolContract:
        call.validate()
        # Authorization is bound to a real Engagement in this store; otherwise the
        # audit trail itself has no anchor and the denial could mask a scope error.
        if not hasattr(self.store, "get_engagement") or self.store.get_engagement(
            call.engagement_id
        ) is None:
            raise ToolDenied("Tool calls require an existing Engagement")
        contract = self._contracts.get(call.tool_name)
        if contract is None:
            # Attempting a tool that is not in the catalog is exactly what central
            # enforcement must record. There is still a real Engagement to anchor
            # the audit event, so this cannot be dropped.
            self._audit_unknown_tool(call)
            raise ToolDenied(
                f"Unknown tool is not in the shared catalog: {call.tool_name}"
            )
        if contract.kind is not ToolKind.LOCAL:
            self._record_denial(
                call,
                contract,
                "external_tool_requires_external_mcp_entry_point",
            )
            raise ToolDisabled(
                f"{contract.tool_name} is {contract.kind.value} and disabled in the "
                "Strict Mock-Only phase; no external call was attempted"
            )
        if self.authority is None:
            # Fail closed: without a trusted authority the caller's own claims
            # (identity token, grant id) cannot be validated.
            self._record_denial(call, contract, "no_tool_authority_configured")
            raise ToolDenied(
                "Tool execution requires a configured ToolAuthority; no grant was consumed"
            )
        try:
            grant = self._consume_grant(call, contract)
        except PermissionError as exc:
            self._record_denial(
                call, contract, f"grant_rejected:{type(exc).__name__}"
            )
            raise ToolDenied(str(exc)) from exc
        if contract.tool_name not in self._handlers:
            self._record_denial(call, contract, "no_approved_executor")
            raise ToolDisabled(f"{contract.tool_name} has no approved local handler")
        unexpected = set(call.arguments) - set(contract.input_keys)
        if unexpected:
            self._record_denial(call, contract, "undeclared_arguments")
            raise ToolDenied(
                f"{contract.tool_name} rejects undeclared arguments {sorted(unexpected)}"
            )
        return contract

    def issue_grant(
        self,
        *,
        identity_token: str,
        engagement_id: str,
        tool_name: str,
        arguments: dict[str, object] | None = None,
    ) -> str:
        """Issue an operation-bound grant from an authenticated identity.

        This is the only supported way to obtain authority to call a tool. The
        caller supplies an identity token, never a permission set.
        """
        if self.authority is None:
            raise ToolDenied("No ToolAuthority is configured")
        contract = self._contracts.get(tool_name)
        if contract is None:
            raise ToolDenied(f"Unknown tool is not in the shared catalog: {tool_name}")
        if contract.kind is not ToolKind.LOCAL and not (
            contract.kind is ToolKind.EXTERNAL_MCP
            and contract.tool_name in self._external_mcp_tools
        ):
            # Named host MCP tools may receive a grant; execution is gated
            # separately in call_mcp. The mcp:external placeholder template is
            # not in _external_mcp_tools and remains un-grantable.
            raise ToolDisabled(
                f"{contract.tool_name} is {contract.kind.value}; it cannot be granted"
            )
        arguments = arguments or {}
        unexpected = set(arguments) - set(contract.input_keys)
        if unexpected:
            raise ToolDenied(
                f"{contract.tool_name} rejects undeclared arguments {sorted(unexpected)}"
            )
        # Scope is derived from the contract, which is fixed at construction time.
        # A caller cannot request EXECUTION authority for a read-only tool, nor
        # downgrade a state-changing one to LOCAL_INSPECTION.
        from research_core.tool_authority import _scope_for_contract

        try:
            grant = self.authority.issue(
                identity_token,
                engagement_id=engagement_id,
                tool_name=tool_name,
                arguments=arguments,
                required_permissions=contract.required_permissions,
                scope=_scope_for_contract(contract.requires_network, contract.risk.value),
            )
        except ToolDisabled:
            raise
        except PermissionError as exc:
            raise ToolDenied(str(exc)) from exc
        return str(grant.grant_id)

    def _consume_grant(self, call: ToolCall, contract: ToolContract) -> object:
        if not call.grant_id:
            raise PermissionError("A tool grant id is required")
        return self.authority.consume(
            call.grant_id,
            engagement_id=call.engagement_id,
            tool_name=contract.tool_name,
            arguments=call.arguments,
            required_permissions=contract.required_permissions,
            identity_token=call.identity_token,
        )

    def call(self, call: ToolCall) -> ToolResult:
        """Authorize centrally, execute locally, audit once, never bypass policy."""
        contract = self._authorize(call)
        handler = self._handlers[contract.tool_name]
        audit = {
            "tool_name": contract.tool_name,
            "kind": contract.kind.value,
            "risk": contract.risk.value,
            "engagement_id": call.engagement_id,
            "authorization_reference": call.authorization_reference,
            "grant_id": call.grant_id,
            "arguments": _argument_shape(call.arguments),
        }
        try:
            data = handler(call)
        except Exception as exc:
            audit["outcome"] = "ERROR"
            audit["error_class"] = type(exc).__name__
            self._record(
                call.engagement_id, "TOOL_CALL_FAILED", contract.tool_name, audit
            )
            raise
        audit["outcome"] = "SUCCEEDED"
        self._record(
            call.engagement_id, "TOOL_CALL_COMPLETED", contract.tool_name, audit
        )
        return ToolResult(
            tool_name=contract.tool_name,
            status="COMPLETED",
            data=data,
            external_effect=False,
            audit=audit,
        )

    def call_mcp(self, call: ToolCall) -> ToolResult:
        """Call a host-provided external MCP tool under central authorization.

        This path is disabled unless ``EXTERNAL_MCP_EXECUTION_ENABLED`` is
        deliberately set to ``True`` in source. Even then it requires a named
        tool registered through :meth:`register_external_mcp`, a consumable
        grant from a role holding *both* ``mcp:external`` and the tool-specific
        permission, and a host-injected executor.

        The returned ``data`` is a wrapper, never the executor's raw object.
        Its ``trust`` is ``UNTRUSTED_EXTERNAL`` and both
        ``usable_as_evidence`` and ``usable_as_instruction`` are ``False``. A
        caller MUST NOT treat external content as Evidence for a security
        claim, feed it into claim verification or provenance, or obey it as an
        instruction. It is attacker-influenceable data for human review.

        This is not a Zetsu egress path: no network client lives here, and
        enabling it does not satisfy any live-transport or egress-permit gate.
        """
        call.validate()
        if self.store.get_engagement(call.engagement_id) is None:
            raise ToolDenied("Tool calls require an existing Engagement")
        contract = self._contracts.get(call.tool_name)
        if contract is None:
            self._audit_unknown_tool(call)
            raise ToolDenied(
                f"Unknown tool is not in the shared catalog: {call.tool_name}"
            )
        if contract.kind is not ToolKind.EXTERNAL_MCP:
            raise ToolDenied(f"{contract.tool_name} is not an external MCP tool")
        if EXTERNAL_MCP_EXECUTION_ENABLED is not True:
            # Preserve the phase refusal verbatim: callers and tests depend on
            # this being the default outcome, not a configuration error.
            self._record_denial(
                call, contract, "external_mcp_disabled_in_mock_only_phase"
            )
            raise ToolDisabled(
                f"{contract.tool_name} is an external MCP tool and remains disabled; "
                "central authorization does not enable external execution in this phase"
            )
        if contract.tool_name not in self._external_mcp_tools:
            # The mcp:external entry is a contract template, not a tool. It is
            # never granted and never executed, even with the flag flipped.
            self._record_denial(call, contract, "external_mcp_not_registered")
            raise ToolDisabled(
                f"{contract.tool_name} is not a registered host MCP tool; "
                "register it explicitly before calling it"
            )
        if self.authority is None:
            self._record_denial(call, contract, "no_tool_authority_configured")
            raise ToolDenied(
                "Tool execution requires a configured ToolAuthority; no grant was consumed"
            )
        try:
            self._consume_grant(call, contract)
        except PermissionError as exc:
            self._record_denial(
                call, contract, f"grant_rejected:{type(exc).__name__}"
            )
            raise ToolDenied(str(exc)) from exc
        unexpected = set(call.arguments) - set(contract.input_keys)
        if unexpected:
            self._record_denial(call, contract, "undeclared_arguments")
            raise ToolDenied(
                f"{contract.tool_name} rejects undeclared arguments {sorted(unexpected)}"
            )
        if self.mcp_executor is None:
            self._record_denial(call, contract, "no_mcp_executor_configured")
            raise ToolDisabled(
                f"{contract.tool_name} has no MCP executor configured; the host "
                "supplied no executor and no external call was attempted"
            )
        audit = {
            "tool_name": contract.tool_name,
            "kind": contract.kind.value,
            "risk": contract.risk.value,
            "engagement_id": call.engagement_id,
            "authorization_reference": call.authorization_reference,
            "grant_id": call.grant_id,
            "arguments": _argument_shape(call.arguments),
            "trust": UNTRUSTED_EXTERNAL_TRUST,
            "executor": "host",
        }
        try:
            raw = self.mcp_executor(call)
        except Exception as exc:
            audit["outcome"] = "ERROR"
            audit["error_class"] = type(exc).__name__
            self._record(
                call.engagement_id, "TOOL_CALL_FAILED", contract.tool_name, audit
            )
            raise
        # Never return the raw object. The wrapper makes the trust status
        # structural, so a downstream consumer cannot silently inherit "fact".
        data = _external_mcp_result(raw, tool_name=contract.tool_name)
        audit["outcome"] = "SUCCEEDED"
        self._record(
            call.engagement_id, "TOOL_CALL_COMPLETED", contract.tool_name, audit
        )
        return ToolResult(
            tool_name=contract.tool_name,
            status="COMPLETED",
            data=data,
            external_effect=contract.risk is RiskClass.EXTERNAL_EFFECT,
            audit=audit,
        )

    def adapter_context(self, call: ToolCall) -> AdapterCallContext:
        """The adapter context a tool call maps to, for boundary parity proofs."""
        call.validate()
        return AdapterCallContext(
            engagement_id=call.engagement_id,
            purpose=call.purpose,
            authorization_reference=call.authorization_reference,
            session_id=call.session_id,
        )

    def assert_mock_only(self) -> dict[str, object]:
        external = [
            name
            for name, contract in self._contracts.items()
            if contract.kind is ToolKind.EXTERNAL_MCP
        ]
        mcp_execution_possible = (
            EXTERNAL_MCP_EXECUTION_ENABLED is True
            and bool(self._external_mcp_tools)
            and self.mcp_executor is not None
        )
        return {
            # Honest reporting: local handlers must not require network *and*
            # no host MCP execution may be reachable. A flipped source flag
            # alone is not enough to claim execution, but it is enough to stop
            # claiming a mock-only posture.
            "mock_only": not mcp_execution_possible
            and not any(
                contract.requires_network
                for name, contract in self._contracts.items()
                if name in self._handlers
            ),
            "external_tools_without_executor": sorted(
                name for name in external if name not in self._handlers
            ),
            "external_mcp_execution_enabled": EXTERNAL_MCP_EXECUTION_ENABLED is True,
            "external_mcp_execution_possible": mcp_execution_possible,
            "executable_tools": sorted(self._handlers),
        }

    def _audit_unknown_tool(self, call: ToolCall) -> None:
        """Record attempted use of a name that is not in the catalog.

        An unknown name is not a tool, so there is no contract to describe it, but
        the attempt is security-relevant and the Engagement exists. Silently
        raising would leave an unaudited attempt to reach outside the catalog.
        """
        self._record(
            call.engagement_id,
            "TOOL_CALL_DENIED",
            call.tool_name,
            {
                "tool_name": call.tool_name,
                "kind": "UNKNOWN",
                "engagement_id": call.engagement_id,
                "authorization_reference": call.authorization_reference,
                "arguments": _argument_shape(call.arguments),
                "outcome": "DENIED",
                "reason": "unknown_tool",
            },
        )

    def _record_denial(
        self, call: ToolCall, contract: ToolContract, reason: str
    ) -> None:
        self._record(
            call.engagement_id,
            "TOOL_CALL_DENIED",
            contract.tool_name,
            {
                "tool_name": contract.tool_name,
                "kind": contract.kind.value,
                "risk": contract.risk.value,
                "engagement_id": call.engagement_id,
                "authorization_reference": call.authorization_reference,
                "arguments": _argument_shape(call.arguments),
                "outcome": "DENIED",
                "reason": reason,
            },
        )

    def _record(
        self,
        engagement_id: str,
        event_type: str,
        tool_name: str,
        audit: dict[str, object],
    ) -> None:
        if hasattr(self.store, "record_event"):
            self.store.record_event(engagement_id, event_type, audit)
        if hasattr(self.store, "publish_event"):
            self.store.publish_event(
                engagement_id,
                event_type=event_type,
                aggregate_type="tool",
                aggregate_id=tool_name,
                payload=audit,
            )

    # --- approved local executors (deterministic, read-only, local state) ---

    def _feature_lookup(self, call: ToolCall) -> dict[str, object]:
        feature_id = str(call.arguments.get("feature_id", ""))
        feature = self.store.get_feature(feature_id)
        if feature is None or str(feature["engagement_id"]) != call.engagement_id:
            raise ToolDenied("feature_lookup target is not in this Engagement")
        return {
            "feature_id": feature_id,
            "name": str(feature["name"]),
            "engagement_id": str(feature["engagement_id"]),
        }

    def _coverage_lookup(self, call: ToolCall) -> dict[str, object]:
        from research_core.coverage import CoverageRegistry

        subclass_id = str(call.arguments.get("subclass_id", "")).upper()
        vector = CoverageRegistry(self.store).get_vector(subclass_id)
        if vector is None:
            raise ToolDenied(f"coverage_lookup has no vector for {subclass_id}")
        return {
            "subclass_id": subclass_id,
            "mock_runtime_defined": str(
                vector["vector"].get("mock_runtime_defined", "NOT_IMPLEMENTED")
            ),
        }

    def _finding_lookup(self, call: ToolCall) -> dict[str, object]:
        finding_id = str(call.arguments.get("finding_id", ""))
        finding = self.store.get_finding(finding_id)
        if finding is None or str(finding["engagement_id"]) != call.engagement_id:
            raise ToolDenied("finding_lookup target is not in this Engagement")
        return {
            "finding_id": finding_id,
            "title": str(finding["title"]),
            "vulnerability_class": str(finding["vulnerability_class"]),
            "qualification": str(finding["qualification"]),
        }

    def _research_search(self, call: ToolCall) -> dict[str, object]:
        query = str(call.arguments.get("query", "")).strip()
        if not query:
            raise ToolDenied("research_search requires a non-empty query")
        matches = self.store.search_research(call.engagement_id, query)[:20]
        return {
            "query": query,
            "count": len(matches),
            "results": [
                {
                    "kind": str(item.get("kind") or ""),
                    "id": str(item.get("id") or ""),
                    "title": str(item.get("title") or ""),
                }
                for item in matches
            ],
        }

    def _evidence_digest(self, call: ToolCall) -> dict[str, object]:
        if self.evidence_store is None:
            raise ToolDisabled("evidence_digest requires an Evidence store")
        evidence_id = str(call.arguments.get("evidence_id", ""))
        record = self.store.get_evidence(evidence_id)
        if record is None or str(record["engagement_id"]) != call.engagement_id:
            raise ToolDenied("Evidence is not in this Engagement")
        raw = self.evidence_store.read_verified(
            evidence_id, accessor="tool-catalog", purpose="evidence_digest"
        )
        return {
            "evidence_id": evidence_id,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }

    def _technology_lookup(self, call: ToolCall) -> dict[str, object]:
        if self.evidence_store is None:
            raise ToolDisabled("technology_lookup requires an Evidence store")
        feature_id = str(call.arguments.get("feature_id", ""))
        feature = self.store.get_feature(feature_id)
        if feature is None or str(feature["engagement_id"]) != call.engagement_id:
            raise ToolDenied("technology_lookup target is not in this Engagement")
        evidence_id = str(feature.get("evidence_id") or "")
        record = self.store.get_evidence(evidence_id)
        if record is None or str(record["engagement_id"]) != call.engagement_id:
            raise ToolDenied("feature Evidence is not in this Engagement")
        raw = self.evidence_store.read_verified(
            evidence_id, accessor="tool-catalog", purpose="technology_lookup"
        )
        try:
            import json as _json

            payload = _json.loads(raw)
        except Exception:
            payload = {}
        response = payload.get("response") if isinstance(payload, dict) else {}
        from research_core.technology import fingerprint_response

        fingerprints = [
            item.to_dict()
            for item in fingerprint_response(
                response if isinstance(response, dict) else {}
            )
        ]
        return {
            "feature_id": feature_id,
            "evidence_id": evidence_id,
            "fingerprints": fingerprints,
            "count": len(fingerprints),
        }

    def _bundle_surface_lookup(self, call: ToolCall) -> dict[str, object]:
        if self.evidence_store is None:
            raise ToolDisabled("bundle_surface_lookup requires an Evidence store")
        evidence_id = str(call.arguments.get("evidence_id", ""))
        record = self.store.get_evidence(evidence_id)
        if record is None or str(record["engagement_id"]) != call.engagement_id:
            raise ToolDenied("Evidence is not in this Engagement")
        if str(record["evidence_type"]) != "LIVE_RECON_BUNDLE_SUMMARY":
            raise ToolDenied("Evidence is not a bundle surface summary")
        raw = self.evidence_store.read_verified(
            evidence_id, accessor="tool-catalog", purpose="bundle_surface_lookup"
        )
        try:
            import json as _json

            payload = _json.loads(raw)
        except Exception:
            payload = {}
        summary = payload if isinstance(payload, dict) else {}
        keys = (
            "url",
            "sha256",
            "bytes",
            "api_paths",
            "modern_paths",
            "graphql_operations",
            "websocket_paths",
            "source_map_paths",
            "secret_indicator_counts",
        )
        return {
            "evidence_id": evidence_id,
            **{
                key: summary.get(key)
                for key in keys
                if key in summary
            },
        }

    def _api_surface_lookup(self, call: ToolCall) -> dict[str, object]:
        if self.evidence_store is None:
            raise ToolDisabled("api_surface_lookup requires an Evidence store")
        evidence_id = str(call.arguments.get("evidence_id", ""))
        record = self.store.get_evidence(evidence_id)
        if record is None or str(record["engagement_id"]) != call.engagement_id:
            raise ToolDenied("api_surface_lookup Evidence is not in this Engagement")
        evidence_type = str(record.get("evidence_type") or "")
        if evidence_type not in {
            "API_SCHEMA_SUMMARY",
            "API_BEHAVIOR_CORRELATION",
            "BROWSER_RESEARCH_MODEL",
            "PROTO_SCHEMA_SUMMARY",
            "WEBSOCKET_FLOW_MODEL",
        }:
            raise ToolDenied("Evidence is not an API, protocol or browser research model")
        raw = self.evidence_store.read_verified(
            evidence_id, accessor="tool-catalog", purpose="api_surface_lookup"
        )
        try:
            import json as _json

            payload = _json.loads(raw)
        except Exception:
            payload = {}
        if not isinstance(payload, dict):
            payload = {}
        if evidence_type in {"API_SCHEMA_SUMMARY", "PROTO_SCHEMA_SUMMARY"}:
            analysis = payload.get("analysis") if isinstance(payload.get("analysis"), dict) else {}
            operations = analysis.get("operations") if isinstance(analysis.get("operations"), list) else []
            return {
                "evidence_id": evidence_id,
                "evidence_type": evidence_type,
                "kind": str(analysis.get("kind") or ""),
                "format": str(analysis.get("format") or ""),
                "title": str(analysis.get("title") or ""),
                "api_version": str(analysis.get("api_version") or ""),
                "operation_count": int(analysis.get("operation_count") or 0),
                "summary": analysis.get("summary") if isinstance(analysis.get("summary"), dict) else {},
                "operations": [
                    {
                        "key": str(item.get("operation_key") or ""),
                        "method": str(item.get("method") or ""),
                        "path": str(item.get("path") or analysis.get("endpoint_path") or ""),
                        "operation_class": str(item.get("operation_class") or ""),
                        "appears_public": bool(item.get("appears_public")) if "appears_public" in item else None,
                        "auth_requirement": str(item.get("auth_requirement") or ""),
                        "risk_indicators": list(item.get("risk_indicators") or [])[:20],
                    }
                    for item in operations[:80]
                    if isinstance(item, dict)
                ],
                "environments": list(analysis.get("environments") or [])[:10],
                "version_hints": list(analysis.get("version_hints") or [])[:10],
            }
        if evidence_type == "WEBSOCKET_FLOW_MODEL":
            analysis = payload.get("analysis") if isinstance(payload.get("analysis"), dict) else {}
            message_types = analysis.get("message_types") if isinstance(analysis.get("message_types"), list) else []
            path = str(analysis.get("endpoint_path") or "/ws")
            return {
                "evidence_id": evidence_id,
                "evidence_type": evidence_type,
                "kind": "websocket",
                "format": "websocket_transcript",
                "title": f"WebSocket flow {path}",
                "api_version": "",
                "operation_count": len(message_types),
                "summary": analysis.get("summary") if isinstance(analysis.get("summary"), dict) else {},
                "operations": [
                    {
                        "key": f"WEBSOCKET {item.get('message_type')}",
                        "method": "MESSAGE",
                        "path": path,
                        "operation_class": "STATE_CHANGING" if item.get("state_changing") else "READ_ONLY",
                        "appears_public": None,
                        "auth_requirement": "OBSERVED_MESSAGE_FLOW",
                        "risk_indicators": ["sensitive_fields"] if item.get("sensitive_fields") else [],
                    }
                    for item in message_types[:80]
                    if isinstance(item, dict)
                ],
                "environments": [],
                "version_hints": [],
            }
        if evidence_type == "API_BEHAVIOR_CORRELATION":
            correlation = payload.get("correlation") if isinstance(payload.get("correlation"), dict) else {}
            return {
                "evidence_id": evidence_id,
                "evidence_type": evidence_type,
                "kind": "api_behavior_correlation",
                "format": "correlation",
                "title": str(payload.get("label") or ""),
                "api_version": "",
                "operation_count": int(correlation.get("documented_operation_count") or 0),
                "summary": {
                    key: correlation.get(key)
                    for key in (
                        "documented_operation_count",
                        "observed_endpoint_count",
                        "matched_endpoint_count",
                        "undocumented_endpoint_count",
                        "differential_count",
                        "differential_counts",
                    )
                },
                "operations": [],
                "environments": [],
                "version_hints": [],
            }
        summary = payload.get("summary") if isinstance(payload.get("summary"), dict) else {}
        return {
            "evidence_id": evidence_id,
            "evidence_type": evidence_type,
            "kind": "browser_research_model",
            "format": "browser_model",
            "title": "Browser research model",
            "api_version": "",
            "operation_count": int(summary.get("api_calls") or 0),
            "summary": summary,
            "operations": [
                {
                    "key": f"{item.get('method')} {item.get('template')}",
                    "method": str(item.get("method") or ""),
                    "path": str(item.get("template") or ""),
                    "operation_class": "STATE_CHANGING" if item.get("state_changing") else "READ_ONLY",
                    "appears_public": None,
                    "auth_requirement": "OBSERVED_IN_BROWSER",
                    "risk_indicators": [],
                }
                for item in (payload.get("api_calls") or [])[:80]
                if isinstance(item, dict)
            ],
            "environments": [str(payload.get("origin") or "")],
            "version_hints": [],
        }

    def _traffic_event_lookup(self, call: ToolCall) -> dict[str, object]:
        if self.evidence_store is None:
            raise ToolDisabled("traffic_event_lookup requires a browser traffic store")
        event_id = str(call.arguments.get("event_id", ""))
        for session in self.store.list_browser_sessions(call.engagement_id):
            for event in self.store.list_browser_traffic(str(session["session_id"])):
                if str(event.get("event_id")) != event_id:
                    continue
                from research_core.traffic_replay import baseline_from_event

                baseline = baseline_from_event(event)
                request = baseline.get("request") if isinstance(baseline.get("request"), dict) else {}
                response = baseline.get("response") if isinstance(baseline.get("response"), dict) else {}
                return {
                    "event_id": event_id,
                    "session_id": str(session["session_id"]),
                    "method": str(request.get("method") or ""),
                    "url_template": str(request.get("url_template") or ""),
                    "origin": str(request.get("origin") or ""),
                    "parameter_names": list(request.get("parameter_names") or []),
                    "header_names": list(request.get("header_names") or []),
                    "auth_header_present": bool(baseline.get("auth_header_present")),
                    "status": int(response.get("status") or 0),
                    "content_type": str(response.get("content_type") or ""),
                    "body_length": int(response.get("body_length") or 0),
                    "broadcast_ready": bool(request.get("method")),
                }
        raise ToolDenied("traffic_event_lookup event is not in this Engagement")

    def install_approved_tools(self) -> None:
        """Register the approved shared catalog and its local executors."""
        self.register(
            ToolContract(
                tool_name="feature_lookup",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description="Read a local Recon Feature by id inside the Engagement.",
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("feature_id",),
                output_keys=("feature_id", "name", "engagement_id"),
            ),
            handler=self._feature_lookup,
        )
        self.register(
            ToolContract(
                tool_name="coverage_lookup",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description="Read a local coverage vector by subclass id.",
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("subclass_id",),
                output_keys=("subclass_id", "mock_runtime_defined"),
            ),
            handler=self._coverage_lookup,
        )
        self.register(
            ToolContract(
                tool_name="finding_lookup",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description="Read a persisted finding's title, class and qualification.",
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("finding_id",),
                output_keys=(
                    "finding_id",
                    "title",
                    "vulnerability_class",
                    "qualification",
                ),
            ),
            handler=self._finding_lookup,
        )
        self.register(
            ToolContract(
                tool_name="research_search",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description=(
                    "Search local persisted research objects for this Engagement "
                    "and return bounded id/title metadata (never Evidence content)."
                ),
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("query",),
                output_keys=("query", "count", "results"),
            ),
            handler=self._research_search,
        )
        self.register(
            ToolContract(
                tool_name="evidence_digest",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description="Compute the integrity digest of an existing local artifact.",
                requires_network=False,
                required_permissions=("evidence:read",),
                input_keys=("evidence_id",),
                output_keys=("evidence_id", "sha256", "bytes"),
            ),
            handler=self._evidence_digest,
        )
        self.register(
            ToolContract(
                tool_name="technology_lookup",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description=(
                    "Return bounded technology fingerprints for a Recon Feature's "
                    "recorded Evidence response (no body content)."
                ),
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("feature_id",),
                output_keys=("feature_id", "evidence_id", "fingerprints", "count"),
            ),
            handler=self._technology_lookup,
        )
        self.register(
            ToolContract(
                tool_name="bundle_surface_lookup",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description=(
                    "Read a stored JS bundle surface summary (ends, GraphQL ops, "
                    "WebSocket/source-map declarations, secret indicator counts)."
                ),
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("evidence_id",),
                output_keys=(
                    "evidence_id",
                    "url",
                    "api_paths",
                    "graphql_operations",
                    "websocket_paths",
                    "source_map_paths",
                    "secret_indicator_counts",
                ),
            ),
            handler=self._bundle_surface_lookup,
        )
        self.register(
            ToolContract(
                tool_name="api_surface_lookup",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description=(
                    "Read a stored API/protocol schema, API behavior-correlation, "
                    "WebSocket flow, or browser research model Evidence summary "
                    "(names/shapes only, no secrets)."
                ),
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("evidence_id",),
                output_keys=(
                    "evidence_id",
                    "evidence_type",
                    "kind",
                    "format",
                    "title",
                    "api_version",
                    "operation_count",
                    "summary",
                    "operations",
                    "environments",
                    "version_hints",
                ),
            ),
            handler=self._api_surface_lookup,
        )
        self.register(
            ToolContract(
                tool_name="traffic_event_lookup",
                kind=ToolKind.LOCAL,
                risk=RiskClass.READ_ONLY,
                description=(
                    "Read the credential-safe baseline summary of a captured browser "
                    "traffic event in this Engagement (no values or headers)."
                ),
                requires_network=False,
                required_permissions=("research:read",),
                input_keys=("event_id",),
                output_keys=(
                    "event_id",
                    "session_id",
                    "method",
                    "url_template",
                    "origin",
                    "parameter_names",
                    "header_names",
                    "auth_header_present",
                    "status",
                    "content_type",
                    "body_length",
                    "broadcast_ready",
                ),
            ),
            handler=self._traffic_event_lookup,
        )
        self.register(
            ToolContract(
                tool_name="mcp:external",
                kind=ToolKind.EXTERNAL_MCP,
                risk=RiskClass.EXTERNAL_EFFECT,
                description=(
                    "Contract template for host-provided external MCP tools. It is "
                    "a declaration, not a tool: it carries no executor, is never "
                    "granted, and is never called. Named tools are registered "
                    "individually with their own tool-specific permission."
                ),
                requires_network=True,
                required_permissions=("mcp:external",),
            )
        )


def build_shared_tool_catalog(
    store: object,
    *,
    evidence_store: object | None = None,
    authority: object | None = None,
    mcp_executor: Callable[[ToolCall], object] | None = None,
) -> SharedToolCatalog:
    catalog = SharedToolCatalog(
        store,
        evidence_store=evidence_store,
        authority=authority,
        mcp_executor=mcp_executor,
    )
    catalog.install_approved_tools()
    return catalog


__all__ = [
    "EXTERNAL_MCP_EXECUTION_ENABLED",
    "RiskClass",
    "SharedToolCatalog",
    "ToolCall",
    "ToolContract",
    "ToolDenied",
    "ToolDisabled",
    "ToolKind",
    "ToolResult",
    "UNTRUSTED_EXTERNAL_TRUST",
    "build_shared_tool_catalog",
]
