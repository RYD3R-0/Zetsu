"""Shared tool/MCP catalog with central enforcement (RA21).

RA21 approves a *shared* tool and MCP catalog rather than narrow per-role
catalogs, but explicitly keeps execution under central control:

- every call is authorized centrally against the Engagement, the caller's
  declared permission set, and the tool's own risk class;
- outbound HTTP still traverses the Request Policy Gateway and ExecutionEngine,
  never a tool-local client;
- external MCP calls fail closed and stay disabled in the Strict Mock-Only phase;
- raw arguments and results are never written to audit metadata unredacted;
- one audit event plus one system event exist per call, with no path around them.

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
    granted_permissions: frozenset[str] = frozenset()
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


class SharedToolCatalog:
    def __init__(self, store: object, *, evidence_store: object | None = None):
        self.store = store
        self.evidence_store = evidence_store
        self._contracts: dict[str, ToolContract] = {}
        self._handlers: dict[str, Callable[[ToolCall], dict[str, object]]] = {}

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
        missing = set(contract.required_permissions) - set(call.granted_permissions)
        if missing:
            self._record_denial(call, contract, "missing_permissions")
            raise ToolDenied(
                f"{contract.tool_name} requires permissions {sorted(missing)}"
            )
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
        """Explicit external-MCP entry point. Always denied in this phase."""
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
        self._record_denial(call, contract, "external_mcp_disabled_in_mock_only_phase")
        raise ToolDisabled(
            f"{contract.tool_name} is an external MCP tool and remains disabled; "
            "central authorization does not enable external execution in this phase"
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
        return {
            # Declared network contracts are fine (the MCP entry is declared and
            # disabled). What matters is that no *executable* tool needs network.
            "mock_only": not any(
                contract.requires_network
                for name, contract in self._contracts.items()
                if name in self._handlers
            ),
            "external_tools_without_executor": sorted(
                name for name in external if name not in self._handlers
            ),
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

    def _evidence_digest(self, call: ToolCall) -> dict[str, object]:
        if self.evidence_store is None:
            raise ToolDisabled("evidence_digest requires an Evidence store")
        evidence_id = str(call.arguments.get("evidence_id", ""))
        raw = self.evidence_store.read_verified(
            evidence_id, accessor="tool-catalog", purpose="evidence_digest"
        )
        return {
            "evidence_id": evidence_id,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "bytes": len(raw),
        }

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
                tool_name="mcp:external",
                kind=ToolKind.EXTERNAL_MCP,
                risk=RiskClass.EXTERNAL_EFFECT,
                description=(
                    "Placeholder external MCP tool entry. Registered for catalog "
                    "visibility only; acquisition and execution require researcher "
                    "approval that does not exist in this phase."
                ),
                requires_network=True,
                required_permissions=("mcp:external",),
            )
        )


def build_shared_tool_catalog(
    store: object, *, evidence_store: object | None = None
) -> SharedToolCatalog:
    catalog = SharedToolCatalog(store, evidence_store=evidence_store)
    catalog.install_approved_tools()
    return catalog


__all__ = [
    "RiskClass",
    "SharedToolCatalog",
    "ToolCall",
    "ToolContract",
    "ToolDenied",
    "ToolDisabled",
    "ToolKind",
    "ToolResult",
    "build_shared_tool_catalog",
]