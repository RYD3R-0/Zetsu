"""Central, identity-bound authority for shared tool execution (RA21/EE03/GI02).

The shared tool catalog decides *what* a tool may do; this module decides *who*
may cause it and *which exact operation* was authorized. It exists because a
tool call must never be able to supply its own permission set.

Design:

- A caller presents a signed identity token (``LocalIdentityAuthority``).
- The authority derives permissions from the authenticated principal's role,
  not from the caller's request.
- If the role does not cover the tool contract, no grant is issued.
- A grant is bound to Engagement, tool name, argument fingerprint, policy
  version and a short expiry.
- A grant is single-use. Replay, argument mutation, tool substitution, foreign
  Engagement use, expiry and revocation all fail closed.
- Every issuance and consumption is audited.

This remains an application-level boundary. It is the trusted authorization
source the catalog was missing; it is not an OS sandbox and it does not make
external effect adapters executable. Host-provided MCP tools have a deliberate,
separate activation switch in ``tool_catalog`` and are always returned as
untrusted content; nothing here creates a Zetsu target-egress path.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from enum import StrEnum
from typing import Iterable

from research_core.domain import EngagementState
from research_core.identity import IdentityDenied, LocalIdentityAuthority
from research_core.store import Store


class ToolAuthorityDenied(PermissionError):
    """The caller is not allowed to obtain or consume this tool grant."""


class ToolAuthorityUnavailable(RuntimeError):
    """No authoritative source is configured; callers must fail closed."""


# Roles are deliberately narrower than the tool catalog. Holding a valid
# identity token does not imply every read permission: the role must cover the
# contract's declared permissions.
#
# Host MCP tools are not covered by ``mcp:external`` alone. Each registered tool
# also requires its own permission (for example ``mcp:github``), so granting the
# generic capability never grants every MCP tool at once. Adding a new host MCP
# tool is therefore a deliberate administrative change here as well as a
# catalog registration.
ROLE_TOOL_PERMISSIONS: dict[str, frozenset[str]] = {
    # ``mcp:external`` is the umbrella permission every external MCP tool
    # requires. A tool must additionally declare its own specific permission
    # (``mcp:<name>``), which is deliberately NOT granted here: the host that
    # injects an executor decides which named tools this installation may use.
    # Granting a vendor name in source would hardcode one environment and
    # silently fail for any other.
    "RESEARCHER": frozenset(
        {"research:read", "evidence:read", "mcp:external"}
    ),
    "APPROVER": frozenset(
        {"research:read", "evidence:read", "mcp:external"}
    ),
}

# Roles that must never receive execution grants through this path.
_NON_GRANTING_ROLES = frozenset({"EXECUTION", "SYSTEM"})


class AuthorityScope(StrEnum):
    """What class of effect a grant authorizes.

    Local inspection reads persisted records and cannot change application or
    engagement state. It remains available while an Engagement is paused so a
    researcher can still inspect what was learned. Execution scope is reserved
    for anything with an external effect and requires the Engagement to be
    active with an approved policy.
    """

    LOCAL_INSPECTION = "LOCAL_INSPECTION"
    EXECUTION = "EXECUTION"


def _scope_for_contract(requires_network: bool, risk: str) -> AuthorityScope:
    """Derive the authority scope from the tool contract, not the request."""
    if requires_network or risk.upper() in {"STATE_CHANGING", "EXTERNAL_EFFECT"}:
        return AuthorityScope.EXECUTION
    return AuthorityScope.LOCAL_INSPECTION


def _validate_arguments(value: object, path: str = "arguments") -> None:
    """Reject argument types that cannot be canonically fingerprinted.

    Validation recurses so a permitted top-level type cannot smuggle an
    unsupported value (a set, bytes, or an object) one level down, where a
    string coercion would erase the distinction between two payloads.
    """
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float):
        # NaN and infinity do not round-trip through JSON and would compare
        # unpredictably in a fingerprint.
        if value != value or value in (float("inf"), float("-inf")):
            raise ToolAuthorityDenied(
                f"{path} contains a non-finite number"
            )
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_arguments(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ToolAuthorityDenied(f"{path} has a non-string key")
            _validate_arguments(item, f"{path}.{key}")
        return
    raise ToolAuthorityDenied(
        f"{path} contains a value that is not a permitted JSON type"
    )


def argument_fingerprint(arguments: dict[str, object]) -> str:
    """Stable digest of the exact argument values a grant authorizes.

    Values must be JSON-native at every nesting level. A value that is not
    (``set``, ``bytes``, a custom object) is rejected rather than coerced with
    ``str()``: two different objects can share a string form, and a coerced
    fingerprint would let a caller consume a grant for a payload it never had
    authorized.
    """
    if not isinstance(arguments, dict):
        raise ToolAuthorityDenied("Tool arguments must be a mapping")
    _validate_arguments(arguments)
    try:
        material = json.dumps(
            arguments, sort_keys=True, separators=(",", ":"), allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise ToolAuthorityDenied(
            f"Tool arguments are not canonically serializable: {exc}"
        ) from exc
    return hashlib.sha256(material).hexdigest()


@dataclass(frozen=True)
class ToolGrant:
    grant_id: str
    principal_id: str
    role: str
    engagement_id: str
    tool_name: str
    scope: AuthorityScope
    argument_fingerprint: str
    permissions: tuple[str, ...]
    policy_version: int | None
    policy_snapshot_id: str | None
    issued_at: int
    expires_at: int

    def as_dict(self) -> dict[str, object]:
        return {
            "grant_id": self.grant_id,
            "principal_id": self.principal_id,
            "role": self.role,
            "engagement_id": self.engagement_id,
            "tool_name": self.tool_name,
            "scope": self.scope.value,
            "argument_fingerprint": self.argument_fingerprint,
            "permissions": list(self.permissions),
            "policy_version": self.policy_version,
            "policy_snapshot_id": self.policy_snapshot_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        }


@dataclass
class _GrantState:
    grant: ToolGrant
    consumed: bool = False


class ToolAuthority:
    def __init__(
        self,
        store: Store,
        identity_authority: LocalIdentityAuthority,
        *,
        ttl_seconds: int = 300,
    ):
        if ttl_seconds <= 0:
            raise ValueError("Tool grant TTL must be positive")
        self.store = store
        self.identity_authority = identity_authority
        self.ttl_seconds = ttl_seconds
        self._grants: dict[str, _GrantState] = {}

    # --- issuance -----------------------------------------------------------

    def issue(
        self,
        identity_token: str,
        *,
        engagement_id: str,
        tool_name: str,
        arguments: dict[str, object],
        required_permissions: Iterable[str],
        scope: AuthorityScope | str = AuthorityScope.LOCAL_INSPECTION,
    ) -> ToolGrant:
        if not identity_token or not identity_token.strip():
            raise ToolAuthorityDenied("A signed identity token is required")
        try:
            claims = self.identity_authority.verify(identity_token)
        except IdentityDenied as exc:
            raise ToolAuthorityDenied(f"Identity rejected: {exc}") from exc
        resolved_scope = AuthorityScope(str(scope))
        if claims.engagement_id is not None and claims.engagement_id != engagement_id:
            raise ToolAuthorityDenied("Identity is bound to another Engagement")
        if claims.role in _NON_GRANTING_ROLES:
            raise ToolAuthorityDenied("This role cannot obtain tool grants")
        role_permissions = ROLE_TOOL_PERMISSIONS.get(claims.role)
        if role_permissions is None:
            raise ToolAuthorityDenied("Role has no tool permission profile")
        if self.store.get_engagement(engagement_id) is None:
            raise ToolAuthorityDenied("Tool grants require an existing Engagement")
        # Execution scope is the only scope that can authorize an external
        # effect, so it requires a live, approved Engagement. Local inspection
        # stays available while paused so learned state can still be reviewed.
        if resolved_scope is AuthorityScope.EXECUTION:
            engagement = self.store.get_engagement(engagement_id)
            if engagement is None or engagement.state is not EngagementState.ACTIVE:
                raise ToolAuthorityDenied(
                    "Execution tool grants require an active Engagement"
                )
            if not engagement.policy_approved:
                raise ToolAuthorityDenied(
                    "Execution tool grants require an approved policy"
                )
        missing = set(required_permissions) - set(role_permissions)
        if missing:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {
                    "principal_id": claims.principal_id,
                    "role": claims.role,
                    "reason": "missing_role_permissions",
                    "missing_permissions": sorted(missing),
                },
            )
            raise ToolAuthorityDenied(
                f"Role {claims.role} does not grant {sorted(missing)}"
            )
        engagement = self.store.get_engagement(engagement_id)
        policy_version = getattr(engagement, "policy_version", None)
        snapshot = self.store.get_active_policy_snapshot(engagement_id)
        policy_snapshot_id = (
            str(snapshot["snapshot_id"]) if snapshot is not None else None
        )
        now = int(time.time())
        grant = ToolGrant(
            grant_id=str(uuid.uuid4()),
            principal_id=claims.principal_id,
            role=claims.role,
            engagement_id=engagement_id,
            tool_name=tool_name,
            scope=resolved_scope,
            argument_fingerprint=argument_fingerprint(arguments),
            permissions=tuple(sorted(role_permissions)),
            policy_version=policy_version,
            policy_snapshot_id=policy_snapshot_id,
            issued_at=now,
            expires_at=now + self.ttl_seconds,
        )
        self._grants[grant.grant_id] = _GrantState(grant=grant)
        if hasattr(self.store, "persist_tool_grant"):
            self.store.persist_tool_grant(
                grant_id=grant.grant_id,
                engagement_id=grant.engagement_id,
                principal_id=grant.principal_id,
                role=grant.role,
                tool_name=grant.tool_name,
                scope=grant.scope.value,
                argument_fingerprint=grant.argument_fingerprint,
                permissions=list(grant.permissions),
                policy_version=grant.policy_version,
                policy_snapshot_id=grant.policy_snapshot_id,
                issued_at=grant.issued_at,
                expires_at=grant.expires_at,
            )
        self._audit(
            engagement_id,
            "TOOL_GRANT_ISSUED",
            tool_name,
            {
                "grant_id": grant.grant_id,
                "principal_id": grant.principal_id,
                "role": grant.role,
                "argument_fingerprint": grant.argument_fingerprint,
                "expires_at": grant.expires_at,
            },
        )
        return grant

    # --- consumption --------------------------------------------------------

    def consume(
        self,
        grant_id: str,
        *,
        engagement_id: str,
        tool_name: str,
        arguments: dict[str, object],
        required_permissions: Iterable[str],
        identity_token: str | None = None,
    ) -> ToolGrant:
        state = self._grants.get(grant_id)
        persisted = None
        if state is None and hasattr(self.store, "get_tool_grant"):
            persisted = self.store.get_tool_grant(grant_id)
        if state is None and persisted is None:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "unknown_grant"},
            )
            raise ToolAuthorityDenied("Unknown or revoked tool grant")
        if state is not None:
            grant = state.grant
            already_consumed = state.consumed
        else:
            grant = ToolGrant(
                grant_id=str(persisted["grant_id"]),
                principal_id=str(persisted["principal_id"]),
                role=str(persisted["role"]),
                engagement_id=str(persisted["engagement_id"]),
                tool_name=str(persisted["tool_name"]),
                scope=AuthorityScope(str(persisted.get("scope") or "LOCAL_INSPECTION")),
                argument_fingerprint=str(persisted["argument_fingerprint"]),
                permissions=tuple(persisted["permissions"]),
                policy_version=persisted["policy_version"],
                policy_snapshot_id=persisted.get("policy_snapshot_id"),
                issued_at=int(persisted["issued_at"]),
                expires_at=int(persisted["expires_at"]),
            )
            already_consumed = persisted["consumed_at"] is not None
        if already_consumed:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "grant_already_consumed"},
            )
            raise ToolAuthorityDenied("Tool grant has already been consumed")
        if int(time.time()) > grant.expires_at:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "grant_expired"},
            )
            raise ToolAuthorityDenied("Tool grant has expired")
        if grant.engagement_id != engagement_id:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "engagement_mismatch"},
            )
            raise ToolAuthorityDenied("Tool grant belongs to another Engagement")
        if grant.tool_name != tool_name:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "tool_mismatch"},
            )
            raise ToolAuthorityDenied("Tool grant belongs to another tool")
        if grant.argument_fingerprint != argument_fingerprint(arguments):
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "argument_mismatch"},
            )
            raise ToolAuthorityDenied("Tool grant does not match these arguments")
        missing = set(required_permissions) - set(grant.permissions)
        if missing:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {
                    "grant_id": grant_id,
                    "reason": "grant_permissions_insufficient",
                    "missing_permissions": sorted(missing),
                },
            )
            raise ToolAuthorityDenied(
                f"Tool grant lacks permissions {sorted(missing)}"
            )
        # A grant is not a bearer token. The caller must prove it is the
        # principal the grant was issued to; holding the opaque id is not
        # authority on its own.
        if not identity_token or not identity_token.strip():
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "consuming_identity_required"},
            )
            raise ToolAuthorityDenied(
                "Tool grant consumption requires the issuing principal's identity"
            )
        try:
            claims = self.identity_authority.verify(identity_token)
        except IdentityDenied as exc:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "consuming_identity_invalid"},
            )
            raise ToolAuthorityDenied(f"Identity rejected: {exc}") from exc
        if claims.principal_id != grant.principal_id:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "consuming_principal_mismatch"},
            )
            raise ToolAuthorityDenied(
                "Tool grant was issued to a different principal"
            )
        if claims.engagement_id is not None and claims.engagement_id != grant.engagement_id:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                tool_name,
                {"grant_id": grant_id, "reason": "consuming_identity_engagement_mismatch"},
            )
            raise ToolAuthorityDenied("Identity is bound to another Engagement")
        # A grant is not a licence to act after the world moved. Recheck live
        # state at consumption: kill switch, policy version and snapshot, role,
        # and identity binding. Anything that cannot be established fails closed.
        self._recheck_live_state(grant)
        # Exactly-once consumption: the atomic database update decides the
        # winner across processes; the in-memory flag covers the same-process
        # path when the store does not implement persistence.
        if hasattr(self.store, "consume_tool_grant"):
            if not self.store.consume_tool_grant(
                grant_id, consumed_by=grant.principal_id
            ):
                self._audit(
                    engagement_id,
                    "TOOL_GRANT_DENIED",
                    tool_name,
                    {"grant_id": grant_id, "reason": "grant_already_consumed"},
                )
                raise ToolAuthorityDenied("Tool grant has already been consumed")
        if state is not None:
            state.consumed = True
        self._audit(
            engagement_id,
            "TOOL_GRANT_CONSUMED",
            tool_name,
            {
                "grant_id": grant_id,
                "principal_id": grant.principal_id,
                "role": grant.role,
            },
        )
        return grant

    def revoke_all(
        self, *, engagement_id: str | None = None, reason: str = "operator revoked"
    ) -> int:
        """Revoke outstanding grants in memory *and* in persistent storage.

        Clearing only the in-memory dict would leave persisted grants usable in
        another process, which is exactly the case an operator revoking grants
        is trying to stop. Returns the number of grants invalidated.
        """
        self._grants.clear()
        if hasattr(self.store, "revoke_tool_grants"):
            revoked = self.store.revoke_tool_grants(
                engagement_id=engagement_id, reason=reason
            )
        else:
            revoked = 0
        return int(revoked)

    def _recheck_live_state(self, grant: ToolGrant) -> None:
        """Fail closed when authorization or policy is no longer current."""
        engagement_id = grant.engagement_id

        def deny(reason: str) -> None:
            self._audit(
                engagement_id,
                "TOOL_GRANT_DENIED",
                grant.tool_name,
                {"grant_id": grant.grant_id, "reason": reason},
            )
            raise ToolAuthorityDenied(reason)

        if self.store.is_global_kill_switch_active():
            deny("grant_rejected:global_kill_switch_active")
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            deny("grant_rejected:engagement_missing")
        # Scope decides which lifecycle states are acceptable. Execution must be
        # active with an approved policy; local inspection may continue while
        # paused so learned state remains reviewable.
        if grant.scope is AuthorityScope.EXECUTION:
            if engagement.state is not EngagementState.ACTIVE:
                deny("grant_rejected:engagement_not_active")
            if not engagement.policy_approved:
                deny("grant_rejected:policy_not_approved")
        elif engagement.state is EngagementState.COMPLETED:
            deny("grant_rejected:engagement_completed")
        if grant.policy_version is not None and int(
            engagement.policy_version
        ) != int(grant.policy_version):
            deny("grant_rejected:policy_version_changed")
        snapshot = self.store.get_active_policy_snapshot(engagement_id)
        current_snapshot_id = (
            str(snapshot["snapshot_id"]) if snapshot is not None else None
        )
        if grant.policy_snapshot_id != current_snapshot_id:
            deny("grant_rejected:policy_snapshot_changed")
        # Role permissions are administrative policy. If the role loses the
        # permission the grant relied on, the grant is no longer valid.
        role_permissions = ROLE_TOOL_PERMISSIONS.get(grant.role)
        if role_permissions is None:
            deny("grant_rejected:role_has_no_profile")
        missing = set(grant.permissions) - set(role_permissions)
        if missing:
            deny(
                "grant_rejected:role_permissions_revoked:"
                + ",".join(sorted(missing))
            )

    def pending_count(self) -> int:
        return sum(1 for state in self._grants.values() if not state.consumed)

    # --- audit --------------------------------------------------------------

    def _audit(
        self,
        engagement_id: str,
        event_type: str,
        tool_name: str,
        details: dict[str, object],
    ) -> None:
        payload = {"tool_name": tool_name, **details}
        if hasattr(self.store, "record_event"):
            self.store.record_event(engagement_id, event_type, payload)
        if hasattr(self.store, "publish_event"):
            self.store.publish_event(
                engagement_id,
                event_type=event_type,
                aggregate_type="tool_grant",
                aggregate_id=str(payload.get("grant_id", tool_name)),
                payload=payload,
            )


__all__ = [
    "ROLE_TOOL_PERMISSIONS",
    "ToolAuthority",
    "ToolAuthorityDenied",
    "ToolAuthorityUnavailable",
    "ToolGrant",
    "argument_fingerprint",
]
