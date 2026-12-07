"""Researcher-facing Engagement management.

The console is a thin, validated layer over the existing Engagement lifecycle:
it never invents a new state machine, never activates without an explicit
confirmation phrase, and never weakens the single-active-Engagement invariant.
Scope input is restricted to exact origins here on purpose; wildcard, CIDR, and
exclusion rules remain available through the reviewed CLI/API path, so the UI
does not silently create a broader scope than a researcher typed.
"""
from __future__ import annotations

import json

from research_core.domain import ScopeRule, scope_ambiguities
from research_core.identity import IdentityDenied, LocalIdentityAuthority
from research_core.store import Store


class EngagementConsoleDenied(PermissionError):
    """The console caller may not perform this Engagement action."""


class EngagementConsoleService:
    def __init__(self, store: Store, identity_authority: LocalIdentityAuthority):
        self.store = store
        self.identity_authority = identity_authority

    def _claims(self, token: str):
        claims = self.identity_authority.verify(token)
        if claims.role not in {"RESEARCHER", "APPROVER"}:
            raise EngagementConsoleDenied("Identity lacks researcher privileges")
        return claims

    def parse_scope(self, scope_text: str) -> list[ScopeRule]:
        """Parse one exact origin per non-empty line.

        Rejecting paths, queries, and fragments here mirrors the activator's
        safety rule: a scope rule is an origin prefix, not a URL.
        """
        rules: list[ScopeRule] = []
        seen: set[tuple[str, str, int, str]] = set()
        for line_number, raw in enumerate(scope_text.splitlines(), start=1):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("!"):
                raise ValueError(
                    f"Line {line_number}: exclusions are not created from the "
                    "console; use the reviewed CLI/API path"
                )
            # Ambiguity is rejected here, at the human boundary, before a rule
            # is constructed. ScopeRule.from_origin keeps accepting the same
            # spellings it always did for the reviewed CLI/API path.
            reasons = scope_ambiguities(line)
            if reasons:
                hint = ""
                if any(
                    reason.startswith("Scope origin includes a ")
                    for reason in reasons
                ):
                    hint = (
                        " A scope rule is an origin prefix, so it must not "
                        "include a path, query, or fragment."
                    )
                raise ValueError(
                    f"Line {line_number}: ambiguous scope origin. "
                    + " ".join(reasons)
                    + hint
                )
            try:
                rule = ScopeRule.from_origin(line, source_reference="researcher-console")
            except ValueError as exc:
                raise ValueError(f"Line {line_number}: {exc}") from exc
            key = (rule.scheme, rule.host, rule.port, rule.path_prefix)
            if key in seen:
                raise ValueError(f"Line {line_number}: duplicate scope origin")
            seen.add(key)
            rules.append(rule)
        if not rules:
            raise ValueError("At least one exact scope origin is required")
        return rules

    def create(
        self,
        token: str,
        *,
        name: str,
        scope_text: str,
        activate: bool,
        confirmation: str = "",
    ) -> dict[str, object]:
        claims = self._claims(token)
        rules = self.parse_scope(scope_text)
        engagement = self.store.create_engagement(name, rules)
        engagement_id = engagement.engagement_id
        result: dict[str, object] = {
            "engagement_id": engagement_id,
            "name": engagement.name,
            "state": engagement.state.value,
            "scope_rules": len(rules),
            "activated": False,
            "principal_id": claims.principal_id,
        }
        if not activate:
            return result
        # Activation stays a deliberate, separately-confirmed act. The console
        # requires the literal word so a stray form submission cannot activate a
        # scope that was only being drafted.
        if confirmation.strip().upper() != "ACTIVATE":
            raise ValueError(
                "Creating an active Engagement requires typing ACTIVATE. The "
                "Engagement was created as a draft and can be activated later."
            )
        active = self.store.activate_engagement(
            engagement_id, f"ACTIVATE {engagement_id}"
        )
        self.store.record_event(
            engagement_id,
            "ENGAGEMENT_CREATED_FROM_CONSOLE",
            {
                "principal_id": claims.principal_id,
                "scope_rules": len(rules),
                "activated": True,
            },
        )
        result.update(
            {
                "state": active.state.value,
                "activated": True,
                "policy_version": active.policy_version,
            }
        )
        return result

    def activate_draft(
        self, token: str, *, engagement_id: str, confirmation: str
    ) -> dict[str, object]:
        """Activate an existing draft after the researcher confirms the scope."""
        claims = self._claims(token)
        if confirmation.strip().upper() != "ACTIVATE":
            raise ValueError("Activation requires typing ACTIVATE")
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        if claims.engagement_id not in (None, engagement_id):
            raise EngagementConsoleDenied(
                "Identity is bound to another Engagement"
            )
        active = self.store.activate_engagement(
            engagement_id, f"ACTIVATE {engagement_id}"
        )
        self.store.record_event(
            engagement_id,
            "ENGAGEMENT_ACTIVATED_FROM_CONSOLE",
            {"principal_id": claims.principal_id},
        )
        return {
            "engagement_id": engagement_id,
            "state": active.state.value,
            "policy_version": active.policy_version,
            "principal_id": claims.principal_id,
        }

    def onboard_program(
        self,
        token: str,
        *,
        engagement_id: str,
        name: str,
        platform: str,
        source_reference: str,
        roe_json: str,
        approve: bool,
    ) -> dict[str, object]:
        """Create a Program + Rules of Engagement from the console.

        Approval is a separate role-gated decision, matching the existing
        researcher-only approval semantics. The ROE is validated JSON here so a
        malformed document never becomes the active policy source.
        """
        claims = self._claims(token)
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        if claims.engagement_id not in (None, engagement_id):
            raise EngagementConsoleDenied(
                "Identity is bound to another Engagement"
            )
        if self.store.get_program_for_engagement(engagement_id) is not None:
            raise ValueError(
                "This Engagement already has a Program; onboarding is not "
                "repeated from the console"
            )
        try:
            roe = json.loads(roe_json or "{}")
        except json.JSONDecodeError as exc:
            raise ValueError(f"Rules of Engagement must be JSON: {exc}") from exc
        if not isinstance(roe, dict):
            raise ValueError("Rules of Engagement must be a JSON object")
        program = self.store.create_program(
            engagement_id,
            name=name,
            platform=platform,
            source_reference=source_reference,
            roe=roe,
        )
        result: dict[str, object] = {
            "program_id": program["program_id"],
            "state": program["state"],
            "approved": False,
        }
        if approve:
            if claims.role != "APPROVER":
                raise EngagementConsoleDenied(
                    "Program approval requires an approver identity; the Program "
                    "was created in REVIEW"
                )
            approved = self.store.approve_program(str(program["program_id"]))
            self.store.record_event(
                engagement_id,
                "PROGRAM_APPROVED_FROM_CONSOLE",
                {
                    "program_id": program["program_id"],
                    "principal_id": claims.principal_id,
                },
            )
            result.update({"state": approved["state"], "approved": True})
        return result

    def approve_program(
        self, token: str, *, engagement_id: str, program_id: str
    ) -> dict[str, object]:
        claims = self._claims(token)
        if claims.role != "APPROVER":
            raise EngagementConsoleDenied(
                "Program approval requires an approver identity"
            )
        if claims.engagement_id not in (None, engagement_id):
            raise EngagementConsoleDenied("Identity is bound to another Engagement")
        program = self.store.get_program(program_id)
        if program is None or str(program["engagement_id"]) != engagement_id:
            raise PermissionError("Program is not in this Engagement")
        approved = self.store.approve_program(program_id)
        self.store.record_event(
            engagement_id,
            "PROGRAM_APPROVED_FROM_CONSOLE",
            {"program_id": program_id, "principal_id": claims.principal_id},
        )
        return {"program_id": program_id, "state": approved["state"]}

    def visible_engagements(self, token: str) -> list[dict[str, object]]:
        """Engagements this identity may inspect.

        An identity bound to one Engagement sees only that one; an unbound
        researcher/approver sees the local inventory. This is a read filter over
        list_engagements, not an authorization grant for actions.
        """
        claims = self._claims(token)
        allow_all = claims.engagement_id is None
        rows: list[dict[str, object]] = []
        for engagement in self.store.list_engagements():
            if not allow_all and engagement.engagement_id != claims.engagement_id:
                continue
            scope = self.store.get_scope_rules(engagement.engagement_id)
            rows.append(
                {
                    "engagement_id": engagement.engagement_id,
                    "name": engagement.name,
                    "state": engagement.state.value,
                    "policy_version": engagement.policy_version,
                    "policy_approved": engagement.policy_approved,
                    "scope_rules": [
                        {
                            "origin": f"{rule.scheme}://{rule.host}"
                            + (
                                f":{rule.port}"
                                if rule.port
                                not in (80, 443)
                                else ""
                            ),
                            "path_prefix": rule.path_prefix,
                            "excluded": rule.excluded,
                        }
                        for rule in scope
                    ],
                }
            )
        return rows


__all__ = [
    "EngagementConsoleDenied",
    "EngagementConsoleService",
]
