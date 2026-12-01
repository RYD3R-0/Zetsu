"""Deterministic, fail-closed policy checks and the mandatory request gateway."""

from __future__ import annotations

from research_core.domain import (
    EngagementState,
    OperationClass,
    OperationIntent,
    PolicyDecision,
    PolicyOutcome,
    ScopeStatus,
    TestingEligibility,
    parse_target_url,
    redact_url_for_metadata,
)
from research_core.store import Store


class PolicyEngine:
    def __init__(self, store: Store):
        self.store = store

    def evaluate(self, intent: OperationIntent) -> PolicyDecision:
        engagement = self.store.get_engagement(intent.engagement_id)
        if engagement is None:
            return self._decision(
                PolicyOutcome.DENY,
                "Unknown engagement; authorization cannot be established.",
                ScopeStatus.SCOPE_UNRESOLVED,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                None,
            )

        if not intent.purpose.strip():
            return self._decision(
                PolicyOutcome.DENY,
                "Structured operation purpose is required.",
                ScopeStatus.SCOPE_UNRESOLVED,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
            )

        if intent.session_id is not None:
            session = self.store.get_account_session(intent.session_id)
            if session is None or session["engagement_id"] != intent.engagement_id:
                return self._decision(
                    PolicyOutcome.DENY,
                    "Account session is unknown or belongs to another Engagement.",
                    ScopeStatus.SCOPE_UNRESOLVED,
                    TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                    engagement.policy_version,
                )
            if session["auth_state"] != "AUTHENTICATED":
                return self._decision(
                    PolicyOutcome.DENY,
                    "Account session is not authenticated.",
                    ScopeStatus.SCOPE_UNRESOLVED,
                    TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                    engagement.policy_version,
                )

        try:
            target = parse_target_url(intent.url)
        except ValueError as exc:
            return self._decision(
                PolicyOutcome.DENY,
                f"Destination is malformed or ambiguous: {exc}",
                ScopeStatus.SCOPE_UNRESOLVED,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
            )

        rules = self.store.get_scope_rules(intent.engagement_id)
        if not rules:
            scope_status = ScopeStatus.SCOPE_UNRESOLVED
        elif any(rule.matches(target) for rule in rules):
            scope_status = ScopeStatus.IN_SCOPE
        else:
            scope_status = ScopeStatus.OUT_OF_SCOPE

        if scope_status is not ScopeStatus.IN_SCOPE:
            return self._decision(
                PolicyOutcome.DENY,
                f"Destination is {scope_status.value}; active operation denied.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
            )

        if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
            return self._decision(
                PolicyOutcome.DENY,
                "Engagement policy is not active and researcher-approved.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
            )

        if self.store.active_engagement_count() != 1:
            return self._decision(
                PolicyOutcome.DENY,
                "Exactly one active Engagement is required by strict target focus.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
            )

        if self.store.is_global_kill_switch_active():
            return self._decision(
                PolicyOutcome.DENY,
                "Global kill switch is active; new execution is stopped.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
            )

        eligibility = TestingEligibility.ELIGIBLE_FOR_ACTIVE_TESTING
        method = intent.method.upper()
        if method in {"DELETE", "PUT", "PATCH", "TRACE", "CONNECT"}:
            return self._decision(
                PolicyOutcome.DENY,
                f"{method} is not supported by the mock-only first slice.",
                scope_status,
                eligibility,
                engagement.policy_version,
            )
        if method == "POST" and intent.operation_class is OperationClass.STATE_CHANGING:
            return self._decision(
                PolicyOutcome.REQUIRE_APPROVAL,
                "State-changing operation requires operation-specific approval; no approval executor exists.",
                scope_status,
                eligibility,
                engagement.policy_version,
            )
        if method not in {"GET", "HEAD"} or intent.operation_class is not OperationClass.READ_ONLY:
            return self._decision(
                PolicyOutcome.DENY,
                "Only explicitly read-only GET/HEAD operations are allowed in this slice.",
                scope_status,
                eligibility,
                engagement.policy_version,
            )

        return self._decision(
            PolicyOutcome.ALLOW,
            "Exact scope match and a read-only GET/HEAD intent.",
            scope_status,
            eligibility,
            engagement.policy_version,
        )

    @staticmethod
    def _decision(
        outcome: PolicyOutcome,
        reason: str,
        scope_status: ScopeStatus,
        eligibility: TestingEligibility,
        policy_version: int | None,
    ) -> PolicyDecision:
        return PolicyDecision(
            outcome=outcome,
            reason=reason,
            scope_status=scope_status,
            testing_eligibility=eligibility,
            policy_version=policy_version,
        )


class RequestPolicyGateway:
    """Execution's required policy gate; all current execution calls pass here."""

    def __init__(self, store: Store, policy_engine: PolicyEngine):
        self.store = store
        self.policy_engine = policy_engine

    def authorize(
        self,
        intent: OperationIntent,
        *,
        operation_id: str | None = None,
    ) -> PolicyDecision:
        decision = self.policy_engine.evaluate(intent)
        details: dict[str, object] = {
            "method": intent.method.upper(),
            "destination": redact_url_for_metadata(intent.url),
            "destination_detail_redacted": True,
            "scope_status": decision.scope_status.value,
            "testing_eligibility": decision.testing_eligibility.value,
            "policy_version": decision.policy_version,
            "reason": decision.reason,
        }
        if operation_id is not None:
            details["operation_id"] = operation_id
        self.store.record_policy_decision(
            intent.engagement_id,
            outcome=decision.outcome,
            details=details,
        )
        return decision
