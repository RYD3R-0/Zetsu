"""Deterministic, fail-closed policy checks and the mandatory request gateway."""
from __future__ import annotations

from research_core.capabilities import role_allows_method
from research_core.graphql_protocol import (
    GraphQLDocumentError,
    validate_graphql_intent,
)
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


def classify_scope_status(rules, target) -> ScopeStatus:
    """Classify a target against the active scope rules.

    No rules is *unresolved*, not out of scope: an empty rule set means the policy
    never made a decision, and reporting that as an exclusion asserts something the
    program did not say. The same distinction is required after discovery (RA02).
    """
    if not rules:
        return ScopeStatus.SCOPE_UNRESOLVED
    if any(rule.excluded and rule.matches(target) for rule in rules):
        return ScopeStatus.OUT_OF_SCOPE
    if any(not rule.excluded and rule.matches(target) for rule in rules):
        return ScopeStatus.IN_SCOPE
    return ScopeStatus.OUT_OF_SCOPE


class PolicyEngine:
    def __init__(self, store: Store):
        self.store = store

    @staticmethod
    def _scope_status(rules, target) -> ScopeStatus:
        return classify_scope_status(rules, target)

    def evaluate(self, intent: OperationIntent) -> PolicyDecision:
        engagement = self.store.get_engagement(intent.engagement_id)
        if engagement is None:
            return self._decision(
                PolicyOutcome.DENY,
                "Unknown engagement; authorization cannot be established.",
                ScopeStatus.SCOPE_UNRESOLVED,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                None,
                None,
            )

        if not intent.purpose.strip():
            return self._decision(
                PolicyOutcome.DENY,
                "Structured operation purpose is required.",
                ScopeStatus.SCOPE_UNRESOLVED,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
                None,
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
                    None,
                )
            if session["auth_state"] != "AUTHENTICATED":
                return self._decision(
                    PolicyOutcome.DENY,
                    "Account session is not authenticated.",
                    ScopeStatus.SCOPE_UNRESOLVED,
                    TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                    engagement.policy_version,
                    None,
                )

        program = self.store.get_program_for_engagement(intent.engagement_id)
        if program is not None and program["state"] == "APPROVED":
            import json

            roe = json.loads(str(program["roe_json"]))
            required = roe.get("required_headers", {})
            required_names = (
                {str(name).lower() for name in required}
                if isinstance(required, dict)
                else {str(name).lower() for name in required}
                if isinstance(required, list)
                else set()
            )
            provided = {name.lower() for name, _ in intent.request_headers}
            missing = sorted(required_names - provided)
            if missing:
                return self._decision(
                    PolicyOutcome.DENY,
                    "Program-mandated request headers are missing: "
                    + ", ".join(missing),
                    ScopeStatus.SCOPE_UNRESOLVED,
                    TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                    engagement.policy_version,
                    None,
                )

        if intent.agent_role is not None:
            if not role_allows_method(intent.agent_role, intent.method):
                return self._decision(
                    PolicyOutcome.DENY,
                    "Agent role capability does not permit this operation method.",
                    ScopeStatus.SCOPE_UNRESOLVED,
                    TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                    engagement.policy_version,
                    None,
                )

        snapshot = self.store.get_active_policy_snapshot(intent.engagement_id)
        if snapshot is None:
            if (
                engagement.state is EngagementState.ACTIVE
                and engagement.policy_approved
            ):
                return self._decision(
                    PolicyOutcome.DENY,
                    "No active policy snapshot exists; authorization cannot be established.",
                    ScopeStatus.SCOPE_UNRESOLVED,
                    TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                    engagement.policy_version,
                    None,
                )
            # Draft/paused/completed Engagements have no active snapshot. Report
            # their current scope status for lifecycle separation, but deny.
            try:
                target = parse_target_url(intent.url)
                rules = self.store.get_scope_rules(intent.engagement_id)
                scope_status = self._scope_status(rules, target)
            except ValueError:
                scope_status = ScopeStatus.SCOPE_UNRESOLVED
            return self._decision(
                PolicyOutcome.DENY,
                "Engagement policy is not active and researcher-approved.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
                None,
            )
        if int(snapshot["policy_version"]) != engagement.policy_version:
            return self._decision(
                PolicyOutcome.DENY,
                "Policy snapshot is stale relative to the Engagement policy.",
                ScopeStatus.SCOPE_UNRESOLVED,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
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
                str(snapshot["snapshot_id"]),
            )

        rules = self.store.get_snapshot_scope_rules(str(snapshot["snapshot_id"]))
        scope_status = self._scope_status(rules, target)

        if scope_status is not ScopeStatus.IN_SCOPE:
            return self._decision(
                PolicyOutcome.DENY,
                f"Destination is {scope_status.value}; active operation denied.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )

        if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
            return self._decision(
                PolicyOutcome.DENY,
                "Engagement policy is not active and researcher-approved.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )

        if self.store.active_engagement_count() != 1:
            return self._decision(
                PolicyOutcome.DENY,
                "Exactly one active Engagement is required by strict target focus.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )

        if self.store.is_global_kill_switch_active():
            return self._decision(
                PolicyOutcome.DENY,
                "Global kill switch is active; new execution is stopped.",
                scope_status,
                TestingEligibility.NOT_ELIGIBLE_FOR_ACTIVE_TESTING,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )

        eligibility = TestingEligibility.ELIGIBLE_FOR_ACTIVE_TESTING
        method = intent.method.upper()
        if method in {"TRACE", "CONNECT", "OPTIONS"}:
            return self._decision(
                PolicyOutcome.DENY,
                f"{method} is not an allowed live operation method.",
                scope_status,
                eligibility,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )
        if method == "POST" and target.path == "/graphql":
            # GraphQL semantics are derived from the parsed operation document.
            # Caller-supplied protocol/operation/field labels are consistency
            # inputs only; a mutation can never be authorized as READ_ONLY.
            try:
                descriptor = validate_graphql_intent(intent)
            except GraphQLDocumentError as exc:
                return self._decision(
                    PolicyOutcome.DENY,
                    f"GraphQL operation semantics are invalid or ambiguous: {exc}",
                    scope_status,
                    eligibility,
                    engagement.policy_version,
                    str(snapshot["snapshot_id"]),
                )
            if intent.operation_class is OperationClass.STATE_CHANGING:
                return self._decision(
                    PolicyOutcome.REQUIRE_APPROVAL,
                    (
                        "GraphQL mutation requires operation-specific researcher "
                        f"approval bound to this request; parsed operation "
                        f"{descriptor.operation_type.value} "
                        f"{descriptor.root_field}."
                    ),
                    scope_status,
                    eligibility,
                    engagement.policy_version,
                    str(snapshot["snapshot_id"]),
                )
            return self._decision(
                PolicyOutcome.ALLOW,
                (
                    "Exact scope match and a parsed read-only GraphQL Query "
                    f"operation {descriptor.root_field}."
                ),
                scope_status,
                eligibility,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )
        if method in {"GET", "HEAD"}:
            if intent.operation_class is not OperationClass.READ_ONLY:
                return self._decision(
                    PolicyOutcome.DENY,
                    "GET/HEAD live operations must declare the READ_ONLY class.",
                    scope_status,
                    eligibility,
                    engagement.policy_version,
                    str(snapshot["snapshot_id"]),
                )
            return self._decision(
                PolicyOutcome.ALLOW,
                "Exact scope match and a read-only GET/HEAD intent.",
                scope_status,
                eligibility,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )
        if method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return self._decision(
                PolicyOutcome.DENY,
                f"{method} is not an allowed live operation method.",
                scope_status,
                eligibility,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )
        if intent.operation_class is not OperationClass.STATE_CHANGING:
            return self._decision(
                PolicyOutcome.DENY,
                f"{method} requires the STATE_CHANGING operation class.",
                scope_status,
                eligibility,
                engagement.policy_version,
                str(snapshot["snapshot_id"]),
            )
        return self._decision(
            PolicyOutcome.REQUIRE_APPROVAL,
            (
                "State-changing live operation requires a stated recovery plan "
                "and operation-specific researcher approval bound to this request."
            ),
            scope_status,
            eligibility,
            engagement.policy_version,
            str(snapshot["snapshot_id"]),
        )

    @staticmethod
    def _decision(
        outcome: PolicyOutcome,
        reason: str,
        scope_status: ScopeStatus,
        eligibility: TestingEligibility,
        policy_version: int | None,
        policy_snapshot_id: str | None,
    ) -> PolicyDecision:
        return PolicyDecision(
            outcome=outcome,
            reason=reason,
            scope_status=scope_status,
            testing_eligibility=eligibility,
            policy_version=policy_version,
            policy_snapshot_id=policy_snapshot_id,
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
            "policy_snapshot_id": decision.policy_snapshot_id,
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
