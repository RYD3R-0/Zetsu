"""Operation effect classification and escalating authorisation (DDR-07).

The decision, in one sentence: an operation is authorised by what it *does*, not
by which verb it uses, and the higher the potential for harm the more explicit the
human consent must be.

Three tiers
-----------

    READ_ONLY      observes or retrieves. Executes autonomously under scope, ROE
                   and policy. No approval prompt: interrupting an ordinary
                   research request to confirm a GET teaches a reviewer to click
                   through prompts, which is how the prompts stop meaning anything.
    STATE_CHANGING modifies application state or business data. Requires a stated
                   recovery plan, and researcher approval *when the risk
                   assessment calls for it* (see ``requires_explicit_approval``).
                   Not every state change is a decision: the assessment decides.
    DESTRUCTIVE    potentially irreversible or unusually high impact. Requires
                   explicit researcher approval, bound to the exact request
                   fingerprint.

Approval authority
------------------

The researcher is the **sole** human approval authority. There is no second
approver and no administrator whose consent must be added. An earlier version of
this module required two *distinct* approvers for destructive operations and
excluded the requester from the approver set; under a single-approver model that
is a deadlock, because the only authorised approver is also the person asking. A
researcher may therefore approve an operation they initiated.

That is a deliberate narrowing of the human process, not a weakening of the
control: what still refuses an operation is scope, ROE, the program's own
prohibitions, a missing recovery plan, a changed fingerprint, or a prohibited
effect -- none of which consent can override.

Deny-by-default, and deliberately not a method table
----------------------------------------------------

A POST to ``/reports/export`` is not the same risk as a POST to
``/admin/users/7``, and a GET on a path that triggers a server-side state
transition is not automatically harmless. So the classifier reasons over declared
semantics, the target resource, and context — and when it cannot establish the
effect confidently it returns ``UNCLASSIFIED``, which is refused rather than
treated as safe. ``UNCLASSIFIED`` is not a fourth tier; it is the absence of a
tier, and absence must never authorise.

Escalation is bounded by policy, not by consent
-----------------------------------------------

A researcher may ask for a higher-impact operation and may approve it. That
approval is necessary and never sufficient: scope, Rules of Engagement, program
restrictions and hard prohibitions are checked independently, and a prohibited
operation is refused however emphatically it was approved. Consent is not an
override.

What this module does NOT do
----------------------------

It performs no I/O and no execution. It classifies, authorises, and records. The
egress broker and the (disabled) live transport remain the only paths that could
ever act on a target, and neither is enabled here.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from research_core.store import Store


class EffectTier(StrEnum):
    """How much harm an operation could do if it went wrong."""

    READ_ONLY = "READ_ONLY"
    STATE_CHANGING = "STATE_CHANGING"
    DESTRUCTIVE = "DESTRUCTIVE"


class EffectConfidence(StrEnum):
    """How sure the classifier is about the tier it reported."""

    DECLARED = "DECLARED"        # the caller stated the effect explicitly
    INFERRED = "INFERRED"        # derived from resource and context
    UNKNOWN = "UNKNOWN"          # could not be established


class EffectRefused(RuntimeError):
    """Raised when an operation may not proceed under its authorisation."""


# Message text that marks an operation as irreversible. Matched against declared
# intent and the target resource, not against an HTTP method: a DELETE that
# removes a saved search is not the same act as a DELETE that destroys an account.
_DESTRUCTIVE_SIGNALS = frozenset(
    {
        "delete",
        "destroy",
        "purge",
        "drop",
        "wipe",
        "revoke",
        "deactivate",
        "close_account",
        "transfer_funds",
        "payment",
        "withdraw",
        "permission_change",
        "bulk_update",
    }
)

# Resources where a state change is unlikely to be reversible by the researcher.
_HIGH_IMPACT_RESOURCES = frozenset(
    {
        "account",
        "user",
        "credential",
        "password",
        "secret",
        "api_key",
        "role",
        "permission",
        "payment",
        "invoice",
        "subscription",
        "organization",
        "tenant",
    }
)

_READ_ONLY_INTENT = frozenset(
    {"read", "list", "get", "fetch", "download", "search", "view", "inspect"}
)

# Methods are a *hint* only. They never decide the tier on their own, because the
# same verb spans wildly different risk.
_METHOD_HINT = {
    "GET": EffectTier.READ_ONLY,
    "HEAD": EffectTier.READ_ONLY,
    "OPTIONS": EffectTier.READ_ONLY,
    "POST": EffectTier.STATE_CHANGING,
    "PUT": EffectTier.STATE_CHANGING,
    "PATCH": EffectTier.STATE_CHANGING,
    "DELETE": EffectTier.STATE_CHANGING,
}


@dataclass(frozen=True)
class EffectAssessment:
    tier: EffectTier
    confidence: EffectConfidence
    reasons: tuple[str, ...]
    destructive_signals: tuple[str, ...] = ()
    high_impact_resources: tuple[str, ...] = ()
    rollback_plan: str = ""

    @property
    def requires_human_approval(self) -> bool:
        """Whether this assessment needs an explicit researcher approval.

        Risk-based, not tier-based. `DESTRUCTIVE` always does. `STATE_CHANGING`
        does only when the assessment shows a reason to stop and ask -- a
        high-impact resource, a destructive signal, or an unstated recovery path.
        A plain state change with a recovery plan proceeds, because a blanket
        prompt on every write is how approval fatigue starts.
        """
        return self.requires_explicit_approval

    @property
    def requires_explicit_approval(self) -> bool:
        if self.tier is EffectTier.DESTRUCTIVE:
            return True
        if self.tier is not EffectTier.STATE_CHANGING:
            return False
        # State-changing: ask when anything raises the stakes, and skip the
        # prompt only for a plainly reversible change with a stated recovery.
        return bool(
            self.destructive_signals
            or self.high_impact_resources
            or self.confidence is EffectConfidence.UNKNOWN
            or not self.rollback_plan.strip()
        )

    @property
    def required_approvals(self) -> int:
        """Distinct approvals required. Never more than one.

        Kept as a count rather than a boolean because the store records a list of
        approvers and a caller should not have to reinterpret it. The value is
        capped at one by policy: the researcher is the sole approval authority.
        """
        return 1 if self.requires_explicit_approval else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tier": self.tier.value,
            "confidence": self.confidence.value,
            "reasons": list(self.reasons),
            "destructive_signals": list(self.destructive_signals),
            "high_impact_resources": list(self.high_impact_resources),
            "rollback_plan": self.rollback_plan,
            "required_approvals": self.required_approvals,
        }


def classify_effect(
    *,
    method: str,
    resource: str = "",
    declared_intent: str = "",
    declared_tier: str | None = None,
    rollback_plan: str = "",
) -> EffectAssessment:
    """Classify an operation's expected effect.

    Deterministic and total: every input yields an assessment. The caller must not
    read ``tier`` without checking ``confidence`` — ``UNKNOWN`` confidence with a
    READ_ONLY tier would mean "we could not tell", which is refused.
    """
    if not isinstance(method, str) or not method.strip():
        return EffectAssessment(
            tier=EffectTier.STATE_CHANGING,
            confidence=EffectConfidence.UNKNOWN,
            reasons=("method_missing: an operation with no method has no known effect",),
        )
    verb = method.strip().upper()
    haystack = f"{resource} {declared_intent}".lower()

    if declared_tier is not None:
        normalised = str(declared_tier).strip().upper()
        if normalised not in {tier.value for tier in EffectTier}:
            return EffectAssessment(
                tier=EffectTier.STATE_CHANGING,
                confidence=EffectConfidence.UNKNOWN,
                reasons=(
                    f"declared_tier_invalid: {declared_tier!r} is not one of "
                    + ", ".join(tier.value for tier in EffectTier),
                ),
            )
        tier = EffectTier(normalised)
        # A declared tier is honoured, but a declared READ_ONLY that carries
        # destructive signals is not believed: believing it is precisely how a
        # caller talks its way past the gate.
        signals = tuple(
            sorted(
                signal for signal in _DESTRUCTIVE_SIGNALS if signal in haystack
            )
        )
        if tier is EffectTier.READ_ONLY and signals:
            return EffectAssessment(
                tier=EffectTier.STATE_CHANGING,
                confidence=EffectConfidence.INFERRED,
                reasons=(
                    "declared_read_only_contradicted: the operation names a "
                    "mutating action, so the declaration is not accepted",
                ),
                destructive_signals=signals,
                rollback_plan=rollback_plan,
            )
        return EffectAssessment(
            tier=tier,
            confidence=EffectConfidence.DECLARED,
            reasons=("declared_tier: the caller stated the expected effect",),
            destructive_signals=signals,
            rollback_plan=rollback_plan,
        )

    signals = tuple(
        sorted(signal for signal in _DESTRUCTIVE_SIGNALS if signal in haystack)
    )
    resources = tuple(
        sorted(item for item in _HIGH_IMPACT_RESOURCES if item in haystack)
    )
    intent_is_read_only = any(
        token in declared_intent.lower() for token in _READ_ONLY_INTENT
    )
    hint = _METHOD_HINT.get(verb)

    if hint is None:
        return EffectAssessment(
            tier=EffectTier.STATE_CHANGING,
            confidence=EffectConfidence.UNKNOWN,
            reasons=(
                f"method_unrecognised: {verb!r} has no known effect; refusing to "
                "guess that it is safe",
            ),
        )

    if hint is EffectTier.READ_ONLY:
        if signals:
            # A read verb on a mutating action is the classic unsafe assumption.
            return EffectAssessment(
                tier=EffectTier.STATE_CHANGING,
                confidence=EffectConfidence.INFERRED,
                reasons=(
                    f"read_verb_mutating_intent: {verb} names a mutating action "
                    f"({', '.join(signals)}); treating it as state-changing",
                ),
                destructive_signals=signals,
                rollback_plan=rollback_plan,
            )
        return EffectAssessment(
            tier=EffectTier.READ_ONLY,
            confidence=EffectConfidence.INFERRED,
            reasons=(f"read_only_method: {verb} observes without modifying",),
            rollback_plan=rollback_plan,
        )

    # A mutating method. Destructive only when the action or the resource raises
    # the stakes; otherwise state-changing.
    if signals or resources:
        return EffectAssessment(
            tier=EffectTier.DESTRUCTIVE,
            confidence=EffectConfidence.INFERRED,
            reasons=(
                "high_impact_mutation: "
                + ", ".join(
                    ([f"signals={'/'.join(signals)}"] if signals else [])
                    + ([f"resources={'/'.join(resources)}"] if resources else [])
                ),
            ),
            destructive_signals=signals,
            high_impact_resources=resources,
            rollback_plan=rollback_plan,
        )
    if intent_is_read_only:
        return EffectAssessment(
            tier=EffectTier.STATE_CHANGING,
            confidence=EffectConfidence.INFERRED,
            reasons=(
                f"mutating_method_read_intent: {verb} is not read-only even though "
                "the declared intent reads; a state change is still possible",
            ),
            rollback_plan=rollback_plan,
        )
    return EffectAssessment(
        tier=EffectTier.STATE_CHANGING,
        confidence=EffectConfidence.INFERRED,
        reasons=(f"mutating_method: {verb} can modify application state",),
        rollback_plan=rollback_plan,
    )


@dataclass(frozen=True)
class ExecutionAuthorisation:
    """The outcome of asking whether an operation may run."""

    permitted: bool
    reason: str
    assessment: EffectAssessment
    approvals_recorded: tuple[str, ...] = field(default_factory=tuple)
    approval_ids: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "permitted": self.permitted,
            "reason": self.reason,
            "assessment": self.assessment.to_dict(),
            "approvals_recorded": list(self.approvals_recorded),
            "approval_ids": list(self.approval_ids),
        }


class EffectAuthoriser:
    """Decides whether an operation may proceed, and records the decision.

    Four things are checked, in this order, because each can refuse
    independently and a later check must not be able to resurrect an earlier
    refusal:

    1. the effect can be established at all;
    2. the operation is permitted by scope, eligibility and policy;
    3. a state-changing operation has a stated recovery plan;
    4. if the risk assessment calls for it, a researcher approval bound to this
       exact request fingerprint exists.

    Consent never overrides (2). This ordering is the point: a prohibited action
    is refused before the system looks at whether anyone approved it, so no
    approval can make it run.

    The requester is **not** excluded from being the approver. Under a
    single-approver model, excluding the requester makes a researcher-initiated
    destructive operation impossible to approve at all -- the only authorised
    approver is the person asking. Independence of *interest* is enforced by
    scope, ROE and prohibition checks; independence of *identity* was a property
    of the two-approver rule and is deliberately gone.
    """

    def __init__(self, store: Store):
        self.store = store

    def authorise(
        self,
        *,
        engagement_id: str,
        operation_fingerprint: str,
        assessment: EffectAssessment,
        policy_permitted: bool,
        policy_reason: str = "",
        requester: str = "",
        requested_at: str = "",
        require_explicit_approval: bool = False,
    ) -> ExecutionAuthorisation:
        if assessment.confidence is EffectConfidence.UNKNOWN:
            return ExecutionAuthorisation(
                permitted=False,
                reason=(
                    "effect_unknown: the operation's effect could not be "
                    "established, so it cannot be treated as safe"
                ),
                assessment=assessment,
            )
        if not policy_permitted:
            return ExecutionAuthorisation(
                permitted=False,
                reason=(
                    "policy_refused: "
                    + (policy_reason or "the operation is not permitted by scope, "
                       "eligibility or policy")
                ),
                assessment=assessment,
            )
        if assessment.tier is EffectTier.READ_ONLY:
            # Autonomous by decision. A READ_ONLY operation permitted by scope,
            # ROE and policy runs without an approval prompt; interrupting every
            # retrieval would train the reviewer to dismiss prompts.
            return ExecutionAuthorisation(
                permitted=True,
                reason="read_only: proceeds autonomously under scope, ROE and policy",
                assessment=assessment,
            )
        if (
            assessment.tier in {EffectTier.STATE_CHANGING, EffectTier.DESTRUCTIVE}
            and not assessment.rollback_plan.strip()
        ):
            # A destructive operation needs a recovery plan at least as much as a
            # reversible one: it is the case where "how would we undo this" is
            # most likely to have no answer, and that answer must be stated before
            # the approval is even considered. The check previously covered only
            # STATE_CHANGING, so an approved destructive delete with no plan
            # proceeded -- found by an adversarial test, not by review.
            return ExecutionAuthorisation(
                permitted=False,
                reason=(
                    "rollback_plan_missing: a state-changing operation requires a "
                    "stated recovery plan before it can be approved"
                ),
                assessment=assessment,
            )
        if (
            not assessment.requires_explicit_approval
            and not require_explicit_approval
        ):
            # A state change that the risk assessment did not escalate. It still
            # needed a recovery plan, which was checked above. The live path sets
            # require_explicit_approval=True so every real write has a researcher
            # approval bound to its exact fingerprint.
            return ExecutionAuthorisation(
                permitted=True,
                reason=(
                    f"{assessment.tier.value} with an adequate recovery plan and no "
                    "escalating risk; proceeds without a separate approval"
                ),
                assessment=assessment,
            )
        approvals = self._approvals_for(
            engagement_id,
            operation_fingerprint,
            requested_at=requested_at,
        )
        approvers = tuple(
            sorted(
                {
                    str(item["decided_by"])
                    for item in approvals
                    if str(item.get("decided_by") or "").strip()
                }
            )
        )
        approval_ids = tuple(
            sorted(
                str(item["approval_id"])
                for item in approvals
                if str(item.get("approval_id") or "").strip()
            )
        )
        if not approvers:
            return ExecutionAuthorisation(
                permitted=False,
                reason=(
                    f"approvals_insufficient: {assessment.tier.value} requires "
                    "explicit researcher approval bound to this exact request; "
                    "none recorded"
                ),
                assessment=assessment,
                approvals_recorded=approvers,
                approval_ids=approval_ids,
            )
        return ExecutionAuthorisation(
            permitted=True,
            reason=(
                f"approved: {assessment.tier.value} approved by "
                + ", ".join(approvers)
                + " for this exact request"
            ),
            assessment=assessment,
            approvals_recorded=approvers,
            approval_ids=approval_ids,
        )

    def _approvals_for(
        self,
        engagement_id: str,
        operation_fingerprint: str,
        *,
        requester: str = "",
        requested_at: str = "",
    ) -> list[dict[str, Any]]:
        """Approvals for *this exact request* that are still usable.

        Four properties, each closing a specific replay path:

        - **bound to the fingerprint**, so consent for one operation cannot
          authorise a materially different one;
        - **not already consumed**, so one approval cannot authorise the same
          destructive operation twice (`consumed_at` is set by the store when an
          approval is spent);
        - **not older than the request**, so a standing historical approval cannot
          be revived by asking again (``requested_at`` binds the approval to this
          request rather than to the engagement forever).

        The requester is deliberately allowed to be the approver. Excluding them
        made sense only while two independent signatures were required; with the
        researcher as sole authority it would deadlock every operation the
        researcher initiates, which is most of them.
        """
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc)
        usable = []
        for item in self.store.list_approvals(engagement_id):
            if str(item["state"]) != "APPROVED":
                continue
            if str(item["operation_fingerprint"]) != operation_fingerprint:
                continue
            if str(item.get("consumed_at") or "").strip():
                continue
            expires_at = str(item.get("expires_at") or "").strip()
            if expires_at:
                try:
                    if datetime.fromisoformat(expires_at) < now:
                        continue
                except ValueError:
                    # A malformed expiry cannot authorise anything.
                    continue
            if requested_at and str(item.get("decided_at") or "") < requested_at:
                continue
            usable.append(item)
        return usable

    def record_authorisation(
        self,
        *,
        engagement_id: str,
        operation_id: str,
        authorisation: ExecutionAuthorisation,
        request: dict[str, Any] | None = None,
    ) -> None:
        """Persist the authorisation context for later review."""
        self.store.record_effect_authorisation(
            engagement_id=engagement_id,
            operation_id=operation_id,
            permitted=authorisation.permitted,
            reason=authorisation.reason,
            assessment=authorisation.assessment.to_dict(),
            approvals=list(authorisation.approvals_recorded),
            request=request or {},
        )


class MinimumHarmPlanner:
    """Suggests the least harmful way to establish a claim.

    Not an executor. It ranks options so a higher-impact operation is only chosen
    when the safer ones cannot answer the question, and it always keeps the
    "stop here and state the uncertainty" option visible.
    """

    _RANK_ORDER = (
        "RESEARCHER_CONTROLLED_ACCOUNT",
        "SYNTHETIC_RESOURCE",
        "ISOLATED_TEST_TENANT",
        "READ_ONLY_INFERENCE",
        "STATE_CHANGING_PROBE",
        "DESTRUCTIVE_PROBE",
    )

    def rank(self, available: list[str]) -> list[str]:
        unknown = [item for item in available if item not in self._RANK_ORDER]
        if unknown:
            raise ValueError(
                "Unknown verification strategy: " + ", ".join(sorted(unknown))
            )
        return sorted(available, key=self._RANK_ORDER.index)

    def recommend(
        self, available: list[str], *, may_state_change: bool = False
    ) -> dict[str, Any]:
        ranked = self.rank(available)
        admissible = [
            item
            for item in ranked
            if may_state_change
            or item
            not in {"STATE_CHANGING_PROBE", "DESTRUCTIVE_PROBE"}
        ]
        if not admissible:
            return {
                "strategy": None,
                "available": ranked,
                "stop_here": True,
                "note": (
                    "No admissible strategy establishes this claim without "
                    "exceeding the current authorisation. Stop at the safest "
                    "defensible level, preserve the Evidence, and state the "
                    "remaining uncertainty instead of escalating silently."
                ),
            }
        return {
            "strategy": admissible[0],
            "available": ranked,
            "stop_here": False,
            "note": (
                "Least harmful admissible strategy first; higher-impact options "
                "remain listed so the choice is reviewable."
            ),
        }


def classify_and_authorise(
    store: Store,
    *,
    engagement_id: str,
    operation_fingerprint: str,
    method: str,
    resource: str = "",
    declared_intent: str = "",
    declared_tier: str | None = None,
    rollback_plan: str = "",
    policy_permitted: bool,
    policy_reason: str = "",
    requester: str = "",
    requested_at: str = "",
) -> ExecutionAuthorisation:
    """Convenience composition of classification and authorisation."""
    assessment = classify_effect(
        method=method,
        resource=resource,
        declared_intent=declared_intent,
        declared_tier=declared_tier,
        rollback_plan=rollback_plan,
    )
    return EffectAuthoriser(store).authorise(
        engagement_id=engagement_id,
        operation_fingerprint=operation_fingerprint,
        assessment=assessment,
        policy_permitted=policy_permitted,
        policy_reason=policy_reason,
        requester=requester,
        requested_at=requested_at,
    )
