"""Researcher-authenticated intervention over approved local services."""
from __future__ import annotations

from research_core.adaptive import AdaptiveInvestigationService
from research_core.identity import IdentityDenied, LocalIdentityAuthority
from research_core.store import Store


class ResearcherInterventionService:
    def __init__(
        self,
        store: Store,
        identity_authority: LocalIdentityAuthority,
        hypothesis_engine: object,
        critic_engine: object,
        learning_advisor: object,
        adaptive: AdaptiveInvestigationService,
    ):
        self.store = store
        self.identity_authority = identity_authority
        self.hypothesis_engine = hypothesis_engine
        self.critic_engine = critic_engine
        self.learning_advisor = learning_advisor
        self.adaptive = adaptive

    def _authorize(self, token: str, engagement_id: str) -> str:
        claims = self.identity_authority.verify(token)
        if claims.role not in {"RESEARCHER", "APPROVER"}:
            raise IdentityDenied("Identity lacks researcher privileges")
        if claims.engagement_id is not None and claims.engagement_id != engagement_id:
            raise IdentityDenied("Identity is bound to another Engagement")
        return claims.principal_id

    def snapshot(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        return {
            "engagement_id": engagement_id,
            "adaptive_actions": [
                item
                for item in self.store.list_adaptive_actions(engagement_id)
                if item["status"] == "PROPOSED"
            ],
            "open_objections": [
                item
                for finding in self.store.list_findings(engagement_id)
                for item in self.store.list_critic_objections(
                    str(finding["finding_id"])
                )
                if item["status"] == "OPEN"
            ],
            "pending_approvals": [
                item
                for item in self.store.list_approvals(engagement_id)
                if item["state"] == "PENDING"
            ],
        }

    def revise_from_action(
        self,
        engagement_id: str,
        action_id: str,
        *,
        token: str,
        claim: str,
        confidence: str,
        rationale: str,
        evidence_ids: list[str] | None = None,
        claim_scope: dict[str, object] | None = None,
    ) -> dict[str, object]:
        principal = self._authorize(token, engagement_id)
        action = next(
            (
                item
                for item in self.store.list_adaptive_actions(engagement_id)
                if item["action_id"] == action_id
            ),
            None,
        )
        if action is None:
            raise KeyError("Adaptive action does not exist")
        if action["status"] != "PROPOSED":
            raise ValueError("Only a proposed action can be applied")
        if action["action_type"] not in {"REVISE_OR_REOPEN", "RESOLVE_CONTEXT"}:
            raise ValueError("Only a revision or context-resolution action uses this intervention")
        hypothesis = self.store.get_hypothesis(str(action["hypothesis_id"]))
        if (
            hypothesis is None
            or str(hypothesis["engagement_id"]) != engagement_id
        ):
            raise ValueError("Action hypothesis is not in this Engagement")
        if action["action_type"] == "RESOLVE_CONTEXT":
            if claim_scope is None:
                raise ValueError("Context resolution requires a claim scope")
            revised = self.hypothesis_engine.resolve_missing_context(
                str(action["hypothesis_id"]),
                claim=claim,
                claim_scope=claim_scope,
                evidence_ids=evidence_ids or [],
                rationale=f"{rationale} (researcher {principal})",
            )
        else:
            revised = self.hypothesis_engine.revise_hypothesis(
                str(action["hypothesis_id"]),
                claim=claim,
                confidence=confidence,
                rationale=f"{rationale} (researcher {principal})",
                evidence_ids=evidence_ids,
            )
        self.store.set_adaptive_action_status(action_id, status="APPLIED")
        return {
            "action_id": action_id,
            "hypothesis_id": revised["hypothesis_id"],
            "version": revised["version"],
            "applied_by": principal,
        }

    def reject_action(
        self, engagement_id: str, action_id: str, *, token: str, reason: str
    ) -> dict[str, object]:
        principal = self._authorize(token, engagement_id)
        if not reason.strip():
            raise ValueError("Rejection reason is required")
        action = next(
            (
                item
                for item in self.store.list_adaptive_actions(engagement_id)
                if item["action_id"] == action_id
            ),
            None,
        )
        if action is None:
            raise KeyError("Adaptive action does not exist")
        updated = self.store.set_adaptive_action_status(
            action_id, status="REJECTED"
        )
        return {**updated, "rejected_by": principal, "reason": reason.strip()}

    def reopen_hypothesis(
        self,
        engagement_id: str,
        hypothesis_id: str,
        *,
        token: str,
        new_evidence_ids: list[str],
        rationale: str,
    ) -> dict[str, object]:
        principal = self._authorize(token, engagement_id)
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if (
            hypothesis is None
            or str(hypothesis["engagement_id"]) != engagement_id
        ):
            raise ValueError("Hypothesis is not in this Engagement")
        reopened = self.hypothesis_engine.reopen(
            hypothesis_id,
            new_evidence_ids=new_evidence_ids,
            rationale=f"{rationale} (researcher {principal})",
        )
        return {**reopened, "reopened_by": principal}

    def resolve_objection(
        self,
        engagement_id: str,
        objection_id: str,
        *,
        token: str,
        resolution: str,
    ) -> dict[str, object]:
        principal = self._authorize(token, engagement_id)
        objection = next(
            (
                item
                for finding in self.store.list_findings(engagement_id)
                for item in self.store.list_critic_objections(
                    str(finding["finding_id"])
                )
                if item["objection_id"] == objection_id
            ),
            None,
        )
        if objection is None:
            raise KeyError("Critic objection does not exist in this Engagement")
        return self.critic_engine.resolve_objection(
            objection_id, resolution=resolution, resolver=principal
        )

    def record_learning_feedback(
        self,
        engagement_id: str,
        *,
        token: str,
        knowledge_id: str,
        decision: str,
        reason: str,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
    ) -> dict[str, object]:
        principal = self._authorize(token, engagement_id)
        return self.learning_advisor.record_feedback(
            engagement_id,
            knowledge_id=knowledge_id,
            decision=decision,
            reason=f"{reason} (researcher {principal})",
            investigation_id=investigation_id,
            hypothesis_id=hypothesis_id,
        )
