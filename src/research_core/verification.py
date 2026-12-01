"""Independent verification and adversarial critic for local mock findings."""
from __future__ import annotations

from research_core.entities import CriticOutcome, FindingQualification, VerificationOutcome
from research_core.store import EvidenceStore, Store


class VerificationEngine:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        review_agent: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.review_agent = review_agent

    def verify(
        self,
        finding_id: str,
        *,
        evidence_ids: list[str],
        reproducible: bool,
        impact_demonstrated: bool,
        alternative_explanations_resolved: bool,
        rationale: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if not evidence_ids:
            raise ValueError("Verification requires Evidence references")
        for evidence_id in evidence_ids:
            record = self.store.get_evidence(evidence_id)
            if record is None:
                raise ValueError("Verification Evidence does not exist")
            if record["engagement_id"] != finding["engagement_id"]:
                raise ValueError("Verification Evidence must belong to the Engagement")
            self.evidence_store.read_verified(evidence_id)

        if not reproducible or not impact_demonstrated:
            outcome = VerificationOutcome.NOT_VERIFIED
        elif not alternative_explanations_resolved:
            outcome = VerificationOutcome.INCONCLUSIVE
        else:
            outcome = VerificationOutcome.VERIFIED

        verification = self.store.create_verification(
            finding_id,
            outcome=outcome.value,
            rationale=rationale,
            evidence_ids=evidence_ids,
        )
        if outcome is VerificationOutcome.VERIFIED:
            self.store.set_finding_qualification(
                finding_id,
                FindingQualification.CONFIRMED.value,
            )
        elif outcome is VerificationOutcome.INCONCLUSIVE:
            self.store.set_finding_qualification(
                finding_id,
                FindingQualification.UNRESOLVED.value,
            )
        else:
            self.store.set_finding_qualification(
                finding_id,
                FindingQualification.NOT_EXPLOITABLE.value,
            )
        if self.review_agent is not None:
            self.review_agent.review(
                engagement_id=str(finding["engagement_id"]),
                finding_id=finding_id,
                review_kind="VERIFICATION",
                prompt=(
                    "Review a verification decision for "
                    f"{finding['vulnerability_class']}. Deterministic outcome: "
                    f"{outcome.value}. Challenge whether the evidence proves impact."
                ),
                context={
                    "finding_summary": f"{finding['vulnerability_class']}",
                    "verification_rationale": rationale,
                },
                task_type="verification",
            )
        return verification


class ChainVerificationService:
    """Verifies an ordered composite chain against Evidence for each step."""

    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def verify(
        self,
        finding_id: str,
        *,
        steps: list[dict[str, object]],
        rationale: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if not steps:
            raise ValueError("A verification chain requires at least one step")
        all_evidence: list[str] = []
        valid = True
        for step in steps:
            evidence_ids = step.get("evidence_ids", [])
            if not isinstance(evidence_ids, list) or not evidence_ids:
                valid = False
                continue
            for evidence_id in evidence_ids:
                record = self.store.get_evidence(str(evidence_id))
                if record is None or record["engagement_id"] != finding["engagement_id"]:
                    valid = False
                    continue
                try:
                    self.evidence_store.read_verified(
                        str(evidence_id),
                        accessor="chain-verifier",
                        purpose="chain-verification",
                    )
                except (KeyError, ValueError):
                    valid = False
                all_evidence.append(str(evidence_id))
        outcome = "VERIFIED" if valid else "INVALID_VERIFICATION"
        chain = self.store.create_verification_chain(
            finding_id,
            steps=steps,
            outcome=outcome,
            rationale=rationale,
        )
        self.store.create_verification(
            finding_id,
            outcome=outcome,
            rationale=rationale,
            evidence_ids=sorted(set(all_evidence)),
        )
        if outcome == "VERIFIED":
            self.store.set_finding_qualification(finding_id, "CONFIRMED")
        return chain


class CriticEngine:
    def __init__(self, store: Store, review_agent: object | None = None):
        self.store = store
        self.review_agent = review_agent

    def review(
        self,
        finding_id: str,
        *,
        evidence_ids: list[str],
        material_objection: bool,
        objection: str,
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if not evidence_ids:
            raise ValueError("Critic review requires Evidence references")
        outcome = (
            CriticOutcome.MATERIAL_OBJECTION.value
            if material_objection
            else CriticOutcome.NO_OBJECTION.value
        )
        review = self.store.create_critic_review(
            finding_id,
            outcome=outcome,
            objection=objection,
            evidence_ids=evidence_ids,
        )
        if self.review_agent is not None:
            self.review_agent.review(
                engagement_id=str(finding["engagement_id"]),
                finding_id=finding_id,
                review_kind="CRITIC",
                prompt=(
                    "Challenge the finding claim for "
                    f"{finding['vulnerability_class']}. Critic outcome: {outcome}."
                ),
                context={
                    "finding_summary": f"{finding['vulnerability_class']}",
                    "critic_objection": objection,
                },
                task_type="critic",
            )
        return review
