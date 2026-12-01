"""Independent verification and adversarial critic for local mock findings."""
from __future__ import annotations

from research_core.entities import CriticOutcome, FindingQualification, VerificationOutcome
from research_core.store import EvidenceStore, Store


class VerificationEngine:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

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
        return verification


class CriticEngine:
    def __init__(self, store: Store):
        self.store = store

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
        return self.store.create_critic_review(
            finding_id,
            outcome=outcome,
            objection=objection,
            evidence_ids=evidence_ids,
        )
