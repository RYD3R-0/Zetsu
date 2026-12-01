"""Draft-only report writing from qualified, verified local mock findings."""
from __future__ import annotations

from research_core.store import Store


class ReportWriter:
    def __init__(self, store: Store):
        self.store = store

    def draft(self, finding_id: str) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        if finding["qualification"] != "REPORTABLE":
            raise PermissionError("Only a REPORTABLE finding can be drafted")
        verifications = self.store.list_verifications(finding_id)
        if not verifications or verifications[-1]["outcome"] != "VERIFIED":
            raise PermissionError("A current VERIFIED outcome is required")
        critic = self.store.list_critic_reviews(finding_id)
        if critic and critic[-1]["outcome"] == "MATERIAL_OBJECTION":
            raise PermissionError("An unresolved material Critic objection blocks drafting")

        evidence_ids = verifications[-1]["evidence_ids_json"]
        body = self._render(finding, verifications[-1], evidence_ids)
        return self.store.create_report(
            str(finding["engagement_id"]),
            finding_id=finding_id,
            title=f"{finding['vulnerability_class']} in mock target",
            body_markdown=body,
        )

    @staticmethod
    def _render(finding: dict[str, object], verification: dict[str, object], evidence_ids: str) -> str:
        return f"""# {finding['vulnerability_class']}

## Business impact

I reproduced a simulated access-control boundary failure in the local mock
fixture for this Engagement. The mock evidence demonstrates the effect; it does
not represent a live target.

## Summary

I observed that the synthetic alternate-account request returned another
account's record. The baseline request returned the owning account's record.
This is the security-relevant difference captured by the mock execution
records.

## Reproduction

1. Run the authorized mock baseline operation under the owning mock account.
2. Run the synthetic alternate-account variation with the same operation.
3. Compare the deterministic responses recorded as Evidence.
4. Review the Verification and Critic records attached to this finding.

## Proof of concept

Evidence references: {evidence_ids}

Verification rationale: {verification['rationale']}

## Impact and limitations

The demonstrated impact is limited to the deterministic local mock fixture.
This draft must not be submitted as a live finding. No external target was
contacted and no real user data was accessed.

## Evidence and provenance

All material claims in this draft refer to the persisted mock Evidence and
verification records listed above.
"""
