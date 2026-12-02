"""Draft-only report writing from qualified, verified local mock findings."""
from __future__ import annotations

import html
import json

from research_core.store import Store


class ReportWriter:
    def __init__(
        self,
        store: Store,
        evidence_store: object | None = None,
        library: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.library = library

    def readiness(self, finding_id: str) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        checks: dict[str, bool] = {}
        checks["finding_exists"] = True
        checks["qualified_reportable"] = finding["qualification"] == "REPORTABLE"
        verifications = self.store.list_verifications(finding_id)
        checks["verified"] = bool(
            verifications and verifications[-1]["outcome"] == "VERIFIED"
        )
        critic = self.store.list_critic_reviews(finding_id)
        checks["no_material_objection"] = not (
            critic and critic[-1]["outcome"] == "MATERIAL_OBJECTION"
        )
        checks["no_open_objections"] = not self.store.has_open_critic_objections(
            finding_id
        )
        evidence_ok = False
        if verifications:
            evidence_ids = json.loads(str(verifications[-1]["evidence_ids_json"]))
            evidence_ok = bool(evidence_ids) and all(
                self.store.get_evidence(str(evidence_id)) is not None
                for evidence_id in evidence_ids
            )
            if evidence_ok and self.evidence_store is not None:
                try:
                    for evidence_id in evidence_ids:
                        self.evidence_store.read_verified(
                            str(evidence_id),
                            accessor="report-readiness",
                            purpose="draft-report-readiness",
                        )
                except (KeyError, ValueError):
                    evidence_ok = False
        checks["evidence_available"] = evidence_ok
        checks["all_passed"] = all(checks.values())
        return {
            "finding_id": finding_id,
            "ready": checks["all_passed"],
            "checks": checks,
        }

    def draft(
        self, finding_id: str, *, profile: str = "default"
    ) -> dict[str, object]:
        finding = self.store.get_finding(finding_id)
        if finding is None:
            raise KeyError("Finding does not exist")
        readiness = self.readiness(finding_id)
        if not readiness["ready"]:
            failed = [
                name for name, passed in readiness["checks"].items() if not passed
            ]
            raise PermissionError(
                "Report readiness checks failed: " + ", ".join(failed)
            )

        verifications = self.store.list_verifications(finding_id)
        evidence_ids = verifications[-1]["evidence_ids_json"]
        from research_core.report_profiles import validate_body

        body = self._render(finding, verifications[-1], evidence_ids)
        profile_check = validate_body(body, profile)
        if not profile_check["complete"]:
            raise PermissionError(
                "Report profile is incomplete: "
                + ", ".join(profile_check["missing"])
            )
        if self.library is not None:
            brief = self.library.brief(
                vulnerability_class=str(finding["vulnerability_class"]),
                query=f"{finding['vulnerability_class']} {finding_id}",
            )
            if brief["used"]:
                lines = [
                    "",
                    "## Reference research",
                    "",
                    "Local Report Intelligence Library references reviewed for this class:",
                    "",
                ]
                for reference in brief["references"]:
                    safe_title = html.escape(str(reference["title"]))
                    safe_source = html.escape(str(reference["source"]))
                    safe_lessons = html.escape(str(reference["lessons"]))
                    lines.append(
                        f"- **{safe_title}** "
                        f"(score {reference['score']}, source: {safe_source}). "
                        f"{safe_lessons}"
                    )
                body += "\n".join(lines) + "\n"
        return self.store.create_report(
            str(finding["engagement_id"]),
            finding_id=finding_id,
            title=f"{finding['vulnerability_class']} in mock target",
            body_markdown=body,
            profile=profile,
        )

    def revise(
        self,
        report_id: str,
        *,
        body_markdown: str,
        reason: str,
        profile: str | None = None,
    ) -> dict[str, object]:
        from research_core.report_profiles import validate_body

        if profile is not None and not validate_body(body_markdown, profile)["complete"]:
            raise PermissionError("Report profile is incomplete")
        return self.store.revise_report(
            report_id,
            body_markdown=body_markdown,
            reason=reason,
            profile=profile,
        )

    def revisions(self, report_id: str) -> list[dict[str, object]]:
        return self.store.list_report_revisions(report_id)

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
