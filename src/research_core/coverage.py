"""Coverage and gap reporting for the local mock research workflow."""
from __future__ import annotations

from research_core.store import Store


class CoverageService:
    def __init__(self, store: Store):
        self.store = store

    def report(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        features = self.store.list_features(engagement_id)
        investigations = {
            str(item["feature_id"]): item
            for item in self.store.list_feature_investigations(engagement_id)
        }
        hypotheses = self.store.list_hypotheses(engagement_id)
        plans = self.store.list_test_plans(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        findings = self.store.list_findings(engagement_id)
        reports = self.store.list_reports(engagement_id)

        gaps: list[dict[str, str]] = []
        for feature in features:
            feature_id = str(feature["feature_id"])
            if feature_id not in investigations:
                gaps.append(
                    {
                        "type": "FEATURE_WITHOUT_INVESTIGATION",
                        "id": feature_id,
                        "reason": "Feature has no persistent investigation.",
                    }
                )
        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis["hypothesis_id"])
            if not any(plan["hypothesis_id"] == hypothesis_id for plan in plans):
                gaps.append(
                    {
                        "type": "HYPOTHESIS_WITHOUT_TEST_PLAN",
                        "id": hypothesis_id,
                        "reason": "Hypothesis has no Test Plan.",
                    }
                )
        for plan in plans:
            plan_id = str(plan["test_plan_id"])
            if not any(attempt["test_plan_id"] == plan_id for attempt in attempts):
                gaps.append(
                    {
                        "type": "TEST_PLAN_WITHOUT_ATTEMPT",
                        "id": plan_id,
                        "reason": "Test Plan has no Test Attempt.",
                    }
                )
        for attempt in attempts:
            if attempt["result"] == "INCONCLUSIVE":
                gaps.append(
                    {
                        "type": "INCONCLUSIVE_ATTEMPT",
                        "id": str(attempt["test_attempt_id"]),
                        "reason": "Attempt is inconclusive and may need a follow-up.",
                    }
                )
        for investigation in investigations.values():
            if investigation["state"] == "INVESTIGATING":
                gaps.append(
                    {
                        "type": "FEATURE_REVIEW_PENDING",
                        "id": str(investigation["investigation_id"]),
                        "reason": "Feature Review is not complete.",
                    }
                )

        return {
            "engagement_id": engagement_id,
            "counts": {
                "assets": len(self.store.list_assets(engagement_id)),
                "applications": len(self.store.list_applications(engagement_id)),
                "features": len(features),
                "investigations": len(investigations),
                "hypotheses": len(hypotheses),
                "test_plans": len(plans),
                "test_attempts": len(attempts),
                "findings": len(findings),
                "reports": len(reports),
            },
            "gaps": gaps,
            "gap_count": len(gaps),
            "coverage_note": (
                "Coverage is dimensional, not a single percentage. Gaps remain "
                "visible and are not evidence of absence."
            ),
        }
