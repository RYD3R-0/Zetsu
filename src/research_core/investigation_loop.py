"""Deterministic adaptive-investigation advisor for the local mock system."""
from __future__ import annotations

from research_core.store import Store


class InvestigationLoopAdvisor:
    def __init__(self, store: Store):
        self.store = store

    def next_actions(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        investigations = {
            str(item["feature_id"]): item
            for item in self.store.list_feature_investigations(engagement_id)
        }
        hypotheses = self.store.list_hypotheses(engagement_id)
        plans = self.store.list_test_plans(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        actions: list[dict[str, object]] = []

        for feature in self.store.list_features(engagement_id):
            feature_id = str(feature["feature_id"])
            if feature_id not in investigations:
                actions.append(
                    {
                        "action": "START_FEATURE_INVESTIGATION",
                        "feature_id": feature_id,
                        "reason": "An in-scope feature has no persistent Feature Investigation.",
                    }
                )
                continue
            feature_hypotheses = [
                item for item in hypotheses if item["feature_id"] == feature_id
            ]
            if not feature_hypotheses:
                actions.append(
                    {
                        "action": "GENERATE_HYPOTHESES",
                        "feature_id": feature_id,
                        "reason": "The Feature Investigation has no structured hypothesis.",
                    }
                )

        for hypothesis in hypotheses:
            hypothesis_id = str(hypothesis["hypothesis_id"])
            if hypothesis["lifecycle"] == "READY_FOR_TESTING" and not any(
                plan["hypothesis_id"] == hypothesis_id for plan in plans
            ):
                actions.append(
                    {
                        "action": "CREATE_TEST_PLAN",
                        "hypothesis_id": hypothesis_id,
                        "reason": "The hypothesis is ready but has no Test Plan.",
                    }
                )
            for plan in [p for p in plans if p["hypothesis_id"] == hypothesis_id]:
                if not any(
                    attempt["test_plan_id"] == plan["test_plan_id"]
                    for attempt in attempts
                ):
                    actions.append(
                        {
                            "action": "EXECUTE_TEST_PLAN",
                            "hypothesis_id": hypothesis_id,
                            "test_plan_id": plan["test_plan_id"],
                            "reason": "The Test Plan has no Test Attempt.",
                        }
                    )

        for attempt in attempts:
            if attempt["result"] == "INCONCLUSIVE":
                actions.append(
                    {
                        "action": "DESIGN_FOLLOW_UP_ATTEMPT",
                        "test_attempt_id": attempt["test_attempt_id"],
                        "reason": "The last mock attempt was inconclusive.",
                    }
                )

        if not actions:
            return {
                "state": "AWAITING_RESEARCHER",
                "actions": [],
                "reason": "No justified autonomous mock next step remains.",
            }
        return {
            "state": "ACTIVE",
            "actions": actions,
            "reason": "Deterministic mock workflow dependency analysis.",
        }
