"""Local methodology and blind-spot research agents.

They turn coverage and methodology context into bounded, evidence-linked
proposals. The model call goes through the configured provider gateway; the
default adapter is local and deterministic.
"""
from __future__ import annotations

import json

from research_core.learning import LearningSystem
from research_core.providers import ModelGateway
from research_core.store import Store


class MethodologyResearchAgent:
    def __init__(self, store: Store, gateway: ModelGateway, learning: LearningSystem):
        self.store = store
        self.gateway = gateway
        self.learning = learning

    def propose(self, engagement_id: str, *, vulnerability_class: str) -> dict[str, object]:
        if not vulnerability_class.strip():
            raise ValueError("Vulnerability class is required")
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Methodology research Engagement does not exist")
        response = self.gateway.complete(
            engagement_id,
            task_type="hypothesis",
            prompt=(
                "Propose a bounded methodology checklist for testing "
                f"{vulnerability_class} in an authorised web bug bounty target."
            ),
            system_prompt=(
                "Focus on authorization boundaries, state transitions, and "
                "evidence quality. Do not propose destructive or out-of-scope tests."
            ),
            context={"finding_summary": vulnerability_class},
        )
        knowledge = self.learning.record(
            layer="TARGET",
            title=f"Methodology proposal: {vulnerability_class}",
            body=response.content,
            provenance=f"methodology-agent:{response.provider}:{response.model_id}",
            applicability="Engagement only; verify against current scope and policy.",
            confidence="LOW",
            engagement_id=engagement_id,
        )
        event = self.store.publish_event(
            engagement_id,
            event_type="METHODOLOGY_RESEARCH_COMPLETED",
            aggregate_type="knowledge",
            aggregate_id=str(knowledge["knowledge_id"]),
            payload={"vulnerability_class": vulnerability_class},
        )
        return {
            "vulnerability_class": vulnerability_class,
            "knowledge_id": knowledge["knowledge_id"],
            "proposal": response.content,
            "event_id": event["event_id"],
        }


class BlindSpotResearchAgent:
    def __init__(self, store: Store, gateway: ModelGateway):
        self.store = store
        self.gateway = gateway

    def review(self, engagement_id: str) -> dict[str, object]:
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        investigated = {str(item["feature_id"]) for item in investigations}
        hypotheses = self.store.list_hypotheses(engagement_id)
        unresolved = [
            item for item in hypotheses if item["conclusion"] == "UNRESOLVED"
        ]
        gaps = [
            {
                "kind": "UNINVESTIGATED_FEATURE",
                "feature_id": feature["feature_id"],
                "name": feature["name"],
            }
            for feature in features
            if str(feature["feature_id"]) not in investigated
        ]
        if unresolved:
            gaps.append(
                {
                    "kind": "UNRESOLVED_HYPOTHESES",
                    "count": len(unresolved),
                }
            )
        response = self.gateway.complete(
            engagement_id,
            task_type="hypothesis",
            prompt=(
                "Review these coverage gaps and identify the highest-value next "
                f"checks: {json.dumps(gaps, sort_keys=True)}"
            ),
            context={"finding_summary": f"{len(gaps)} coverage gaps"},
        )
        event = self.store.publish_event(
            engagement_id,
            event_type="BLIND_SPOT_REVIEW_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={"gaps": gaps, "provider": response.provider},
        )
        return {
            "engagement_id": engagement_id,
            "gaps": gaps,
            "review": response.content,
            "event_id": event["event_id"],
        }
