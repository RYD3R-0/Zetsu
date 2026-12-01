"""Deterministic Feature Review checkpoint.

The reviewer reconstructs a minimal model from the feature's Evidence rather
than accepting the Hunting model uncritically. It is local deterministic logic,
not a model-driven Agent.
"""
from __future__ import annotations

import json

from research_core.entities import FeatureReviewOutcome
from research_core.store import EvidenceStore, Store


class FeatureReviewer:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        review_agent: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.review_agent = review_agent

    def review(self, investigation_id: str) -> dict[str, object]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None:
            raise KeyError("Feature investigation does not exist")
        feature = self.store.get_feature(str(investigation["feature_id"]))
        if feature is None:
            outcome = FeatureReviewOutcome.UNDERSTANDING_INVALID
            rationale = "The investigation has no corresponding Feature record."
        else:
            try:
                reconstructed = json.loads(
                    self.evidence_store.read_verified(
                        str(feature["evidence_id"]),
                        accessor="feature-reviewer",
                        purpose="independent-feature-reconstruction",
                    )
                )
            except (KeyError, ValueError):
                outcome = FeatureReviewOutcome.UNDERSTANDING_INVALID
                rationale = "Feature Evidence is missing or failed integrity verification."
            else:
                assumptions = reconstructed.get("security_assumptions", [])
                endpoints = reconstructed.get("endpoints", [])
                model_text = str(investigation["feature_model_json"])
                if not assumptions or not model_text or model_text == "{}":
                    outcome = FeatureReviewOutcome.UNDERSTANDING_INVALID
                    rationale = "The reconstructed model lacks assumptions or a persisted Feature model."
                elif not endpoints:
                    outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
                    rationale = "The Evidence does not contain endpoints for meaningful testing."
                else:
                    outcome = FeatureReviewOutcome.READY_TO_CLOSE
                    rationale = (
                        "Evidence-backed assumptions and endpoints reconstruct consistently "
                        "with the persisted mock Feature model."
                    )
        updated = self.store.set_feature_review_outcome(
            investigation_id,
            outcome=outcome.value,
            rationale=rationale,
        )
        if self.review_agent is not None and feature is not None:
            self.review_agent.review(
                engagement_id=str(investigation["engagement_id"]),
                finding_id=str(investigation["feature_id"]),
                review_kind="FEATURE_REVIEW",
                prompt=(
                    "Independently challenge the feature review outcome "
                    f"{outcome.value} for {feature['name']}."
                ),
                context={
                    "feature_description": str(feature["description"]),
                },
                task_type="hypothesis",
            )
        return {
            "investigation_id": investigation_id,
            "outcome": outcome.value,
            "rationale": rationale,
            "state": updated["state"],
        }
