"""Explainable, deterministic asset prioritization for mock Recon."""
from __future__ import annotations

from research_core.entities import AssetEligibility, AssetKind, AssetScopeStatus
from research_core.store import Store

_KIND_WEIGHT = {
    AssetKind.WEB_APP.value: 3.0,
    AssetKind.API.value: 3.0,
    AssetKind.GRAPHQL.value: 3.0,
    AssetKind.SERVICE.value: 2.0,
    AssetKind.DOCUMENTATION.value: 1.0,
    AssetKind.UNKNOWN.value: 0.5,
}


class AssetPrioritizer:
    def __init__(self, store: Store):
        self.store = store

    def rank(self, engagement_id: str) -> list[dict[str, object]]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        feature_counts: dict[str, int] = {}
        for feature in features:
            application_id = str(feature["application_id"])
            feature_counts[application_id] = feature_counts.get(application_id, 0) + 1

        ranked: list[dict[str, object]] = []
        for asset in self.store.list_assets(engagement_id):
            score = 0.0
            reasons: list[str] = []
            if asset["scope_status"] == AssetScopeStatus.IN_SCOPE.value:
                score += 5.0
                reasons.append("in scope")
            if asset["eligibility"] == AssetEligibility.ELIGIBLE.value:
                score += 3.0
                reasons.append("eligible for authorized mock testing")
            kind_weight = _KIND_WEIGHT.get(str(asset["kind"]), 0.0)
            score += kind_weight
            reasons.append(f"asset kind {asset['kind']} (+{kind_weight:g})")
            asset_apps = [
                item for item in applications if item["asset_id"] == asset["asset_id"]
            ]
            if asset_apps:
                score += 2.0
                reasons.append("application mapped (+2)")
                feature_count = sum(
                    feature_counts.get(str(item["application_id"]), 0)
                    for item in asset_apps
                )
                score += min(feature_count * 0.5, 5.0)
                reasons.append(f"{feature_count} feature(s) mapped")
            ranked.append(
                {
                    "asset_id": asset["asset_id"],
                    "origin": asset["origin"],
                    "scope_status": asset["scope_status"],
                    "eligibility": asset["eligibility"],
                    "score": round(score, 2),
                    "reasons": reasons,
                }
            )
        ranked.sort(key=lambda item: (-float(item["score"]), str(item["origin"])))
        return ranked
