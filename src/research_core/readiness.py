"""Coverage-based Recon readiness evaluation (RW51/RW59)."""
from __future__ import annotations

from research_core.store import Store


class ReconReadiness:
    def __init__(self, store: Store):
        self.store = store

    def evaluate(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        assets = self.store.list_assets(engagement_id)
        in_scope = [
            asset for asset in assets if asset["scope_status"] == "IN_SCOPE"
        ]
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        runs = self.store.list_recon_runs(engagement_id)
        sessions = self.store.list_browser_sessions(engagement_id)
        reasons: list[str] = []
        ready = True
        if not in_scope:
            ready = False
            reasons.append("No in-scope assets are registered.")
        if in_scope and len(applications) < len(in_scope):
            ready = False
            reasons.append("Not every in-scope asset has a mapped application.")
        if not features:
            ready = False
            reasons.append("No features have been discovered.")
        if not runs or runs[-1]["state"] not in {"READY", "COMPLETED"}:
            ready = False
            reasons.append("No Recon run has reached READY.")
        return {
            "engagement_id": engagement_id,
            "state": "INITIAL_RECON_READY" if ready else "NOT_READY",
            "ready": ready,
            "counts": {
                "assets": len(assets),
                "in_scope_assets": len(in_scope),
                "out_of_scope_assets": len(assets) - len(in_scope),
                "applications": len(applications),
                "features": len(features),
                "browser_sessions": len(sessions),
                "recon_runs": len(runs),
            },
            "reasons": reasons,
            "note": (
                "Readiness is coverage-based; it does not mean every possible "
                "asset or feature has been found."
            ),
        }
