"""Tiered traffic analysis.

Tier 1 is deterministic parsing/template extraction for every captured record.
Tier 2 optionally asks the configured model gateway for a single batch summary.
The default path never calls a model per request.
"""
from __future__ import annotations

import json

from research_core.providers import ModelGateway
from research_core.store import Store
from research_core.traffic_analysis import TrafficAnalysis


class TieredAnalyzer:
    def __init__(
        self,
        store: Store,
        traffic: TrafficAnalysis | None = None,
        gateway: ModelGateway | None = None,
    ):
        self.store = store
        self.traffic = traffic or TrafficAnalysis(store)
        self.gateway = gateway

    def analyze(self, engagement_id: str, *, model_summary: bool = False) -> dict[str, object]:
        baseline = self.traffic.analyze(engagement_id)
        summary = {
            "records": baseline["records"],
            "templates": len(baseline["templates"]),
            "statuses": baseline["statuses"],
            "initiators": baseline["initiators"],
        }
        model_calls = 0
        model_text: str | None = None
        if model_summary and self.gateway is not None:
            response = self.gateway.complete(
                engagement_id,
                task_type="recon",
                prompt=(
                    "Summarize these deterministic traffic-analysis counts and "
                    f"identify high-value review areas: {json.dumps(summary, sort_keys=True)}"
                ),
                context={"finding_summary": "tiered traffic summary"},
            )
            model_calls = 1
            model_text = response.content
        self.store.publish_event(
            engagement_id,
            event_type="TIERED_ANALYSIS_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "records": baseline["records"],
                "model_calls": model_calls,
                "per_record_model_calls": False,
            },
        )
        return {
            "engagement_id": engagement_id,
            "baseline": summary,
            "tier1": "deterministic-per-record",
            "tier2_model_calls": model_calls,
            "per_record_model_calls": False,
            "model_summary": model_text,
        }
