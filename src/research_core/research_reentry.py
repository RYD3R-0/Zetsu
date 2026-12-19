"""Bounded automatic research re-entry when new surfaces or Evidence appear.

The service compares persisted Feature/Lead/Evidence snapshots and, when new
surfaces are discovered during a campaign, creates the missing Feature
Investigation and runs the existing Hypothesis Engine for those surfaces. It is
idempotent and bounded, emits audit events, and grants no execution authority.
"""
from __future__ import annotations

import json
from typing import Any

from research_core.store import EvidenceStore, Store


class ResearchReentryService:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        hunting_engine: object,
        hypothesis_engine: object,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.hunting_engine = hunting_engine
        self.hypothesis_engine = hypothesis_engine

    def snapshot(self, engagement_id: str) -> dict[str, object]:
        return {
            "feature_ids": sorted(
                {
                    str(item["feature_id"])
                    for item in self.store.list_features(engagement_id)
                }
            ),
            "lead_ids": sorted(
                {
                    str(item["lead_id"])
                    for item in self.store.list_leads(engagement_id)
                }
            ),
            "evidence_ids": sorted(
                {
                    str(item["evidence_id"])
                    for item in self.store.list_evidence(engagement_id)
                }
            ),
        }

    def detect(
        self, engagement_id: str, baseline: dict[str, object]
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Research re-entry requires an existing Engagement")
        current = self.snapshot(engagement_id)
        baseline_features = set(baseline.get("feature_ids") or [])
        baseline_leads = set(baseline.get("lead_ids") or [])
        baseline_evidence = set(baseline.get("evidence_ids") or [])
        new_features = sorted(
            set(current["feature_ids"]) - baseline_features  # type: ignore[arg-type]
        )
        new_leads = sorted(
            set(current["lead_ids"]) - baseline_leads  # type: ignore[arg-type]
        )
        new_evidence = sorted(
            set(current["evidence_ids"]) - baseline_evidence  # type: ignore[arg-type]
        )
        existing_features = {
            str(item["feature_id"])
            for item in self.store.list_feature_investigations(engagement_id)
        }
        uninvestigated = [
            feature_id
            for feature_id in new_features
            if feature_id not in existing_features
        ]
        return {
            "engagement_id": engagement_id,
            "new_feature_ids": new_features,
            "new_lead_ids": new_leads,
            "new_evidence_ids": new_evidence,
            "new_evidence_count": len(new_evidence),
            "uninvestigated_feature_ids": uninvestigated,
            "requires_reentry": bool(new_features or new_leads or new_evidence),
            "reentry_reason": (
                "NEW_UNINVESTIGATED_FEATURE"
                if uninvestigated
                else (
                    "NEW_SURFACE_OR_EVIDENCE"
                    if new_features or new_leads or new_evidence
                    else ""
                )
            ),
        }

    def apply(
        self,
        engagement_id: str,
        baseline: dict[str, object],
        *,
        reason: str = "",
        max_features: int = 10,
    ) -> dict[str, object]:
        """Create investigations and hypotheses for newly discovered Features."""
        if max_features <= 0 or max_features > 25:
            raise ValueError("Re-entry feature bound must be between 1 and 25")
        detected = self.detect(engagement_id, baseline)
        if not detected["requires_reentry"]:
            return {
                **detected,
                "applied": False,
                "investigations_created": 0,
                "hypotheses_created": 0,
                "hypothesis_ids": [],
                "investigation_ids": [],
                "skipped_feature_ids": [],
                "execution_authorized": False,
            }
        investigations_created = 0
        hypotheses_created = 0
        investigation_ids: list[str] = []
        hypothesis_ids: list[str] = []
        skipped: list[dict[str, str]] = []
        target_features = list(detected["uninvestigated_feature_ids"])[:max_features]
        for feature_id in target_features:
            feature = self.store.get_feature(feature_id)
            if feature is None or str(feature["engagement_id"]) != engagement_id:
                skipped.append({"feature_id": feature_id, "reason": "missing_or_foreign"})
                continue
            evidence_id = str(feature.get("evidence_id") or "")
            try:
                payload = json.loads(
                    self.evidence_store.read_verified(
                        evidence_id,
                        accessor="research-reentry",
                        purpose="reentry-feature-model",
                    )
                )
            except (KeyError, ValueError, OSError, json.JSONDecodeError):
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            try:
                investigation = self.hunting_engine.start_feature_investigation(
                    engagement_id,
                    feature_id=feature_id,
                    feature_model={
                        "roles": ["account-a", "account-b"],
                        "trust_boundaries": ["authenticated account", "tenant"],
                        "assumptions": payload.get("security_assumptions", []),
                        "endpoints": payload.get("endpoints", []),
                    },
                )
            except Exception as exc:  # noqa: BLE001 - report per-feature skip honestly
                skipped.append(
                    {"feature_id": feature_id, "reason": type(exc).__name__}
                )
                continue
            investigations_created += 1
            investigation_id = str(investigation["investigation_id"])
            investigation_ids.append(investigation_id)
            try:
                generated = self.hypothesis_engine.generate_for_investigation(
                    engagement_id, investigation_id
                )
            except Exception as exc:  # noqa: BLE001
                skipped.append(
                    {"feature_id": feature_id, "reason": f"hypothesize:{type(exc).__name__}"}
                )
                continue
            hypotheses_created += len(generated)
            hypothesis_ids.extend(str(item["hypothesis_id"]) for item in generated)
        applied = bool(investigations_created or hypotheses_created)
        result = {
            **detected,
            "applied": applied,
            "reason": reason or str(detected.get("reentry_reason") or ""),
            "investigations_created": investigations_created,
            "hypotheses_created": hypotheses_created,
            "investigation_ids": investigation_ids,
            "hypothesis_ids": hypothesis_ids,
            "skipped_feature_ids": skipped,
            "execution_authorized": False,
        }
        self.store.publish_event(
            engagement_id,
            event_type="RESEARCH_REENTRY_APPLIED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "reason": result["reason"],
                "new_features": len(detected["new_feature_ids"]),
                "new_leads": len(detected["new_lead_ids"]),
                "new_evidence": len(detected["new_evidence_ids"]),
                "investigations_created": investigations_created,
                "hypotheses_created": hypotheses_created,
                "applied": applied,
                "execution_authorized": False,
            },
        )
        return result


__all__ = ["ResearchReentryService"]
