"""Structured Recon-to-Hunting handoff contract."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from research_core.store import Store


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load(value: str | None) -> object:
    return json.loads(str(value or "{}"))


class ReconHandoffService:
    def __init__(self, store: Store, evidence_store: object, coverage: object | None = None):
        self.store = store
        self.evidence_store = evidence_store
        self.coverage = coverage

    def _feature_endpoints(self, feature: dict) -> list[dict]:
        try:
            payload = _load(
                self.evidence_store.read_verified(
                    str(feature["evidence_id"]),
                    accessor="recon-handoff",
                    purpose="recon-to-hunting-handoff",
                ).decode("utf-8")
            )
        except (KeyError, ValueError, FileNotFoundError, json.JSONDecodeError):
            return []
        return [
            item for item in payload.get("endpoints", []) if isinstance(item, dict)
        ]

    def build(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        assets = self.store.list_assets(engagement_id)
        applications = self.store.list_applications(engagement_id)
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        investigated = {str(item["feature_id"]) for item in investigations}
        leads = self.store.list_leads(engagement_id)
        sessions = self.store.list_account_sessions(engagement_id)
        endpoint_templates = self.store.list_endpoint_templates(engagement_id)
        recon_runs = self.store.list_recon_runs(engagement_id)
        recon_run_id = str(recon_runs[-1]["recon_run_id"]) if recon_runs else None
        # One handoff per recon run. The live recon engine builds one at the end of a run,
        # and the orchestrator's recon handler builds another immediately afterwards; both
        # describe the same run. Measured: four pipeline passes left two handoff rows per
        # STANDARD run. Idempotence belongs here, where every caller converges.
        if recon_run_id:
            with self.store._connect() as connection:
                existing = connection.execute(
                    "SELECT handoff_id, handoff_json FROM recon_handoffs "
                    "WHERE engagement_id = ? AND recon_run_id = ? "
                    "ORDER BY created_at DESC LIMIT 1",
                    (engagement_id, recon_run_id),
                ).fetchone()
            if existing is not None:
                return {
                    "handoff_id": str(existing["handoff_id"]),
                    **json.loads(str(existing["handoff_json"])),
                }
        feature_items = []
        unknowns = []
        recommendations = []
        coverage_gaps = set()
        for feature in features:
            endpoints = self._feature_endpoints(feature)
            class_set = sorted(
                {
                    str(item.get("function_class") or "")
                    for item in endpoints
                    if item.get("function_class")
                }
            )
            feature_items.append(
                {
                    "feature_id": feature["feature_id"],
                    "name": feature["name"],
                    "description": feature.get("description"),
                    "state": feature.get("state"),
                    "function_classes": class_set,
                    "endpoints": endpoints,
                    "investigated": str(feature["feature_id"]) in investigated,
                    "evidence_id": feature["evidence_id"],
                }
            )
            if str(feature["feature_id"]) not in investigated:
                recommendations.append(
                    {
                        "action": "OPEN_FEATURE_INVESTIGATION",
                        "feature_id": feature["feature_id"],
                        "reason": "Feature has not been investigated.",
                    }
                )
            if not endpoints:
                unknowns.append(
                    {
                        "kind": "FEATURE_WITHOUT_ENDPOINTS",
                        "feature_id": feature["feature_id"],
                    }
                )
            for function_class in class_set:
                if function_class in {
                    "AUTHENTICATION",
                    "REST_API",
                    "GRAPHQL",
                    "BUSINESS_LOGIC",
                    "FILE_HANDLING",
                }:
                    continue
                unknowns.append(
                    {
                        "kind": "UNCLASSIFIED_FUNCTION_CLASS",
                        "feature_id": feature["feature_id"],
                        "function_class": function_class,
                    }
                )
        if self.coverage is not None:
            for vector in self.coverage.list_vectors():
                status = vector["vector"]
                if (
                    status.get("positive_verification_supported")
                    not in {"MOCK_TESTED", "INTEGRATION_TESTED"}
                    or status.get("negative_verification_supported")
                    not in {"MOCK_TESTED", "INTEGRATION_TESTED"}
                ):
                    coverage_gaps.add(str(vector["subclass_id"]))
        if not sessions:
            unknowns.append(
                {"kind": "NO_AUTHENTICATED_SESSION_CONTEXT", "feature_id": None}
            )
        handoff = {
            "schema_version": 1,
            "engagement_id": engagement_id,
            "recon_run_id": recon_run_id,
            "assets": [
                {
                    "asset_id": item["asset_id"],
                    "origin": item.get("origin"),
                    "scope_status": item.get("scope_status"),
                    "testing_eligibility": item.get("testing_eligibility"),
                }
                for item in assets
            ],
            "applications": [
                {
                    "application_id": item["application_id"],
                    "name": item.get("name"),
                    "kind": item.get("kind"),
                    "origin": item.get("origin"),
                }
                for item in applications
            ],
            "features": feature_items,
            "endpoint_templates": [
                {
                    "template_id": item["template_id"],
                    "path_template": item.get("template"),
                    "method": item.get("method"),
                    "occurrences": item.get("occurrences"),
                }
                for item in endpoint_templates
            ],
            "leads": [
                {
                    "lead_id": item["lead_id"],
                    "title": item["title"],
                    "category": item["category"],
                    "confidence": item["confidence"],
                    "evidence_ids": _load(str(item["evidence_ids_json"])),
                }
                for item in leads
            ],
            "auth_contexts": [
                {
                    "label": item["label"],
                    "role": item["role"],
                    "tenant": item["tenant"],
                    "auth_state": item["auth_state"],
                }
                for item in sessions
            ],
            "coverage_gaps": sorted(coverage_gaps),
            "unknowns": unknowns[:50],
            "recommendations": recommendations[:50],
            "provenance": {
                "source": "persisted local recon records",
                "created_by": "recon-handoff-service",
                "external_access": False,
            },
            "created_at": _now(),
        }
        handoff_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                "INSERT INTO recon_handoffs "
                "(handoff_id, engagement_id, recon_run_id, handoff_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    handoff_id,
                    engagement_id,
                    recon_run_id,
                    json.dumps(handoff, sort_keys=True),
                    handoff["created_at"],
                ),
            )
        self.store.publish_event(
            engagement_id,
            event_type="RECON_HUNTING_HANDOFF_READY",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "handoff_id": handoff_id,
                "features": len(feature_items),
                "coverage_gaps": len(coverage_gaps),
                "unknowns": len(unknowns),
                "recommendations": len(recommendations),
            },
        )
        return {"handoff_id": handoff_id, **handoff}

    def list_handoffs(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM recon_handoffs WHERE engagement_id = ? "
                "ORDER BY created_at, handoff_id",
                (engagement_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["handoff"] = _load(str(item.pop("handoff_json")))
            result.append(item)
        return result

    def latest(self, engagement_id: str) -> dict[str, object] | None:
        items = self.list_handoffs(engagement_id)
        return items[-1] if items else None
