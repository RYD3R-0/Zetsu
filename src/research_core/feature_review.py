"""Deterministic Feature Review checkpoint.

The reviewer reconstructs a minimal model from the feature's Evidence rather
than accepting the Hunting model uncritically. It is local deterministic logic,
not a model-driven Agent.
"""
from __future__ import annotations

import json

from research_core.entities import FeatureReviewOutcome
from research_core.store import EvidenceStore, Store


def compare_feature_reviews(
    records: list[dict],
    *,
    from_version: int | None = None,
    to_version: int | None = None,
) -> dict[str, object]:
    """Compare two persisted Feature Review records without mutating state."""
    if len(records) < 2:
        return {
            "available": False,
            "reason": "At least two persisted Feature Reviews are required",
            "review_count": len(records),
        }
    by_version = {int(item["version"]): item for item in records}
    available = sorted(by_version)
    left_version = from_version or available[-2]
    right_version = to_version or available[-1]
    if left_version not in by_version or right_version not in by_version:
        raise ValueError("Requested Feature Review version does not exist")
    left = by_version[left_version]
    right = by_version[right_version]
    left_checks = json.loads(str(left["checks_json"]))
    right_checks = json.loads(str(right["checks_json"]))
    left_gaps = json.loads(str(left["gaps_json"]))
    right_gaps = json.loads(str(right["gaps_json"]))
    check_changes = [
        {
            "check": name,
            "from": left_checks.get(name),
            "to": right_checks.get(name),
        }
        for name in sorted(set(left_checks) | set(right_checks))
        if left_checks.get(name) != right_checks.get(name)
    ]
    new_gaps = [item for item in right_gaps if item not in left_gaps]
    resolved_gaps = [item for item in left_gaps if item not in right_gaps]
    unchanged_gaps = [item for item in right_gaps if item in left_gaps]
    return {
        "available": True,
        "from_version": left_version,
        "to_version": right_version,
        "from_outcome": left["outcome"],
        "to_outcome": right["outcome"],
        "outcome_changed": left["outcome"] != right["outcome"],
        "check_changes": check_changes,
        "new_gaps": new_gaps,
        "resolved_gaps": resolved_gaps,
        "unchanged_gaps": unchanged_gaps,
        "gap_count_change": len(right_gaps) - len(left_gaps),
        "from_created_at": left["created_at"],
        "to_created_at": right["created_at"],
        "summary": (
            f"{left['outcome']} -> {right['outcome']}; "
            f"{len(check_changes)} check change(s); "
            f"{len(new_gaps)} new gap(s); {len(resolved_gaps)} resolved gap(s)"
        ),
    }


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
        checks: dict[str, bool] = {}
        gaps: list[str] = []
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
                model = json.loads(str(investigation["feature_model_json"]))
                roles = model.get("roles", []) if isinstance(model, dict) else []
                function_classes = {
                    str(endpoint.get("function_class", ""))
                    for endpoint in endpoints
                    if endpoint.get("function_class")
                }
                model_endpoints = (
                    model.get("endpoints", []) if isinstance(model, dict) else []
                )
                model_paths = {
                    str(endpoint.get("path_template", ""))
                    for endpoint in model_endpoints
                    if isinstance(endpoint, dict)
                }
                evidence_paths = {
                    str(endpoint.get("path_template", ""))
                    for endpoint in endpoints
                    if isinstance(endpoint, dict)
                }
                model_assumptions = set(
                    model.get("assumptions", []) if isinstance(model, dict) else []
                )
                evidence_assumptions = set(str(item) for item in assumptions)
                contradictions = sorted(model_paths - evidence_paths)
                missing_assumptions = sorted(evidence_assumptions - model_assumptions)
                gaps.extend(f"model endpoint absent from Evidence: {item}" for item in contradictions)
                gaps.extend(
                    f"Evidence assumption absent from model: {item}"
                    for item in missing_assumptions
                )
                checks = {
                    "security_assumptions": bool(assumptions),
                    "endpoints": bool(endpoints),
                    "roles": bool(roles),
                    "function_classes": bool(function_classes),
                    "endpoint_models": all(
                        endpoint.get("path_template") and endpoint.get("methods")
                        for endpoint in endpoints
                    ),
                    "no_endpoint_contradictions": not contradictions,
                    "assumption_coverage": not missing_assumptions,
                    "workflow_classes": "BUSINESS_LOGIC" in function_classes,
                }
                if not assumptions or not model:
                    outcome = FeatureReviewOutcome.UNDERSTANDING_INVALID
                    rationale = (
                        "The reconstructed model lacks assumptions or a persisted "
                        f"Feature model. Checks: {checks}"
                    )
                elif not endpoints:
                    outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
                    rationale = (
                        "The Evidence does not contain endpoints for meaningful "
                        f"testing. Checks: {checks}"
                    )
                elif not roles:
                    outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
                    rationale = (
                        "The persisted Feature model does not identify role/account "
                        f"contexts for authorization testing. Checks: {checks}"
                    )
                elif not checks["endpoint_models"]:
                    outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
                    rationale = (
                        "One or more reconstructed endpoints lack a path template or "
                        f"method. Checks: {checks}; gaps: {gaps}"
                    )
                elif contradictions or missing_assumptions:
                    outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
                    rationale = (
                        "Independent reconstruction found model/Evidence contradictions "
                        f"or uncovered assumptions. Checks: {checks}; gaps: {gaps}"
                    )
                else:
                    outcome = FeatureReviewOutcome.READY_TO_CLOSE
                    rationale = (
                        "Evidence-backed assumptions, endpoints, roles, function classes, "
                        "and model comparisons reconstruct consistently. "
                        f"Checks: {checks}; gaps: {gaps}. "
                        "READY_TO_CLOSE means no known material gap justifies more "
                        "investigation; it is not proof of absence of vulnerabilities."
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
        evolution_proposals = []
        hypothesis_ids = {
            str(item["hypothesis_id"])
            for item in self.store.list_hypotheses(str(investigation["engagement_id"]))
            if str(item["investigation_id"]) == investigation_id
        }
        for action in self.store.list_adaptive_actions(
            str(investigation["engagement_id"])
        ):
            if (
                action["action_type"] not in {"SPLIT_PROPOSAL", "MERGE_PROPOSAL"}
                or action["status"] != "PROPOSED"
            ):
                continue
            payload = json.loads(str(action.get("payload_json") or "{}"))
            referenced = {
                str(item) for item in payload.get("hypothesis_ids", [])
            }
            referenced.add(str(action["hypothesis_id"]))
            if not (referenced & hypothesis_ids):
                continue
            evolution_proposals.append(
                {
                    "action_id": action["action_id"],
                    "action_type": action["action_type"],
                    "rationale": action["rationale"],
                    "quality_score": payload.get("quality_score"),
                    "quality_flags": payload.get("quality_flags", []),
                }
            )
        review_record = self.store.append_feature_review_record(
            investigation_id,
            outcome=outcome.value,
            rationale=rationale,
            checks=checks,
            gaps=gaps,
            evolution_proposals=evolution_proposals,
        )
        history = []
        for item in self.store.list_feature_review_records(investigation_id):
            history.append(
                {
                    "review_id": item["review_id"],
                    "version": item["version"],
                    "outcome": item["outcome"],
                    "rationale": item["rationale"],
                    "checks": json.loads(str(item["checks_json"])),
                    "gaps": json.loads(str(item["gaps_json"])),
                    "created_at": item["created_at"],
                }
            )
        return {
            "investigation_id": investigation_id,
            "outcome": outcome.value,
            "rationale": rationale,
            "checks": checks,
            "gaps": gaps,
            "evolution_proposals": evolution_proposals,
            "review_id": review_record["review_id"],
            "review_version": review_record["version"],
            "review_history": history,
            "state": updated["state"],
        }

    def compare_reviews(
        self,
        investigation_id: str,
        *,
        from_version: int | None = None,
        to_version: int | None = None,
    ) -> dict[str, object]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None:
            raise KeyError("Feature investigation does not exist")
        return compare_feature_reviews(
            self.store.list_feature_review_records(investigation_id),
            from_version=from_version,
            to_version=to_version,
        )
