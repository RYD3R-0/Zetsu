"""Subclass-level capability coverage registry."""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

from research_core.store import Store
from research_core.taxonomy import CLASSES, TAXONOMY_VERSION, TaxonomyRegistry

CAPABILITIES = [
    "taxonomy_defined",
    "responsibility_defined",
    "claim_scope_defined",
    "evidence_evaluator_defined",
    "test_plan_defined",
    "mock_runtime_defined",
    "orchestrator_integrated",
    "positive_verification_supported",
    "negative_verification_supported",
    "composite_chain_supported",
    "live_runtime_status",
]

STATUSES = {
    "NOT_IMPLEMENTED",
    "DEFINED",
    "IMPLEMENTED_UNTESTED",
    "MOCK_TESTED",
    "INTEGRATION_TESTED",
    "BLOCKED_BY_ENVIRONMENT",
    "DEFERRED",
    "NOT_APPLICABLE",
}

# Conservative initial vectors. Only capabilities demonstrated by current
# implementation/tests are marked beyond DEFINED.
_IMPLEMENTED = {
    "AZ-01": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "orchestrator_integrated": "INTEGRATION_TESTED",
        "positive_verification_supported": "MOCK_TESTED",
        "negative_verification_supported": "MOCK_TESTED",
    },
    "BL-01": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "orchestrator_integrated": "INTEGRATION_TESTED",
        "positive_verification_supported": "MOCK_TESTED",
        "negative_verification_supported": "MOCK_TESTED",
    },
    "BL-06": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "orchestrator_integrated": "INTEGRATION_TESTED",
        "positive_verification_supported": "MOCK_TESTED",
        "negative_verification_supported": "MOCK_TESTED",
    },
    "SRF-05": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "orchestrator_integrated": "INTEGRATION_TESTED",
        "positive_verification_supported": "MOCK_TESTED",
        "negative_verification_supported": "MOCK_TESTED",
    },
}

_ALLOWED_TRANSITIONS = {
    "NOT_IMPLEMENTED": {"DEFINED", "IMPLEMENTED_UNTESTED", "DEFERRED", "NOT_APPLICABLE"},
    "DEFINED": {"IMPLEMENTED_UNTESTED", "DEFERRED", "NOT_APPLICABLE"},
    "IMPLEMENTED_UNTESTED": {"MOCK_TESTED", "DEFERRED", "BLOCKED_BY_ENVIRONMENT"},
    "MOCK_TESTED": {"INTEGRATION_TESTED", "DEFERRED", "BLOCKED_BY_ENVIRONMENT"},
    "INTEGRATION_TESTED": {"DEFERRED", "BLOCKED_BY_ENVIRONMENT"},
    "BLOCKED_BY_ENVIRONMENT": {"DEFERRED"},
    "DEFERRED": {"IMPLEMENTED_UNTESTED"},
    "NOT_APPLICABLE": set(),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class CoverageRegistry:
    def __init__(self, store: Store):
        self.store = store

    def seed_from_taxonomy(
        self, *, taxonomy_version: int = TAXONOMY_VERSION
    ) -> dict[str, object]:
        with self.store._connect(immediate=True) as connection:
            created = 0
            now = _now()
            for entry_id, family, name, description in CLASSES:
                existing = connection.execute(
                    "SELECT 1 FROM coverage_vectors WHERE subclass_id = ?",
                    (entry_id,),
                ).fetchone()
                if existing is not None:
                    continue
                vector = {capability: "NOT_IMPLEMENTED" for capability in CAPABILITIES}
                vector["taxonomy_defined"] = "DEFINED"
                vector["responsibility_defined"] = "DEFINED"
                vector["live_runtime_status"] = "BLOCKED_BY_ENVIRONMENT"
                vector.update(_IMPLEMENTED.get(entry_id, {}))
                provenance = {
                    capability: (
                        "Taxonomy registry seed"
                        if capability == "taxonomy_defined"
                        else "RA17 specialist mapping proposal"
                        if capability == "responsibility_defined"
                        else "Strict Mock-Only boundary"
                        if capability == "live_runtime_status"
                        else "Phase 0 initial coverage research"
                    )
                    for capability in CAPABILITIES
                }
                connection.execute(
                    """
                    INSERT INTO coverage_vectors
                        (subclass_id, taxonomy_version, vector_json,
                         provenance_json, updated_by, version, updated_at)
                    VALUES (?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        entry_id,
                        taxonomy_version,
                        json.dumps(vector, sort_keys=True),
                        json.dumps(provenance, sort_keys=True),
                        "phase0-bootstrap",
                        now,
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO coverage_history
                        (history_id, subclass_id, version, vector_json,
                         provenance_json, rationale, updated_by, created_at)
                    VALUES (?, ?, 1, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        entry_id,
                        json.dumps(vector, sort_keys=True),
                        json.dumps(provenance, sort_keys=True),
                        "Initial subclass coverage vector.",
                        "phase0-bootstrap",
                        now,
                    ),
                )
                created += 1
        return {
            "taxonomy_version": taxonomy_version,
            "created": created,
            "capabilities": CAPABILITIES,
        }

    def get_vector(self, subclass_id: str) -> dict[str, object] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM coverage_vectors WHERE subclass_id = ?",
                (subclass_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            **dict(row),
            "vector": json.loads(str(row["vector_json"])),
            "provenance": json.loads(str(row["provenance_json"])),
        }

    def list_vectors(self) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM coverage_vectors ORDER BY subclass_id"
            ).fetchall()
        return [
            {
                **dict(row),
                "vector": json.loads(str(row["vector_json"])),
                "provenance": json.loads(str(row["provenance_json"])),
            }
            for row in rows
        ]

    def update_capability(
        self,
        subclass_id: str,
        capability: str,
        status: str,
        *,
        provenance: str,
        rationale: str,
        updated_by: str,
    ) -> dict[str, object]:
        if capability not in CAPABILITIES:
            raise ValueError("Unknown coverage capability")
        if status not in STATUSES:
            raise ValueError("Unknown coverage status")
        if not provenance.strip() or not rationale.strip() or not updated_by.strip():
            raise ValueError("Coverage update requires provenance, rationale, and actor")
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM coverage_vectors WHERE subclass_id = ?",
                (subclass_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Subclass coverage record does not exist")
            vector = json.loads(str(row["vector_json"]))
            previous = str(vector.get(capability, "NOT_IMPLEMENTED"))
            if status != previous and status not in _ALLOWED_TRANSITIONS.get(
                previous, set()
            ):
                raise ValueError(
                    f"Coverage transition {previous} -> {status} is not permitted"
                )
            vector[capability] = status
            provenance_map = json.loads(str(row["provenance_json"]))
            provenance_map[capability] = provenance.strip()
            version = int(row["version"]) + 1
            now = _now()
            connection.execute(
                """
                UPDATE coverage_vectors
                SET vector_json = ?, provenance_json = ?, updated_by = ?,
                    version = ?, updated_at = ?
                WHERE subclass_id = ?
                """,
                (
                    json.dumps(vector, sort_keys=True),
                    json.dumps(provenance_map, sort_keys=True),
                    updated_by.strip(),
                    version,
                    now,
                    subclass_id,
                ),
            )
            connection.execute(
                """
                INSERT INTO coverage_history
                    (history_id, subclass_id, version, vector_json,
                     provenance_json, rationale, updated_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    subclass_id,
                    version,
                    json.dumps(vector, sort_keys=True),
                    json.dumps(provenance_map, sort_keys=True),
                    rationale.strip(),
                    updated_by.strip(),
                    now,
                ),
            )
        return self.get_vector(subclass_id) or {}

    def history(self, subclass_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM coverage_history WHERE subclass_id = ? "
                "ORDER BY version",
                (subclass_id,),
            ).fetchall()
        return [
            {
                **dict(row),
                "vector": json.loads(str(row["vector_json"])),
                "provenance": json.loads(str(row["provenance_json"])),
            }
            for row in rows
        ]

    def query_by_related_entry(
        self, entry_id: str, *, taxonomy_version: int = TAXONOMY_VERSION
    ) -> list[dict[str, object]]:
        """Return subclass vectors related to a surface/root-cause/impact entry."""
        taxonomy = TaxonomyRegistry(self.store)
        class_ids = taxonomy.classes_for_related_entry(
            entry_id, taxonomy_version=taxonomy_version
        )
        records = {item["subclass_id"]: item for item in self.list_vectors()}
        return [
            records[class_id]
            for class_id in class_ids
            if class_id in records
        ]

    def family_summary(self, family_id: str) -> dict[str, object]:
        class_ids = [
            entry_id
            for entry_id, family, name, description in CLASSES
            if family == family_id
        ]
        vectors = {item["subclass_id"]: item for item in self.list_vectors()}
        children = []
        for class_id in class_ids:
            record = vectors.get(class_id)
            children.append(
                {
                    "subclass_id": class_id,
                    "present": record is not None,
                    "vector": record["vector"] if record else None,
                }
            )
        return {
            "family_id": family_id,
            "subclass_count": len(class_ids),
            "present_count": sum(1 for item in children if item["present"]),
            "missing_subclasses": [
                item["subclass_id"] for item in children if not item["present"]
            ],
            "children": children,
            "note": "Family roll-up is descriptive only; children do not inherit capabilities.",
        }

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
