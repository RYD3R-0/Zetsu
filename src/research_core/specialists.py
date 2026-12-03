"""RA17 specialist roster assignment lifecycle.

Assignments are durable metadata. They never grant execution authority; all
testing still flows through the Orchestrator, Policy Engine, and Execution
Engine.
"""
from __future__ import annotations

import uuid

from research_core.store import Store


SPECIALISTS = {
    "RECON_SURFACE": ("Recon & Surface Mapping", {"RECON", "DISCOVERY", "CRAWL"}),
    "APP_UNDERSTANDING": ("Application Understanding", {"ACCOUNT_MANAGEMENT", "WORKFLOW", "SEARCH", "REALTIME", "GENERIC"}),
    "AUTH_SESSION": ("Authentication & Session", {"AUTHENTICATION"}),
    "AUTHZ_IDOR": ("Authorization & IDOR", {"REST_API", "ACCOUNT_MANAGEMENT", "ORGANIZATIONS", "API_KEYS", "BILLING"}),
    "API_SECURITY": ("API Security (REST/GraphQL)", {"REST_API", "GRAPHQL", "API_KEYS"}),
    "BUSINESS_LOGIC": ("Business Logic & Workflow", {"BUSINESS_LOGIC", "WORKFLOW"}),
    "FILE_HANDLING": ("File Handling", {"FILE_HANDLING", "DATA_EXPORT"}),
    "INJECTION_CLIENT": ("Injection & Client-side", {"CLASS_FIXTURE", "SEARCH"}),
    "MISCONFIGURATION": ("Misconfiguration", {"CLASS_FIXTURE", "REALTIME"}),
    "VERIFICATION_SUPPORT": ("Verification Support", {"*"}),
}


class SpecialistDenied(PermissionError):
    pass


class SpecialistOrchestrationService:
    def __init__(self, store: Store):
        self.store = store

    def definitions(self) -> list[dict[str, object]]:
        return [
            {
                "specialist_id": specialist_id,
                "name": name,
                "function_classes": sorted(classes),
                "execution_authority": False,
                "allowed_actions": ["ANALYZE", "PROPOSE", "REVIEW"],
            }
            for specialist_id, (name, classes) in SPECIALISTS.items()
        ]

    def select(self, function_classes: list[str]) -> list[str]:
        normalized = {str(item).upper() for item in function_classes}
        selected = []
        for specialist_id, (_, classes) in SPECIALISTS.items():
            if "*" in classes or classes & normalized:
                selected.append(specialist_id)
        if "VERIFICATION_SUPPORT" not in selected:
            selected.append("VERIFICATION_SUPPORT")
        return selected

    def assign_for_feature(
        self,
        engagement_id: str,
        *,
        feature_id: str,
        function_classes: list[str],
        objective: str,
    ) -> list[dict[str, object]]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        if self.store.get_feature(feature_id) is None:
            raise ValueError("Feature does not exist")
        selected = self.select(function_classes)
        created = []
        with self.store._connect(immediate=True) as connection:
            for specialist_id in selected:
                existing = connection.execute(
                    "SELECT * FROM specialist_assignments WHERE engagement_id = ? "
                    "AND feature_id = ? AND specialist_id = ? AND state = 'ACTIVE'",
                    (engagement_id, feature_id, specialist_id),
                ).fetchone()
                if existing is not None:
                    created.append(dict(existing))
                    continue
                assignment_id = str(uuid.uuid4())
                connection.execute(
                    """
                    INSERT INTO specialist_assignments
                        (assignment_id, engagement_id, feature_id, specialist_id,
                         state, objective, created_at, updated_at)
                    VALUES (?, ?, ?, ?, 'ACTIVE', ?, ?, ?)
                    """,
                    (assignment_id, engagement_id, feature_id, specialist_id,
                     objective.strip(), _now(), _now()),
                )
                created.append(
                    {
                        "assignment_id": assignment_id,
                        "engagement_id": engagement_id,
                        "feature_id": feature_id,
                        "specialist_id": specialist_id,
                        "state": "ACTIVE",
                        "objective": objective.strip(),
                    }
                )
            self.store._insert_event(
                connection,
                engagement_id,
                "SPECIALIST_ASSIGNMENTS_CREATED",
                {"feature_id": feature_id, "specialists": selected},
            )
        return created

    def set_state(
        self, assignment_id: str, *, state: str
    ) -> dict[str, object]:
        if state not in {"ACTIVE", "PAUSED", "RETIRED"}:
            raise ValueError("Unsupported specialist assignment state")
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM specialist_assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Specialist assignment does not exist")
            connection.execute(
                "UPDATE specialist_assignments SET state = ?, updated_at = ? "
                "WHERE assignment_id = ?",
                (state, _now(), assignment_id),
            )
            self.store._insert_event(
                connection,
                row["engagement_id"],
                "SPECIALIST_ASSIGNMENT_STATE_CHANGED",
                {"assignment_id": assignment_id, "state": state},
            )
            updated = connection.execute(
                "SELECT * FROM specialist_assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
        return dict(updated)

    def list_assignments(self, engagement_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM specialist_assignments WHERE engagement_id = ? "
                "ORDER BY created_at, assignment_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def assert_no_execution_authority(self) -> None:
        if any(
            item["execution_authority"]
            for item in self.definitions()
        ):
            raise SpecialistDenied("Specialist role cannot hold execution authority")


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()
