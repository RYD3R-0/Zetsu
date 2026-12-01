"""Checkpoint metadata for local recovery. It never replays operations."""
from __future__ import annotations

import json
from dataclasses import dataclass

from research_core.store import Store


@dataclass(frozen=True)
class CheckpointResult:
    checkpoint_id: str
    engagement_id: str
    created_at: str


class CheckpointService:
    def __init__(self, store: Store):
        self.store = store

    def create(self, engagement_id: str) -> CheckpointResult:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        state = {
            "engagement": {
                "state": engagement.state.value,
                "policy_version": engagement.policy_version,
                "policy_approved": engagement.policy_approved,
            },
            "counts": {
                "assets": len(self.store.list_assets(engagement_id)),
                "applications": len(self.store.list_applications(engagement_id)),
                "features": len(self.store.list_features(engagement_id)),
                "investigations": len(self.store.list_feature_investigations(engagement_id)),
                "hypotheses": len(self.store.list_hypotheses(engagement_id)),
                "findings": len(self.store.list_findings(engagement_id)),
                "reports": len(self.store.list_reports(engagement_id)),
            },
            "operations": [
                {
                    "operation_id": operation["operation_id"],
                    "execution_status": operation["execution_status"],
                }
                for operation in self.store.list_execution_operations(engagement_id)
            ],
            "recovery_note": "Checkpoint is state metadata only; no operation may be replayed.",
        }
        checkpoint = self.store.create_checkpoint(engagement_id, state=state)
        return CheckpointResult(
            checkpoint_id=str(checkpoint["checkpoint_id"]),
            engagement_id=engagement_id,
            created_at=str(checkpoint["created_at"]),
        )

    def inspect(self, checkpoint_id: str) -> dict[str, object]:
        checkpoint = self.store.get_checkpoint(checkpoint_id)
        if checkpoint is None:
            raise KeyError("Checkpoint does not exist")
        return {
            "checkpoint_id": checkpoint["checkpoint_id"],
            "engagement_id": checkpoint["engagement_id"],
            "created_at": checkpoint["created_at"],
            "state": json.loads(str(checkpoint["state_json"])),
            "replay_permitted": False,
        }

    def restore(self, checkpoint_id: str) -> dict[str, object]:
        inspected = self.inspect(checkpoint_id)
        state = inspected["state"]
        operations = state.get("operations", [])
        return {
            **inspected,
            "restore_mode": "metadata-only",
            "replay_permitted": False,
            "operations_requiring_review": [
                item for item in operations
                if item.get("execution_status") in {"STARTED", "RECOVERY_REQUIRED"}
            ],
            "note": (
                "Checkpoint restoration does not replay operations or overwrite "
                "live state; each operation requires explicit review."
            ),
        }
