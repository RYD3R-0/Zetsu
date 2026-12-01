"""Checkpoint metadata for local recovery. It never replays operations."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from research_core.store import Store

_CHECKPOINT_VERSION = 2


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
            "tasks": [
                {
                    "task_id": task["task_id"],
                    "task_type": task["task_type"],
                    "state": task["state"],
                }
                for task in self.store.list_agent_tasks(engagement_id)
            ],
            "investigations": [
                {
                    "investigation_id": item["investigation_id"],
                    "state": item["state"],
                }
                for item in self.store.list_feature_investigations(engagement_id)
            ],
            "hypotheses": [
                {
                    "hypothesis_id": item["hypothesis_id"],
                    "conclusion": item["conclusion"],
                    "lifecycle": item["lifecycle"],
                }
                for item in self.store.list_hypotheses(engagement_id)
            ],
            "checkpoint_version": _CHECKPOINT_VERSION,
            "recovery_note": "Checkpoint is state metadata only; no operation may be replayed.",
        }
        state["integrity_sha256"] = self._digest(state)
        checkpoint = self.store.create_checkpoint(engagement_id, state=state)
        return CheckpointResult(
            checkpoint_id=str(checkpoint["checkpoint_id"]),
            engagement_id=engagement_id,
            created_at=str(checkpoint["created_at"]),
        )

    @staticmethod
    def _digest(state: dict[str, object]) -> str:
        core = {key: value for key, value in state.items() if key != "integrity_sha256"}
        raw = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def inspect(self, checkpoint_id: str) -> dict[str, object]:
        checkpoint = self.store.get_checkpoint(checkpoint_id)
        if checkpoint is None:
            raise KeyError("Checkpoint does not exist")
        state = json.loads(str(checkpoint["state_json"]))
        if int(state.get("checkpoint_version", 0)) != _CHECKPOINT_VERSION:
            raise ValueError("Unsupported or legacy checkpoint version")
        expected = state.get("integrity_sha256")
        if not isinstance(expected, str) or expected != self._digest(state):
            raise ValueError("Checkpoint integrity verification failed")
        return {
            "checkpoint_id": checkpoint["checkpoint_id"],
            "engagement_id": checkpoint["engagement_id"],
            "created_at": checkpoint["created_at"],
            "checkpoint_version": _CHECKPOINT_VERSION,
            "state": state,
            "replay_permitted": False,
        }

    def restore_live_state(self, checkpoint_id: str) -> dict[str, object]:
        """Apply locally safe, non-effect state from an integrity-checked checkpoint.

        Completed tasks are never regressed, and started operations are never
        replayed. Records absent from the live database are not recreated; they
        are reported for review.
        """
        inspected = self.inspect(checkpoint_id)
        engagement_id = str(inspected["engagement_id"])
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Checkpoint Engagement no longer exists")
        state = inspected["state"]
        restored_tasks = 0
        skipped_tasks = 0
        restored_investigations = 0
        restored_hypotheses = 0
        missing: list[dict[str, object]] = []
        with self.store._connect(immediate=True) as connection:
            for task in state.get("tasks", []):
                row = connection.execute(
                    "SELECT state FROM agent_tasks WHERE task_id = ? AND engagement_id = ?",
                    (task["task_id"], engagement_id),
                ).fetchone()
                if row is None:
                    missing.append({"type": "task", "id": task["task_id"]})
                    continue
                if row["state"] == "COMPLETED" or task["state"] == "COMPLETED":
                    skipped_tasks += 1
                    continue
                if row["state"] in {"RUNNING", "FAILED"}:
                    connection.execute(
                        "UPDATE agent_tasks SET state = 'BLOCKED', output_json = ?, "
                        "updated_at = ? WHERE task_id = ?",
                        (
                            json.dumps({"recovery_review": "checkpoint restore"}),
                            inspected["created_at"],
                            task["task_id"],
                        ),
                    )
                    skipped_tasks += 1
                    continue
                connection.execute(
                    "UPDATE agent_tasks SET state = ?, updated_at = ? "
                    "WHERE task_id = ? AND engagement_id = ?",
                    (task["state"], inspected["created_at"], task["task_id"], engagement_id),
                )
                restored_tasks += 1
            for investigation in state.get("investigations", []):
                row = connection.execute(
                    "SELECT investigation_id FROM feature_investigations "
                    "WHERE investigation_id = ? AND engagement_id = ?",
                    (investigation["investigation_id"], engagement_id),
                ).fetchone()
                if row is None:
                    missing.append(
                        {"type": "investigation", "id": investigation["investigation_id"]}
                    )
                    continue
                connection.execute(
                    "UPDATE feature_investigations SET state = ?, updated_at = ? "
                    "WHERE investigation_id = ?",
                    (investigation["state"], inspected["created_at"], investigation["investigation_id"]),
                )
                restored_investigations += 1
            for hypothesis in state.get("hypotheses", []):
                row = connection.execute(
                    "SELECT hypothesis_id FROM hypotheses "
                    "WHERE hypothesis_id = ? AND engagement_id = ?",
                    (hypothesis["hypothesis_id"], engagement_id),
                ).fetchone()
                if row is None:
                    missing.append(
                        {"type": "hypothesis", "id": hypothesis["hypothesis_id"]}
                    )
                    continue
                connection.execute(
                    "UPDATE hypotheses SET conclusion = ?, lifecycle = ?, updated_at = ? "
                    "WHERE hypothesis_id = ?",
                    (
                        hypothesis["conclusion"],
                        hypothesis["lifecycle"],
                        inspected["created_at"],
                        hypothesis["hypothesis_id"],
                    ),
                )
                restored_hypotheses += 1
            self.store._insert_event(
                connection,
                engagement_id,
                "CHECKPOINT_LIVE_RESTORED",
                {
                    "checkpoint_id": checkpoint_id,
                    "tasks": restored_tasks,
                    "investigations": restored_investigations,
                    "hypotheses": restored_hypotheses,
                    "missing": len(missing),
                },
            )
        return {
            "checkpoint_id": checkpoint_id,
            "engagement_id": engagement_id,
            "restored_tasks": restored_tasks,
            "skipped_tasks": skipped_tasks,
            "restored_investigations": restored_investigations,
            "restored_hypotheses": restored_hypotheses,
            "missing_records": missing,
            "replay_permitted": False,
            "note": (
                "Completed tasks are not regressed. RUNNING/FAILED tasks become "
                "BLOCKED for review. Operation effects are never replayed."
            ),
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
            "restore_plan": {
                "tasks": state.get("tasks", []),
                "investigations": state.get("investigations", []),
                "hypotheses": state.get("hypotheses", []),
            },
            "restore_requirements": [
                "Revalidate current authorization and policy snapshot.",
                "Review every operation in STARTED or RECOVERY_REQUIRED state.",
                "Do not replay effects; re-run only after explicit researcher approval.",
            ],
            "note": (
                "Checkpoint restoration does not replay operations or overwrite "
                "live state; it returns a validated review plan."
            ),
        }
