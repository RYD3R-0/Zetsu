"""Checkpoint metadata for local recovery. It never replays operations."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import uuid
from dataclasses import dataclass

from research_core.store import EvidenceStore, Store

_CHECKPOINT_VERSION = 2


@dataclass(frozen=True)
class CheckpointResult:
    checkpoint_id: str
    engagement_id: str
    created_at: str


class CheckpointService:
    def __init__(self, store: Store, evidence_store: EvidenceStore | None = None):
        self.store = store
        self.evidence_store = evidence_store

    def _consistent_snapshot(self) -> tuple[Store, str]:
        directory = tempfile.mkdtemp(prefix="zetsu-checkpoint-")
        os.chmod(directory, 0o700)
        temp_path = os.path.join(directory, "snapshot.sqlite3")
        with sqlite3.connect(self.store.database_path) as source:
            with sqlite3.connect(temp_path) as destination:
                source.backup(destination)
        os.chmod(temp_path, 0o600)
        return Store(temp_path), temp_path

    def create(self, engagement_id: str) -> CheckpointResult:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        snapshot_store, snapshot_path = self._consistent_snapshot()
        try:
            state = self._build_state(snapshot_store, engagement_id)
        finally:
            for suffix in ("", "-wal", "-shm"):
                try:
                    os.unlink(snapshot_path + suffix)
                except FileNotFoundError:
                    pass
            try:
                os.rmdir(os.path.dirname(snapshot_path))
            except OSError:
                pass
        state["integrity_sha256"] = self._digest(state)
        checkpoint = self.store.create_checkpoint(engagement_id, state=state)
        return CheckpointResult(
            checkpoint_id=str(checkpoint["checkpoint_id"]),
            engagement_id=engagement_id,
            created_at=str(checkpoint["created_at"]),
        )

    def _build_state(self, source: Store, engagement_id: str) -> dict[str, object]:
        engagement = source.get_engagement(engagement_id)
        assert engagement is not None
        with source._connect() as connection:
            handoff_rows = [
                dict(row)
                for row in connection.execute(
                    "SELECT handoff_id, recon_run_id, created_at "
                    "FROM recon_handoffs WHERE engagement_id = ? "
                    "ORDER BY created_at",
                    (engagement_id,),
                ).fetchall()
            ]
        return {
            "engagement": {
                "state": engagement.state.value,
                "policy_version": engagement.policy_version,
                "policy_approved": engagement.policy_approved,
            },
            "counts": {
                "assets": len(source.list_assets(engagement_id)),
                "applications": len(source.list_applications(engagement_id)),
                "features": len(source.list_features(engagement_id)),
                "investigations": len(source.list_feature_investigations(engagement_id)),
                "hypotheses": len(source.list_hypotheses(engagement_id)),
                "findings": len(source.list_findings(engagement_id)),
                "reports": len(source.list_reports(engagement_id)),
            },
            "operations": [
                {
                    "operation_id": operation["operation_id"],
                    "execution_status": operation["execution_status"],
                }
                for operation in source.list_execution_operations(engagement_id)
            ],
            "tasks": [
                {
                    "task_id": task["task_id"],
                    "task_type": task["task_type"],
                    "state": task["state"],
                    "output": json.loads(str(task["output_json"])),
                }
                for task in source.list_agent_tasks(engagement_id)
            ],
            "investigations": [
                {
                    "investigation_id": item["investigation_id"],
                    "state": item["state"],
                }
                for item in source.list_feature_investigations(engagement_id)
            ],
            "hypotheses": [
                {
                    "hypothesis_id": item["hypothesis_id"],
                    "conclusion": item["conclusion"],
                    "lifecycle": item["lifecycle"],
                }
                for item in source.list_hypotheses(engagement_id)
            ],
            "task_dependencies": source.list_task_dependencies(engagement_id),
            "task_attempts": [
                attempt
                for task in source.list_agent_tasks(engagement_id)
                for attempt in source.list_task_attempts(str(task["task_id"]))
            ],
            "event_receipts": source.list_event_receipts(engagement_id),
            "consumer_offsets": source.list_consumer_offsets(engagement_id),
            "rate_events": source.list_scheduler_rate_events(engagement_id),
            "recovery_epoch": source.get_recovery_epoch(engagement_id),
            "evidence_manifest": [
                {
                    "evidence_id": item["evidence_id"],
                    "sha256": item["sha256"],
                    "artifact_path": item["artifact_path"],
                }
                for item in source.list_evidence(engagement_id)
            ],
            "campaigns": [
                {
                    "campaign_id": item["campaign_id"],
                    "round_number": item["round_number"],
                    "status": item["status"],
                    "handoff_id": item.get("handoff_id"),
                    "stop_reason": item.get("stop_reason"),
                    "state": json.loads(str(item.get("state_json") or "{}")),
                }
                for item in source.list_campaigns(engagement_id)
            ],
            "campaign_decisions": [
                {
                    "decision_id": decision["decision_id"],
                    "campaign_id": decision["campaign_id"],
                    "action_type": decision["action_type"],
                    "target_id": decision["target_id"],
                    "status": decision["status"],
                }
                for campaign in source.list_campaigns(engagement_id)
                for decision in source.campaign_decisions(
                    str(campaign["campaign_id"])
                )
            ],
            "campaign_loops": [
                {
                    "loop_id": item["loop_id"],
                    "state": item["state"],
                    "round_count": item["round_count"],
                    "stop_reason": item["stop_reason"],
                }
                for item in [
                    source.latest_campaign_loop(engagement_id)
                ]
                if item is not None
            ],
            "recon_handoffs": [
                {
                    "handoff_id": item["handoff_id"],
                    "recon_run_id": item["recon_run_id"],
                    "created_at": item["created_at"],
                }
                for item in handoff_rows
            ],
            "scheduler_jobs": [
                {
                    "job_id": item["job_id"],
                    "job_type": item["job_type"],
                    "state": item["state"],
                    "attempts": item["attempts"],
                }
                for item in source.list_scheduler_jobs(engagement_id)
            ],
            "notifications": [
                {
                    "notification_id": item["notification_id"],
                    "event_type": item["event_type"],
                    "state": item["state"],
                }
                for item in source.list_notifications(engagement_id)
            ],
            "checkpoint_version": _CHECKPOINT_VERSION,
            "recovery_note": "Checkpoint is state metadata only; no operation may be replayed.",
        }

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
        current_offsets = {
            item["consumer_name"]: int(item["last_rowid"])
            for item in self.store.list_consumer_offsets(engagement_id)
        }
        post_checkpoint_progress = any(
            current_offsets.get(str(item["consumer_name"]), 0)
            > int(item["last_rowid"])
            for item in state.get("consumer_offsets", [])
        )
        state_restored = not post_checkpoint_progress
        restored_tasks = 0
        skipped_tasks = 0
        restored_investigations = 0
        restored_hypotheses = 0
        restored_dependencies = 0
        offset_adjustments = 0
        missing: list[dict[str, object]] = []
        missing_evidence: list[str] = []
        if self.evidence_store is not None:
            for item in state.get("evidence_manifest", []):
                try:
                    self.evidence_store.read_verified(
                        str(item["evidence_id"]),
                        accessor="checkpoint-restore",
                        purpose="checkpoint-evidence-verification",
                    )
                except (KeyError, ValueError, FileNotFoundError):
                    missing_evidence.append(str(item["evidence_id"]))
        with self.store._connect(immediate=True) as connection:
            for task in state.get("tasks", []) if state_restored else []:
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
                    "UPDATE agent_tasks SET state = ?, output_json = ?, updated_at = ? "
                    "WHERE task_id = ? AND engagement_id = ?",
                    (
                        task["state"],
                        json.dumps(task.get("output", {})),
                        inspected["created_at"],
                        task["task_id"],
                        engagement_id,
                    ),
                )
                restored_tasks += 1
            for investigation in (
                state.get("investigations", []) if state_restored else []
            ):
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
            for hypothesis in (
                state.get("hypotheses", []) if state_restored else []
            ):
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
            for dependency in state.get("task_dependencies", []):
                cursor = connection.execute(
                    "INSERT OR IGNORE INTO task_dependencies "
                    "(task_id, depends_on_task_id) VALUES (?, ?)",
                    (dependency["task_id"], dependency["depends_on_task_id"]),
                )
                restored_dependencies += cursor.rowcount
            for attempt in state.get("task_attempts", []):
                connection.execute(
                    """
                    INSERT OR IGNORE INTO task_attempt_history
                        (attempt_id, task_id, engagement_id, attempt_no, state,
                         reason, output_json, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        attempt["attempt_id"],
                        attempt["task_id"],
                        engagement_id,
                        attempt["attempt_no"],
                        attempt["state"],
                        attempt["reason"],
                        attempt["output_json"],
                        attempt["created_at"],
                    ),
                )
            for receipt in state.get("event_receipts", []):
                connection.execute(
                    """
                    INSERT OR IGNORE INTO event_processing_receipts
                        (receipt_id, consumer_name, engagement_id, event_rowid,
                         event_type, status, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        receipt["receipt_id"],
                        receipt["consumer_name"],
                        engagement_id,
                        receipt["event_rowid"],
                        receipt["event_type"],
                        receipt["status"],
                        receipt["created_at"],
                    ),
                )
            for rate_event in state.get("rate_events", []):
                connection.execute(
                    """
                    INSERT OR IGNORE INTO scheduler_rate_events
                        (event_id, scheduler_key, engagement_id, origin, occurred_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        rate_event["event_id"],
                        rate_event["scheduler_key"],
                        engagement_id,
                        rate_event["origin"],
                        rate_event["occurred_at"],
                    ),
                )
            for offset in state.get("consumer_offsets", []):
                current = connection.execute(
                    "SELECT last_rowid FROM event_consumer_offsets "
                    "WHERE consumer_name = ? AND engagement_id = ?",
                    (offset["consumer_name"], engagement_id),
                ).fetchone()
                target = int(offset["last_rowid"])
                if current is not None and int(current["last_rowid"]) > target:
                    target = int(current["last_rowid"])
                if current is None or int(current["last_rowid"]) != target:
                    offset_adjustments += 1
                connection.execute(
                    """
                    INSERT INTO event_consumer_offsets
                        (consumer_name, engagement_id, last_rowid, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(consumer_name, engagement_id) DO UPDATE SET
                        last_rowid = excluded.last_rowid,
                        updated_at = excluded.updated_at
                    """,
                    (offset["consumer_name"], engagement_id, target, inspected["created_at"]),
                )
            verified_campaigns = 0
            for campaign in state.get("campaigns", []):
                row = connection.execute(
                    "SELECT campaign_id, status FROM research_campaigns "
                    "WHERE campaign_id = ? AND engagement_id = ?",
                    (campaign["campaign_id"], engagement_id),
                ).fetchone()
                if row is None:
                    missing.append(
                        {"type": "campaign", "id": campaign["campaign_id"]}
                    )
                else:
                    verified_campaigns += 1
            verified_handoffs = 0
            for handoff in state.get("recon_handoffs", []):
                row = connection.execute(
                    "SELECT handoff_id FROM recon_handoffs "
                    "WHERE handoff_id = ? AND engagement_id = ?",
                    (handoff["handoff_id"], engagement_id),
                ).fetchone()
                if row is None:
                    missing.append(
                        {"type": "recon_handoff", "id": handoff["handoff_id"]}
                    )
                else:
                    verified_handoffs += 1
            verified_scheduler_jobs = 0
            for job in state.get("scheduler_jobs", []):
                row = connection.execute(
                    "SELECT job_id FROM scheduler_jobs WHERE job_id = ? "
                    "AND engagement_id = ?",
                    (job["job_id"], engagement_id),
                ).fetchone()
                if row is None:
                    missing.append(
                        {"type": "scheduler_job", "id": job["job_id"]}
                    )
                else:
                    verified_scheduler_jobs += 1
            verified_notifications = 0
            for notification in state.get("notifications", []):
                row = connection.execute(
                    "SELECT notification_id FROM researcher_notifications "
                    "WHERE notification_id = ? AND engagement_id = ?",
                    (notification["notification_id"], engagement_id),
                ).fetchone()
                if row is None:
                    missing.append(
                        {
                            "type": "notification",
                            "id": notification["notification_id"],
                        }
                    )
                else:
                    verified_notifications += 1
            new_epoch = uuid.uuid4().hex
            connection.execute(
                """
                INSERT INTO recovery_epochs (engagement_id, epoch, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    epoch = excluded.epoch,
                    updated_at = excluded.updated_at
                """,
                (engagement_id, new_epoch, inspected["created_at"]),
            )
            self.store._insert_event(
                connection,
                engagement_id,
                "CHECKPOINT_LIVE_RESTORED",
                {
                    "checkpoint_id": checkpoint_id,
                    "tasks": restored_tasks,
                    "investigations": restored_investigations,
                    "hypotheses": restored_hypotheses,
                    "dependencies": restored_dependencies,
                    "offset_adjustments": offset_adjustments,
                    "new_epoch": new_epoch,
                    "missing": len(missing),
                    "missing_evidence": len(missing_evidence),
                },
            )
        return {
            "checkpoint_id": checkpoint_id,
            "engagement_id": engagement_id,
            "restored_tasks": restored_tasks,
            "skipped_tasks": skipped_tasks,
            "restored_investigations": restored_investigations,
            "restored_hypotheses": restored_hypotheses,
            "restored_dependencies": restored_dependencies,
            "offset_adjustments": offset_adjustments,
            "verified_campaigns": verified_campaigns,
            "verified_handoffs": verified_handoffs,
            "verified_scheduler_jobs": verified_scheduler_jobs,
            "verified_notifications": verified_notifications,
            "state_restored": state_restored,
            "post_checkpoint_progress": post_checkpoint_progress,
            "missing_records": missing,
            "missing_evidence": missing_evidence,
            "new_recovery_epoch": new_epoch,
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
