"""SQLite persistence and append-only local audit/evidence metadata."""

from __future__ import annotations

import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from research_core.domain import (
    Engagement,
    EngagementState,
    ExecutionStatus,
    OperationClass,
    PolicyOutcome,
    ScopeRule,
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self, database_path: Path):
        self.database_path = Path(database_path).expanduser().resolve()
        self.database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        is_new = not self.database_path.exists()
        with self._connect() as connection:
            connection.executescript(_SCHEMA)
        if is_new:
            os.chmod(self.database_path, 0o600)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.database_path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def create_engagement(
        self,
        name: str,
        scope_rules: list[ScopeRule] | None = None,
    ) -> Engagement:
        if not name.strip():
            raise ValueError("Engagement name is required")
        engagement_id = str(uuid.uuid4())
        now = utc_now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO engagements
                    (engagement_id, name, lifecycle_state, policy_version,
                     policy_approved, created_at)
                VALUES (?, ?, ?, 1, 0, ?)
                """,
                (engagement_id, name.strip(), EngagementState.DRAFT.value, now),
            )
            for rule in scope_rules or []:
                self._insert_scope_rule(connection, engagement_id, rule)
            self._insert_event(
                connection,
                engagement_id,
                "ENGAGEMENT_CREATED",
                {"name": name.strip(), "initial_state": EngagementState.DRAFT.value},
            )
        return self.get_engagement(engagement_id)  # type: ignore[return-value]

    def activate_engagement(self, engagement_id: str, confirmation: str) -> Engagement:
        expected = f"ACTIVATE {engagement_id}"
        if confirmation != expected:
            raise PermissionError(f"Activation requires the exact confirmation: {expected}")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT lifecycle_state FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Engagement does not exist")
            if row["lifecycle_state"] != EngagementState.DRAFT.value:
                raise ValueError("Only a draft engagement can be activated")
            count = connection.execute(
                "SELECT COUNT(*) AS count FROM scope_rules WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()["count"]
            if count == 0:
                raise ValueError("An engagement without explicit scope cannot be activated")
            connection.execute(
                """
                UPDATE engagements
                SET lifecycle_state = ?, policy_approved = 1, policy_version = policy_version + 1
                WHERE engagement_id = ?
                """,
                (EngagementState.ACTIVE.value, engagement_id),
            )
            self._insert_event(
                connection,
                engagement_id,
                "ENGAGEMENT_POLICY_ACTIVATED",
                {
                    "confirmation": "exact engagement-scoped confirmation",
                    "new_state": EngagementState.ACTIVE.value,
                    "policy_version_incremented": True,
                },
            )
        return self.get_engagement(engagement_id)  # type: ignore[return-value]

    def pause_engagement(self, engagement_id: str, *, reason: str) -> Engagement:
        return self._transition_engagement(
            engagement_id,
            EngagementState.PAUSED,
            allowed_from={EngagementState.ACTIVE},
            reason=reason,
        )

    def await_researcher(self, engagement_id: str, *, reason: str) -> Engagement:
        return self._transition_engagement(
            engagement_id,
            EngagementState.AWAITING_RESEARCHER,
            allowed_from={EngagementState.ACTIVE, EngagementState.PAUSED},
            reason=reason,
        )

    def resume_engagement(self, engagement_id: str, *, reason: str) -> Engagement:
        return self._transition_engagement(
            engagement_id,
            EngagementState.ACTIVE,
            allowed_from={EngagementState.PAUSED, EngagementState.AWAITING_RESEARCHER},
            reason=reason,
        )

    def complete_engagement(self, engagement_id: str, *, reason: str) -> Engagement:
        return self._transition_engagement(
            engagement_id,
            EngagementState.COMPLETED,
            allowed_from={
                EngagementState.ACTIVE,
                EngagementState.PAUSED,
                EngagementState.AWAITING_RESEARCHER,
            },
            reason=reason,
        )

    def _transition_engagement(
        self,
        engagement_id: str,
        target: EngagementState,
        *,
        allowed_from: set[EngagementState],
        reason: str,
    ) -> Engagement:
        if not reason.strip():
            raise ValueError("A lifecycle transition reason is required")
        with self._connect() as connection:
            row = connection.execute(
                "SELECT lifecycle_state FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Engagement does not exist")
            current = EngagementState(row["lifecycle_state"])
            if current not in allowed_from:
                raise ValueError(
                    f"Transition {current.value} -> {target.value} is not permitted"
                )
            connection.execute(
                "UPDATE engagements SET lifecycle_state = ? WHERE engagement_id = ?",
                (target.value, engagement_id),
            )
            self._insert_event(
                connection,
                engagement_id,
                "ENGAGEMENT_LIFECYCLE_CHANGED",
                {
                    "from": current.value,
                    "to": target.value,
                    "reason": reason.strip(),
                },
            )
        return self.get_engagement(engagement_id)  # type: ignore[return-value]

    def is_global_kill_switch_active(self) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT kill_switch_active FROM global_controls WHERE singleton_id = 1"
            ).fetchone()
        # A missing control record is treated as an unsafe state.
        return row is None or bool(row["kill_switch_active"])

    def global_kill_switch_reason(self) -> str:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT reason FROM global_controls WHERE singleton_id = 1"
            ).fetchone()
        return (
            str(row["reason"])
            if row is not None
            else "Control state missing; fail closed"
        )

    def set_global_kill_switch(
        self,
        enabled: bool,
        *,
        reason: str,
        confirmation: str | None = None,
    ) -> None:
        if not reason.strip():
            raise ValueError("A kill-switch change reason is required")
        if not enabled and confirmation != "DISABLE GLOBAL KILL SWITCH":
            raise PermissionError("Disabling the kill switch requires explicit confirmation")
        now = utc_now()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT kill_switch_active FROM global_controls WHERE singleton_id = 1"
            ).fetchone()
            if row is None:
                raise RuntimeError("Global control state is missing; fail closed")
            connection.execute(
                """
                UPDATE global_controls
                SET kill_switch_active = ?, reason = ?, updated_at = ?
                WHERE singleton_id = 1
                """,
                (int(enabled), reason.strip(), now),
            )
            self._insert_event(
                connection,
                None,
                "GLOBAL_KILL_SWITCH_ENABLED" if enabled else "GLOBAL_KILL_SWITCH_DISABLED",
                {
                    "was_enabled": bool(row["kill_switch_active"]),
                    "is_enabled": enabled,
                    "reason": reason.strip(),
                },
            )

    def get_engagement(self, engagement_id: str) -> Engagement | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
        if row is None:
            return None
        return Engagement(
            engagement_id=row["engagement_id"],
            name=row["name"],
            state=EngagementState(row["lifecycle_state"]),
            policy_version=row["policy_version"],
            policy_approved=bool(row["policy_approved"]),
        )

    def list_engagements(self) -> list[Engagement]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM engagements ORDER BY created_at, engagement_id"
            ).fetchall()
        return [
            Engagement(
                engagement_id=row["engagement_id"],
                name=row["name"],
                state=EngagementState(row["lifecycle_state"]),
                policy_version=row["policy_version"],
                policy_approved=bool(row["policy_approved"]),
            )
            for row in rows
        ]

    def get_scope_rules(self, engagement_id: str) -> list[ScopeRule]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM scope_rules WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [
            ScopeRule(
                rule_id=row["rule_id"],
                scheme=row["scheme"],
                host=row["host"],
                port=row["port"],
                path_prefix=row["path_prefix"],
                source_reference=row["source_reference"],
            )
            for row in rows
        ]

    def record_policy_decision(
        self,
        engagement_id: str,
        *,
        outcome: PolicyOutcome,
        details: dict[str, object],
    ) -> None:
        known_engagement = self.get_engagement(engagement_id) is not None
        event_details = dict(details)
        if not known_engagement:
            event_details["requested_engagement_id"] = engagement_id
        with self._connect() as connection:
            self._insert_event(
                connection,
                engagement_id if known_engagement else None,
                "POLICY_DECISION",
                {"outcome": outcome.value, **event_details},
            )

    def record_execution(
        self,
        *,
        operation_id: str,
        intent: dict[str, object],
        status: ExecutionStatus,
        policy_outcome: PolicyOutcome,
        reason: str,
        evidence_id: str | None,
    ) -> None:
        requested_engagement_id = str(intent["engagement_id"])
        known_engagement = self.get_engagement(requested_engagement_id) is not None
        engagement_id = requested_engagement_id if known_engagement else None
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO execution_operations
                    (operation_id, engagement_id, requested_engagement_id, method, target_url,
                     operation_class, execution_status, policy_outcome, decision_reason,
                     evidence_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    operation_id,
                    engagement_id,
                    requested_engagement_id,
                    str(intent["method"]),
                    str(intent["url"]),
                    str(intent["operation_class"]),
                    status.value,
                    policy_outcome.value,
                    reason,
                    evidence_id,
                    utc_now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "EXECUTION_OPERATION_RECORDED",
                {
                    "operation_id": operation_id,
                    "requested_engagement_id": requested_engagement_id,
                    "execution_status": status.value,
                    "policy_outcome": policy_outcome.value,
                    "evidence_id": evidence_id,
                },
            )

    def register_evidence(
        self,
        *,
        evidence_id: str,
        engagement_id: str,
        artifact_path: str,
        sha256: str,
        byte_length: int,
        evidence_type: str,
        metadata: dict[str, object],
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO evidence
                    (evidence_id, engagement_id, artifact_path, sha256, byte_length,
                     evidence_type, metadata_json, captured_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    engagement_id,
                    artifact_path,
                    sha256,
                    byte_length,
                    evidence_type,
                    json.dumps(metadata, sort_keys=True),
                    utc_now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "EVIDENCE_REGISTERED",
                {"evidence_id": evidence_id, "sha256": sha256, "evidence_type": evidence_type},
            )

    def get_evidence(self, evidence_id: str) -> dict[str, object] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_events(self, engagement_id: str) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM audit_events WHERE engagement_id = ? ORDER BY rowid",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def _insert_scope_rule(
        self,
        connection: sqlite3.Connection,
        engagement_id: str,
        rule: ScopeRule,
    ) -> None:
        rule_id = rule.rule_id or str(uuid.uuid4())
        connection.execute(
            """
            INSERT INTO scope_rules
                (rule_id, engagement_id, scheme, host, port, path_prefix,
                 source_reference, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rule_id,
                engagement_id,
                rule.scheme,
                rule.host,
                rule.port,
                rule.path_prefix,
                rule.source_reference,
                utc_now(),
            ),
        )

    @staticmethod
    def _insert_event(
        connection: sqlite3.Connection,
        engagement_id: str | None,
        event_type: str,
        details: dict[str, object],
    ) -> None:
        connection.execute(
            """
            INSERT INTO audit_events (event_id, engagement_id, event_type, details_json, occurred_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                engagement_id,
                event_type,
                json.dumps(details, sort_keys=True),
                utc_now(),
            ),
        )


class EvidenceStore:
    """Create-only raw artifact storage with hash verification on every read."""

    def __init__(self, root: Path, store: Store):
        self.root = Path(root).expanduser().resolve()
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.store = store

    def save(
        self,
        *,
        engagement_id: str,
        evidence_type: str,
        raw_bytes: bytes,
        metadata: dict[str, object],
    ) -> tuple[str, str]:
        evidence_id = str(uuid.uuid4())
        engagement_dir = self.root / engagement_id
        engagement_dir.mkdir(mode=0o700, exist_ok=True)
        artifact = engagement_dir / f"{evidence_id}.bin"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(artifact, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(raw_bytes)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            artifact.unlink(missing_ok=True)
            raise

        import hashlib

        digest = hashlib.sha256(raw_bytes).hexdigest()
        relative_path = artifact.relative_to(self.root).as_posix()
        self.store.register_evidence(
            evidence_id=evidence_id,
            engagement_id=engagement_id,
            artifact_path=relative_path,
            sha256=digest,
            byte_length=len(raw_bytes),
            evidence_type=evidence_type,
            metadata=metadata,
        )
        return evidence_id, digest

    def read_verified(self, evidence_id: str) -> bytes:
        import hashlib

        record = self.store.get_evidence(evidence_id)
        if record is None:
            raise KeyError("Evidence record does not exist")
        relative = Path(str(record["artifact_path"]))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe evidence artifact reference")
        artifact = (self.root / relative).resolve()
        if self.root not in artifact.parents:
            raise ValueError("Evidence artifact escaped its storage root")
        raw_bytes = artifact.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if digest != record["sha256"]:
            raise ValueError("Evidence integrity check failed")
        return raw_bytes


_SCHEMA = """
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS global_controls (
    singleton_id INTEGER PRIMARY KEY CHECK (singleton_id = 1),
    kill_switch_active INTEGER NOT NULL CHECK (kill_switch_active IN (0, 1)),
    reason TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
INSERT OR IGNORE INTO global_controls
    (singleton_id, kill_switch_active, reason, updated_at)
VALUES (1, 0, 'Initial local-only state', '1970-01-01T00:00:00+00:00');

CREATE TABLE IF NOT EXISTS engagements (
    engagement_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    lifecycle_state TEXT NOT NULL,
    policy_version INTEGER NOT NULL,
    policy_approved INTEGER NOT NULL CHECK (policy_approved IN (0, 1)),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_rules (
    rule_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    scheme TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    path_prefix TEXT NOT NULL,
    source_reference TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
    event_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    event_type TEXT NOT NULL,
    details_json TEXT NOT NULL,
    occurred_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL REFERENCES engagements(engagement_id),
    artifact_path TEXT NOT NULL UNIQUE,
    sha256 TEXT NOT NULL,
    byte_length INTEGER NOT NULL,
    evidence_type TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    captured_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS execution_operations (
    operation_id TEXT PRIMARY KEY,
    engagement_id TEXT REFERENCES engagements(engagement_id),
    requested_engagement_id TEXT NOT NULL,
    method TEXT NOT NULL,
    target_url TEXT NOT NULL,
    operation_class TEXT NOT NULL,
    execution_status TEXT NOT NULL,
    policy_outcome TEXT NOT NULL,
    decision_reason TEXT NOT NULL,
    evidence_id TEXT REFERENCES evidence(evidence_id),
    created_at TEXT NOT NULL
);

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_update
BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete
BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TRIGGER IF NOT EXISTS operations_no_update
BEFORE UPDATE ON execution_operations BEGIN SELECT RAISE(ABORT, 'execution records are append-only'); END;
CREATE TRIGGER IF NOT EXISTS operations_no_delete
BEFORE DELETE ON execution_operations BEGIN SELECT RAISE(ABORT, 'execution records are append-only'); END;
"""
