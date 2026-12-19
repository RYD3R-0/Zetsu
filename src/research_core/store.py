"""SQLite persistence and append-only local audit/evidence metadata."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import threading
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
    redact_url_for_metadata,
)
from research_core.research_schema import RESEARCH_SCHEMA as _RESEARCH_SCHEMA
from research_core.research_store import ResearchStoreMixin


_ALLOWED_OPERATION_TRANSITIONS = {
    ExecutionStatus.PREPARED: {
        ExecutionStatus.STARTED,
        ExecutionStatus.BLOCKED_BY_POLICY,
        ExecutionStatus.CANCELLED,
        ExecutionStatus.RECOVERY_REQUIRED,
    },
    ExecutionStatus.STARTED: {
        ExecutionStatus.COMPLETED,
        ExecutionStatus.EXECUTION_ERROR,
        ExecutionStatus.EVIDENCE_CAPTURE_FAILED,
        ExecutionStatus.RECOVERY_REQUIRED,
        ExecutionStatus.CANCELLED,
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


_TEMPLATE_SCHEMA_BYTES: bytes | None = None
_TEMPLATE_SCHEMA_LOCK = threading.Lock()


class Store(ResearchStoreMixin):
    @classmethod
    def _template_schema_bytes(cls) -> bytes | None:
        """Serialize the empty schema once per process.

        Every fresh Zetsu database starts from the same schema and migration
        state. Executing the schema script for every Store construction cost
        hundreds of milliseconds per test and system build. Building it once
        in memory and copying the resulting bytes keeps the exact schema while
        making new local databases effectively instant. Existing databases
        still take the original migration path, and any error in template
        construction falls back to that path as well.
        """
        global _TEMPLATE_SCHEMA_BYTES
        if _TEMPLATE_SCHEMA_BYTES is not None:
            return _TEMPLATE_SCHEMA_BYTES
        with _TEMPLATE_SCHEMA_LOCK:
            if _TEMPLATE_SCHEMA_BYTES is not None:
                return _TEMPLATE_SCHEMA_BYTES
            connection: sqlite3.Connection | None = None
            try:
                connection = sqlite3.connect(":memory:")
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA foreign_keys = ON")
                connection.executescript(_SCHEMA)
                connection.executescript(_RESEARCH_SCHEMA)
                helper = object.__new__(cls)
                helper._ensure_execution_schema(connection)
                connection.execute(
                    """
                    INSERT OR IGNORE INTO schema_metadata (component, version)
                    VALUES ('research_entities', 1)
                    """
                )
                helper._ensure_research_migrations(connection)
                connection.commit()
                serializer = getattr(connection, "serialize", None)
                if serializer is None:
                    return None
                _TEMPLATE_SCHEMA_BYTES = bytes(serializer())
                return _TEMPLATE_SCHEMA_BYTES
            except Exception:
                return None
            finally:
                if connection is not None:
                    connection.close()

    def __init__(self, database_path: Path):
        self.database_path = Path(database_path).expanduser().resolve()
        self._local = threading.local()
        self.database_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private_path(self.database_path.parent, "Database directory", directory=True)
        is_new = not self.database_path.exists()
        if not is_new:
            _require_private_path(self.database_path, "Database file", directory=False)
        if is_new:
            template = type(self)._template_schema_bytes()
            if template is not None:
                try:
                    descriptor = os.open(
                        self.database_path,
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                        0o600,
                    )
                except FileExistsError:
                    is_new = False
                else:
                    with os.fdopen(descriptor, "wb") as stream:
                        stream.write(template)
                        stream.flush()
                        os.fsync(stream.fileno())
                    os.chmod(self.database_path, 0o600)
                    _require_private_path(
                        self.database_path, "Database file", directory=False
                    )
                    return
        with self._connect() as connection:
            connection.executescript(_SCHEMA)
            connection.executescript(_RESEARCH_SCHEMA)
            self._ensure_execution_schema(connection)
            connection.execute(
                """
                INSERT OR IGNORE INTO schema_metadata (component, version)
                VALUES ('research_entities', 1)
                """
            )
            self._ensure_research_migrations(connection)
        if is_new:
            os.chmod(self.database_path, 0o600)
            _require_private_path(self.database_path, "Database file", directory=False)

    def _thread_state(self) -> dict[str, object]:
        state = getattr(self._local, "state", None)
        if state is None:
            connection = sqlite3.connect(self.database_path, timeout=5.0)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA foreign_keys = ON")
            state = {"connection": connection, "depth": 0}
            self._local.state = state
        return state

    @contextmanager
    def _connect(self, *, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Yield the thread's SQLite connection inside a transaction scope.

        A Store previously opened and closed a fresh SQLite connection for every
        read and write. On ordinary local storage that dominated the research
        pipeline: a single live-orchestration run opened tens of thousands of
        connections, and connection setup/teardown was most of its wall time.
        The connection is now kept per thread (SQLite connections are not safe
        to share across threads) and every top-level context still commits or
        rolls back exactly as before. Nested contexts use savepoints so an
        inner failure undoes only the inner work, preserving the previous
        independent-transaction behaviour without opening a second connection.
        """
        state = self._thread_state()
        connection = state["connection"]  # type: ignore[assignment]
        depth = int(state["depth"])
        outer = depth == 0
        savepoint = ""
        if outer:
            if immediate:
                connection.execute("BEGIN IMMEDIATE")
        else:
            savepoint = f"zetsu_sp_{depth}"
            if immediate and not connection.in_transaction:
                # A nested immediate scope with no active transaction starts one
                # at the outer level; the outer context will commit or roll back.
                connection.execute("BEGIN IMMEDIATE")
            connection.execute(f"SAVEPOINT {savepoint}")
        state["depth"] = depth + 1
        try:
            yield connection
        except Exception:
            state["depth"] = depth
            try:
                if outer:
                    connection.rollback()
                elif savepoint:
                    connection.execute(f"ROLLBACK TO SAVEPOINT {savepoint}")
                    connection.execute(f"RELEASE SAVEPOINT {savepoint}")
            except sqlite3.Error:
                pass
            raise
        else:
            state["depth"] = depth
            if outer:
                connection.commit()
            elif savepoint:
                connection.execute(f"RELEASE SAVEPOINT {savepoint}")
        finally:
            state["depth"] = depth

    def _ensure_research_migrations(self, connection: sqlite3.Connection) -> None:
        approval_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(approvals)").fetchall()
        }
        if "decided_by" not in approval_columns:
            connection.execute("ALTER TABLE approvals ADD COLUMN decided_by TEXT")
        engagement_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(engagements)"
            ).fetchall()
        }
        if "evidence_freshness_days" not in engagement_columns:
            connection.execute(
                "ALTER TABLE engagements ADD COLUMN evidence_freshness_days "
                "INTEGER NOT NULL DEFAULT 30"
            )
        investigation_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(feature_investigations)"
            ).fetchall()
        }
        if "review_rationale" not in investigation_columns:
            connection.execute(
                "ALTER TABLE feature_investigations ADD COLUMN review_rationale TEXT"
            )
        review_context_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(feature_review_contexts)"
            ).fetchall()
        }
        if "proposals_json" not in review_context_columns:
            connection.execute(
                "ALTER TABLE feature_review_contexts ADD COLUMN proposals_json "
                "TEXT NOT NULL DEFAULT '[]'"
            )
        if "independent_review_json" not in review_context_columns:
            connection.execute(
                "ALTER TABLE feature_review_contexts ADD COLUMN "
                "independent_review_json TEXT NOT NULL DEFAULT '{}'"
            )
        feedback_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(knowledge_feedback)"
            ).fetchall()
        }
        for column in ("investigation_id", "hypothesis_id", "context_query"):
            if column not in feedback_columns:
                connection.execute(
                    f"ALTER TABLE knowledge_feedback ADD COLUMN {column} TEXT"
                )
        plan_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(test_plans)"
            ).fetchall()
        }
        if "coverage_json" not in plan_columns:
            connection.execute(
                "ALTER TABLE test_plans ADD COLUMN coverage_json "
                "TEXT NOT NULL DEFAULT '{}'"
            )
        attempt_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(test_attempts)"
            ).fetchall()
        }
        if "evidence_ids_json" not in attempt_columns:
            connection.execute(
                "ALTER TABLE test_attempts ADD COLUMN evidence_ids_json "
                "TEXT NOT NULL DEFAULT '[]'"
            )
        hypothesis_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(hypotheses)"
            ).fetchall()
        }
        if "claim_scope_json" not in hypothesis_columns:
            connection.execute(
                "ALTER TABLE hypotheses ADD COLUMN claim_scope_json "
                "TEXT NOT NULL DEFAULT '{}'"
            )
        for column in ("technique_id", "playbook_id"):
            if column not in hypothesis_columns:
                connection.execute(
                    f"ALTER TABLE hypotheses ADD COLUMN {column} "
                    "TEXT NOT NULL DEFAULT ''"
                )
        version_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(hypothesis_versions)"
            ).fetchall()
        }
        if "claim_scope_json" not in version_columns:
            connection.execute(
                "ALTER TABLE hypothesis_versions ADD COLUMN claim_scope_json "
                "TEXT NOT NULL DEFAULT '{}'"
            )
        verification_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(verifications)"
            ).fetchall()
        }
        for column, definition in (
            ("verifier_kind", "TEXT NOT NULL DEFAULT 'DETERMINISTIC_ENGINE'"),
            ("provider", "TEXT NOT NULL DEFAULT 'local-verification-engine'"),
            ("guarantee", "TEXT NOT NULL DEFAULT 'DETERMINISTIC_VALIDATION'"),
        ):
            if column not in verification_columns:
                connection.execute(
                    f"ALTER TABLE verifications ADD COLUMN {column} {definition}"
                )
        conclusion_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(hypothesis_conclusion_verifications)"
            ).fetchall()
        }
        for column, definition in (
            ("guarantee", "TEXT NOT NULL DEFAULT 'DETERMINISTIC_VALIDATION'"),
            ("hypothesis_version", "INTEGER NOT NULL DEFAULT 0"),
            ("claim_fingerprint", "TEXT NOT NULL DEFAULT ''"),
        ):
            if column not in conclusion_columns:
                connection.execute(
                    "ALTER TABLE hypothesis_conclusion_verifications "
                    f"ADD COLUMN {column} {definition}"
                )
        coverage_link_table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' "
            "AND name = 'coverage_evidence_links'"
        ).fetchone()
        tool_grant_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(tool_grants)").fetchall()
        }
        if tool_grant_columns and "policy_snapshot_id" not in tool_grant_columns:
            connection.execute(
                "ALTER TABLE tool_grants ADD COLUMN policy_snapshot_id TEXT"
            )
        if tool_grant_columns and "scope" not in tool_grant_columns:
            connection.execute(
                "ALTER TABLE tool_grants ADD COLUMN scope TEXT NOT NULL "
                "DEFAULT 'LOCAL_INSPECTION'"
            )
        if coverage_link_table is not None:
            coverage_link_columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(coverage_evidence_links)"
                ).fetchall()
            }
            for column, definition in (
                ("engagement_id", "TEXT NOT NULL DEFAULT ''"),
                ("evidence_sha256", "TEXT NOT NULL DEFAULT ''"),
                ("verification_id", "TEXT NOT NULL DEFAULT ''"),
                ("hypothesis_id", "TEXT NOT NULL DEFAULT ''"),
                ("result", "TEXT NOT NULL DEFAULT ''"),
            ):
                if column not in coverage_link_columns:
                    connection.execute(
                        "ALTER TABLE coverage_evidence_links "
                        f"ADD COLUMN {column} {definition}"
                    )
        scope_columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(scope_rules)").fetchall()
        }
        adaptive_table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'adaptive_actions'"
        ).fetchone()
        if adaptive_table is not None:
            adaptive_columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(adaptive_actions)"
                ).fetchall()
            }
            if "payload_json" not in adaptive_columns:
                connection.execute(
                    "ALTER TABLE adaptive_actions ADD COLUMN payload_json TEXT NOT NULL DEFAULT '{}'"
                )
        for column, definition in (
            ("host_pattern", "TEXT NOT NULL DEFAULT ''"),
            ("cidr", "TEXT NOT NULL DEFAULT ''"),
            ("excluded", "INTEGER NOT NULL DEFAULT 0"),
        ):
            if column not in scope_columns:
                connection.execute(
                    f"ALTER TABLE scope_rules ADD COLUMN {column} {definition}"
                )
        scheduler_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(scheduler_jobs)"
            ).fetchall()
        }
        if "result_json" not in scheduler_columns:
            connection.execute(
                "ALTER TABLE scheduler_jobs ADD COLUMN result_json "
                "TEXT NOT NULL DEFAULT '{}'"
            )
        if "cancel_requested" not in scheduler_columns:
            connection.execute(
                "ALTER TABLE scheduler_jobs ADD COLUMN cancel_requested "
                "INTEGER NOT NULL DEFAULT 0"
            )
        test_account_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(test_accounts)"
            ).fetchall()
        }
        for column, definition in (
            ("email", "TEXT NOT NULL DEFAULT ''"),
            ("verified_at", "TEXT"),
            ("profile_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("registration_source", "TEXT NOT NULL DEFAULT 'SYNTHETIC_MAILBOX'"),
            ("deleted_at", "TEXT"),
        ):
            if column not in test_account_columns:
                connection.execute(
                    f"ALTER TABLE test_accounts ADD COLUMN {column} {definition}"
                )
        campaign_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(research_campaigns)"
            ).fetchall()
        }
        for column, definition in (
            ("handoff_id", "TEXT"),
            ("state_json", "TEXT NOT NULL DEFAULT '{}'"),
            ("stop_reason", "TEXT"),
            ("updated_at", "TEXT"),
        ):
            if column not in campaign_columns:
                connection.execute(
                    f"ALTER TABLE research_campaigns ADD COLUMN {column} {definition}"
                )
        lead_event_columns = {
            row["name"]
            for row in connection.execute(
                "PRAGMA table_info(lead_lifecycle_events)"
            ).fetchall()
        }
        if "event_key" not in lead_event_columns:
            connection.execute(
                "ALTER TABLE lead_lifecycle_events ADD COLUMN event_key "
                "TEXT NOT NULL DEFAULT ''"
            )
        if "evidence_snapshot_json" not in lead_event_columns:
            connection.execute(
                "ALTER TABLE lead_lifecycle_events ADD COLUMN evidence_snapshot_json "
                "TEXT NOT NULL DEFAULT '[]'"
            )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_lead_lifecycle_event_key "
            "ON lead_lifecycle_events(lead_id, event_key) WHERE event_key <> ''"
        )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_lead_hypothesis_event_key "
            "ON lead_hypothesis_events(lead_id, event_key) WHERE event_key <> ''"
        )
        active_rows = connection.execute(
            """
            SELECT engagement_id, policy_version
            FROM engagements
            WHERE lifecycle_state = ? AND policy_approved = 1
              AND NOT EXISTS (
                  SELECT 1 FROM policy_snapshots AS snapshot
                  WHERE snapshot.engagement_id = engagements.engagement_id
              )
            """,
            (EngagementState.ACTIVE.value,),
        ).fetchall()
        for row in active_rows:
            self._insert_policy_snapshot(
                connection,
                row["engagement_id"],
                int(row["policy_version"]),
            )

    def _ensure_execution_schema(self, connection: sqlite3.Connection) -> None:
        """Add the append-only v2 lifecycle event log without rewriting legacy rows."""
        connection.execute("BEGIN IMMEDIATE")
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if version > 2:
            raise RuntimeError(
                f"Database schema version {version} is newer than supported version 2"
            )

        table = connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'execution_operations'"
        ).fetchone()
        events_table = connection.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type = 'table' AND name = 'execution_operation_events'"
        ).fetchone()
        if version >= 2 and table is None:
            raise RuntimeError(
                "Schema v2 is missing execution_operations; manual database review is required"
            )
        if version >= 2 and events_table is None:
            raise RuntimeError(
                "Schema v2 is missing operation lifecycle history; manual database review is required"
            )
        if table is None:
            self._create_execution_operation_table(connection)
        else:
            columns = {
                row["name"]
                for row in connection.execute(
                    "PRAGMA table_info(execution_operations)"
                ).fetchall()
            }
            required = {
                "operation_id",
                "engagement_id",
                "requested_engagement_id",
                "execution_status",
                "evidence_id",
            }
            if not required.issubset(columns):
                raise RuntimeError("Unrecognized execution_operations schema")

        if events_table is None:
            self._create_execution_events_schema(connection)
        if version < 2:
            self._backfill_legacy_operation_events(connection, version)
        else:
            missing_event_rows = connection.execute(
                """
                SELECT COUNT(*) AS count
                FROM execution_operations AS operation
                WHERE NOT EXISTS (
                    SELECT 1 FROM execution_operation_events AS event
                    WHERE event.operation_id = operation.operation_id
                )
                """
            ).fetchone()["count"]
            if missing_event_rows:
                raise RuntimeError(
                    "Schema v2 contains operation rows without lifecycle events; "
                    "manual database review is required"
                )
        self._create_execution_triggers(connection)
        connection.execute("PRAGMA user_version = 2")

    @staticmethod
    def _create_execution_operation_table(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE execution_operations (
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
            )
            """
        )

    @staticmethod
    def _create_execution_events_schema(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS execution_operation_events (
                event_id TEXT PRIMARY KEY,
                operation_id TEXT NOT NULL
                    REFERENCES execution_operations(operation_id),
                sequence INTEGER NOT NULL,
                from_status TEXT,
                to_status TEXT NOT NULL,
                evidence_id TEXT REFERENCES evidence(evidence_id),
                details_json TEXT NOT NULL,
                occurred_at TEXT NOT NULL,
                UNIQUE(operation_id, sequence)
            )
            """
        )
        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS execution_operation_events_by_operation
            ON execution_operation_events(operation_id, sequence)
            """
        )

    @staticmethod
    def _backfill_legacy_operation_events(
        connection: sqlite3.Connection,
        schema_version: int,
    ) -> None:
        """Preserve old rows and seed one event for each missing lifecycle."""
        rows = connection.execute(
            """
            SELECT operation.operation_id, operation.execution_status,
                   operation.evidence_id, operation.decision_reason,
                   operation.created_at
            FROM execution_operations AS operation
            WHERE NOT EXISTS (
                SELECT 1 FROM execution_operation_events AS event
                WHERE event.operation_id = operation.operation_id
            )
            ORDER BY operation.created_at, operation.operation_id
            """
        ).fetchall()
        for row in rows:
            connection.execute(
                """
                INSERT INTO execution_operation_events
                    (event_id, operation_id, sequence, from_status, to_status,
                     evidence_id, details_json, occurred_at)
                VALUES (?, ?, 1, NULL, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    row["operation_id"],
                    row["execution_status"],
                    row["evidence_id"],
                    json.dumps(
                        {
                            "migration": (
                                "legacy-v1-status-snapshot"
                                if schema_version < 2
                                else "missing-initial-event-reconstructed"
                            ),
                            "decision_reason": row["decision_reason"],
                        },
                        sort_keys=True,
                    ),
                    row["created_at"],
                ),
            )

    @staticmethod
    def _create_execution_triggers(connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS operations_no_update
            BEFORE UPDATE ON execution_operations
            BEGIN SELECT RAISE(ABORT, 'execution operation intent is immutable'); END
            """
        )
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS operations_no_delete
            BEFORE DELETE ON execution_operations
            BEGIN SELECT RAISE(ABORT, 'execution operation records are append-only'); END
            """
        )
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS operation_events_no_update
            BEFORE UPDATE ON execution_operation_events
            BEGIN SELECT RAISE(ABORT, 'execution operation events are append-only'); END
            """
        )
        connection.execute(
            """
            CREATE TRIGGER IF NOT EXISTS operation_events_no_delete
            BEFORE DELETE ON execution_operation_events
            BEGIN SELECT RAISE(ABORT, 'execution operation events are append-only'); END
            """
        )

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
        # Serialize activation attempts before checking the single-active
        # Engagement invariant.
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT lifecycle_state, policy_version FROM engagements "
                "WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Engagement does not exist")
            if row["lifecycle_state"] != EngagementState.DRAFT.value:
                raise ValueError("Only a draft engagement can be activated")
            other_active = connection.execute(
                """
                SELECT engagement_id FROM engagements
                WHERE lifecycle_state = ? AND engagement_id != ?
                LIMIT 1
                """,
                (EngagementState.ACTIVE.value, engagement_id),
            ).fetchone()
            if other_active is not None:
                raise ValueError(
                    "Another Engagement is already active; strict target focus allows one active Engagement"
                )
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
            self._insert_policy_snapshot(
                connection,
                engagement_id,
                int(row["policy_version"]) + 1,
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

    def await_researcher(
        self,
        engagement_id: str,
        *,
        reason: str,
        stop_basis: str = "EXPLICIT_TRANSITION",
    ) -> Engagement:
        """Enter AWAITING_RESEARCHER with a structured stop basis.

        ``stop_basis`` records *why* the system stopped, so the researcher
        handoff does not have to infer exhaustion from wording in ``reason``.
        Recognised values:

        - ``SCHEDULER_EXHAUSTION``: no justified autonomous next action remains.
        - ``BOUNDED_COMPLETION``: a bounded campaign or pass finished normally.
        - ``RESEARCHER_REQUEST``: the researcher asked to pause here.
        - ``POLICY_BLOCK``: policy or scope prevents further action.
        - ``APPROVAL_REQUIRED``: work is waiting on a human approval.
        - ``RESOURCE_EXHAUSTED``: a configured budget or runtime limit was hit.
        - ``EXECUTION_FAILURE``: a provider or runtime failure prevented progress.
        - ``EXPLICIT_TRANSITION``: reason unknown; no exhaustion is claimed.
        """
        allowed = {
            "SCHEDULER_EXHAUSTION",
            "BOUNDED_COMPLETION",
            "RESEARCHER_REQUEST",
            "POLICY_BLOCK",
            "APPROVAL_REQUIRED",
            "RESOURCE_EXHAUSTED",
            "EXECUTION_FAILURE",
            "EXPLICIT_TRANSITION",
        }
        if stop_basis not in allowed:
            raise ValueError(f"Unknown stop basis: {stop_basis}")
        engagement = self.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        if engagement.state is EngagementState.AWAITING_RESEARCHER:
            # Finalize work can be retried after an interruption. Re-entering the
            # same terminal-wait state is a no-op rather than a failed transition,
            # but record the basis if it was not previously known.
            self.record_event(
                engagement_id,
                "AWAITING_RESEARCHER_BASIS",
                {"stop_basis": stop_basis, "reason": reason.strip()},
            )
            return engagement
        self.record_event(
            engagement_id,
            "AWAITING_RESEARCHER_BASIS",
            {"stop_basis": stop_basis, "reason": reason.strip()},
        )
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
        with self._connect(immediate=target is EngagementState.ACTIVE) as connection:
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
            if target is EngagementState.ACTIVE:
                other_active = connection.execute(
                    """
                    SELECT engagement_id FROM engagements
                    WHERE lifecycle_state = ? AND engagement_id != ?
                    LIMIT 1
                    """,
                    (EngagementState.ACTIVE.value, engagement_id),
                ).fetchone()
                if other_active is not None:
                    raise ValueError(
                        "Another Engagement is already active; strict target focus allows one active Engagement"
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

    def control_state(self) -> dict[str, object]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT kill_switch_active, reason, updated_at "
                "FROM global_controls WHERE singleton_id = 1"
            ).fetchone()
        if row is None:
            raise RuntimeError("Global control state is missing; fail closed")
        return dict(row)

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

    def get_evidence_freshness_days(self, engagement_id: str) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT evidence_freshness_days FROM engagements "
                "WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Engagement does not exist")
        return int(row["evidence_freshness_days"])

    def set_evidence_freshness_days(
        self,
        engagement_id: str,
        *,
        days: int,
        reason: str,
    ) -> int:
        if not 1 <= days <= 3650:
            raise ValueError("Evidence freshness days must be between 1 and 3650")
        if not reason.strip():
            raise ValueError("Evidence freshness policy change requires a reason")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT evidence_freshness_days FROM engagements "
                "WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Engagement does not exist")
            previous = int(row["evidence_freshness_days"])
            connection.execute(
                "UPDATE engagements SET evidence_freshness_days = ? "
                "WHERE engagement_id = ?",
                (days, engagement_id),
            )
            self._insert_event(
                connection,
                engagement_id,
                "EVIDENCE_FRESHNESS_POLICY_CHANGED",
                {
                    "previous_days": previous,
                    "new_days": days,
                    "reason": reason.strip(),
                },
            )
        return days

    def active_engagement_count(self) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM engagements WHERE lifecycle_state = ?",
                (EngagementState.ACTIVE.value,),
            ).fetchone()
        return int(row["count"])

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
                host_pattern=row["host_pattern"],
                cidr=row["cidr"],
                excluded=bool(row["excluded"]),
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
        initial_statuses = {
            ExecutionStatus.PREPARED,
            ExecutionStatus.BLOCKED_BY_POLICY,
            ExecutionStatus.AWAITING_APPROVAL,
            ExecutionStatus.CANCELLED,
            ExecutionStatus.DUPLICATE_SUPPRESSED,
        }
        if status not in initial_statuses:
            raise ValueError(f"{status.value} is not a valid initial operation state")
        requested_engagement_id = str(intent["engagement_id"])
        with self._connect() as connection:
            known_engagement = connection.execute(
                "SELECT engagement_id FROM engagements WHERE engagement_id = ?",
                (requested_engagement_id,),
            ).fetchone()
            engagement_id = requested_engagement_id if known_engagement else None
            if evidence_id is not None:
                evidence_row = connection.execute(
                    "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if evidence_row is None:
                    raise ValueError("Execution Evidence record does not exist")
                if evidence_row["engagement_id"] != requested_engagement_id:
                    raise ValueError(
                        "Execution Evidence must belong to the same Engagement"
                    )
            connection.execute(
                """
                INSERT INTO execution_operations
                    (operation_id, engagement_id, requested_engagement_id, method,
                     target_url, operation_class, execution_status, policy_outcome,
                     decision_reason, evidence_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    operation_id,
                    engagement_id,
                    requested_engagement_id,
                    str(intent["method"]),
                    redact_url_for_metadata(str(intent["url"])),
                    str(intent["operation_class"]),
                    status.value,
                    policy_outcome.value,
                    reason,
                    evidence_id,
                    utc_now(),
                ),
            )
            initial_event_id = str(uuid.uuid4())
            connection.execute(
                """
                INSERT INTO execution_operation_events
                    (event_id, operation_id, sequence, from_status, to_status,
                     evidence_id, details_json, occurred_at)
                VALUES (?, ?, 1, NULL, ?, ?, ?, ?)
                """,
                (
                    initial_event_id,
                    operation_id,
                    status.value,
                    evidence_id,
                    json.dumps(
                        {
                            "policy_outcome": policy_outcome.value,
                            "reason": reason,
                            "initial_record": True,
                        },
                        sort_keys=True,
                    ),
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
                    "operation_event_id": initial_event_id,
                },
            )

    def transition_execution(
        self,
        operation_id: str,
        *,
        expected_status: ExecutionStatus,
        new_status: ExecutionStatus,
        evidence_id: str | None = None,
        details: dict[str, object] | None = None,
    ) -> None:
        if new_status not in _ALLOWED_OPERATION_TRANSITIONS.get(expected_status, set()):
            raise ValueError(
                f"Operation transition {expected_status.value} -> {new_status.value} is not permitted"
            )
        with self._connect(immediate=True) as connection:
            operation = connection.execute(
                """
                SELECT engagement_id, requested_engagement_id
                FROM execution_operations WHERE operation_id = ?
                """,
                (operation_id,),
            ).fetchone()
            if operation is None:
                raise KeyError("Execution operation does not exist")
            latest = connection.execute(
                """
                SELECT sequence, to_status FROM execution_operation_events
                WHERE operation_id = ? ORDER BY sequence DESC LIMIT 1
                """,
                (operation_id,),
            ).fetchone()
            if latest is None:
                raise RuntimeError("Execution operation has no initial lifecycle event")
            if latest["to_status"] != expected_status.value:
                raise ValueError(
                    f"Expected operation state {expected_status.value}, "
                    f"found {latest['to_status']}"
                )

            if evidence_id is not None:
                evidence = connection.execute(
                    "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if evidence is None:
                    raise ValueError("Execution Evidence record does not exist")
                if evidence["engagement_id"] != operation["requested_engagement_id"]:
                    raise ValueError(
                        "Execution Evidence must belong to the same Engagement"
                    )

            sequence = int(latest["sequence"]) + 1
            event_id = str(uuid.uuid4())
            details_json = json.dumps(details or {}, sort_keys=True)
            occurred_at = utc_now()
            connection.execute(
                """
                INSERT INTO execution_operation_events
                    (event_id, operation_id, sequence, from_status, to_status,
                     evidence_id, details_json, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    operation_id,
                    sequence,
                    expected_status.value,
                    new_status.value,
                    evidence_id,
                    details_json,
                    occurred_at,
                ),
            )
            self._insert_event(
                connection,
                operation["engagement_id"],
                "EXECUTION_OPERATION_STATE_CHANGED",
                {
                    "operation_id": operation_id,
                    "operation_event_id": event_id,
                    "from_status": expected_status.value,
                    "to_status": new_status.value,
                    "evidence_id": evidence_id,
                    "details": details or {},
                },
            )

    def get_execution_operation(self, operation_id: str) -> dict[str, object] | None:
        with self._connect() as connection:
            operation = connection.execute(
                "SELECT * FROM execution_operations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if operation is None:
                return None
            latest = connection.execute(
                """
                SELECT sequence, to_status, evidence_id, occurred_at
                FROM execution_operation_events
                WHERE operation_id = ? ORDER BY sequence DESC LIMIT 1
                """,
                (operation_id,),
            ).fetchone()
        result = dict(operation)
        if latest is not None:
            result["execution_status"] = latest["to_status"]
            result["evidence_id"] = latest["evidence_id"]
            result["last_transition_at"] = latest["occurred_at"]
        return result

    def get_execution_events(self, operation_id: str) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM execution_operation_events
                WHERE operation_id = ? ORDER BY sequence
                """,
                (operation_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_execution_operations(
        self,
        engagement_id: str | None = None,
    ) -> list[dict[str, object]]:
        query = """
            SELECT operation.*, event.to_status AS current_status,
                   event.evidence_id AS current_evidence_id,
                   event.occurred_at AS last_transition_at
            FROM execution_operations AS operation
            LEFT JOIN execution_operation_events AS event
              ON event.operation_id = operation.operation_id
             AND event.sequence = (
                 SELECT MAX(latest.sequence)
                 FROM execution_operation_events AS latest
                 WHERE latest.operation_id = operation.operation_id
             )
        """
        parameters: tuple[str, ...] = ()
        if engagement_id is not None:
            query += " WHERE operation.engagement_id = ?"
            parameters = (engagement_id,)
        query += " ORDER BY operation.created_at, operation.operation_id"
        with self._connect() as connection:
            rows = connection.execute(query, parameters).fetchall()

        operations: list[dict[str, object]] = []
        for row in rows:
            operation = dict(row)
            operation["execution_status"] = operation.pop("current_status")
            operation["evidence_id"] = operation.pop("current_evidence_id")
            operations.append(operation)
        return operations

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

    def list_all_evidence(self) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM evidence ORDER BY captured_at, evidence_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def list_evidence(self, engagement_id: str) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM evidence WHERE engagement_id = ? "
                "ORDER BY captured_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_events(self, engagement_id: str) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM audit_events WHERE engagement_id = ? ORDER BY rowid",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_event(
        self,
        engagement_id: str,
        event_type: str,
        details: dict[str, object],
    ) -> None:
        with self._connect() as connection:
            self._insert_event(connection, engagement_id, event_type, details)

    def get_active_policy_snapshot(self, engagement_id: str) -> dict[str, object] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT * FROM policy_snapshots WHERE engagement_id = ?
                ORDER BY policy_version DESC LIMIT 1
                """,
                (engagement_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_policy_snapshots(self, engagement_id: str) -> list[dict[str, object]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM policy_snapshots WHERE engagement_id = ? "
                "ORDER BY policy_version",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_snapshot_scope_rules(self, snapshot_id: str) -> list[ScopeRule]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT rules_json FROM policy_snapshots WHERE snapshot_id = ?",
                (snapshot_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Policy snapshot does not exist")
        rules = json.loads(str(row["rules_json"]))
        return [
            ScopeRule(
                rule_id=str(rule.get("rule_id", "")),
                scheme=str(rule["scheme"]),
                host=str(rule["host"]),
                port=int(rule["port"]),
                path_prefix=str(rule["path_prefix"]),
                source_reference=str(rule["source_reference"]),
                host_pattern=str(rule.get("host_pattern", "")),
                cidr=str(rule.get("cidr", "")),
                excluded=bool(rule.get("excluded", False)),
            )
            for rule in rules
        ]

    def get_active_scope_rules(self, engagement_id: str) -> list[ScopeRule]:
        snapshot = self.get_active_policy_snapshot(engagement_id)
        if snapshot is None:
            return []
        return self.get_snapshot_scope_rules(str(snapshot["snapshot_id"]))

    def _insert_policy_snapshot(
        self,
        connection: sqlite3.Connection,
        engagement_id: str,
        policy_version: int,
    ) -> None:
        rows = connection.execute(
            """
            SELECT rule_id, scheme, host, port, path_prefix, source_reference,
                   host_pattern, cidr, excluded
            FROM scope_rules WHERE engagement_id = ? ORDER BY created_at
            """,
            (engagement_id,),
        ).fetchall()
        rules = [dict(row) for row in rows]
        connection.execute(
            """
            INSERT OR IGNORE INTO policy_snapshots
                (snapshot_id, engagement_id, policy_version, rules_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                str(uuid.uuid4()),
                engagement_id,
                policy_version,
                json.dumps(rules, sort_keys=True),
                utc_now(),
            ),
        )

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
                 source_reference, host_pattern, cidr, excluded, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rule_id,
                engagement_id,
                rule.scheme,
                rule.host,
                rule.port,
                rule.path_prefix,
                rule.source_reference,
                rule.host_pattern,
                rule.cidr,
                1 if rule.excluded else 0,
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
        _require_private_path(self.root, "Evidence root", directory=True)
        self.store = store

    def _encode_record(self, raw_bytes: bytes) -> tuple[bytes, dict[str, object]]:
        """Return stored bytes plus metadata describing any at-rest transform."""
        return raw_bytes, {}

    def _decode_record(self, stored_bytes: bytes) -> bytes:
        """Reverse any at-rest transform before integrity verification."""
        return stored_bytes

    def save(
        self,
        *,
        engagement_id: str,
        evidence_type: str,
        raw_bytes: bytes,
        metadata: dict[str, object],
    ) -> tuple[str, str]:
        try:
            parsed_engagement_id = uuid.UUID(engagement_id)
        except (AttributeError, TypeError, ValueError) as exc:
            raise ValueError("Evidence requires a canonical Engagement UUID") from exc
        if str(parsed_engagement_id) != engagement_id:
            raise ValueError("Evidence requires a canonical Engagement UUID")
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Evidence Engagement does not exist")

        evidence_id = str(uuid.uuid4())
        engagement_dir = self.root / engagement_id
        if engagement_dir.is_symlink():
            raise ValueError("Evidence Engagement directory must not be a symlink")
        engagement_dir.mkdir(mode=0o700, exist_ok=True)
        _require_private_path(
            engagement_dir,
            "Evidence Engagement directory",
            directory=True,
        )
        resolved_engagement_dir = engagement_dir.resolve()
        if resolved_engagement_dir.parent != self.root:
            raise ValueError("Evidence Engagement directory escaped its storage root")
        artifact = resolved_engagement_dir / f"{evidence_id}.bin"
        stored_bytes, transform_metadata = self._encode_record(raw_bytes)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(artifact, flags, 0o600)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(stored_bytes)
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
            metadata={**metadata, **transform_metadata},
        )
        return evidence_id, digest

    def restore_payload(
        self,
        evidence_id: str,
        *,
        raw_bytes: bytes,
        accessor: str = "evidence-recovery",
        purpose: str = "missing-payload-recovery",
    ) -> str:
        """Restore a missing artifact for an existing record without rewriting metadata.

        An existing artifact is never overwritten: it must already match the
        recorded hash. This method refuses to change the Evidence record itself.
        """
        import hashlib

        record = self.store.get_evidence(evidence_id)
        if record is None:
            raise KeyError("Evidence record does not exist")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if digest != record["sha256"]:
            raise ValueError("Recovery payload does not match the Evidence hash")
        relative = Path(str(record["artifact_path"]))
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Unsafe evidence artifact reference")
        artifact = (self.root / relative).resolve()
        if self.root not in artifact.parents:
            raise ValueError("Evidence artifact escaped its storage root")
        if artifact.exists():
            existing = self.read_verified(
                evidence_id, accessor=accessor, purpose=purpose
            )
            if hashlib.sha256(existing).hexdigest() != digest:
                raise PermissionError("Existing Evidence artifact does not match")
            return "ALREADY_PRESENT"
        artifact.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _require_private_path(
            artifact.parent, "Evidence Engagement directory", directory=True
        )
        stored_bytes, _ = self._encode_record(raw_bytes)
        descriptor = os.open(
            artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(stored_bytes)
                stream.flush()
                os.fsync(stream.fileno())
        except Exception:
            artifact.unlink(missing_ok=True)
            raise
        self.store.record_evidence_access(
            evidence_id,
            accessor=accessor,
            purpose=purpose,
            outcome="RESTORED_MISSING_ARTIFACT",
        )
        return "RESTORED"

    def read_verified(
        self,
        evidence_id: str,
        *,
        accessor: str = "local-system",
        purpose: str = "evidence-read",
    ) -> bytes:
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
        try:
            stored_bytes = artifact.read_bytes()
        except FileNotFoundError as exc:
            self.store.record_evidence_access(
                evidence_id,
                accessor=accessor,
                purpose=purpose,
                outcome="MISSING_ARTIFACT",
            )
            raise FileNotFoundError("Evidence artifact is missing") from exc
        try:
            raw_bytes = self._decode_record(stored_bytes)
        except Exception as exc:
            self.store.record_evidence_access(
                evidence_id,
                accessor=accessor,
                purpose=purpose,
                outcome="DECRYPTION_FAILURE",
            )
            raise ValueError("Evidence decryption failed") from exc
        digest = hashlib.sha256(raw_bytes).hexdigest()
        if digest != record["sha256"]:
            self.store.record_evidence_access(
                evidence_id,
                accessor=accessor,
                purpose=purpose,
                outcome="INTEGRITY_FAILURE",
            )
            raise ValueError("Evidence integrity check failed")
        self.store.record_evidence_access(
            evidence_id,
            accessor=accessor,
            purpose=purpose,
            outcome="SUCCESS",
        )
        return raw_bytes


def _require_private_path(path: Path, label: str, *, directory: bool) -> None:
    """Fail closed on permissive existing POSIX data paths; never chmod them."""
    if os.name != "posix":
        return
    mode = stat.S_IMODE(path.stat().st_mode)
    owner_required = 0o700 if directory else 0o600
    if mode & 0o077 or mode & owner_required != owner_required:
        raise PermissionError(
            f"{label} {path} must be owner-only; found mode {mode:04o}. "
            "Secure the path yourself and retry."
        )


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
    evidence_freshness_days INTEGER NOT NULL DEFAULT 30,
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
    host_pattern TEXT NOT NULL DEFAULT '',
    cidr TEXT NOT NULL DEFAULT '',
    excluded INTEGER NOT NULL DEFAULT 0,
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

CREATE TRIGGER IF NOT EXISTS audit_events_no_update
BEFORE UPDATE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
BEFORE DELETE ON audit_events BEGIN SELECT RAISE(ABORT, 'audit events are append-only'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_update
BEFORE UPDATE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
CREATE TRIGGER IF NOT EXISTS evidence_no_delete
BEFORE DELETE ON evidence BEGIN SELECT RAISE(ABORT, 'evidence records are immutable'); END;
"""
