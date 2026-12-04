"""Persistence methods for the complete mock-only research workflow.

The mixin deliberately depends only on the connection/event primitives supplied
by :class:`research_core.store.Store`. It contains no network code.
"""
from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from research_core.domain import ExecutionStatus


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _dump(value: Any) -> str:
    return json.dumps(value, sort_keys=True)


def _id() -> str:
    return str(uuid.uuid4())


_REPORT_TRANSITIONS = {
    "DRAFT": {"READY"},
    "READY": {"SUBMITTED"},
    "SUBMITTED": {"TRIAGED", "DUPLICATE", "ACCEPTED", "REJECTED"},
    "TRIAGED": {"ACCEPTED", "REJECTED", "DUPLICATE"},
}

# Review outcome -> operational investigation state. The two dimensions are kept
# separate: the review reports closure readiness, while the operational state
# records whether the investigation is still open. ``UNDERSTANDING_INVALID`` is a
# review outcome, not an operational state, so the investigation stays open.
_OPERATIONAL_STATE_BY_REVIEW_OUTCOME = {
    "READY_TO_CLOSE": "READY_TO_CLOSE",
    "REQUIRES_FURTHER_INVESTIGATION": "INVESTIGATING",
    "UNDERSTANDING_INVALID": "INVESTIGATING",
}


class ResearchStoreMixin:
    """CRUD, state transitions, and audit for research entities."""

    # Programs -----------------------------------------------------------------
    def create_program(
        self,
        engagement_id: str,
        *,
        name: str,
        platform: str,
        source_reference: str,
        roe: dict[str, Any],
    ) -> dict[str, Any]:
        if self.get_engagement(engagement_id) is None:
            raise ValueError("Program Engagement does not exist")
        if not name.strip() or not source_reference.strip():
            raise ValueError("Program name and provenance are required")
        program_id = _id()
        now = _now()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO programs
                    (program_id, engagement_id, name, platform, state,
                     source_reference, roe_json, created_at)
                VALUES (?, ?, ?, ?, 'REVIEW', ?, ?, ?)
                """,
                (
                    program_id,
                    engagement_id,
                    name.strip(),
                    platform.strip(),
                    source_reference.strip(),
                    _dump(roe),
                    now,
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "PROGRAM_ONBOARDED",
                {
                    "program_id": program_id,
                    "platform": platform.strip(),
                    "source_reference": source_reference.strip(),
                    "state": "REVIEW",
                },
            )
        return self.get_program(program_id)  # type: ignore[return-value]

    def get_program(self, program_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM programs WHERE program_id = ?", (program_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def get_program_for_engagement(self, engagement_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM programs WHERE engagement_id = ?", (engagement_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def approve_program(self, program_id: str) -> dict[str, Any]:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT engagement_id, state FROM programs WHERE program_id = ?",
                (program_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Program does not exist")
            if row["state"] != "REVIEW":
                raise ValueError("Only a program in REVIEW can be approved")
            connection.execute(
                "UPDATE programs SET state = 'APPROVED' WHERE program_id = ?",
                (program_id,),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "PROGRAM_APPROVED",
                {"program_id": program_id, "from": "REVIEW", "to": "APPROVED"},
            )
        return self.get_program(program_id)  # type: ignore[return-value]

    # Assets and Application Map ----------------------------------------------
    def add_asset(
        self,
        engagement_id: str,
        *,
        origin: str,
        kind: str,
        scope_status: str,
        eligibility: str,
        source_reference: str,
    ) -> dict[str, Any]:
        if self.get_engagement(engagement_id) is None:
            raise ValueError("Asset Engagement does not exist")
        asset_id = _id()
        now = _now()
        with self._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM assets WHERE engagement_id = ? AND origin = ?",
                (engagement_id, origin),
            ).fetchone()
            if existing is not None:
                return dict(existing)
            connection.execute(
                """
                INSERT INTO assets
                    (asset_id, engagement_id, origin, kind, scope_status,
                     eligibility, source_reference, first_seen_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    asset_id,
                    engagement_id,
                    origin,
                    kind,
                    scope_status,
                    eligibility,
                    source_reference,
                    now,
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "ASSET_REGISTERED",
                {
                    "asset_id": asset_id,
                    "origin": origin,
                    "kind": kind,
                    "scope_status": scope_status,
                    "eligibility": eligibility,
                    "source_reference": source_reference,
                },
            )
        return self.get_asset(asset_id)  # type: ignore[return-value]

    def get_asset(self, asset_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM assets WHERE asset_id = ?", (asset_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_assets(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM assets WHERE engagement_id = ? ORDER BY first_seen_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add_application(
        self,
        engagement_id: str,
        *,
        asset_id: str,
        name: str,
        technology: str,
        evidence_id: str,
    ) -> dict[str, Any]:
        application_id = _id()
        with self._connect(immediate=True) as connection:
            asset = connection.execute(
                "SELECT engagement_id FROM assets WHERE asset_id = ?", (asset_id,)
            ).fetchone()
            if asset is None or asset["engagement_id"] != engagement_id:
                raise ValueError("Application asset must belong to the Engagement")
            evidence = connection.execute(
                "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if evidence is None or evidence["engagement_id"] != engagement_id:
                raise ValueError("Application Evidence must belong to the Engagement")
            existing = connection.execute(
                "SELECT * FROM applications WHERE engagement_id = ? "
                "AND asset_id = ? AND name = ?",
                (engagement_id, asset_id, name),
            ).fetchone()
            if existing is not None:
                connection.execute(
                    "UPDATE applications SET technology = ?, evidence_id = ? "
                    "WHERE application_id = ?",
                    (technology, evidence_id, existing["application_id"]),
                )
                updated = dict(existing)
                updated["technology"] = technology
                updated["evidence_id"] = evidence_id
                return updated
            connection.execute(
                """
                INSERT INTO applications
                    (application_id, engagement_id, asset_id, name, technology,
                     evidence_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    application_id,
                    engagement_id,
                    asset_id,
                    name,
                    technology,
                    evidence_id,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "APPLICATION_MAPPED",
                {
                    "application_id": application_id,
                    "asset_id": asset_id,
                    "name": name,
                    "technology": technology,
                    "evidence_id": evidence_id,
                },
            )
        return self.get_application(application_id)  # type: ignore[return-value]

    def get_application(self, application_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM applications WHERE application_id = ?",
                (application_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_applications(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM applications WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add_feature(
        self,
        engagement_id: str,
        *,
        application_id: str,
        name: str,
        description: str,
        evidence_id: str,
    ) -> dict[str, Any]:
        feature_id = _id()
        with self._connect(immediate=True) as connection:
            application = connection.execute(
                "SELECT engagement_id FROM applications WHERE application_id = ?",
                (application_id,),
            ).fetchone()
            if application is None or application["engagement_id"] != engagement_id:
                raise ValueError("Feature application must belong to the Engagement")
            evidence = connection.execute(
                "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if evidence is None or evidence["engagement_id"] != engagement_id:
                raise ValueError("Feature Evidence must belong to the Engagement")
            existing = connection.execute(
                "SELECT * FROM features WHERE engagement_id = ? "
                "AND application_id = ? AND name = ?",
                (engagement_id, application_id, name),
            ).fetchone()
            if existing is not None:
                connection.execute(
                    "UPDATE features SET description = ?, evidence_id = ? "
                    "WHERE feature_id = ?",
                    (description, evidence_id, existing["feature_id"]),
                )
                updated = dict(existing)
                updated["description"] = description
                updated["evidence_id"] = evidence_id
                return updated
            connection.execute(
                """
                INSERT INTO features
                    (feature_id, engagement_id, application_id, name,
                     description, evidence_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feature_id,
                    engagement_id,
                    application_id,
                    name,
                    description,
                    evidence_id,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "FEATURE_DISCOVERED",
                {
                    "feature_id": feature_id,
                    "application_id": application_id,
                    "name": name,
                    "evidence_id": evidence_id,
                },
            )
        return self.get_feature(feature_id)  # type: ignore[return-value]

    def get_feature(self, feature_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM features WHERE feature_id = ?", (feature_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_features(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM features WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # Feature Investigations and Hypotheses -----------------------------------
    def create_feature_investigation(
        self,
        engagement_id: str,
        *,
        feature_id: str,
        feature_model: dict[str, Any],
    ) -> dict[str, Any]:
        investigation_id = _id()
        now = _now()
        with self._connect(immediate=True) as connection:
            feature = connection.execute(
                "SELECT engagement_id FROM features WHERE feature_id = ?",
                (feature_id,),
            ).fetchone()
            if feature is None or feature["engagement_id"] != engagement_id:
                raise ValueError("Investigation feature must belong to the Engagement")
            existing = connection.execute(
                "SELECT investigation_id FROM feature_investigations WHERE feature_id = ?",
                (feature_id,),
            ).fetchone()
            if existing is not None:
                raise ValueError("Feature already has an investigation")
            connection.execute(
                """
                INSERT INTO feature_investigations
                    (investigation_id, engagement_id, feature_id, state,
                     feature_model_json, version, created_at, updated_at)
                VALUES (?, ?, ?, 'UNDERSTOOD', ?, 1, ?, ?)
                """,
                (
                    investigation_id,
                    engagement_id,
                    feature_id,
                    _dump(feature_model),
                    now,
                    now,
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "FEATURE_INVESTIGATION_OPENED",
                {
                    "investigation_id": investigation_id,
                    "feature_id": feature_id,
                    "version": 1,
                },
            )
        return self.get_feature_investigation(investigation_id)  # type: ignore[return-value]

    def get_feature_investigation(self, investigation_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM feature_investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_feature_investigations(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM feature_investigations WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_feature_investigation_model(
        self,
        investigation_id: str,
        *,
        feature_model: dict[str, Any],
        state: str,
        rationale: str,
    ) -> dict[str, Any]:
        """Rebuild the Feature model.

        Reconstructing the model reopens the investigation operationally and
        deliberately does **not** clear ``review_outcome``: the prior review is
        historical fact, and the next review records a new outcome explicitly.
        """
        with self._connect(immediate=True) as connection:
            investigation = connection.execute(
                "SELECT engagement_id, version FROM feature_investigations "
                "WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if investigation is None:
                raise KeyError("Feature investigation does not exist")
            connection.execute(
                """
                UPDATE feature_investigations
                SET feature_model_json = ?, version = version + 1, state = ?,
                    updated_at = ?
                WHERE investigation_id = ?
                """,
                (
                    _dump(feature_model),
                    state,
                    _now(),
                    investigation_id,
                ),
            )
            self._insert_event(
                connection,
                investigation["engagement_id"],
                "FEATURE_MODEL_RECONSTRUCTED",
                {
                    "investigation_id": investigation_id,
                    "rationale": rationale,
                    "version": int(investigation["version"]) + 1,
                },
            )
        return self.get_feature_investigation(investigation_id)  # type: ignore[return-value]

    def set_feature_review_outcome(
        self,
        investigation_id: str,
        *,
        outcome: str,
        rationale: str,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id FROM feature_investigations "
                "WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Feature investigation does not exist")
            connection.execute(
                """
                UPDATE feature_investigations
                SET state = ?, review_outcome = ?, review_rationale = ?,
                    updated_at = ?
                WHERE investigation_id = ?
                """,
                (
                    "READY_TO_CLOSE" if outcome == "READY_TO_CLOSE" else "INVESTIGATING",
                    outcome,
                    rationale,
                    _now(),
                    investigation_id,
                ),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "FEATURE_REVIEW_RECORDED",
                {
                    "investigation_id": investigation_id,
                    "outcome": outcome,
                    "rationale": rationale,
                },
            )
        return self.get_feature_investigation(investigation_id)  # type: ignore[return-value]

    def append_feature_review_record(
        self,
        investigation_id: str,
        *,
        outcome: str,
        rationale: str,
        checks: dict[str, bool],
        gaps: list[str],
        evolution_proposals: list[dict[str, Any]],
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            investigation = connection.execute(
                "SELECT engagement_id FROM feature_investigations "
                "WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if investigation is None:
                raise KeyError("Feature investigation does not exist")
            row = connection.execute(
                "SELECT COALESCE(MAX(version), 0) AS version "
                "FROM feature_review_records WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            version = int(row["version"]) + 1
            review_id = _id()
            now = _now()
            connection.execute(
                """
                INSERT INTO feature_review_records
                    (review_id, investigation_id, engagement_id, version, outcome,
                     rationale, checks_json, gaps_json, evolution_proposals_json,
                     created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    review_id,
                    investigation_id,
                    investigation["engagement_id"],
                    version,
                    outcome,
                    rationale,
                    _dump(checks),
                    _dump(gaps),
                    _dump(evolution_proposals),
                    now,
                ),
            )
            self._insert_event(
                connection,
                investigation["engagement_id"],
                "FEATURE_REVIEW_RECORDED",
                {
                    "investigation_id": investigation_id,
                    "review_id": review_id,
                    "version": version,
                    "outcome": outcome,
                    "gap_count": len(gaps),
                },
            )
            review = connection.execute(
                "SELECT * FROM feature_review_records WHERE review_id = ?",
                (review_id,),
            ).fetchone()
        return dict(review)  # type: ignore[return-value]

    def list_feature_review_records(
        self, investigation_id: str
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM feature_review_records WHERE investigation_id = ? "
                "ORDER BY version",
                (investigation_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def latest_feature_review_record(
        self, investigation_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM feature_review_records WHERE investigation_id = ? "
                "ORDER BY version DESC LIMIT 1",
                (investigation_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def create_hypothesis(
        self,
        engagement_id: str,
        *,
        investigation_id: str,
        title: str,
        claim: str,
        mode: str,
        confidence: str,
        evidence_ids: list[str],
        rationale: str,
        claim_scope: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        hypothesis_id = _id()
        now = _now()
        with self._connect(immediate=True) as connection:
            investigation = connection.execute(
                "SELECT engagement_id, feature_id FROM feature_investigations "
                "WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if investigation is None or investigation["engagement_id"] != engagement_id:
                raise ValueError("Hypothesis investigation must belong to the Engagement")
            for evidence_id in evidence_ids:
                evidence = connection.execute(
                    "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if evidence is None or evidence["engagement_id"] != engagement_id:
                    raise ValueError("Hypothesis Evidence must belong to the Engagement")
            connection.execute(
                """
                INSERT INTO hypotheses
                    (hypothesis_id, engagement_id, feature_id, investigation_id,
                     title, claim, mode, lifecycle, conclusion, version,
                     confidence, evidence_ids_json, claim_scope_json,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'READY_FOR_TESTING',
                        'UNRESOLVED', 1, ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis_id,
                    engagement_id,
                    investigation["feature_id"],
                    investigation_id,
                    title,
                    claim,
                    mode,
                    confidence,
                    _dump(evidence_ids),
                    _dump(claim_scope or {}),
                    now,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO hypothesis_versions
                    (hypothesis_id, version, claim, lifecycle, conclusion,
                     evidence_ids_json, claim_scope_json, rationale, recorded_at)
                VALUES (?, 1, ?, 'READY_FOR_TESTING', 'UNRESOLVED', ?, ?, ?, ?)
                """,
                (
                    hypothesis_id,
                    claim,
                    _dump(evidence_ids),
                    _dump(claim_scope or {}),
                    rationale,
                    now,
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "HYPOTHESIS_CREATED",
                {
                    "hypothesis_id": hypothesis_id,
                    "investigation_id": investigation_id,
                    "mode": mode,
                    "version": 1,
                },
            )
        return self.get_hypothesis(hypothesis_id)  # type: ignore[return-value]

    def get_hypothesis(self, hypothesis_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_hypotheses(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM hypotheses WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def claim_hypothesis_operation(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
        operation_type: str,
        fingerprint: str,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM hypothesis_operation_receipts "
                "WHERE engagement_id = ? AND operation_type = ? AND fingerprint = ?",
                (engagement_id, operation_type, fingerprint),
            ).fetchone()
            if existing is not None:
                result = dict(existing)
                result["newly_claimed"] = False
                return result
            receipt_id = _id()
            connection.execute(
                """
                INSERT INTO hypothesis_operation_receipts
                    (receipt_id, engagement_id, hypothesis_id, operation_type,
                     fingerprint, status, result_json, created_at)
                VALUES (?, ?, ?, ?, ?, 'RUNNING', '{}', ?)
                """,
                (
                    receipt_id,
                    engagement_id,
                    hypothesis_id,
                    operation_type,
                    fingerprint,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hypothesis_operation_receipts WHERE receipt_id = ?",
                (receipt_id,),
            ).fetchone()
        result = dict(row)  # type: ignore[arg-type]
        result["newly_claimed"] = True
        return result

    def finish_hypothesis_operation(
        self, receipt_id: str, *, status: str, result: dict[str, Any]
    ) -> dict[str, Any]:
        if status not in {"COMPLETED", "FAILED", "INTERRUPTED"}:
            raise ValueError("Unsupported hypothesis operation status")
        with self._connect() as connection:
            connection.execute(
                "UPDATE hypothesis_operation_receipts SET status = ?, result_json = ?, "
                "finished_at = ? WHERE receipt_id = ?",
                (status, _dump(result), _now(), receipt_id),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hypothesis_operation_receipts WHERE receipt_id = ?",
                (receipt_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_hypothesis_operation_receipts(
        self, engagement_id: str
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM hypothesis_operation_receipts WHERE engagement_id = ? "
                "ORDER BY created_at, receipt_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_researcher_session(
        self,
        engagement_id: str,
        *,
        principal_id: str,
        context: dict[str, Any],
    ) -> dict[str, Any]:
        session_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Researcher session Engagement does not exist")
            connection.execute(
                """
                INSERT INTO researcher_sessions
                    (session_id, engagement_id, principal_id, state, context_json,
                     created_at, updated_at)
                VALUES (?, ?, ?, 'ACTIVE', ?, ?, ?)
                """,
                (session_id, engagement_id, principal_id, _dump(context), _now(), _now()),
            )
        return self.get_researcher_session(session_id)  # type: ignore[return-value]

    def get_researcher_session(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM researcher_sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def update_researcher_session(
        self, session_id: str, *, state: str, context: dict[str, Any]
    ) -> dict[str, Any]:
        if state not in {"ACTIVE", "CLOSED"}:
            raise ValueError("Unsupported researcher session state")
        with self._connect() as connection:
            connection.execute(
                "UPDATE researcher_sessions SET state = ?, context_json = ?, "
                "updated_at = ?, closed_at = ? WHERE session_id = ?",
                (
                    state,
                    _dump(context),
                    _now(),
                    _now() if state == "CLOSED" else None,
                    session_id,
                ),
            )
        return self.get_researcher_session(session_id)  # type: ignore[return-value]

    def rebind_researcher_session(
        self,
        session_id: str,
        *,
        engagement_id: str,
        principal_id: str,
        reason: str,
    ) -> dict[str, Any]:
        """Move an active durable session to another Engagement.

        The session owner and the target Engagement are re-checked inside the
        write transaction, so a stale read cannot rebind a closed session or a
        session owned by another principal. The command history stays with the
        original Engagement rows; only the binding changes.
        """
        if not reason.strip():
            raise ValueError("A session rebind reason is required")
        with self._connect(immediate=True) as connection:
            session = connection.execute(
                "SELECT engagement_id, principal_id, state FROM researcher_sessions "
                "WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if session is None:
                raise KeyError("Researcher session does not exist")
            if session["state"] != "ACTIVE":
                raise ValueError("Researcher session is not active")
            if str(session["principal_id"]) != principal_id:
                raise PermissionError("Identity does not own this researcher session")
            target = connection.execute(
                "SELECT lifecycle_state FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if target is None:
                raise ValueError("Target Engagement does not exist")
            previous = str(session["engagement_id"])
            if previous == engagement_id:
                return dict(
                    connection.execute(
                        "SELECT * FROM researcher_sessions WHERE session_id = ?",
                        (session_id,),
                    ).fetchone()
                )
            connection.execute(
                "UPDATE researcher_sessions SET engagement_id = ?, updated_at = ? "
                "WHERE session_id = ?",
                (engagement_id, _now(), session_id),
            )
            self._insert_event(
                connection,
                engagement_id,
                "RESEARCHER_SESSION_REBOUND",
                {
                    "session_id": session_id,
                    "principal_id": principal_id,
                    "from_engagement_id": previous,
                    "to_engagement_id": engagement_id,
                    "reason": reason.strip(),
                },
            )
        return self.get_researcher_session(session_id)  # type: ignore[return-value]

    def create_researcher_command(
        self,
        session_id: str,
        *,
        engagement_id: str,
        command_text: str,
        dedup_key: str | None,
    ) -> dict[str, Any]:
        command_id = _id()
        with self._connect(immediate=True) as connection:
            if dedup_key is not None:
                existing = connection.execute(
                    "SELECT * FROM researcher_commands WHERE session_id = ? "
                    "AND dedup_key = ?",
                    (session_id, dedup_key),
                ).fetchone()
                if existing is not None:
                    return dict(existing)
            connection.execute(
                """
                INSERT INTO researcher_commands
                    (command_id, session_id, engagement_id, command_text, dedup_key,
                     status, result_json, created_at)
                VALUES (?, ?, ?, ?, ?, 'RUNNING', '{}', ?)
                """,
                (command_id, session_id, engagement_id, command_text, dedup_key, _now()),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM researcher_commands WHERE command_id = ?",
                (command_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def finish_researcher_command(
        self, command_id: str, *, status: str, result: dict[str, Any]
    ) -> dict[str, Any]:
        if status not in {"COMPLETED", "INTERRUPTED", "FAILED"}:
            raise ValueError("Unsupported researcher command status")
        with self._connect() as connection:
            connection.execute(
                "UPDATE researcher_commands SET status = ?, result_json = ?, "
                "finished_at = ? WHERE command_id = ?",
                (status, _dump(result), _now(), command_id),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM researcher_commands WHERE command_id = ?",
                (command_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_researcher_commands(self, session_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM researcher_commands WHERE session_id = ? "
                "ORDER BY created_at, command_id",
                (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_knowledge_feedback(
        self,
        knowledge_id: str,
        *,
        engagement_id: str,
        decision: str,
        reason: str,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
        context_query: str | None = None,
    ) -> dict[str, Any]:
        if decision not in {"ACCEPTED", "REJECTED"}:
            raise ValueError("Knowledge feedback decision must be ACCEPTED or REJECTED")
        if not reason.strip():
            raise ValueError("Knowledge feedback requires a reason")
        item = self.get_knowledge_item(knowledge_id)
        if item is None:
            raise KeyError("Knowledge item does not exist")
        if item["engagement_id"] is not None and item["engagement_id"] != engagement_id:
            raise ValueError("Knowledge feedback must remain Engagement-scoped")
        with self._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM knowledge_feedback WHERE knowledge_id = ? "
                "AND engagement_id = ? AND decision = ? AND reason = ? "
                "AND COALESCE(investigation_id, '') = ? "
                "AND COALESCE(hypothesis_id, '') = ? "
                "AND COALESCE(context_query, '') = ? "
                "ORDER BY created_at, feedback_id LIMIT 1",
                (
                    knowledge_id,
                    engagement_id,
                    decision,
                    reason,
                    investigation_id or "",
                    hypothesis_id or "",
                    context_query or "",
                ),
            ).fetchone()
            if existing is not None:
                duplicate = dict(existing)
                duplicate["duplicate"] = True
                return duplicate
            feedback_id = _id()
            connection.execute(
                """
                INSERT INTO knowledge_feedback
                    (feedback_id, knowledge_id, engagement_id, decision, reason,
                     investigation_id, hypothesis_id, context_query, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback_id,
                    knowledge_id,
                    engagement_id,
                    decision,
                    reason,
                    investigation_id,
                    hypothesis_id,
                    context_query,
                    _now(),
                ),
            )
            row = connection.execute(
                "SELECT * FROM knowledge_feedback WHERE feedback_id = ?",
                (feedback_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_engagement_knowledge_feedback(
        self, engagement_id: str
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_feedback WHERE engagement_id = ? "
                "ORDER BY created_at DESC, feedback_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_knowledge_feedback(
        self, knowledge_id: str
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_feedback WHERE knowledge_id = ? "
                "ORDER BY created_at, feedback_id",
                (knowledge_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_adaptive_action(
        self,
        engagement_id: str,
        *,
        action_type: str,
        reference_id: str,
        hypothesis_id: str | None,
        rationale: str,
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not rationale.strip():
            raise ValueError("Adaptive action requires a rationale")
        action_id = _id()
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO adaptive_actions
                    (action_id, engagement_id, action_type, reference_id,
                     hypothesis_id, rationale, payload_json, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'PROPOSED', ?)
                """,
                (
                    action_id,
                    engagement_id,
                    action_type,
                    reference_id,
                    hypothesis_id,
                    rationale,
                    _dump(payload or {}),
                    _now(),
                ),
            )
        return self.find_adaptive_action(
            engagement_id, action_type, reference_id
        )  # type: ignore[return-value]

    def find_adaptive_action(
        self, engagement_id: str, action_type: str, reference_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM adaptive_actions WHERE engagement_id = ? "
                "AND action_type = ? AND reference_id = ? AND status = 'PROPOSED'",
                (engagement_id, action_type, reference_id),
            ).fetchone()
        return dict(row) if row is not None else None

    def set_adaptive_action_status(
        self, action_id: str, *, status: str
    ) -> dict[str, Any]:
        if status not in {"PROPOSED", "APPLIED", "REJECTED", "BLOCKED", "EXPIRED"}:
            raise ValueError("Unsupported adaptive action status")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM adaptive_actions WHERE action_id = ?", (action_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Adaptive action does not exist")
            if row["status"] != "PROPOSED":
                raise ValueError("Only a proposed adaptive action can change status")
            connection.execute(
                "UPDATE adaptive_actions SET status = ? WHERE action_id = ?",
                (status, action_id),
            )
        with self._connect() as connection:
            updated = connection.execute(
                "SELECT * FROM adaptive_actions WHERE action_id = ?", (action_id,)
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def list_adaptive_actions(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM adaptive_actions WHERE engagement_id = ? "
                "ORDER BY created_at, action_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_critic_objection(
        self,
        engagement_id: str,
        *,
        critic_review_id: str,
        finding_id: str,
        category: str,
        claim: str,
        reason: str,
        evidence_ids: list[str],
        recommended_resolution: str,
    ) -> dict[str, Any]:
        if not claim.strip() or not reason.strip():
            raise ValueError("Critic objection requires claim and reason")
        if not evidence_ids:
            raise ValueError("Critic objection requires Evidence references")
        objection_id = _id()
        with self._connect() as connection:
            for evidence_id in evidence_ids:
                row = connection.execute(
                    "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if row is None or row["engagement_id"] != engagement_id:
                    raise ValueError("Objection Evidence must belong to the Engagement")
            connection.execute(
                """
                INSERT INTO critic_objections
                    (objection_id, critic_review_id, engagement_id, finding_id,
                     category, claim, reason, evidence_ids_json,
                     recommended_resolution, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
                """,
                (
                    objection_id,
                    critic_review_id,
                    engagement_id,
                    finding_id,
                    category,
                    claim,
                    reason,
                    _dump(evidence_ids),
                    recommended_resolution,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM critic_objections WHERE objection_id = ?",
                (objection_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_critic_objections(self, finding_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM critic_objections WHERE finding_id = ? "
                "ORDER BY created_at, objection_id",
                (finding_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def has_open_critic_objections(self, finding_id: str) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM critic_objections WHERE finding_id = ? "
                "AND status = 'OPEN' LIMIT 1",
                (finding_id,),
            ).fetchone()
        return row is not None

    def resolve_critic_objection(
        self,
        objection_id: str,
        *,
        resolution: str,
        resolver: str,
    ) -> dict[str, Any]:
        if not resolution.strip() or not resolver.strip():
            raise ValueError("Resolution and resolver are required")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM critic_objections WHERE objection_id = ?",
                (objection_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Critic objection does not exist")
            if row["status"] != "OPEN":
                raise ValueError("Only an open objection can be resolved")
            connection.execute(
                "UPDATE critic_objections SET status = 'RESOLVED', resolution = ?, "
                "resolved_at = ? WHERE objection_id = ?",
                (resolution.strip(), _now(), objection_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "CRITIC_OBJECTION_RESOLVED",
                {
                    "objection_id": objection_id,
                    "finding_id": row["finding_id"],
                    "resolver": resolver.strip(),
                },
            )
        with self._connect() as connection:
            updated = connection.execute(
                "SELECT * FROM critic_objections WHERE objection_id = ?",
                (objection_id,),
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def add_hypothesis_lineage(
        self,
        engagement_id: str,
        *,
        source_hypothesis_id: str,
        target_hypothesis_id: str,
        relationship: str,
        rationale: str,
    ) -> dict[str, Any]:
        if not rationale.strip():
            raise ValueError("Hypothesis lineage requires a rationale")
        lineage_id = _id()
        with self._connect() as connection:
            for hypothesis_id in (source_hypothesis_id, target_hypothesis_id):
                row = connection.execute(
                    "SELECT engagement_id FROM hypotheses WHERE hypothesis_id = ?",
                    (hypothesis_id,),
                ).fetchone()
                if row is None or row["engagement_id"] != engagement_id:
                    raise ValueError("Lineage hypotheses must belong to the Engagement")
            connection.execute(
                """
                INSERT INTO hypothesis_lineage
                    (lineage_id, engagement_id, source_hypothesis_id,
                     target_hypothesis_id, relationship, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    lineage_id,
                    engagement_id,
                    source_hypothesis_id,
                    target_hypothesis_id,
                    relationship,
                    rationale,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hypothesis_lineage WHERE lineage_id = ?",
                (lineage_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_hypothesis_lineage(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM hypothesis_lineage WHERE engagement_id = ? "
                "ORDER BY created_at, lineage_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_hypothesis(
        self,
        hypothesis_id: str,
        *,
        lifecycle: str | None = None,
        conclusion: str | None = None,
        confidence: str | None = None,
        claim: str | None = None,
        evidence_ids: list[str] | None = None,
        claim_scope: dict[str, Any] | None = None,
        rationale: str,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Hypothesis does not exist")
            new_lifecycle = lifecycle or row["lifecycle"]
            new_conclusion = conclusion or row["conclusion"]
            new_confidence = confidence or row["confidence"]
            new_claim = claim or row["claim"]
            new_evidence = _dump(evidence_ids) if evidence_ids is not None else row["evidence_ids_json"]
            new_scope = (
                _dump(claim_scope)
                if claim_scope is not None
                else row["claim_scope_json"]
            )
            version = int(row["version"]) + 1
            connection.execute(
                """
                UPDATE hypotheses
                SET lifecycle = ?, conclusion = ?, confidence = ?, claim = ?,
                    evidence_ids_json = ?, claim_scope_json = ?, version = ?,
                    updated_at = ?
                WHERE hypothesis_id = ?
                """,
                (
                    new_lifecycle,
                    new_conclusion,
                    new_confidence,
                    new_claim,
                    new_evidence,
                    new_scope,
                    version,
                    _now(),
                    hypothesis_id,
                ),
            )
            connection.execute(
                """
                INSERT INTO hypothesis_versions
                    (hypothesis_id, version, claim, lifecycle, conclusion,
                     evidence_ids_json, claim_scope_json, rationale, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis_id,
                    version,
                    new_claim,
                    new_lifecycle,
                    new_conclusion,
                    new_evidence,
                    new_scope,
                    rationale,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "HYPOTHESIS_UPDATED",
                {
                    "hypothesis_id": hypothesis_id,
                    "version": version,
                    "lifecycle": new_lifecycle,
                    "conclusion": new_conclusion,
                    "rationale": rationale,
                },
            )
        return self.get_hypothesis(hypothesis_id)  # type: ignore[return-value]

    def conclude_hypothesis(
        self,
        hypothesis_id: str,
        *,
        conclusion: str,
        rationale: str,
    ) -> tuple[bool, dict[str, Any]]:
        """Atomically conclude an unconcluded hypothesis exactly once."""
        if conclusion not in {"CONFIRMED", "DISPROVEN"}:
            raise ValueError("Conclusion must be CONFIRMED or DISPROVEN")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Hypothesis does not exist")
            if (
                row["lifecycle"] == "CONCLUDED"
                and row["conclusion"] in {"CONFIRMED", "DISPROVEN"}
            ):
                return False, dict(row)
            version = int(row["version"]) + 1
            connection.execute(
                """
                UPDATE hypotheses
                SET lifecycle = 'CONCLUDED', conclusion = ?, version = ?,
                    updated_at = ?
                WHERE hypothesis_id = ?
                """,
                (conclusion, version, _now(), hypothesis_id),
            )
            connection.execute(
                """
                INSERT INTO hypothesis_versions
                    (hypothesis_id, version, claim, lifecycle, conclusion,
                     evidence_ids_json, claim_scope_json, rationale, recorded_at)
                VALUES (?, ?, ?, 'CONCLUDED', ?, ?, ?, ?, ?)
                """,
                (
                    hypothesis_id,
                    version,
                    row["claim"],
                    conclusion,
                    row["evidence_ids_json"],
                    row["claim_scope_json"],
                    rationale,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "HYPOTHESIS_CONCLUDED",
                {
                    "hypothesis_id": hypothesis_id,
                    "version": version,
                    "conclusion": conclusion,
                    "rationale": rationale,
                },
            )
            updated = connection.execute(
                "SELECT * FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
        return True, dict(updated)

    def list_hypothesis_versions(self, hypothesis_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM hypothesis_versions
                WHERE hypothesis_id = ? ORDER BY version
                """,
                (hypothesis_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_conclusion_verification(
        self,
        hypothesis_id: str,
        *,
        engagement_id: str,
        attempt_ids: list[str],
        scope: dict[str, Any],
        evidence_mapping: dict[str, Any],
        outcome: str,
        rationale: str,
        verifier_kind: str,
        provider: str,
        guarantee: str = "DETERMINISTIC_VALIDATION",
        hypothesis_version: int | None = None,
    ) -> dict[str, Any]:
        verification_id = _id()
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id, version FROM hypotheses "
                "WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if row is None or row["engagement_id"] != engagement_id:
                raise ValueError(
                    "Conclusion verification hypothesis must belong to the Engagement"
                )
            connection.execute(
                """
                INSERT INTO hypothesis_conclusion_verifications
                    (verification_id, hypothesis_id, engagement_id,
                     attempt_ids_json, scope_json, evidence_mapping_json,
                     outcome, rationale, verifier_kind, provider, guarantee,
                     hypothesis_version, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    verification_id,
                    hypothesis_id,
                    engagement_id,
                    _dump(attempt_ids),
                    _dump(scope),
                    _dump(evidence_mapping),
                    outcome,
                    rationale,
                    verifier_kind,
                    provider,
                    guarantee,
                    (
                        int(hypothesis_version)
                        if hypothesis_version is not None
                        else int(row["version"])
                    ),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "HYPOTHESIS_CONCLUSION_VERIFIED",
                {
                    "verification_id": verification_id,
                    "hypothesis_id": hypothesis_id,
                    "outcome": outcome,
                    "attempt_ids": attempt_ids,
                },
            )
        return self.get_conclusion_verification(verification_id)  # type: ignore[return-value]

    def get_conclusion_verification(
        self, verification_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hypothesis_conclusion_verifications "
                "WHERE verification_id = ?",
                (verification_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_conclusion_verifications(
        self, hypothesis_id: str
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM hypothesis_conclusion_verifications "
                "WHERE hypothesis_id = ? ORDER BY created_at, verification_id",
                (hypothesis_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def latest_conclusion_verification(
        self, hypothesis_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hypothesis_conclusion_verifications "
                "WHERE hypothesis_id = ? ORDER BY created_at DESC, verification_id DESC "
                "LIMIT 1",
                (hypothesis_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    # Test Plans and Attempts --------------------------------------------------
    def create_test_plan(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
        objective: str,
        baseline: str,
        variations: list[str],
        success_criteria: str,
        failure_criteria: str,
        evidence_requirements: str,
        coverage: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        test_plan_id = _id()
        with self._connect(immediate=True) as connection:
            hypothesis = connection.execute(
                "SELECT engagement_id, lifecycle FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                raise ValueError("Test plan hypothesis must belong to the Engagement")
            if hypothesis["lifecycle"] not in {"READY_FOR_TESTING", "ACTIVE", "DEFERRED"}:
                raise ValueError("Hypothesis lifecycle is not eligible for testing")
            connection.execute(
                """
                INSERT INTO test_plans
                    (test_plan_id, engagement_id, hypothesis_id, objective,
                     baseline, variations_json, success_criteria, failure_criteria,
                     evidence_requirements, coverage_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    test_plan_id,
                    engagement_id,
                    hypothesis_id,
                    objective,
                    baseline,
                    _dump(variations),
                    success_criteria,
                    failure_criteria,
                    evidence_requirements,
                    _dump(coverage or {}),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "TEST_PLAN_CREATED",
                {"test_plan_id": test_plan_id, "hypothesis_id": hypothesis_id},
            )
        return self.get_test_plan(test_plan_id)  # type: ignore[return-value]

    def get_test_plan(self, test_plan_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM test_plans WHERE test_plan_id = ?", (test_plan_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_test_plans(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM test_plans WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_test_attempt(
        self,
        engagement_id: str,
        *,
        test_plan_id: str,
        hypothesis_id: str,
        account_context: str,
        notes: str = "",
    ) -> dict[str, Any]:
        test_attempt_id = _id()
        with self._connect(immediate=True) as connection:
            plan = connection.execute(
                "SELECT engagement_id, hypothesis_id FROM test_plans "
                "WHERE test_plan_id = ?",
                (test_plan_id,),
            ).fetchone()
            hypothesis = connection.execute(
                "SELECT engagement_id FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if plan is None or plan["engagement_id"] != engagement_id:
                raise ValueError("Test attempt plan must belong to the Engagement")
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                raise ValueError("Test attempt hypothesis must belong to the Engagement")
            if str(plan["hypothesis_id"]) != hypothesis_id:
                raise ValueError(
                    "Test attempt hypothesis must match the Test Plan hypothesis"
                )
            connection.execute(
                """
                INSERT INTO test_attempts
                    (test_attempt_id, engagement_id, test_plan_id, hypothesis_id,
                     result, account_context, notes, created_at)
                VALUES (?, ?, ?, ?, NULL, ?, ?, ?)
                """,
                (
                    test_attempt_id,
                    engagement_id,
                    test_plan_id,
                    hypothesis_id,
                    account_context,
                    notes,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "TEST_ATTEMPT_OPENED",
                {
                    "test_attempt_id": test_attempt_id,
                    "test_plan_id": test_plan_id,
                    "hypothesis_id": hypothesis_id,
                },
            )
        return self.get_test_attempt(test_attempt_id)  # type: ignore[return-value]

    def get_test_attempt(self, test_attempt_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM test_attempts WHERE test_attempt_id = ?",
                (test_attempt_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_test_attempts(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM test_attempts WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def complete_test_attempt(
        self,
        test_attempt_id: str,
        result: str,
        *,
        evidence_ids: list[str] | None = None,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM test_attempts WHERE test_attempt_id = ?",
                (test_attempt_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Test attempt does not exist")
            if row["result"] is not None:
                if str(row["result"]) != result:
                    raise ValueError(
                        "Test attempt is already complete with a different result"
                    )
                existing_evidence = json.loads(
                    str(row["evidence_ids_json"])
                )
                if evidence_ids is not None and sorted(
                    str(item) for item in evidence_ids
                ) != sorted(str(item) for item in existing_evidence):
                    raise ValueError(
                        "Test attempt is already complete with different Evidence"
                    )
                return dict(row)  # type: ignore[return-value]
            attempt_evidence = (
                list(evidence_ids)
                if evidence_ids is not None
                else json.loads(str(row["evidence_ids_json"]))
            )
            for evidence_id in attempt_evidence:
                evidence = connection.execute(
                    "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                    (str(evidence_id),),
                ).fetchone()
                if (
                    evidence is None
                    or evidence["engagement_id"] != row["engagement_id"]
                ):
                    raise ValueError(
                        "Test attempt Evidence must belong to the Engagement"
                    )
            connection.execute(
                "UPDATE test_attempts SET result = ?, evidence_ids_json = ? "
                "WHERE test_attempt_id = ?",
                (result, _dump(attempt_evidence), test_attempt_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "TEST_ATTEMPT_COMPLETED",
                {
                    "test_attempt_id": test_attempt_id,
                    "hypothesis_id": row["hypothesis_id"],
                    "result": result,
                    "evidence_count": len(attempt_evidence),
                },
            )
        return self.get_test_attempt(test_attempt_id)  # type: ignore[return-value]

    # Approvals ----------------------------------------------------------------
    def create_approval(
        self,
        engagement_id: str,
        *,
        operation_id: str | None,
        operation_fingerprint: str,
        policy_version: int,
        request: dict[str, Any],
        ttl_seconds: int = 900,
    ) -> dict[str, Any]:
        if ttl_seconds <= 0:
            raise ValueError("Approval TTL must be positive")
        approval_id = _id()
        now = datetime.now(timezone.utc)
        with self._connect(immediate=True) as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Approval Engagement does not exist")
            connection.execute(
                """
                INSERT INTO approvals
                    (approval_id, engagement_id, operation_id,
                     operation_fingerprint, policy_version, state, request_json,
                     requested_at, expires_at)
                VALUES (?, ?, ?, ?, ?, 'PENDING', ?, ?, ?)
                """,
                (
                    approval_id,
                    engagement_id,
                    operation_id,
                    operation_fingerprint,
                    policy_version,
                    _dump(request),
                    now.isoformat(),
                    (now + timedelta(seconds=ttl_seconds)).isoformat(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "APPROVAL_REQUESTED",
                {
                    "approval_id": approval_id,
                    "operation_id": operation_id,
                    "operation_fingerprint": operation_fingerprint,
                    "policy_version": policy_version,
                },
            )
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def list_approvals(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM approvals WHERE engagement_id = ? "
                "ORDER BY requested_at, approval_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_approval(self, approval_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def decide_approval(
        self, approval_id: str, *, approved: bool, approver: str = "local-researcher"
    ) -> dict[str, Any]:
        if not approver.strip():
            raise ValueError("An approval decision requires an approver identity")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id, state, expires_at FROM approvals "
                "WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Approval does not exist")
            if row["state"] != "PENDING":
                raise ValueError("Only a pending approval can be decided")
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
                connection.execute(
                    "UPDATE approvals SET state = 'EXPIRED' WHERE approval_id = ?",
                    (approval_id,),
                )
                raise ValueError("Approval has expired")
            state = "APPROVED" if approved else "REJECTED"
            connection.execute(
                "UPDATE approvals SET state = ?, decided_at = ?, decided_by = ? "
                "WHERE approval_id = ?",
                (state, _now(), approver.strip(), approval_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "APPROVAL_DECIDED",
                {"approval_id": approval_id, "state": state, "approver": approver.strip()},
            )
        return self.get_approval(approval_id)  # type: ignore[return-value]

    def consume_approval(
        self,
        approval_id: str,
        *,
        operation_fingerprint: str,
        policy_version: int,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM approvals WHERE approval_id = ?", (approval_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Approval does not exist")
            if row["state"] != "APPROVED":
                raise ValueError("Approval is not approved")
            if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
                connection.execute(
                    "UPDATE approvals SET state = 'EXPIRED' WHERE approval_id = ?",
                    (approval_id,),
                )
                raise ValueError("Approval has expired")
            if row["operation_fingerprint"] != operation_fingerprint:
                raise ValueError("Approval does not match this operation")
            if row["policy_version"] != policy_version:
                raise ValueError("Approval is stale for the current policy version")
            connection.execute(
                "UPDATE approvals SET state = 'CONSUMED', consumed_at = ? "
                "WHERE approval_id = ?",
                (_now(), approval_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "APPROVAL_CONSUMED",
                {
                    "approval_id": approval_id,
                    "operation_fingerprint": operation_fingerprint,
                    "policy_version": policy_version,
                },
            )
        return self.get_approval(approval_id)  # type: ignore[return-value]

    # Findings, Verification, Critic, Reports ---------------------------------
    def create_finding(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str | None,
        test_attempt_id: str | None,
        title: str,
        vulnerability_class: str,
        impact: str,
    ) -> dict[str, Any]:
        finding_id = _id()
        now = _now()
        with self._connect(immediate=True) as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Finding Engagement does not exist")
            if hypothesis_id is not None:
                hypothesis = connection.execute(
                    "SELECT engagement_id FROM hypotheses WHERE hypothesis_id = ?",
                    (hypothesis_id,),
                ).fetchone()
                if (
                    hypothesis is None
                    or hypothesis["engagement_id"] != engagement_id
                ):
                    raise ValueError(
                        "Finding hypothesis must belong to the Engagement"
                    )
            if test_attempt_id is not None:
                attempt = connection.execute(
                    "SELECT engagement_id, hypothesis_id FROM test_attempts "
                    "WHERE test_attempt_id = ?",
                    (test_attempt_id,),
                ).fetchone()
                if attempt is None or attempt["engagement_id"] != engagement_id:
                    raise ValueError(
                        "Finding test attempt must belong to the Engagement"
                    )
                if (
                    hypothesis_id is not None
                    and str(attempt["hypothesis_id"]) != hypothesis_id
                ):
                    raise ValueError(
                        "Finding test attempt must match the finding hypothesis"
                    )
            if hypothesis_id is not None and test_attempt_id is not None:
                existing = connection.execute(
                    "SELECT * FROM findings WHERE engagement_id = ? "
                    "AND hypothesis_id = ? AND test_attempt_id = ? "
                    "AND vulnerability_class = ? LIMIT 1",
                    (
                        engagement_id,
                        hypothesis_id,
                        test_attempt_id,
                        vulnerability_class,
                    ),
                ).fetchone()
                if existing is not None:
                    duplicate = dict(existing)
                    duplicate["duplicate"] = True
                    return duplicate
            connection.execute(
                """
                INSERT INTO findings
                    (finding_id, engagement_id, hypothesis_id, test_attempt_id,
                     title, vulnerability_class, impact, qualification,
                     created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 'CANDIDATE', ?, ?)
                """,
                (
                    finding_id,
                    engagement_id,
                    hypothesis_id,
                    test_attempt_id,
                    title,
                    vulnerability_class,
                    impact,
                    now,
                    now,
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "FINDING_CREATED",
                {
                    "finding_id": finding_id,
                    "hypothesis_id": hypothesis_id,
                    "test_attempt_id": test_attempt_id,
                    "vulnerability_class": vulnerability_class,
                    "qualification": "CANDIDATE",
                },
            )
        return self.get_finding(finding_id)  # type: ignore[return-value]

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_findings(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM findings WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def set_finding_qualification(
        self, finding_id: str, qualification: str
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Finding does not exist")
            connection.execute(
                "UPDATE findings SET qualification = ?, updated_at = ? "
                "WHERE finding_id = ?",
                (qualification, _now(), finding_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "FINDING_QUALIFICATION_CHANGED",
                {"finding_id": finding_id, "qualification": qualification},
            )
        return self.get_finding(finding_id)  # type: ignore[return-value]

    def create_verification(
        self,
        finding_id: str,
        *,
        outcome: str,
        rationale: str,
        evidence_ids: list[str],
        verifier_kind: str = "DETERMINISTIC_ENGINE",
        provider: str = "local-verification-engine",
        guarantee: str = "DETERMINISTIC_VALIDATION",
    ) -> dict[str, Any]:
        verification_id = _id()
        with self._connect(immediate=True) as connection:
            finding = connection.execute(
                "SELECT engagement_id FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if finding is None:
                raise KeyError("Finding does not exist")
            for evidence_id in evidence_ids:
                evidence = connection.execute(
                    "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if (
                    evidence is None
                    or evidence["engagement_id"] != finding["engagement_id"]
                ):
                    raise ValueError(
                        "Verification Evidence must belong to the finding Engagement"
                    )
            connection.execute(
                """
                INSERT INTO verifications
                    (verification_id, finding_id, outcome, rationale,
                     evidence_ids_json, verifier_kind, provider, guarantee,
                     created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    verification_id,
                    finding_id,
                    outcome,
                    rationale,
                    _dump(evidence_ids),
                    verifier_kind,
                    provider,
                    guarantee,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                finding["engagement_id"],
                "VERIFICATION_RECORDED",
                {
                    "verification_id": verification_id,
                    "finding_id": finding_id,
                    "outcome": outcome,
                    "guarantee": guarantee,
                    "provider": provider,
                },
            )
        return self.get_verification(verification_id)  # type: ignore[return-value]

    def get_verification(self, verification_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM verifications WHERE verification_id = ?",
                (verification_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def create_critic_review(
        self,
        finding_id: str,
        *,
        outcome: str,
        objection: str,
        evidence_ids: list[str],
    ) -> dict[str, Any]:
        critic_review_id = _id()
        with self._connect(immediate=True) as connection:
            finding = connection.execute(
                "SELECT engagement_id FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if finding is None:
                raise KeyError("Finding does not exist")
            for evidence_id in evidence_ids:
                evidence = connection.execute(
                    "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if (
                    evidence is None
                    or evidence["engagement_id"] != finding["engagement_id"]
                ):
                    raise ValueError(
                        "Critic Evidence must belong to the finding Engagement"
                    )
            connection.execute(
                """
                INSERT INTO critic_reviews
                    (critic_review_id, finding_id, outcome, objection,
                     evidence_ids_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    critic_review_id,
                    finding_id,
                    outcome,
                    objection,
                    _dump(evidence_ids),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                finding["engagement_id"],
                "CRITIC_REVIEW_RECORDED",
                {
                    "critic_review_id": critic_review_id,
                    "finding_id": finding_id,
                    "outcome": outcome,
                },
            )
        return self.get_critic_review(critic_review_id)  # type: ignore[return-value]

    def get_critic_review(self, critic_review_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM critic_reviews WHERE critic_review_id = ?",
                (critic_review_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_verifications(self, finding_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM verifications WHERE finding_id = ? ORDER BY created_at",
                (finding_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_critic_reviews(self, finding_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM critic_reviews WHERE finding_id = ? ORDER BY created_at",
                (finding_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_report_revisions(self, report_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM report_revisions WHERE report_id = ? "
                "ORDER BY version",
                (report_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def revise_report(
        self,
        report_id: str,
        *,
        body_markdown: str,
        reason: str,
        profile: str | None = None,
    ) -> dict[str, Any]:
        if not reason.strip():
            raise ValueError("Report revision requires a reason")
        if not body_markdown.strip():
            raise ValueError("Report revision requires a body")
        with self._connect(immediate=True) as connection:
            report = connection.execute(
                "SELECT * FROM reports WHERE report_id = ?", (report_id,)
            ).fetchone()
            if report is None:
                raise KeyError("Report does not exist")
            if report["lifecycle"] == "SUBMITTED":
                raise ValueError("A submitted report cannot be revised")
            latest = connection.execute(
                "SELECT * FROM report_revisions WHERE report_id = ? "
                "ORDER BY version DESC LIMIT 1",
                (report_id,),
            ).fetchone()
            if (
                latest is not None
                and str(latest["body_markdown"]) == body_markdown
                and str(latest["reason"]) == reason.strip()
                and (profile is None or profile == report["profile"])
            ):
                duplicate = dict(report)
                duplicate["duplicate"] = True
                return duplicate
            row = connection.execute(
                "SELECT COALESCE(MAX(version), 0) AS version FROM report_revisions "
                "WHERE report_id = ?",
                (report_id,),
            ).fetchone()
            version = int(row["version"]) + 1
            connection.execute(
                "UPDATE reports SET body_markdown = ?, profile = COALESCE(?, profile), "
                "updated_at = ? WHERE report_id = ?",
                (body_markdown, profile, _now(), report_id),
            )
            connection.execute(
                """
                INSERT INTO report_revisions
                    (revision_id, report_id, version, body_markdown, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (_id(), report_id, version, body_markdown, reason.strip(), _now()),
            )
        with self._connect() as connection:
            updated = connection.execute(
                "SELECT * FROM reports WHERE report_id = ?", (report_id,)
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def create_report(
        self,
        engagement_id: str,
        *,
        finding_id: str,
        title: str,
        body_markdown: str,
        profile: str = "default",
    ) -> dict[str, Any]:
        report_id = _id()
        now = _now()
        with self._connect(immediate=True) as connection:
            finding = connection.execute(
                "SELECT engagement_id FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if finding is None or finding["engagement_id"] != engagement_id:
                raise ValueError("Report finding must belong to the Engagement")
            connection.execute(
                """
                INSERT INTO reports
                    (report_id, engagement_id, finding_id, lifecycle, title,
                     body_markdown, profile, created_at, updated_at)
                VALUES (?, ?, ?, 'DRAFT', ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    engagement_id,
                    finding_id,
                    title,
                    body_markdown,
                    profile,
                    now,
                    now,
                ),
            )
            connection.execute(
                """
                INSERT INTO report_lifecycle_events
                    (event_id, report_id, from_lifecycle, to_lifecycle, changed_at)
                VALUES (?, ?, NULL, 'DRAFT', ?)
                """,
                (_id(), report_id, now),
            )
            connection.execute(
                """
                INSERT INTO report_revisions
                    (revision_id, report_id, version, body_markdown, reason, created_at)
                VALUES (?, ?, 1, ?, 'initial draft', ?)
                """,
                (_id(), report_id, body_markdown, now),
            )
            self._insert_event(
                connection,
                engagement_id,
                "REPORT_DRAFT_CREATED",
                {"report_id": report_id, "finding_id": finding_id},
            )
        return self.get_report(report_id)  # type: ignore[return-value]

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM reports WHERE report_id = ?", (report_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_reports(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM reports WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_report_outcomes(self, report_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM report_outcomes WHERE report_id = ? ORDER BY recorded_at",
                (report_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def set_report_lifecycle(self, report_id: str, lifecycle: str) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id, lifecycle FROM reports WHERE report_id = ?",
                (report_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Report does not exist")
            current = str(row["lifecycle"])
            if lifecycle not in _REPORT_TRANSITIONS.get(current, set()):
                raise ValueError(
                    f"Report transition {current} -> {lifecycle} is not permitted"
                )
            now = _now()
            connection.execute(
                "UPDATE reports SET lifecycle = ?, updated_at = ? WHERE report_id = ?",
                (lifecycle, now, report_id),
            )
            connection.execute(
                """
                INSERT INTO report_lifecycle_events
                    (event_id, report_id, from_lifecycle, to_lifecycle, changed_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (_id(), report_id, current, lifecycle, now),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "REPORT_LIFECYCLE_CHANGED",
                {
                    "report_id": report_id,
                    "from_lifecycle": current,
                    "to_lifecycle": lifecycle,
                },
            )
        return self.get_report(report_id)  # type: ignore[return-value]

    def list_report_lifecycle(self, report_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM report_lifecycle_events WHERE report_id = ? "
                "ORDER BY changed_at, event_id",
                (report_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_report_outcome(
        self,
        report_id: str,
        *,
        status: str,
        triager_message: str,
        analysis: str,
    ) -> dict[str, Any]:
        outcome_id = _id()
        with self._connect(immediate=True) as connection:
            report = connection.execute(
                "SELECT engagement_id FROM reports WHERE report_id = ?", (report_id,)
            ).fetchone()
            if report is None:
                raise KeyError("Report does not exist")
            connection.execute(
                """
                INSERT INTO report_outcomes
                    (outcome_id, report_id, status, triager_message, analysis,
                     recorded_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (outcome_id, report_id, status, triager_message, analysis, _now()),
            )
            self._insert_event(
                connection,
                report["engagement_id"],
                "REPORT_OUTCOME_RECORDED",
                {"report_id": report_id, "status": status},
            )
        return self.get_report_outcome(outcome_id)  # type: ignore[return-value]

    def get_report_outcome(self, outcome_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM report_outcomes WHERE outcome_id = ?", (outcome_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    # Leads, Knowledge, Tasks, Recon ------------------------------------------
    def create_lead(
        self,
        engagement_id: str,
        *,
        title: str,
        fact: str,
        category: str,
        confidence: str,
        evidence_ids: list[str],
        future_use: str,
    ) -> dict[str, Any]:
        lead_id = _id()
        with self._connect(immediate=True) as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Lead Engagement does not exist")
            connection.execute(
                """
                INSERT INTO leads
                    (lead_id, engagement_id, title, fact, category, confidence,
                     evidence_ids_json, future_use, created_at,
                     lead_lifecycle, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'OBSERVATION', ?)
                """,
                (
                    lead_id,
                    engagement_id,
                    title,
                    fact,
                    category,
                    confidence,
                    _dump(evidence_ids),
                    future_use,
                    _now(),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "LEAD_CREATED",
                {"lead_id": lead_id, "category": category, "confidence": confidence},
            )
        return self.get_lead(lead_id)  # type: ignore[return-value]

    def get_lead(self, lead_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM leads WHERE lead_id = ?", (lead_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_leads(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM leads WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_knowledge_item(
        self,
        engagement_id: str | None,
        *,
        layer: str,
        title: str,
        body: str,
        provenance: str,
        applicability: str,
        confidence: str,
    ) -> dict[str, Any]:
        knowledge_id = _id()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO knowledge_items
                    (knowledge_id, engagement_id, layer, title, body,
                     provenance, applicability, confidence, version, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    knowledge_id,
                    engagement_id,
                    layer,
                    title,
                    body,
                    provenance,
                    applicability,
                    confidence,
                    _now(),
                ),
            )
            connection.execute(
                """
                INSERT INTO knowledge_versions
                    (knowledge_id, version, title, body, provenance,
                     applicability, confidence, change_reason, recorded_at)
                VALUES (?, 1, ?, ?, ?, ?, ?, 'initial creation', ?)
                """,
                (
                    knowledge_id,
                    title,
                    body,
                    provenance,
                    applicability,
                    confidence,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "KNOWLEDGE_ITEM_CREATED",
                {
                    "knowledge_id": knowledge_id,
                    "layer": layer,
                    "confidence": confidence,
                },
            )
        return self.get_knowledge_item(knowledge_id)  # type: ignore[return-value]

    def get_knowledge_item(self, knowledge_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM knowledge_items WHERE knowledge_id = ?",
                (knowledge_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_knowledge_items(
        self, engagement_id: str | None = None
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            if engagement_id is None:
                rows = connection.execute(
                    "SELECT * FROM knowledge_items ORDER BY created_at"
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM knowledge_items WHERE engagement_id = ? "
                    "ORDER BY created_at",
                    (engagement_id,),
                ).fetchall()
        return [dict(row) for row in rows]

    def list_global_knowledge(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_items WHERE engagement_id IS NULL "
                "ORDER BY created_at"
            ).fetchall()
        return [dict(row) for row in rows]

    def create_agent_task(
        self,
        engagement_id: str,
        *,
        role: str,
        task_type: str,
        task_input: dict[str, Any],
    ) -> dict[str, Any]:
        task_id = _id()
        now = _now()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Task Engagement does not exist")
            connection.execute(
                """
                INSERT INTO agent_tasks
                    (task_id, engagement_id, role, task_type, state,
                     input_json, output_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'QUEUED', ?, '{}', ?, ?)
                """,
                (
                    task_id,
                    engagement_id,
                    role,
                    task_type,
                    _dump(task_input),
                    now,
                    now,
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "AGENT_TASK_QUEUED",
                {"task_id": task_id, "role": role, "task_type": task_type},
            )
        return self.get_agent_task(task_id)  # type: ignore[return-value]

    def list_agent_tasks(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM agent_tasks WHERE engagement_id = ? "
                "ORDER BY created_at, task_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_agent_task(self, task_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM agent_tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def update_agent_task(
        self,
        task_id: str,
        *,
        state: str,
        output: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id FROM agent_tasks WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Agent task does not exist")
            connection.execute(
                "UPDATE agent_tasks SET state = ?, output_json = ?, updated_at = ? "
                "WHERE task_id = ?",
                (state, _dump(output or {}), _now(), task_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "AGENT_TASK_STATE_CHANGED",
                {"task_id": task_id, "state": state},
            )
        return self.get_agent_task(task_id)  # type: ignore[return-value]

    def create_recon_run(
        self,
        engagement_id: str,
        *,
        depth: str,
        coverage: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        recon_run_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Recon Engagement does not exist")
            connection.execute(
                """
                INSERT INTO recon_runs
                    (recon_run_id, engagement_id, depth, state, coverage_json,
                     created_at, completed_at)
                VALUES (?, ?, ?, 'RUNNING', ?, ?, NULL)
                """,
                (
                    recon_run_id,
                    engagement_id,
                    depth,
                    _dump(coverage or {}),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "RECON_RUN_STARTED",
                {"recon_run_id": recon_run_id, "depth": depth},
            )
        return self.get_recon_run(recon_run_id)  # type: ignore[return-value]

    def get_recon_run(self, recon_run_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM recon_runs WHERE recon_run_id = ?",
                (recon_run_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def complete_recon_run(
        self, recon_run_id: str, *, coverage: dict[str, Any]
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id FROM recon_runs WHERE recon_run_id = ?",
                (recon_run_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Recon run does not exist")
            connection.execute(
                """
                UPDATE recon_runs SET state = 'READY', coverage_json = ?,
                    completed_at = ? WHERE recon_run_id = ?
                """,
                (_dump(coverage), _now(), recon_run_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "RECON_RUN_READY",
                {"recon_run_id": recon_run_id, "coverage": coverage},
            )
        return self.get_recon_run(recon_run_id)  # type: ignore[return-value]

    # Account/session contexts ------------------------------------------------
    def create_account_session(
        self,
        engagement_id: str,
        *,
        label: str,
        role: str,
        tenant: str,
        auth_state: str = "AUTHENTICATED",
        permissions: list[str] | None = None,
    ) -> dict[str, Any]:
        if self.get_engagement(engagement_id) is None:
            raise ValueError("Session Engagement does not exist")
        session_id = _id()
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO account_sessions
                    (session_id, engagement_id, label, role, tenant,
                     auth_state, permissions_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    engagement_id,
                    label,
                    role,
                    tenant,
                    auth_state,
                    _dump(permissions or []),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "ACCOUNT_SESSION_REGISTERED",
                {
                    "session_id": session_id,
                    "label": label,
                    "role": role,
                    "tenant": tenant,
                    "auth_state": auth_state,
                },
            )
        return self.get_account_session(session_id)  # type: ignore[return-value]

    def get_account_session(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM account_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_account_sessions(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM account_sessions WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # Relationship graph, search, and Evidence access audit ------------------
    def add_relationship(
        self,
        engagement_id: str,
        *,
        source_type: str,
        source_id: str,
        target_type: str,
        target_id: str,
        relationship_type: str,
        provenance: str,
        confidence: str = "HIGH",
    ) -> dict[str, Any]:
        relationship_id = _id()
        with self._connect(immediate=True) as connection:
            engagement = connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
            if engagement is None:
                raise ValueError("Relationship Engagement does not exist")
            existing = connection.execute(
                """
                SELECT * FROM entity_relationships
                WHERE engagement_id = ? AND source_type = ? AND source_id = ?
                  AND target_type = ? AND target_id = ? AND relationship_type = ?
                """,
                (
                    engagement_id,
                    source_type,
                    source_id,
                    target_type,
                    target_id,
                    relationship_type,
                ),
            ).fetchone()
            if existing is not None:
                return dict(existing)
            connection.execute(
                """
                INSERT INTO entity_relationships
                    (relationship_id, engagement_id, source_type, source_id,
                     target_type, target_id, relationship_type, provenance,
                     confidence, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    relationship_id,
                    engagement_id,
                    source_type,
                    source_id,
                    target_type,
                    target_id,
                    relationship_type,
                    provenance,
                    confidence,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "RELATIONSHIP_RECORDED",
                {
                    "relationship_id": relationship_id,
                    "source": f"{source_type}:{source_id}",
                    "target": f"{target_type}:{target_id}",
                    "relationship_type": relationship_type,
                },
            )
        return self.get_relationship(relationship_id)  # type: ignore[return-value]

    def get_relationship(self, relationship_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM entity_relationships WHERE relationship_id = ?",
                (relationship_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_relationships(
        self,
        engagement_id: str,
        *,
        entity_id: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            if entity_id is None:
                rows = connection.execute(
                    "SELECT * FROM entity_relationships WHERE engagement_id = ? "
                    "ORDER BY created_at",
                    (engagement_id,),
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT * FROM entity_relationships
                    WHERE engagement_id = ? AND (source_id = ? OR target_id = ?)
                    ORDER BY created_at
                    """,
                    (engagement_id, entity_id, entity_id),
                ).fetchall()
        return [dict(row) for row in rows]

    def search_research(self, engagement_id: str, query: str) -> list[dict[str, Any]]:
        if not query.strip():
            raise ValueError("Search query is required")
        pattern = f"%{query.strip()}%"
        results: list[dict[str, Any]] = []

        def add_rows(
            table: str,
            id_column: str,
            title_column: str,
            body_column: str,
            kind: str,
        ) -> None:
            with self._connect() as connection:
                rows = connection.execute(
                    f"SELECT {id_column}, {title_column}, {body_column} FROM {table} "
                    f"WHERE engagement_id = ? "
                    f"AND ({title_column} LIKE ? OR {body_column} LIKE ?) "
                    "ORDER BY created_at",
                    (engagement_id, pattern, pattern),
                ).fetchall()
            for row in rows:
                results.append(
                    {
                        "kind": kind,
                        "id": row[id_column],
                        "title": row[title_column],
                        "excerpt": row[body_column],
                    }
                )

        add_rows("features", "feature_id", "name", "description", "feature")
        add_rows("hypotheses", "hypothesis_id", "title", "claim", "hypothesis")
        add_rows("findings", "finding_id", "title", "impact", "finding")
        add_rows("leads", "lead_id", "title", "fact", "lead")
        add_rows("knowledge_items", "knowledge_id", "title", "body", "knowledge")
        return results

    def record_evidence_access(
        self,
        evidence_id: str,
        *,
        accessor: str,
        purpose: str,
        outcome: str,
    ) -> None:
        with self._connect() as connection:
            evidence = connection.execute(
                "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if evidence is None:
                raise KeyError("Evidence does not exist")
            connection.execute(
                """
                INSERT INTO evidence_access_events
                    (access_id, evidence_id, engagement_id, accessor, purpose,
                     outcome, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _id(),
                    evidence_id,
                    evidence["engagement_id"],
                    accessor,
                    purpose,
                    outcome,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                evidence["engagement_id"],
                "EVIDENCE_ACCESSED",
                {
                    "evidence_id": evidence_id,
                    "accessor": accessor,
                    "purpose": purpose,
                    "outcome": outcome,
                },
            )

    def list_evidence_access(self, evidence_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM evidence_access_events WHERE evidence_id = ? "
                "ORDER BY occurred_at",
                (evidence_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # Checkpoints -------------------------------------------------------------
    def create_checkpoint(
        self, engagement_id: str, *, state: dict[str, Any]
    ) -> dict[str, Any]:
        checkpoint_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Checkpoint Engagement does not exist")
            connection.execute(
                """
                INSERT INTO checkpoints
                    (checkpoint_id, engagement_id, state_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (checkpoint_id, engagement_id, _dump(state), _now()),
            )
            self._insert_event(
                connection,
                engagement_id,
                "CHECKPOINT_CREATED",
                {"checkpoint_id": checkpoint_id},
            )
        return self.get_checkpoint(checkpoint_id)  # type: ignore[return-value]

    def get_checkpoint(self, checkpoint_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM checkpoints WHERE checkpoint_id = ?",
                (checkpoint_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_checkpoints(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM checkpoints WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # Task dependencies -------------------------------------------------------
    def add_task_dependency(self, task_id: str, depends_on_task_id: str) -> None:
        with self._connect() as connection:
            task = connection.execute(
                "SELECT engagement_id FROM agent_tasks WHERE task_id = ?", (task_id,)
            ).fetchone()
            dependency = connection.execute(
                "SELECT engagement_id FROM agent_tasks WHERE task_id = ?",
                (depends_on_task_id,),
            ).fetchone()
            if task is None or dependency is None:
                raise KeyError("Both tasks must exist")
            if task["engagement_id"] != dependency["engagement_id"]:
                raise ValueError("Task dependencies must stay within one Engagement")
            connection.execute(
                "INSERT OR IGNORE INTO task_dependencies (task_id, depends_on_task_id) "
                "VALUES (?, ?)",
                (task_id, depends_on_task_id),
            )
            self._insert_event(
                connection,
                task["engagement_id"],
                "AGENT_TASK_DEPENDENCY_ADDED",
                {"task_id": task_id, "depends_on": depends_on_task_id},
            )

    def list_task_dependencies(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT dependency.* FROM task_dependencies AS dependency
                JOIN agent_tasks AS task ON task.task_id = dependency.task_id
                WHERE task.engagement_id = ?
                ORDER BY dependency.task_id, dependency.depends_on_task_id
                """,
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def ready_tasks(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT task.* FROM agent_tasks AS task
                WHERE task.engagement_id = ?
                  AND task.state IN ('QUEUED', 'READY')
                  AND NOT EXISTS (
                      SELECT 1 FROM task_dependencies AS dependency
                      JOIN agent_tasks AS prerequisite
                        ON prerequisite.task_id = dependency.depends_on_task_id
                      WHERE dependency.task_id = task.task_id
                        AND prerequisite.state != 'COMPLETED'
                  )
                ORDER BY task.created_at, task.task_id
                """,
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def complete_task(self, task_id: str, *, output: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.update_agent_task(task_id, state="COMPLETED", output=output)

    def block_task(self, task_id: str, *, reason: str) -> dict[str, Any]:
        if not reason.strip():
            raise ValueError("A block reason is required")
        return self.update_agent_task(
            task_id, state="BLOCKED", output={"reason": reason.strip()}
        )

    # Knowledge versioning and contradictions ---------------------------------
    def update_knowledge_item(
        self,
        knowledge_id: str,
        *,
        title: str | None = None,
        body: str | None = None,
        confidence: str | None = None,
        change_reason: str,
    ) -> dict[str, Any]:
        if not change_reason.strip():
            raise ValueError("A knowledge change reason is required")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM knowledge_items WHERE knowledge_id = ?",
                (knowledge_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Knowledge item does not exist")
            new_title = title if title is not None else row["title"]
            new_body = body if body is not None else row["body"]
            new_confidence = confidence if confidence is not None else row["confidence"]
            version = int(row["version"]) + 1
            now = _now()
            connection.execute(
                """
                UPDATE knowledge_items
                SET title = ?, body = ?, confidence = ?, version = ?
                WHERE knowledge_id = ?
                """,
                (new_title, new_body, new_confidence, version, knowledge_id),
            )
            connection.execute(
                """
                INSERT INTO knowledge_versions
                    (knowledge_id, version, title, body, provenance,
                     applicability, confidence, change_reason, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    knowledge_id,
                    version,
                    new_title,
                    new_body,
                    row["provenance"],
                    row["applicability"],
                    new_confidence,
                    change_reason.strip(),
                    now,
                ),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "KNOWLEDGE_ITEM_UPDATED",
                {"knowledge_id": knowledge_id, "version": version, "reason": change_reason.strip()},
            )
        return self.get_knowledge_item(knowledge_id)  # type: ignore[return-value]

    def list_knowledge_versions(self, knowledge_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_versions WHERE knowledge_id = ? ORDER BY version",
                (knowledge_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def rollback_knowledge(
        self, knowledge_id: str, *, version: int, change_reason: str
    ) -> dict[str, Any]:
        versions = self.list_knowledge_versions(knowledge_id)
        target = next((item for item in versions if int(item["version"]) == version), None)
        if target is None:
            raise KeyError("Knowledge version does not exist")
        return self.update_knowledge_item(
            knowledge_id,
            title=target["title"],
            body=target["body"],
            confidence=target["confidence"],
            change_reason=f"Rollback to version {version}: {change_reason}",
        )

    def record_contradiction(
        self,
        engagement_id: str,
        *,
        knowledge_id_a: str,
        knowledge_id_b: str,
        description: str,
    ) -> dict[str, Any]:
        contradiction_id = _id()
        with self._connect() as connection:
            for knowledge_id in (knowledge_id_a, knowledge_id_b):
                item = connection.execute(
                    "SELECT engagement_id FROM knowledge_items WHERE knowledge_id = ?",
                    (knowledge_id,),
                ).fetchone()
                if item is None or item["engagement_id"] != engagement_id:
                    raise ValueError("Contradiction knowledge must belong to the Engagement")
            connection.execute(
                """
                INSERT INTO knowledge_contradictions
                    (contradiction_id, engagement_id, knowledge_id_a,
                     knowledge_id_b, description, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'UNRESOLVED', ?)
                """,
                (
                    contradiction_id,
                    engagement_id,
                    knowledge_id_a,
                    knowledge_id_b,
                    description,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "KNOWLEDGE_CONTRADICTION_RECORDED",
                {"contradiction_id": contradiction_id},
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM knowledge_contradictions WHERE contradiction_id = ?",
                (contradiction_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_contradictions(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_contradictions WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # Verification chains -----------------------------------------------------
    def create_verification_chain(
        self,
        finding_id: str,
        *,
        steps: list[dict[str, Any]],
        outcome: str,
        rationale: str,
    ) -> dict[str, Any]:
        chain_id = _id()
        with self._connect(immediate=True) as connection:
            finding = connection.execute(
                "SELECT engagement_id FROM findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if finding is None:
                raise KeyError("Finding does not exist")
            if not steps:
                raise ValueError("A verification chain requires at least one step")
            for step in steps:
                if not isinstance(step, dict):
                    raise ValueError("Verification chain steps must be objects")
                step_evidence = step.get("evidence_ids", [])
                if not isinstance(step_evidence, list):
                    raise ValueError(
                        "Verification chain step evidence_ids must be a list"
                    )
                for evidence_id in step_evidence:
                    evidence = connection.execute(
                        "SELECT engagement_id FROM evidence WHERE evidence_id = ?",
                        (str(evidence_id),),
                    ).fetchone()
                    if (
                        evidence is not None
                        and evidence["engagement_id"] != finding["engagement_id"]
                    ):
                        raise ValueError(
                            "Verification chain Evidence must belong to the "
                            "finding Engagement"
                        )
            connection.execute(
                """
                INSERT INTO verification_chains
                    (chain_id, engagement_id, finding_id, steps_json,
                     outcome, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    chain_id,
                    finding["engagement_id"],
                    finding_id,
                    _dump(steps),
                    outcome,
                    rationale,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                finding["engagement_id"],
                "VERIFICATION_CHAIN_RECORDED",
                {
                    "chain_id": chain_id,
                    "finding_id": finding_id,
                    "outcome": outcome,
                    "step_count": len(steps),
                },
            )
        return self.get_verification_chain(chain_id)  # type: ignore[return-value]

    def get_verification_chain(self, chain_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM verification_chains WHERE chain_id = ?",
                (chain_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_verification_chains(self, finding_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM verification_chains WHERE finding_id = ? "
                "ORDER BY created_at",
                (finding_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_methodology_research_finding(
        self,
        engagement_id: str,
        *,
        investigation_id: str | None,
        hypothesis_id: str | None,
        feature_id: str | None,
        vulnerability_class: str,
        methodology: str,
        relevance: str,
        preconditions: list[str],
        potential_test_path: str,
        expected_observations: list[str],
        edge_cases: list[str],
        bypass_possibilities: list[str],
        sources: list[dict[str, Any]],
        source_quality: str,
        uncertainty: str,
        limitations: str,
        provider: str,
        external_access: bool,
    ) -> dict[str, Any]:
        finding_id = _id()
        with self._connect(immediate=True) as connection:
            if connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone() is None:
                raise ValueError("Methodology research Engagement does not exist")
            if investigation_id is not None:
                row = connection.execute(
                    "SELECT engagement_id FROM feature_investigations "
                    "WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchone()
                if row is None or row["engagement_id"] != engagement_id:
                    raise ValueError(
                        "Methodology research investigation must belong to the Engagement"
                    )
            if hypothesis_id is not None:
                row = connection.execute(
                    "SELECT engagement_id FROM hypotheses WHERE hypothesis_id = ?",
                    (hypothesis_id,),
                ).fetchone()
                if row is None or row["engagement_id"] != engagement_id:
                    raise ValueError(
                        "Methodology research hypothesis must belong to the Engagement"
                    )
            connection.execute(
                """
                INSERT INTO methodology_research_findings
                    (finding_id, engagement_id, investigation_id, hypothesis_id,
                     feature_id, vulnerability_class, methodology, relevance,
                     preconditions_json, potential_test_path,
                     expected_observations_json, edge_cases_json,
                     bypass_possibilities_json, sources_json, source_quality,
                     uncertainty, limitations, provider, external_access,
                     created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    engagement_id,
                    investigation_id,
                    hypothesis_id,
                    feature_id,
                    vulnerability_class,
                    methodology,
                    relevance,
                    _dump(preconditions),
                    potential_test_path,
                    _dump(expected_observations),
                    _dump(edge_cases),
                    _dump(bypass_possibilities),
                    _dump(sources),
                    source_quality,
                    uncertainty,
                    limitations,
                    provider,
                    1 if external_access else 0,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "METHODOLOGY_RESEARCH_FINDING_RECORDED",
                {
                    "finding_id": finding_id,
                    "investigation_id": investigation_id,
                    "hypothesis_id": hypothesis_id,
                    "vulnerability_class": vulnerability_class,
                    "external_access": bool(external_access),
                },
            )
        return self.get_methodology_research_finding(finding_id)  # type: ignore[return-value]

    def get_methodology_research_finding(
        self, finding_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM methodology_research_findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_methodology_research_findings(
        self,
        engagement_id: str,
        *,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = (
            "SELECT * FROM methodology_research_findings WHERE engagement_id = ?"
        )
        params: list[Any] = [engagement_id]
        if investigation_id is not None:
            query += " AND investigation_id = ?"
            params.append(investigation_id)
        if hypothesis_id is not None:
            query += " AND hypothesis_id = ?"
            params.append(hypothesis_id)
        query += " ORDER BY created_at, finding_id"
        with self._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def create_test_plan_refinement(
        self,
        *,
        engagement_id: str,
        test_plan_id: str,
        hypothesis_id: str,
        research_finding_ids: list[str],
        suggested_variations: list[str],
        evidence_requirements: list[str],
        rationale: str,
    ) -> dict[str, Any]:
        refinement_id = _id()
        with self._connect(immediate=True) as connection:
            plan = connection.execute(
                "SELECT engagement_id, hypothesis_id FROM test_plans "
                "WHERE test_plan_id = ?",
                (test_plan_id,),
            ).fetchone()
            if (
                plan is None
                or plan["engagement_id"] != engagement_id
                or plan["hypothesis_id"] != hypothesis_id
            ):
                raise ValueError(
                    "Test plan refinement must match the Engagement and hypothesis"
                )
            for finding_id in research_finding_ids:
                row = connection.execute(
                    "SELECT engagement_id FROM methodology_research_findings "
                    "WHERE finding_id = ?",
                    (finding_id,),
                ).fetchone()
                if row is None or row["engagement_id"] != engagement_id:
                    raise ValueError(
                        "Research finding must belong to the Engagement"
                    )
            connection.execute(
                """
                INSERT INTO test_plan_refinements
                    (refinement_id, engagement_id, test_plan_id, hypothesis_id,
                     research_finding_ids_json, suggested_variations_json,
                     evidence_requirements_json, rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    refinement_id,
                    engagement_id,
                    test_plan_id,
                    hypothesis_id,
                    _dump(research_finding_ids),
                    _dump(suggested_variations),
                    _dump(evidence_requirements),
                    rationale,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "TEST_PLAN_REFINEMENT_RECORDED",
                {
                    "refinement_id": refinement_id,
                    "test_plan_id": test_plan_id,
                    "hypothesis_id": hypothesis_id,
                    "research_finding_ids": research_finding_ids,
                },
            )
        return self.get_test_plan_refinement(refinement_id)  # type: ignore[return-value]

    def get_test_plan_refinement(
        self, refinement_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM test_plan_refinements WHERE refinement_id = ?",
                (refinement_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_test_plan_refinements(
        self, test_plan_id: str
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM test_plan_refinements WHERE test_plan_id = ? "
                "ORDER BY created_at, refinement_id",
                (test_plan_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_blind_spot_finding(
        self,
        engagement_id: str,
        *,
        feature_id: str | None,
        opportunity: str,
        supporting_facts: list[str],
        assumptions: list[str],
        overlooked_reason: str,
        proposed_test_direction: str,
        expected_observations: list[str],
        sources: list[dict[str, Any]],
        source_quality: str,
        uncertainty: str,
        limitations: str,
        provider: str,
        external_access: bool,
    ) -> dict[str, Any]:
        finding_id = _id()
        with self._connect(immediate=True) as connection:
            if connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone() is None:
                raise ValueError("Blind-spot Engagement does not exist")
            if feature_id is not None:
                feature = connection.execute(
                    "SELECT engagement_id FROM features WHERE feature_id = ?",
                    (feature_id,),
                ).fetchone()
                if feature is None or feature["engagement_id"] != engagement_id:
                    raise ValueError(
                        "Blind-spot feature must belong to the Engagement"
                    )
            connection.execute(
                """
                INSERT INTO blind_spot_findings
                    (finding_id, engagement_id, feature_id, opportunity,
                     supporting_facts_json, assumptions_json, overlooked_reason,
                     proposed_test_direction, expected_observations_json,
                     sources_json, source_quality, uncertainty, limitations,
                     provider, external_access, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    engagement_id,
                    feature_id,
                    opportunity,
                    _dump(supporting_facts),
                    _dump(assumptions),
                    overlooked_reason,
                    proposed_test_direction,
                    _dump(expected_observations),
                    _dump(sources),
                    source_quality,
                    uncertainty,
                    limitations,
                    provider,
                    1 if external_access else 0,
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "BLIND_SPOT_FINDING_RECORDED",
                {
                    "finding_id": finding_id,
                    "feature_id": feature_id,
                    "external_access": bool(external_access),
                },
            )
        return self.get_blind_spot_finding(finding_id)  # type: ignore[return-value]

    def get_blind_spot_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM blind_spot_findings WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_blind_spot_findings(
        self, engagement_id: str
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM blind_spot_findings WHERE engagement_id = ? "
                "ORDER BY created_at, finding_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_synthesis_report(
        self,
        engagement_id: str,
        *,
        report: dict[str, Any],
    ) -> dict[str, Any]:
        report_id = _id()
        with self._connect(immediate=True) as connection:
            if connection.execute(
                "SELECT 1 FROM engagements WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone() is None:
                raise ValueError("Synthesis Engagement does not exist")
            connection.execute(
                """
                INSERT INTO synthesis_reports
                    (report_id, engagement_id, report_json, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (report_id, engagement_id, _dump(report), _now()),
            )
            self._insert_event(
                connection,
                engagement_id,
                "SYNTHESIS_REPORT_RECORDED",
                {"report_id": report_id},
            )
        return self.get_synthesis_report(report_id)  # type: ignore[return-value]

    def get_synthesis_report(self, report_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM synthesis_reports WHERE report_id = ?",
                (report_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_synthesis_reports(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM synthesis_reports WHERE engagement_id = ? "
                "ORDER BY created_at, report_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # Structured system events -------------------------------------------------
    def publish_event(
        self,
        engagement_id: str,
        *,
        event_type: str,
        aggregate_type: str,
        aggregate_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        event_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Event Engagement does not exist")
            connection.execute(
                """
                INSERT INTO system_events
                    (event_id, engagement_id, event_type, aggregate_type,
                     aggregate_id, payload_json, occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    engagement_id,
                    event_type,
                    aggregate_type,
                    aggregate_id,
                    _dump(payload),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "SYSTEM_EVENT_PUBLISHED",
                {
                    "system_event_id": event_id,
                    "event_type": event_type,
                    "aggregate": f"{aggregate_type}:{aggregate_id}",
                },
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM system_events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_system_events(
        self,
        engagement_id: str | None = None,
        *,
        event_type: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM system_events"
        clauses: list[str] = []
        params: list[str] = []
        if engagement_id is not None:
            clauses.append("engagement_id = ?")
            params.append(engagement_id)
        if event_type is not None:
            clauses.append("event_type = ?")
            params.append(event_type)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY occurred_at, event_id"
        with self._connect() as connection:
            rows = connection.execute(query, tuple(params)).fetchall()
        return [dict(row) for row in rows]

    def add_report_reference(
        self,
        *,
        title: str,
        vulnerability_class: str,
        summary: str,
        lessons: str,
        source: str,
        quality_score: float,
    ) -> dict[str, Any]:
        if not title.strip() or not vulnerability_class.strip():
            raise ValueError("Reference title and vulnerability class are required")
        if not 0.0 <= quality_score <= 1.0:
            raise ValueError("Reference quality score must be between 0 and 1")
        reference_id = _id()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO report_library
                    (reference_id, title, vulnerability_class, summary, lessons,
                     source, quality_score, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    reference_id,
                    title,
                    vulnerability_class,
                    summary,
                    lessons,
                    source,
                    quality_score,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM report_library WHERE reference_id = ?", (reference_id,)
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_report_references(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM report_library ORDER BY created_at, reference_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def record_model_invocation(
        self,
        engagement_id: str,
        *,
        provider: str,
        model_id: str,
        task_type: str,
        input_tokens: int,
        output_tokens: int,
        cost_usd: float,
        latency_ms: float,
        outcome: str,
        fallback_used: bool,
    ) -> dict[str, Any]:
        invocation_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Model invocation Engagement does not exist")
            connection.execute(
                """
                INSERT INTO model_invocations
                    (invocation_id, engagement_id, provider, model_id, task_type,
                     input_tokens, output_tokens, cost_usd, latency_ms, outcome,
                     fallback_used, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    invocation_id,
                    engagement_id,
                    provider,
                    model_id,
                    task_type,
                    input_tokens,
                    output_tokens,
                    cost_usd,
                    latency_ms,
                    outcome,
                    1 if fallback_used else 0,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM model_invocations WHERE invocation_id = ?",
                (invocation_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_model_invocations(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM model_invocations WHERE engagement_id = ? "
                "ORDER BY created_at, invocation_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def events_after(
        self,
        engagement_id: str,
        last_rowid: int,
        *,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if limit <= 0:
            raise ValueError("Event batch limit must be positive")
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT rowid AS event_rowid, * FROM system_events "
                "WHERE engagement_id = ? AND rowid > ? ORDER BY rowid LIMIT ?",
                (engagement_id, last_rowid, limit),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_consumer_offset(self, consumer_name: str, engagement_id: str) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT last_rowid FROM event_consumer_offsets "
                "WHERE consumer_name = ? AND engagement_id = ?",
                (consumer_name, engagement_id),
            ).fetchone()
        return int(row["last_rowid"]) if row is not None else 0

    def acquire_event_consumer_lease(
        self,
        consumer_name: str,
        engagement_id: str,
        *,
        owner_id: str,
        ttl_seconds: float,
    ) -> bool:
        if ttl_seconds <= 0:
            raise ValueError("Lease TTL must be positive")
        now = datetime.now(timezone.utc)
        lease_until = (now + timedelta(seconds=ttl_seconds)).isoformat()
        with self._connect(immediate=True) as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Lease Engagement does not exist")
            row = connection.execute(
                "SELECT owner_id, lease_until FROM event_consumer_leases "
                "WHERE consumer_name = ? AND engagement_id = ?",
                (consumer_name, engagement_id),
            ).fetchone()
            if row is not None and row["owner_id"] != owner_id:
                current_until = datetime.fromisoformat(str(row["lease_until"]))
                if current_until > now:
                    return False
            connection.execute(
                """
                INSERT INTO event_consumer_leases
                    (consumer_name, engagement_id, owner_id, lease_until)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(consumer_name, engagement_id) DO UPDATE SET
                    owner_id = excluded.owner_id,
                    lease_until = excluded.lease_until
                """,
                (consumer_name, engagement_id, owner_id, lease_until),
            )
        return True

    def release_event_consumer_lease(
        self, consumer_name: str, engagement_id: str, *, owner_id: str
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM event_consumer_leases "
                "WHERE consumer_name = ? AND engagement_id = ? AND owner_id = ?",
                (consumer_name, engagement_id, owner_id),
            )

    def get_recovery_epoch(self, engagement_id: str) -> str:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT epoch FROM recovery_epochs WHERE engagement_id = ?",
                (engagement_id,),
            ).fetchone()
        return str(row["epoch"]) if row is not None else ""

    def set_recovery_epoch(self, engagement_id: str, epoch: str) -> None:
        if not epoch.strip():
            raise ValueError("Recovery epoch is required")
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO recovery_epochs (engagement_id, epoch, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(engagement_id) DO UPDATE SET
                    epoch = excluded.epoch,
                    updated_at = excluded.updated_at
                """,
                (engagement_id, epoch, _now()),
            )

    def list_consumer_offsets(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT consumer_name, last_rowid FROM event_consumer_offsets "
                "WHERE engagement_id = ? ORDER BY consumer_name",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_hypothesis_quality(
        self,
        hypothesis_id: str,
        *,
        engagement_id: str,
        quality_score: float,
        priority_score: float,
        information_gain: float,
        expected_secure_behavior: str,
        preconditions: str,
        dedup_group: str,
    ) -> dict[str, Any]:
        for value in (quality_score, priority_score, information_gain):
            if not 0.0 <= value <= 1.0:
                raise ValueError("Hypothesis quality scores must be between 0 and 1")
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO hypothesis_quality
                    (hypothesis_id, engagement_id, quality_score, priority_score,
                     information_gain, expected_secure_behavior, preconditions,
                     dedup_group, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hypothesis_id) DO UPDATE SET
                    quality_score = excluded.quality_score,
                    priority_score = excluded.priority_score,
                    information_gain = excluded.information_gain,
                    expected_secure_behavior = excluded.expected_secure_behavior,
                    preconditions = excluded.preconditions,
                    dedup_group = excluded.dedup_group
                """,
                (
                    hypothesis_id,
                    engagement_id,
                    quality_score,
                    priority_score,
                    information_gain,
                    expected_secure_behavior,
                    preconditions,
                    dedup_group,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM hypothesis_quality WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_hypothesis_quality(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT quality.*, hypothesis.title, hypothesis.mode "
                "FROM hypothesis_quality AS quality "
                "JOIN hypotheses AS hypothesis "
                "ON hypothesis.hypothesis_id = quality.hypothesis_id "
                "WHERE quality.engagement_id = ? "
                "ORDER BY quality.priority_score DESC, quality.hypothesis_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def has_event_receipt(
        self, consumer_name: str, engagement_id: str, event_rowid: int
    ) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT 1 FROM event_processing_receipts "
                "WHERE consumer_name = ? AND engagement_id = ? AND event_rowid = ?",
                (consumer_name, engagement_id, event_rowid),
            ).fetchone()
        return row is not None

    def commit_event_progress(
        self,
        consumer_name: str,
        engagement_id: str,
        *,
        event_rowid: int,
        event_type: str,
        status: str,
    ) -> None:
        if not consumer_name.strip():
            raise ValueError("Consumer name is required")
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO event_processing_receipts
                    (receipt_id, consumer_name, engagement_id, event_rowid,
                     event_type, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _id(),
                    consumer_name,
                    engagement_id,
                    event_rowid,
                    event_type,
                    status,
                    _now(),
                ),
            )
            connection.execute(
                """
                INSERT INTO event_consumer_offsets
                    (consumer_name, engagement_id, last_rowid, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(consumer_name, engagement_id) DO UPDATE SET
                    last_rowid = MAX(last_rowid, excluded.last_rowid),
                    updated_at = excluded.updated_at
                """,
                (consumer_name, engagement_id, event_rowid, _now()),
            )

    def list_event_receipts(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM event_processing_receipts WHERE engagement_id = ? "
                "ORDER BY event_rowid, consumer_name",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_task_attempt(
        self,
        task_id: str,
        *,
        engagement_id: str,
        attempt_no: int,
        state: str,
        reason: str,
        output: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        attempt_id = _id()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO task_attempt_history
                    (attempt_id, task_id, engagement_id, attempt_no, state,
                     reason, output_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attempt_id,
                    task_id,
                    engagement_id,
                    attempt_no,
                    state,
                    reason,
                    _dump(output or {}),
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM task_attempt_history WHERE attempt_id = ?",
                (attempt_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_task_attempts(self, task_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM task_attempt_history WHERE task_id = ? "
                "ORDER BY attempt_no, created_at",
                (task_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def count_task_attempts(self, task_id: str) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(DISTINCT attempt_no) AS count FROM task_attempt_history WHERE task_id = ?",
                (task_id,),
            ).fetchone()
        return int(row["count"])

    def acquire_task_lease(
        self, task_id: str, *, owner_id: str, ttl_seconds: float
    ) -> bool:
        if ttl_seconds <= 0:
            raise ValueError("Lease TTL must be positive")
        now = datetime.now(timezone.utc)
        lease_until = (now + timedelta(seconds=ttl_seconds)).isoformat()
        with self._connect(immediate=True) as connection:
            if self.get_agent_task(task_id) is None:
                raise KeyError("Agent task does not exist")
            row = connection.execute(
                "SELECT owner_id, lease_until FROM task_leases WHERE task_id = ?",
                (task_id,),
            ).fetchone()
            if row is not None and row["owner_id"] != owner_id:
                current_until = datetime.fromisoformat(str(row["lease_until"]))
                if current_until > now:
                    return False
            connection.execute(
                """
                INSERT INTO task_leases (task_id, owner_id, lease_until)
                VALUES (?, ?, ?)
                ON CONFLICT(task_id) DO UPDATE SET
                    owner_id = excluded.owner_id,
                    lease_until = excluded.lease_until
                """,
                (task_id, owner_id, lease_until),
            )
        return True

    def release_task_lease(self, task_id: str, *, owner_id: str) -> None:
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM task_leases WHERE task_id = ? AND owner_id = ?",
                (task_id, owner_id),
            )

    def record_scheduler_rate_event(
        self,
        *,
        scheduler_key: str,
        engagement_id: str,
        origin: str,
    ) -> None:
        event_id = _id()
        with self._connect() as connection:
            connection.execute(
                "INSERT INTO scheduler_rate_events "
                "(event_id, scheduler_key, engagement_id, origin, occurred_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (event_id, scheduler_key, engagement_id, origin, _now()),
            )

    def count_scheduler_rate_events(
        self,
        *,
        scheduler_key: str,
        engagement_id: str,
        origin: str,
        since: str,
    ) -> int:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS count FROM scheduler_rate_events "
                "WHERE scheduler_key = ? AND engagement_id = ? AND origin = ? "
                "AND occurred_at >= ?",
                (scheduler_key, engagement_id, origin, since),
            ).fetchone()
        return int(row["count"])

    def list_scheduler_rate_events(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM scheduler_rate_events WHERE engagement_id = ? "
                "ORDER BY occurred_at, event_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def prune_scheduler_rate_events(self, *, older_than: str) -> int:
        with self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM scheduler_rate_events WHERE occurred_at < ?",
                (older_than,),
            )
        return int(cursor.rowcount)

    def set_consumer_offset(
        self, consumer_name: str, engagement_id: str, last_rowid: int
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO event_consumer_offsets
                    (consumer_name, engagement_id, last_rowid, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(consumer_name, engagement_id) DO UPDATE SET
                    last_rowid = excluded.last_rowid,
                    updated_at = excluded.updated_at
                """,
                (consumer_name, engagement_id, last_rowid, _now()),
            )

    # Mock browser traffic ----------------------------------------------------
    def create_browser_session(
        self, engagement_id: str, *, label: str
    ) -> dict[str, Any]:
        session_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Browser session Engagement does not exist")
            connection.execute(
                "INSERT INTO browser_sessions (session_id, engagement_id, label, created_at) "
                "VALUES (?, ?, ?, ?)",
                (session_id, engagement_id, label, _now()),
            )
            self._insert_event(
                connection,
                engagement_id,
                "BROWSER_SESSION_STARTED",
                {"session_id": session_id, "label": label},
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM browser_sessions WHERE session_id = ?", (session_id,)
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def add_browser_traffic_event(
        self,
        session_id: str,
        *,
        page_url: str,
        request_method: str,
        request_url: str,
        status: int,
        initiator: str,
        request: dict[str, Any],
        response: dict[str, Any],
    ) -> dict[str, Any]:
        event_id = _id()
        with self._connect() as connection:
            session = connection.execute(
                "SELECT engagement_id FROM browser_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if session is None:
                raise KeyError("Browser session does not exist")
            connection.execute(
                """
                INSERT INTO browser_traffic_events
                    (event_id, session_id, engagement_id, page_url,
                     request_method, request_url, status, initiator,
                     request_json, response_json, captured_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    session_id,
                    session["engagement_id"],
                    page_url,
                    request_method,
                    request_url,
                    status,
                    initiator,
                    _dump(request),
                    _dump(response),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                session["engagement_id"],
                "BROWSER_TRAFFIC_CAPTURED",
                {
                    "session_id": session_id,
                    "request_method": request_method,
                    "request_url": request_url,
                    "status": status,
                },
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM browser_traffic_events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_browser_traffic(self, session_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM browser_traffic_events WHERE session_id = ? "
                "ORDER BY captured_at, event_id",
                (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add_discovery_record(
        self,
        engagement_id: str,
        *,
        host: str,
        base_domain: str,
        state: str,
        resolution_ip: str | None,
        authorization_transfers: bool,
        indicator: str | None,
    ) -> dict[str, Any]:
        record_id = _id()
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO discovery_records
                    (record_id, engagement_id, host, base_domain, state,
                     resolution_ip, authorization_transfers, indicator, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(engagement_id, host) DO UPDATE SET
                    state = excluded.state,
                    resolution_ip = excluded.resolution_ip,
                    authorization_transfers = excluded.authorization_transfers,
                    indicator = excluded.indicator
                """,
                (
                    record_id,
                    engagement_id,
                    host,
                    base_domain,
                    state,
                    resolution_ip,
                    1 if authorization_transfers else 0,
                    indicator,
                    _now(),
                ),
            )
            row = connection.execute(
                "SELECT * FROM discovery_records WHERE engagement_id = ? AND host = ?",
                (engagement_id, host),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_discovery_records(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM discovery_records WHERE engagement_id = ? "
                "ORDER BY host",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_test_account(self, account_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM test_accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
        return dict(row) if row is not None else None

    def list_test_accounts(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM test_accounts WHERE engagement_id = ? "
                "ORDER BY created_at, account_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_test_account_permissions(self, account_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT permission FROM test_account_permissions WHERE account_id = ? "
                "ORDER BY permission",
                (account_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def set_evidence_lifecycle(
        self,
        evidence_id: str,
        *,
        engagement_id: str,
        state: str,
        rationale: str,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO evidence_lifecycle
                    (evidence_id, engagement_id, state, rationale, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(evidence_id) DO UPDATE SET
                    state = excluded.state,
                    rationale = excluded.rationale,
                    updated_at = excluded.updated_at
                """,
                (evidence_id, engagement_id, state, rationale, _now()),
            )
            self._insert_event(
                connection,
                engagement_id,
                "EVIDENCE_LIFECYCLE_CHANGED",
                {"evidence_id": evidence_id, "state": state},
            )
        return self.get_evidence_lifecycle(evidence_id)  # type: ignore[return-value]

    def get_evidence_lifecycle(self, evidence_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM evidence_lifecycle WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_evidence_lifecycle(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM evidence_lifecycle WHERE engagement_id = ? "
                "ORDER BY updated_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add_crawl_page(
        self,
        engagement_id: str,
        *,
        session_id: str,
        url: str,
        depth: int,
        account_context: str,
        state: str,
        forms: list[dict[str, Any]],
        discovered_from: str,
    ) -> dict[str, Any]:
        page_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Crawl page Engagement does not exist")
            connection.execute(
                """
                INSERT INTO crawl_pages
                    (page_id, engagement_id, session_id, url, depth,
                     account_context, state, forms_json, discovered_from, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    page_id,
                    engagement_id,
                    session_id,
                    url,
                    depth,
                    account_context,
                    state,
                    _dump(forms),
                    discovered_from,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM crawl_pages WHERE page_id = ?", (page_id,)
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_crawl_pages(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM crawl_pages WHERE engagement_id = ? "
                "ORDER BY created_at, page_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def record_egress_event(
        self,
        engagement_id: str,
        *,
        operation_id: str,
        method: str,
        destination_origin: str,
        outcome: str,
        reason: str,
    ) -> dict[str, Any]:
        event_id = _id()
        with self._connect() as connection:
            if self.get_engagement(engagement_id) is None:
                raise ValueError("Egress event Engagement does not exist")
            connection.execute(
                """
                INSERT INTO egress_events
                    (event_id, engagement_id, operation_id, method,
                     destination_origin, outcome, reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    engagement_id,
                    operation_id,
                    method,
                    destination_origin,
                    outcome,
                    reason,
                    _now(),
                ),
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM egress_events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_egress_events(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM egress_events WHERE engagement_id = ? "
                "ORDER BY created_at, event_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def upsert_endpoint_template(
        self,
        engagement_id: str,
        *,
        method: str,
        template: str,
        sample_url: str,
    ) -> dict[str, Any]:
        if not template.startswith("/"):
            raise ValueError("Endpoint template must be an absolute path template")
        now = _now()
        with self._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT * FROM endpoint_templates "
                "WHERE engagement_id = ? AND method = ? AND template = ?",
                (engagement_id, method, template),
            ).fetchone()
            if existing is None:
                template_id = _id()
                connection.execute(
                    """
                    INSERT INTO endpoint_templates
                        (template_id, engagement_id, method, template, sample_url,
                         occurrences, first_seen, last_seen)
                    VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                    """,
                    (template_id, engagement_id, method, template, sample_url, now, now),
                )
            else:
                template_id = str(existing["template_id"])
                connection.execute(
                    "UPDATE endpoint_templates SET occurrences = occurrences + 1, "
                    "last_seen = ? WHERE template_id = ?",
                    (now, template_id),
                )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM endpoint_templates WHERE template_id = ?",
                (template_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_endpoint_templates(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM endpoint_templates WHERE engagement_id = ? "
                "ORDER BY method, template",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def add_browser_stream_event(
        self,
        session_id: str,
        *,
        stream_kind: str,
        stream_url: str,
        direction: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        event_id = _id()
        with self._connect() as connection:
            session = connection.execute(
                "SELECT engagement_id FROM browser_sessions WHERE session_id = ?",
                (session_id,),
            ).fetchone()
            if session is None:
                raise KeyError("Browser session does not exist")
            connection.execute(
                """
                INSERT INTO browser_stream_events
                    (event_id, session_id, engagement_id, stream_kind,
                     stream_url, direction, payload_json, captured_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    session_id,
                    session["engagement_id"],
                    stream_kind,
                    stream_url,
                    direction,
                    _dump(payload),
                    _now(),
                ),
            )
            self._insert_event(
                connection,
                session["engagement_id"],
                "BROWSER_STREAM_EVENT_CAPTURED",
                {
                    "session_id": session_id,
                    "stream_kind": stream_kind,
                    "direction": direction,
                },
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM browser_stream_events WHERE event_id = ?", (event_id,)
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_browser_stream_events(self, session_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM browser_stream_events WHERE session_id = ? "
                "ORDER BY captured_at, event_id",
                (session_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_browser_sessions(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM browser_sessions WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    # Idempotency and cancellation -------------------------------------------
    def claim_idempotency_key(
        self,
        engagement_id: str,
        idempotency_key: str,
        operation_id: str,
    ) -> str | None:
        if not idempotency_key.strip():
            raise ValueError("Idempotency key is required")
        with self._connect(immediate=True) as connection:
            existing = connection.execute(
                "SELECT operation_id FROM idempotency_keys "
                "WHERE engagement_id = ? AND idempotency_key = ?",
                (engagement_id, idempotency_key),
            ).fetchone()
            if existing is not None:
                return str(existing["operation_id"])
            connection.execute(
                """
                INSERT INTO idempotency_keys
                    (idempotency_key, engagement_id, operation_id, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (idempotency_key, engagement_id, operation_id, _now()),
            )
        return None

    def cancel_operation(self, operation_id: str, *, reason: str) -> dict[str, Any]:
        if not reason.strip():
            raise ValueError("Cancellation reason is required")
        self.transition_execution(
            operation_id,
            expected_status=ExecutionStatus.PREPARED,
            new_status=ExecutionStatus.CANCELLED,
            details={"reason": reason.strip(), "replay_permitted": False},
        )
        return self.get_execution_operation(operation_id)  # type: ignore[return-value]

    # Recon readiness and knowledge generalization ----------------------------
    def list_recon_runs(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM recon_runs WHERE engagement_id = ? ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def propose_generalization(
        self,
        engagement_id: str,
        *,
        source_knowledge_id: str,
        rationale: str,
    ) -> dict[str, Any]:
        generalization_id = _id()
        with self._connect() as connection:
            source = connection.execute(
                "SELECT engagement_id FROM knowledge_items WHERE knowledge_id = ?",
                (source_knowledge_id,),
            ).fetchone()
            if source is None or source["engagement_id"] != engagement_id:
                raise ValueError("Generalization source must belong to the Engagement")
            connection.execute(
                """
                INSERT INTO knowledge_generalizations
                    (generalization_id, engagement_id, source_knowledge_id,
                     review_state, rationale, created_at, reviewed_at)
                VALUES (?, ?, ?, 'PENDING', ?, ?, NULL)
                """,
                (generalization_id, engagement_id, source_knowledge_id, rationale, _now()),
            )
            self._insert_event(
                connection,
                engagement_id,
                "KNOWLEDGE_GENERALIZATION_PROPOSED",
                {
                    "generalization_id": generalization_id,
                    "source_knowledge_id": source_knowledge_id,
                },
            )
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM knowledge_generalizations WHERE generalization_id = ?",
                (generalization_id,),
            ).fetchone()
        return dict(row)  # type: ignore[return-value]

    def list_generalizations(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM knowledge_generalizations WHERE engagement_id = ? "
                "ORDER BY created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def review_generalization(
        self,
        generalization_id: str,
        *,
        approved: bool,
        rationale: str,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM knowledge_generalizations WHERE generalization_id = ?",
                (generalization_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Generalization proposal does not exist")
            if row["review_state"] != "PENDING":
                raise ValueError("Only a pending generalization can be reviewed")
            state = "APPROVED" if approved else "REJECTED"
            connection.execute(
                "UPDATE knowledge_generalizations SET review_state = ?, rationale = ?, "
                "reviewed_at = ? WHERE generalization_id = ?",
                (state, rationale, _now(), generalization_id),
            )
            if approved:
                source = connection.execute(
                    "SELECT * FROM knowledge_items WHERE knowledge_id = ?",
                    (row["source_knowledge_id"],),
                ).fetchone()
                if source is None:
                    raise KeyError("Generalization source no longer exists")
                global_id = _id()
                connection.execute(
                    """
                    INSERT INTO knowledge_items
                        (knowledge_id, engagement_id, layer, title, body,
                         provenance, applicability, confidence, version, created_at)
                    VALUES (?, NULL, 'PATTERN', ?, ?, ?, ?, ?, 1, ?)
                    """,
                    (
                        global_id,
                        f"Pattern: {source['title']}",
                        source["body"],
                        f"generalization:{generalization_id};source:{source['knowledge_id']}",
                        "Approved reusable pattern; verify applicability before reuse.",
                        "MEDIUM",
                        _now(),
                    ),
                )
                connection.execute(
                    """
                    INSERT INTO knowledge_versions
                        (knowledge_id, version, title, body, provenance,
                         applicability, confidence, change_reason, recorded_at)
                    VALUES (?, 1, ?, ?, ?, ?, ?, 'approved generalization', ?)
                    """,
                    (
                        global_id,
                        f"Pattern: {source['title']}",
                        source["body"],
                        f"generalization:{generalization_id};source:{source['knowledge_id']}",
                        "Approved reusable pattern; verify applicability before reuse.",
                        "MEDIUM",
                        _now(),
                    ),
                )
            self._insert_event(
                connection,
                row["engagement_id"],
                "KNOWLEDGE_GENERALIZATION_REVIEWED",
                {"generalization_id": generalization_id, "state": state},
            )
        with self._connect() as connection:
            updated = connection.execute(
                "SELECT * FROM knowledge_generalizations WHERE generalization_id = ?",
                (generalization_id,),
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    # Campaign durability -------------------------------------------------------
    def list_campaigns(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM research_campaigns WHERE engagement_id = ? "
                "ORDER BY round_number, created_at",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_campaign(self, campaign_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM research_campaigns WHERE campaign_id = ?",
                (campaign_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def campaign_decisions(self, campaign_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM campaign_decisions WHERE campaign_id = ? "
                "ORDER BY created_at, decision_id",
                (campaign_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_campaign_loop(
        self,
        engagement_id: str,
        *,
        state: str,
        budget: dict[str, Any],
        summary: dict[str, Any] | None = None,
        stop_reason: str | None = None,
    ) -> dict[str, Any]:
        loop_id = _id()
        now = _now()
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO campaign_loops
                    (loop_id, engagement_id, state, round_count, budget_json,
                     summary_json, stop_reason, created_at, updated_at)
                VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?)
                """,
                (
                    loop_id,
                    engagement_id,
                    state,
                    _dump(budget),
                    _dump(summary or {}),
                    stop_reason,
                    now,
                    now,
                ),
            )
            self._insert_event(
                connection,
                engagement_id,
                "CAMPAIGN_LOOP_CREATED",
                {"loop_id": loop_id, "state": state, "budget": budget},
            )
        return self.get_campaign_loop(loop_id)  # type: ignore[return-value]

    def get_campaign_loop(self, loop_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM campaign_loops WHERE loop_id = ?",
                (loop_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def latest_campaign_loop(self, engagement_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM campaign_loops WHERE engagement_id = ? "
                "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (engagement_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def update_campaign_loop(
        self,
        loop_id: str,
        *,
        state: str,
        round_count: int,
        summary: dict[str, Any],
        stop_reason: str | None,
    ) -> dict[str, Any]:
        now = _now()
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id FROM campaign_loops WHERE loop_id = ?",
                (loop_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Campaign loop does not exist")
            connection.execute(
                """
                UPDATE campaign_loops
                SET state = ?, round_count = ?, summary_json = ?,
                    stop_reason = ?, updated_at = ?
                WHERE loop_id = ?
                """,
                (
                    state,
                    round_count,
                    _dump(summary),
                    stop_reason,
                    now,
                    loop_id,
                ),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "CAMPAIGN_LOOP_UPDATED",
                {
                    "loop_id": loop_id,
                    "state": state,
                    "round_count": round_count,
                    "stop_reason": stop_reason,
                },
            )
        return self.get_campaign_loop(loop_id)  # type: ignore[return-value]

    def request_operation_cancellation(
        self,
        operation_id: str,
        *,
        requested_by: str,
        reason: str,
    ) -> dict[str, Any]:
        if not requested_by.strip() or not reason.strip():
            raise ValueError("Cancellation requires a requester and reason")
        with self._connect(immediate=True) as connection:
            operation = connection.execute(
                "SELECT engagement_id, operation_id FROM execution_operations "
                "WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if operation is None:
                raise KeyError("Execution operation does not exist")
            existing = connection.execute(
                "SELECT * FROM operation_cancellations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if existing is not None:
                return dict(existing)
            cancellation_id = _id()
            now = _now()
            connection.execute(
                """
                INSERT INTO operation_cancellations
                    (cancellation_id, operation_id, engagement_id, state,
                     requested_by, reason, created_at, acknowledged_at)
                VALUES (?, ?, ?, 'REQUESTED', ?, ?, ?, NULL)
                """,
                (
                    cancellation_id,
                    operation_id,
                    operation["engagement_id"],
                    requested_by,
                    reason,
                    now,
                ),
            )
            self._insert_event(
                connection,
                operation["engagement_id"],
                "OPERATION_CANCELLATION_REQUESTED",
                {
                    "operation_id": operation_id,
                    "requested_by": requested_by,
                    "reason": reason,
                },
            )
        return self.get_operation_cancellation(operation_id)  # type: ignore[return-value]

    def get_operation_cancellation(
        self, operation_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM operation_cancellations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def is_operation_cancellation_requested(self, operation_id: str) -> bool:
        row = self.get_operation_cancellation(operation_id)
        return row is not None and row["state"] == "REQUESTED"

    def acknowledge_operation_cancellation(
        self, operation_id: str, *, state: str
    ) -> None:
        if state not in {"ACKNOWLEDGED", "UNABLE_TO_INTERRUPT"}:
            raise ValueError("Unsupported cancellation acknowledgement state")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT engagement_id FROM operation_cancellations "
                "WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            if row is None:
                return
            connection.execute(
                "UPDATE operation_cancellations SET state = ?, acknowledged_at = ? "
                "WHERE operation_id = ?",
                (state, _now(), operation_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "OPERATION_CANCELLATION_ACKNOWLEDGED",
                {"operation_id": operation_id, "state": state},
            )

    def list_in_flight_operations(
        self, engagement_id: str
    ) -> list[dict[str, Any]]:
        return [
            operation
            for operation in self.list_execution_operations(engagement_id)
            if operation.get("execution_status") in {"PREPARED", "STARTED"}
        ]

    def mark_operation_recovery_required(
        self, operation_id: str, *, reason: str
    ) -> bool:
        operation = self.get_execution_operation(operation_id)
        if operation is None:
            return False
        if operation.get("execution_status") not in {"PREPARED", "STARTED"}:
            return False
        self.transition_execution(
            operation_id,
            expected_status=ExecutionStatus(str(operation["execution_status"])),
            new_status=ExecutionStatus.RECOVERY_REQUIRED,
            details={"reason": reason, "replayed": False},
        )
        return True

    # Durable scheduler and notifications --------------------------------------
    def enqueue_scheduler_job(
        self,
        engagement_id: str,
        *,
        job_type: str,
        payload: dict[str, Any],
        priority: int = 0,
        dedup_key: str | None = None,
        max_attempts: int = 3,
    ) -> dict[str, Any]:
        if self.get_engagement(engagement_id) is None:
            raise ValueError("Scheduler Engagement does not exist")
        if not job_type.strip():
            raise ValueError("Scheduler job type is required")
        if max_attempts <= 0:
            raise ValueError("Scheduler max_attempts must be positive")
        job_id = _id()
        now = _now()
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO scheduler_jobs
                    (job_id, engagement_id, job_type, payload_json, state,
                     priority, owner_id, lease_until, attempts, max_attempts,
                     last_error, dedup_key, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'READY', ?, NULL, NULL, 0, ?, NULL, ?, ?, ?)
                """,
                (
                    job_id,
                    engagement_id,
                    job_type.strip(),
                    _dump(payload),
                    int(priority),
                    int(max_attempts),
                    dedup_key,
                    now,
                    now,
                ),
            )
            if dedup_key is not None:
                row = connection.execute(
                    "SELECT * FROM scheduler_jobs WHERE engagement_id = ? "
                    "AND job_type = ? AND dedup_key = ?",
                    (engagement_id, job_type.strip(), dedup_key),
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM scheduler_jobs WHERE job_id = ?", (job_id,)
                ).fetchone()
            if row is None:
                raise RuntimeError("Scheduler job enqueue failed")
            self._insert_event(
                connection,
                engagement_id,
                "SCHEDULER_JOB_ENQUEUED",
                {"job_id": row["job_id"], "job_type": job_type,
                 "dedup_key": dedup_key},
            )
        return dict(row)

    def claim_scheduler_job(
        self,
        owner_id: str,
        *,
        lease_seconds: int = 60,
        job_type: str | None = None,
    ) -> dict[str, Any] | None:
        if not owner_id.strip():
            raise ValueError("Scheduler owner identity is required")
        if lease_seconds <= 0:
            raise ValueError("Scheduler lease must be positive")
        now = datetime.now(timezone.utc)
        now_text = now.isoformat()
        lease_until = (now + timedelta(seconds=lease_seconds)).isoformat()
        query = (
            "SELECT * FROM scheduler_jobs WHERE "
            "(state = 'READY' OR (state = 'LEASED' AND lease_until < ?))"
        )
        params: list[object] = [now_text]
        if job_type is not None:
            query += " AND job_type = ?"
            params.append(job_type)
        query += " ORDER BY priority DESC, created_at, job_id LIMIT 1"
        with self._connect(immediate=True) as connection:
            row = connection.execute(query, tuple(params)).fetchone()
            if row is None:
                return None
            if int(row["attempts"]) >= int(row["max_attempts"]):
                connection.execute(
                    "UPDATE scheduler_jobs SET state = 'FAILED', "
                    "last_error = ?, updated_at = ? WHERE job_id = ?",
                    ("Maximum attempts exceeded", now_text, row["job_id"]),
                )
                return None
            connection.execute(
                """
                UPDATE scheduler_jobs
                SET state = 'LEASED', owner_id = ?, lease_until = ?,
                    attempts = attempts + 1, updated_at = ?
                WHERE job_id = ?
                """,
                (owner_id, lease_until, now_text, row["job_id"]),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "SCHEDULER_JOB_LEASED",
                {"job_id": row["job_id"], "owner_id": owner_id,
                 "attempt": int(row["attempts"]) + 1},
            )
            claimed = connection.execute(
                "SELECT * FROM scheduler_jobs WHERE job_id = ?",
                (row["job_id"],),
            ).fetchone()
        return dict(claimed) if claimed is not None else None

    def heartbeat_scheduler_job(
        self,
        job_id: str,
        *,
        owner_id: str,
        lease_seconds: int = 60,
    ) -> bool:
        if lease_seconds <= 0:
            raise ValueError("Scheduler lease must be positive")
        lease_until = (
            datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)
        ).isoformat()
        with self._connect(immediate=True) as connection:
            cursor = connection.execute(
                "UPDATE scheduler_jobs SET lease_until = ?, updated_at = ? "
                "WHERE job_id = ? AND owner_id = ? AND state = 'LEASED'",
                (lease_until, _now(), job_id, owner_id),
            )
        return cursor.rowcount == 1

    def finish_scheduler_job(
        self,
        job_id: str,
        *,
        state: str,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        retryable: bool = False,
    ) -> dict[str, Any]:
        if state not in {"COMPLETED", "FAILED", "BLOCKED", "CANCELLED"}:
            raise ValueError("Unsupported scheduler terminal state")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM scheduler_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Scheduler job does not exist")
            next_state = state
            if retryable and int(row["attempts"]) < int(row["max_attempts"]):
                next_state = "READY"
            connection.execute(
                """
                UPDATE scheduler_jobs
                SET state = ?, owner_id = NULL, lease_until = NULL,
                    last_error = ?, result_json = ?, updated_at = ?
                WHERE job_id = ?
                """,
                (
                    next_state,
                    error,
                    _dump(result) if result is not None else "{}",
                    _now(),
                    job_id,
                ),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "SCHEDULER_JOB_FINISHED",
                {"job_id": job_id, "state": next_state, "retryable": retryable},
            )
            updated = connection.execute(
                "SELECT * FROM scheduler_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def list_scheduler_jobs(self, engagement_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM scheduler_jobs WHERE engagement_id = ? "
                "ORDER BY priority DESC, created_at, job_id",
                (engagement_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_notification(
        self,
        engagement_id: str,
        *,
        event_type: str,
        title: str,
        body: str,
        severity: str = "INFO",
        dedup_key: str | None = None,
    ) -> dict[str, Any]:
        if self.get_engagement(engagement_id) is None:
            raise ValueError("Notification Engagement does not exist")
        if severity not in {"INFO", "WARNING", "CRITICAL"}:
            raise ValueError("Unsupported notification severity")
        notification_id = _id()
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO researcher_notifications
                    (notification_id, engagement_id, event_type, severity,
                     title, body, state, dedup_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 'UNACKNOWLEDGED', ?, ?)
                """,
                (
                    notification_id,
                    engagement_id,
                    event_type,
                    severity,
                    title.strip(),
                    body.strip(),
                    dedup_key,
                    _now(),
                ),
            )
            if dedup_key is not None:
                row = connection.execute(
                    "SELECT * FROM researcher_notifications "
                    "WHERE engagement_id = ? AND dedup_key = ?",
                    (engagement_id, dedup_key),
                ).fetchone()
            else:
                row = connection.execute(
                    "SELECT * FROM researcher_notifications "
                    "WHERE notification_id = ?",
                    (notification_id,),
                ).fetchone()
        return dict(row) if row is not None else {}

    def list_notifications(
        self,
        engagement_id: str,
        *,
        unacknowledged_only: bool = False,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM researcher_notifications WHERE engagement_id = ?"
        if unacknowledged_only:
            query += " AND state = 'UNACKNOWLEDGED'"
        query += " ORDER BY created_at, notification_id"
        with self._connect() as connection:
            rows = connection.execute(query, (engagement_id,)).fetchall()
        return [dict(row) for row in rows]

    def acknowledge_notification(
        self, notification_id: str, *, acknowledged_by: str
    ) -> dict[str, Any]:
        if not acknowledged_by.strip():
            raise ValueError("Notification acknowledgement requires an identity")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM researcher_notifications WHERE notification_id = ?",
                (notification_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Notification does not exist")
            connection.execute(
                "UPDATE researcher_notifications SET state = 'ACKNOWLEDGED', "
                "acknowledged_at = ?, acknowledged_by = ? "
                "WHERE notification_id = ?",
                (_now(), acknowledged_by.strip(), notification_id),
            )
            updated = connection.execute(
                "SELECT * FROM researcher_notifications WHERE notification_id = ?",
                (notification_id,),
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def request_scheduler_job_cancellation(
        self,
        job_id: str,
        *,
        requested_by: str,
        reason: str,
    ) -> dict[str, Any]:
        if not requested_by.strip() or not reason.strip():
            raise ValueError("Scheduler cancellation requires a requester and reason")
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM scheduler_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            if row is None:
                raise KeyError("Scheduler job does not exist")
            if row["state"] in {"COMPLETED", "FAILED", "CANCELLED"}:
                return dict(row)
            next_state = (
                "CANCELLED" if row["state"] in {"READY", "LEASED"} else row["state"]
            )
            connection.execute(
                "UPDATE scheduler_jobs SET cancel_requested = 1, state = ?, "
                "owner_id = CASE WHEN ? = 'CANCELLED' THEN NULL ELSE owner_id END, "
                "lease_until = CASE WHEN ? = 'CANCELLED' THEN NULL ELSE lease_until END, "
                "updated_at = ? WHERE job_id = ?",
                (next_state, next_state, next_state, _now(), job_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "SCHEDULER_JOB_CANCELLATION_REQUESTED",
                {
                    "job_id": job_id,
                    "requested_by": requested_by,
                    "reason": reason,
                    "state": next_state,
                },
            )
            updated = connection.execute(
                "SELECT * FROM scheduler_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def get_specialist_assignment(self, assignment_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM specialist_assignments WHERE assignment_id = ?",
                (assignment_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def consume_specialist_work_product(
        self,
        product_id: str,
        *,
        decision: str,
        follow_up_action_id: str | None,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT * FROM specialist_work_products WHERE product_id = ?",
                (product_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Specialist work product does not exist")
            connection.execute(
                "UPDATE specialist_work_products SET state = 'CONSUMED', "
                "consumed_at = ?, follow_up_action_id = ? WHERE product_id = ?",
                (_now(), follow_up_action_id, product_id),
            )
            self._insert_event(
                connection,
                row["engagement_id"],
                "SPECIALIST_WORK_CONSUMED",
                {
                    "product_id": product_id,
                    "decision": decision,
                    "follow_up_action_id": follow_up_action_id,
                },
            )
            updated = connection.execute(
                "SELECT * FROM specialist_work_products WHERE product_id = ?",
                (product_id,),
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def get_specialist_work_product(self, product_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM specialist_work_products WHERE product_id = ?",
                (product_id,),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        item["payload"] = json.loads(str(item.pop("payload_json")))
        return item

    def get_feature_investigation_by_feature(
        self, feature_id: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM feature_investigations WHERE feature_id = ?",
                (feature_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def transition_lead_lifecycle(
        self,
        lead_id: str,
        *,
        to_state: str,
        related_id: str,
        rationale: str,
        idempotency_key: str = "",
        evidence_snapshot: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        from datetime import datetime, timezone

        # Non-linear but ownership-safe progression. A Lead may be reused by more
        # than one Hypothesis and may be verified from a prior terminal outcome;
        # reopening never upgrades a Lead into a vulnerability conclusion by
        # itself (a finding still requires the approved verification workflow).
        allowed = {
            "OBSERVATION": {
                "VERIFIED_LEAD", "NOT_VULNERABLE", "NOT_EXPLOITABLE",
                "NOT_REPORTABLE", "UNRESOLVED",
            },
            "VERIFIED_LEAD": {
                "HYPOTHESIS", "CONFIRMED_VULNERABILITY", "NOT_VULNERABLE",
                "NOT_EXPLOITABLE", "NOT_REPORTABLE", "UNRESOLVED",
            },
            "HYPOTHESIS": {
                "VERIFIED_LEAD", "CONFIRMED_VULNERABILITY", "NOT_VULNERABLE",
                "NOT_EXPLOITABLE", "NOT_REPORTABLE", "UNRESOLVED",
            },
            "CONFIRMED_VULNERABILITY": {"REPORTABLE_FINDING", "NOT_REPORTABLE"},
            "REPORTABLE_FINDING": set(),
            "NOT_VULNERABLE": {"VERIFIED_LEAD", "UNRESOLVED"},
            "NOT_EXPLOITABLE": {"VERIFIED_LEAD", "UNRESOLVED"},
            "NOT_REPORTABLE": {"VERIFIED_LEAD", "UNRESOLVED"},
            "UNRESOLVED": {"VERIFIED_LEAD", "HYPOTHESIS"},
        }
        if to_state not in allowed:
            raise ValueError("Unknown Lead lifecycle state")
        now = datetime.now(timezone.utc).isoformat()
        snapshot = evidence_snapshot or []
        with self._connect(immediate=True) as connection:
            lead = connection.execute(
                "SELECT * FROM leads WHERE lead_id = ?", (lead_id,)
            ).fetchone()
            if lead is None:
                raise KeyError("Lead does not exist")
            if idempotency_key:
                existing = connection.execute(
                    "SELECT * FROM lead_lifecycle_events "
                    "WHERE lead_id = ? AND event_key = ?",
                    (lead_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    current = connection.execute(
                        "SELECT * FROM leads WHERE lead_id = ?", (lead_id,)
                    ).fetchone()
                    return dict(current)  # type: ignore[return-value]
            from_state = str(lead["lead_lifecycle"])
            if to_state not in allowed[from_state]:
                raise ValueError(
                    f"Lead transition {from_state} -> {to_state} is not permitted"
                )
            table_by_state = {
                "HYPOTHESIS": ("hypotheses", "hypothesis_id"),
                "CONFIRMED_VULNERABILITY": ("findings", "finding_id"),
                "REPORTABLE_FINDING": ("reports", "report_id"),
            }
            if related_id:
                table, column = table_by_state.get(
                    to_state, (None, None)  # type: ignore[assignment]
                )
                if table is None:
                    raise ValueError("Lead transition has no related record type")
                related = connection.execute(
                    f"SELECT * FROM {table} WHERE {column} = ?",
                    (related_id,),
                ).fetchone()
                if related is None or related["engagement_id"] != lead["engagement_id"]:
                    raise ValueError("Lead related record belongs to another Engagement")
                if to_state == "CONFIRMED_VULNERABILITY":
                    # A confirmed-vulnerability conclusion must be tied to a Lead
                    # that already informed that exact Hypothesis, and the finding
                    # must be the verified product of that same Hypothesis.
                    linked = connection.execute(
                        "SELECT 1 FROM lead_hypotheses WHERE lead_id = ? "
                        "AND hypothesis_id = ?",
                        (lead_id, str(related["hypothesis_id"])),
                    ).fetchone()
                    if linked is None:
                        raise ValueError(
                            "Lead must be linked to the finding's Hypothesis "
                            "before confirming a vulnerability"
                        )
            connection.execute(
                """
                UPDATE leads
                SET lead_lifecycle = ?, hypothesis_id = ?, finding_id = ?,
                    report_id = ?, updated_at = ?
                WHERE lead_id = ?
                """,
                (
                    to_state,
                    related_id if to_state == "HYPOTHESIS" else lead["hypothesis_id"],
                    related_id if to_state == "CONFIRMED_VULNERABILITY" else lead["finding_id"],
                    related_id if to_state == "REPORTABLE_FINDING" else lead["report_id"],
                    now,
                    lead_id,
                ),
            )
            connection.execute(
                """
                INSERT INTO lead_lifecycle_events
                    (event_id, lead_id, engagement_id, from_state, to_state,
                     related_id, rationale, created_at, event_key,
                     evidence_snapshot_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    _id(), lead_id, lead["engagement_id"], from_state, to_state,
                    related_id, rationale.strip(), now, idempotency_key,
                    _dump(snapshot),
                ),
            )
            updated = connection.execute(
                "SELECT * FROM leads WHERE lead_id = ?", (lead_id,)
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def link_lead_hypothesis(
        self,
        lead_id: str,
        hypothesis_id: str,
        *,
        engagement_id: str,
        linkage: str,
        rationale: str,
        idempotency_key: str = "",
        evidence_snapshot: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Attach a Lead to a Hypothesis, allowing reuse across hypotheses."""
        from datetime import datetime, timezone

        now = datetime.now(timezone.utc).isoformat()
        with self._connect(immediate=True) as connection:
            lead = connection.execute(
                "SELECT engagement_id FROM leads WHERE lead_id = ?", (lead_id,)
            ).fetchone()
            if lead is None:
                raise KeyError("Lead does not exist")
            if lead["engagement_id"] != engagement_id:
                raise ValueError("Lead belongs to another Engagement")
            hypothesis = connection.execute(
                "SELECT engagement_id FROM hypotheses WHERE hypothesis_id = ?",
                (hypothesis_id,),
            ).fetchone()
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                raise ValueError("Hypothesis belongs to another Engagement")
            if idempotency_key:
                existing = connection.execute(
                    "SELECT 1 FROM lead_hypothesis_events WHERE lead_id = ? "
                    "AND event_key = ?",
                    (lead_id, idempotency_key),
                ).fetchone()
                if existing is not None:
                    return self.list_lead_hypotheses(lead_id)
            connection.execute(
                """
                INSERT INTO lead_hypotheses
                    (lead_id, hypothesis_id, engagement_id, linkage, rationale,
                     created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(lead_id, hypothesis_id) DO UPDATE SET
                    linkage = excluded.linkage,
                    rationale = excluded.rationale
                """,
                (
                    lead_id, hypothesis_id, engagement_id, linkage,
                    rationale.strip(), now,
                ),
            )
            connection.execute(
                """
                INSERT INTO lead_hypothesis_events
                    (event_id, lead_id, hypothesis_id, engagement_id, action,
                     rationale, created_at, event_key, evidence_snapshot_json)
                VALUES (?, ?, ?, ?, 'LINK', ?, ?, ?, ?)
                """,
                (
                    _id(), lead_id, hypothesis_id, engagement_id,
                    rationale.strip(), now, idempotency_key,
                    _dump(evidence_snapshot or []),
                ),
            )
        return self.list_lead_hypotheses(lead_id)

    def list_lead_hypotheses(self, lead_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM lead_hypotheses WHERE lead_id = ? "
                "ORDER BY created_at, hypothesis_id",
                (lead_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_lead_hypothesis_events(self, lead_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM lead_hypothesis_events WHERE lead_id = ? "
                "ORDER BY created_at, event_id",
                (lead_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def list_leads_by_hypothesis(self, hypothesis_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT l.* FROM leads l JOIN lead_hypotheses lh "
                "ON l.lead_id = lh.lead_id WHERE lh.hypothesis_id = ? "
                "ORDER BY l.created_at, l.lead_id",
                (hypothesis_id,),
            ).fetchall()
        return [dict(row) for row in rows]


    def list_lead_lifecycle_events(self, lead_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM lead_lifecycle_events WHERE lead_id = ? "
                "ORDER BY created_at, event_id",
                (lead_id,),
            ).fetchall()
        events = []
        for row in rows:
            item = dict(row)
            item["evidence_snapshot"] = json.loads(
                str(item.get("evidence_snapshot_json") or "[]")
            )
            events.append(item)
        return events

    def record_feature_review_checkpoint(
        self,
        investigation_id: str,
        *,
        outcome: str,
        rationale: str,
        gaps: list[str] | None = None,
    ) -> dict[str, Any]:
        if outcome not in {
            "READY_TO_CLOSE",
            "REQUIRES_FURTHER_INVESTIGATION",
            "UNDERSTANDING_INVALID",
        }:
            raise ValueError("Unsupported Feature Review checkpoint outcome")
        # The review outcome and the operational investigation state are separate
        # dimensions (v0.7 34.7/34.8): the review reports closure readiness, the
        # Orchestrator owns operational closure. Never alias the two.
        # ``UNDERSTANDING_INVALID`` is a review outcome, not an investigation
        # state, so it maps to an open operational state.
        state = _OPERATIONAL_STATE_BY_REVIEW_OUTCOME[outcome]
        with self._connect(immediate=True) as connection:
            investigation = connection.execute(
                "SELECT engagement_id FROM feature_investigations "
                "WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
            if investigation is None:
                raise KeyError("Feature investigation does not exist")
            connection.execute(
                "UPDATE feature_investigations SET state = ?, review_outcome = ?, "
                "review_rationale = ?, updated_at = ? WHERE investigation_id = ?",
                (state, outcome, rationale, _now(), investigation_id),
            )
            if outcome in {"REQUIRES_FURTHER_INVESTIGATION", "UNDERSTANDING_INVALID"}:
                action_type = (
                    "FEATURE_REVIEW_FOLLOW_UP"
                    if outcome == "REQUIRES_FURTHER_INVESTIGATION"
                    else "FEATURE_UNDERSTANDING_INVALID"
                )
                reference_id = investigation_id
                existing = connection.execute(
                    "SELECT action_id FROM adaptive_actions WHERE engagement_id = ? "
                    "AND action_type = ? AND reference_id = ? AND status = 'PROPOSED'",
                    (investigation["engagement_id"], action_type, reference_id),
                ).fetchone()
                if existing is None:
                    connection.execute(
                        """
                        INSERT OR IGNORE INTO adaptive_actions
                            (action_id, engagement_id, action_type, reference_id,
                             hypothesis_id, rationale, payload_json, status,
                             created_at)
                        VALUES (?, ?, ?, ?, NULL, ?, ?, 'PROPOSED', ?)
                        """,
                        (
                            _id(),
                            investigation["engagement_id"],
                            action_type,
                            reference_id,
                            rationale,
                            _dump(
                                {
                                    "gaps": gaps or [],
                                    "outcome": outcome,
                                    "advisory_only": True,
                                    "execution_authorized": False,
                                }
                            ),
                            _now(),
                        ),
                    )
            self._insert_event(
                connection,
                investigation["engagement_id"],
                "FEATURE_REVIEW_CHECKPOINT_APPLIED",
                {
                    "investigation_id": investigation_id,
                    "outcome": outcome,
                    "state": state,
                    "advisory_only": True,
                },
            )
            updated = connection.execute(
                "SELECT * FROM feature_investigations WHERE investigation_id = ?",
                (investigation_id,),
            ).fetchone()
        return dict(updated)  # type: ignore[return-value]

    def append_feature_review_context(
        self,
        review_id: str,
        investigation_id: str,
        engagement_id: str,
        review_version: int,
        *,
        reconstruction: dict[str, Any],
        comparison: dict[str, Any],
        evidence_refs: list[dict[str, Any]],
        claim_refs: list[dict[str, Any]],
        verification_refs: list[dict[str, Any]],
        unknowns: list[str],
        proposals: list[dict[str, Any]] | None = None,
        checkpoint_effect: dict[str, Any],
        review_kind: str,
    ) -> dict[str, Any]:
        with self._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT OR IGNORE INTO feature_review_contexts
                    (review_id, investigation_id, engagement_id, review_version,
                     reconstruction_json, comparison_json, evidence_refs_json,
                     claim_refs_json, verification_refs_json, unknowns_json,
                     proposals_json, checkpoint_effect_json, review_kind,
                     deterministic, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    review_id,
                    investigation_id,
                    engagement_id,
                    review_version,
                    _dump(reconstruction),
                    _dump(comparison),
                    _dump(evidence_refs),
                    _dump(claim_refs),
                    _dump(verification_refs),
                    _dump(unknowns),
                    _dump(proposals or []),
                    _dump(checkpoint_effect),
                    review_kind,
                    _now(),
                ),
            )
            row = connection.execute(
                "SELECT * FROM feature_review_contexts WHERE review_id = ?",
                (review_id,),
            ).fetchone()
        return dict(row) if row is not None else {}

    def get_feature_review_context(self, review_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM feature_review_contexts WHERE review_id = ?",
                (review_id,),
            ).fetchone()
        if row is None:
            return None
        item = dict(row)
        for column in (
            "reconstruction_json",
            "comparison_json",
            "evidence_refs_json",
            "claim_refs_json",
            "verification_refs_json",
            "unknowns_json",
            "proposals_json",
            "checkpoint_effect_json",
        ):
            item[column.removesuffix("_json")] = json.loads(str(item.pop(column)))
        return item
