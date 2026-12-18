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
    "BL-03": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    "BL-05": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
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
    "SRF-04": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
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
    "AUTH-01": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    "AUTH-03": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    "AUTH-04": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    "AUTH-05": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    "AZ-02": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    "AZ-04": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    "AZ-05": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
    # AZ-06 shares the cross-identity object-authorization runtime with
    # AZ-01/AZ-04 and is readiness-supported and live-enabled. Its coverage
    # vector had been left at the initial NOT_IMPLEMENTED defaults, so a
    # verified AZ-06 conclusion (and any campaign planner scoring it) hit
    # ``Claim subclass runtime is not implemented: AZ-06`` and aborted report
    # drafting after Evidence and verification already existed.
    "AZ-06": {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "orchestrator_integrated": "INTEGRATION_TESTED",
        "positive_verification_supported": "IMPLEMENTED_UNTESTED",
        "negative_verification_supported": "IMPLEMENTED_UNTESTED",
    },
}

for _subclass in (
    "INJ-01", "INJ-04", "SRF-01", "SRF-02", "SRF-03", "SRF-07",
    "BRW-07", "MIS-04", "INJ-06", "INJ-07", "INJ-08", "BRW-04", "BRW-01",
    "MIS-02", "SRF-06",
):
    _IMPLEMENTED[_subclass] = {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "orchestrator_integrated": "INTEGRATION_TESTED",
        "positive_verification_supported": "MOCK_TESTED",
        "negative_verification_supported": "MOCK_TESTED",
    }

# The governed read-only live classes added in this release. Their vectors are
# earned the same way as the live-sweep classes above: the claim scope, plan and
# verifier run through the real orchestration and execution path in
# tests/test_live_orchestration.py, and the verifier positive/negative controls
# are exercised by tests/test_access_verifiers.py.
for _subclass in ("MIS-01", "MIS-03", "MIS-07", "BRW-03", "AZ-03", "AZ-05", "AUTH-06", "AUTH-03", "MIS-06", "AUTH-07", "SRF-04", "SRF-06", "SRF-07", "BRW-01", "BRW-09", "INJ-02", "AUTH-02", "AZ-07", "AUTH-04", "INJ-10", "BRW-05"):
    _IMPLEMENTED[_subclass] = {
        "claim_scope_defined": "INTEGRATION_TESTED",
        "evidence_evaluator_defined": "INTEGRATION_TESTED",
        "test_plan_defined": "INTEGRATION_TESTED",
        "mock_runtime_defined": "INTEGRATION_TESTED",
        "orchestrator_integrated": "INTEGRATION_TESTED",
        "positive_verification_supported": "MOCK_TESTED",
        "negative_verification_supported": "MOCK_TESTED",
    }

# Every declared class fixture has a *defined* runtime path (claim scope, plan,
# evaluator, runtime). It is deliberately not reported as orchestrator-integrated
# or as verification-proven here: those capabilities are only earned through a
# real execute -> verify -> coverage chain, which the class-coverage sweep records
# as Evidence-backed transitions. Existing entries are never overwritten, so a
# class that is already integrated or verified keeps its earned status.
def _fixture_subclasses() -> set[str]:
    from research_core.class_mock import CLASS_FIXTURES

    return {fixture.subclass_id for fixture in CLASS_FIXTURES.values()}


for _subclass in _fixture_subclasses():
    _IMPLEMENTED.setdefault(
        _subclass,
        {
            "claim_scope_defined": "INTEGRATION_TESTED",
            "evidence_evaluator_defined": "INTEGRATION_TESTED",
            "test_plan_defined": "INTEGRATION_TESTED",
            "mock_runtime_defined": "INTEGRATION_TESTED",
            "positive_verification_supported": "IMPLEMENTED_UNTESTED",
            "negative_verification_supported": "IMPLEMENTED_UNTESTED",
        },
    )

CLAIM_CLASS_TO_SUBCLASSES = {
    "BROKEN_ACCESS_CONTROL": ("AZ-01",),
    "ACCESS_CONTROL": ("AZ-01",),
    "BUSINESS_LOGIC": ("BL-01",),
    "FILE_HANDLING": ("SRF-05",),
    "AUTHENTICATION": ("AUTH-01",),
    "INJECTION": ("INJ-04",),
    "SSRF": ("SRF-01",),
    "XXE": ("SRF-02",),
    "PATH_TRAVERSAL": ("SRF-03",),
    "DESERIALIZATION": ("SRF-07",),
    "CACHE_POISONING": ("BRW-07",),
    "MISCONFIGURATION": ("MIS-04",),
    "OPEN_REDIRECT": ("BRW-04",),
    "CSRF": ("BRW-01",),
}

__all__ = [
    "CAPABILITIES",
    "STATUSES",
    "CLAIM_CLASS_TO_SUBCLASSES",
    "CoverageRegistry",
    "CoverageService",
]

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

    def _apply_capability_update(
        self,
        connection,
        subclass_id: str,
        capability: str,
        status: str,
        *,
        provenance: str,
        rationale: str,
        updated_by: str,
        evidence_backed: bool = False,
    ) -> dict[str, object]:
        if capability not in CAPABILITIES:
            raise ValueError("Unknown coverage capability")
        if status not in STATUSES:
            raise ValueError("Unknown coverage status")
        if status in {"MOCK_TESTED", "INTEGRATION_TESTED"} and not evidence_backed:
            raise ValueError(
                "Tested coverage states require an Evidence-linked update"
            )
        if not provenance.strip() or not rationale.strip() or not updated_by.strip():
            raise ValueError("Coverage update requires provenance, rationale, and actor")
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
        return {
            "subclass_id": subclass_id,
            "previous": previous,
            "status": status,
            "version": version,
        }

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
        with self.store._connect(immediate=True) as connection:
            self._apply_capability_update(
                connection,
                subclass_id,
                capability,
                status,
                provenance=provenance,
                rationale=rationale,
                updated_by=updated_by,
            )
        return self.get_vector(subclass_id) or {}

    def subclasses_for_claim_scope(self, scope: dict[str, object]) -> list[str]:
        dimensions = scope.get("dimensions")
        requested = (
            dimensions.get("subclass_ids")
            if isinstance(dimensions, dict)
            else None
        ) or scope.get("subclass_ids")
        if requested is not None:
            if not isinstance(requested, list) or not requested:
                raise ValueError("Claim subclass_ids must be a non-empty list")
            taxonomy = TaxonomyRegistry(self.store)
            expected_family = {
                "BROKEN_ACCESS_CONTROL": "AZ",
                "ACCESS_CONTROL": "AZ",
                "BUSINESS_LOGIC": "BL",
                "FILE_HANDLING": "SRF",
                "AUTHENTICATION": "AUTH",
            }.get(str(scope.get("vulnerability_class", "")))
            selected = []
            for raw_id in requested:
                entry = taxonomy.get_entry(str(raw_id))
                if entry is None or entry["dimension"] != "VULNERABILITY_CLASS":
                    raise ValueError(f"Unknown vulnerability subclass: {raw_id}")
                if expected_family is not None and str(entry["family_id"]) != expected_family:
                    raise ValueError(
                        f"Subclass {raw_id} does not belong to claim class "
                        f"{scope.get('vulnerability_class')}"
                    )
                vector = self.get_vector(str(entry["entry_id"]))
                if vector is None:
                    raise ValueError(f"Coverage vector missing for subclass: {raw_id}")
                runtime_status = str(
                    vector["vector"].get("mock_runtime_defined", "NOT_IMPLEMENTED")
                )
                if runtime_status in {
                    "NOT_IMPLEMENTED",
                    "DEFINED",
                    "DEFERRED",
                    "NOT_APPLICABLE",
                }:
                    raise ValueError(
                        f"Claim subclass runtime is not implemented: {raw_id}"
                    )
                selected.append(str(entry["entry_id"]))
            return sorted(set(selected))
        class_name = str(scope.get("vulnerability_class", ""))
        return list(CLAIM_CLASS_TO_SUBCLASSES.get(class_name, ()))

    def record_evidence_update(
        self,
        subclass_id: str,
        capability: str,
        *,
        engagement_id: str,
        evidence_ids: list[str],
        evidence_hashes: dict[str, str],
        verification_id: str,
        hypothesis_id: str,
        test_reference: str,
        result: str,
        target_status: str,
        rationale: str,
        updated_by: str,
        expected_hypothesis_version: int | None = None,
        expected_claim_fingerprint: str | None = None,
        expected_attempt_ids: tuple[str, ...] | list[str] | None = None,
        expected_attempt_snapshot: str | None = None,
    ) -> dict[str, object]:
        """Record traceable Evidence and apply a permitted capability transition.

        The caller is responsible for validating the conclusion verification and
        Evidence integrity. This method enforces identifier, state, and transition
        rules and writes the Evidence link and coverage history in one transaction.

        ``expected_*`` arguments opt into a compare-and-consume check *inside*
        that write transaction: when supplied, the hypothesis version, claim
        fingerprint, engagement attempt-id set, and canonical attempt-row
        snapshot are re-read on the same connection immediately before the
        update and must still match. A mismatch raises ``ValueError`` (naming
        the stale field) and the transaction rolls back, so a mutation committed
        between the caller's read and this write cannot be consumed. The
        snapshot comparison catches an in-place rewrite of an existing attempt
        (same id, changed result or Evidence), which the id set cannot see.
        """
        if capability not in CAPABILITIES:
            raise ValueError("Unknown coverage capability")
        if result not in {"CONFIRMED", "DISPROVEN"}:
            raise ValueError("Coverage Evidence result must be CONFIRMED or DISPROVEN")
        if target_status not in {"MOCK_TESTED", "INTEGRATION_TESTED"}:
            raise ValueError("Evidence-driven coverage may only target tested states")
        if not engagement_id.strip():
            raise ValueError("Coverage Evidence requires an Engagement reference")
        if not evidence_ids or any(not str(item).strip() for item in evidence_ids):
            raise ValueError("Evidence-driven coverage requires Evidence identifiers")
        if not verification_id.strip() or not hypothesis_id.strip():
            raise ValueError("Coverage Evidence requires verification and hypothesis provenance")
        if not test_reference.strip() or not rationale.strip() or not updated_by.strip():
            raise ValueError("Coverage Evidence update requires test reference, rationale, and actor")
        unique_evidence = sorted({str(item) for item in evidence_ids})
        for evidence_id in unique_evidence:
            digest = evidence_hashes.get(evidence_id, "")
            if not digest:
                raise ValueError("Coverage Evidence requires a recorded content hash")
        provenance = (
            f"verification:{verification_id.strip()};"
            f"hypothesis:{hypothesis_id.strip()};"
            f"test:{test_reference.strip()};result:{result}"
        )
        applied = False
        previous = ""
        version = None
        with self.store._connect(immediate=True) as connection:
            # Compare-and-consume, inside the write transaction. The caller's
            # expected state is re-read on this same connection after
            # BEGIN IMMEDIATE and before any write, so a mutation committed
            # between the caller's own re-check and this point cannot be
            # consumed. On mismatch the raise rolls the transaction back.
            if any(
                value is not None
                for value in (
                    expected_hypothesis_version,
                    expected_claim_fingerprint,
                    expected_attempt_ids,
                    expected_attempt_snapshot,
                )
            ):
                from research_core.research_store import (
                    _ATTEMPT_SNAPSHOT_FIELDS,
                    _attempt_snapshot,
                    _claim_fingerprint,
                )

                mismatched: list[str] = []
                details: list[str] = []
                hypothesis_row = connection.execute(
                    "SELECT version, claim, claim_scope_json FROM hypotheses "
                    "WHERE hypothesis_id = ?",
                    (hypothesis_id,),
                ).fetchone()
                if hypothesis_row is None:
                    mismatched.append("hypothesis")
                    details.append("hypothesis no longer exists")
                else:
                    current_version = int(hypothesis_row["version"])
                    if (
                        expected_hypothesis_version is not None
                        and current_version != int(expected_hypothesis_version)
                    ):
                        mismatched.append("hypothesis_version")
                        details.append(
                            "hypothesis_version expected "
                            f"{int(expected_hypothesis_version)}, "
                            f"found {current_version}"
                        )
                    if expected_claim_fingerprint is not None:
                        current_fingerprint = _claim_fingerprint(
                            str(hypothesis_row["claim"]),
                            str(hypothesis_row["claim_scope_json"] or "{}"),
                        )
                        if current_fingerprint != str(expected_claim_fingerprint):
                            mismatched.append("claim_fingerprint")
                            details.append(
                                "claim_fingerprint expected "
                                f"{expected_claim_fingerprint}, "
                                f"found {current_fingerprint}"
                            )
                if expected_attempt_ids is not None:
                    attempt_rows = connection.execute(
                        "SELECT test_attempt_id FROM test_attempts "
                        "WHERE engagement_id = ? AND hypothesis_id = ?",
                        (engagement_id, hypothesis_id),
                    ).fetchall()
                    current_attempts = sorted(
                        {str(item["test_attempt_id"]) for item in attempt_rows}
                    )
                    expected_attempts = sorted(
                        {str(item) for item in expected_attempt_ids}
                    )
                    if current_attempts != expected_attempts:
                        mismatched.append("attempt_ids")
                        details.append(
                            f"attempt_ids expected {expected_attempts}, "
                            f"found {current_attempts}"
                        )
                if expected_attempt_snapshot is not None:
                    # Select the snapshot columns explicitly (never ``*``) so the
                    # comparison stays stable if the table gains columns later.
                    snapshot_rows = [
                        dict(item)
                        for item in connection.execute(
                            "SELECT "
                            + ", ".join(_ATTEMPT_SNAPSHOT_FIELDS)
                            + " FROM test_attempts "
                            "WHERE engagement_id = ? AND hypothesis_id = ?",
                            (engagement_id, hypothesis_id),
                        ).fetchall()
                    ]
                    if _attempt_snapshot(snapshot_rows) != str(
                        expected_attempt_snapshot
                    ):
                        mismatched.append("attempt_snapshot")
                        # Name only the attempt ids and differing field names.
                        # Values are deliberately omitted: a row may carry notes
                        # or other free text that must not reach an error path.
                        detail = "attempt_snapshot differs"
                        try:
                            expected_rows = json.loads(
                                str(expected_attempt_snapshot)
                            )
                        except (TypeError, ValueError):
                            expected_rows = None
                        if isinstance(expected_rows, list):
                            expected_by_id = {
                                str(row.get("test_attempt_id")): row
                                for row in expected_rows
                                if isinstance(row, dict)
                            }
                            current_by_id = {
                                str(row.get("test_attempt_id")): dict(row)
                                for row in snapshot_rows
                            }
                            changed: list[str] = []
                            for attempt_id in sorted(
                                set(expected_by_id) | set(current_by_id)
                            ):
                                if attempt_id not in current_by_id:
                                    changed.append(
                                        f"attempt {attempt_id} removed"
                                    )
                                elif attempt_id not in expected_by_id:
                                    changed.append(
                                        f"attempt {attempt_id} added"
                                    )
                                else:
                                    fields = [
                                        field
                                        for field, value in expected_by_id[
                                            attempt_id
                                        ].items()
                                        if current_by_id[attempt_id].get(field)
                                        != value
                                    ]
                                    if fields:
                                        changed.append(
                                            f"attempt {attempt_id} fields "
                                            + ", ".join(sorted(fields))
                                        )
                            if changed:
                                detail = "attempt_snapshot differs: " + "; ".join(
                                    changed
                                )
                        details.append(detail)
                if mismatched:
                    error = ValueError(
                        "Coverage Evidence consumption state is stale: "
                        + "; ".join(details)
                    )
                    # Bare field names mirror the caller's own refusal contract.
                    error.mismatched_fields = mismatched  # type: ignore[attr-defined]
                    raise error
            row = connection.execute(
                "SELECT * FROM coverage_vectors WHERE subclass_id = ?",
                (subclass_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Subclass coverage record does not exist")
            vector = json.loads(str(row["vector_json"]))
            previous = str(vector.get(capability, "NOT_IMPLEMENTED"))
            transition_allowed = (
                target_status == previous
                or target_status in _ALLOWED_TRANSITIONS.get(previous, set())
            )
            if transition_allowed and target_status != previous:
                outcome = self._apply_capability_update(
                    connection,
                    subclass_id,
                    capability,
                    target_status,
                    provenance=provenance,
                    rationale=rationale,
                    updated_by=updated_by,
                    evidence_backed=True,
                )
                applied = True
                version = outcome["version"]
            now = _now()
            for evidence_id in unique_evidence:
                existing = connection.execute(
                    "SELECT 1 FROM coverage_evidence_links "
                    "WHERE subclass_id = ? AND capability = ? AND evidence_id = ? "
                    "AND verification_id = ? AND engagement_id = ?",
                    (
                        subclass_id,
                        capability,
                        evidence_id,
                        verification_id.strip(),
                        engagement_id.strip(),
                    ),
                ).fetchone()
                if existing is not None:
                    continue
                connection.execute(
                    """
                    INSERT INTO coverage_evidence_links
                        (link_id, subclass_id, capability, engagement_id,
                         evidence_id, evidence_sha256, verification_id,
                         hypothesis_id, test_reference, result, provenance,
                         created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()), subclass_id, capability,
                        engagement_id.strip(), evidence_id,
                        evidence_hashes[evidence_id], verification_id.strip(),
                        hypothesis_id.strip(), test_reference.strip(), result,
                        provenance, now,
                    ),
                )
        return {
            "subclass_id": subclass_id,
            "capability": capability,
            "previous": previous,
            "target": target_status,
            "applied": applied,
            "transition_allowed": transition_allowed,
            "version": version,
            "evidence_ids": unique_evidence,
        }

    def evidence_links(
        self, subclass_id: str, *, engagement_id: str | None = None
    ) -> list[dict[str, object]]:
        query = (
            "SELECT * FROM coverage_evidence_links WHERE subclass_id = ?"
        )
        params: list[object] = [subclass_id]
        if engagement_id is not None:
            query += " AND engagement_id = ?"
            params.append(engagement_id)
        query += " ORDER BY created_at, link_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    def list_evidence_links(
        self, *, engagement_id: str | None = None
    ) -> list[dict[str, object]]:
        query = "SELECT * FROM coverage_evidence_links"
        params: list[object] = []
        if engagement_id is not None:
            query += " WHERE engagement_id = ?"
            params.append(engagement_id)
        query += " ORDER BY created_at, link_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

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
                lifecycle = str(hypothesis.get("lifecycle") or "")
                if lifecycle == "NEEDS_CONTEXT":
                    # A NEEDS_CONTEXT hypothesis cannot legally receive a Test
                    # Plan (``create_test_plan`` refuses it). Reporting it as a
                    # missing plan conflates a designed stop with a defect, so
                    # it is surfaced under its own type instead.
                    gaps.append(
                        {
                            "type": "HYPOTHESIS_NEEDS_CONTEXT",
                            "id": hypothesis_id,
                            "reason": (
                                "Hypothesis is preserved pending missing context; "
                                "no Test Plan can be created until it is resolved."
                            ),
                        }
                    )
                    continue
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
            result = str(attempt.get("result") or "")
            if result == "INCONCLUSIVE":
                gaps.append(
                    {
                        "type": "INCONCLUSIVE_ATTEMPT",
                        "id": str(attempt["test_attempt_id"]),
                        "reason": "Attempt is inconclusive and may need a follow-up.",
                    }
                )
            elif result in {"INVALID_TEST", "BLOCKED_BY_POLICY", "EXECUTION_ERROR"}:
                # These never reached a comparable execution outcome. Silently
                # omitting them made a failed-before-execution plan look like
                # normal history, so they are reported explicitly.
                gaps.append(
                    {
                        "type": "ATTEMPT_NOT_EXECUTED",
                        "id": str(attempt["test_attempt_id"]),
                        "reason": (
                            f"Attempt ended as {result} without a comparable "
                            "execution outcome."
                        ),
                    }
                )
        for investigation in investigations.values():
            # The checkpoint gap keys off the review dimension, not the
            # operational state: an investigation can be operationally
            # INVESTIGATING for many legitimately different reasons, but it has
            # no Feature Review at all until ``review_outcome`` is recorded.
            if not investigation.get("review_outcome"):
                gaps.append(
                    {
                        "type": "FEATURE_REVIEW_PENDING",
                        "id": str(investigation["investigation_id"]),
                        "reason": "Feature Review is not complete.",
                    }
                )
        # ``reports.finding_id`` is a NOT NULL foreign key back to
        # ``findings.finding_id``, so report-less findings are computable.
        reported_finding_ids = {
            str(report["finding_id"]) for report in reports
        }
        for finding in findings:
            finding_id = str(finding["finding_id"])
            if finding_id not in reported_finding_ids:
                gaps.append(
                    {
                        "type": "FINDING_WITHOUT_REPORT",
                        "id": finding_id,
                        "reason": "Finding has no drafted Report.",
                    }
                )
        # A recorded review is not necessarily a resolved one. These outcomes
        # explicitly request more work, so treating them as complete would hide
        # the stall the review itself identified. They stay separate from
        # FEATURE_REVIEW_PENDING, which means no review has been recorded.
        unresolved_review_outcomes = {
            "UNDERSTANDING_INVALID",
            "REQUIRES_FURTHER_INVESTIGATION",
        }
        for investigation in investigations.values():
            outcome = str(investigation.get("review_outcome") or "")
            if outcome in unresolved_review_outcomes:
                gaps.append(
                    {
                        "type": "REVIEW_UNRESOLVED",
                        "id": str(investigation["investigation_id"]),
                        "reason": (
                            f"Feature Review outcome {outcome} still requires work."
                        ),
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
