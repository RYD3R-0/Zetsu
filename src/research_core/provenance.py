"""Trusted step-level Playbook-to-Evidence provenance."""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass

from research_core.store import Store


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


class ProvenanceRejected(ValueError):
    pass


@dataclass(frozen=True)
class PlaybookContext:
    playbook_id: str
    version: int
    content_hash: str
    plan_step_order: int
    instruction: str
    source_reference: str
    source_snapshot_id: str = ""
    source_snapshot_sha256: str = ""

    def canonical(self, *, engagement_id: str, test_plan_id: str,
                  test_attempt_id: str, operation_id: str, evidence_id: str,
                  claim_requirement: str, verification_requirement: str) -> dict[str, object]:
        return {
            "engagement_id": engagement_id,
            "test_plan_id": test_plan_id,
            "test_attempt_id": test_attempt_id,
            "operation_id": operation_id,
            "evidence_id": evidence_id,
            "playbook_id": self.playbook_id,
            "playbook_version": self.version,
            "playbook_hash": self.content_hash,
            "plan_step_order": self.plan_step_order,
            "instruction": self.instruction,
            "source_reference": self.source_reference,
            "source_snapshot_id": self.source_snapshot_id,
            "source_snapshot_sha256": self.source_snapshot_sha256,
            "claim_requirement": claim_requirement,
            "verification_requirement": verification_requirement,
        }


def _digest(fields: dict[str, object]) -> str:
    return hashlib.sha256(
        json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


_BATCH_REQUEST_FIELDS = (
    "context",
    "engagement_id",
    "test_plan_id",
    "test_attempt_id",
    "operation_id",
    "evidence_id",
    "claim_requirement",
    "verification_requirement",
)


class PlaybookProvenanceService:
    def __init__(self, store: Store):
        self.store = store

    def record(
        self,
        context: PlaybookContext,
        *,
        engagement_id: str,
        test_plan_id: str,
        test_attempt_id: str,
        operation_id: str,
        evidence_id: str,
        claim_requirement: str,
        verification_requirement: str,
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ProvenanceRejected("Unknown provenance Engagement")
        evidence = self.store.get_evidence(evidence_id)
        if evidence is None or str(evidence["engagement_id"]) != engagement_id:
            raise ProvenanceRejected("Evidence ownership does not match provenance")
        plan = self.store.get_test_plan(test_plan_id)
        if plan is None or str(plan["engagement_id"]) != engagement_id:
            raise ProvenanceRejected("Test Plan ownership does not match provenance")
        attempt = self.store.get_test_attempt(test_attempt_id)
        if attempt is None or str(attempt["engagement_id"]) != engagement_id or str(attempt["test_plan_id"]) != test_plan_id:
            raise ProvenanceRejected("Test Attempt does not match Test Plan")
        operation = self.store.get_execution_operation(operation_id)
        if operation is None or str(operation["engagement_id"]) != engagement_id:
            raise ProvenanceRejected("Execution Operation ownership does not match provenance")
        with self.store._connect() as connection:
            from research_core.playbooks import PlaybookRegistry

            decoded = PlaybookRegistry(self.store).get_version(
                context.playbook_id, context.version
            )
            if decoded is None:
                raise ProvenanceRejected("Playbook version does not exist")
            if decoded["status"] != "APPROVED" or not decoded["integrity_ok"]:
                raise ProvenanceRejected(
                    "Playbook version is not an approved trusted version"
                )
            if str(decoded["content_hash"]) != context.content_hash:
                raise ProvenanceRejected("Playbook provenance hash does not match")
            if context.source_snapshot_id:
                snapshot = connection.execute(
                    "SELECT content_sha256, source_id FROM playbook_source_snapshots "
                    "WHERE snapshot_id = ?",
                    (context.source_snapshot_id,),
                ).fetchone()
                if snapshot is None or str(snapshot["content_sha256"]) != context.source_snapshot_sha256:
                    raise ProvenanceRejected("Source snapshot provenance does not match")
                # The source snapshot registry is global reference data, not
                # Engagement-scoped; the recorded snapshot hash binding above is
                # the integrity control.
        fields = context.canonical(
            engagement_id=engagement_id,
            test_plan_id=test_plan_id,
            test_attempt_id=test_attempt_id,
            operation_id=operation_id,
            evidence_id=evidence_id,
            claim_requirement=claim_requirement,
            verification_requirement=verification_requirement,
        )
        digest = _digest(fields)
        provenance_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO playbook_evidence_provenance
                    (provenance_id, engagement_id, test_plan_id, test_attempt_id,
                     operation_id, evidence_id, playbook_id, playbook_version,
                     playbook_hash, plan_step_order, instruction, source_reference,
                     source_snapshot_id, source_snapshot_sha256, claim_requirement,
                     verification_requirement, provenance_sha256, state, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                """,
                (
                    provenance_id, engagement_id, test_plan_id, test_attempt_id,
                    operation_id, evidence_id, context.playbook_id, context.version,
                    context.content_hash, context.plan_step_order, context.instruction,
                    context.source_reference, context.source_snapshot_id,
                    context.source_snapshot_sha256, claim_requirement,
                    verification_requirement, digest,
                    _now(),
                ),
            )
            row = connection.execute(
                "SELECT * FROM playbook_evidence_provenance WHERE provenance_id = ?",
                (provenance_id,),
            ).fetchone()
            # Mirror verify()'s canonical field projection while still inside
            # the write transaction so a failed check rolls the INSERT back.
            stored_fields = {
                "engagement_id": row["engagement_id"],
                "test_plan_id": row["test_plan_id"],
                "test_attempt_id": row["test_attempt_id"],
                "operation_id": row["operation_id"],
                "evidence_id": row["evidence_id"],
                "playbook_id": row["playbook_id"],
                "playbook_version": row["playbook_version"],
                "playbook_hash": row["playbook_hash"],
                "plan_step_order": row["plan_step_order"],
                "instruction": row["instruction"],
                "source_reference": row["source_reference"],
                "source_snapshot_id": row["source_snapshot_id"],
                "source_snapshot_sha256": row["source_snapshot_sha256"],
                "claim_requirement": row["claim_requirement"],
                "verification_requirement": row["verification_requirement"],
            }
            if _digest(stored_fields) != row["provenance_sha256"]:
                raise ProvenanceRejected(
                    "Playbook provenance integrity verification failed"
                )
            evidence_present = connection.execute(
                "SELECT evidence_id FROM evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
            if evidence_present is None:
                raise ProvenanceRejected("Provenance Evidence no longer exists")
        return dict(row)

    def record_batch(
        self, requests: list[dict[str, object]]
    ) -> list[dict[str, object]]:
        """Insert and verify several provenance records in ONE write transaction.

        Each request carries the same keyword arguments ``record`` accepts plus
        the ``context`` object: {"context", "engagement_id", "test_plan_id",
        "test_attempt_id", "operation_id", "evidence_id", "claim_requirement",
        "verification_requirement"}. Either every record is inserted and
        verified, or none is.

        Ownership and binding preconditions are checked for every request
        before any INSERT; all failures are collected and reported by request
        index (the first failing precondition within one request is reported
        and its later checks are skipped). Playbook approval, content-hash, and
        source-snapshot checks run inside the write transaction, still before
        the first INSERT, so they observe the same locked state as the writes.
        """
        if not isinstance(requests, list):
            raise ProvenanceRejected("Provenance batch must be a list")
        if not requests:
            return []

        failures: list[str] = []
        prepared: list[tuple[int, dict[str, object]]] = []
        bindings: dict[tuple[str, int], int] = {}
        for index, request in enumerate(requests):
            if not isinstance(request, dict):
                failures.append(f"request {index}: expected a mapping")
                continue
            missing = [
                name for name in _BATCH_REQUEST_FIELDS if name not in request
            ]
            if missing:
                failures.append(
                    f"request {index}: missing {', '.join(missing)}"
                )
                continue
            unexpected = sorted(set(request) - set(_BATCH_REQUEST_FIELDS))
            if unexpected:
                failures.append(
                    f"request {index}: unexpected {', '.join(unexpected)}"
                )
                continue
            context = request["context"]
            if not isinstance(context, PlaybookContext):
                failures.append(
                    f"request {index}: context must be a PlaybookContext"
                )
                continue
            non_text = [
                name
                for name in _BATCH_REQUEST_FIELDS
                if name != "context" and not isinstance(request[name], str)
            ]
            if non_text:
                failures.append(
                    f"request {index}: expected text for {', '.join(non_text)}"
                )
                continue

            engagement_id = str(request["engagement_id"])
            test_plan_id = str(request["test_plan_id"])
            test_attempt_id = str(request["test_attempt_id"])
            operation_id = str(request["operation_id"])
            evidence_id = str(request["evidence_id"])

            problem = ""
            if self.store.get_engagement(engagement_id) is None:
                problem = "Unknown provenance Engagement"
            else:
                evidence = self.store.get_evidence(evidence_id)
                if (
                    evidence is None
                    or str(evidence["engagement_id"]) != engagement_id
                ):
                    problem = "Evidence ownership does not match provenance"
            if not problem:
                plan = self.store.get_test_plan(test_plan_id)
                if plan is None or str(plan["engagement_id"]) != engagement_id:
                    problem = "Test Plan ownership does not match provenance"
            if not problem:
                attempt = self.store.get_test_attempt(test_attempt_id)
                if (
                    attempt is None
                    or str(attempt["engagement_id"]) != engagement_id
                    or str(attempt["test_plan_id"]) != test_plan_id
                ):
                    problem = "Test Attempt does not match Test Plan"
            if not problem:
                operation = self.store.get_execution_operation(operation_id)
                if (
                    operation is None
                    or str(operation["engagement_id"]) != engagement_id
                ):
                    problem = "Execution Operation ownership does not match provenance"
            if problem:
                failures.append(f"request {index}: {problem}")
                continue

            binding = (evidence_id, context.plan_step_order)
            if binding in bindings:
                failures.append(
                    f"request {index}: duplicate evidence/playbook-step binding "
                    f"already used by request {bindings[binding]}"
                )
                continue
            bindings[binding] = index
            prepared.append((index, request))

        if failures:
            raise ProvenanceRejected(
                "Provenance batch validation failed: " + "; ".join(failures)
            )

        rows: list[dict[str, object]] = []
        # One immediate transaction covers every INSERT, re-read, integrity
        # check, and evidence-existence check below. Any raised failure exits
        # the context manager, which rolls the whole batch back.
        with self.store._connect(immediate=True) as connection:
            from research_core.playbooks import PlaybookRegistry

            registry = PlaybookRegistry(self.store)
            failures = []
            for index, request in prepared:
                context = request["context"]
                if not isinstance(context, PlaybookContext):
                    # Already checked above; keeps the transaction type-safe.
                    raise ProvenanceRejected(
                        f"request {index}: context must be a PlaybookContext"
                    )
                decoded = registry.get_version(
                    context.playbook_id, context.version
                )
                problem = ""
                if decoded is None:
                    problem = "Playbook version does not exist"
                elif (
                    decoded["status"] != "APPROVED"
                    or not decoded["integrity_ok"]
                ):
                    problem = (
                        "Playbook version is not an approved trusted version"
                    )
                elif str(decoded["content_hash"]) != context.content_hash:
                    problem = "Playbook provenance hash does not match"
                elif context.source_snapshot_id:
                    snapshot = connection.execute(
                        "SELECT content_sha256, source_id FROM playbook_source_snapshots "
                        "WHERE snapshot_id = ?",
                        (context.source_snapshot_id,),
                    ).fetchone()
                    if (
                        snapshot is None
                        or str(snapshot["content_sha256"])
                        != context.source_snapshot_sha256
                    ):
                        problem = "Source snapshot provenance does not match"
                if not problem and connection.execute(
                    "SELECT provenance_id FROM playbook_evidence_provenance "
                    "WHERE evidence_id = ? AND plan_step_order = ?",
                    (str(request["evidence_id"]), context.plan_step_order),
                ).fetchone() is not None:
                    problem = (
                        "Provenance already recorded for this evidence and "
                        "playbook step"
                    )
                if problem:
                    failures.append(f"request {index}: {problem}")
            if failures:
                raise ProvenanceRejected(
                    "Provenance batch validation failed: " + "; ".join(failures)
                )

            for index, request in prepared:
                context = request["context"]
                if not isinstance(context, PlaybookContext):
                    raise ProvenanceRejected(
                        f"request {index}: context must be a PlaybookContext"
                    )
                engagement_id = str(request["engagement_id"])
                test_plan_id = str(request["test_plan_id"])
                test_attempt_id = str(request["test_attempt_id"])
                operation_id = str(request["operation_id"])
                evidence_id = str(request["evidence_id"])
                claim_requirement = str(request["claim_requirement"])
                verification_requirement = str(
                    request["verification_requirement"]
                )
                fields = context.canonical(
                    engagement_id=engagement_id,
                    test_plan_id=test_plan_id,
                    test_attempt_id=test_attempt_id,
                    operation_id=operation_id,
                    evidence_id=evidence_id,
                    claim_requirement=claim_requirement,
                    verification_requirement=verification_requirement,
                )
                digest = _digest(fields)
                provenance_id = str(uuid.uuid4())
                connection.execute(
                    """
                    INSERT INTO playbook_evidence_provenance
                        (provenance_id, engagement_id, test_plan_id, test_attempt_id,
                         operation_id, evidence_id, playbook_id, playbook_version,
                         playbook_hash, plan_step_order, instruction, source_reference,
                         source_snapshot_id, source_snapshot_sha256, claim_requirement,
                         verification_requirement, provenance_sha256, state, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?)
                    """,
                    (
                        provenance_id, engagement_id, test_plan_id,
                        test_attempt_id, operation_id, evidence_id,
                        context.playbook_id, context.version,
                        context.content_hash, context.plan_step_order,
                        context.instruction, context.source_reference,
                        context.source_snapshot_id,
                        context.source_snapshot_sha256, claim_requirement,
                        verification_requirement, digest, _now(),
                    ),
                )
                row = connection.execute(
                    "SELECT * FROM playbook_evidence_provenance "
                    "WHERE provenance_id = ?",
                    (provenance_id,),
                ).fetchone()
                # Mirror verify()'s canonical field projection while still
                # inside the write transaction so a failed check rolls the
                # whole batch back.
                stored_fields = {
                    "engagement_id": row["engagement_id"],
                    "test_plan_id": row["test_plan_id"],
                    "test_attempt_id": row["test_attempt_id"],
                    "operation_id": row["operation_id"],
                    "evidence_id": row["evidence_id"],
                    "playbook_id": row["playbook_id"],
                    "playbook_version": row["playbook_version"],
                    "playbook_hash": row["playbook_hash"],
                    "plan_step_order": row["plan_step_order"],
                    "instruction": row["instruction"],
                    "source_reference": row["source_reference"],
                    "source_snapshot_id": row["source_snapshot_id"],
                    "source_snapshot_sha256": row["source_snapshot_sha256"],
                    "claim_requirement": row["claim_requirement"],
                    "verification_requirement": row["verification_requirement"],
                }
                if _digest(stored_fields) != row["provenance_sha256"]:
                    raise ProvenanceRejected(
                        "Playbook provenance integrity verification failed"
                    )
                evidence_present = connection.execute(
                    "SELECT evidence_id FROM evidence WHERE evidence_id = ?",
                    (evidence_id,),
                ).fetchone()
                if evidence_present is None:
                    raise ProvenanceRejected(
                        "Provenance Evidence no longer exists"
                    )
                rows.append(dict(row))
        return rows

    def verify(self, provenance_id: str) -> dict[str, object]:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM playbook_evidence_provenance WHERE provenance_id = ?",
                (provenance_id,),
            ).fetchone()
        if row is None:
            raise KeyError("Playbook provenance does not exist")
        item = dict(row)
        fields = {
            "engagement_id": item["engagement_id"],
            "test_plan_id": item["test_plan_id"],
            "test_attempt_id": item["test_attempt_id"],
            "operation_id": item["operation_id"],
            "evidence_id": item["evidence_id"],
            "playbook_id": item["playbook_id"],
            "playbook_version": item["playbook_version"],
            "playbook_hash": item["playbook_hash"],
            "plan_step_order": item["plan_step_order"],
            "instruction": item["instruction"],
            "source_reference": item["source_reference"],
            "source_snapshot_id": item["source_snapshot_id"],
            "source_snapshot_sha256": item["source_snapshot_sha256"],
            "claim_requirement": item["claim_requirement"],
            "verification_requirement": item["verification_requirement"],
        }
        if _digest(fields) != item["provenance_sha256"]:
            raise ProvenanceRejected("Playbook provenance integrity verification failed")
        if self.store.get_evidence(str(item["evidence_id"])) is None:
            raise ProvenanceRejected("Provenance Evidence no longer exists")
        return item

    def list_for_evidence(self, evidence_id: str) -> list[dict[str, object]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM playbook_evidence_provenance WHERE evidence_id = ? "
                "ORDER BY plan_step_order",
                (evidence_id,),
            ).fetchall()
        return [dict(row) for row in rows]

def playbook_contexts(plan_coverage: dict[str, object]) -> list[PlaybookContext]:
    if not isinstance(plan_coverage, dict):
        return []
    steps = plan_coverage.get("playbook_plan", {}).get("steps", [])
    versions = {
        f"{item['playbook_id']}:{item['version']}": item.get("content_hash")
        for item in plan_coverage.get("playbook_versions", [])
        if isinstance(item, dict)
    }
    sources = {}
    for source in plan_coverage.get("playbook_sources", []):
        if isinstance(source, dict):
            sources[str(source.get("source_id", ""))] = {
                "reference": str(source.get("reference", "")),
                "snapshot_id": str(source.get("snapshot_id", "")),
                "snapshot_sha256": str(source.get("content_sha256", "")),
            }
    contexts = []
    for step in steps:
        if not isinstance(step, dict):
            continue
        playbook_id = str(step.get("playbook_id", ""))
        version = int(step.get("version", 0))
        source_reference = ""
        snapshot_id = ""
        snapshot_hash = ""
        source = sources.get(playbook_id)
        if source is not None:
            source_reference = source["reference"]
            snapshot_id = source["snapshot_id"]
            snapshot_hash = source["snapshot_sha256"]
        contexts.append(
            PlaybookContext(
                playbook_id=playbook_id,
                version=version,
                content_hash=str(versions.get(f"{playbook_id}:{version}", "")),
                plan_step_order=int(step.get("order", 0)),
                instruction=str(step.get("instruction", "")),
                source_reference=source_reference,
                source_snapshot_id=snapshot_id,
                source_snapshot_sha256=snapshot_hash,
            )
        )
    return contexts
