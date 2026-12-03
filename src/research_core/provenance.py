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
                    "SELECT content_sha256, source_id, engagement_id FROM playbook_source_snapshots "
                    "WHERE snapshot_id = ?",
                    (context.source_snapshot_id,),
                ).fetchone()
                if snapshot is None or str(snapshot["content_sha256"]) != context.source_snapshot_sha256:
                    raise ProvenanceRejected("Source snapshot provenance does not match")
                if snapshot["engagement_id"] not in (None, "", engagement_id):
                    raise ProvenanceRejected("Source snapshot belongs to another Engagement")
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
        return dict(row)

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
