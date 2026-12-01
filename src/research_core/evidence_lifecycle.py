"""Evidence retention lifecycle metadata.

Raw Evidence is immutable, so retention is represented as explicit lifecycle
state and export eligibility rather than silent deletion. Applying a lifecycle
state changes metadata only; artifacts and hashes remain verifiable.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from research_core.evidence_manifest import EvidenceManifest
from research_core.store import EvidenceStore, Store

_ALLOWED_STATES = {"ACTIVE", "RETENTION_ELIGIBLE", "HELD", "EXPORTED"}


class EvidenceLifecycle:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        manifest: EvidenceManifest | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.manifest = manifest or EvidenceManifest(store)

    def plan_retention(
        self,
        engagement_id: str,
        *,
        older_than_days: int,
        now: datetime | None = None,
    ) -> dict[str, object]:
        if older_than_days < 0:
            raise ValueError("Retention age must not be negative")
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Retention Engagement does not exist")
        reference = now or datetime.now(timezone.utc)
        cutoff = reference - timedelta(days=older_than_days)
        items = []
        for evidence in self.store.list_evidence(engagement_id):
            lifecycle = self.store.get_evidence_lifecycle(str(evidence["evidence_id"]))
            if lifecycle is not None and lifecycle["state"] in {"HELD"}:
                continue
            captured = datetime.fromisoformat(str(evidence["captured_at"]))
            if captured.tzinfo is None:
                captured = captured.replace(tzinfo=timezone.utc)
            if captured <= cutoff:
                items.append(
                    {
                        "evidence_id": evidence["evidence_id"],
                        "captured_at": evidence["captured_at"],
                        "byte_length": evidence["byte_length"],
                        "current_state": (
                            lifecycle["state"] if lifecycle is not None else "ACTIVE"
                        ),
                    }
                )
        return {
            "engagement_id": engagement_id,
            "older_than_days": older_than_days,
            "eligible": items,
            "eligible_bytes": sum(int(item["byte_length"]) for item in items),
            "deletion_performed": False,
            "note": (
                "Retention planning is metadata-only. Raw Evidence is immutable; "
                "lifecycle states must be reviewed before any future deletion policy."
            ),
        }

    def set_state(
        self,
        evidence_id: str,
        *,
        state: str,
        rationale: str,
    ) -> dict[str, object]:
        if state not in _ALLOWED_STATES:
            raise ValueError("Unsupported Evidence lifecycle state")
        if not rationale.strip():
            raise ValueError("Evidence lifecycle rationale is required")
        evidence = self.store.get_evidence(evidence_id)
        if evidence is None:
            raise KeyError("Evidence does not exist")
        self.store.set_evidence_lifecycle(
            evidence_id,
            engagement_id=str(evidence["engagement_id"]),
            state=state,
            rationale=rationale,
        )
        return self.store.get_evidence_lifecycle(evidence_id)  # type: ignore[return-value]

    def export_package(
        self,
        engagement_id: str,
        output_path: Path,
    ) -> dict[str, object]:
        manifest_path = self.manifest.export(engagement_id, output_path)
        return {
            "manifest": str(manifest_path),
            "engagement_id": engagement_id,
            "raw_content_included": False,
        }
