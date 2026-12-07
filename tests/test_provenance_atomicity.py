"""Regression test for atomic Playbook provenance insert and verification.

This covers insert+verification atomicity: a failed insert-time integrity
check must roll back the row rather than leaving it persisted. It does not
cover later tampering, which is verify()'s independent read-path concern.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from research_core.playbooks import PlaybookRegistry
from research_core.provenance import (
    PlaybookContext,
    PlaybookProvenanceService,
    ProvenanceRejected,
)
from research_core.store import Store
import research_core.provenance as provenance_module


class ProvenanceAtomicityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement_id = "engagement-atomic"
        self.test_plan_id = "test-plan-atomic"
        self.test_attempt_id = "test-attempt-atomic"
        self.operation_id = "operation-atomic"
        self.evidence_id = "evidence-atomic"
        self.content_hash = "a" * 64
        self.context = PlaybookContext(
            playbook_id="PB-ATOMIC-01",
            version=1,
            content_hash=self.content_hash,
            plan_step_order=1,
            instruction="Record the baseline response.",
            source_reference="SRC-ATOMIC",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_failed_insert_time_verification_rolls_back_row(self) -> None:
        service = PlaybookProvenanceService(self.store)
        insert_digest = "0" * 64
        reverify_digest = "1" * 64
        with (
            patch.object(self.store, "get_engagement", return_value=object()),
            patch.object(
                self.store,
                "get_evidence",
                return_value={"engagement_id": self.engagement_id},
            ),
            patch.object(
                self.store,
                "get_test_plan",
                return_value={"engagement_id": self.engagement_id},
            ),
            patch.object(
                self.store,
                "get_test_attempt",
                return_value={
                    "engagement_id": self.engagement_id,
                    "test_plan_id": self.test_plan_id,
                },
            ),
            patch.object(
                self.store,
                "get_execution_operation",
                return_value={"engagement_id": self.engagement_id},
            ),
            patch.object(
                PlaybookRegistry,
                "get_version",
                return_value={
                    "status": "APPROVED",
                    "integrity_ok": True,
                    "content_hash": self.content_hash,
                },
            ),
            patch.object(
                provenance_module,
                "_digest",
                side_effect=[insert_digest, reverify_digest],
            ) as digest,
        ):
            with self.assertRaises(ProvenanceRejected) as raised:
                service.record(
                    self.context,
                    engagement_id=self.engagement_id,
                    test_plan_id=self.test_plan_id,
                    test_attempt_id=self.test_attempt_id,
                    operation_id=self.operation_id,
                    evidence_id=self.evidence_id,
                    claim_requirement="claim",
                    verification_requirement="verification",
                )
        self.assertEqual(
            str(raised.exception),
            "Playbook provenance integrity verification failed",
        )
        self.assertEqual(digest.call_count, 2)
        with self.store._connect() as connection:
            count = connection.execute(
                "SELECT COUNT(*) FROM playbook_evidence_provenance"
            ).fetchone()[0]
        self.assertEqual(count, 0)


class SourceSnapshotProvenanceTests(unittest.TestCase):
    """Provenance recording against a real, non-Engagement-scoped snapshot."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.registry = PlaybookRegistry(self.store)
        self.registry.seed_sources()
        engagement = self.store.create_engagement("snapshot-provenance")
        self.engagement_id = str(engagement.engagement_id)
        self.test_plan_id = "test-plan-snapshot"
        self.content_hash = "b" * 64
        self.snapshot = self.registry.add_source_snapshot(
            source_id="SRC-OWASP-WSTG",
            version="test-v1",
            section="s1",
            content="authored summary text",
            review_state="UNREVIEWED",
            provenance="test",
        )
        self.service = PlaybookProvenanceService(self.store)

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _context(self, *, snapshot_sha256: str) -> PlaybookContext:
        return PlaybookContext(
            playbook_id="PB-SNAPSHOT-01",
            version=1,
            content_hash=self.content_hash,
            plan_step_order=1,
            instruction="Record the baseline response.",
            source_reference="SRC-OWASP-WSTG",
            source_snapshot_id=str(self.snapshot["snapshot_id"]),
            source_snapshot_sha256=snapshot_sha256,
        )

    def _register_evidence(self, evidence_id: str) -> None:
        self.store.register_evidence(
            evidence_id=evidence_id,
            engagement_id=self.engagement_id,
            artifact_path=f"artifacts/{evidence_id}.txt",
            sha256="0" * 64,
            byte_length=1,
            evidence_type="HTTP_EXCHANGE",
            metadata={"fixture": "snapshot-provenance"},
        )

    def test_record_binds_real_source_snapshot_and_rejects_hash_mismatch(self) -> None:
        ok_evidence = "evidence-snapshot-ok"
        bad_evidence = "evidence-snapshot-bad"
        self._register_evidence(ok_evidence)
        self._register_evidence(bad_evidence)
        attempt_plan = self.test_plan_id
        with (
            patch.object(self.store, "get_engagement", return_value=object()),
            patch.object(
                self.store,
                "get_evidence",
                return_value={"engagement_id": self.engagement_id},
            ),
            patch.object(
                self.store,
                "get_test_plan",
                return_value={"engagement_id": self.engagement_id},
            ),
            patch.object(
                self.store,
                "get_test_attempt",
                return_value={
                    "engagement_id": self.engagement_id,
                    "test_plan_id": attempt_plan,
                },
            ),
            patch.object(
                self.store,
                "get_execution_operation",
                return_value={"engagement_id": self.engagement_id},
            ),
            patch.object(
                PlaybookRegistry,
                "get_version",
                return_value={
                    "status": "APPROVED",
                    "integrity_ok": True,
                    "content_hash": self.content_hash,
                },
            ),
        ):
            record = self.service.record(
                self._context(
                    snapshot_sha256=str(self.snapshot["content_sha256"])
                ),
                engagement_id=self.engagement_id,
                test_plan_id=attempt_plan,
                test_attempt_id="test-attempt-snapshot",
                operation_id="operation-snapshot",
                evidence_id=ok_evidence,
                claim_requirement="claim",
                verification_requirement="verification",
            )
            self.assertEqual(record["plan_step_order"], 1)
            self.assertEqual(
                record["source_snapshot_id"], str(self.snapshot["snapshot_id"])
            )
            verified = self.service.verify(str(record["provenance_id"]))
            self.assertEqual(
                verified["provenance_id"], record["provenance_id"]
            )

            with self.assertRaises(ProvenanceRejected) as raised:
                self.service.record(
                    self._context(snapshot_sha256="0" * 64),
                    engagement_id=self.engagement_id,
                    test_plan_id=attempt_plan,
                    test_attempt_id="test-attempt-snapshot-bad",
                    operation_id="operation-snapshot-bad",
                    evidence_id=bad_evidence,
                    claim_requirement="claim",
                    verification_requirement="verification",
                )
        self.assertEqual(
            str(raised.exception),
            "Source snapshot provenance does not match",
        )


if __name__ == "__main__":
    unittest.main()
