"""Atomic multi-record Playbook provenance batch tests.

These cover all-or-nothing insertion for ``record_batch``: every request is
validated before the first INSERT, and any failure after an INSERT (integrity
recheck, vanished Evidence) rolls the whole write transaction back. They do not
cover later tampering, which is ``verify()``'s independent read-path concern.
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


class ProvenanceBatchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement("provenance-batch")
        self.engagement_id = str(engagement.engagement_id)
        self.test_plan_id = "test-plan-batch"
        self.test_attempt_id = "test-attempt-batch"
        self.operation_id = "operation-batch"
        self.content_hash = "a" * 64
        self.service = PlaybookProvenanceService(self.store)
        # The insert-time existence check is a direct SQL read on the write
        # connection, so the Evidence rows must genuinely exist; the store
        # lookup methods are still patched exactly as the single-record test
        # patches them.
        for evidence_id in (
            "evidence-batch-a",
            "evidence-batch-b",
            "evidence-single",
        ):
            self.store.register_evidence(
                evidence_id=evidence_id,
                engagement_id=self.engagement_id,
                artifact_path=f"artifacts/{evidence_id}.txt",
                sha256="0" * 64,
                byte_length=1,
                evidence_type="HTTP_EXCHANGE",
                metadata={"fixture": "provenance-batch"},
            )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _context(
        self, *, playbook_id: str = "PB-BATCH-01", step_order: int = 1
    ) -> PlaybookContext:
        return PlaybookContext(
            playbook_id=playbook_id,
            version=1,
            content_hash=self.content_hash,
            plan_step_order=step_order,
            instruction=f"Record step {step_order}.",
            source_reference="SRC-BATCH",
        )

    def _request(
        self,
        *,
        step_order: int = 1,
        evidence_id: str = "evidence-batch-a",
        context: PlaybookContext | None = None,
    ) -> dict[str, object]:
        return {
            "context": context
            if context is not None
            else self._context(step_order=step_order),
            "engagement_id": self.engagement_id,
            "test_plan_id": self.test_plan_id,
            "test_attempt_id": self.test_attempt_id,
            "operation_id": self.operation_id,
            "evidence_id": evidence_id,
            "claim_requirement": "claim",
            "verification_requirement": "verification",
        }

    def _count_rows(self) -> int:
        with self.store._connect() as connection:
            return int(
                connection.execute(
                    "SELECT COUNT(*) FROM playbook_evidence_provenance"
                ).fetchone()[0]
            )

    def test_batch_reports_every_failing_index(self) -> None:
        requests = [
            self._request(step_order=1, evidence_id="evidence-batch-a"),
            self._request(step_order=1, evidence_id="evidence-batch-b"),
        ]
        with (
            patch.object(self.store, "get_engagement", return_value=None),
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
            with self.assertRaises(ProvenanceRejected) as raised:
                self.service.record_batch(requests)
        self.assertIn("request 0", str(raised.exception))
        self.assertIn("request 1", str(raised.exception))
        self.assertEqual(self._count_rows(), 0)

    def test_batch_rejects_duplicate_evidence_and_step_binding(self) -> None:
        requests = [
            self._request(step_order=1, evidence_id="evidence-batch-a"),
            self._request(step_order=1, evidence_id="evidence-batch-a"),
        ]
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
        ):
            with self.assertRaises(ProvenanceRejected) as raised:
                self.service.record_batch(requests)
        self.assertIn("request 1", str(raised.exception))
        self.assertEqual(self._count_rows(), 0)

    def test_batch_inserts_all_records_in_one_transaction(self) -> None:
        requests = [
            self._request(step_order=1, evidence_id="evidence-batch-a"),
            self._request(step_order=2, evidence_id="evidence-batch-b"),
        ]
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
        ):
            rows = self.service.record_batch(requests)
        self.assertEqual(len(rows), 2)
        self.assertEqual([row["plan_step_order"] for row in rows], [1, 2])
        self.assertEqual(
            [row["evidence_id"] for row in rows],
            ["evidence-batch-a", "evidence-batch-b"],
        )
        self.assertEqual(self._count_rows(), 2)
        for row in rows:
            self.assertEqual(
                self.service.verify(str(row["provenance_id"]))["provenance_id"],
                row["provenance_id"],
            )

    def test_batch_rolls_back_everything_when_a_later_record_fails(self) -> None:
        requests = [
            self._request(step_order=1, evidence_id="evidence-batch-a"),
            self._request(step_order=2, evidence_id="evidence-batch-b"),
        ]
        # The first request's insert + reverify digests agree; the second
        # request inserts with one digest and reverifies with another, so it
        # fails after the first row was already written.
        good_insert = "0" * 64
        second_insert = "1" * 64
        second_reverify = "2" * 64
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
                side_effect=[
                    good_insert,
                    good_insert,
                    second_insert,
                    second_reverify,
                ],
            ) as digest,
        ):
            with self.assertRaises(ProvenanceRejected) as raised:
                self.service.record_batch(requests)
        self.assertEqual(
            str(raised.exception),
            "Playbook provenance integrity verification failed",
        )
        # Four digest calls prove the first row was inserted and reverified
        # before the second request failed; zero rows prove it rolled back.
        self.assertEqual(digest.call_count, 4)
        self.assertEqual(self._count_rows(), 0)

    def test_batch_validation_happens_before_writes(self) -> None:
        requests = [
            self._request(
                step_order=1,
                evidence_id="evidence-batch-a",
                context=self._context(playbook_id="PB-UNAPPROVED", step_order=1),
            ),
            self._request(step_order=2, evidence_id="evidence-batch-b"),
        ]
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
                side_effect=[
                    {
                        "status": "REVIEWED",
                        "integrity_ok": True,
                        "content_hash": self.content_hash,
                    },
                    {
                        "status": "APPROVED",
                        "integrity_ok": True,
                        "content_hash": self.content_hash,
                    },
                ],
            ),
        ):
            with self.assertRaises(ProvenanceRejected) as raised:
                self.service.record_batch(requests)
        self.assertIn("request 0", str(raised.exception))
        self.assertEqual(self._count_rows(), 0)

    def test_empty_batch_is_a_noop(self) -> None:
        with patch.object(
            self.store, "_connect", side_effect=AssertionError("no transaction")
        ):
            self.assertEqual(self.service.record_batch([]), [])
        self.assertEqual(self._count_rows(), 0)

    def test_single_record_still_works(self) -> None:
        context = self._context(step_order=1)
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
        ):
            record = self.service.record(
                context,
                engagement_id=self.engagement_id,
                test_plan_id=self.test_plan_id,
                test_attempt_id=self.test_attempt_id,
                operation_id=self.operation_id,
                evidence_id="evidence-single",
                claim_requirement="claim",
                verification_requirement="verification",
            )
            verified = self.service.verify(str(record["provenance_id"]))
        self.assertEqual(record["plan_step_order"], 1)
        self.assertEqual(verified["provenance_id"], record["provenance_id"])
        self.assertEqual(self._count_rows(), 1)


if __name__ == "__main__":
    unittest.main()
