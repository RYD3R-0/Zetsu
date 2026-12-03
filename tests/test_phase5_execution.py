"""Phase 5 WP-07 execution and Evidence hardening tests."""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.domain import OperationClass, OperationIntent, ScopeRule
from research_core.evidence_backup import EvidenceBackup
from research_core.execution import ExecutionEngine, MockRuntime
from research_core.factory import build_mock_system
from research_core.store import Store


class ExecutionEvidenceHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "phase5-execution",
            [
                ScopeRule.from_origin(
                    "https://app.example.test", source_reference="phase5 execution"
                )
            ],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id,
            f"ACTIVATE {self.engagement.engagement_id}",
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Phase 5 Execution Program",
            platform="local-fixture",
            source_reference="phase5 execution",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.session = self.store.create_account_session(
            self.engagement.engagement_id,
            label="account-a",
            role="USER",
            tenant="tenant-a",
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _intent(self, path: str = "/api/rest/accounts/account-a", **kwargs):
        return OperationIntent(
            self.engagement.engagement_id,
            kwargs.get("method", "GET"),
            f"https://app.example.test{path}",
            kwargs.get("operation_class", OperationClass.READ_ONLY),
            "Phase 5 execution hardening fixture.",
            account_context="account-a",
            session_id=str(self.session["session_id"]),
            request_headers=kwargs.get("headers", ()),
            protocol=kwargs.get("protocol", ""),
        )

    def test_execution_records_capability_broker_and_classification(self) -> None:
        result = self.system["execution"].execute(
            self._intent(), runtime_key="rest_api"
        )
        self.assertEqual(result.status.value, "COMPLETED")
        operation = self.store.get_execution_operation(result.operation_id)
        self.assertEqual(operation["operation_class"], "READ_ONLY")
        events = self.store.get_execution_events(result.operation_id)
        started = [
            json.loads(str(event["details_json"]))
            for event in events
            if event["to_status"] == "STARTED"
        ][0]
        self.assertTrue(started["capability_id"])
        self.assertTrue(started["broker_permit_id"])
        self.assertTrue(started["egress_permit_id"])
        self.assertTrue(result.evidence_sha256)

    def test_runtime_failure_preserves_error_evidence(self) -> None:
        engine = ExecutionEngine(
            self.store,
            self.system["evidence"],
            self.system["gateway"],
            MockRuntime(fail=True),
            broker_required=False,
        )
        result = engine.execute(self._intent("/health"))
        self.assertEqual(result.status.value, "EXECUTION_ERROR")
        self.assertTrue(result.evidence_id)
        raw = self.system["evidence"].read_verified(
            str(result.evidence_id),
            accessor="phase5-test",
            purpose="execution-error-review",
        )
        payload = json.loads(raw)
        self.assertIn("runtime_error", payload)

    def test_evidence_restore_missing_does_not_overwrite(self) -> None:
        result = self.system["execution"].execute(
            self._intent(), runtime_key="rest_api"
        )
        evidence_id = str(result.evidence_id)
        backup = EvidenceBackup(self.store, self.system["evidence"])
        path = self.root / "phase5-backup.zetsu"
        backup.backup(
            self.engagement.engagement_id,
            path,
            passphrase="phase5-backup-passphrase",
        )
        record = self.store.get_evidence(evidence_id)
        artifact = self.system["evidence"].root / str(record["artifact_path"])
        artifact.unlink()
        recovered = backup.restore_missing(
            path,
            passphrase="phase5-backup-passphrase",
            target_engagement_id=self.engagement.engagement_id,
        )
        self.assertEqual(recovered["restored"], 1)
        self.assertFalse(recovered["overwrites_permitted"])
        self.assertEqual(
            recovered["restored_entries"][0]["original_evidence_id"], evidence_id
        )
        self.assertEqual(
            recovered["restored_entries"][0]["restore_outcome"], "RESTORED"
        )
        again = backup.restore_missing(
            path,
            passphrase="phase5-backup-passphrase",
            target_engagement_id=self.engagement.engagement_id,
        )
        self.assertEqual(again["restored"], 0)
        self.assertEqual(again["conflicts"], [])

    def test_invalid_engagement_state_blocks_execution(self) -> None:
        self.store.pause_engagement(
            self.engagement.engagement_id, reason="phase5 execution pause"
        )
        result = self.system["execution"].execute(
            self._intent(), runtime_key="rest_api"
        )
        self.assertEqual(result.status.value, "BLOCKED_BY_POLICY")
        self.assertIn(
            "not active", result.policy_decision.reason.lower()
        )


if __name__ == "__main__":
    unittest.main()
