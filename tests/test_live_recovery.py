"""Recovery is rehearsed without a target, before it is ever needed.

Decision 4 required the rollback procedure to be documented and tested before
activation, and warned against treating a rollback plan as proof that an
operation is reversible. These tests rehearse each step against real store state
and confirm that the procedure itself cannot send anything.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.live_recovery import LiveRecovery
from research_core.store import Store


class LiveRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "recovery",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.recovery = LiveRecovery(self.store)
        self._counter = 0

    def _operation(self) -> str:
        from research_core.domain import OperationClass as _OC
        from research_core.domain import PolicyOutcome
        from research_core.domain import ExecutionStatus

        self._counter += 1
        operation_id = f"recovery-op-{self._counter}"
        self.store.record_execution(
            operation_id=operation_id,
            intent={
                "engagement_id": self.engagement_id,
                "method": "GET",
                "url": "https://target.example.com/api/items",
                "operation_class": _OC.READ_ONLY.value,
                "purpose": "recovery fixture",
            },
            status=ExecutionStatus.PREPARED,
            policy_outcome=PolicyOutcome.ALLOW,
            reason="recovery fixture",
            evidence_id=None,
        )
        return operation_id

    # -- step 1: stop new work -------------------------------------------
    def test_a_dry_run_does_not_change_state(self) -> None:
        """The procedure must be rehearsable on a live system."""
        active = self.recovery.stop_new_work(
            self.engagement_id, reason="rehearsal", dry_run=True
        )
        self.assertFalse(active)
        self.assertFalse(self.store.is_global_kill_switch_active())

    def test_a_real_run_engages_the_kill_switch(self) -> None:
        active = self.recovery.stop_new_work(
            self.engagement_id, reason="incident", dry_run=False
        )
        self.assertTrue(active)
        self.assertTrue(self.store.is_global_kill_switch_active())
        self.assertIn("incident", self.store.global_kill_switch_reason())

    def test_a_reason_is_required(self) -> None:
        with self.assertRaises(ValueError):
            self.recovery.stop_new_work(self.engagement_id, reason="   ")

    # -- step 2: reconcile in-flight work --------------------------------
    def test_an_in_flight_operation_is_reported(self) -> None:
        operation_id = self._operation()
        self.assertIn(operation_id, self.recovery.in_flight(self.engagement_id))

    def test_a_terminal_operation_is_not_reported_as_in_flight(self) -> None:
        operation_id = self._operation()
        self.recovery.reconcile_operation(
            operation_id=operation_id,
            disposition="OUTCOME_UNKNOWN",
            rationale="researcher could not establish whether it landed",
        )
        self.assertNotIn(operation_id, self.recovery.in_flight(self.engagement_id))

    def test_reconciliation_records_the_disposition(self) -> None:
        operation_id = self._operation()
        result = self.recovery.reconcile_operation(
            operation_id=operation_id,
            disposition="NEVER_SENT",
            rationale="the sender refused before connecting",
        )
        self.assertEqual(result["disposition"], "NEVER_SENT")
        operation = self.store.get_execution_operation(operation_id)
        self.assertEqual(operation["execution_status"], "RECOVERY_REQUIRED")

    def test_an_unknown_outcome_is_a_legitimate_disposition(self) -> None:
        """Forcing a guess is how a system asserts an effect it never observed."""
        operation_id = self._operation()
        result = self.recovery.reconcile_operation(
            operation_id=operation_id,
            disposition="OUTCOME_UNKNOWN",
            rationale="timeout; the request may have reached the target",
        )
        self.assertEqual(result["disposition"], "OUTCOME_UNKNOWN")

    def test_an_unknown_disposition_is_refused(self) -> None:
        operation_id = self._operation()
        with self.assertRaises(ValueError):
            self.recovery.reconcile_operation(
                operation_id=operation_id,
                disposition="PROBABLY_FINE",
                rationale="guess",
            )

    def test_reconciling_an_already_terminal_operation_is_refused(self) -> None:
        """Silently doing nothing would leave work unaccounted for."""
        operation_id = self._operation()
        self.recovery.reconcile_operation(
            operation_id=operation_id,
            disposition="NEVER_SENT",
            rationale="first pass",
        )
        with self.assertRaises(ValueError) as caught:
            self.recovery.reconcile_operation(
                operation_id=operation_id,
                disposition="NEVER_SENT",
                rationale="second pass",
            )
        self.assertIn("already terminal", str(caught.exception))

    def test_a_missing_operation_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.recovery.reconcile_operation(
                operation_id="does-not-exist",
                disposition="NEVER_SENT",
                rationale="fixture",
            )

    # -- step 3: discard the transport -----------------------------------
    def test_discarding_reports_whether_the_transport_was_poisoned(self) -> None:
        class Healthy:
            _poisoned_reason = None

        class Poisoned:
            _poisoned_reason = "timed out"

        self.assertFalse(self.recovery.discard_transport(Healthy()))
        self.assertTrue(self.recovery.discard_transport(Poisoned()))
        self.assertTrue(self.recovery.discard_transport(None))

    # -- step 4: restore the safe state ----------------------------------
    def test_restore_reports_a_still_engaged_switch_as_residual(self) -> None:
        self.recovery.stop_new_work(
            self.engagement_id, reason="incident", dry_run=False
        )
        report = self.recovery.restore_safe_state()
        self.assertFalse(report.switch_restored)
        self.assertTrue(report.residual_risk)

    def test_restore_confirms_the_safe_state_when_the_switch_is_off(self) -> None:
        report = self.recovery.restore_safe_state()
        self.assertTrue(report.switch_restored)
        self.assertEqual(len(report.steps), 4)

    def test_the_report_always_states_that_recovery_is_not_reversibility(
        self,
    ) -> None:
        """Decision 4's explicit warning, pinned so it cannot be dropped."""
        report = self.recovery.restore_safe_state()
        joined = " ".join(report.residual_risk)
        self.assertIn("not proof that an operation is reversible", joined)

    def test_recovery_cannot_send_anything(self) -> None:
        """The procedure holds no sender, transport or permit authority."""
        for attribute in ("sender", "transport", "permit_authority"):
            self.assertFalse(
                hasattr(self.recovery, attribute),
                f"recovery must not hold a {attribute}",
            )
