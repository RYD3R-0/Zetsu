"""The lab-only P5 control plane: approval, no replay, reset, kill switch.

These tests exercise the executor against the deterministic synthetic workflow.
They do not enable a live transport and make no network call. The point is the
ordering the readiness plan requires before any state-changing class exists:
approval bound to a fingerprint, single execution, reset and re-read, and a kill
switch that stops the effect.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest import mock

from research_core.domain import ScopeRule
from research_core.effect_execution import EffectExecutionRefused, LabEffectExecutor
from research_core.stateful_mock import StatefulMockDomain
from research_core.store import Store

_ORIGIN = "https://app.example.test"
_RESOURCE = "order-account-a-1"
_ACTION_URL = f"http://127.0.0.1/api/orders/{_RESOURCE}/pay"


class LabEffectExecutionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = Store(Path(self.temporary.name) / "state.sqlite3")
        engagement = self.store.create_engagement(
            "lab effect",
            [ScopeRule.from_origin(_ORIGIN, source_reference="local fixture")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.policy_version = int(
            self.store.get_engagement(self.engagement_id).policy_version
        )
        self.domain = StatefulMockDomain(self.store)
        self.domain.seed_engagement(self.engagement_id)
        self.executor = LabEffectExecutor(self.store, self.domain)

    def _approval(
        self,
        fingerprint: str = "fp-1",
        *,
        policy_version: int | None = None,
        request: dict | None = None,
        ttl_seconds: int = 900,
    ) -> str:
        approval = self.store.create_approval(
            self.engagement_id,
            operation_id=None,
            operation_fingerprint=fingerprint,
            policy_version=(
                self.policy_version if policy_version is None else policy_version
            ),
            request=request or {"action": "pay", "resource": _RESOURCE},
            ttl_seconds=ttl_seconds,
        )
        self.store.decide_approval(str(approval["approval_id"]), approved=True)
        return str(approval["approval_id"])

    def _execute(self, fingerprint: str = "fp-1", approval_id: str | None = None):
        return self.executor.execute(
            engagement_id=self.engagement_id,
            approval_id=approval_id or self._approval(fingerprint),
            operation_fingerprint=fingerprint,
            action="pay",
            resource_id=_RESOURCE,
            action_url=_ACTION_URL,
        )

    def test_an_approved_effect_is_observed_reset_and_re_read(self) -> None:
        before = self.domain.get_resource(self.engagement_id, _RESOURCE)
        execution = self._execute()
        self.assertEqual(execution["state"], "ROLLED_BACK")
        self.assertEqual(int(execution["effect_observed"]), 1)
        self.assertEqual(int(execution["restored"]), 1)
        self.assertEqual(execution["before_hash"], execution["restored_hash"])
        self.assertNotEqual(execution["before_hash"], execution["after_hash"])
        after = self.domain.get_resource(self.engagement_id, _RESOURCE)
        self.assertEqual(after["state"], before["state"])
        self.assertEqual(after["data"], before["data"])
        self.assertEqual(after["version"], before["version"])
        self.assertEqual(after["state"], "created")
        approval = self.store.get_approval(str(execution["approval_id"]))
        self.assertEqual(approval["state"], "CONSUMED")

    def test_no_approval_refuses_before_any_state_change(self) -> None:
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id="missing",
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        resource = self.domain.get_resource(self.engagement_id, _RESOURCE)
        self.assertEqual(resource["state"], "created")
        self.assertEqual(self.store.list_effect_executions(self.engagement_id), [])

    def test_an_approval_for_another_operation_is_refused(self) -> None:
        with self.assertRaises(EffectExecutionRefused):
            self._execute(fingerprint="fp-1", approval_id=self._approval("fp-2"))
        self.assertEqual(
            self.domain.get_resource(self.engagement_id, _RESOURCE)["state"],
            "created",
        )

    def test_the_same_operation_is_not_executed_twice(self) -> None:
        first = self._execute()
        with self.assertRaises(EffectExecutionRefused) as raised:
            self._execute(fingerprint="fp-1", approval_id=self._approval("fp-1"))
        self.assertIn("already executed", raised.exception.reason)
        self.assertEqual(raised.exception.execution["execution_id"], first["execution_id"])
        self.assertEqual(len(self.store.list_effect_executions(self.engagement_id)), 1)
        self.assertEqual(
            self.domain.get_resource(self.engagement_id, _RESOURCE)["state"],
            "created",
        )

    def test_the_kill_switch_refuses_the_effect(self) -> None:
        self.store.set_global_kill_switch(True, reason="test stop")
        with self.assertRaises(EffectExecutionRefused) as raised:
            self._execute()
        self.assertIn("kill switch", raised.exception.reason)
        self.assertEqual(self.store.list_effect_executions(self.engagement_id), [])
        self.store.set_global_kill_switch(
            False,
            reason="test resume",
            confirmation="DISABLE GLOBAL KILL SWITCH",
        )

    def test_a_failed_reset_is_recovery_required_and_not_replayed(self) -> None:
        approval = self._approval("fp-1")
        with mock.patch.object(
            self.domain, "reset_engagement", side_effect=RuntimeError("reset failed")
        ):
            execution = self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        self.assertEqual(execution["state"], "RECOVERY_REQUIRED")
        self.assertEqual(int(execution["restored"]), 0)
        self.assertIn("reset_failed", execution["reason"])
        # The synthetic state is left as the effect found it for human review, not
        # silently replayed.
        self.domain.reset_engagement(self.engagement_id)
        with self.assertRaises(EffectExecutionRefused):
            self._execute(fingerprint="fp-1", approval_id=self._approval("fp-1"))

    def test_a_mismatched_action_url_is_refused(self) -> None:
        approval = self._approval("fp-1")
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="cancel",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        self.assertEqual(self.store.get_approval(approval)["state"], "APPROVED")

    def test_an_approval_for_another_action_is_refused(self) -> None:
        approval = self.store.create_approval(
            self.engagement_id,
            operation_id=None,
            operation_fingerprint="fp-1",
            policy_version=1,
            request={"action": "cancel", "resource": _RESOURCE},
        )
        self.store.decide_approval(str(approval["approval_id"]), approved=True)
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=str(approval["approval_id"]),
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        self.assertEqual(
            self.store.get_approval(str(approval["approval_id"]))["state"],
            "APPROVED",
        )

    def test_the_started_row_exists_before_the_effect(self) -> None:
        seen: dict[str, object] = {}
        original = self.domain.apply_workflow

        def spy(intent, **kwargs):
            row = self.store.get_effect_execution_by_fingerprint(
                self.engagement_id, "fp-1"
            )
            seen["state"] = row["state"] if row else None
            seen["before_hash"] = row["before_hash"] if row else ""
            return original(intent, **kwargs)

        with mock.patch.object(self.domain, "apply_workflow", side_effect=spy):
            execution = self._execute()
        self.assertEqual(seen["state"], "STARTED")
        self.assertEqual(seen["before_hash"], execution["before_hash"])

    def test_an_effect_exception_is_recovery_required(self) -> None:
        with mock.patch.object(
            self.domain, "apply_workflow", side_effect=RuntimeError("boom")
        ):
            execution = self._execute()
        self.assertEqual(execution["state"], "RECOVERY_REQUIRED")
        self.assertEqual(int(execution["effect_observed"]), 0)
        self.assertEqual(int(execution["restored"]), 1)
        self.assertIn("effect_raised", execution["reason"])

    def test_a_post_effect_read_failure_is_recovery_required(self) -> None:
        original = self.domain.get_resource
        calls = {"count": 0}

        def flaky(engagement_id: str, resource_id: str):
            calls["count"] += 1
            if calls["count"] == 2:
                raise RuntimeError("read failed")
            return original(engagement_id, resource_id)

        with mock.patch.object(self.domain, "get_resource", side_effect=flaky):
            execution = self._execute()
        self.assertEqual(execution["state"], "RECOVERY_REQUIRED")
        self.assertEqual(int(execution["restored"]), 1)
        self.assertIn("effect_raised", execution["reason"])

    def test_begin_is_atomic_on_a_duplicate_fingerprint(self) -> None:
        first = self.store.begin_effect_execution(
            self.engagement_id,
            approval_id=self._approval("fp-1"),
            operation_fingerprint="fp-1",
            policy_version=self.policy_version,
            action="pay",
            resource_id=_RESOURCE,
            before_hash="hash",
        )
        second_approval = self._approval("fp-1")
        with self.assertRaises(ValueError):
            self.store.begin_effect_execution(
                self.engagement_id,
                approval_id=second_approval,
                operation_fingerprint="fp-1",
                policy_version=1,
                action="pay",
                resource_id=_RESOURCE,
                before_hash="hash",
            )
        self.assertEqual(len(self.store.list_effect_executions(self.engagement_id)), 1)
        self.assertEqual(
            self.store.get_effect_execution(str(first["execution_id"]))["state"],
            "STARTED",
        )
        # The failed transaction must not leave the second approval consumed.
        self.assertEqual(
            self.store.get_approval(second_approval)["state"], "APPROVED"
        )

    def test_a_non_synthetic_domain_is_refused(self) -> None:
        with self.assertRaises(TypeError):
            LabEffectExecutor(self.store, domain=object())  # type: ignore[arg-type]

    def test_an_effect_that_does_not_change_state_is_no_effect(self) -> None:
        approval = self._approval(
            "fp-1", request={"action": "refund", "resource": _RESOURCE}
        )
        execution = self.executor.execute(
            engagement_id=self.engagement_id,
            approval_id=approval,
            operation_fingerprint="fp-1",
            action="refund",
            resource_id=_RESOURCE,
            action_url=f"http://127.0.0.1/api/orders/{_RESOURCE}/refund",
        )
        self.assertEqual(execution["state"], "NO_EFFECT")
        self.assertEqual(int(execution["effect_observed"]), 0)
        self.assertEqual(int(execution["restored"]), 1)

    def test_an_expired_approval_is_refused_every_time(self) -> None:
        import time

        approval = self._approval("fp-1", ttl_seconds=1)
        time.sleep(1.1)
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        self.assertEqual(self.store.list_effect_executions(self.engagement_id), [])

    def test_a_non_loopback_action_url_is_refused(self) -> None:
        approval = self._approval("fp-1")
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=f"https://app.example.test/orders/{_RESOURCE}/pay",
            )
        self.assertEqual(self.store.get_approval(approval)["state"], "APPROVED")

    def test_an_approval_without_an_action_or_resource_is_refused(self) -> None:
        approval = self._approval("fp-1", request={"note": "unbound"})
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        self.assertEqual(self.store.get_approval(approval)["state"], "APPROVED")

    def test_a_stale_policy_version_is_refused(self) -> None:
        approval = self._approval("fp-1", policy_version=0)
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )
        self.assertEqual(self.store.list_effect_executions(self.engagement_id), [])

    def test_a_consumed_approval_is_refused(self) -> None:
        approval = self._approval("fp-1")
        self.store.consume_approval(
            approval,
            operation_fingerprint="fp-1",
            policy_version=self.policy_version,
        )
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id=_RESOURCE,
                action_url=_ACTION_URL,
            )

    def test_a_finish_failure_leaves_a_visible_row_without_raising(self) -> None:
        with mock.patch.object(
            self.store,
            "finish_effect_execution",
            side_effect=ValueError("finish failed"),
        ):
            execution = self._execute()
        self.assertEqual(execution["state"], "STARTED")
        self.assertEqual(
            len(self.store.list_effect_executions(self.engagement_id)), 1
        )

    def test_an_inactive_engagement_is_refused(self) -> None:
        self.store.pause_engagement(self.engagement_id, reason="test pause")
        with self.assertRaises(EffectExecutionRefused):
            self._execute()
        self.assertEqual(self.store.list_effect_executions(self.engagement_id), [])

    def test_a_missing_resource_is_refused_without_spending_the_approval(self) -> None:
        approval = self._approval("fp-1")
        with self.assertRaises(EffectExecutionRefused):
            self.executor.execute(
                engagement_id=self.engagement_id,
                approval_id=approval,
                operation_fingerprint="fp-1",
                action="pay",
                resource_id="order-missing",
                action_url="http://127.0.0.1/api/orders/order-missing/pay",
            )
        self.assertEqual(self.store.get_approval(approval)["state"], "APPROVED")
        self.assertEqual(self.store.list_effect_executions(self.engagement_id), [])


if __name__ == "__main__":
    unittest.main()
