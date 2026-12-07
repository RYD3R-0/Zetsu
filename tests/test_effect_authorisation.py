"""Operation effect classification and escalating authorisation (DDR-07).

The decision: an operation is authorised by what it *does*, not by which verb it
uses, and the higher the potential for harm the more explicit the consent must be.

Three properties matter most here, and each is the reason for a specific test:

1. **Absence must not authorise.** An operation whose effect cannot be
   established is refused, never assumed safe. This is the same defect shape that
   DEF-051..066 closed elsewhere, applied to execution.
2. **Consent is not an override.** Scope, eligibility and policy are checked
   before approvals are counted, so no number of approvers can make a prohibited
   operation run.
3. **Approval binds to the exact request.** Consent given for one operation must
   not authorise a materially different one later.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule
from research_core.effect_authorisation import (
    EffectAuthoriser,
    EffectConfidence,
    EffectTier,
    MinimumHarmPlanner,
    classify_and_authorise,
    classify_effect,
)
from research_core.store import Store


class EffectClassificationTests(unittest.TestCase):
    def test_a_plain_read_is_read_only(self) -> None:
        assessment = classify_effect(method="GET", resource="/api/accounts/7")
        self.assertIs(assessment.tier, EffectTier.READ_ONLY)
        self.assertEqual(assessment.required_approvals, 0)

    def test_a_plain_write_is_state_changing(self) -> None:
        assessment = classify_effect(
            method="PATCH", resource="/api/profile", declared_intent="update bio"
        )
        self.assertIs(assessment.tier, EffectTier.STATE_CHANGING)
        self.assertEqual(assessment.required_approvals, 1)

    def test_deleting_an_account_is_destructive(self) -> None:
        assessment = classify_effect(
            method="DELETE", resource="/api/account", declared_intent="delete account"
        )
        self.assertIs(assessment.tier, EffectTier.DESTRUCTIVE)
        self.assertEqual(assessment.required_approvals, 2)

    def test_a_delete_of_a_low_impact_resource_is_only_state_changing(self) -> None:
        """Methods alone must not decide the tier, in either direction."""
        assessment = classify_effect(
            method="DELETE", resource="/api/saved-searches/12",
            declared_intent="remove saved search",
        )
        self.assertIs(assessment.tier, EffectTier.STATE_CHANGING)

    def test_a_read_verb_on_a_mutating_action_is_not_read_only(self) -> None:
        """The unsafe assumption this classification exists to prevent."""
        assessment = classify_effect(
            method="GET", resource="/api/admin/users/7", declared_intent="delete user"
        )
        self.assertIs(assessment.tier, EffectTier.STATE_CHANGING)
        self.assertIn("delete", assessment.destructive_signals)

    def test_a_declared_read_only_that_names_a_mutation_is_not_believed(self) -> None:
        assessment = classify_effect(
            method="POST", resource="/api/orders", declared_intent="purge order",
            declared_tier="READ_ONLY",
        )
        self.assertIsNot(assessment.tier, EffectTier.READ_ONLY)
        self.assertIn("contradicted", " ".join(assessment.reasons))

    def test_an_unknown_method_is_not_assumed_safe(self) -> None:
        assessment = classify_effect(method="PURGE", resource="/api/x")
        self.assertIs(assessment.confidence, EffectConfidence.UNKNOWN)
        self.assertIs(assessment.tier, EffectTier.STATE_CHANGING)

    def test_a_missing_method_is_not_assumed_safe(self) -> None:
        assessment = classify_effect(method="")
        self.assertIs(assessment.confidence, EffectConfidence.UNKNOWN)

    def test_an_invalid_declared_tier_is_refused(self) -> None:
        assessment = classify_effect(
            method="GET", resource="/x", declared_tier="PROBABLY_FINE"
        )
        self.assertIs(assessment.confidence, EffectConfidence.UNKNOWN)

    def test_a_declared_tier_is_honoured_when_consistent(self) -> None:
        assessment = classify_effect(
            method="POST", resource="/api/x", declared_tier="DESTRUCTIVE",
            rollback_plan="restore snapshot",
        )
        self.assertIs(assessment.tier, EffectTier.DESTRUCTIVE)
        self.assertIs(assessment.confidence, EffectConfidence.DECLARED)

    def test_classification_is_deterministic(self) -> None:
        first = classify_effect(method="POST", resource="/api/account")
        second = classify_effect(method="POST", resource="/api/account")
        self.assertEqual(first.to_dict(), second.to_dict())


class EffectAuthorisationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "effect-auth",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.authoriser = EffectAuthoriser(self.store)

    def _approve(self, fingerprint: str, approver: str) -> None:
        approval = self.store.create_approval(
            self.engagement_id,
            operation_id=None,
            operation_fingerprint=fingerprint,
            policy_version=1,
            request={"fingerprint": fingerprint},
        )
        self.store.decide_approval(
            str(approval["approval_id"]), approved=True, approver=approver
        )

    def _authorise(
        self,
        *,
        method: str,
        resource: str,
        fingerprint: str = "fp-1",
        policy_permitted: bool = True,
        declared_intent: str = "",
        rollback_plan: str = "",
    ):
        return classify_and_authorise(
            self.store,
            engagement_id=self.engagement_id,
            operation_fingerprint=fingerprint,
            method=method,
            resource=resource,
            declared_intent=declared_intent,
            rollback_plan=rollback_plan,
            policy_permitted=policy_permitted,
        )

    def test_a_read_only_operation_needs_no_approval(self) -> None:
        result = self._authorise(method="GET", resource="/api/accounts/1")
        self.assertTrue(result.permitted)

    def test_an_unknown_effect_is_refused(self) -> None:
        result = self._authorise(method="PURGE", resource="/api/x")
        self.assertFalse(result.permitted)
        self.assertIn("effect_unknown", result.reason)

    def test_policy_refusal_outranks_any_approval(self) -> None:
        """Consent is not an override: this is the ordering that matters."""
        fingerprint = "fp-policy"
        self._approve(fingerprint, "approver-1")
        self._approve(fingerprint, "approver-2")
        result = self._authorise(
            method="DELETE",
            resource="/api/account",
            declared_intent="delete account",
            fingerprint=fingerprint,
            policy_permitted=False,
            rollback_plan="restore from snapshot",
        )
        self.assertFalse(result.permitted)
        self.assertIn("policy_refused", result.reason)

    def test_a_state_change_without_approval_is_refused(self) -> None:
        result = self._authorise(
            method="PATCH",
            resource="/api/profile",
            declared_intent="update profile",
            rollback_plan="restore previous value",
        )
        self.assertFalse(result.permitted)
        self.assertIn("approvals_insufficient", result.reason)

    def test_a_state_change_without_a_rollback_plan_is_refused(self) -> None:
        self._approve("fp-1", "approver-1")
        result = self._authorise(
            method="PATCH", resource="/api/profile", declared_intent="update profile"
        )
        self.assertFalse(result.permitted)
        self.assertIn("rollback_plan_missing", result.reason)

    def test_a_state_change_proceeds_with_one_approval_and_a_plan(self) -> None:
        self._approve("fp-1", "approver-1")
        result = self._authorise(
            method="PATCH",
            resource="/api/profile",
            declared_intent="update profile",
            rollback_plan="restore previous value",
        )
        self.assertTrue(result.permitted)
        self.assertEqual(result.approvals_recorded, ("approver-1",))

    def test_a_destructive_operation_needs_two_distinct_approvers(self) -> None:
        self._approve("fp-1", "approver-1")
        result = self._authorise(
            method="DELETE",
            resource="/api/account",
            declared_intent="delete account",
            rollback_plan="restore from snapshot",
        )
        self.assertFalse(result.permitted)
        self.assertIn("2 distinct approver", result.reason)

    def test_one_approver_twice_does_not_satisfy_two_approvals(self) -> None:
        """Distinctness is the point; otherwise one person is two signatures."""
        self._approve("fp-1", "approver-1")
        self._approve("fp-1", "approver-1")
        result = self._authorise(
            method="DELETE",
            resource="/api/account",
            declared_intent="delete account",
            rollback_plan="restore from snapshot",
        )
        self.assertFalse(result.permitted)
        self.assertEqual(result.approvals_recorded, ("approver-1",))

    def test_a_destructive_operation_proceeds_with_two_distinct_approvers(
        self,
    ) -> None:
        self._approve("fp-1", "approver-1")
        self._approve("fp-1", "approver-2")
        result = self._authorise(
            method="DELETE",
            resource="/api/account",
            declared_intent="delete account",
            rollback_plan="restore from snapshot",
        )
        self.assertTrue(result.permitted)
        self.assertEqual(result.approvals_recorded, ("approver-1", "approver-2"))

    def test_approval_for_one_request_does_not_authorise_another(self) -> None:
        """The binding that stops blanket consent."""
        self._approve("fp-1", "approver-1")
        result = self._authorise(
            method="PATCH",
            resource="/api/profile",
            declared_intent="update profile",
            fingerprint="fp-DIFFERENT",
            rollback_plan="restore previous value",
        )
        self.assertFalse(result.permitted)
        self.assertIn("approvals_insufficient", result.reason)

    def test_the_requester_cannot_count_as_an_approver(self) -> None:
        """One person must not supply both signatures of the two-person rule."""
        self._approve("fp-1", "requester-1")
        self._approve("fp-1", "approver-2")
        result = classify_and_authorise(
            self.store,
            engagement_id=self.engagement_id,
            operation_fingerprint="fp-1",
            method="DELETE",
            resource="/api/account",
            declared_intent="delete account",
            rollback_plan="restore from snapshot",
            policy_permitted=True,
            requester="requester-1",
        )
        self.assertFalse(result.permitted)
        self.assertEqual(result.approvals_recorded, ("approver-2",))

    def test_a_consumed_approval_cannot_be_replayed(self) -> None:
        approval = self.store.create_approval(
            self.engagement_id,
            operation_id=None,
            operation_fingerprint="fp-1",
            policy_version=1,
            request={"fingerprint": "fp-1"},
        )
        approval_id = str(approval["approval_id"])
        self.store.decide_approval(approval_id, approved=True, approver="approver-1")
        self.store.consume_approval(
            approval_id, operation_fingerprint="fp-1", policy_version=1
        )
        result = self._authorise(
            method="PATCH",
            resource="/api/profile",
            declared_intent="update profile",
            rollback_plan="restore previous value",
        )
        self.assertFalse(result.permitted)
        self.assertIn("approvals_insufficient", result.reason)

    def test_an_approval_older_than_the_request_is_not_reused(self) -> None:
        """A standing historical approval must not authorise a new request."""
        self._approve("fp-1", "approver-1")
        result = classify_and_authorise(
            self.store,
            engagement_id=self.engagement_id,
            operation_fingerprint="fp-1",
            method="PATCH",
            resource="/api/profile",
            declared_intent="update profile",
            rollback_plan="restore previous value",
            policy_permitted=True,
            requested_at="2999-01-01T00:00:00+00:00",
        )
        self.assertFalse(result.permitted)

    def test_a_refusal_is_recorded_not_only_returned(self) -> None:
        classified = classify_effect(
            method="DELETE", resource="/api/account", declared_intent="delete account"
        )
        authorisation = self.authoriser.authorise(
            engagement_id=self.engagement_id,
            operation_fingerprint="fp-record",
            assessment=classified,
            policy_permitted=True,
        )
        self.assertFalse(authorisation.permitted)
        self.authoriser.record_authorisation(
            engagement_id=self.engagement_id,
            operation_id="op-1",
            authorisation=authorisation,
            request={"method": "DELETE"},
        )
        recorded = self.store.list_effect_authorisations(self.engagement_id)
        self.assertEqual(len(recorded), 1)
        self.assertFalse(recorded[0]["permitted"])
        self.assertEqual(recorded[0]["tier"], "DESTRUCTIVE")
        self.assertIn("approvals_insufficient", recorded[0]["reason"])


class MinimumHarmPlannerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.planner = MinimumHarmPlanner()

    def test_safer_strategies_are_ranked_first(self) -> None:
        ranked = self.planner.rank(
            ["DESTRUCTIVE_PROBE", "READ_ONLY_INFERENCE", "SYNTHETIC_RESOURCE"]
        )
        self.assertEqual(ranked[0], "SYNTHETIC_RESOURCE")
        self.assertEqual(ranked[-1], "DESTRUCTIVE_PROBE")

    def test_a_state_changing_strategy_is_not_recommended_without_authority(
        self,
    ) -> None:
        result = self.planner.recommend(
            ["STATE_CHANGING_PROBE"], may_state_change=False
        )
        self.assertIsNone(result["strategy"])
        self.assertTrue(result["stop_here"])

    def test_the_least_harmful_admissible_strategy_is_recommended(self) -> None:
        result = self.planner.recommend(
            ["STATE_CHANGING_PROBE", "RESEARCHER_CONTROLLED_ACCOUNT"],
            may_state_change=True,
        )
        self.assertEqual(result["strategy"], "RESEARCHER_CONTROLLED_ACCOUNT")
        self.assertFalse(result["stop_here"])

    def test_stopping_is_always_a_visible_option(self) -> None:
        result = self.planner.recommend(["READ_ONLY_INFERENCE"])
        self.assertIn("note", result)
        self.assertIn("available", result)

    def test_an_unknown_strategy_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self.planner.rank(["DO_SOMETHING_CLEVER"])




class EffectCliTests(unittest.TestCase):
    """The escalation model must be reachable and legible from a shell."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "effect-cli",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )

    def _run(self, argv: list[str]) -> tuple[int, str, str]:
        from contextlib import redirect_stderr, redirect_stdout
        from io import StringIO

        from research_core.cli import main

        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(argv + ["--data-dir", str(self.root)])
        return code, out.getvalue(), err.getvalue()

    def test_classify_reports_the_tier(self) -> None:
        code, out, _ = self._run(
            ["effect", "classify", "DELETE", "--resource", "/api/account",
             "--intent", "delete account"]
        )
        self.assertEqual(code, 0)
        self.assertIn("DESTRUCTIVE", out)
        self.assertIn('"required_approvals": 2', out)

    def test_authorise_refuses_a_destructive_operation_and_exits_nonzero(self) -> None:
        code, out, _ = self._run(
            [
                "effect", "authorise", self.engagement_id, "DELETE",
                "--resource", "/api/account", "--intent", "delete account",
                "--rollback-plan", "restore snapshot",
                "--fingerprint", "fp-cli-1",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("approvals_insufficient", out)

    def test_authorise_permits_a_read_only_operation(self) -> None:
        code, out, _ = self._run(
            [
                "effect", "authorise", self.engagement_id, "GET",
                "--resource", "/api/accounts/1", "--fingerprint", "fp-cli-2",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn('"permitted": true', out)

    def test_history_records_both_the_permit_and_the_refusal(self) -> None:
        self._run(
            ["effect", "authorise", self.engagement_id, "GET",
             "--resource", "/api/x", "--fingerprint", "fp-a"]
        )
        self._run(
            ["effect", "authorise", self.engagement_id, "DELETE",
             "--resource", "/api/account", "--intent", "delete account",
             "--fingerprint", "fp-b"]
        )
        code, out, _ = self._run(["effect", "history", self.engagement_id])
        self.assertEqual(code, 0)
        self.assertEqual(out.count('"authorisation_id"'), 2)
        self.assertIn('"permitted": false', out)

if __name__ == "__main__":
    unittest.main()
