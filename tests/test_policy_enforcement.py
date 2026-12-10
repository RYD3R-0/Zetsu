"""The reviewed policy is enforced, not merely parsed and displayed.

`program_policy` reads a policy and `live_transport` sends a request. This module
is the composition that makes the reading govern the sending. The tests are
organised by which constraint they exercise, because the failure modes differ:
scope is about *where*, headers about *what accompanies*, rate about *how often*.

The rate tests are the most important. An in-memory counter would pass them and
still be useless: it resets on restart and is per-process, which in the case that
matters is indistinguishable from no limit at all. They count from the store.
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from research_core.domain import ScopeRule, ScopeStatus, parse_target_url
from research_core.policy import classify_scope_status
from research_core.policy_enforcement import (
    PolicyEnforcer,
    PolicyViolation,
    parse_rate_limit,
)
from research_core.program_policy import ProgramPolicyIngestor
from research_core.store import Store

_POLICY = """# Acme

## In scope
- api.acme.example.com
- www.acme.example.com

## Out of scope
- admin.acme.example.com

## Rules
- Only GET and HEAD requests are permitted
- 3 requests per minute
- You must include header: X-Acme-Research
"""


class PolicyEnforcementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "enforcement",
            [ScopeRule.from_origin("https://app.example.test", source_reference="t")],
        )
        self.engagement_id = engagement.engagement_id
        self.ingestor = ProgramPolicyIngestor(self.store)
        self.enforcer = PolicyEnforcer(self.store)
        self._policy_id = None

    def _review(self, text: str = _POLICY) -> None:
        policy = self.ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Acme",
            source_reference="https://acme.example/policy",
            text=text,
        )
        self._policy_id = policy["policy_id"]
        self.ingestor.review(
            self._policy_id,
            reviewer="researcher-1",
            role="RESEARCHER",
            rationale="Reviewed.",
        )

    def _authorise(self, **overrides):
        arguments = dict(
            host="api.acme.example.com",
            method="GET",
            origin="https://api.acme.example.com",
            headers=(("X-Acme-Research", "zetsu"),),
        )
        arguments.update(overrides)
        self.enforcer.authorise(self.engagement_id, **arguments)

    # -- scope -------------------------------------------------------------
    def test_an_unreviewed_policy_authorises_nothing(self) -> None:
        self.ingestor.ingest(
            engagement_id=self.engagement_id,
            program_name="Acme",
            source_reference="u",
            text=_POLICY,
        )
        with self.assertRaises(PolicyViolation) as caught:
            self._authorise()
        self.assertIn("no reviewed program policy", str(caught.exception))

    def test_an_in_scope_host_with_the_required_header_is_permitted(self) -> None:
        self._review()
        self._authorise()

    def test_an_excluded_host_is_refused(self) -> None:
        self._review()
        with self.assertRaises(PolicyViolation) as caught:
            self._authorise(host="admin.acme.example.com")
        self.assertIn("excluded", str(caught.exception))

    def test_an_unlisted_host_is_refused(self) -> None:
        self._review()
        with self.assertRaises(PolicyViolation):
            self._authorise(host="unlisted.example.com")

    def test_a_method_the_policy_forbids_is_refused(self) -> None:
        self._review()
        with self.assertRaises(PolicyViolation) as caught:
            self._authorise(method="DELETE")
        self.assertIn("DELETE", str(caught.exception))

    def test_head_is_permitted_because_the_policy_lists_it(self) -> None:
        """A parser bug once extracted only GET here, denying the HEAD it allowed."""
        self._review()
        self._authorise(method="HEAD")

    # -- headers -----------------------------------------------------------
    def test_a_missing_required_header_is_refused_before_dispatch(self) -> None:
        self._review()
        with self.assertRaises(PolicyViolation) as caught:
            self._authorise(headers=())
        message = str(caught.exception)
        self.assertIn("X-Acme-Research", message)
        self.assertIn("was not sent", message)

    def test_a_required_header_is_matched_case_insensitively(self) -> None:
        self._review()
        self._authorise(headers=(("x-acme-research", "zetsu"),))

    def test_an_unrelated_header_does_not_satisfy_the_requirement(self) -> None:
        self._review()
        with self.assertRaises(PolicyViolation):
            self._authorise(headers=(("X-Other", "1"),))

    # -- rate --------------------------------------------------------------
    def test_the_rate_limit_stops_at_the_stated_count(self) -> None:
        self._review()
        for _ in range(3):
            self._authorise()
            self.enforcer.record_request(
                self.engagement_id, origin="https://api.acme.example.com"
            )
        with self.assertRaises(PolicyViolation) as caught:
            self._authorise()
        self.assertIn("rate limit reached", str(caught.exception))

    def test_the_rate_window_survives_a_restart(self) -> None:
        """A counter in memory would reset here, which is the same as no limit."""
        self._review()
        for _ in range(3):
            self._authorise()
            self.enforcer.record_request(
                self.engagement_id, origin="https://api.acme.example.com"
            )
        reopened = PolicyEnforcer(Store(self.store.database_path))
        with self.assertRaises(PolicyViolation):
            reopened.authorise(
                self.engagement_id,
                host="api.acme.example.com",
                method="GET",
                origin="https://api.acme.example.com",
                headers=(("X-Acme-Research", "zetsu"),),
            )

    def test_the_rate_window_is_per_origin(self) -> None:
        """Exhausting one host must not block another."""
        self._review()
        for _ in range(3):
            self._authorise()
            self.enforcer.record_request(
                self.engagement_id, origin="https://api.acme.example.com"
            )
        self._authorise(
            host="www.acme.example.com", origin="https://www.acme.example.com"
        )

    def test_a_policy_without_a_rate_limit_never_refuses_on_rate(self) -> None:
        self._review(
            "## In scope\n- api.acme.example.com\n## Rules\n- Only GET is permitted\n"
        )
        for _ in range(10):
            self._authorise(headers=())
            self.enforcer.record_request(
                self.engagement_id, origin="https://api.acme.example.com"
            )

    # -- parsing -----------------------------------------------------------
    def test_rate_limits_parse_from_the_units_a_policy_uses(self) -> None:
        self.assertEqual(parse_rate_limit("60 per minute").count, 60)
        self.assertEqual(parse_rate_limit("60 per minute").seconds, 60)
        self.assertEqual(parse_rate_limit("1 per second").seconds, 1)
        self.assertEqual(parse_rate_limit("1000 per hour").seconds, 3600)

    def test_a_non_rate_string_is_not_invented_into_a_limit(self) -> None:
        self.assertIsNone(parse_rate_limit("be sensible about load"))
        self.assertIsNone(parse_rate_limit("0 per minute"))

    def test_enforcement_holds_no_sender(self) -> None:
        """The enforcer decides; it must not be able to send."""
        for attribute in ("sender", "transport", "permit_authority"):
            self.assertFalse(hasattr(self.enforcer, attribute))


class ScopeClassificationTests(unittest.TestCase):
    """RA02: an empty rule set is unresolved, never an unstated exclusion."""

    def test_no_rules_is_unresolved_not_out_of_scope(self) -> None:
        target = parse_target_url("https://api.acme.example.com/")
        self.assertIs(
            classify_scope_status([], target), ScopeStatus.SCOPE_UNRESOLVED
        )

    def test_an_included_rule_is_in_scope(self) -> None:
        rule = ScopeRule.from_origin(
            "https://api.acme.example.com", source_reference="test"
        )
        target = parse_target_url("https://api.acme.example.com/v1")
        self.assertIs(classify_scope_status([rule], target), ScopeStatus.IN_SCOPE)

    def test_an_exclusion_wins_over_an_inclusion(self) -> None:
        included = ScopeRule.from_origin(
            "https://acme.example.com", source_reference="test"
        )
        excluded = ScopeRule.from_origin(
            "https://admin.acme.example.com", source_reference="test"
        ).as_exclusion()
        target = parse_target_url("https://admin.acme.example.com/")
        self.assertIs(
            classify_scope_status([included, excluded], target),
            ScopeStatus.OUT_OF_SCOPE,
        )

    def test_a_target_no_rule_mentions_is_out_of_scope_not_unresolved(self) -> None:
        rule = ScopeRule.from_origin(
            "https://api.acme.example.com", source_reference="test"
        )
        target = parse_target_url("https://elsewhere.example.com/")
        self.assertIs(
            classify_scope_status([rule], target), ScopeStatus.OUT_OF_SCOPE
        )
