"""SQL injection verification by boolean differential.

A single response cannot prove SQL injection: an error page or a row may be ordinary
behaviour. What distinguishes injection is that changing *only* the predicate changes
the result in a way the application's own logic cannot explain. These tests pin the
three verdicts and, importantly, the two ways a tempting positive must be refused:
when the control explains the difference, and when the baseline already matched.

The verifier is deliberately the least invasive form that produces evidence: no
`UNION` extraction, no time-based payload, nothing destructive.
"""
from __future__ import annotations

import unittest

from research_core.sql_verification import (
    SqlVerificationRefused,
    boolean_probes,
    verify_boolean_differential,
)


class ProbeTests(unittest.TestCase):
    def test_the_probes_share_a_baseline_value(self) -> None:
        probes = boolean_probes("widget")
        for key in ("true", "false", "control"):
            self.assertIn("widget", probes[key])

    def test_the_true_and_false_probes_differ_only_in_the_predicate(self) -> None:
        probes = boolean_probes("widget")
        self.assertEqual(
            probes["true"].replace("'1'='1", "X"),
            probes["false"].replace("'1'='2", "X"),
        )

    def test_nothing_destructive_is_sent(self) -> None:
        for value in boolean_probes("widget").values():
            for forbidden in ("DROP", "DELETE", "UPDATE", "INSERT", "SLEEP", "UNION"):
                self.assertNotIn(forbidden, value.upper())

    def test_an_empty_baseline_is_refused(self) -> None:
        with self.assertRaises(SqlVerificationRefused):
            boolean_probes("")


class VerdictTests(unittest.TestCase):
    def _verify(self, **kwargs) -> str:
        return verify_boolean_differential(**kwargs).verdict

    def test_predicate_dependent_behaviour_is_vulnerable(self) -> None:
        self.assertEqual(
            self._verify(
                baseline="<html>no such item</html>",
                true_response="<html>item: widget found and rendered</html>",
                false_response="<html>no results found at all</html>",
                control_response="<html>syntax error near AND</html>",
            ),
            "VULNERABLE",
        )

    def test_identical_results_are_not_vulnerable(self) -> None:
        self.assertEqual(
            self._verify(
                baseline="<html>item: widget</html>",
                true_response="<html>item: widget</html>",
                false_response="<html>item: widget</html>",
            ),
            "NOT_VULNERABLE",
        )

    def test_a_control_that_explains_the_difference_is_inconclusive(self) -> None:
        """The endpoint reacts to the quote, not to the predicate."""
        self.assertEqual(
            self._verify(
                baseline="<html>start page</html>",
                true_response="<html>item: widget found and rendered</html>",
                false_response="<html>a different page of content</html>",
                control_response="<html>item: widget found and rendered</html>",
            ),
            "INCONCLUSIVE",
        )

    def test_a_baseline_matching_one_polarity_is_inconclusive(self) -> None:
        """The difference may be the value rather than the predicate."""
        self.assertEqual(
            self._verify(
                baseline="<html>item: widget found and rendered</html>",
                true_response="<html>item: widget found and rendered</html>",
                false_response="<html>no results found at all</html>",
                control_response="<html>syntax error</html>",
            ),
            "INCONCLUSIVE",
        )

    def test_a_volatile_only_difference_is_not_evidence(self) -> None:
        """A nonce or token must not make two responses look materially different.

        The values here are long alphabetic strings on purpose: a numeric nonce
        would also be normalised by the digit rule, so the test would pass even if
        volatile-field stripping were removed entirely.
        """
        self.assertEqual(
            self._verify(
                baseline=(
                    "<html><body>csrf=zzzzqqqqwwwwvvvveeeerrrtttyyyy item page with real "
                    "content here</body></html>"
                ),
                true_response=(
                    "<html><body>csrf=nnnnmmmmllllkkkkssssdddfffff item page with real "
                    "content here</body></html>"
                ),
                false_response=(
                    "<html><body>csrf=rrrrssssttttuuuugggghhhhjjjj item page with real "
                    "content here</body></html>"
                ),
            ),
            "NOT_VULNERABLE",
        )

    def test_a_large_numeric_difference_is_not_evidence(self) -> None:
        self.assertEqual(
            self._verify(
                baseline="<html>item 100000</html>",
                true_response="<html>item 200000</html>",
                false_response="<html>item 300000</html>",
            ),
            "NOT_VULNERABLE",
        )

    def test_the_finding_separates_its_three_questions(self) -> None:
        finding = verify_boolean_differential(
            baseline="<html>a page</html>",
            true_response="<html>results for the item</html>",
            false_response="<html>no results found</html>",
            control_response="<html>syntax error near the input</html>",
        )
        self.assertTrue(finding.predicate_dependent)
        self.assertTrue(finding.true_differs_from_false)
        self.assertFalse(finding.control_explains_it)
        self.assertEqual(finding.subclass, "INJ-04")

    def test_a_non_string_response_is_refused(self) -> None:
        with self.assertRaises(SqlVerificationRefused):
            verify_boolean_differential(
                baseline="<html>a</html>",
                true_response=b"bytes",
                false_response="<html>b</html>",
            )

    def test_the_reason_states_what_was_observed_not_a_backend(self) -> None:
        """It cannot know the backend, so it must not claim to."""
        finding = verify_boolean_differential(
            baseline="<html>x</html>",
            true_response="<html>results for the item</html>",
            false_response="<html>no results found</html>",
            control_response="<html>syntax error</html>",
        )
        self.assertIn("predicate", finding.reason.lower())
        for backend in ("mysql", "postgres", "sqlite", "oracle", "mssql"):
            self.assertNotIn(backend, finding.reason.lower())


class ClaimDispatchTests(unittest.TestCase):
    """The SQL verifier is reachable from claim verification, not library-only.

    A verifier nothing calls is the disconnection this sweep kept finding, so the
    dispatch is asserted rather than assumed.
    """

    def setUp(self) -> None:
        import tempfile
        from pathlib import Path

        from research_core.domain import ScopeRule
        from research_core.factory import build_mock_system
        from research_core.store import Store

        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name)
        self.store = Store(root / "state.sqlite3")
        engagement = self.store.create_engagement(
            "sqli", [ScopeRule.from_origin("https://a.test", source_reference="t")]
        )
        self.engagement_id = engagement.engagement_id
        self.store.activate_engagement(
            self.engagement_id, f"ACTIVATE {self.engagement_id}"
        )
        self.engine = build_mock_system(self.store, root)["verification"]

    @staticmethod
    def _record(url: str, body: str) -> dict:
        return {
            "valid": True,
            "_payload": {
                "request": {"url": url, "method": "GET"},
                "response": {
                    "status": 200,
                    "headers": {"content-type": "text/html"},
                    "body": body,
                },
            },
        }

    def _mapping(self, baseline: str, true_body: str, false_body: str) -> dict:
        url = "https://a.test/search"
        return {
            "baseline": [self._record(url, baseline)],
            "alternate": [self._record(url, true_body)],
            "control": [self._record(url, false_body)],
            "mapped": [],
            "coverage_complete": True,
            "invalid_count": 0,
        }

    def _scope(self) -> dict:
        return {
            "dimensions": {"subclass_id": "INJ-04", "vulnerability_class": "INJECTION"},
            "coverage": {"endpoints": [{"path_template": "/search", "methods": ["GET"]}]},
        }

    def test_a_predicate_dependent_claim_confirms(self) -> None:
        result = self.engine._verify_sql_claim(
            scope=self._scope(),
            mapping=self._mapping(
                "<html>no such item</html>",
                "<html>item widget found and rendered</html>",
                "<html>no results found at all</html>",
            ),
        )
        self.assertEqual(result["verdict"], "VULNERABLE")
        self.assertTrue(result["confirms"])

    def test_identical_polarities_do_not_confirm(self) -> None:
        result = self.engine._verify_sql_claim(
            scope=self._scope(),
            mapping=self._mapping(
                "<html>item widget</html>",
                "<html>item widget</html>",
                "<html>item widget</html>",
            ),
        )
        self.assertFalse(result["confirms"])

    def test_a_missing_polarity_is_inconclusive(self) -> None:
        mapping = self._mapping("<html>a</html>", "<html>b</html>", "<html>c</html>")
        mapping["control"] = []
        result = self.engine._verify_sql_claim(scope=self._scope(), mapping=mapping)
        self.assertEqual(result["verdict"], "INCONCLUSIVE")
        self.assertFalse(result["confirms"])

    def test_the_injection_dispatch_routes_sql_claims_to_the_differential(self) -> None:
        """`_verify_injection_claim` must not answer a SQL claim by reflection."""
        result = self.engine._verify_injection_claim(
            scope=self._scope(),
            mapping=self._mapping(
                "<html>no such item</html>",
                "<html>item widget found and rendered</html>",
                "<html>no results found at all</html>",
            ),
        )
        self.assertIsNotNone(result)
        self.assertEqual(result["subclass"], "INJ-04")
