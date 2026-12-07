"""Synthetic class fixtures must prove their control actually blocks.

Before this guard, every class fixture reported the vulnerable observation:
`SyntheticClassRuntime` was constructed with `secure=False`, the orchestrator
sent no `X-Mock-Control` header, and the evidence mapper only recognised the
`baseline` and `alternate-account` variations. A full sweep therefore produced
32 CONFIRMED and 0 DISPROVEN, and a broken control would still have confirmed a
conclusion.

These tests pin the three parts of the fix:

1. the fixture scope declares a `control` condition for both conclusions,
2. the orchestrator runs a third, secure-control pass, and
3. classification refuses to conclude when that control does not block.
"""
from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from research_core.claim_integrity import (
    _conditions_match,
    synthetic_class_claim_scope,
    validate_claim_scope,
)
from research_core.domain import ScopeRule
from research_core.entities import ReconDepth
from research_core.factory import build_mock_system
from research_core.store import Store


def _exchange(
    variation: str, account: str, *, vulnerable: bool, blocked: bool
) -> dict[str, object]:
    """A mapped evidence record shaped as ``_conditions_match`` expects."""
    return {
        "_payload": {
            "request": {
                "method": "GET",
                "variation": variation,
                "account_context": account,
            },
            "response": {
                "status": 200,
                "body": json.dumps(
                    {
                        "class_key": "sql_injection",
                        "observed": True,
                        "vulnerable": vulnerable,
                        "blocked": blocked,
                    }
                ),
            },
        },
        "valid": True,
    }


def _mapping(*, baseline, alternate, control_vulnerable, control_blocked, with_control=True):
    mapping = {
        "baseline": [_exchange("baseline", "account-a", vulnerable=baseline, blocked=not baseline)],
        "alternate": [
            _exchange("alternate-account", "account-b", vulnerable=alternate, blocked=not alternate)
        ],
        "coverage_complete": True,
    }
    if with_control:
        mapping["control"] = [
            _exchange(
                "secure-control",
                "account-b",
                vulnerable=control_vulnerable,
                blocked=control_blocked,
            )
        ]
    return mapping


class FixtureControlConditionTests(unittest.TestCase):
    def test_scope_requires_control_for_both_conclusions(self) -> None:
        for class_key in ("sql_injection", "reflected_xss", "ssrf"):
            scope = synthetic_class_claim_scope(
                feature_name="Fixture feature", class_key=class_key
            )
            self.assertTrue(validate_claim_scope(scope)["precise"], class_key)
            for conclusion in ("CONFIRMED", "DISPROVEN"):
                control = scope["conclusion_conditions"][conclusion].get("control")
                self.assertIsInstance(control, dict, f"{class_key}/{conclusion}")
                self.assertEqual(control["request.variation"], "secure-control")
                self.assertIs(control["response.body.blocked"], True)
                self.assertIs(control["response.body.vulnerable"], False)


class FixtureControlClassificationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.scope = synthetic_class_claim_scope(
            feature_name="Fixture feature", class_key="sql_injection"
        )
        self.conditions = self.scope["conclusion_conditions"]

    def test_vulnerable_with_blocking_control_confirms(self) -> None:
        mapping = _mapping(
            baseline=True, alternate=True, control_vulnerable=False, control_blocked=True
        )
        self.assertTrue(_conditions_match(mapping, self.conditions["CONFIRMED"]))

    def test_broken_control_cannot_confirm(self) -> None:
        """The load-bearing assertion: a non-blocking control invalidates the run."""
        mapping = _mapping(
            baseline=True, alternate=True, control_vulnerable=True, control_blocked=False
        )
        self.assertFalse(_conditions_match(mapping, self.conditions["CONFIRMED"]))

    def test_missing_control_cannot_confirm(self) -> None:
        mapping = _mapping(
            baseline=True,
            alternate=True,
            control_vulnerable=False,
            control_blocked=True,
            with_control=False,
        )
        self.assertFalse(_conditions_match(mapping, self.conditions["CONFIRMED"]))

    def test_secure_with_blocking_control_is_disproven(self) -> None:
        mapping = _mapping(
            baseline=False, alternate=False, control_vulnerable=False, control_blocked=True
        )
        self.assertTrue(_conditions_match(mapping, self.conditions["DISPROVEN"]))

    def test_broken_control_cannot_disprove(self) -> None:
        mapping = _mapping(
            baseline=False, alternate=False, control_vulnerable=True, control_blocked=False
        )
        self.assertFalse(_conditions_match(mapping, self.conditions["DISPROVEN"]))

    def test_disproven_is_reachable(self) -> None:
        """Guards against the old positive-only harness."""
        mapping = _mapping(
            baseline=False, alternate=False, control_vulnerable=False, control_blocked=True
        )
        self.assertTrue(
            _conditions_match(mapping, self.conditions["DISPROVEN"]),
            "DISPROVEN must be reachable when the control blocks and access is denied",
        )

    def test_non_fixture_scope_does_not_require_control(self) -> None:
        """REST/GraphQL/auth scopes carry no control condition and are unchanged."""
        from research_core.claim_integrity import access_control_claim_scope

        scope = access_control_claim_scope(
            feature_name="REST feature",
            path_template="/api/accounts/{account_id}",
            method="GET",
            resource_id="1",
        )
        conditions = scope["conclusion_conditions"]
        self.assertNotIn("control", conditions["CONFIRMED"])

        def rest_mapping() -> dict[str, object]:
            def exchange(
                account: str, owner: str, *, boundary_failure: bool
            ) -> dict[str, object]:
                return {
                    "_payload": {
                        "request": {
                            "method": "GET",
                            "variation": (
                                "baseline"
                                if account == "account-a"
                                else "alternate-account"
                            ),
                            "account_context": account,
                            "url": "https://app.example.test/api/accounts/1",
                        },
                        "response": {
                            "status": 200,
                            "body": json.dumps(
                                {
                                    "simulated_boundary_failure": boundary_failure,
                                    "record_owner": owner,
                                }
                            ),
                        },
                    },
                    "valid": True,
                }

            # Owner reads its own object (no boundary failure); the alternate
            # identity crosses it. This is the shape the REST scope expects.
            return {
                "baseline": [
                    exchange("account-a", "account-a", boundary_failure=False)
                ],
                "alternate": [
                    exchange("account-b", "account-b", boundary_failure=True)
                ],
                "coverage_complete": True,
            }

        # No control record exists, and the scope does not ask for one: the
        # classification must behave exactly as it did before this change.
        self.assertTrue(_conditions_match(rest_mapping(), conditions["CONFIRMED"]))


class FixtureControlProbeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.store = Store(self.root / "state.sqlite3")
        self.engagement = self.store.create_engagement(
            "fixture-control",
            [ScopeRule.from_origin("https://app.example.test", source_reference="fixture")],
        )
        self.store.activate_engagement(
            self.engagement.engagement_id, f"ACTIVATE {self.engagement.engagement_id}"
        )
        self.system = build_mock_system(self.store, self.root)
        program = self.store.create_program(
            self.engagement.engagement_id,
            name="Fixture Control Program",
            platform="local-fixture",
            source_reference="fixture",
            roe={"mode": "mock-only"},
        )
        self.store.approve_program(str(program["program_id"]))
        self.system["recon"].run(
            self.engagement.engagement_id, depth=ReconDepth.DEEP
        )

    def tearDown(self) -> None:
        self.temp.cleanup()

    def test_sweep_runs_three_passes_and_records_control_evidence(self) -> None:
        result = self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        self.assertEqual(result["classes_completed"], 1)
        attempts = self.store.list_test_attempts(self.engagement.engagement_id)
        self.assertTrue(attempts)
        evidence_ids = json.loads(str(attempts[0]["evidence_ids_json"]))
        self.assertEqual(
            len(evidence_ids), 3, "expected baseline, alternate and secure-control"
        )
        variations = []
        for evidence_id in evidence_ids:
            payload = json.loads(
                self.system["evidence"].read_verified(str(evidence_id))
            )
            variations.append(payload["request"]["variation"])
        self.assertEqual(
            variations, ["baseline", "alternate-account", "secure-control"]
        )

    def test_control_pass_observes_blocking(self) -> None:
        self.system["class_coverage"].run(
            self.engagement.engagement_id, class_keys=["sql_injection"]
        )
        attempt = self.store.list_test_attempts(self.engagement.engagement_id)[0]
        payload = json.loads(
            self.system["evidence"].read_verified(
                json.loads(str(attempt["evidence_ids_json"]))[-1]
            )
        )
        body = json.loads(payload["response"]["body"])
        self.assertIs(body["blocked"], True)
        self.assertIs(body["vulnerable"], False)


if __name__ == "__main__":
    unittest.main()
