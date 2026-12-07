"""The synthetic class runtime must derive its outcome from the requested
condition, not from a fixed instance flag.

Previously the vulnerable/secure result came from ``SyntheticClassRuntime(secure=...)``
set once at construction. That meant a single runtime could never produce the
secure case for the same class it was testing, so a baseline and a controlled
secure comparison could not share a runtime, and the "vulnerable" outcome was a
property of wiring rather than of the test.
"""
from __future__ import annotations

import json
import unittest

from research_core.class_mock import CLASS_FIXTURES, SyntheticClassRuntime
from research_core.dispatch import dispatch_grant
from research_core.domain import OperationClass, OperationIntent


def _exchange(runtime: SyntheticClassRuntime, class_key: str, *, control: str = ""):
    fixture = CLASS_FIXTURES[class_key]
    headers = [
        ("x-mock-class", class_key),
        ("x-mock-payload", fixture.payload),
    ]
    if control:
        headers.append(("x-mock-control", control))
    with dispatch_grant("test-grant"):
        exchange = runtime.execute(
            OperationIntent(
                "eng",
                "GET",
                "https://app.example.test" + fixture.path,
                OperationClass.READ_ONLY,
                "fixture test",
                account_context="account-a",
                request_headers=tuple(headers),
            )
        )
    return json.loads(exchange.response["body"])


class ConditionalFixtureTests(unittest.TestCase):
    def test_single_runtime_produces_both_outcomes(self) -> None:
        runtime = SyntheticClassRuntime(secure=False)
        vulnerable = _exchange(runtime, "sql_injection")
        secure = _exchange(runtime, "sql_injection", control="enforced")
        self.assertTrue(vulnerable["vulnerable"])
        self.assertFalse(vulnerable["blocked"])
        self.assertFalse(secure["vulnerable"])
        self.assertTrue(secure["blocked"])

    def test_secure_instance_still_blocks_by_default(self) -> None:
        runtime = SyntheticClassRuntime(secure=True)
        secure = _exchange(runtime, "sql_injection")
        self.assertFalse(secure["vulnerable"])
        self.assertTrue(secure["blocked"])

    def test_unknown_class_and_bad_payload_still_fail_closed(self) -> None:
        runtime = SyntheticClassRuntime(secure=False)
        with dispatch_grant("g"):
            unknown = runtime.execute(
                OperationIntent(
                    "e", "GET", "https://app.example.test/x",
                    OperationClass.READ_ONLY, "p",
                    request_headers=(("x-mock-class", "not_a_class"),),
                )
            )
        self.assertEqual(unknown.response["status"], 404)
        with dispatch_grant("g"):
            bad = runtime.execute(
                OperationIntent(
                    "e", "GET", "https://app.example.test/x",
                    OperationClass.READ_ONLY, "p",
                    request_headers=(
                        ("x-mock-class", "sql_injection"),
                        ("x-mock-payload", "wrong-marker"),
                    ),
                )
            )
        self.assertEqual(bad.response["status"], 400)

    def test_every_fixture_class_supports_the_controlled_secure_case(self) -> None:
        runtime = SyntheticClassRuntime(secure=False)
        for class_key, fixture in CLASS_FIXTURES.items():
            vulnerable = _exchange(runtime, class_key)
            secure = _exchange(runtime, class_key, control=fixture.secure_control_value)
            self.assertTrue(vulnerable["vulnerable"], class_key)
            self.assertFalse(secure["vulnerable"], class_key)
            self.assertEqual(
                secure["secure_control"], fixture.secure_control, class_key
            )


if __name__ == "__main__":
    unittest.main()
