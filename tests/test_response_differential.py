"""Introduced-content token multiset and endpoint volatility helpers."""
from __future__ import annotations

import unittest

from research_core.response_differential import (
    introduced_content_diff,
    response_stability_signature,
    sample_endpoint_volatility,
    token_multiset,
)


class IntroducedContentTests(unittest.TestCase):
    def test_shared_wrapper_tokens_are_not_counted_as_introduced(self) -> None:
        baseline = {
            "status": 200,
            "body": (
                "Welcome Alice, order menu: dashboard billing settings support "
                "profile logout"
            ),
        }
        observed = {
            "status": 200,
            "body": (
                "Welcome Bob, order menu: dashboard billing settings support "
                "profile logout admin export"
            ),
        }
        diff = introduced_content_diff([baseline], observed)
        self.assertEqual(diff["status"], "INTRODUCED_CONTENT")
        self.assertEqual(diff["baseline_count"], 1)
        self.assertGreater(diff["introduced_token_count"], 0)
        self.assertLess(diff["introduced_token_ratio"], 1.0)
        self.assertTrue(diff["advisory_only"])
        self.assertFalse(diff["values_retained"])
        # Raw tokens/values are never present in the diff, only hashes.
        blob = str(diff)
        for value in ("admin", "export", "dashboard", "Alice"):
            self.assertNotIn(value, blob.lower())

    def test_repeated_baseline_vocabulary_absorbs_known_tokens(self) -> None:
        baseline = {"body": "same shared wrapper content alpha beta gamma"}
        observed = {"body": "same shared wrapper content alpha beta gamma"}
        diff = introduced_content_diff([baseline], observed)
        self.assertEqual(diff["status"], "NO_INTRODUCED_CONTENT")
        self.assertEqual(diff["introduced_token_count"], 0)
        self.assertEqual(diff["introduced_token_hashes"], [])

    def test_multiple_baselines_union_vocabulary(self) -> None:
        first = {"body": "menu home profile logout"}
        second = {"body": "menu home profile settings admin"}
        observed = {"body": "menu home profile anomaly"}
        diff = introduced_content_diff([first, second], observed)
        self.assertEqual(diff["status"], "INTRODUCED_CONTENT")
        self.assertEqual(diff["baseline_count"], 2)
        self.assertGreater(diff["baseline_vocabulary_size"], 0)

    def test_no_baseline_and_empty_observed_fail_closed(self) -> None:
        diff = introduced_content_diff([], {"body": "anything"})
        self.assertEqual(diff["status"], "NO_BASELINE")
        self.assertEqual(diff["introduced_token_ratio"], 0.0)
        empty = introduced_content_diff([{"body": "x"}], {"body": ""})
        self.assertEqual(empty["observed_token_total"], 0)
        self.assertEqual(empty["introduced_token_ratio"], 0.0)

    def test_volatile_digits_hex_uuids_are_normalized_and_bounded(self) -> None:
        tokens = token_multiset(
            "request 12345678 id 550e8400-e29b-41d4-a716-446655440000 "
            "hash 0123456789abcdef0123456789abcdef",
            max_tokens=50,
        )
        # Request ids are numbers replaced by <n>; UUID/hex collapse to markers
        # that are short and bounded rather than raw selectors.
        self.assertTrue(tokens)
        self.assertLessEqual(sum(tokens.values()), 50)
        large = token_multiset(" ".join(f"token{i}" for i in range(500)), max_tokens=25)
        self.assertEqual(sum(large.values()), 25)


class EndpointVolatilityTests(unittest.TestCase):
    def test_stable_endpoint_returns_stable_signature_summary(self) -> None:
        calls = {"count": 0}

        def sampler(_index: int) -> dict[str, object]:
            calls["count"] += 1
            return {
                "status": 200,
                "headers": {"Content-Type": "application/json"},
                "body": '{"ok":true,"items":[]}',
            }

        result = sample_endpoint_volatility(sampler, samples=4)
        self.assertEqual(result["status"], "STABLE")
        self.assertEqual(result["valid_samples"], 4)
        self.assertEqual(result["distinct_signatures"], 1)
        self.assertEqual(result["statuses"], [200])
        self.assertEqual(calls["count"], 4)
        self.assertFalse(result["values_retained"])

    def test_volatile_endpoint_detects_different_signatures(self) -> None:
        bodies = ['{"ok":true,"nonce":"A"}', '{"ok":true,"nonce":"B"}']

        def sampler(index: int) -> dict[str, object]:
            return {
                "status": 200,
                "content_type": "application/json",
                "body": bodies[index % 2],
            }

        result = sample_endpoint_volatility(sampler, samples=4)
        self.assertEqual(result["status"], "VOLATILE")
        self.assertEqual(result["distinct_signatures"], 2)
        self.assertEqual(len(result["signature_hashes"]), 2)
        self.assertNotIn("nonce", str(result))

    def test_transport_errors_return_incomplete_or_unavailable(self) -> None:
        def failing(index: int) -> dict[str, object]:
            raise ConnectionError("boom")

        all_fail = sample_endpoint_volatility(failing, samples=3)
        self.assertEqual(all_fail["status"], "UNAVAILABLE")
        self.assertEqual(all_fail["valid_samples"], 0)
        self.assertEqual(all_fail["error_count"], 3)

        def flaky(index: int) -> dict[str, object]:
            if index == 0:
                raise TimeoutError("slow")
            return {"status": 200, "body": "ok"}

        partial = sample_endpoint_volatility(flaky, samples=3)
        self.assertEqual(partial["status"], "INCOMPLETE")
        self.assertEqual(partial["valid_samples"], 2)
        self.assertEqual(partial["error_count"], 1)

    def test_invalid_sample_count_and_signature_handling(self) -> None:
        with self.assertRaises(TypeError):
            sample_endpoint_volatility("not-callable")  # type: ignore[arg-type]
        for count in (1, 17):
            with self.subTest(count=count):
                with self.assertRaises(ValueError):
                    sample_endpoint_volatility(lambda _i: {}, samples=count)
        self.assertFalse(response_stability_signature(None)["available"])


if __name__ == "__main__":
    unittest.main()
