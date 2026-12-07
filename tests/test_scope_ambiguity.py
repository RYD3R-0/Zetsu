"""Advisory scope-origin ambiguity detection.

These tests pin the new pre-flight helpers and lock in the unchanged
behaviour of the existing parser and scope matcher.
"""

from __future__ import annotations

import unittest

from research_core.domain import (
    ParsedTarget,
    ScopeRule,
    parse_target_url,
    require_unambiguous_origin,
    scope_ambiguities,
)


class ScopeAmbiguityDetectionTests(unittest.TestCase):
    def test_ambiguous_inputs_are_reported(self) -> None:
        # The brief's 12 required cases, plus closely related spellings.
        cases = (
            ("empty input", "", "empty"),
            ("whitespace-only input", "   ", "empty"),
            ("surrounding whitespace", " https://example.com ", "surrounding"),
            ("missing scheme", "example.com", "no scheme"),
            ("scheme without authority delimiter", "https:example.com", "delimiter"),
            ("unsupported scheme", "ftp://example.com", "unsupported scheme"),
            ("uppercase scheme", "HTTPS://example.com", "lowercase"),
            ("explicit https default port", "https://example.com:443", "default"),
            ("explicit http default port", "http://example.com:80", "default"),
            ("trailing host dot", "https://example.com.", "trailing dot"),
            ("wildcard over IP literal", "https://*.1.2.3.4", "IP literal"),
            ("uppercase host", "https://Example.COM", "uppercase"),
            ("underscore in host", "https://my_app.example.com", "underscore"),
            ("userinfo component", "https://user:pass@example.com", "userinfo"),
            ("query in origin", "https://example.com/?a=1", "query"),
            ("fragment in origin", "https://example.com/#top", "fragment"),
            ("unicode IDN host", "https://b\u00fccher.example", "IDN"),
            ("non-leftmost wildcard", "https://a.*.com", "leftmost"),
            ("path in origin", "https://example.com/api", "path"),
        )
        for label, origin, keyword in cases:
            with self.subTest(case=label, origin=origin):
                reasons = scope_ambiguities(origin)
                self.assertIsInstance(reasons, list)
                self.assertTrue(reasons, f"{label} should be reported")
                joined = " ".join(reasons).lower()
                self.assertIn(keyword.lower(), joined)

    def test_clean_origins_report_no_ambiguity(self) -> None:
        for origin in (
            "https://example.com",
            "http://app.example.test",
            "https://xn--bcher-kva.example",
        ):
            with self.subTest(origin=origin):
                self.assertEqual(scope_ambiguities(origin), [])
                # A clean spelling must also survive the strict helper, even
                # when it is not strictly necessary for an origin.
                require_unambiguous_origin(origin)

    def test_never_raises_for_malformed_input(self) -> None:
        for origin in (
            None,
            42,
            b"https://example.com",
            "https://[::1",
            "https://[zz]:443/",
            "https://",
            "://",
            "//example.com",
            "\x00",
        ):
            with self.subTest(origin=origin):
                reasons = scope_ambiguities(origin)  # type: ignore[arg-type]
                self.assertIsInstance(reasons, list)
                self.assertTrue(reasons)

    def test_malformed_ipv6_keeps_other_reasons(self) -> None:
        reasons = scope_ambiguities(" https://[::1 ")
        self.assertIn("surrounding", " ".join(reasons).lower())
        self.assertIn("IPv6", " ".join(reasons))

    def test_require_unambiguous_origin_accepts_clean_input(self) -> None:
        target = require_unambiguous_origin("https://example.com")
        self.assertIsInstance(target, ParsedTarget)
        self.assertEqual(target.scheme, "https")
        self.assertEqual(target.host, "example.com")
        self.assertEqual(target.port, 443)

        plain = require_unambiguous_origin("http://app.example.test")
        self.assertEqual(plain.scheme, "http")
        self.assertEqual(plain.host, "app.example.test")
        self.assertEqual(plain.port, 80)

    def test_require_unambiguous_origin_rejects_with_all_reasons(self) -> None:
        origin = " https://User:pass@Example.COM:443/api?x=1#top "
        with self.assertRaises(ValueError) as caught:
            require_unambiguous_origin(origin)
        message = str(caught.exception)
        # Multiple independent problems must all be listed, not just the first.
        self.assertGreater(len(scope_ambiguities(origin)), 1)
        for keyword in (
            "uppercase",
            "userinfo",
            "default",
            "path",
            "query",
            "fragment",
            "surrounding",
        ):
            self.assertIn(keyword, message.lower())
        # The raised type is the documented ValueError, not a bare Exception.
        self.assertIs(type(caught.exception), ValueError)
        self.assertIn("Ambiguous scope origin:", message)

    def test_require_unambiguous_origin_rejects_with_a_single_reason(self) -> None:
        with self.assertRaisesRegex(ValueError, "trailing dot"):
            require_unambiguous_origin("https://example.com.")
        with self.assertRaisesRegex(ValueError, "default https port"):
            require_unambiguous_origin("https://example.com:443/")
        # A clean but non-expressible spelling still raises ValueError with a
        # message that points at the underlying parser.
        with self.assertRaisesRegex(ValueError, "Unsupported scope origin"):
            require_unambiguous_origin("https://*.example.com")

    def test_existing_parse_behaviour_is_unchanged(self) -> None:
        # Measured before the additive change: one trailing dot is stripped,
        # the default port is filled in, and the path normalizes to "/".
        self.assertEqual(
            parse_target_url("https://example.com:443/"),
            ParsedTarget(scheme="https", host="example.com", port=443, path="/"),
        )
        # Mixed case and a trailing dot were already normalized by the parser.
        self.assertEqual(
            parse_target_url("https://Example.COM:443/").host, "example.com"
        )
        self.assertEqual(
            parse_target_url("https://example.com./").host, "example.com"
        )
        # Wildcard hosts are still rejected outright by the parser.
        with self.assertRaises(ValueError):
            parse_target_url("https://*.1.2.3.4")

    def test_scope_rule_matching_is_unaffected(self) -> None:
        rule = ScopeRule.from_origin(
            "https://app.example.test",
            source_reference="scope-ambiguity-fixture",
        )
        self.assertTrue(
            rule.matches(parse_target_url("https://app.example.test/api/users"))
        )
        self.assertFalse(
            rule.matches(parse_target_url("https://outside.example.test/api/users"))
        )
        self.assertFalse(
            rule.matches(parse_target_url("https://app.example.test:444/api/users"))
        )


if __name__ == "__main__":
    unittest.main()
