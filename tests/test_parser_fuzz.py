"""Seeded parser fuzzing for the read-only recon surface.

The parsers here are the first thing a hostile or merely broken target can feed
Zetsu: markup, sitemap XML, URL strings, and request headers. The invariant is
narrow and testable: a malformed input may be refused or ignored, but it must not
raise an unhandled exception, must not escape the engagement's origin, and must
never turn into a request that can change target state.

The corpus is generated from a fixed seed, so a failure is reproducible with the
printed input. This is a regression net, not a completeness claim: it mutates a
curated fragment set rather than proving the absence of parser bugs.
"""
from __future__ import annotations

import random
import unittest

from research_core.domain import parse_target_url
from research_core.live_recon import LiveReconEngine
from research_core.live_transport import (
    LiveTransportRefused,
    _validate_request_headers,
)
from research_core.origin_policy import is_state_changing_path, is_traversal_path

_ORIGIN = "https://app.example.test"

_LINK_FRAGMENTS = (
    "<a href=\"/account\">a</a>",
    "<a href='/settings'>s</a>",
    "<link rel=canonical href=\"/canonical\">",
    "<form action=\"/submit\">",
    "<a href=\"https://elsewhere.example/x\">off</a>",
    "<a href=\"//protocol.example/x\">rel</a>",
    "<a href=\"javascript:alert(1)\">js</a>",
    "<a href=\"data:text/html,<b>x</b>\">data</a>",
    "<a href=\"../../etc/passwd\">traversal</a>",
    "<a href=\"/files/%2e%2e/%2e%2e/etc/passwd\">encoded traversal</a>",
    "<a href=\"/files/%252e%252e/etc/passwd\">double-encoded traversal</a>",
    "<a href=\"/logout\">logout</a>",
    "<a href=\"/admin/deleteUser\">delete</a>",
    "<a href=\"/admin/delete%2Fuser\">encoded</a>",
    "<a href=\"/search?action=delete\">action</a>",
    "<a href=\"#fragment\">frag</a>",
    "<a href=\"\">empty</a>",
    "<a href='q\"uote'>quote</a>",
    "<a href=\"/caf\u00e9\">unicode</a>",
    "<a href=\"/nul\x00byte\">nul</a>",
    "<a href=\"/multi\nline\">newline</a>",
    "<a href=\"/img.png\">asset</a>",
    "</body>",
    "<script>alert(1)</script>",
    "<!-- comment -->",
    "",
)

_SITEMAP_FRAGMENTS = (
    "<urlset>",
    "</urlset>",
    "<url><loc>https://app.example.test/account</loc></url>",
    "<url><loc>https://app.example.test/logout</loc></url>",
    "<url><loc>https://app.example.test/admin/deleteUser</loc></url>",
    "<url><loc>https://elsewhere.example/off</loc></url>",
    "<url><loc>//protocol.example/x</loc></url>",
    "<url><loc>/relative</loc></url>",
    "<url><loc>https://app.example.test/../../etc/passwd</loc></url>",
    "<url><loc>https://app.example.test/files/%2e%2e/etc/passwd</loc></url>",
    "<url><loc>https://app.example.test/files/%252e%252e/etc/passwd</loc></url>",
    "<url><loc>https://app.example.test/caf\u00e9</loc></url>",
    "<url><loc>javascript:alert(1)</loc></url>",
    "<url><loc></loc></url>",
    "<url><loc>https://app.example.test/path?action=delete</loc></url>",
    "<url><loc>https://app.example.test/settings</loc></url>",
    "<sitemapindex>",
    "<loc>https://app.example.test/child.xml</loc>",
    "</sitemapindex>",
    "<!-- comment -->",
    "",
)

_URL_FRAGMENTS = (
    "https://app.example.test/account",
    "http://127.0.0.1:8000/",
    "https://app.example.test:99999/",
    "https://user:pass@app.example.test/",
    "https://app.example.test/#fragment",
    "https://app.example.test/?",
    "https://app.example.test/..%2f..%2fetc/passwd",
    "https://[::1]:8000/",
    "https://app.example.test./",
    "https://app.example.test../",
    "https://*.example.test/",
    "https://app.example.test/%zz",
    "https://app.example.test/%00",
    "https://app.example.test/\u00e9",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "//app.example.test/x",
    "/relative",
    "",
    "   ",
)

_HEADER_NAMES = (
    "Cookie",
    "Authorization",
    "X-Test",
    "X Bad",
    "",
    "X-\u00e9",
    "Host",
    "Content-Length",
    "Transfer-Encoding",
    "Connection",
)

_HEADER_VALUES = (
    "session=abc",
    "Bearer token",
    "value with spaces",
    "value\r\nInjected: 1",
    "value\nInjected: 1",
    "value\x00nul",
    "caf\u00e9",
    "a" * 9000,
    "",
)


def _mutations(rng: random.Random, fragments: tuple[str, ...], count: int):
    for _ in range(count):
        yield "".join(
            rng.choice(fragments) for _ in range(rng.randint(0, 8))
        )


class LinkExtractionFuzzTests(unittest.TestCase):
    def test_random_markup_never_yields_an_unsafe_link(self) -> None:
        rng = random.Random(20261215)
        for body in _mutations(rng, _LINK_FRAGMENTS, 250):
            with self.subTest(body=body):
                links = LiveReconEngine._same_origin_links(
                    body, origin=_ORIGIN
                )
                for link in links:
                    self.assertTrue(link.startswith("/"), link)
                    self.assertFalse(link.startswith("//"), link)
                    self.assertFalse(is_traversal_path(link), link)
                    self.assertNotIn("://", link)
                    self.assertFalse(is_state_changing_path(link), link)


class SitemapFuzzTests(unittest.TestCase):
    def test_random_sitemap_bodies_never_yield_an_unsafe_path(self) -> None:
        rng = random.Random(20261216)
        for body in _mutations(rng, _SITEMAP_FRAGMENTS, 250):
            with self.subTest(body=body):
                paths = LiveReconEngine._sitemap_paths({"body": body})
                for path in paths:
                    self.assertIsInstance(path, str)
                    self.assertTrue(path.startswith("/"), path)
                    self.assertFalse(path.startswith("//"), path)
                    self.assertFalse(is_traversal_path(path), path)
                    self.assertFalse(is_state_changing_path(path), path)


class TargetUrlFuzzTests(unittest.TestCase):
    def test_random_urls_parse_or_refuse_cleanly(self) -> None:
        rng = random.Random(20261217)
        values = list(_URL_FRAGMENTS)
        values.extend(_mutations(rng, _URL_FRAGMENTS, 150))
        for value in values:
            with self.subTest(value=value):
                try:
                    target = parse_target_url(value)
                except ValueError:
                    continue
                self.assertIn(target.scheme, {"http", "https"})
                self.assertTrue(target.host)
                self.assertGreaterEqual(target.port, 1)
                self.assertLessEqual(target.port, 65535)
                self.assertTrue(target.path.startswith("/"))


class RequestHeaderFuzzTests(unittest.TestCase):
    def test_random_header_pairs_are_validated_or_refused(self) -> None:
        rng = random.Random(20261218)
        for _ in range(300):
            pair = (rng.choice(_HEADER_NAMES), rng.choice(_HEADER_VALUES))
            with self.subTest(pair=pair):
                try:
                    validated = _validate_request_headers((pair,))
                except LiveTransportRefused:
                    continue
                name, value = validated[0]
                self.assertTrue(name)
                for character in value:
                    self.assertNotIn(character, "\r\n\x00")
                    self.assertLess(ord(character), 128)

    def test_a_newline_in_a_header_value_is_always_refused(self) -> None:
        for value in ("a\r\nX: 1", "a\nX: 1", "a\x00b"):
            with self.subTest(value=value):
                with self.assertRaises(LiveTransportRefused):
                    _validate_request_headers((("X-Test", value),))
