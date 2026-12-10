"""Offline tests for the strict DNS resolver.

These tests never perform a real DNS lookup. ``socket.getaddrinfo`` is patched
in every test, and the default patched behavior raises ``AssertionError`` so a
test that forgets to configure an answer fails instead of reaching the
network.

The load-bearing property is refusal: one unsafe address in an answer must
refuse the whole answer, and every refusal must carry a specific reason code.
"""
from __future__ import annotations

import ast
import socket
import unittest
from pathlib import Path
from unittest import mock

from research_core.live_resolver import (
    ResolverRefusal,
    ResolverRefused,
    StrictResolver,
)

MODULE_PATH = (
    Path(__file__).resolve().parents[1]
    / "src"
    / "research_core"
    / "live_resolver.py"
)

PUBLIC_V4 = "93.184.216.34"
PUBLIC_V4_SECOND = "8.8.8.8"
PUBLIC_V6 = "2606:4700:4700::1111"


def _infos(addresses: tuple[str, ...]) -> list[tuple]:
    """Build getaddrinfo-shaped five-tuples for the given address strings."""
    infos = []
    for address in addresses:
        if ":" in address:
            sockaddr = (address, 0, 0, 0)
            family = socket.AF_INET6
        else:
            sockaddr = (address, 0)
            family = socket.AF_INET
        infos.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
    return infos


class ResolverTestCase(unittest.TestCase):
    """Patches DNS for every test; an unconfigured test fails, never dials."""

    def setUp(self) -> None:
        patcher = mock.patch("research_core.live_resolver.socket.getaddrinfo")
        self.getaddrinfo = patcher.start()
        self.addCleanup(patcher.stop)
        self.getaddrinfo.side_effect = AssertionError(
            "test did not configure a DNS answer; real lookups are forbidden"
        )

    def answer(self, *addresses: str) -> mock.Mock:
        self.getaddrinfo.side_effect = None
        self.getaddrinfo.return_value = _infos(addresses)
        return self.getaddrinfo

    def assert_refused(
        self,
        host: str,
        reason: ResolverRefusal,
        *,
        resolver: StrictResolver | None = None,
    ) -> ResolverRefused:
        resolver = resolver or StrictResolver()
        with self.assertRaises(ResolverRefused) as caught:
            resolver.resolve(host)
        self.assertIs(caught.exception.reason, reason)
        self.assertIn(reason.value, str(caught.exception))
        self.assertTrue(
            caught.exception.detail, "refusal detail must name the violated rule"
        )
        return caught.exception


class AcceptanceTests(ResolverTestCase):
    def test_public_address_is_accepted(self) -> None:
        self.answer(PUBLIC_V4, PUBLIC_V6, PUBLIC_V4_SECOND)
        result = StrictResolver().resolve("target.example.com")
        self.assertEqual([PUBLIC_V4, PUBLIC_V6, PUBLIC_V4_SECOND], result)
        self.getaddrinfo.assert_called_once_with(
            "target.example.com",
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )

    def test_public_ip_literal_resolves_to_itself_without_lookup(self) -> None:
        result = StrictResolver().resolve(PUBLIC_V4_SECOND)
        self.assertEqual([PUBLIC_V4_SECOND], result)
        self.getaddrinfo.assert_not_called()

    def test_duplicate_addresses_are_deduplicated_preserving_order(self) -> None:
        self.answer(PUBLIC_V4, PUBLIC_V6, PUBLIC_V4, PUBLIC_V6, PUBLIC_V4_SECOND)
        result = StrictResolver().resolve("target.example.com")
        self.assertEqual([PUBLIC_V4, PUBLIC_V6, PUBLIC_V4_SECOND], result)


class AddressRefusalTests(ResolverTestCase):
    def test_loopback_is_refused(self) -> None:
        for address in ("127.0.0.1", "127.255.0.9", "::1"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_LOOPBACK
                )

    def test_private_is_refused(self) -> None:
        cases = {
            "10.0.0.1": ResolverRefusal.ADDRESS_PRIVATE,
            "172.16.0.1": ResolverRefusal.ADDRESS_PRIVATE,
            "172.31.255.254": ResolverRefusal.ADDRESS_PRIVATE,
            "192.168.1.1": ResolverRefusal.ADDRESS_PRIVATE,
            "fc00::1": ResolverRefusal.ADDRESS_PRIVATE,
            "fd12:3456::1": ResolverRefusal.ADDRESS_PRIVATE,
        }
        for address, reason in cases.items():
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused("target.example.com", reason)

    def test_link_local_is_refused(self) -> None:
        for address in ("169.254.1.1", "fe80::1", "febf::1"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_LINK_LOCAL
                )

    def test_metadata_address_is_refused_even_in_lab_mode(self) -> None:
        lab = StrictResolver(allow_private=True)
        for address in (
            "169.254.169.254",
            "169.254.170.2",
            "100.100.100.200",
            "fd00:ec2::254",
        ):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com",
                    ResolverRefusal.ADDRESS_METADATA,
                    resolver=lab,
                )

    def test_unspecified_is_refused(self) -> None:
        for address in ("0.0.0.0", "::"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_UNSPECIFIED
                )

    def test_multicast_is_refused(self) -> None:
        for address in ("224.0.0.1", "239.255.255.250", "ff02::1"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_MULTICAST
                )

    def test_reserved_and_broadcast_are_refused(self) -> None:
        for address in ("240.0.0.1", "255.255.255.255"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_RESERVED
                )

    def test_ipv4_mapped_ipv6_is_unwrapped_and_rechecked(self) -> None:
        self.answer("::ffff:127.0.0.1")
        self.assert_refused("target.example.com", ResolverRefusal.ADDRESS_LOOPBACK)

        self.answer("::ffff:10.0.0.1")
        self.assert_refused("target.example.com", ResolverRefusal.ADDRESS_PRIVATE)

        self.answer("::ffff:169.254.169.254")
        self.assert_refused("target.example.com", ResolverRefusal.ADDRESS_METADATA)

        self.answer("::ffff:8.8.8.8")
        self.assertEqual(
            [PUBLIC_V4_SECOND], StrictResolver().resolve("target.example.com")
        )

    def test_6to4_and_teredo_are_refused(self) -> None:
        for address in ("2002:0808:0808::1", "2002:7f00:1::1"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_6TO4
                )
        for address in ("2001::1", "2001:0:4136:e378::1"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_TEREDO
                )

    def test_ipv4_6to4_relay_is_refused(self) -> None:
        self.answer("192.88.99.1")
        self.assert_refused("target.example.com", ResolverRefusal.ADDRESS_6TO4)

    def test_nat64_is_refused(self) -> None:
        for address in ("64:ff9b::808:808", "64:ff9b:1::1"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_NAT64
                )

    def test_ipv4_translated_form_is_refused(self) -> None:
        # "::ffff:0:a.b.c.d" embeds IPv4 but is not reported as mapped, and
        # passes is_global; it must not carry 127.0.0.1 or metadata through.
        for address in (
            "::ffff:0:127.0.0.1",
            "::ffff:0:169.254.169.254",
            "::ffff:0:8.8.8.8",
        ):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_IPV4_TRANSLATED
                )

    def test_deprecated_ipv4_compatible_form_is_refused(self) -> None:
        for address in ("::127.0.0.1", "::8.8.8.8"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_IPV4_COMPATIBLE
                )

    def test_documentation_ranges_are_refused(self) -> None:
        for address in (
            "192.0.2.10",
            "198.51.100.7",
            "203.0.113.9",
            "2001:db8::1",
            "3fff::1",
        ):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_DOCUMENTATION
                )

    def test_benchmark_ranges_are_refused(self) -> None:
        for address in ("198.18.0.1", "198.19.255.254", "2001:2::1"):
            with self.subTest(address=address):
                self.answer(address)
                self.assert_refused(
                    "target.example.com", ResolverRefusal.ADDRESS_BENCHMARK
                )

    def test_one_bad_address_refuses_the_whole_answer(self) -> None:
        # The public address is first and would be returned by a partial
        # implementation; the private address must still refuse everything.
        self.answer(PUBLIC_V4, "10.0.0.1")
        with self.assertRaises(ResolverRefused) as caught:
            StrictResolver().resolve("target.example.com")
        self.assertIs(caught.exception.reason, ResolverRefusal.ADDRESS_PRIVATE)

        self.answer("10.0.0.1", PUBLIC_V4)
        with self.assertRaises(ResolverRefused) as caught:
            StrictResolver().resolve("target.example.com")
        self.assertIs(caught.exception.reason, ResolverRefusal.ADDRESS_PRIVATE)

    def test_allow_private_permits_private_only(self) -> None:
        lab = StrictResolver(allow_private=True)

        self.answer("10.0.0.1")
        self.assertEqual(["10.0.0.1"], lab.resolve("target.example.com"))

        self.answer("192.168.1.10")
        self.assertEqual(["192.168.1.10"], lab.resolve("target.example.com"))

        self.answer("127.0.0.1")
        self.assertEqual(["127.0.0.1"], lab.resolve("target.example.com"))

        self.answer("fc00::1")
        self.assertEqual(["fc00::1"], lab.resolve("target.example.com"))

        self.answer("169.254.169.254")
        self.assert_refused(
            "target.example.com",
            ResolverRefusal.ADDRESS_METADATA,
            resolver=lab,
        )

        self.answer("224.0.0.1")
        self.assert_refused(
            "target.example.com",
            ResolverRefusal.ADDRESS_MULTICAST,
            resolver=lab,
        )

        self.answer("169.254.1.1")
        self.assert_refused(
            "target.example.com",
            ResolverRefusal.ADDRESS_LINK_LOCAL,
            resolver=lab,
        )

        self.answer("fe80::1")
        self.assert_refused(
            "target.example.com",
            ResolverRefusal.ADDRESS_LINK_LOCAL,
            resolver=lab,
        )

        self.answer("0.0.0.0")
        self.assert_refused(
            "target.example.com",
            ResolverRefusal.ADDRESS_UNSPECIFIED,
            resolver=lab,
        )


class HostRefusalTests(ResolverTestCase):
    def test_legacy_numeric_forms_are_refused(self) -> None:
        for host in (
            "2130706433",
            "0177.0.0.1",
            "127.1",
            "0x7f.1",
            "0x7f000001",
            "3232235521",
        ):
            with self.subTest(host=host):
                self.assert_refused(host, ResolverRefusal.HOST_LEGACY_NUMERIC)
                self.getaddrinfo.assert_not_called()

    def test_unicode_spelling_of_an_address_is_refused_before_lookup(self) -> None:
        # IDNA maps these onto legacy numeric/address text. A screen that only
        # ran before normalization would hand the address to getaddrinfo.
        for host in ("１２７.０.０.１", "１２７.1", "１２３４５６７８９"):
            with self.subTest(host=host):
                with self.assertRaises(ResolverRefused):
                    StrictResolver().resolve(host)
                self.getaddrinfo.assert_not_called()

        # Fullwidth loopback normalizes to a *literal*, which must then be
        # judged by address policy rather than passed to the resolver.
        with self.assertRaises(ResolverRefused) as caught:
            StrictResolver().resolve("１２７.０.０.１")
        self.assertIs(caught.exception.reason, ResolverRefusal.ADDRESS_LOOPBACK)
        self.assert_refused("１２７.1", ResolverRefusal.HOST_LEGACY_NUMERIC)

    def test_host_with_scheme_or_path_is_refused(self) -> None:
        for host in (
            "https://example.com",
            "http://example.com/path",
            "example.com/x",
            "example.com?query=1",
            "example.com#fragment",
            "user@example.com",
        ):
            with self.subTest(host=host):
                self.assert_refused(host, ResolverRefusal.HOST_URL_SHAPED)
                self.getaddrinfo.assert_not_called()

    def test_empty_and_whitespace_hosts_are_refused(self) -> None:
        self.assert_refused("", ResolverRefusal.HOST_EMPTY)
        self.assert_refused("   ", ResolverRefusal.HOST_WHITESPACE)
        self.assert_refused("exa mple.com", ResolverRefusal.HOST_WHITESPACE)
        self.assert_refused("\texample.com", ResolverRefusal.HOST_WHITESPACE)
        self.getaddrinfo.assert_not_called()

    def test_bracketed_ipv6_that_fails_to_parse_is_refused(self) -> None:
        for host in ("[::1", "::1]", "[not:an:ipv6]", "[127.0.0.1]"):
            with self.subTest(host=host):
                self.assert_refused(
                    host, ResolverRefusal.HOST_BRACKETED_IPV6_INVALID
                )

    def test_unsafe_ip_literals_are_refused_without_lookup(self) -> None:
        for host, reason in (
            ("127.0.0.1", ResolverRefusal.ADDRESS_LOOPBACK),
            ("169.254.169.254", ResolverRefusal.ADDRESS_METADATA),
            ("::ffff:10.0.0.1", ResolverRefusal.ADDRESS_PRIVATE),
            ("0.0.0.0", ResolverRefusal.ADDRESS_UNSPECIFIED),
        ):
            with self.subTest(host=host):
                self.assert_refused(host, reason)
                self.getaddrinfo.assert_not_called()

    def test_wildcard_and_scope_hosts_are_refused(self) -> None:
        self.assert_refused(
            "*.example.com", ResolverRefusal.HOST_WILDCARD_OR_SCOPE
        )
        self.assert_refused(
            "fe80::1%eth0", ResolverRefusal.HOST_WILDCARD_OR_SCOPE
        )
        self.assert_refused(
            "[fe80::1%eth0]", ResolverRefusal.HOST_WILDCARD_OR_SCOPE
        )
        self.assert_refused(
            "[2606:4700:4700::1111%eth0]",
            ResolverRefusal.HOST_WILDCARD_OR_SCOPE,
        )

    def test_scoped_address_from_getaddrinfo_is_refused(self) -> None:
        # A scoped IPv6 answer would otherwise be returned with a zone id,
        # which is not a pin-able global address.
        self.getaddrinfo.side_effect = None
        self.getaddrinfo.return_value = _infos(("2606:4700:4700::1111%eth0",))
        self.assert_refused(
            "target.example.com", ResolverRefusal.RESOLUTION_INVALID
        )

    def test_invalid_labels_and_colon_are_refused(self) -> None:
        self.assert_refused(
            "example.com..", ResolverRefusal.HOST_INVALID_LABEL
        )
        self.assert_refused(
            "-bad.example.com", ResolverRefusal.HOST_INVALID_LABEL
        )
        self.assert_refused(
            "bad-.example.com", ResolverRefusal.HOST_INVALID_LABEL
        )
        self.assert_refused(
            "ex_ample.com", ResolverRefusal.HOST_INVALID_LABEL
        )
        self.assert_refused(
            "example.com:443", ResolverRefusal.HOST_COLON_AMBIGUOUS
        )

    def test_trailing_root_dot_is_normalized_not_refused(self) -> None:
        self.answer(PUBLIC_V4)
        self.assertEqual(
            [PUBLIC_V4], StrictResolver().resolve("target.example.com.")
        )
        self.getaddrinfo.assert_called_once_with(
            "target.example.com",
            None,
            family=socket.AF_UNSPEC,
            type=socket.SOCK_STREAM,
        )

    def test_trailing_dot_ip_literal_still_gets_address_policy(self) -> None:
        self.assert_refused("127.0.0.1.", ResolverRefusal.ADDRESS_LOOPBACK)
        self.assert_refused("10.0.0.1.", ResolverRefusal.ADDRESS_PRIVATE)
        self.getaddrinfo.assert_not_called()
        self.answer(PUBLIC_V4)
        self.assertEqual(
            [PUBLIC_V4], StrictResolver().resolve("93.184.216.34.")
        )
        self.getaddrinfo.assert_not_called()


class BoundTests(ResolverTestCase):
    def test_too_many_addresses_is_refused(self) -> None:
        self.answer(
            "8.8.8.8", "8.8.4.4", "1.1.1.1", "93.184.216.34", "9.9.9.9"
        )
        self.assert_refused(
            "target.example.com",
            ResolverRefusal.TOO_MANY_ADDRESSES,
            resolver=StrictResolver(max_addresses=4),
        )

    def test_a_cdn_sized_answer_is_accepted_by_default(self) -> None:
        """Real CDN hostnames return more than eight addresses.

        Measured: `www.plannthat.com` resolved to more than eight distinct addresses and
        the default bound refused it, so a host that redirects to a normal CDN-fronted
        site was unreachable. The bound exists to stop a resolver returning thousands of
        addresses, not to reject a large but ordinary answer.
        """
        addresses = tuple(
            f"93.184.216.{index}" for index in range(10, 22)
        )
        self.answer(*addresses)
        result = StrictResolver().resolve("target.example.com")
        self.assertEqual(list(addresses), result)

    def test_exactly_max_addresses_is_accepted(self) -> None:
        addresses = ("8.8.8.8", "8.8.4.4", "1.1.1.1")
        self.answer(*addresses)
        result = StrictResolver(max_addresses=3).resolve("target.example.com")
        self.assertEqual(list(addresses), result)

    def test_duplicates_do_not_consume_the_address_bound(self) -> None:
        self.answer(PUBLIC_V4, PUBLIC_V4, PUBLIC_V4, PUBLIC_V4)
        self.assertEqual(
            [PUBLIC_V4],
            StrictResolver(max_addresses=1).resolve("target.example.com"),
        )

    def test_failure_raises_not_returns_empty(self) -> None:
        self.getaddrinfo.side_effect = socket.gaierror(
            socket.EAI_NONAME, "Name or service not known"
        )
        resolver = StrictResolver()
        with self.assertRaises(ResolverRefused) as caught:
            resolver.resolve("target.example.com")
        self.assertIs(caught.exception.reason, ResolverRefusal.RESOLUTION_FAILED)
        self.assertIn("gaierror", caught.exception.detail)
        self.assertNotEqual([], caught.exception)

    def test_empty_resolution_raises_not_returns_empty(self) -> None:
        self.getaddrinfo.side_effect = None
        self.getaddrinfo.return_value = []
        with self.assertRaises(ResolverRefused) as caught:
            StrictResolver().resolve("target.example.com")
        self.assertIs(caught.exception.reason, ResolverRefusal.RESOLUTION_EMPTY)

    def test_constructor_rejects_unbounded_configuration(self) -> None:
        for kwargs in (
            {"max_addresses": 0},
            {"max_addresses": -1},
            {"max_addresses": True},
            {"timeout_seconds": 0},
            {"timeout_seconds": -1.0},
            {"timeout_seconds": float("nan")},
            {"timeout_seconds": float("inf")},
            {"allow_private": "yes"},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises((TypeError, ValueError)):
                    StrictResolver(**kwargs)
        self.getaddrinfo.assert_not_called()


class ProtocolShapeTests(ResolverTestCase):
    def test_resolve_satisfies_the_transport_resolver_protocol(self) -> None:
        # live_transport.Resolver is __call__(host) -> Sequence[str]; the
        # instance must also be callable for LiveTransport's check.
        resolver = StrictResolver()
        self.assertTrue(callable(resolver))
        self.getaddrinfo.side_effect = None
        self.getaddrinfo.return_value = _infos((PUBLIC_V4,))
        self.assertEqual([PUBLIC_V4], resolver("target.example.com"))
        self.assertEqual(["93.184.216.34"], resolver.resolve("93.184.216.34"))

    def test_transport_resolve_and_validate_accepts_this_resolver(self) -> None:
        from research_core.live_transport import resolve_and_validate

        self.answer(PUBLIC_V4)
        pinned = resolve_and_validate(
            "target.example.com",
            allowed_cidrs_or_hosts=("93.184.216.0/24",),
            resolver=StrictResolver(),
        )
        self.assertEqual((PUBLIC_V4,), pinned)

    def test_transport_propagates_this_resolver_refusal_unchanged(self) -> None:
        from research_core.live_transport import resolve_and_validate

        self.answer(PUBLIC_V4, "10.0.0.1")
        # resolve_and_validate wraps OSError/ValueError, but ResolverRefused is
        # a RuntimeError, so its specific reason survives unchanged instead of
        # being flattened into the transport's generic RESOLUTION_FAILED.
        with self.assertRaises(ResolverRefused) as caught:
            resolve_and_validate(
                "target.example.com",
                allowed_cidrs_or_hosts=("93.184.216.0/24",),
                resolver=StrictResolver(),
            )
        self.assertIs(caught.exception.reason, ResolverRefusal.ADDRESS_PRIVATE)
        self.assertIn("10.0.0.1", str(caught.exception))


class ModuleSurfaceTests(ResolverTestCase):
    def test_module_opens_no_socket_connection(self) -> None:
        source = MODULE_PATH.read_text(encoding="utf-8")

        tree = ast.parse(source)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertNotIn("http", imported)
        self.assertNotIn("ssl", imported)
        self.assertNotIn("urllib", imported)
        self.assertNotIn("requests", imported)
        self.assertIn("socket", imported)

        for forbidden in (
            "socket.socket",
            "create_connection",
            "connect(",
            "makefile(",
            "sendall(",
            "sendto(",
            "urlopen(",
        ):
            with self.subTest(forbidden=forbidden):
                self.assertNotIn(forbidden, source)

        # The only socket call the module may make is the resolver lookup.
        calls = [
            node.func.attr
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "socket"
        ]
        self.assertEqual(["getaddrinfo"], calls)


if __name__ == "__main__":
    unittest.main()
