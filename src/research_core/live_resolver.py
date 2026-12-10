"""Strict DNS resolution for live-transport pin sets (resolution only).

This module turns a hostname into an ordered, deduplicated list of address
strings that a live sender can pin its connection to. It calls
``socket.getaddrinfo`` and nothing else. It opens no socket, makes no TCP
connection, sends no payload, performs no HTTP exchange, and verifies no TLS.
It is a deny-by-default policy filter over a resolver answer, not a network
client.

Every returned address must be public unicast. Resolution is all-or-nothing:
if a single address in the answer is unsafe, the entire answer is refused, so
a split-horizon or round-robin response cannot smuggle one private address
through alongside public ones. Refusals raise ``ResolverRefused`` with a
stable ``ResolverRefusal`` code and a message that names the rule and the
offending value; this module never returns an empty list to signal failure.

``allow_private=True`` is the local-lab mode. It permits only private
(RFC 1918 / IPv6 ULA) and loopback addresses. Link-local, multicast,
unspecified, reserved, documentation, benchmark, shared, transition, and
cloud metadata addresses remain refused. ``169.254.169.254`` is refused even
in that mode.

Protocol note: ``research_core.live_transport.Resolver`` is defined as
``__call__(host) -> Sequence[str]``, not ``resolve(host)``. ``resolve`` is the
canonical method here, and ``__call__`` delegates to it so an instance also
satisfies the transport's protocol and its ``callable`` construction check.
A caller can use either surface; both apply exactly the same policy.

Honest timeout limitation: ``timeout_seconds`` is accepted, validated, and
retained as an explicit budget, but it does **not** interrupt
``socket.getaddrinfo``. That call has no portable timeout parameter; libc
resolution is bounded by resolver configuration (``/etc/resolv.conf``,
``RES_OPTIONS``, nsswitch modules), not by this class. Wrapping the call in a
thread would let the caller stop waiting while the lookup kept running, which
is a false guarantee and can leak work, so it is deliberately not done. A
hard bound requires process-level supervision or network-namespace egress
policy outside this module.

Pinning is not enforcement by itself: the sender must connect only to the
returned addresses and preserve TLS SNI / Host. This module only decides which
addresses are eligible to be pinned.
"""
from __future__ import annotations

import ipaddress
import math
import re
import socket
from enum import StrEnum
from typing import NoReturn

__all__ = [
    "ResolverRefusal",
    "ResolverRefused",
    "StrictResolver",
]

_MAX_HOSTNAME_BYTES = 253
_MAX_LABEL_BYTES = 63
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_LEGACY_NUMERIC_LABEL = re.compile(r"(?:0[xX][0-9A-Fa-f]+|[0-9]+)")

# Host shape characters that make the input a URL/authority rather than a bare
# hostname. A backslash is included because some parsers treat it as a path
# separator; ``@`` because it introduces userinfo.
_URL_SHAPED_CHARACTERS = frozenset("/\\?#@")

_IPV4_PRIVATE = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_IPV4_LINK_LOCAL = (ipaddress.ip_network("169.254.0.0/16"),)
_IPV4_THIS_NETWORK = (ipaddress.ip_network("0.0.0.0/8"),)
_IPV4_SHARED = (ipaddress.ip_network("100.64.0.0/10"),)
_IPV4_DOCUMENTATION = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
_IPV4_BENCHMARK = (ipaddress.ip_network("198.18.0.0/15"),)
# Deprecated 6to4 relay anycast (RFC 7526). It is transition infrastructure,
# not a unicast destination, and ipaddress reports it as global.
_IPV4_6TO4_RELAY = (ipaddress.ip_network("192.88.99.0/24"),)

_IPV6_PRIVATE = (ipaddress.ip_network("fc00::/7"),)
_IPV6_LINK_LOCAL = (ipaddress.ip_network("fe80::/10"),)
_IPV6_SITE_LOCAL = (ipaddress.ip_network("fec0::/10"),)
_IPV6_DOCUMENTATION = (
    ipaddress.ip_network("2001:db8::/32"),
    ipaddress.ip_network("3fff::/20"),
)
_IPV6_BENCHMARK = (ipaddress.ip_network("2001:2::/48"),)
_IPV6_SPECIAL_USE = (
    ipaddress.ip_network("2001:10::/28"),
    ipaddress.ip_network("2001:20::/28"),
    ipaddress.ip_network("100::/64"),
)
_IPV6_IPV4_COMPATIBLE = (ipaddress.ip_network("::/96"),)
_IPV6_IPV4_TRANSLATED = (ipaddress.ip_network("::ffff:0:0:0/96"),)
_IPV6_SIX_TO_FOUR = (ipaddress.ip_network("2002::/16"),)
_IPV6_TEREDO = (ipaddress.ip_network("2001::/32"),)
_IPV6_NAT64 = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)

# Cloud metadata services are refused in every mode, including lab mode. Most
# are already link-local or shared, but naming them explicitly gives a stable
# refusal reason and survives a future reclassification of those ranges.
_METADATA_ADDRESSES = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("169.254.170.2"),
        ipaddress.ip_address("100.100.100.200"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class ResolverRefusal(StrEnum):
    """Stable refusal codes; tests and evidence may assert on these exactly."""

    HOST_NOT_TEXT = "HOST_NOT_TEXT"
    HOST_EMPTY = "HOST_EMPTY"
    HOST_WHITESPACE = "HOST_WHITESPACE"
    HOST_CONTROL_CHARACTER = "HOST_CONTROL_CHARACTER"
    HOST_URL_SHAPED = "HOST_URL_SHAPED"
    HOST_BRACKETED_IPV6_INVALID = "HOST_BRACKETED_IPV6_INVALID"
    HOST_COLON_AMBIGUOUS = "HOST_COLON_AMBIGUOUS"
    HOST_WILDCARD_OR_SCOPE = "HOST_WILDCARD_OR_SCOPE"
    HOST_LEGACY_NUMERIC = "HOST_LEGACY_NUMERIC"
    HOST_IDNA_INVALID = "HOST_IDNA_INVALID"
    HOST_INVALID_LABEL = "HOST_INVALID_LABEL"
    HOST_TOO_LONG = "HOST_TOO_LONG"
    ADDRESS_UNSPECIFIED = "ADDRESS_UNSPECIFIED"
    ADDRESS_LOOPBACK = "ADDRESS_LOOPBACK"
    ADDRESS_PRIVATE = "ADDRESS_PRIVATE"
    ADDRESS_LINK_LOCAL = "ADDRESS_LINK_LOCAL"
    ADDRESS_METADATA = "ADDRESS_METADATA"
    ADDRESS_MULTICAST = "ADDRESS_MULTICAST"
    ADDRESS_RESERVED = "ADDRESS_RESERVED"
    ADDRESS_DOCUMENTATION = "ADDRESS_DOCUMENTATION"
    ADDRESS_BENCHMARK = "ADDRESS_BENCHMARK"
    ADDRESS_SHARED = "ADDRESS_SHARED"
    ADDRESS_THIS_NETWORK = "ADDRESS_THIS_NETWORK"
    ADDRESS_SITE_LOCAL = "ADDRESS_SITE_LOCAL"
    ADDRESS_IPV4_COMPATIBLE = "ADDRESS_IPV4_COMPATIBLE"
    ADDRESS_IPV4_TRANSLATED = "ADDRESS_IPV4_TRANSLATED"
    ADDRESS_6TO4 = "ADDRESS_6TO4"
    ADDRESS_TEREDO = "ADDRESS_TEREDO"
    ADDRESS_NAT64 = "ADDRESS_NAT64"
    ADDRESS_SPECIAL_USE = "ADDRESS_SPECIAL_USE"
    ADDRESS_NOT_PUBLIC_UNICAST = "ADDRESS_NOT_PUBLIC_UNICAST"
    TOO_MANY_ADDRESSES = "TOO_MANY_ADDRESSES"
    RESOLUTION_FAILED = "RESOLUTION_FAILED"
    RESOLUTION_EMPTY = "RESOLUTION_EMPTY"
    RESOLUTION_INVALID = "RESOLUTION_INVALID"


class ResolverRefused(RuntimeError):
    """A hostname could not be turned into a safe pin set.

    ``reason`` is a stable code and ``detail`` names the specific rule and the
    value that violated it. There is no "empty result means failure" path.
    """

    def __init__(self, reason: ResolverRefusal, detail: str = ""):
        self.reason = reason
        self.detail = detail
        message = f"{reason.value}: {detail}" if detail else reason.value
        super().__init__(message)


class StrictResolver:
    """Resolve a hostname to an ordered, all-public pin set.

    ``resolve`` takes a bare hostname, never a URL. It accepts a canonical IP
    literal as long as that literal passes the same address policy (an IP
    literal "resolves to itself"). Legacy numeric forms are refused rather
    than handed to ``getaddrinfo``, which interprets them inconsistently
    across platforms.

    ``timeout_seconds`` is retained but cannot bound ``socket.getaddrinfo``;
    see the module docstring for why and what a hard bound would require.
    """

    def __init__(
        self,
        *,
        allow_private: bool = False,
        timeout_seconds: float = 5.0,
        max_addresses: int = 32,
    ):
        if not isinstance(allow_private, bool):
            raise TypeError("allow_private must be a bool")
        if (
            isinstance(max_addresses, bool)
            or not isinstance(max_addresses, int)
            or max_addresses < 1
        ):
            raise ValueError("max_addresses must be a positive integer")
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(float(timeout_seconds))
            or timeout_seconds <= 0
        ):
            raise ValueError(
                "timeout_seconds must be a positive finite number"
            )
        self.allow_private = allow_private
        self.timeout_seconds = float(timeout_seconds)
        self.max_addresses = max_addresses

    def __call__(self, host: str) -> list[str]:
        """Satisfy ``live_transport.Resolver`` (``__call__(host)``)."""
        return self.resolve(host)

    def resolve(self, host: str) -> list[str]:
        """Return safe pinned addresses for ``host``, or raise.

        The order returned by ``getaddrinfo`` is preserved and duplicates are
        removed. No sorting is performed, because a sender may prefer the
        resolver's first address. The list is never empty on failure; every
        failure raises ``ResolverRefused``.
        """
        kind, value = _screen_host(host)
        if kind == "literal":
            validated = _validate_address(
                value, allow_private=self.allow_private
            )
            return [str(validated)]

        lookup_host = value
        try:
            infos = socket.getaddrinfo(
                lookup_host,
                None,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except (socket.gaierror, OSError, UnicodeError, ValueError) as exc:
            _refuse(
                ResolverRefusal.RESOLUTION_FAILED,
                f"getaddrinfo failed for {lookup_host!r}: "
                f"{type(exc).__name__}: {exc}",
            )

        try:
            entries = list(infos)
        except TypeError:
            _refuse(
                ResolverRefusal.RESOLUTION_INVALID,
                "getaddrinfo returned a non-iterable result",
            )
        if not entries:
            _refuse(
                ResolverRefusal.RESOLUTION_EMPTY,
                f"getaddrinfo returned no addresses for {lookup_host!r}",
            )

        pinned: list[str] = []
        seen: set[str] = set()
        for index, entry in enumerate(entries):
            address_text = _sockaddr_text(entry, index)
            if "%" in address_text:
                _refuse(
                    ResolverRefusal.RESOLUTION_INVALID,
                    f"getaddrinfo entry {index} carries an interface scope: "
                    f"{address_text!r}",
                )
            try:
                address = ipaddress.ip_address(address_text)
            except ValueError:
                _refuse(
                    ResolverRefusal.RESOLUTION_INVALID,
                    f"getaddrinfo entry {index} is not an IP address: "
                    f"{address_text!r}",
                )
            normalized = str(
                _validate_address(address, allow_private=self.allow_private)
            )
            if normalized in seen:
                continue
            seen.add(normalized)
            pinned.append(normalized)
            if len(pinned) > self.max_addresses:
                # Refuse as soon as the bound is exceeded. Returning any prefix
                # would violate all-or-nothing and silently narrow the pin set.
                _refuse(
                    ResolverRefusal.TOO_MANY_ADDRESSES,
                    f"resolution produced more than {self.max_addresses} "
                    f"distinct addresses for {lookup_host!r}",
                )
        return pinned


def _screen_host(
    host: str,
) -> tuple[str, str | ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Validate ``host`` shape; return a literal or a normalized hostname."""
    if not isinstance(host, str):
        _refuse(
            ResolverRefusal.HOST_NOT_TEXT,
            f"host must be a string, got {type(host).__name__}",
        )
    if not host:
        _refuse(ResolverRefusal.HOST_EMPTY, "host is empty")
    if any(character.isspace() for character in host):
        _refuse(
            ResolverRefusal.HOST_WHITESPACE,
            "host contains whitespace; this takes a bare hostname, not a URL",
        )
    if any(
        ord(character) < 0x20 or ord(character) == 0x7F for character in host
    ):
        _refuse(
            ResolverRefusal.HOST_CONTROL_CHARACTER,
            "host contains a control character",
        )

    if host.startswith("[") or host.endswith("]"):
        if not (host.startswith("[") and host.endswith("]")):
            _refuse(
                ResolverRefusal.HOST_BRACKETED_IPV6_INVALID,
                f"host {host!r} has an unmatched bracket",
            )
        inner = host[1:-1]
        if "%" in inner:
            _refuse(
                ResolverRefusal.HOST_WILDCARD_OR_SCOPE,
                f"bracketed host {host!r} carries an interface scope; a "
                "pinned address must be a bare IPv6 literal",
            )
        try:
            address = ipaddress.IPv6Address(inner)
        except ValueError:
            _refuse(
                ResolverRefusal.HOST_BRACKETED_IPV6_INVALID,
                f"bracketed host {host!r} does not contain a valid IPv6 "
                "literal",
            )
        return "literal", address

    if "://" in host or any(
        character in host for character in _URL_SHAPED_CHARACTERS
    ):
        _refuse(
            ResolverRefusal.HOST_URL_SHAPED,
            f"host {host!r} contains a scheme or path; this takes a bare "
            "hostname, not a URL",
        )
    if "%" in host:
        _refuse(
            ResolverRefusal.HOST_WILDCARD_OR_SCOPE,
            f"host {host!r} contains a percent sign (zone scope or "
            "percent-encoding)",
        )
    if "*" in host:
        _refuse(
            ResolverRefusal.HOST_WILDCARD_OR_SCOPE,
            f"host {host!r} contains a wildcard",
        )

    if host.endswith("."):
        base = host[:-1]
        if base.endswith("."):
            _refuse(
                ResolverRefusal.HOST_INVALID_LABEL,
                f"host {host!r} has multiple trailing dots",
            )
    else:
        base = host
    if not base:
        _refuse(ResolverRefusal.HOST_EMPTY, "host is empty after the root dot")

    try:
        address = ipaddress.ip_address(base)
    except ValueError:
        address = None
    if address is not None:
        return "literal", address

    if ":" in base:
        _refuse(
            ResolverRefusal.HOST_COLON_AMBIGUOUS,
            f"host {host!r} contains ':' but is not a valid IPv6 literal; "
            "ports and schemes are not part of a bare hostname",
        )

    if all(
        _LEGACY_NUMERIC_LABEL.fullmatch(label) for label in base.split(".")
    ):
        _refuse(
            ResolverRefusal.HOST_LEGACY_NUMERIC,
            f"host {host!r} is a legacy numeric address form; getaddrinfo "
            "interprets these inconsistently, so it is refused",
        )

    try:
        ascii_host = base.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        _refuse(
            ResolverRefusal.HOST_IDNA_INVALID,
            f"host {host!r} is not valid IDNA: {exc}",
        )

    # IDNA normalization is a second identity for the same name: fullwidth
    # digits (U+FF11..) such as the fullwidth spelling of 127.0.0.1 normalize
    # to ASCII "127.0.0.1", and circled digits normalize to "123". Re-running
    # the literal and legacy-numeric screens on the *normalized* text is what
    # stops a Unicode spelling from reaching getaddrinfo as an address it
    # would reinterpret.
    try:
        normalized_address = ipaddress.ip_address(ascii_host)
    except ValueError:
        normalized_address = None
    if normalized_address is not None:
        return "literal", normalized_address
    if all(
        _LEGACY_NUMERIC_LABEL.fullmatch(label)
        for label in ascii_host.split(".")
    ):
        _refuse(
            ResolverRefusal.HOST_LEGACY_NUMERIC,
            f"host {host!r} normalizes to the legacy numeric form "
            f"{ascii_host!r}; getaddrinfo interprets these inconsistently",
        )
    if len(ascii_host.encode("ascii")) > _MAX_HOSTNAME_BYTES:
        _refuse(
            ResolverRefusal.HOST_TOO_LONG,
            f"host {host!r} exceeds {_MAX_HOSTNAME_BYTES} bytes",
        )
    for label in ascii_host.split("."):
        if not label:
            _refuse(
                ResolverRefusal.HOST_INVALID_LABEL,
                f"host {host!r} contains an empty label",
            )
        if len(label.encode("ascii")) > _MAX_LABEL_BYTES:
            _refuse(
                ResolverRefusal.HOST_INVALID_LABEL,
                f"host {host!r} contains a label longer than "
                f"{_MAX_LABEL_BYTES} bytes",
            )
        if not _LABEL.fullmatch(label):
            _refuse(
                ResolverRefusal.HOST_INVALID_LABEL,
                f"host {host!r} contains an invalid hostname label "
                f"{label!r}",
            )
    return "hostname", ascii_host


def _sockaddr_text(entry: object, index: int) -> str:
    if not isinstance(entry, (tuple, list)) or len(entry) < 5:
        _refuse(
            ResolverRefusal.RESOLUTION_INVALID,
            f"getaddrinfo entry {index} is not a five-tuple",
        )
    sockaddr = entry[4]
    if not isinstance(sockaddr, (tuple, list)) or not sockaddr:
        _refuse(
            ResolverRefusal.RESOLUTION_INVALID,
            f"getaddrinfo entry {index} has no sockaddr",
        )
    raw = sockaddr[0]
    if not isinstance(raw, str):
        _refuse(
            ResolverRefusal.RESOLUTION_INVALID,
            f"getaddrinfo entry {index} address is not a string",
        )
    if not raw or raw != raw.strip():
        _refuse(
            ResolverRefusal.RESOLUTION_INVALID,
            f"getaddrinfo entry {index} address is empty or padded: {raw!r}",
        )
    return raw


def _validate_address(
    address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(address, ipaddress.IPv4Address):
        return _validate_ipv4(address, allow_private=allow_private)
    return _validate_ipv6(address, allow_private=allow_private)


def _validate_ipv4(
    address: ipaddress.IPv4Address, *, allow_private: bool
) -> ipaddress.IPv4Address:
    if address.is_unspecified:
        _refuse(
            ResolverRefusal.ADDRESS_UNSPECIFIED,
            f"address {address} is the unspecified address 0.0.0.0/32",
        )
    if address.is_loopback:
        if allow_private:
            return address
        _refuse(
            ResolverRefusal.ADDRESS_LOOPBACK,
            f"address {address} is loopback (127.0.0.0/8)",
        )
    if address in _METADATA_ADDRESSES:
        _refuse(
            ResolverRefusal.ADDRESS_METADATA,
            f"address {address} is a cloud metadata endpoint; refused in "
            "every mode",
        )
    if _in_networks(address, _IPV4_LINK_LOCAL):
        _refuse(
            ResolverRefusal.ADDRESS_LINK_LOCAL,
            f"address {address} is link-local (169.254.0.0/16)",
        )
    if address.is_multicast:
        _refuse(
            ResolverRefusal.ADDRESS_MULTICAST,
            f"address {address} is multicast (224.0.0.0/4)",
        )
    if _in_networks(address, _IPV4_THIS_NETWORK):
        _refuse(
            ResolverRefusal.ADDRESS_THIS_NETWORK,
            f"address {address} is in the this-network range 0.0.0.0/8",
        )
    if _in_networks(address, _IPV4_DOCUMENTATION):
        _refuse(
            ResolverRefusal.ADDRESS_DOCUMENTATION,
            f"address {address} is in an IPv4 documentation range",
        )
    if _in_networks(address, _IPV4_BENCHMARK):
        _refuse(
            ResolverRefusal.ADDRESS_BENCHMARK,
            f"address {address} is in the benchmarking range 198.18.0.0/15",
        )
    if _in_networks(address, _IPV4_6TO4_RELAY):
        _refuse(
            ResolverRefusal.ADDRESS_6TO4,
            f"address {address} is the deprecated 6to4 relay anycast "
            "192.88.99.0/24",
        )
    if _in_networks(address, _IPV4_SHARED):
        _refuse(
            ResolverRefusal.ADDRESS_SHARED,
            f"address {address} is shared address space (100.64.0.0/10)",
        )
    if address.is_reserved:
        _refuse(
            ResolverRefusal.ADDRESS_RESERVED,
            f"address {address} is reserved (240.0.0.0/4 or broadcast)",
        )
    if _in_networks(address, _IPV4_PRIVATE):
        if allow_private:
            return address
        _refuse(
            ResolverRefusal.ADDRESS_PRIVATE,
            f"address {address} is private (RFC 1918)",
        )
    if address.is_private:
        _refuse(
            ResolverRefusal.ADDRESS_SPECIAL_USE,
            f"address {address} is in a special-purpose range that is not "
            "RFC 1918 private space",
        )
    if not address.is_global:
        _refuse(
            ResolverRefusal.ADDRESS_NOT_PUBLIC_UNICAST,
            f"address {address} is not public unicast",
        )
    return address


def _validate_ipv6(
    address: ipaddress.IPv6Address, *, allow_private: bool
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if address.is_unspecified:
        _refuse(
            ResolverRefusal.ADDRESS_UNSPECIFIED,
            f"address {address} is the unspecified address ::/128",
        )
    if address.is_loopback:
        if allow_private:
            return address
        _refuse(
            ResolverRefusal.ADDRESS_LOOPBACK,
            f"address {address} is loopback (::1/128)",
        )

    mapped = address.ipv4_mapped
    if mapped is not None:
        # Unwrap and judge the embedded IPv4 destination, then return the
        # unwrapped form. Accepting the mapped wrapper itself would let a
        # private IPv4 target ride on an IPv6-looking literal.
        return _validate_address(mapped, allow_private=allow_private)

    if _in_networks(address, _IPV6_IPV4_COMPATIBLE):
        _refuse(
            ResolverRefusal.ADDRESS_IPV4_COMPATIBLE,
            f"address {address} is a deprecated IPv4-compatible IPv6 form "
            "(::/96)",
        )
    if _in_networks(address, _IPV6_IPV4_TRANSLATED):
        # "::ffff:0:a.b.c.d" is the IPv4-translated form used by SIIT and
        # RFC 6052-style translators. ipaddress does not report these as
        # mapped, and they pass is_global, so the low 32 bits are unwrapped
        # and judged as the IPv4 destination they actually reach.
        embedded = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
        _refuse(
            ResolverRefusal.ADDRESS_IPV4_TRANSLATED,
            f"address {address} is an IPv4-translated IPv6 form that embeds "
            f"{embedded}; transition forms are refused",
        )
    if address in _METADATA_ADDRESSES:
        _refuse(
            ResolverRefusal.ADDRESS_METADATA,
            f"address {address} is a cloud metadata endpoint; refused in "
            "every mode",
        )
    if _in_networks(address, _IPV6_LINK_LOCAL):
        _refuse(
            ResolverRefusal.ADDRESS_LINK_LOCAL,
            f"address {address} is link-local (fe80::/10)",
        )
    if address.is_site_local or _in_networks(address, _IPV6_SITE_LOCAL):
        _refuse(
            ResolverRefusal.ADDRESS_SITE_LOCAL,
            f"address {address} is deprecated site-local (fec0::/10)",
        )
    if address.is_multicast:
        _refuse(
            ResolverRefusal.ADDRESS_MULTICAST,
            f"address {address} is multicast (ff00::/8)",
        )
    if _in_networks(address, _IPV6_DOCUMENTATION):
        _refuse(
            ResolverRefusal.ADDRESS_DOCUMENTATION,
            f"address {address} is in an IPv6 documentation range",
        )
    if _in_networks(address, _IPV6_BENCHMARK):
        _refuse(
            ResolverRefusal.ADDRESS_BENCHMARK,
            f"address {address} is in the benchmarking range 2001:2::/48",
        )
    if _in_networks(address, _IPV6_SIX_TO_FOUR):
        _refuse(
            ResolverRefusal.ADDRESS_6TO4,
            f"address {address} is a 6to4 transition address (2002::/16); "
            "transition forms are refused",
        )
    if _in_networks(address, _IPV6_TEREDO):
        _refuse(
            ResolverRefusal.ADDRESS_TEREDO,
            f"address {address} is a Teredo transition address (2001::/32); "
            "transition forms are refused",
        )
    if _in_networks(address, _IPV6_NAT64):
        _refuse(
            ResolverRefusal.ADDRESS_NAT64,
            f"address {address} is a NAT64 address (64:ff9b::/96 or "
            "64:ff9b:1::/48); transition forms are refused",
        )
    if address.is_reserved:
        _refuse(
            ResolverRefusal.ADDRESS_RESERVED,
            f"address {address} is reserved",
        )
    if _in_networks(address, _IPV6_PRIVATE):
        if allow_private:
            return address
        _refuse(
            ResolverRefusal.ADDRESS_PRIVATE,
            f"address {address} is private (fc00::/7 unique local)",
        )
    if _in_networks(address, _IPV6_SPECIAL_USE):
        _refuse(
            ResolverRefusal.ADDRESS_SPECIAL_USE,
            f"address {address} is special-use, not globally routable",
        )
    if address.is_private:
        _refuse(
            ResolverRefusal.ADDRESS_SPECIAL_USE,
            f"address {address} is in a special-purpose range that is not "
            "fc00::/7 private space",
        )
    if address.ipv4_mapped is not None:
        # Unreachable after the early unwrap above; kept as a defensive
        # invariant so the wrapper can never be returned as public.
        _refuse(
            ResolverRefusal.ADDRESS_NOT_PUBLIC_UNICAST,
            f"address {address} is an IPv4-mapped IPv6 form",
        )
    if not address.is_global:
        _refuse(
            ResolverRefusal.ADDRESS_NOT_PUBLIC_UNICAST,
            f"address {address} is not public unicast",
        )
    return address


def _in_networks(address, networks) -> bool:
    return any(
        address.version == network.version and address in network
        for network in networks
    )


def _refuse(reason: ResolverRefusal, detail: str) -> NoReturn:
    raise ResolverRefused(reason, detail)
