"""Origin policy for class probes that can change shared state.

Most read-only classes may run against any authorized origin. Cache poisoning is
different: it writes an unkeyed value into a shared cache, which is an external
effect on other users. Until a separate safety review authorizes that effect
against a real target, this class is restricted to the loopback lab.
"""
from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit


def is_loopback_origin(origin: str) -> bool:
    """Whether an origin names the local machine.

    Accepts ``localhost`` and any IP address in a loopback range, including the
    IPv6 loopback. A malformed origin is not loopback: the caller must fail
    closed rather than treat an unparsable value as local.
    """
    try:
        parsed = urlsplit(str(origin or ""))
        if parsed.scheme not in {"http", "https"}:
            return False
        host = parsed.hostname or ""
    except ValueError:
        return False
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


__all__ = ["is_loopback_origin"]
