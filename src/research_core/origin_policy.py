"""Origin policy for class probes that can change shared state.

Most read-only classes may run against any authorized origin. Cache poisoning is
different: it writes an unkeyed value into a shared cache, which is an external
effect on other users. Until a separate safety review authorizes that effect
against a real target, this class is restricted to the loopback lab.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import unquote, urlsplit


_STATE_CHANGING_PATH = re.compile(
    r"(?i)(?<![a-z0-9])(?:logout|log-out|log_out|logoff|log-off|signout|"
    r"sign-out|sign_out|signoff|sign-off|delete|remove|destroy|purge|erase|"
    r"undelete|restore|reset|revoke|disable|deactivate|suspend|close|cancel|"
    r"unsubscribe|transfer|withdraw|purchase|checkout|activate|confirm|verify)"
    r"(?![a-z0-9])"
)

# How many decode passes are attempted. One pass misses `%252e%252e`; a bounded
# loop catches the common double-encoded form without looping on adversarial input.
_MAX_DECODE_PASSES = 3


def _decode_bounded(value: str) -> str:
    current = value
    for _ in range(_MAX_DECODE_PASSES):
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return current


def _path_only(value: object) -> str:
    """The path and query of a value, never an origin or a host name.

    Callers normally pass a path template. A full URL is accepted defensively but
    reduced to its path first, so a verb in a host (``logout.example.com``) cannot
    make a safe path look state-changing.
    """
    text = str(value or "")
    if "://" in text or text.startswith("//"):
        try:
            split = urlsplit(text)
        except ValueError:
            return text
        query = f"?{split.query}" if split.query else ""
        return (split.path or "/") + query
    return text


def is_state_changing_path(path: object) -> bool:
    """Whether a request path or query names an action that changes state.

    A GET on such a request can still mutate: logout and email-confirmation links
    act on a bare fetch, and one-click delete paths exist. Recon and live class
    probing therefore treat these paths as out of bounds rather than read-only.

    The verb set deliberately over-includes ambiguous commerce words (``checkout``,
    ``purchase``, ``reset``): a GET on ``/checkout`` often renders a form, but it
    creates an order on some applications, and this tool does not get to guess.
    The cost is lost coverage on GET-safe pages; the alternative is a probe that
    can mutate a target. Percent-encoded separators are decoded (bounded, for
    double encoding), camelCase compounds are split, and ordinary words that
    merely contain a verb (``deletion``, ``purchases``) are not matched.
    """
    decoded = _decode_bounded(_path_only(path))
    normalized = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", decoded).lower()
    return bool(_STATE_CHANGING_PATH.search(normalized))


def is_traversal_path(path: object) -> bool:
    """Whether a path contains a ``..`` segment after bounded decoding.

    A crawler that follows traversal is testing for traversal, which is a
    different operation from observing surface. Checking the decoded form is what
    catches ``%2e%2e`` and ``%252e%252e``.
    """
    decoded = _decode_bounded(_path_only(path)).replace("\\", "/")
    return any(segment == ".." for segment in decoded.split("/"))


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


__all__ = ["is_loopback_origin", "is_state_changing_path", "is_traversal_path"]
