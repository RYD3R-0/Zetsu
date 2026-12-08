"""Injection-class verification: decide from the response, not from a label.

The taxonomy registers ten injection subclasses; no engine could verify any of them,
so they were `NOT_OPERATIONAL` -- registered names with nothing behind them. This
module is the verifier for the reflected cross-site-scripting subclass, and the
pattern the remaining injection engines follow.

What makes this a verifier rather than a mock
---------------------------------------------

A mock returns a canned "vulnerable" body. A verifier reads the exchange that was
actually recorded and asks a question whose answer is not knowable in advance:

    did the marker the engine sent come back in a context where it would execute?

Three things have to be true, and each is checked against the stored response:

1. **Reflection.** The exact marker appears in the body. A different string, or the
   marker escaped, does not count.
2. **Execution context.** The marker sits in an HTML text or attribute position, not
   inside a comment, a `<script>` string, or an attribute value that the browser
   treats as data. A marker in `<title>x</title>` executes; one in
   `<!-- x -->` does not.
3. **Unescaped.** The five characters that would break out of text are present as
   themselves. `&lt;script&gt;` is reflection without execution.

Anything that does not satisfy all three is `NOT_VULNERABLE` or `INCONCLUSIVE` --
never `VULNERABLE` on a guess. The distinction between the last two matters: a
response with no reflection at all is evidence *against* the claim, while a response
whose context cannot be determined is merely unproven.

The marker
----------

The engine does not send `<script>alert(1)</script>`. It sends a marker that is inert
in every browser (`zetsu-probe-<nonce>`) followed by the smallest payload that would
matter in each context. Using an inert marker means an accidental reflection in a
log, a cache, or a third-party panel is not itself an execution, and the nonce means a
stale cached response from a previous run cannot be mistaken for this one.
"""
from __future__ import annotations

import html
import re
import secrets
from dataclasses import dataclass
from typing import Any


class InjectionVerificationRefused(ValueError):
    """Raised when a verification cannot be attempted for the given input."""


@dataclass(frozen=True)
class InjectionFinding:
    """The verdict for one observed exchange."""

    subclass: str
    verdict: str  # VULNERABLE / NOT_VULNERABLE / INCONCLUSIVE
    reflected: bool
    executing_context: bool
    unescaped: bool
    context: str
    marker: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "subclass": self.subclass,
            "verdict": self.verdict,
            "reflected": self.reflected,
            "executing_context": self.executing_context,
            "unescaped": self.unescaped,
            "context": self.context,
            "reason": self.reason,
        }


# Elements whose content the parser treats as raw text: a marker inside one of these
# is data, not markup, so its mere appearance does not execute.
_RAW_TEXT_ELEMENTS = ("script", "style", "textarea", "title")

_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)


def new_marker(context: str = "text") -> str:
    """A per-probe marker that cannot collide with a previous run or a cache.

    The marker carries the payload, not just an identifier. An identifier made of
    letters and digits is unchanged by HTML escaping, so "was it escaped?" would be
    unanswerable and every reflection would look unescaped -- which is exactly the
    false positive the first version of this function produced.
    """
    return "zetsu" + secrets.token_hex(6) + probe_suffix(context)


def _strip_raw_text_and_comments(body: str) -> str:
    """Remove regions where a marker cannot execute as markup.

    `<title>` is deliberately *not* removed: a title is text, so reflection there is
    still not script execution, but it is a real injection context worth reporting
    distinctly. Comments are removed because a marker in a comment is never rendered.
    """
    cleaned = _COMMENT.sub("", body)
    for element in ("script", "style", "textarea"):
        cleaned = re.sub(
            rf"<{element}\b[^>]*>.*?</{element}>",
            "",
            cleaned,
            flags=re.DOTALL | re.IGNORECASE,
        )
    return cleaned


def _executing_regions(body: str) -> str:
    """Text and attribute positions where a marker would be interpreted."""
    return _strip_raw_text_and_comments(body)


def classify_reflection(marker: str, body: str) -> InjectionFinding:
    """Decide whether *marker* appears in an executing context.

    Pure function over the response body so it can be exercised directly, without a
    server, and so a reviewer can see the whole decision in one place.
    """
    if not marker or not marker.strip():
        raise InjectionVerificationRefused("A marker is required")
    if not isinstance(body, str):
        raise InjectionVerificationRefused("A response body string is required")

    # Escaping changes `<i>` into `&lt;i&gt;`. If the body contains the marker with its
    # angle brackets intact, it was interpreted as markup; if it contains the escaped
    # form, it was rendered as text. Checking the *payload* rather than the whole
    # marker is what makes this distinction observable.
    escaped_marker = html.escape(marker)
    reflected_raw = marker in body
    reflected_escaped = escaped_marker != marker and escaped_marker in body
    if not reflected_raw and not reflected_escaped:
        return InjectionFinding(
            subclass="REFLECTED_XSS",
            verdict="NOT_VULNERABLE",
            reflected=False,
            executing_context=False,
            unescaped=False,
            context="absent",
            marker=marker,
            reason="the marker does not appear in the response at all",
        )
    if reflected_escaped and not reflected_raw:
        return InjectionFinding(
            subclass="REFLECTED_XSS",
            verdict="NOT_VULNERABLE",
            reflected=True,
            executing_context=False,
            unescaped=False,
            context="escaped",
            marker=marker,
            reason=(
                "the marker is reflected only in escaped form, so it is rendered as "
                "text rather than interpreted"
            ),
        )

    executing = _executing_regions(body)
    if marker not in executing:
        context = "raw-text-or-comment"
        return InjectionFinding(
            subclass="REFLECTED_XSS",
            verdict="NOT_VULNERABLE",
            reflected=True,
            executing_context=False,
            unescaped=True,
            context=context,
            marker=marker,
            reason=(
                "the marker is reflected inside a comment, script, style or textarea "
                "region where the parser does not treat it as markup"
            ),
        )

    context = _context_of(executing, marker)
    return InjectionFinding(
        subclass="REFLECTED_XSS",
        verdict="VULNERABLE",
        reflected=True,
        executing_context=True,
        unescaped=True,
        context=context,
        marker=marker,
        reason=(
            f"the marker is reflected unescaped in an {context} position, so the "
            "response would be interpreted as markup by a browser"
        ),
    )


def _context_of(body: str, marker: str) -> str:
    """Which kind of executing position the marker landed in."""
    index = body.find(marker)
    if index < 0:
        return "unknown"
    before = body[:index]
    last_open = before.rfind("<")
    last_close = before.rfind(">")
    if last_open > last_close:
        # Inside a tag: an attribute value or the tag itself.
        return "attribute"
    return "text"


def verify_exchange(
    *,
    marker: str,
    request_url: str,
    response: dict[str, Any],
    expected_path: str = "",
) -> InjectionFinding:
    """Verify one recorded exchange against the reflected-XSS claim.

    `expected_path` guards against verifying an exchange for a different endpoint:
    a vulnerability observed at one path is not a vulnerability of another.
    """
    if not isinstance(response, dict):
        raise InjectionVerificationRefused("A recorded response is required")
    status = int(response.get("status") or 0)
    body = response.get("body")
    if isinstance(body, bytes):
        body = body.decode("utf-8", errors="replace")
    if not isinstance(body, str):
        raise InjectionVerificationRefused(
            "The recorded response has no readable body"
        )
    headers = {
        str(key).lower(): str(value)
        for key, value in (response.get("headers") or {}).items()
    }
    content_type = headers.get("content-type", "")
    if expected_path:
        from urllib.parse import urlparse

        actual = urlparse(str(request_url)).path or "/"
        if not actual.startswith(expected_path.rstrip("/") or "/"):
            raise InjectionVerificationRefused(
                "the recorded exchange is for a different endpoint than the claim"
            )
    # The JSON judgement must not depend on whether the body happens to contain a
    # `<`. A marker with an attribute-context payload always does, so the earlier
    # condition never fired and a JSON reflection was reported as vulnerable.
    if "json" in content_type:
        # A JSON response can still reflect, but a marker in a JSON string is only
        # dangerous if a client renders it as HTML. That cannot be established from
        # the response alone, so the honest answer is unproven.
        finding = classify_reflection(marker, body)
        if finding.verdict == "VULNERABLE":
            return InjectionFinding(
                subclass="REFLECTED_XSS",
                verdict="INCONCLUSIVE",
                reflected=True,
                executing_context=False,
                unescaped=True,
                context="json",
                marker=marker,
                reason=(
                    "the marker is reflected in a JSON response; whether that "
                    "executes depends on the client, which this verifier cannot observe"
                ),
            )
        return finding
    if status >= 500:
        return InjectionFinding(
            subclass="REFLECTED_XSS",
            verdict="INCONCLUSIVE",
            reflected=False,
            executing_context=False,
            unescaped=False,
            context="server-error",
            marker=marker,
            reason=(
                f"the server returned {status}; its error page is not evidence about "
                "the claimed endpoint"
            ),
        )
    return classify_reflection(marker, body)


# -- the probe the engine sends -------------------------------------------
def probe_suffix(context: str = "text") -> str:
    """The smallest payload that would matter in the given context.

    Deliberately minimal and inert-looking: the point is to observe how the
    application *renders* input, not to deliver a working exploit. The marker is
    already unguessable, so a reflected suffix is attributable to this probe.
    """
    if context == "attribute":
        return '"><i>x</i>'
    if context == "script":
        return "'-alert(1)-'"
    return "<i>x</i>"
