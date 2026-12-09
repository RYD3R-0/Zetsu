"""DOM XSS verification, decided from a rendered page.

Reflected XSS is decided from a response body. DOM XSS cannot be: the payload may
never appear in the HTML at all, and the sink that consumes it runs only after the
page's own JavaScript executes. A server-side verifier therefore cannot answer the
question, which is why `INJ-03` was declared unrepresentable.

What makes this a verifier
--------------------------

It navigates with a real browser, then asks the *rendered* document three questions:

1. **Did the payload survive as markup?** A marker inside a text node is inert. A
   marker that became an element, or that set an event-handler attribute, is not.
2. **Did anything execute?** A canary expression is injected alongside the marker. If
   the page evaluated it, the canary reports through a channel the page cannot forge
   after the fact: the value is written to a property the verifier reads back.
3. **Is the sink reachable without the payload?** The same page is loaded with a
   benign value. If the canary fires *without* the payload, the page is executing
   something of its own and the observation is not attributable to this probe.

The third question is what stops the most common false positive in DOM XSS testing:
a page that already has an inline handler, or a test harness that evaluates
everything, looks vulnerable to a verifier that only checks "did my marker execute".

What it will not do
-------------------

It does not use an alert box: a dialog blocks the page and a headless browser may
auto-dismiss it, so a blocked navigation and a non-vulnerable page look identical. It
records a value instead, which is observable whether or not anything is listening.

It does not use `browser_run_code_unsafe`. That tool would let the verifier run
arbitrary code in the browser, which is a larger capability than this needs and one
the adapter refuses on purpose.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass
from typing import Any


class DomXssRefused(ValueError):
    """Raised when a DOM XSS check cannot be attempted."""


@dataclass(frozen=True)
class DomXssFinding:
    subclass: str
    verdict: str  # VULNERABLE / NOT_VULNERABLE / INCONCLUSIVE
    marker_rendered_as_markup: bool
    canary_executed: bool
    canary_executes_without_payload: bool
    sink_context: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "subclass": self.subclass,
            "verdict": self.verdict,
            "marker_rendered_as_markup": self.marker_rendered_as_markup,
            "canary_executed": self.canary_executed,
            "canary_executes_without_payload": self.canary_executes_without_payload,
            "sink_context": self.sink_context,
            "reason": self.reason,
        }


def new_canary() -> str:
    """A unique property name, so a previous page cannot leave a stale signal."""
    return "zetsu_canary_" + secrets.token_hex(6)


def payload_marker(canary: str, *, context: str = "html") -> str:
    """The value to inject. Inert unless the page treats it as markup.

    The marker sets a property rather than showing a dialog: a dialog blocks the page
    and may be auto-dismissed headlessly, which would make "blocked" and "not
    vulnerable" indistinguishable.
    """
    if not canary or not canary.strip():
        raise DomXssRefused("A canary name is required")
    if context == "attribute":
        return f'"><img src=x onerror="window.{canary}=1">'
    if context == "script":
        return f"';window.{canary}=1;//"
    return f'<img src=x onerror="window.{canary}=1">'


# -- reading the rendered page --------------------------------------------
#
# The snapshot is an accessibility tree: an injected element becomes its own node
# line, while a value that reached a text sink appears inside a node's text. Matching
# for `<img` anywhere in the snapshot is therefore wrong -- the payload's own source
# text contains it, so a page that safely escaped the value looks exactly like one
# that parsed it.
#
# A rendered element is a node line of its own: `- img [ref=...]` or
# `- generic [ref=...]: <img ...>`. A text sink produces a line whose *value* starts
# with the payload. The distinguishing test is whether the line is a new node or the
# text content of an existing one.
_NODE_LINE = re.compile(r"^\s*-\s+(img|svg|iframe|script|object|embed|generic|link)\b", re.IGNORECASE)
_INJECTED_ELEMENT = re.compile(r"(?m)^\s*-\s+(img|svg|iframe|script|object|embed)\b", re.IGNORECASE)


def classify_rendered_page(
    *,
    canary: str,
    snapshot: str,
    canary_value: object,
    baseline_value: object,
    marker: str = "",
) -> DomXssFinding:
    """Decide DOM XSS from the rendered snapshot and two canary reads.

    `canary_value` is what the verifier read back after loading the payload;
    `baseline_value` is what it read with a benign value. Pure over its inputs so
    the decision can be reviewed in one place and tested without a browser.
    """
    if not canary or not canary.strip():
        raise DomXssRefused("A canary name is required")
    if not isinstance(snapshot, str):
        raise DomXssRefused("A rendered snapshot string is required")

    canary_executed = canary_value not in (None, "", 0, False)
    baseline_fired = baseline_value not in (None, "", 0, False)

    # An injected element shows up as a node of its own. Its *source text* showing up
    # inside a node's value means the sink escaped it, which is the safe outcome and
    # must not be reported as markup.
    rendered_markup = bool(_INJECTED_ELEMENT.search(snapshot))

    if baseline_fired:
        return DomXssFinding(
            subclass="INJ-03",
            verdict="INCONCLUSIVE",
            marker_rendered_as_markup=rendered_markup,
            canary_executed=canary_executed,
            canary_executes_without_payload=True,
            sink_context="pre-existing",
            reason=(
                "the canary fired without the payload, so the page evaluates "
                "something of its own and this observation cannot be attributed to "
                "the injected value"
            ),
        )
    if canary_executed:
        return DomXssFinding(
            subclass="INJ-03",
            verdict="VULNERABLE",
            marker_rendered_as_markup=rendered_markup,
            canary_executed=True,
            canary_executes_without_payload=False,
            sink_context="event-handler" if rendered_markup else "script",
            reason=(
                "the injected value caused the canary to execute while the same page "
                "did not execute it without the payload"
            ),
        )
    if rendered_markup:
        return DomXssFinding(
            subclass="INJ-03",
            verdict="INCONCLUSIVE",
            marker_rendered_as_markup=True,
            canary_executed=False,
            canary_executes_without_payload=False,
            sink_context="markup-without-execution",
            reason=(
                "the payload was rendered as markup but the canary did not execute; "
                "the sink exists but its execution could not be established"
            ),
        )
    return DomXssFinding(
        subclass="INJ-03",
        verdict="NOT_VULNERABLE",
        marker_rendered_as_markup=False,
        canary_executed=False,
        canary_executes_without_payload=False,
        sink_context="none",
        reason=(
            "the payload was neither rendered as markup nor executed, so the value "
            "reached an inert sink"
        ),
    )


_RESULT_BLOCK = re.compile(r"### Result\s*\n(.*?)(?:\n###|\Z)", re.DOTALL)


def interpret_evaluate_result(text: str) -> object:
    """Extract the value a `browser_evaluate` call returned.

    The server wraps the value in a fenced report (`### Result` followed by the JSON
    encoded value, then the generated code). Reading the whole text as the value
    makes every page look as though the canary fired, which is exactly the false
    positive this function exists to prevent.

    An absent or unparseable block returns None -- "not observed" rather than
    "observed as truthy".
    """
    if not isinstance(text, str):
        return None
    match = _RESULT_BLOCK.search(text)
    if match is None:
        return None
    payload = match.group(1).strip()
    if not payload:
        return None
    try:
        import json

        return json.loads(payload)
    except ValueError:
        # A bare token (`1`, `true`, or an unquoted string) is still a value.
        if payload in {"true", "True"}:
            return True
        if payload in {"false", "False"}:
            return False
        try:
            return int(payload)
        except ValueError:
            return payload


def read_canary_expression(canary: str) -> str:
    """The expression the browser evaluates to report the canary.

    Deliberately total: it returns the value or a marker for absence, and never
    throws. An expression that throws makes a headless evaluate call look like a
    browser failure rather than a negative result.
    """
    if not canary or not canary.strip():
        raise DomXssRefused("A canary name is required")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", canary):
        raise DomXssRefused("A canary must be a valid identifier")
    return (
        "(() => { try { const v = window['" + canary + "']; "
        "return (v === undefined || v === null) ? '' : String(v); } "
        "catch (e) { return ''; } })()"
    )
