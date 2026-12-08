"""SQL injection verification by differential observation.

Reflected XSS is decided from one response. SQL injection cannot be: a single
response that contains an error, or a row, proves nothing on its own. What
distinguishes injection from ordinary behaviour is that *changing only the injected
value* changes the result in a way the application's own logic cannot explain.

The comparison
--------------

Two requests are made to the same endpoint:

    baseline   the parameter carries a value the application treats as data
    probe      the parameter carries a boolean predicate and its negation

The verifier then asks whether the two responses differ in a way that tracks the
predicate rather than the value:

* **TRUE and FALSE conditions produce materially different results.** That is the
  signature: the same request shape, the same length of input, opposite truth values,
  different outcomes. An application that treats the parameter as a string returns the
  same thing for both.
* **The difference is consistent.** A single differing byte can be a timestamp, a
  nonce, or a counter -- none of which is evidence. The comparison ignores volatile
  fields and requires the difference to survive that.
* **A control request rules out the obvious alternative.** If a *syntactically
  invalid* predicate produces the same result as the TRUE predicate, the application
  is erroring on any quote rather than evaluating a predicate, and the verdict is
  `INCONCLUSIVE` rather than vulnerable.

What this verifier refuses to do
--------------------------------

It never sends a destructive statement. There is no `DROP`, no `UPDATE`, no
`UNION`-based extraction, and no time-based payload: a `SLEEP` proves injection by
delaying a shared resource, which is a denial-of-service risk on a live target and a
side channel a program may not have authorised. Boolean differential is the least
invasive form that still produces evidence.

Requirements and limits, stated rather than implied:

* It requires an endpoint whose response genuinely depends on the parameter. A
  static page yields `INCONCLUSIVE`, correctly.
* It cannot distinguish SQL injection from a generic expression evaluator. That is
  why the verdict names what was observed -- predicate-dependent behaviour -- rather
  than asserting a backend.
* It is not a fuzzer. Two probes and one control, per parameter, per endpoint.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# Fields that legitimately change between two requests to the same endpoint. Their
# difference is not evidence, so they are removed before comparison; leaving them in
# would make almost any two responses look different.
# Matches a volatile field *and its value* without swallowing the rest of the line.
# The first version ran to the end of the record, which removed the surrounding page
# as well -- so two responses differing only in a nonce normalised to the same
# string, and the stripping could be removed without any test noticing.
_VOLATILE = re.compile(
    r"(?i)\b(?:nonce|csrf|_token|csrf_token|timestamp|request[_-]?id|"
    r"trace[_-]?id|session[_-]?id|expires|etag|server[_-]?time)\b"
    r"[\"\']?\s*[:=]\s*[\"\']?[A-Za-z0-9._-]{4,}"
)
_DIGITS = re.compile(r"\b\d{4,}\b")


class SqlVerificationRefused(ValueError):
    """Raised when a differential comparison cannot be attempted."""


@dataclass(frozen=True)
class SqlFinding:
    subclass: str
    verdict: str  # VULNERABLE / NOT_VULNERABLE / INCONCLUSIVE
    predicate_dependent: bool
    true_differs_from_false: bool
    control_explains_it: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "subclass": self.subclass,
            "verdict": self.verdict,
            "predicate_dependent": self.predicate_dependent,
            "true_differs_from_false": self.true_differs_from_false,
            "control_explains_it": self.control_explains_it,
            "reason": self.reason,
        }


def _normalise(body: str) -> str:
    """Strip volatile fields so a difference is not a timestamp.

    Two requests a few milliseconds apart will differ in some field of almost any
    real application. Removing the usual candidates is what makes the remaining
    difference meaningful rather than merely present.
    """
    if not isinstance(body, str):
        raise SqlVerificationRefused("A response body string is required")
    without_volatile = _VOLATILE.sub("", body)
    without_numbers = _DIGITS.sub("0", without_volatile)
    return " ".join(without_numbers.split())


def _materially_different(left: str, right: str) -> bool:
    """Whether two normalised bodies differ beyond incidental noise.

    A single character is not enough: a counter, a sorting tie-break, or a
    randomised id can shift one byte without any injection. The threshold is
    deliberately coarse because a false positive here becomes a false finding.
    """
    if left == right:
        return False
    if abs(len(left) - len(right)) > max(8, len(left) // 20):
        return True
    differing = sum(
        1 for a, b in zip(left, right) if a != b
    ) + abs(len(left) - len(right))
    return differing > max(16, len(left) // 10)


def verify_boolean_differential(
    *,
    baseline: str,
    true_response: str,
    false_response: str,
    control_response: str | None = None,
) -> SqlFinding:
    """Decide SQL injection from a boolean differential.

    `control_response` is the response to a syntactically invalid predicate. If it
    matches the `true_response`, the endpoint is reacting to the quote rather than
    evaluating a predicate, and the difference is not evidence of injection.
    """
    try:
        base = _normalise(baseline)
        when_true = _normalise(true_response)
        when_false = _normalise(false_response)
        control = _normalise(control_response) if control_response is not None else None
    except SqlVerificationRefused:
        raise

    true_differs = _materially_different(when_true, when_false)
    control_explains = (
        control is not None and not _materially_different(control, when_true)
    )
    baseline_matches_true = not _materially_different(base, when_true)
    baseline_matches_false = not _materially_different(base, when_false)

    if not true_differs:
        # The predicate made no difference. That is evidence the parameter is not
        # interpreted, which is a negative result rather than an unproven one.
        return SqlFinding(
            subclass="INJ-04",
            verdict="NOT_VULNERABLE",
            predicate_dependent=False,
            true_differs_from_false=False,
            control_explains_it=control_explains,
            reason=(
                "a true and a false predicate produced the same result, so the "
                "parameter is treated as data rather than evaluated"
            ),
        )
    if control_explains:
        return SqlFinding(
            subclass="INJ-04",
            verdict="INCONCLUSIVE",
            predicate_dependent=False,
            true_differs_from_false=True,
            control_explains_it=True,
            reason=(
                "an invalid predicate produced the same result as a true predicate, "
                "so the difference is a reaction to syntax rather than to the "
                "predicate"
            ),
        )
    if baseline_matches_true or baseline_matches_false:
        return SqlFinding(
            subclass="INJ-04",
            verdict="INCONCLUSIVE",
            predicate_dependent=True,
            true_differs_from_false=True,
            control_explains_it=False,
            reason=(
                "the true and false predicates differed, but one of them matched the "
                "baseline, so the difference may be the value rather than the predicate"
            ),
        )
    return SqlFinding(
        subclass="INJ-04",
        verdict="VULNERABLE",
        predicate_dependent=True,
        true_differs_from_false=True,
        control_explains_it=False,
        reason=(
            "true and false predicates produced materially different results while "
            "the baseline matched neither, which is predicate-dependent behaviour"
        ),
    )


# -- the probes -----------------------------------------------------------
def boolean_probes(value: str) -> dict[str, str]:
    """The three parameter values a differential needs.

    The predicates are chosen to be portable across common backends and to avoid
    anything destructive. `AND 1=1` / `AND 1=2` is the least invasive pair that
    still requires the backend to *evaluate* the expression; the control is a
    deliberately unbalanced quote so the verifier can tell evaluation from a
    syntax reaction.
    """
    if not value:
        raise SqlVerificationRefused("A baseline value is required")
    return {
        "baseline": value,
        "true": f"{value}' AND '1'='1",
        "false": f"{value}' AND '1'='2",
        "control": f"{value}' AND",
    }
