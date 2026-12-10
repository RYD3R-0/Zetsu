"""Enforce a reviewed program policy at the live boundary.

`program_policy` reads a policy. `live_transport` performs a request. This module is
the composition the two were missing: a scope validator the live issuer can be
given, plus the two policy constraints that a scope check alone cannot express —
**rate limits** and **required request headers**.

Why a separate module
--------------------

A scope validator answers "is this host in scope". A program's policy also says how
*frequently* an asset may be touched and what *headers* must accompany each
request. Those are different questions with different failure modes: exceeding a
rate is a policy violation even when every individual request was in scope, and
omitting a required header can invalidate the researcher's authorisation entirely
or get an account banned.

The three are enforced together here because a validator that checked scope but
ignored the rate would let Zetsu hammer a program at machine speed while every
individual request looked permitted.

What "enforced" means for each
------------------------------

    scope     host must be listed in-scope, must not match any exclusion, and the
              method must be among those the policy permits. Fails closed when no
              reviewed policy is active.
    headers   a request missing a policy-required header is refused *before
              dispatch*, not sent and annotated. Sending it and noting the
              omission afterwards would already have violated the program's terms.
    rate      a sliding window counted from the store, so the limit survives a
              restart and is shared across processes rather than living in one
              object's memory.

Deliberately not implemented
----------------------------

Header *injection*. This layer refuses a request that lacks a required header; it
does not add one. Adding a header is a mutation of an outgoing request and belongs
where request construction is owned, not in a policy check that a caller might
invoke for validation only. The two operations have different consequences, so they
are not merged.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from research_core.program_policy import EntryKind, ProgramPolicyIngestor
from research_core.store import Store

# Sliding-window buckets, in seconds. A policy unit maps to one bucket; the count
# is scaled so "60 per minute" and "1 per second" are comparable.
_UNIT_SECONDS = {
    "second": 1, "sec": 1, "s": 1,
    "minute": 60, "min": 60, "m": 60,
    "hour": 3600, "hr": 3600, "h": 3600,
    "day": 86400, "d": 86400,
}


class PolicyViolation(ValueError):
    """Raised when an operation would breach the active program policy."""


@dataclass(frozen=True)
class RateLimit:
    """A parsed rate limit: *count* requests per *seconds*."""

    count: int
    seconds: int

    @property
    def label(self) -> str:
        return f"{self.count} per {self.seconds}s"

    def second_buckets(self) -> int:
        return max(1, self.seconds)


def parse_rate_limit(value: str) -> RateLimit | None:
    """Parse "60 per minute" into a RateLimit, or None when it is not that shape.

    Returning None rather than raising keeps this usable against a policy entry
    whose text was accepted by a reviewer but is not a rate; the caller decides
    whether that matters.
    """
    match = re.match(
        r"^\s*(?P<n>\d+)\s*per\s*(?P<unit>[a-z]+)\s*$", str(value), re.IGNORECASE
    )
    if not match:
        return None
    unit = match.group("unit").lower()
    seconds = _UNIT_SECONDS.get(unit)
    if seconds is None:
        return None
    count = int(match.group("n"))
    if count <= 0:
        return None
    return RateLimit(count=count, seconds=seconds)


class PolicyEnforcer:
    """Composes scope, headers and rate limits from an active program policy."""

    def __init__(self, store: Store):
        self.store = store
        self.ingestor = ProgramPolicyIngestor(store)

    # -- policy access -----------------------------------------------------
    def active(self, engagement_id: str) -> dict[str, Any]:
        policy = self.ingestor.active_policy(engagement_id)
        if policy is None:
            raise PolicyViolation(
                "no reviewed program policy is active for this Engagement, so no "
                "operation is authorised"
            )
        return policy

    def required_headers(self, engagement_id: str) -> tuple[str, ...]:
        try:
            policy = self.active(engagement_id)
        except PolicyViolation:
            return ()
        return tuple(
            str(entry["value"])
            for entry in policy["entries"]
            if entry["kind"] == EntryKind.REQUIRED_HEADER.value
        )

    def rate_limits(self, engagement_id: str) -> tuple[RateLimit, ...]:
        try:
            policy = self.active(engagement_id)
        except PolicyViolation:
            return ()
        limits = []
        for entry in policy["entries"]:
            if entry["kind"] != EntryKind.RATE_LIMIT.value:
                continue
            parsed = parse_rate_limit(str(entry["value"]))
            if parsed is not None:
                limits.append(parsed)
        return tuple(limits)

    # -- the validator the live issuer accepts -----------------------------
    def scope_validator(self, intent: Any, target: Any) -> bool:
        """Whether the reviewed policy permits this host and method.

        Signature matches ``LivePermitIssuer``'s ``scope_validator`` contract. It
        raises on a policy violation rather than returning False, because the
        issuer distinguishes a refusal reason and an exception from a validator is
        surfaced as a policy rejection -- a caller should see *why* it was refused.
        """
        permitted, reason = self.ingestor.permits(
            str(intent.engagement_id),
            host=str(target.host),
            method=str(intent.method),
            path=str(getattr(target, "path", "") or "/"),
        )
        if not permitted:
            raise PolicyViolation(reason)
        return True

    # -- header enforcement ------------------------------------------------
    def check_headers(self, engagement_id: str, headers: Any) -> None:
        """Refuse a request that omits a header the program requires.

        Refused before dispatch. Sending the request and recording the omission
        afterwards would already have breached the program's terms, which is the
        one outcome this check exists to prevent.
        """
        required = self.required_headers(engagement_id)
        if not required:
            return
        present = {
            str(name).strip().lower()
            for name, _value in (headers or ())
            if str(name).strip()
        }
        missing = [name for name in required if name.strip().lower() not in present]
        if missing:
            raise PolicyViolation(
                "request omits headers the program requires: "
                + ", ".join(sorted(missing))
                + ". The request was not sent."
            )

    # -- rate enforcement --------------------------------------------------
    def check_rate(self, engagement_id: str, *, origin: str) -> None:
        """Refuse when the sliding window for *origin* is already full.

        Counted from the store rather than from an in-memory counter, so the limit
        survives a restart and is shared between processes. An in-memory counter
        would reset on every restart, which is indistinguishable from having no
        limit at all in the case that matters.
        """
        for limit in self.rate_limits(engagement_id):
            since = (
                datetime.now(timezone.utc)
                - timedelta(seconds=limit.seconds)
            ).isoformat()
            used = self.store.count_scheduler_rate_events(
                scheduler_key=f"policy-rate:{engagement_id}",
                engagement_id=engagement_id,
                origin=origin,
                since=since,
            )
            if used >= limit.count:
                raise PolicyViolation(
                    f"rate limit reached for {origin}: {used} of "
                    f"{limit.label} already used in this window"
                )

    def record_request(self, engagement_id: str, *, origin: str) -> None:
        """Record that a request was dispatched, for the rate window."""
        self.store.record_scheduler_rate_event(
            scheduler_key=f"policy-rate:{engagement_id}",
            engagement_id=engagement_id,
            origin=origin,
        )

    # -- one call for a live attempt ---------------------------------------
    def authorise(
        self,
        engagement_id: str,
        *,
        host: str,
        method: str,
        origin: str,
        headers: Any = (),
        path: str = "/",
    ) -> None:
        """Apply every policy constraint in one place, in the safe order.

        Order: policy present, then scope, then headers, then rate. Scope before
        headers so a request to an out-of-scope host is refused without revealing
        which headers the policy expects; rate last because it is the only check
        with a side effect (it reads a window that a prior dispatch advanced).

        `path` is part of the scope decision, not decoration: a policy that excludes
        one path must not refuse the whole host, and a policy that includes one path
        must not authorise the whole host.
        """
        permitted, reason = self.ingestor.permits(
            engagement_id, host=host, method=method, path=path
        )
        if not permitted:
            raise PolicyViolation(reason)
        self.check_headers(engagement_id, headers)
        self.check_rate(engagement_id, origin=origin)
