"""In-process capability gating for verification writes.

Only the deterministic verification engines may record a verification row.

Why this exists
---------------
A finding reaches `CONFIRMED` on the strength of its latest verification record,
and `CONFIRMED` is what unlocks `REPORTABLE`. The qualification guard therefore
checks the *label* on that record, not who wrote it. Before this module, any
caller holding a `Store` could mint one:

    store.create_verification(fid, outcome="VERIFIED", evidence_ids=[...])
    store.set_finding_qualification(fid, "CONFIRMED")

That made the provenance requirement decorative: the guard read
`verifier_kind`/`guarantee` off a row the caller itself had just written.

How it works
------------
This mirrors `dispatch.dispatch_grant`: a `ContextVar` holding an active writer
identity, entered only by the verification engines. `Store.create_verification`
calls `require_verification_writer()` and refuses when no writer is active.

It is an application-level guard, not a sandbox. A caller that deliberately
imports and enters `verification_writer(...)` is asserting, in code, that it is a
verification writer — which is a reviewable act rather than an accident. The
honest boundary is stated here rather than implied.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator

# The only writer identities this project knows about. Test fixtures use
# "test-fixture" so their intent is visible at the call site.
VERIFICATION_ENGINE = "verification-engine"
CHAIN_VERIFICATION_ENGINE = "chain-verification-engine"
CONCLUSION_VERIFICATION_ENGINE = "conclusion-verification-engine"
TEST_FIXTURE = "test-fixture"

WRITER_IDENTITIES = frozenset(
    {
        VERIFICATION_ENGINE,
        CHAIN_VERIFICATION_ENGINE,
        CONCLUSION_VERIFICATION_ENGINE,
        TEST_FIXTURE,
    }
)


class VerificationWriteDenied(PermissionError):
    """Raised when a verification is recorded without an active writer."""


_ACTIVE_WRITER: ContextVar[str | None] = ContextVar(
    "zetsu_active_verification_writer", default=None
)


def require_verification_writer() -> str:
    """Return the active writer identity, or raise.

    Callers must not treat a falsy return as "no writer"; the absence of a writer
    is an error, not a default.
    """
    writer = _ACTIVE_WRITER.get()
    if not writer:
        raise VerificationWriteDenied(
            "Recording a verification requires an active verification-writer "
            "capability. Use VerificationEngine.verify, "
            "ChainVerificationService.verify, or "
            "record_conclusion_verification instead of writing directly."
        )
    return writer


def current_verification_writer() -> str | None:
    """The active writer identity, or None when outside a writer scope."""
    return _ACTIVE_WRITER.get()


@contextmanager
def verification_writer(writer: str) -> Iterator[str]:
    """Act as *writer* for the duration of the block.

    The identity must be one of :data:`WRITER_IDENTITIES`, so a typo cannot
    silently masquerade as a legitimate engine.
    """
    if writer not in WRITER_IDENTITIES:
        raise VerificationWriteDenied(
            f"Unknown verification writer identity {writer!r}"
        )
    token = _ACTIVE_WRITER.set(writer)
    try:
        yield writer
    finally:
        _ACTIVE_WRITER.reset(token)
