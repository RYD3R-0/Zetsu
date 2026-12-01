"""In-process dispatch grants for runtime invocation.

A runtime call is only permitted while an authority-issued grant is active in
the current context. This is an application-level guard: it prevents ordinary
direct calls to ``runtime.execute`` and makes the ExecutionEngine's capability
consumption a prerequisite for dispatch. It is not an OS sandbox.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Iterator


class DispatchDenied(RuntimeError):
    """Raised when a runtime is invoked without an active dispatch grant."""


_ACTIVE_GRANT: ContextVar[str | None] = ContextVar(
    "zetsu_active_dispatch_grant", default=None
)


def require_dispatch_grant() -> str:
    grant = _ACTIVE_GRANT.get()
    if not grant:
        raise DispatchDenied(
            "Runtime invocation requires an authority dispatch grant; "
            "call the ExecutionEngine instead of the runtime directly."
        )
    return grant


@contextmanager
def dispatch_grant(grant: str) -> Iterator[str]:
    if not grant or not grant.strip():
        raise DispatchDenied("Dispatch grant identifier is required")
    token = _ACTIVE_GRANT.set(grant)
    try:
        yield grant
    finally:
        _ACTIVE_GRANT.reset(token)
