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


_ACTIVE_OPERATION: ContextVar[str | None] = ContextVar(
    "zetsu_active_operation_id", default=None
)


def current_operation_id() -> str | None:
    """Return the operation id of the in-flight execution, if any."""
    return _ACTIVE_OPERATION.get()


@contextmanager
def operation_scope(operation_id: str) -> Iterator[str]:
    if not operation_id or not operation_id.strip():
        raise DispatchDenied("Operation id is required for an execution scope")
    token = _ACTIVE_OPERATION.set(operation_id)
    try:
        yield operation_id
    finally:
        _ACTIVE_OPERATION.reset(token)
