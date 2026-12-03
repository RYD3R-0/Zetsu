"""Cooperative cancellation tokens for local mock execution."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Iterator


class OperationCancelled(RuntimeError):
    """Raised by a runtime at a cooperative cancellation checkpoint."""


_CHECK: ContextVar[Callable[[], bool] | None] = ContextVar(
    "zetsu_cancel_check", default=None
)


@contextmanager
def cancellation_scope(check: Callable[[], bool]) -> Iterator[None]:
    token = _CHECK.set(check)
    try:
        yield
    finally:
        _CHECK.reset(token)


def check_cancelled() -> None:
    check = _CHECK.get()
    if check is not None and check():
        raise OperationCancelled("Operation cancelled at a cooperative checkpoint")
