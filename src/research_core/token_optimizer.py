"""Usefulness-weighted context budgeting for model calls (RA34).

The optimizer is not a naive truncator: it scores context by usefulness weight,
keeps the highest-value items within a token budget, and reports what it kept,
what it dropped, and the estimated savings.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class OptimizationResult:
    context: dict[str, str]
    retained_keys: tuple[str, ...]
    dropped_keys: tuple[str, ...]
    input_tokens: int
    output_tokens: int
    saved_tokens: int


class TokenOptimizer:
    WEIGHTS = {
        "verification_rationale": 5,
        "critic_objection": 5,
        "finding_summary": 4,
        "evidence_summary": 3,
        "security_assumptions": 3,
        "feature_description": 2,
    }

    def __init__(self, *, enabled: bool = True, max_context_tokens: int = 512):
        if max_context_tokens <= 0:
            raise ValueError("Context token budget must be positive")
        self.enabled = enabled
        self.max_context_tokens = max_context_tokens

    @staticmethod
    def _tokens(text: str) -> int:
        return max(1, len(text.split()))

    def optimize(self, context: dict[str, str] | None) -> OptimizationResult:
        context = dict(context or {})
        if not self.enabled:
            return OptimizationResult(
                context=context,
                retained_keys=tuple(sorted(context)),
                dropped_keys=(),
                input_tokens=sum(self._tokens(value) for value in context.values()),
                output_tokens=sum(self._tokens(value) for value in context.values()),
                saved_tokens=0,
            )
        ordered = sorted(
            context.items(),
            key=lambda item: (-self.WEIGHTS.get(item[0], 1), item[0]),
        )
        retained: dict[str, str] = {}
        dropped: list[str] = []
        used = 0
        total = 0
        for key, value in ordered:
            cost = self._tokens(value)
            total += cost
            if used + cost <= self.max_context_tokens:
                retained[key] = value
                used += cost
            else:
                dropped.append(key)
        return OptimizationResult(
            context=retained,
            retained_keys=tuple(sorted(retained)),
            dropped_keys=tuple(sorted(dropped)),
            input_tokens=total,
            output_tokens=used,
            saved_tokens=max(0, total - used),
        )
