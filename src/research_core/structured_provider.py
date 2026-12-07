"""Deterministic structured reasoning provider for the local Mock-Only phase.

Unlike ``LocalDeterministicProvider`` (which only proves the adapter contract is
wired), this provider produces a genuinely structured JSON object that satisfies
``research_core.reasoning_contract``. It is still deterministic and makes no
model or network call, so it can be used in tests and in the local pipeline to
prove the *contract enforcement* path end to end.

It is deliberately honest: it labels derived statements ``INFERRED`` and leaves
observations that need Evidence to the caller. It never asserts a vulnerability.
"""
from __future__ import annotations

import hashlib
import json
import time

from research_core.providers import ModelRequest, ModelResponse


class LocalStructuredProvider:
    name = "local-structured"

    def __init__(self, model_id: str = "local-structured-v1"):
        self.model_id = model_id

    def complete(self, request: ModelRequest) -> ModelResponse:
        started = time.monotonic()
        # The caller passes the Evidence IDs it is willing to have cited. The
        # provider only cites those IDs, never invented ones.
        available = [
            str(item)
            for item in request.context.get("available_evidence_ids", "").split(",")
            if item.strip()
        ]
        task_type = request.task_type
        claims = [
            {
                "claim": (
                    f"The supplied context is sufficient to state a {task_type} "
                    "reasoning step, but not to assert a vulnerability."
                ),
                "label": "INFERRED",
                "evidence_ids": available[:1],
            }
        ]
        if available:
            claims.append(
                {
                    "claim": (
                        "Evidence was supplied for this task and is the only "
                        "acceptable basis for factual claims."
                    ),
                    "label": "OBSERVED",
                    "evidence_ids": available[:1],
                }
            )
        payload = {
            "claims": claims,
            "unknowns": [
                "Application behavior not covered by the supplied Evidence."
            ],
            "limitations": [
                "Deterministic structured fixture; it performs no semantic reasoning."
            ],
            "proposals": [
                "Plan an authorized test only after the claim scope is precise."
            ],
        }
        content = json.dumps(payload, sort_keys=True)
        words = request.prompt.split()
        material = content.encode("utf-8")
        return ModelResponse(
            provider=self.name,
            model_id=self.model_id,
            content=content,
            input_tokens=len(words),
            output_tokens=len(content.split()),
            cost_usd=0.0,
            latency_ms=(time.monotonic() - started) * 1000.0,
        )


class ScriptedProvider:
    """Test/integration provider returning a fixed scripted JSON payload.

    Used to prove that adversarial outputs (authority fields, invented Evidence,
    prompt injection) are rejected rather than trusted.
    """

    name = "scripted"

    def __init__(self, payload: str, model_id: str = "scripted-v1"):
        self.payload = payload
        self.model_id = model_id
        self.calls = 0

    def complete(self, request: ModelRequest) -> ModelResponse:
        self.calls += 1
        return ModelResponse(
            provider=self.name,
            model_id=self.model_id,
            content=self.payload,
            input_tokens=1,
            output_tokens=1,
            cost_usd=0.0,
            latency_ms=0.0,
        )


__all__ = ["LocalStructuredProvider", "ScriptedProvider"]
