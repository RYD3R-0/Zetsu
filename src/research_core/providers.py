"""Provider-agnostic model adapter contract and local deterministic provider.

The gateway owns fallback, context allowlisting, and token/cost telemetry. It
does not open a network connection. External providers must be supplied by a
future production-transition integration and are not enabled here.
"""
from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Protocol

from research_core.agents import ModelRegistry, ModelProfile
from research_core.store import Store


@dataclass(frozen=True)
class ModelRequest:
    engagement_id: str
    task_type: str
    prompt: str
    system_prompt: str = ""
    context: dict[str, str] = field(default_factory=dict)
    max_output_tokens: int = 512
    # The resolved identity, so a provider records and reports the model the
    # gateway actually selected rather than assuming one of its own.
    model_id: str = ""
    provider: str = ""


@dataclass(frozen=True)
class ModelResponse:
    provider: str
    model_id: str
    content: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float


class ModelProvider(Protocol):
    name: str

    def complete(self, request: ModelRequest) -> ModelResponse: ...


class LocalDeterministicProvider:
    """A deterministic local adapter. It makes no model or network call."""

    name = "local-deterministic"

    def __init__(self, model_id: str = "local-deterministic-v1"):
        self.model_id = model_id

    def complete(self, request: ModelRequest) -> ModelResponse:
        started = time.monotonic()
        material = f"{request.task_type}\n{request.system_prompt}\n{request.prompt}".encode()
        digest = hashlib.sha256(material).hexdigest()[:16]
        words = request.prompt.split()
        response_words = max(1, min(request.max_output_tokens, len(words) // 2 or 1))
        content = (
            f"Deterministic local analysis ({request.task_type}, digest {digest}). "
            "This adapter is a fixture contract; it performs no reasoning call."
        )
        return ModelResponse(
            provider=self.name,
            model_id=self.model_id,
            content=content,
            input_tokens=len(words),
            output_tokens=response_words,
            cost_usd=0.0,
            latency_ms=(time.monotonic() - started) * 1000.0,
        )


class ModelGateway:
    """Selects providers, applies context allowlisting, records telemetry."""

    ALLOWED_CONTEXT_KEYS = {
        "finding_summary",
        "evidence_summary",
        "feature_description",
        "security_assumptions",
        "verification_rationale",
        "critic_objection",
        "available_evidence_ids",
    }

    def __init__(
        self,
        store: Store,
        providers: list[ModelProvider] | None = None,
        registry: ModelRegistry | None = None,
        optimizer: object | None = None,
        resolver: object | None = None,
    ):
        self.store = store
        self.registry = registry or ModelRegistry()
        self.providers = providers or [LocalDeterministicProvider()]
        self.optimizer = optimizer
        self.last_optimization = None
        # The single model-selection authority. `resolver` answers "which model
        # should this agent use" and already layers a researcher's per-agent
        # assignment over the host default; `registry` remains only as the
        # deterministic mock fallback for callers with no resolver and no agent.
        self.resolver = resolver

    def resolve(
        self,
        task_type: str,
        *,
        specialist_id: str = "",
    ) -> tuple[str, str]:
        """Return (model_id, provider) from the single authority.

        Precedence, highest first:
          1. Injected resolver (per-agent assignment -> host default -> catalogue)
          2. Declared mock `ModelRegistry`, which is deterministic metadata only

        The registry is a *fallback*, never a competing first choice. Before this
        existed, the task manager stamped a model from the registry while the
        dashboard wrote a per-agent assignment, so an assignment a researcher made
        in the UI could never reach execution.
        """
        if self.resolver is not None:
            effective = self.resolver.effective(
                specialist_id or task_type.upper(), task_type=task_type
            )
            if effective.model_id:
                return effective.model_id, effective.provider
        if self.registry is not None:
            try:
                profile = self.registry.select(task_type)
            except RuntimeError:
                return "", ""
            return profile.model_id, profile.provider
        return "", ""

    def _allowed_context(self, context: dict[str, str] | None) -> dict[str, str]:
        if not context:
            return {}
        return {
            key: str(value)
            for key, value in context.items()
            if key in self.ALLOWED_CONTEXT_KEYS
        }

    def complete(
        self,
        engagement_id: str,
        *,
        task_type: str,
        prompt: str,
        system_prompt: str = "",
        context: dict[str, str] | None = None,
        max_output_tokens: int = 512,
        model_id: str = "",
        provider: str = "",
    ) -> ModelResponse:
        if not prompt.strip():
            raise ValueError("Model prompt is required")
        # A caller that already resolved the model must not have its decision
        # overridden here: that is how two selection paths disagree in silence.
        if not model_id:
            model_id, provider = self.resolve(task_type)
        allowed_context = self._allowed_context(context)
        if self.optimizer is not None:
            optimization = self.optimizer.optimize(allowed_context)
            self.last_optimization = optimization
            allowed_context = optimization.context
        request = ModelRequest(
            engagement_id=engagement_id,
            task_type=task_type,
            prompt=prompt,
            system_prompt=system_prompt,
            context=allowed_context,
            max_output_tokens=max_output_tokens,
            model_id=model_id,
            provider=provider,
        )
        last_error: Exception | None = None
        # `candidate` rather than `provider`: the parameter of the same name carries
        # the resolved provider id, and shadowing it made the recorded model
        # inconsistent with the one actually requested.
        for index, candidate in enumerate(self.providers):
            try:
                response = candidate.complete(request)
            except Exception as exc:
                last_error = exc
                self.store.record_model_invocation(
                    engagement_id,
                    provider=candidate.name,
                    model_id=model_id,
                    task_type=task_type,
                    input_tokens=0,
                    output_tokens=0,
                    cost_usd=0.0,
                    latency_ms=0.0,
                    outcome="FAILED",
                    fallback_used=index > 0,
                )
                continue
            self.store.record_model_invocation(
                engagement_id,
                provider=response.provider,
                model_id=response.model_id,
                task_type=task_type,
                input_tokens=response.input_tokens,
                output_tokens=response.output_tokens,
                cost_usd=response.cost_usd,
                latency_ms=response.latency_ms,
                outcome="SUCCESS",
                fallback_used=index > 0,
            )
            return response
        raise RuntimeError(
            "All configured model providers failed"
            + (f": {last_error}" if last_error is not None else "")
        )

    def telemetry(self, engagement_id: str) -> dict[str, object]:
        invocations = self.store.list_model_invocations(engagement_id)
        return {
            "invocations": len(invocations),
            "failures": sum(1 for item in invocations if item["outcome"] == "FAILED"),
            "fallbacks": sum(1 for item in invocations if item["fallback_used"]),
            "input_tokens": sum(int(item["input_tokens"]) for item in invocations),
            "output_tokens": sum(int(item["output_tokens"]) for item in invocations),
            "cost_usd": round(
                sum(float(item["cost_usd"]) for item in invocations), 6
            ),
        }
