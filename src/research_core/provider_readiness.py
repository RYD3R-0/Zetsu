"""Provider and specialist reasoning readiness boundaries.

The local deterministic provider remains the only enabled provider. External
providers are configuration-only and fail closed. Context passed to any provider
is minimized and secret-filtered, and provider output never carries execution
authority.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from research_core.providers import ModelGateway, ModelRequest, ModelResponse

_SECRET_KEY = re.compile(
    r"(secret|password|passwd|token|cookie|authorization|credential|otp|api[_-]?key)",
    re.IGNORECASE,
)
_SECRET_VALUE_PATTERNS = (
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    # Hyphens are part of the key alphabet: `sk-ant-...` and `sk-proj-...` are real
    # prefixes, and excluding `-` from the class let them through unredacted.
    re.compile(r"\b(?:sk|pk|ghp|gho|xox[baprs])[_-][A-Za-z0-9_-]{10,}\b"),
    re.compile(r"-----BEGIN [A-Z ]+PRIVATE KEY-----"),
)
def redact_secrets(text: str) -> str:
    """Replace every recognised credential with a marker.

    Rationale fields are free text written by a researcher, and a researcher
    pasting a key into "why did you choose this model" is a realistic mistake. The
    redaction patterns are shared with the provider context sanitizer so there is
    one definition of what a secret looks like in this codebase.

    Every pattern is applied, not just the first that matches: a string can contain
    more than one credential, and returning early left the others in place.
    """
    redacted = text
    for pattern in _SECRET_VALUE_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    return redacted


_AUTHORITY_KEYS = {
    "capability",
    "capability_id",
    "permit",
    "permit_id",
    "approval",
    "approval_id",
    "dispatch_grant",
    "execution_authority",
}
MAX_CONTEXT_ENTRIES = 8
MAX_CONTEXT_VALUE_CHARS = 2_000


class ProviderDenied(PermissionError):
    pass


class ProviderDisabled(RuntimeError):
    pass


class ProviderMode(StrEnum):
    LOCAL_DETERMINISTIC = "LOCAL_DETERMINISTIC"
    REAL_PROVIDER_CONFIGURED = "REAL_PROVIDER_CONFIGURED"
    DENIED = "DENIED"
    UNAVAILABLE = "UNAVAILABLE"


class ProviderSecurityPolicy:
    """Context minimization, secret filtering, and authority separation."""

    allowed_keys = frozenset(ModelGateway.ALLOWED_CONTEXT_KEYS)

    @classmethod
    def sanitize_context(
        cls, context: dict[str, str] | None
    ) -> dict[str, str]:
        if not context:
            return {}
        sanitized: dict[str, str] = {}
        for key, value in list(context.items())[:MAX_CONTEXT_ENTRIES]:
            normalized = str(key)
            if normalized not in cls.allowed_keys:
                continue
            if _SECRET_KEY.search(normalized):
                continue
            text = str(value)
            for pattern in _SECRET_VALUE_PATTERNS:
                if pattern.search(text):
                    text = "[REDACTED_SECRET]"
                    break
            if len(text) > MAX_CONTEXT_VALUE_CHARS:
                text = text[:MAX_CONTEXT_VALUE_CHARS] + "…[truncated]"
            sanitized[normalized] = text
        return sanitized

    @classmethod
    def validate_prompt(cls, prompt: str) -> str:
        if not prompt.strip():
            raise ProviderDenied("Provider prompt is required")
        if len(prompt) > 20_000:
            raise ProviderDenied("Provider prompt exceeds the minimized context budget")
        return prompt.strip()

    @classmethod
    def assert_no_authority(cls, response: object) -> None:
        payload = getattr(response, "content", "")
        if not isinstance(payload, str):
            raise ProviderDenied("Provider response content must be text")
        normalized = payload.lower()
        if any(key in normalized for key in _AUTHORITY_KEYS):
            # A response may discuss the concept, but it must not carry a
            # machine-usable authority object. Enforce the surface contract.
            if any(
                marker in normalized
                for marker in (
                    "capability_id:",
                    "permit_id:",
                    "approval_id:",
                    "dispatch_grant:",
                    '"capability"',
                    '"permit"',
                )
            ):
                raise ProviderDenied(
                    "Provider output may not contain execution-authority material"
                )


@dataclass(frozen=True)
class DisabledExternalProvider:
    name: str
    model_id: str
    secret_reference: str
    mode: ProviderMode = ProviderMode.REAL_PROVIDER_CONFIGURED

    def validate(self) -> None:
        if not self.name.strip() or not self.model_id.strip():
            raise ValueError("External provider requires a name and model ID")
        if not self.secret_reference.strip().startswith("secret://"):
            raise ValueError("Provider credentials must be secret references")

    def complete(self, request: ModelRequest) -> ModelResponse:
        raise ProviderDisabled(
            "External model providers are disabled in the Strict Mock-Only phase"
        )


class ProviderReadinessService:
    def __init__(self, gateway: ModelGateway, store: object | None = None):
        self.gateway = gateway
        self.store = store or gateway.store
        self.policy = ProviderSecurityPolicy()

    def invoke(
        self,
        engagement_id: str,
        *,
        task_type: str,
        prompt: str,
        system_prompt: str = "",
        context: dict[str, str] | None = None,
        max_output_tokens: int = 512,
    ) -> ModelResponse:
        sanitized = self.policy.sanitize_context(context)
        response = self.gateway.complete(
            engagement_id,
            task_type=task_type,
            prompt=self.policy.validate_prompt(prompt),
            system_prompt=system_prompt,
            context=sanitized,
            max_output_tokens=max_output_tokens,
        )
        self.policy.assert_no_authority(response)
        return response

    def telemetry(self, engagement_id: str) -> dict[str, object]:
        return self.gateway.telemetry(engagement_id)

    def status(self) -> dict[str, object]:
        return {
            "enabled_provider": self.gateway.providers[0].name,
            "provider_count": len(self.gateway.providers),
            "external_providers_enabled": False,
            "execution_authority": False,
            "context_allowlist": sorted(self.policy.allowed_keys),
            "secret_filtering": True,
            "telemetry_available": True,
        }


@dataclass(frozen=True)
class SpecialistContract:
    specialist_id: str
    task_type: str
    advisory_only: bool
    execution_authority: bool
    uses_model_provider: bool
    context_keys: tuple[str, ...]
    control_plane: bool = False


SPECIALIST_ROSTER = (
    SpecialistContract("RECON", "recon", False, False, True, ("feature_description",)),
    SpecialistContract("HUNTING", "hunting", False, False, True, ("feature_description", "security_assumptions")),
    SpecialistContract("HYPOTHESIS", "hypothesis", False, False, True, ("finding_summary", "evidence_summary")),
    SpecialistContract("EXECUTION", "execution", False, False, False, ()),
    SpecialistContract("VERIFICATION", "verification", False, False, True, ("evidence_summary", "verification_rationale")),
    SpecialistContract("CRITIC", "critic", False, False, True, ("finding_summary", "critic_objection")),
    SpecialistContract("LEARNING", "learning", False, False, True, ("finding_summary", "evidence_summary")),
    SpecialistContract("REPORTING", "report", False, False, True, ("finding_summary", "evidence_summary")),
    # The Orchestrator is the control plane, not an execution authority. The
    # architecture keeps execution authority solely with the Execution Engine;
    # this flag makes the contract honest instead of implying the Orchestrator
    # itself can execute operations.
    SpecialistContract(
        "ORCHESTRATOR", "control", False, False, False, (), control_plane=True
    ),
    # RA18/RA19/RA20 currently run deterministic local fixture services and do
    # not invoke a model provider. Offering a model selector for them implied a
    # runtime path that did not exist; their local implementations remain
    # advisory and event-driven.
    SpecialistContract("METHODOLOGY_RESEARCH", "methodology", True, False, False, ("feature_description",)),
    SpecialistContract("BLIND_SPOT_RESEARCH", "blind_spot", True, False, False, ("finding_summary",)),
    SpecialistContract("CROSS_AGENT_SYNTHESIS", "synthesis", True, False, False, ("finding_summary", "evidence_summary")),
)


class SpecialistRoster:
    def __init__(self, contracts: tuple[SpecialistContract, ...] = SPECIALIST_ROSTER):
        self.contracts = {contract.specialist_id: contract for contract in contracts}

    def get(self, specialist_id: str) -> SpecialistContract:
        contract = self.contracts.get(specialist_id)
        if contract is None:
            raise ProviderDenied(
                f"Specialist {specialist_id} is not in the approved roster"
            )
        return contract

    def assert_advisory(self, specialist_id: str) -> SpecialistContract:
        contract = self.get(specialist_id)
        if contract.execution_authority:
            raise ProviderDenied(
                f"Specialist {specialist_id} may not hold execution authority"
            )
        return contract

    def list(self) -> list[dict[str, object]]:
        return [
            {
                "specialist_id": contract.specialist_id,
                "task_type": contract.task_type,
                "advisory_only": contract.advisory_only,
                "execution_authority": contract.execution_authority,
                "uses_model_provider": contract.uses_model_provider,
                "context_keys": list(contract.context_keys),
                "control_plane": contract.control_plane,
            }
            for contract in self.contracts.values()
        ]
