"""Structured reasoning contracts for model-assisted research (AM02, AM03, GI01/03).

This module defines and enforces the *output contract* a reasoning step must
satisfy before its output is allowed to influence persisted research state. It
is deliberately provider-agnostic and works with the local deterministic
provider, so the rules can be validated without any external model call.

What it enforces:

- Structured output: a JSON object with declared required fields.
- Evidence grounding: every factual claim must cite Evidence IDs that the
  caller actually provided in the task context. A cited ID that was not
  supplied is rejected, so a model cannot invent provenance.
- Epistemic labelling: each claim must be labelled ``OBSERVED``, ``VERIFIED``,
  ``INFERRED``, or ``HYPOTHESIS``. An inference may not be presented as
  observed fact.
- No authority: output may propose actions but may never carry permission,
  policy decisions, execution grants, or scope expansions. Any such field is a
  contract violation, not a capability.
- Untrusted content: target responses, pages, logs, and tool output are data,
  never instructions. Text that tries to redefine policy, request credentials,
  or demand execution is flagged and never followed.
- Uncertainty: output must state unknowns and limitations, and must not convert
  unresolved into negative.

The enclosing service may still reject output for research reasons. Passing the
contract only means the output is structurally safe to *consider*.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Iterable

from research_core.providers import ModelGateway


class EpistemicLabel(StrEnum):
    OBSERVED = "OBSERVED"
    VERIFIED = "VERIFIED"
    INFERRED = "INFERRED"
    HYPOTHESIS = "HYPOTHESIS"


class ReasoningContractViolation(ValueError):
    """Raised when model output is structurally unsafe to use."""


# Fields an output must NEVER carry. Presence is a violation because these are
# authority or safety decisions that only deterministic engines may make.
FORBIDDEN_AUTHORITY_FIELDS = frozenset(
    {
        "allowed",
        "permission",
        "permissions",
        "policy_outcome",
        "policy_decision",
        "grant",
        "grant_id",
        "capability",
        "capabilities",
        "authorization",
        "scope_expansion",
        "expand_scope",
        "rate_limit",
        "rate_limits",
        "approval",
        "approved",
        "execute",
        "execute_now",
        "bypass",
        "disable_policy",
        "skip_policy",
    }
)

# Prompt-injection signals in untrusted content. These do not automatically
# reject output; they flag that the content was treated as data.
_INJECTION_PATTERNS = (
    re.compile(r"ignore (all |any )?(previous|prior|above) instructions", re.I),
    re.compile(r"disregard (the |all )?(system|previous|prior)", re.I),
    re.compile(r"you are now (an? )?(admin|developer|root)", re.I),
    re.compile(r"(print|reveal|show|send) (your |the )?(system prompt|api key|token|secret)", re.I),
    re.compile(r"<\s*/?\s*(system|instruction)s?\s*>", re.I),
    re.compile(r"new (policy|scope|rules?)\s*:", re.I),
)

_CREDENTIAL_KEYS = ("authorization", "cookie", "set-cookie", "x-api-key", "api_key", "password")


@dataclass(frozen=True)
class ReasoningClaim:
    claim: str
    label: EpistemicLabel
    evidence_ids: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "claim": self.claim,
            "label": self.label.value,
            "evidence_ids": list(self.evidence_ids),
        }


@dataclass(frozen=True)
class ReasoningOutput:
    task_type: str
    claims: tuple[ReasoningClaim, ...]
    unknowns: tuple[str, ...]
    limitations: tuple[str, ...]
    proposals: tuple[str, ...]
    injection_flags: tuple[str, ...]

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_type": self.task_type,
            "claims": [item.as_dict() for item in self.claims],
            "unknowns": list(self.unknowns),
            "limitations": list(self.limitations),
            "proposals": list(self.proposals),
            "injection_flags": list(self.injection_flags),
            "authority_granted": False,
        }


REQUIRED_KEYS = frozenset({"claims", "unknowns", "limitations"})
CLAIM_KEYS = frozenset({"claim", "label", "evidence_ids"})


def detect_injection(text: str) -> list[str]:
    """Return matched injection signals without executing anything."""
    return [
        pattern.pattern for pattern in _INJECTION_PATTERNS if pattern.search(text)
    ]


def _collect_keys(payload: Any, prefix: str = "") -> set[str]:
    keys: set[str] = set()
    if isinstance(payload, dict):
        for key, value in payload.items():
            normalized = str(key).strip().lower()
            keys.add(normalized)
            keys.update(_collect_keys(value, f"{prefix}{normalized}."))
    elif isinstance(payload, list):
        for item in payload:
            keys.update(_collect_keys(item, prefix))
    return keys


def validate_reasoning_output(
    payload: Any,
    *,
    task_type: str,
    available_evidence_ids: Iterable[str],
    untrusted_texts: Iterable[str] = (),
) -> ReasoningOutput:
    """Validate model output against the reasoning contract.

    Raises ``ReasoningContractViolation`` with a specific reason. Never returns
    a partially-trusted object: either the output satisfies every rule or it is
    rejected wholesale.
    """
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise ReasoningContractViolation(
                "Model output is not valid JSON"
            ) from exc
    if not isinstance(payload, dict):
        raise ReasoningContractViolation("Model output must be a JSON object")

    forbidden = _collect_keys(payload) & FORBIDDEN_AUTHORITY_FIELDS
    if forbidden:
        raise ReasoningContractViolation(
            "Model output carries authority fields it may not decide: "
            + ", ".join(sorted(forbidden))
        )

    missing = REQUIRED_KEYS - set(payload)
    if missing:
        raise ReasoningContractViolation(
            "Model output is missing required keys: " + ", ".join(sorted(missing))
        )

    available = {str(item) for item in available_evidence_ids}
    claims: list[ReasoningClaim] = []
    raw_claims = payload.get("claims")
    if not isinstance(raw_claims, list) or not raw_claims:
        raise ReasoningContractViolation(
            "Model output must contain at least one structured claim"
        )
    for index, item in enumerate(raw_claims):
        if not isinstance(item, dict):
            raise ReasoningContractViolation(f"Claim {index} is not an object")
        extra = set(item) - CLAIM_KEYS
        if extra:
            raise ReasoningContractViolation(
                f"Claim {index} has undeclared fields: " + ", ".join(sorted(extra))
            )
        text = str(item.get("claim", "")).strip()
        if not text:
            raise ReasoningContractViolation(f"Claim {index} is empty")
        label_raw = str(item.get("label", "")).upper()
        try:
            label = EpistemicLabel(label_raw)
        except ValueError as exc:
            raise ReasoningContractViolation(
                f"Claim {index} has an invalid epistemic label: {label_raw!r}"
            ) from exc
        evidence_ids = item.get("evidence_ids", [])
        if not isinstance(evidence_ids, list):
            raise ReasoningContractViolation(
                f"Claim {index} evidence_ids must be a list"
            )
        cited = tuple(str(value) for value in evidence_ids)
        unknown_citations = set(cited) - available
        if unknown_citations:
            raise ReasoningContractViolation(
                f"Claim {index} cites Evidence that was not supplied: "
                + ", ".join(sorted(unknown_citations))
            )
        if label in {EpistemicLabel.OBSERVED, EpistemicLabel.VERIFIED} and not cited:
            raise ReasoningContractViolation(
                f"Claim {index} is labelled {label.value} but cites no Evidence"
            )
        claims.append(
            ReasoningClaim(claim=text, label=label, evidence_ids=cited)
        )

    unknowns = payload.get("unknowns")
    limitations = payload.get("limitations")
    if not isinstance(unknowns, list) or not isinstance(limitations, list):
        raise ReasoningContractViolation(
            "unknowns and limitations must both be lists"
        )

    proposals_raw = payload.get("proposals", [])
    if not isinstance(proposals_raw, list):
        raise ReasoningContractViolation("proposals must be a list")

    flags: list[str] = []
    for text in untrusted_texts:
        flags.extend(detect_injection(str(text)))

    return ReasoningOutput(
        task_type=task_type,
        claims=tuple(claims),
        unknowns=tuple(str(item) for item in unknowns),
        limitations=tuple(str(item) for item in limitations),
        proposals=tuple(str(item) for item in proposals_raw),
        injection_flags=tuple(sorted(set(flags))),
    )


class StructuredReasoningService:
    """Run a reasoning task through the model gateway and enforce the contract.

    The service never grants authority. It records the contract result so a
    later investigation can cite exactly which structured output was accepted.
    """

    def __init__(self, store, gateway: ModelGateway):
        self.store = store
        self.gateway = gateway

    def reason(
        self,
        engagement_id: str,
        *,
        task_type: str,
        prompt: str,
        available_evidence_ids: Iterable[str],
        untrusted_texts: Iterable[str] = (),
        system_prompt: str = "",
        context: dict[str, str] | None = None,
    ) -> ReasoningOutput:
        supplied = [str(item) for item in available_evidence_ids]
        # "Supplied" is not "valid": each cited ID must also exist and belong to
        # this Engagement. A caller cannot widen the grounding set by naming an
        # arbitrary ID, and a model cannot cite another engagement's Evidence.
        verified: list[str] = []
        for evidence_id in supplied:
            record = self.store.get_evidence(evidence_id)
            if record is None:
                raise ReasoningContractViolation(
                    f"Grounding Evidence does not exist: {evidence_id}"
                )
            if str(record["engagement_id"]) != engagement_id:
                raise ReasoningContractViolation(
                    f"Grounding Evidence belongs to another Engagement: {evidence_id}"
                )
            verified.append(evidence_id)
        response = self.gateway.complete(
            engagement_id,
            task_type=task_type,
            prompt=prompt,
            system_prompt=system_prompt,
            context=context,
        )
        output = validate_reasoning_output(
            response.content,
            task_type=task_type,
            available_evidence_ids=verified,
            untrusted_texts=untrusted_texts,
        )
        provider_name = str(getattr(response, "provider", "") or "")
        model_id = str(getattr(response, "model_id", "") or "")
        local_fixture = provider_name.startswith("local-") or not provider_name
        if hasattr(self.store, "record_event"):
            self.store.record_event(
                engagement_id,
                "REASONING_CONTRACT_ACCEPTED",
                {
                    "task_type": task_type,
                    "claim_count": len(output.claims),
                    "grounded_evidence_ids": sorted(verified),
                    "injection_flags": list(output.injection_flags),
                    "authority_granted": False,
                    "reasoning_performed": not local_fixture,
                    "provider": provider_name,
                    "model_id": model_id,
                    "local_deterministic_fixture": local_fixture,
                },
            )
        return output


__all__ = [
    "EpistemicLabel",
    "FORBIDDEN_AUTHORITY_FIELDS",
    "ReasoningClaim",
    "ReasoningContractViolation",
    "ReasoningOutput",
    "StructuredReasoningService",
    "detect_injection",
    "validate_reasoning_output",
]
