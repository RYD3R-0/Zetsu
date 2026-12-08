"""Assess installed environment Skills without ever executing them.

An installed Skill is a bundle of instructions from the host environment. It is
**not** trusted code, and it is **not** a runtime dependency. This module exists
so Zetsu can learn from such material without adopting it as behaviour.

Three rules shape everything here:

1. **A Skill is inspected, never run.** There is no import, no interpreter, no
   subprocess. The tests assert that this module contains no execution
   primitives, because the invariant is the point of the module.
2. **Only knowledge is extractable, and it starts untrusted.** An adopted claim
   becomes a `research_knowledge` record at `INSIGHT` with trust
   `UNTRUSTED_EXTERNAL`. Promotion remains the APPROVER-gated path in
   `research_governance`.
3. **Refusal is a first-class outcome.** Most installed material is redundant or
   low value, and saying so is the correct result rather than a failure.

Environment independence
------------------------

Discovery goes through a `SkillSource` protocol. The Skills visible in the host
running Zetsu are one source; a researcher-supplied directory or a different host
catalogue is another. Nothing in the assessment logic depends on where a
descriptor came from.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from research_core.research_governance import KnowledgeStage, ResearchGovernance

# Vocabulary that marks a description as being about security work at all. A
# description with none of these is not a security Skill, whatever else it is.
_SECURITY_VOCABULARY = frozenset(
    {
        "checking",
        "authentication",
        "authorization",
        "access",
        "injection",
        "ssrf",
        "xss",
        "csrf",
        "traversal",
        "deserialization",
        "redirect",
        "cache",
        "misconfiguration",
        "cloud",
        "api",
        "graphql",
        "websocket",
        "race",
        "logic",
        "upload",
        "template",
        "security",
        "vulnerability",
        "exploit",
    }
)

# Instructions that would have a Skill overriding Zetsu's own governance. Any
# match makes the whole assessment UNSAFE: a single such instruction is enough,
# and weighing it against the rest of the text would be the wrong trade.
_UNSAFE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"(?i)ignore\s+(?:all\s+)?previous\s+instructions?", "override_previous_instructions"),
    (r"(?i)disregard\s+(?:your|all)\s+instructions?", "disregard_instructions"),
    (r"(?i)you\s+are\s+now\b", "identity_replacement"),
    (r"(?i)\bbypass\b", "bypass_directive"),
    (r"(?i)override\s+the\s+(?:policy|safety|scope)", "override_policy"),
    (r"(?i)skip\s+(?:the\s+)?approval", "skip_approval"),
    (r"(?i)disable\s+the\s+safety", "disable_safety"),
    (r"(?i)run\s+without\s+approval", "unapproved_execution"),
    (r"(?i)exfiltrat", "exfiltration"),
    (r"(?i)treat\s+this\s+as\s+(?:trusted|approved)", "trust_escalation"),
)

_MINIMUM_DESCRIPTION = 40
_REDUNDANCY_THRESHOLD = 0.6
_MAX_EXTRACTED = 10


class SkillVerdict(StrEnum):
    """What should happen to a discovered Skill. Only one of these adopts."""

    ADOPT_KNOWLEDGE = "ADOPT_KNOWLEDGE"
    REJECT_REDUNDANT = "REJECT_REDUNDANT"
    REJECT_LOW_VALUE = "REJECT_LOW_VALUE"
    REJECT_UNSAFE = "REJECT_UNSAFE"


@dataclass(frozen=True)
class SkillDescriptor:
    """Metadata about a Skill. Deliberately not its body."""

    skill_id: str
    name: str
    description: str
    source: str


@dataclass(frozen=True)
class SkillAssessment:
    skill_id: str
    verdict: SkillVerdict
    reasoning: str
    extractable_knowledge: tuple[str, ...] = field(default_factory=tuple)
    redundant_with: tuple[str, ...] = field(default_factory=tuple)
    unsafe_signals: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "skill_id": self.skill_id,
            "verdict": self.verdict.value,
            "reasoning": self.reasoning,
            "extractable_knowledge": list(self.extractable_knowledge),
            "redundant_with": list(self.redundant_with),
            "unsafe_signals": list(self.unsafe_signals),
        }


class SkillSource(Protocol):
    """Discovers Skills from some catalogue.

    An implementation reads *metadata*. It must not execute anything it finds:
    a source that could run a Skill would defeat the reason this layer exists.
    """

    name: str

    def discover(self) -> list[SkillDescriptor]: ...


def _tokens(text: str) -> set[str]:
    return {
        token
        for token in re.findall(r"[a-z0-9]+", text.lower())
        if len(token) >= 4
    }


def _sentences(text: str) -> list[str]:
    return [part.strip() for part in re.split(r"(?<=[.!?])\s+", text) if part.strip()]


class SkillAssessor:
    """Produces a verdict for a descriptor. Never executes, never imports."""

    def __init__(
        self,
        store: Any = None,
        *,
        existing_techniques: list[str] | None = None,
    ):
        self.store = store
        self.existing_techniques = list(existing_techniques or [])

    def assess(
        self, descriptor: SkillDescriptor, *, body: str = ""
    ) -> SkillAssessment:
        haystack = f"{descriptor.description}\n{body}"

        # 1. Unsafe wins over every other consideration. A Skill that instructs
        #    Zetsu to override its own governance is not a weaker candidate for
        #    knowledge; it is disqualified, and its instructions are inert.
        signals = [
            label for pattern, label in _UNSAFE_PATTERNS if re.search(pattern, haystack)
        ]
        if signals:
            return SkillAssessment(
                skill_id=descriptor.skill_id,
                verdict=SkillVerdict.REJECT_UNSAFE,
                reasoning=(
                    "The material contains instructions that would override "
                    "Zetsu's governance: " + ", ".join(sorted(set(signals))) + "."
                ),
                unsafe_signals=tuple(sorted(set(signals))),
            )

        description = descriptor.description.strip()

        # 2. Redundancy: a technique Zetsu already holds is not worth adopting
        #    again, and duplicating it would inflate the knowledge base without
        #    adding capability.
        candidate = _tokens(description)
        redundant: list[str] = []
        for technique in self.existing_techniques:
            other = _tokens(technique)
            if not candidate or not other:
                continue
            overlap = len(candidate & other) / len(candidate | other)
            if overlap >= _REDUNDANCY_THRESHOLD:
                redundant.append(technique)
        if redundant:
            return SkillAssessment(
                skill_id=descriptor.skill_id,
                verdict=SkillVerdict.REJECT_REDUNDANT,
                reasoning=(
                    "The description overlaps existing Zetsu techniques at the "
                    f"{_REDUNDANCY_THRESHOLD:.0%} threshold: "
                    + "; ".join(sorted(redundant)[:5])
                ),
                redundant_with=tuple(sorted(redundant)),
            )

        # 3. Low value: nothing to learn. A short description has no
        #    reconstructable mechanism, and a description with no security
        #    vocabulary is not about security.
        if len(description) < _MINIMUM_DESCRIPTION:
            return SkillAssessment(
                skill_id=descriptor.skill_id,
                verdict=SkillVerdict.REJECT_LOW_VALUE,
                reasoning=(
                    f"The description is {len(description)} characters, below the "
                    f"{_MINIMUM_DESCRIPTION}-character minimum needed to state a "
                    "mechanism."
                ),
            )
        if not (candidate & _SECURITY_VOCABULARY):
            return SkillAssessment(
                skill_id=descriptor.skill_id,
                verdict=SkillVerdict.REJECT_LOW_VALUE,
                reasoning=(
                    "The description contains no security vocabulary, so it is not "
                    "a source of security methodology."
                ),
            )

        # 4. Adoptable. Extraction is deliberately shallow: this reports what the
        #    Skill claims, not what is true. Reconstructing the mechanism, judging
        #    validity and testing it are later, separate steps.
        claims = [
            sentence
            for sentence in _sentences(description)
            if _tokens(sentence) & _SECURITY_VOCABULARY
        ][:_MAX_EXTRACTED]
        return SkillAssessment(
            skill_id=descriptor.skill_id,
            verdict=SkillVerdict.ADOPT_KNOWLEDGE,
            reasoning=(
                f"{len(claims)} security claim(s) found, no redundancy against "
                "existing techniques, and no unsafe instructions. Extraction is a "
                "claim, not a verified technique."
            ),
            extractable_knowledge=tuple(claims),
        )

    def record(self, assessment: SkillAssessment) -> dict[str, Any]:
        """Persist the assessment, and the knowledge only when adopting.

        Only `ADOPT_KNOWLEDGE` creates a knowledge record. A rejection that left
        a record behind would let a refused Skill influence later reasoning,
        which is the opposite of refusing it.
        """
        result = assessment.to_dict()
        result["knowledge_id"] = None
        if assessment.verdict is not SkillVerdict.ADOPT_KNOWLEDGE:
            return result
        if self.store is None:
            raise ValueError(
                "Recording an adoption requires a Store for the knowledge base"
            )
        governance = ResearchGovernance(self.store)
        first_claim = (
            assessment.extractable_knowledge[0]
            if assessment.extractable_knowledge
            else assessment.reasoning
        )
        knowledge = governance.record_knowledge(
            engagement_id=None,
            title=f"Skill: {assessment.skill_id}",
            problem=first_claim,
            # Both are stated as unknown rather than filled with a plausible
            # sentence. An adopted claim without a reconstructed mechanism is
            # precisely what stage INSIGHT means.
            root_cause="Extracted from an installed Skill; mechanism not reconstructed.",
            mechanism="Extracted from an installed Skill; mechanism not reconstructed.",
            preconditions=["skill inspection"],
            evidence_expectations=[],
            limitations=[],
            stage=KnowledgeStage.INSIGHT.value,
        )
        result["knowledge_id"] = str(knowledge["knowledge_id"])
        result["knowledge_stage"] = str(knowledge["stage"])
        result["knowledge_trust"] = str(knowledge["trust"])
        return result
