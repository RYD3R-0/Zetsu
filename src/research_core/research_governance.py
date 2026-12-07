"""Governed external research: sanitisation, source trust, and knowledge promotion.

DDR-03, in the researcher's words, is *not* "allow Zetsu to fetch web pages". It
is a persistent, governed capability to acquire security knowledge, understand it
technically, validate it in controlled conditions, and promote genuinely valuable
discoveries into reusable methodology — while external egress stays disabled.

This module implements the governance half that is buildable without crossing the
network boundary:

    Sanitisation boundary   an enforced gate, not an instruction to an agent
    Source registry         identity, provenance, trust, freshness, restrictions
    Knowledge lifecycle     INSIGHT -> CANDIDATE -> APPROVED, versioned
    Eleven-way separation   external claim is never Evidence

Three principles are load-bearing and each has tests:

1. **Sanitisation refuses what it recognises.** It is a detector with a
   fail-closed branch for labelled-but-unclassifiable credentials, not a proof that
   nothing sensitive can leave. An unlabelled high-entropy string, a base64 or
   percent-encoded identifier, or a token split across a blob is not matched.
   Anything relying on this gate for a real external send must treat it as one
   layer among several, which is why external access remains disabled.
2. **Untrusted stays untrusted.** External material can seed a hypothesis. It can
   never become engagement Evidence, and consuming it elsewhere must not launder
   its trust status.
3. **Approval is a separate act from discovery.** The system may notice gaps and
   propose methodology freely; promoting a proposal into the approved set is an
   APPROVER action, and nothing auto-promotes.

What is deliberately absent: any network call. `ExternalResearchProvider` is a
Protocol with no implementation in this module, and `EXTERNAL_RESEARCH_ENABLED`
is False. Activation is a separate reviewable source change.
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any, Protocol

from research_core.store import Store

# External research is not enabled. Flipping this is a deliberate, reviewable edit
# that must be accompanied by the separate safety review AGENTS.md requires.
EXTERNAL_RESEARCH_ENABLED = False


class SourceTrust(StrEnum):
    """How much weight a source's *claims* may carry. Not its popularity."""

    PRIMARY_SPECIFICATION = "PRIMARY_SPECIFICATION"  # RFC, vendor spec, CVE record
    PEER_REVIEWED = "PEER_REVIEWED"
    ESTABLISHED_VENDOR = "ESTABLISHED_VENDOR"        # e.g. a maintainer's own docs
    PRACTITIONER_REPORT = "PRACTITIONER_REPORT"      # writeups, blog posts
    COMMUNITY_DISCUSSION = "COMMUNITY_DISCUSSION"    # forums, threads
    UNKNOWN = "UNKNOWN"


class KnowledgeStage(StrEnum):
    """The lifecycle a research discovery moves through (DDR-03 §6)."""

    INSIGHT = "INSIGHT"        # useful to this engagement only
    CANDIDATE = "CANDIDATE"    # plausibly reusable, needs comparison/review
    APPROVED = "APPROVED"      # part of the persistent methodology set
    REJECTED = "REJECTED"
    SUPERSEDED = "SUPERSEDED"


class ResearchRefused(RuntimeError):
    """Raised when a research request must not proceed."""


class SanitisationRefused(ResearchRefused):
    """Raised when a payload cannot be proven safe to emit."""


# Patterns that indicate engagement-specific or sensitive material. Sanitisation
# is a refuse gate: anything matching and not removable is a refusal, not a
# best-effort rewrite, because a missed identifier is an irreversible disclosure.
_SENSITIVE_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "EMAIL"),
    (r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "IPV4"),
    (r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b", "UUID"),
    (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "JWT"),
    (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "AWS_KEY"),
    (r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "GITHUB_TOKEN"),
    (r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", "BEARER_TOKEN"),
    (r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b", "CARD_NUMBER"),
    (r"\b\d{3}-\d{2}-\d{4}\b", "SSN"),
    (r"(?i)\b(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*\S+", "CREDENTIAL_ASSIGNMENT"),
)

# Fields that may legitimately carry a URL but must not carry a query string:
# query strings are where engagement identifiers leak.
_STRIP_QUERY_SUFFIXES = True


@dataclass(frozen=True)
class SanitisedPayload:
    text: str
    redactions: tuple[str, ...]
    digest: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "text": self.text,
            "redactions": list(self.redactions),
            "digest": self.digest,
        }


class SanitisationGate:
    """Enforces that engagement-specific material cannot leave the system.

    Deliberately conservative: it redacts what it recognises, and refuses
    outright when the input contains something it cannot classify. A gate that
    silently passes an unrecognised identifier is worse than no gate, because it
    creates the impression of a boundary.
    """

    def __init__(self, *, deny_terms: tuple[str, ...] = ()):
        self._deny_terms = tuple(term for term in deny_terms if term.strip())

    def sanitise(self, payload: str) -> SanitisedPayload:
        if not isinstance(payload, str):
            raise SanitisationRefused("payload must be text")
        text = payload
        redactions: list[str] = []

        # Deny terms are engagement identifiers supplied at construction: host
        # names, tenant names, account labels. Their presence is not redactable
        # into usefulness, so it is a refusal.
        lowered = text.lower()
        for term in self._deny_terms:
            if term.lower() in lowered:
                raise SanitisationRefused(
                    "payload contains an engagement identifier and cannot be "
                    "sanitised; remove it or perform the research locally"
                )

        # The unclassified-secret check runs BEFORE redaction, deliberately.
        # After redaction the labelled patterns have replaced their values, so a
        # post-redaction check would only ever fire on text that no pattern
        # recognised -- which is the case it is meant to catch, but it would also
        # be unreachable for anything already redacted. Checking first means the
        # gate refuses to guess about a credential-shaped assignment it cannot
        # label, rather than silently redacting part of it and emitting the rest.
        labelled_secret = re.search(
            r"(?i)\b(?:password|secret|token|api[_-]?key)\b", text
        )
        if labelled_secret:
            assignment = re.search(
                r"(?i)[=:]\s*[A-Za-z0-9+/=_-]{12,}", text
            )
            arrow = re.search(
                r"(?i)\b(?:password|secret|token|api[_-]?key)\b\s*(?:->|=>|is)\s*"
                r"\S{8,}",
                text,
            )
            if assignment or arrow:
                # Only refuse when no labelled pattern will catch the value. If a
                # known pattern matches, redaction is the correct outcome; the
                # refusal is for a credential the gate cannot classify.
                covered = any(
                    re.search(pattern, text) for pattern, _ in _SENSITIVE_PATTERNS
                )
                if not covered:
                    raise SanitisationRefused(
                        "payload appears to contain an unclassified credential; "
                        "refusing to emit it"
                    )

        for pattern, label in _SENSITIVE_PATTERNS:
            text, count = re.subn(pattern, f"[REDACTED:{label}]", text)
            if count:
                redactions.append(f"{label}x{count}")

        if _STRIP_QUERY_SUFFIXES:
            text, count = re.subn(r"(https?://[^\s?#]+)\?[^\s]*", r"\1", text)
            if count:
                redactions.append(f"QUERY_STRINGx{count}")

        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        return SanitisedPayload(
            text=text, redactions=tuple(redactions), digest=digest
        )


class ResearchProvider(Protocol):
    """A provider of security research material.

    No implementation that reaches the network exists in this module. The local
    provider reads fixtures; a future external provider must be activated by a
    separate reviewed change, and must route through the same gate.
    """

    name: str
    external_access: bool

    def fetch(self, sanitised_query: str) -> list[dict[str, Any]]: ...


@dataclass(frozen=True)
class ResearchRequest:
    request_id: str
    engagement_id: str | None
    purpose: str
    query: str
    generic: bool
    approved_by: str
    sanitised: SanitisedPayload


@dataclass(frozen=True)
class SourceRecord:
    source_id: str
    name: str
    source_type: str
    trust: SourceTrust
    provenance: str
    freshness: str
    restrictions: str = ""


class ResearchGovernance:
    """Owns the request lifecycle, the source registry, and the knowledge set."""

    def __init__(self, store: Store, *, deny_terms: tuple[str, ...] = ()):
        self.store = store
        self.gate = SanitisationGate(deny_terms=deny_terms)

    # -- source registry ---------------------------------------------------
    def register_source(
        self,
        *,
        name: str,
        source_type: str,
        trust: str,
        provenance: str,
        freshness: str,
        restrictions: str = "",
    ) -> dict[str, Any]:
        if not name.strip() or not provenance.strip():
            raise ValueError("A source requires a name and provenance")
        if trust not in {item.value for item in SourceTrust}:
            raise ValueError(f"Unknown source trust classification {trust!r}")
        source_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO research_sources
                    (source_id, name, source_type, trust, provenance, freshness,
                     restrictions, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    source_id,
                    name.strip(),
                    source_type.strip(),
                    trust,
                    provenance.strip(),
                    freshness.strip(),
                    restrictions.strip(),
                    self._now(),
                ),
            )
        return self.get_source(source_id)  # type: ignore[return-value]

    def get_source(self, source_id: str) -> dict[str, Any] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM research_sources WHERE source_id = ?",
                (source_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def list_sources(self, *, trust: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT * FROM research_sources"
        arguments: tuple = ()
        if trust is not None:
            query += " WHERE trust = ?"
            arguments = (trust,)
        query += " ORDER BY name, source_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, arguments).fetchall()
        return [dict(row) for row in rows]

    # -- request lifecycle --------------------------------------------------
    def prepare_request(
        self,
        *,
        query: str,
        purpose: str,
        approved_by: str,
        engagement_id: str | None = None,
        generic: bool = False,
    ) -> ResearchRequest:
        """Sanitise and authorise a research query before any provider sees it.

        Order matters: the request is sanitised *first*, and an unsanitisable
        request never reaches the approval branch, so there is no path where an
        approved request carries unsanitised text.
        """
        if not EXTERNAL_RESEARCH_ENABLED and not generic:
            raise ResearchRefused(
                "External research is disabled. An engagement-specific research "
                "request cannot be prepared until a separate safety review "
                "authorises external access."
            )
        if not str(purpose).strip() or not str(approved_by).strip():
            raise ResearchRefused("A research request requires a purpose and an approver")
        sanitised = self.gate.sanitise(query)
        request_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO research_requests
                    (request_id, engagement_id, purpose, sanitised_query,
                     redactions_json, generic, approved_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    request_id,
                    engagement_id,
                    purpose.strip(),
                    sanitised.text,
                    json.dumps(list(sanitised.redactions), sort_keys=True),
                    int(bool(generic)),
                    approved_by.strip(),
                    self._now(),
                ),
            )
        return ResearchRequest(
            request_id=request_id,
            engagement_id=engagement_id,
            purpose=purpose.strip(),
            query=sanitised.text,
            generic=generic,
            approved_by=approved_by.strip(),
            sanitised=sanitised,
        )

    # -- knowledge lifecycle ------------------------------------------------
    def record_knowledge(
        self,
        *,
        engagement_id: str | None,
        title: str,
        problem: str,
        root_cause: str,
        mechanism: str,
        preconditions: list[str],
        evidence_expectations: list[str],
        limitations: list[str],
        source_id: str | None = None,
        stage: str = KnowledgeStage.INSIGHT.value,
        uncertainty: str = "",
        technique_id: str = "",
    ) -> dict[str, Any]:
        """Record a technically-reconstructed finding, never a summary.

        The required fields are the decision's §3 test for "understanding rather
        than summarising": if the mechanism and preconditions cannot be stated,
        the material was read, not understood.
        """
        for label, value in (
            ("title", title),
            ("problem", problem),
            ("root_cause", root_cause),
            ("mechanism", mechanism),
        ):
            if not str(value).strip():
                raise ValueError(
                    f"Knowledge requires a {label}: a summary is not understanding"
                )
        if not preconditions:
            raise ValueError(
                "Knowledge requires stated preconditions; without them the "
                "technique cannot be judged applicable"
            )
        if stage not in {item.value for item in KnowledgeStage}:
            raise ValueError(f"Unknown knowledge stage {stage!r}")
        if source_id is not None and self.get_source(source_id) is None:
            raise ValueError("Knowledge source does not resolve")
        knowledge_id = str(uuid.uuid4())
        with self.store._connect(immediate=True) as connection:
            connection.execute(
                """
                INSERT INTO research_knowledge
                    (knowledge_id, engagement_id, source_id, title, problem,
                     root_cause, mechanism, preconditions_json,
                     evidence_expectations_json, limitations_json, uncertainty,
                     technique_id, stage, trust, version, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                """,
                (
                    knowledge_id,
                    engagement_id,
                    source_id,
                    title.strip(),
                    problem.strip(),
                    root_cause.strip(),
                    mechanism.strip(),
                    json.dumps(list(preconditions), sort_keys=True),
                    json.dumps(list(evidence_expectations), sort_keys=True),
                    json.dumps(list(limitations), sort_keys=True),
                    uncertainty.strip(),
                    technique_id.strip(),
                    stage,
                    # Every research-derived record starts untrusted, whatever
                    # its source claims, until an approver has reviewed it.
                    "UNTRUSTED_EXTERNAL",
                    self._now(),
                ),
            )
        return self.get_knowledge(knowledge_id)  # type: ignore[return-value]

    def get_knowledge(self, knowledge_id: str) -> dict[str, Any] | None:
        with self.store._connect() as connection:
            row = connection.execute(
                "SELECT * FROM research_knowledge WHERE knowledge_id = ?",
                (knowledge_id,),
            ).fetchone()
        return self._decode_knowledge(row) if row is not None else None

    def list_knowledge(
        self, *, stage: str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM research_knowledge"
        arguments: tuple = ()
        if stage is not None:
            if stage not in {item.value for item in KnowledgeStage}:
                raise ValueError(f"Unknown knowledge stage {stage!r}")
            query += " WHERE stage = ?"
            arguments = (stage,)
        query += " ORDER BY created_at, knowledge_id"
        with self.store._connect() as connection:
            rows = connection.execute(query, arguments).fetchall()
        return [self._decode_knowledge(row) for row in rows]

    def assess_novelty(
        self, *, title: str, mechanism: str, technique_id: str = ""
    ) -> dict[str, Any]:
        """Compare against existing knowledge before proposing a methodology.

        Deterministic overlap on the identifiers that matter, not a model
        judgement, so two runs agree and an approver can audit the comparison.
        """
        existing = self.list_knowledge()
        same_technique = [
            item
            for item in existing
            if technique_id and item["technique_id"] == technique_id
        ]
        normalised = self._tokens(f"{title} {mechanism}")
        overlapping = []
        for item in existing:
            other = self._tokens(f"{item['title']} {item['mechanism']}")
            if not normalised or not other:
                continue
            shared = normalised & other
            ratio = len(shared) / max(len(normalised), len(other))
            if ratio >= 0.5:
                overlapping.append(
                    {
                        "knowledge_id": item["knowledge_id"],
                        "title": item["title"],
                        "overlap": round(ratio, 3),
                    }
                )
        return {
            "same_technique": [
                {"knowledge_id": item["knowledge_id"], "title": item["title"]}
                for item in same_technique
            ],
            "overlapping": sorted(overlapping, key=lambda x: -x["overlap"]),
            "likely_novel": not same_technique and not overlapping,
        }

    def promote(
        self,
        knowledge_id: str,
        *,
        to_stage: str,
        approver: str,
        role: str,
        rationale: str,
    ) -> dict[str, Any]:
        """Move knowledge along the lifecycle. APPROVER required for APPROVED."""
        if to_stage not in {item.value for item in KnowledgeStage}:
            raise ValueError(f"Unknown knowledge stage {to_stage!r}")
        if not str(approver).strip() or not str(rationale).strip():
            raise ResearchRefused("A promotion requires an approver and a rationale")
        if to_stage == KnowledgeStage.APPROVED.value and role != "APPROVER":
            raise ResearchRefused(
                "Only an APPROVER may promote knowledge into the approved set"
            )
        with self.store._connect(immediate=True) as connection:
            row = connection.execute(
                "SELECT stage, trust, version FROM research_knowledge "
                "WHERE knowledge_id = ?",
                (knowledge_id,),
            ).fetchone()
            if row is None:
                raise KeyError("Knowledge record does not exist")
            current = str(row["stage"])
            if current == to_stage:
                raise ResearchRefused(f"Knowledge is already {to_stage}")
            version = int(row["version"])
            trust = str(row["trust"])
            if to_stage == KnowledgeStage.APPROVED.value:
                # Approval is what changes the trust classification. Nothing
                # below APPROVED may claim to be approved methodology.
                trust = "REVIEWED_METHODOLOGY"
                version += 1
            connection.execute(
                "UPDATE research_knowledge SET stage = ?, trust = ?, version = ? "
                "WHERE knowledge_id = ?",
                (to_stage, trust, version, knowledge_id),
            )
            connection.execute(
                """
                INSERT INTO research_knowledge_history
                    (history_id, knowledge_id, from_stage, to_stage, approver,
                     rationale, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    knowledge_id,
                    current,
                    to_stage,
                    approver.strip(),
                    rationale.strip(),
                    self._now(),
                ),
            )
        return self.get_knowledge(knowledge_id)  # type: ignore[return-value]

    def history(self, knowledge_id: str) -> list[dict[str, Any]]:
        with self.store._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM research_knowledge_history WHERE knowledge_id = ? "
                "ORDER BY created_at, history_id",
                (knowledge_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def _tokens(text: str) -> set[str]:
        return {
            token
            for token in re.findall(r"[a-z0-9]+", text.lower())
            if len(token) >= 4
        }

    @staticmethod
    def _decode_knowledge(row: Any) -> dict[str, Any]:
        item = dict(row)
        for field_name in (
            "preconditions_json",
            "evidence_expectations_json",
            "limitations_json",
        ):
            key = field_name.removesuffix("_json")
            item[key] = json.loads(str(item.pop(field_name) or "[]"))
        return item

    @staticmethod
    def _now() -> str:
        from datetime import datetime, timezone

        return datetime.now(timezone.utc).isoformat()


def knowledge_is_usable_as_evidence(record: dict[str, Any]) -> bool:
    """Research knowledge is never engagement Evidence, at any stage.

    This exists as a named function rather than an inline `False` because the
    separation is the decision's central invariant, and a caller that wants to
    use knowledge as proof should have to read this docstring first.
    """
    return False
