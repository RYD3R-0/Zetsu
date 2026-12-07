"""Deterministic technique discovery from observed application facts.

This module is the matcher between authored technique cards (owned by the
knowledge subsystem) and an observed Feature. It answers a narrow question:
"given what was observed about this Feature, which authored techniques are
worth considering next?" It does not assert that a vulnerability exists, does
not select or approve execution, and grants no authority.

Design constraints, deliberately enforced here:

- Pure and deterministic. No store, network, clock, randomness, or execution.
- The card type is duck-typed. The knowledge module may evolve independently;
  this module only reads the documented attributes with safe defaults.
- Unknown or malformed observations and card attributes are ignored rather
  than raising, so discovery cannot become an execution-time failure.
- Candidates are advisory. ``DiscoveryResult.summary["note"]`` states this on
  every result, and no field here is consumed as a policy decision.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

# Function-class -> vulnerability classes that commonly deserve consideration.
# Function classes are behavioral hints, not vulnerability claims. The ordering
# within each tuple is authored priority for review; scoring is independent of
# it, and output ordering is determined by score and identifiers.
FUNCTION_CLASS_HYPOTHESES: dict[str, tuple[str, ...]] = {
    "ACCOUNT_MANAGEMENT": ("AZ-01", "AZ-06", "AZ-05", "AUTH-07", "MIS-01"),
    "FILE_HANDLING": ("SRF-04", "SRF-05", "SRF-06", "SRF-03"),
    "AUTHENTICATION": ("AUTH-01", "AUTH-02", "AUTH-03", "AUTH-04", "AUTH-05"),
    "REST_API": ("AZ-01", "AZ-02", "AZ-04", "AZ-06", "AZ-07"),
    "ORGANIZATIONS": ("AZ-02", "AZ-03", "AZ-04"),
    "SEARCH": ("INJ-04", "INJ-05", "INJ-01", "MIS-01"),
    "BUSINESS_LOGIC": ("BL-01", "BL-02", "BL-03", "BL-04", "BL-05", "BL-06"),
    "CLASS_FIXTURE": (
        "INJ-01",
        "INJ-02",
        "INJ-04",
        "INJ-05",
        "INJ-06",
        "INJ-07",
        "INJ-08",
        "INJ-09",
        "SRF-01",
        "SRF-02",
        "SRF-03",
        "SRF-06",
        "SRF-07",
        "BRW-01",
        "BRW-02",
        "BRW-04",
        "BRW-06",
        "BRW-07",
        "BRW-08",
        "BRW-09",
        "MIS-02",
        "MIS-04",
        "MIS-05",
        "MIS-06",
        "MIS-07",
        "BL-02",
        "BL-04",
        "AZ-03",
        "AZ-07",
        "AUTH-02",
        "AUTH-06",
        "AUTH-07",
    ),
    "GRAPHQL": ("AZ-01", "AZ-02", "AZ-05", "MIS-01"),
    "REALTIME": ("AZ-01", "BRW-01", "MIS-01"),
    "API_KEYS": ("AZ-02", "AZ-04", "MIS-01"),
    "BILLING": ("AZ-04", "BL-02", "MIS-01"),
    "DATA_EXPORT": ("AZ-04", "MIS-01", "SRF-05"),
}

# Observed api-surface token -> taxonomy surface id.
SURFACE_IDS: dict[str, str] = {
    "REST": "SURF-API-REST",
    "GRAPHQL": "SURF-API-GRAPHQL",
    "CLASS_FIXTURE": "SURF-BROWSER-PROTOCOL",
    "WORKFLOW": "SURF-WORKFLOW",
    "FILE": "SURF-FILE-RETRIEVAL",
    "AUTH": "SURF-AUTH-FLOW",
}

# Observed function class -> observed api-surface token.
_API_SURFACE_BY_FUNCTION_CLASS = {
    "REST_API": "REST",
    "GRAPHQL": "GRAPHQL",
    "CLASS_FIXTURE": "CLASS_FIXTURE",
    "BUSINESS_LOGIC": "WORKFLOW",
    "FILE_HANDLING": "FILE",
    "AUTHENTICATION": "AUTH",
}

_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_ADMIN_FUNCTION_CLASSES = frozenset({"ORGANIZATIONS", "REST_API"})

# Match reasons recorded on a candidate. Only bonuses are recorded; a missing
# capability is a deduction and is reported in ``missing_capabilities``.
_MATCH_CLASS = "class"
_MATCH_SURFACE = "surface"
_MATCH_TECHNOLOGY = "technology"
_MATCH_TECHNOLOGY_UNSPECIFIED = "technology_unspecified"
_MATCH_INDICATOR = "indicator"

_CLASS_SCORE = 40
_SURFACE_SCORE = 25
_TECHNOLOGY_SCORE = 10
_TECHNOLOGY_UNSPECIFIED_SCORE = 5
_INDICATOR_SCORE = 5

# A capability the caller does not hold makes a technique less actionable. The
# deduction is applied per missing capability, not once per card. Scoring and
# capability absence are separate signals: ``gaps`` reports a class whose
# eligible cards all lack capabilities independently of whether any of those
# cards still scored positively, while the deduction keeps poorly-supported
# cards out of the ranked proposal list. Scaling by the number of absent
# capabilities lets a technique needing several absent capabilities fall out of
# the proposal list, which is the honest ranking result.
_MISSING_CAPABILITY_PENALTY = 20

_DISCOVERY_NOTE = (
    "Discovery proposes candidate techniques from authored knowledge; it does "
    "not assert a vulnerability and grants no execution authority."
)


@dataclass(frozen=True)
class ObservedSurface:
    feature_name: str
    technologies: tuple[str, ...]
    function_classes: tuple[str, ...]
    api_surfaces: tuple[str, ...]
    methods: tuple[str, ...]
    has_object_reference: bool
    has_file_operations: bool
    has_auth_operations: bool
    has_workflow_operations: bool
    has_search: bool
    has_admin_surface: bool


@dataclass(frozen=True)
class TechniqueMatch:
    technique_id: str
    class_id: str
    surface_id: str
    playbook_id: str
    version: int
    title: str
    score: int
    matched_on: tuple[str, ...]
    missing_capabilities: tuple[str, ...]
    source_review: str
    # Approval provenance copied from the card. Discovery stays advisory, but
    # downstream eligibility can gate on these without re-reading the card.
    status: str = ""
    integrity_ok: bool = False


@dataclass(frozen=True)
class DiscoveryResult:
    feature_name: str
    candidates: tuple[TechniqueMatch, ...]
    class_coverage: tuple[dict, ...]
    gaps: tuple[dict, ...]
    summary: dict


def _text(value: object) -> str:
    """A stripped string, or ``""`` for any other type."""
    return value.strip() if isinstance(value, str) else ""


def _string_tuple(value: object) -> tuple[str, ...]:
    """Normalise a string or a tuple/list of non-empty strings.

    A bare string is a single entry (a common malformed-but-recoverable shape).
    Any other non-sequence value degrades to an empty tuple, and non-string
    entries are dropped rather than coerced.
    """
    if isinstance(value, str):
        cleaned = value.strip()
        return (cleaned,) if cleaned else ()
    if isinstance(value, (list, tuple)):
        return tuple(
            item.strip()
            for item in value
            if isinstance(item, str) and item.strip()
        )
    return ()


def observe_feature(
    *,
    feature_name: str,
    endpoint_facts: list[dict],
    application_technology: str = "",
) -> ObservedSurface:
    """Summarise endpoint facts into the observation contract.

    Malformed entries are skipped. In particular, ``function_class`` must be a
    non-empty string, ``methods`` must be a list/tuple of strings, and
    ``path_template`` must be a string to contribute an object-reference hint.
    """
    function_classes: set[str] = set()
    methods: set[str] = set()
    has_object_reference = False

    facts = endpoint_facts if isinstance(endpoint_facts, (list, tuple)) else ()
    for fact in facts:
        if not isinstance(fact, Mapping):
            continue
        function_class = _text(fact.get("function_class")).upper()
        if function_class:
            function_classes.add(function_class)

        raw_methods = fact.get("methods")
        if isinstance(raw_methods, (list, tuple)):
            for method in raw_methods:
                normalized = _text(method).upper()
                if normalized:
                    methods.add(normalized)

        path_template = fact.get("path_template")
        if isinstance(path_template, str) and "{" in path_template:
            has_object_reference = True

    ordered_classes = tuple(sorted(function_classes))
    ordered_methods = tuple(sorted(methods))
    api_surfaces = tuple(
        sorted(
            {
                _API_SURFACE_BY_FUNCTION_CLASS[function_class]
                for function_class in ordered_classes
                if function_class in _API_SURFACE_BY_FUNCTION_CLASS
            }
        )
    )
    technology = _text(application_technology).lower()
    technologies = (technology,) if technology else ()

    return ObservedSurface(
        feature_name=feature_name,
        technologies=technologies,
        function_classes=ordered_classes,
        api_surfaces=api_surfaces,
        methods=ordered_methods,
        has_object_reference=has_object_reference,
        has_file_operations="FILE_HANDLING" in function_classes,
        has_auth_operations="AUTHENTICATION" in function_classes,
        has_workflow_operations="BUSINESS_LOGIC" in function_classes,
        has_search="SEARCH" in function_classes,
        has_admin_surface=(
            bool(function_classes & _ADMIN_FUNCTION_CLASSES)
            and bool(methods & _WRITE_METHODS)
        ),
    )


def _card_text(card: object, name: str) -> str:
    return _text(getattr(card, name, ""))


def _card_version(card: object) -> int:
    try:
        return int(getattr(card, "version", 0))
    except (TypeError, ValueError):
        return 0


def _card_technologies(card: object) -> tuple[str, ...]:
    applicability = getattr(card, "applicability", None)
    raw = (
        applicability.get("technologies")
        if isinstance(applicability, Mapping)
        else None
    )
    return tuple(technology.lower() for technology in _string_tuple(raw))


def _observed_class_set(observed: ObservedSurface) -> set[str]:
    classes: set[str] = set()
    for function_class in _string_tuple(observed.function_classes):
        classes.update(FUNCTION_CLASS_HYPOTHESES.get(function_class.upper(), ()))
    return classes


def _observed_surface_id_set(observed: ObservedSurface) -> set[str]:
    """Map observed surface tokens to taxonomy ids.

    Only the documented tokens (``REST``, ``GRAPHQL``, ...) map; an unknown
    token is ignored rather than raising. ``observe_feature`` is the supported
    producer and always emits documented tokens.
    """
    surface_ids: set[str] = set()
    for surface in _string_tuple(observed.api_surfaces):
        token = surface.upper()
        if token in SURFACE_IDS:
            surface_ids.add(SURFACE_IDS[token])
    return surface_ids


def _indicator_haystack(observed: ObservedSurface) -> str:
    parts = [observed.feature_name if isinstance(observed.feature_name, str) else ""]
    parts.extend(_string_tuple(observed.function_classes))
    parts.extend(_string_tuple(observed.methods))
    return " ".join(parts).lower()


def discover_techniques(
    *,
    observed: ObservedSurface,
    cards: list,
    capabilities: tuple[str, ...] = (),
    max_candidates: int = 25,
) -> DiscoveryResult:
    """Rank authored technique cards against an observed Feature.

    Eligibility requires a class-hypothesis match or a surface-id match. A
    non-positive score keeps such cards out of ``candidates``. Capability
    shortfalls are reported separately in ``gaps``: a class is a
    ``capability_gap`` when every eligible card for it is missing at least one
    required capability, regardless of how those cards scored.
    """
    observed_classes = _observed_class_set(observed)
    observed_surfaces = _observed_surface_id_set(observed)
    observed_technologies = {
        technology.lower()
        for technology in _string_tuple(observed.technologies)
    }
    available_capabilities = set(_string_tuple(capabilities))
    haystack = _indicator_haystack(observed)

    cards_considered = 0
    class_techniques: dict[str, int] = {class_id: 0 for class_id in observed_classes}
    class_best_score: dict[str, int | None] = {
        class_id: None for class_id in observed_classes
    }
    # Capability coverage is tracked independently of score so a positive score
    # can never mask a class whose techniques all lack required capabilities.
    capability_satisfied: dict[str, bool] = {
        class_id: False for class_id in observed_classes
    }
    missing_capabilities: dict[str, set[str]] = {
        class_id: set() for class_id in observed_classes
    }
    scored_candidates: list[TechniqueMatch] = []

    for card in cards or ():
        class_id = _card_text(card, "class_id")
        surface_id = _card_text(card, "surface_id")
        class_match = bool(class_id) and class_id in observed_classes
        surface_match = bool(surface_id) and surface_id in observed_surfaces
        if not (class_match or surface_match):
            continue

        cards_considered += 1
        score = 0
        matched_on: list[str] = []

        if class_match:
            score += _CLASS_SCORE
            matched_on.append(_MATCH_CLASS)
        if surface_match:
            score += _SURFACE_SCORE
            matched_on.append(_MATCH_SURFACE)

        card_technologies = _card_technologies(card)
        if card_technologies:
            if observed_technologies.intersection(card_technologies):
                score += _TECHNOLOGY_SCORE
                matched_on.append(_MATCH_TECHNOLOGY)
        else:
            # Absence of a technology constraint is not evidence of a match.
            # It is only a small boost to keep under-specified cards visible.
            score += _TECHNOLOGY_UNSPECIFIED_SCORE
            matched_on.append(_MATCH_TECHNOLOGY_UNSPECIFIED)

        indicators = _string_tuple(getattr(card, "indicators", ()))
        if any(indicator.lower() in haystack for indicator in indicators):
            score += _INDICATOR_SCORE
            matched_on.append(_MATCH_INDICATOR)

        required_capabilities = _string_tuple(
            getattr(card, "required_capabilities", ())
        )
        missing_capabilities_for_card = tuple(
            sorted(set(required_capabilities) - available_capabilities)
        )
        if missing_capabilities_for_card:
            score -= _MISSING_CAPABILITY_PENALTY * len(
                missing_capabilities_for_card
            )

        if class_id in class_techniques:
            class_techniques[class_id] += 1
            previous_best = class_best_score[class_id]
            if previous_best is None or score > previous_best:
                class_best_score[class_id] = score
            if missing_capabilities_for_card:
                missing_capabilities[class_id].update(
                    missing_capabilities_for_card
                )
            else:
                capability_satisfied[class_id] = True

        if score <= 0:
            continue

        scored_candidates.append(
            TechniqueMatch(
                technique_id=_card_text(card, "technique_id"),
                class_id=class_id,
                surface_id=surface_id,
                playbook_id=_card_text(card, "playbook_id"),
                version=_card_version(card),
                title=_card_text(card, "title"),
                score=score,
                matched_on=tuple(sorted(set(matched_on))),
                missing_capabilities=missing_capabilities_for_card,
                source_review=_card_text(card, "source_review"),
                status=_card_text(card, "status"),
                # Fail closed: only a literal True asserts verified integrity.
                integrity_ok=getattr(card, "integrity_ok", False) is True,
            )
        )

    scored_candidates.sort(
        key=lambda match: (-match.score, match.class_id, match.technique_id)
    )
    candidates_before_limit = len(scored_candidates)

    try:
        limit = int(max_candidates)
    except (TypeError, ValueError):
        limit = 0
    limit = max(0, limit)

    class_coverage: list[dict] = []
    gaps: list[dict] = []
    for class_id in sorted(observed_classes):
        techniques = class_techniques.get(class_id, 0)
        raw_best = class_best_score.get(class_id)
        best_score = 0 if raw_best is None else raw_best
        satisfied = capability_satisfied.get(class_id, False)
        # ``covered`` means "a technique was proposed for this class", i.e. at
        # least one eligible card has its full capability set or scored
        # positively. It is not an execution or finding claim. ``gaps`` is
        # computed from capability coverage alone, so a class can be covered by
        # a capability-complete card even when its best score is non-positive.
        covered = satisfied or best_score > 0
        class_coverage.append(
            {
                "class_id": class_id,
                "techniques": techniques,
                "best_score": best_score,
                "covered": covered,
            }
        )
        if techniques == 0:
            gaps.append(
                {
                    "class_id": class_id,
                    "reason": "no_technique_for_class",
                    "missing_capabilities": [],
                }
            )
        elif not satisfied:
            gaps.append(
                {
                    "class_id": class_id,
                    "reason": "capability_gap",
                    "missing_capabilities": sorted(
                        missing_capabilities.get(class_id, set())
                    ),
                }
            )

    candidates = tuple(scored_candidates[:limit])
    summary = {
        "feature_name": observed.feature_name,
        "observed_classes": len(observed_classes),
        "observed_surfaces": list(observed.api_surfaces),
        "cards_considered": cards_considered,
        "candidates_before_limit": candidates_before_limit,
        "candidates": len(candidates),
        "truncated": candidates_before_limit > len(candidates),
        "omitted_by_limit": candidates_before_limit - len(candidates),
        "gaps": len(gaps),
        "note": _DISCOVERY_NOTE,
    }

    return DiscoveryResult(
        feature_name=observed.feature_name,
        candidates=candidates,
        class_coverage=tuple(class_coverage),
        gaps=tuple(gaps),
        summary=summary,
    )


__all__ = [
    "DiscoveryResult",
    "FUNCTION_CLASS_HYPOTHESES",
    "ObservedSurface",
    "SURFACE_IDS",
    "TechniqueMatch",
    "discover_techniques",
    "observe_feature",
]
