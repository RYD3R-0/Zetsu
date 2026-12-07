"""Convert ranked technique matches into persistent hypothesis candidates.

Technique discovery answers "which authored techniques are worth considering?"
This module turns a subset of those ranked matches into candidate dictionaries
that the existing hypothesis engine can persist. It deliberately proposes at
most one candidate per vulnerability class, ordered by each class's first
appearance in the discovery result. Within one class the representative is
chosen trust-first, then scope-capability, then discovery rank, then
``technique_id``: untrusted knowledge cannot suppress trusted knowledge. The
honesty boundary around execution is preserved:

* a technique whose discovery result reports any missing capability receives
  ``NEEDS_CONTEXT`` and no claim scope, regardless of trust or fixture
  availability. A synthetic fixture proves a mock runtime exists for the class;
  it does not supply a browser, out-of-band listener, mailbox, MFA factor,
  cache probe, or OAuth client the technique actually requires. Treating a
  fixture as a substitute would be a false capability claim;
* a class with an approved synthetic fixture receives a precise, read-only
  claim scope and may be persisted as ``READY_FOR_TESTING``;
* an observed endpoint on a supported surface/class pair receives a precise
  scope from an explicit builder table and may be persisted as
  ``READY_FOR_TESTING``, but only for a trusted technique and only after
  ``validate_claim_scope`` confirms the scope is precise;
* a supported class without a fixture, observed endpoint, or builder receives
  ``NEEDS_CONTEXT`` and no claim scope, so it cannot be planned or executed
  until a precise scope is built and validated separately;
* a technique that is not trusted (not ``APPROVED`` with verified integrity)
  receives ``NEEDS_CONTEXT``. A precise scope is deliberately not attached:
  unreviewed methodology must not drive execution;
* a class with no runtime support is not recorded at all.

``evidence_basis`` states which of those paths produced the candidate:
``"synthetic_fixture"`` (trusted technique with a fixture scope),
``"precise_scope_builder"`` (trusted technique with a validated surface-builder
scope), ``"technique_source_unreviewed"`` (a scope could exist but the
technique is not approved for execution), ``"class_known_no_scope"`` (no
fixture, endpoint, or supported scope builder exists), or
``"capability_gap"`` (the technique requires a capability the runtime does not
declare, so it cannot be executed even when trusted and fixture-backed).

The functions here are pure and deterministic. They perform no store access,
I/O, network calls, clock reads, or randomness, and they never assert that a
vulnerability exists. A candidate is a proposal to investigate, nothing more.
"""
from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass

import research_core.class_readiness as class_readiness_module
from research_core.claim_integrity import (
    authentication_claim_scope,
    business_logic_claim_scope,
    file_handling_claim_scope,
    graphql_claim_scope,
    rest_api_claim_scope,
    synthetic_class_claim_scope,
    validate_claim_scope,
)

_MODE = "PATTERN"
_FIXTURE_EVIDENCE = "synthetic_fixture"
_SCOPE_EVIDENCE = "precise_scope_builder"
_UNREVIEWED_EVIDENCE = "technique_source_unreviewed"
_CLASS_KNOWN_EVIDENCE = "class_known_no_scope"
_CAPABILITY_EVIDENCE = "capability_gap"
_SCOPE_SOURCE = "technique-discovery"
_FIXTURE_SOURCE = _SCOPE_SOURCE
_SCOPE_OWNER = "account-a"
_NOTE_SUFFIX = " Candidate is not a vulnerability claim."
_TRUSTED_STATUS = "APPROVED"


@dataclass(frozen=True)
class _ScopeBuilder:
    """One supported pair: the builder function name plus static options."""

    builder: str
    options: tuple[tuple[str, str], ...] = ()


# Explicit allow-list of surface/class pairs for which a real claim scope can be
# built from one observed endpoint. This is a literal mapping, not inference:
# every pair absent here stays NEEDS_CONTEXT, including REST AZ-03/AZ-04/AZ-05,
# misconfiguration, XSS, SSRF, and other classes with no exact builder.
# Endpoint-derived arguments (path, method, workflow/file names, resource id)
# are supplied by the caller; the options below are the pair's fixed semantics.
# ``FIXTURE`` is intentionally absent because the pre-existing synthetic fixture
# path owns it and takes precedence over this table.
SCOPE_BUILDERS: dict[tuple[str, str], _ScopeBuilder] = {
    ("REST", "AZ-01"): _ScopeBuilder(
        "rest_api_claim_scope", (("mechanism", "BOLA"),)
    ),
    ("REST", "AZ-02"): _ScopeBuilder(
        "rest_api_claim_scope", (("mechanism", "BFLA"),)
    ),
    ("GRAPHQL", "AZ-01"): _ScopeBuilder(
        "graphql_claim_scope", (("mechanism", "object"),)
    ),
    ("GRAPHQL", "AZ-02"): _ScopeBuilder(
        "graphql_claim_scope", (("mechanism", "function"),)
    ),
    # A property claim must be a Mutation; ``updateProfile`` is the synthetic
    # schema's only Mutation root field.
    ("GRAPHQL", "AZ-05"): _ScopeBuilder(
        "graphql_claim_scope",
        (
            ("mechanism", "property"),
            ("graphql_operation_type", "mutation"),
            ("root_field", "updateProfile"),
            ("operation_class", "STATE_CHANGING"),
        ),
    ),
    ("AUTH", "AUTH-01"): _ScopeBuilder(
        "authentication_claim_scope", (("mechanism", "login_enumeration"),)
    ),
    ("AUTH", "AUTH-03"): _ScopeBuilder(
        "authentication_claim_scope", (("mechanism", "reset_token_reuse"),)
    ),
    ("AUTH", "AUTH-04"): _ScopeBuilder(
        "authentication_claim_scope", (("mechanism", "mfa_bypass"),)
    ),
    ("AUTH", "AUTH-05"): _ScopeBuilder(
        "authentication_claim_scope", (("mechanism", "session_invalidation"),)
    ),
    ("WORKFLOW", "BL-01"): _ScopeBuilder("business_logic_claim_scope"),
    ("FILE", "SRF-04"): _ScopeBuilder(
        "file_handling_claim_scope", (("processing_stage", "upload"),)
    ),
    ("FILE", "SRF-05"): _ScopeBuilder(
        "file_handling_claim_scope", (("processing_stage", "retrieval"),)
    ),
}

# Observed endpoint ``function_class`` -> scope-builder surface kind. The tokens
# mirror ``technique_discovery._API_SURFACE_BY_FUNCTION_CLASS`` for the six
# documented surface kinds. Function classes outside this mapping are
# deliberately unsupported here rather than guessed into a nearby surface.
_SURFACE_KIND_BY_FUNCTION_CLASS: dict[str, str] = {
    "REST_API": "REST",
    "GRAPHQL": "GRAPHQL",
    "AUTHENTICATION": "AUTH",
    "BUSINESS_LOGIC": "WORKFLOW",
    "FILE_HANDLING": "FILE",
    "CLASS_FIXTURE": "FIXTURE",
}

# ``ObservedSurface.api_surfaces`` uses the discovery tokens below. Only
# ``CLASS_FIXTURE`` differs from its function-class name.
_SURFACE_KIND_BY_TOKEN: dict[str, str] = {
    "REST": "REST",
    "GRAPHQL": "GRAPHQL",
    "CLASS_FIXTURE": "FIXTURE",
    "WORKFLOW": "WORKFLOW",
    "FILE": "FILE",
    "AUTH": "AUTH",
}


def _surface_kind(observed: object, function_class: str) -> str | None:
    """Map the chosen endpoint to one documented scope-builder surface kind.

    The endpoint fact's own ``function_class`` wins because path and class then
    come from the same fact. Only when the fact carries no recognised class is
    the observed ``api_surfaces`` token used, and only when it is unambiguous:
    with several observed surfaces the endpoint cannot be attributed without
    guessing, so no scope is built.
    """
    direct = _SURFACE_KIND_BY_FUNCTION_CLASS.get(function_class)
    if direct:
        return direct
    raw_surfaces = _field(observed, "api_surfaces")
    if isinstance(raw_surfaces, str):
        raw_surfaces = (raw_surfaces,)
    mapped: set[str] = set()
    if isinstance(raw_surfaces, (list, tuple)):
        for token in raw_surfaces:
            kind = _SURFACE_KIND_BY_TOKEN.get(_text(token).upper())
            if kind:
                mapped.add(kind)
    return next(iter(mapped)) if len(mapped) == 1 else None


def _text(value: object) -> str:
    """A stripped string, or ``""`` for any other type."""
    return value.strip() if isinstance(value, str) else ""


def _field(candidate: object, name: str) -> object:
    """Read a candidate field from a mapping or an attribute, safely."""
    if isinstance(candidate, Mapping):
        return candidate.get(name)
    return getattr(candidate, name, None)


def _missing_capabilities(candidate: object) -> tuple[str, ...]:
    """Normalise the capabilities discovery reported as absent, safely.

    Reads ``missing_capabilities`` through ``_field`` so mapping-shaped and
    attribute-shaped matches behave identically. The shape rules are:

    * ``None`` and any non-iterable value report nothing, because there is no
      capability name to gate on;
    * a bare string is one capability. Discovery always emits a tuple, so a
      scalar is a caller shape mistake, and over-blocking is the safe reading;
    * non-string and blank entries are dropped rather than coerced;
    * the surviving names are deduplicated and sorted for determinism.
    """
    raw = _field(candidate, "missing_capabilities")
    if isinstance(raw, str):
        raw = (raw,)
    if raw is None:
        return ()
    try:
        items = list(raw)
    except TypeError:
        # A non-iterable carries no capability name; discovery always emits a
        # sequence, so this is a shape mistake rather than a hidden capability.
        return ()
    return tuple(
        sorted(
            {
                item.strip()
                for item in items
                if isinstance(item, str) and item.strip()
            }
        )
    )


def _first_id(value: object) -> str:
    """First non-empty string id from a scalar or ordered collection."""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (list, tuple)):
        for item in value:
            cleaned = _text(item)
            if cleaned:
                return cleaned
    return ""


def _trusted(candidate: object) -> bool:
    """True only for an APPROVED technique with verified integrity.

    Both fields are read defensively so this module works with matches that do
    not yet carry them. Any absence, non-boolean truthy value, or other status
    fails closed: unreviewed methodology must never produce an executable
    candidate.
    """
    status = _text(_field(candidate, "status"))
    return status == _TRUSTED_STATUS and _field(candidate, "integrity_ok") is True


@dataclass(frozen=True)
class _RankedMatch:
    """One eligible discovery match together with its discovery rank."""

    rank: int
    candidate: object
    class_id: str


@dataclass(frozen=True)
class _SurfaceScope:
    """The single observed endpoint and builder selected for a class."""

    builder: _ScopeBuilder
    path_template: str
    method: str


def _usable_endpoint(endpoint_facts: object) -> tuple[str, str, str] | None:
    """First fact with a real path and at least one method.

    Returns ``(path_template, first_method_upper, function_class_upper)``.
    Malformed facts are skipped and no path is ever synthesized.
    """
    facts = endpoint_facts if isinstance(endpoint_facts, (list, tuple)) else ()
    for fact in facts:
        if not isinstance(fact, Mapping):
            continue
        path_template = _text(fact.get("path_template"))
        raw_methods = fact.get("methods")
        if not path_template or not isinstance(raw_methods, (list, tuple)):
            continue
        methods = [_text(method) for method in raw_methods]
        methods = [method for method in methods if method]
        if not methods:
            continue
        function_class = _text(fact.get("function_class")).upper()
        return path_template, methods[0].upper(), function_class
    return None


def _surface_scope_context(
    *, observed, endpoint_facts, class_id: str
) -> _SurfaceScope | None:
    """The supported builder for this class and one usable observed endpoint."""
    endpoint = _usable_endpoint(endpoint_facts)
    if endpoint is None:
        return None
    path_template, method, function_class = endpoint
    surface_kind = _surface_kind(observed, function_class)
    if surface_kind is None:
        return None
    builder = SCOPE_BUILDERS.get((surface_kind, class_id))
    if builder is None:
        return None
    return _SurfaceScope(
        builder=builder,
        path_template=path_template,
        method=method,
    )


def _scope_plan(
    *, observed, class_id: str, endpoint_facts
) -> tuple[str | None, _SurfaceScope | None]:
    """The one scope plan for a class: fixture key and/or surface context.

    Used by both representative selection and the builder branch so the two
    cannot disagree about what counts as scope-capable.
    """
    fixture_class_key = class_readiness_module.FIXTURE_SUBCLASSES.get(class_id)
    if fixture_class_key:
        return fixture_class_key, None
    return None, _surface_scope_context(
        observed=observed, endpoint_facts=endpoint_facts, class_id=class_id
    )


def _scope_capable(*, class_id: str, observed, endpoint_facts) -> bool:
    """Whether a real scope can be attempted for this class."""
    fixture_class_key, surface_scope = _scope_plan(
        observed=observed, class_id=class_id, endpoint_facts=endpoint_facts
    )
    return fixture_class_key is not None or surface_scope is not None


def _scope_builder_callable(name: str):
    """Resolve a builder by name, reading module globals at call time.

    Resolution happens per call (not at import) so a substituted builder is
    honoured and the table can never bind a stale function object.
    """
    return {
        "rest_api_claim_scope": rest_api_claim_scope,
        "graphql_claim_scope": graphql_claim_scope,
        "authentication_claim_scope": authentication_claim_scope,
        "business_logic_claim_scope": business_logic_claim_scope,
        "file_handling_claim_scope": file_handling_claim_scope,
    }.get(name)


def _build_surface_scope(
    *, feature_name: str, class_id: str, context: _SurfaceScope
) -> dict | None:
    """Build and validate a precise scope, or return ``None``.

    Only real builder arguments are passed; defaults cover owner/principal
    contexts. A templated path binds the owner context as its single resource
    identifier, matching how the execution layer addresses the owner's object.
    A builder error means this pair cannot be scoped from the available facts.
    """
    builder_name = context.builder.builder
    builder = _scope_builder_callable(builder_name)
    if builder is None:  # pragma: no cover - the literal table names real builders
        return None
    options = dict(context.builder.options)
    resource_id = _SCOPE_OWNER if "{" in context.path_template else None
    kwargs: dict[str, object] = {
        "feature_name": feature_name,
        "path_template": context.path_template,
        "method": context.method,
        "subclass_ids": [class_id],
        "source": _SCOPE_SOURCE,
        **options,
    }
    if builder_name == "graphql_claim_scope":
        # The GraphQL builder owns its fixed endpoint and does not accept a
        # path/method. Refuse to attach it to a different observed endpoint:
        # the scope would otherwise claim /graphql POST that was never observed.
        if context.path_template != "/graphql" or context.method != "POST":
            return None
        # Only the schema-derived options apply.
        kwargs.pop("path_template")
        kwargs.pop("method")
    else:
        if builder_name != "authentication_claim_scope" and resource_id is not None:
            # The authentication builder has no resource-id parameter; it models
            # account identity, not a path-captured resource.
            kwargs["resource_id"] = resource_id
        if builder_name == "business_logic_claim_scope":
            kwargs["workflow_name"] = feature_name
            kwargs["transition_name"] = (
                f"{context.method} {context.path_template} transition"
            )
        elif builder_name == "file_handling_claim_scope":
            kwargs["file_resource"] = context.path_template
    try:
        scope = builder(**kwargs)
        # Correctness guard: a builder that yields an imprecise scope must never
        # produce an executable candidate, regardless of trust.
        if validate_claim_scope(scope).get("precise") is not True:
            return None
    except (TypeError, ValueError):
        return None
    return scope


def _representative_key(
    match: _RankedMatch, *, observed, endpoint_facts
) -> tuple[int, int, int, str]:
    """Deterministic per-class selection key: trust, scope capability, rank, id.

    Trust first prevents an untrusted high-ranked card from suppressing a
    trusted, scope-capable card for the same class.
    """
    return (
        0 if _trusted(match.candidate) else 1,
        0
        if _scope_capable(
            class_id=match.class_id,
            observed=observed,
            endpoint_facts=endpoint_facts,
        )
        else 1,
        match.rank,
        _text(_field(match.candidate, "technique_id")),
    )


@dataclass(frozen=True)
class TechniqueCandidate:
    """A deterministic, advisory hypothesis candidate derived from a technique."""

    title: str
    claim: str
    mode: str
    confidence: str
    rationale: str
    subclass_ids: tuple[str, ...]
    technique_ids: tuple[str, ...]
    playbook_ids: tuple[str, ...]
    source_review: str
    class_id: str
    lifecycle: str
    claim_scope: dict | None
    evidence_basis: str

    def as_candidate(self) -> dict:
        """Return the persistence-shaped candidate payload.

        The result contains exactly the documented hypothesis fields. A
        ``NEEDS_CONTEXT`` candidate carries ``claim_scope=None`` and therefore
        cannot be executed by the existing hypothesis engine.
        """
        return {
            "title": self.title,
            "claim": self.claim,
            "mode": self.mode,
            "confidence": self.confidence,
            "rationale": self.rationale,
            "claim_scope": copy.deepcopy(self.claim_scope),
            "lifecycle": self.lifecycle,
            "subclass_ids": list(self.subclass_ids),
            "technique_ids": list(self.technique_ids),
            "playbook_ids": list(self.playbook_ids),
            "source_review": self.source_review,
            "evidence_basis": self.evidence_basis,
        }


def technique_candidates(
    *,
    feature_name: str,
    observed,
    discovery,
    class_readiness,
    existing_class_ids: tuple[str, ...] = (),
    max_candidates: int = 8,
    endpoint_facts: list[dict] | None = None,
) -> list[TechniqueCandidate]:
    """Build at most one candidate per supported, not-yet-existing class.

    ``discovery.candidates`` is consumed in its existing rank order; this
    function never re-scores. Eligible matches are grouped by class, and the
    representative for each class is chosen by the explicit sort key
    ``(not trusted, not scope-capable, discovery rank, technique_id)``: trust
    wins first so an untrusted high-scoring card cannot suppress a trusted,
    scope-capable card for the same class. Classes are emitted in first
    appearance (rank) order and truncated to ``max_candidates``. Trusted and
    scope-capable are independent: a trusted but unscopable representative still
    wins its class slot and honestly reports ``NEEDS_CONTEXT``.

    A match is skipped when its class id is empty, already present in
    ``existing_class_ids``, or reported as not runtime supported. A
    ``ValueError`` from readiness lookup is treated as unsupported.

    ``endpoint_facts`` is optional. When omitted, no surface scope is built and
    only the pre-existing fixture path can yield ``READY_FOR_TESTING``. When
    provided, the first fact with a non-empty ``path_template`` and a non-empty
    ``methods`` list supplies the one endpoint used for the scope; paths are
    never synthesized. Selection precedence for a class is: (1) a reported
    capability gap, which forces ``NEEDS_CONTEXT`` no matter how trusted or
    fixture-backed the technique is, (2) the synthetic fixture path, which
    addresses a fixture endpoint rather than the observed one, (3) the explicit
    ``SCOPE_BUILDERS`` surface pair, (4) ``NEEDS_CONTEXT``.

    ``observed`` is read only to attribute the chosen endpoint's surface when
    the endpoint fact itself carries no recognised ``function_class``; a
    multi-surface observation is never collapsed by guessing. The observed
    endpoint's path and method always come from ``endpoint_facts``.
    """
    try:
        limit = int(max_candidates)
    except (TypeError, ValueError):
        limit = 0
    if limit <= 0:
        return []

    existing: set[str] = set()
    for existing_class in existing_class_ids or ():
        cleaned = _text(existing_class)
        if cleaned:
            existing.add(cleaned)

    eligible: dict[str, list[_RankedMatch]] = {}
    for rank, candidate in enumerate(_field(discovery, "candidates") or ()):
        class_id = _text(_field(candidate, "class_id"))
        if not class_id or class_id in existing:
            continue
        eligible.setdefault(class_id, []).append(
            _RankedMatch(rank=rank, candidate=candidate, class_id=class_id)
        )

    supported_groups: dict[str, list[_RankedMatch]] = {}
    for class_id, group in eligible.items():
        try:
            status = class_readiness.status(class_id)
        except ValueError:
            continue
        if (
            isinstance(status, Mapping)
            and status.get("runtime_supported") is True
        ):
            supported_groups[class_id] = group

    selected: list[_RankedMatch] = []
    for class_id, group in supported_groups.items():
        selected.append(
            min(
                group,
                key=lambda match: _representative_key(
                    match, observed=observed, endpoint_facts=endpoint_facts
                ),
            )
        )

    candidates: list[TechniqueCandidate] = []

    for match in selected:
        class_id = match.class_id
        candidate = match.candidate

        technique_id = _text(_field(candidate, "technique_id"))
        playbook_id = _first_id(_field(candidate, "playbook_id"))
        source_review = _text(_field(candidate, "source_review"))

        # Trust is a governance gate, not a quality hint: only an APPROVED
        # playbook with verified integrity may yield an executable candidate.
        # Older matches lack these fields, so absence fails closed to untrusted.
        trusted = _trusted(candidate)

        # Capability is a separate honesty gate that outranks both trust and
        # fixture availability. Discovery already computed which capabilities
        # this runtime lacks; ignoring them would claim an execution the runtime
        # cannot perform. A fixture proves a class runtime exists, not that a
        # browser, listener, mailbox, MFA factor, cache probe, or OAuth client
        # does. Measured before the scope plan so no later branch can bypass it.
        missing = _missing_capabilities(candidate)

        fixture_class_key, surface_scope = _scope_plan(
            observed=observed, class_id=class_id, endpoint_facts=endpoint_facts
        )

        # Precedence: capability gap first (nothing can be executed without the
        # required capability), then the fixture path (it addresses a synthetic
        # endpoint, not the observed one), then the observed-surface builder,
        # then NEEDS_CONTEXT.
        if missing:
            claim_scope = None
            lifecycle = "NEEDS_CONTEXT"
            evidence_basis = _CAPABILITY_EVIDENCE
            confidence = "LOW"
            claim = (
                f"{class_id} is applicable to {feature_name} per the "
                f"{playbook_id} technique, but the runtime lacks required "
                f"capabilities: {', '.join(missing)}."
            )
            title = f"Technique awaiting capability: {class_id} in {feature_name}"
        elif fixture_class_key and trusted:
            claim_scope = synthetic_class_claim_scope(
                feature_name=feature_name,
                class_key=fixture_class_key,
                source=_FIXTURE_SOURCE,
            )
            lifecycle = "READY_FOR_TESTING"
            evidence_basis = _FIXTURE_EVIDENCE
            confidence = "MEDIUM"
            claim = (
                f"The {feature_name} feature must enforce the {class_id} "
                f"control exercised by the {playbook_id} technique."
            )
            title = f"{class_id} technique from {playbook_id}: {feature_name}"
        elif fixture_class_key:
            claim_scope = None
            lifecycle = "NEEDS_CONTEXT"
            evidence_basis = _UNREVIEWED_EVIDENCE
            confidence = "LOW"
            claim = (
                f"{class_id} is applicable to {feature_name} per the "
                f"{playbook_id} technique, but that technique is not approved "
                "for execution yet."
            )
            title = (
                f"Unreviewed technique awaiting approval: {class_id} in "
                f"{feature_name}"
            )
        elif surface_scope is not None and trusted:
            built_scope = _build_surface_scope(
                feature_name=feature_name,
                class_id=class_id,
                context=surface_scope,
            )
            if built_scope is not None:
                claim_scope = built_scope
                lifecycle = "READY_FOR_TESTING"
                evidence_basis = _SCOPE_EVIDENCE
                confidence = "MEDIUM"
                endpoint_label = (
                    f"{surface_scope.method} {surface_scope.path_template}"
                )
                claim = (
                    f"The {feature_name} feature must enforce the {class_id} "
                    f"control at {endpoint_label} exercised by the "
                    f"{playbook_id} technique."
                )
                title = (
                    f"{class_id} technique from {playbook_id}: "
                    f"{endpoint_label}"
                )
            else:
                claim_scope = None
                lifecycle = "NEEDS_CONTEXT"
                evidence_basis = _CLASS_KNOWN_EVIDENCE
                confidence = "LOW"
                claim = (
                    f"{class_id} is applicable to {feature_name} per the "
                    f"{playbook_id} technique, but no precise execution scope "
                    "could be built for the observed endpoint."
                )
                title = (
                    f"Applicable technique awaiting scope: {class_id} in "
                    f"{feature_name}"
                )
        elif surface_scope is not None:
            claim_scope = None
            lifecycle = "NEEDS_CONTEXT"
            evidence_basis = _UNREVIEWED_EVIDENCE
            confidence = "LOW"
            claim = (
                f"{class_id} is applicable to {feature_name} per the "
                f"{playbook_id} technique, but that technique is not approved "
                "for execution yet."
            )
            title = (
                f"Unreviewed technique awaiting approval: {class_id} in "
                f"{feature_name}"
            )
        else:
            claim_scope = None
            lifecycle = "NEEDS_CONTEXT"
            evidence_basis = _CLASS_KNOWN_EVIDENCE
            confidence = "LOW"
            claim = (
                f"{class_id} is applicable to {feature_name} per the "
                f"{playbook_id} technique, but no precise execution scope has "
                "been built yet."
            )
            title = (
                f"Applicable technique awaiting scope: {class_id} in {feature_name}"
            )

        rationale = (
            f"Derived from learned technique {technique_id} ({playbook_id}) with "
            f"source review {source_review}; applicability came from observed "
            "feature facts." + _NOTE_SUFFIX
        )

        candidates.append(
            TechniqueCandidate(
                title=title,
                claim=claim,
                mode=_MODE,
                confidence=confidence,
                rationale=rationale,
                subclass_ids=(class_id,),
                technique_ids=(technique_id,),
                playbook_ids=(playbook_id,),
                source_review=source_review,
                class_id=class_id,
                lifecycle=lifecycle,
                claim_scope=claim_scope,
                evidence_basis=evidence_basis,
            )
        )
        if len(candidates) >= limit:
            break

    return candidates


__all__ = [
    "SCOPE_BUILDERS",
    "TechniqueCandidate",
    "technique_candidates",
]
