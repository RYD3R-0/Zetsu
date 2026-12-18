"""Explicit vulnerability-class runtime readiness.

Taxonomy registration is not runtime support. This module records, per approved
subclass, which lifecycle stages exist (reasoning, claim generation, plan,
runtime, Evidence, verification, coverage, reporting, learning) and fails closed
for classes that have no approved execution path.
"""
from __future__ import annotations

from research_core.store import Store
from research_core.class_verifiers import VERIFIERS


class UnsupportedVulnerabilityClass(ValueError):
    pass


class UnknownVulnerabilityClass(ValueError):
    pass


# Subclasses with a deterministic, approved mock execution path.
_SUPPORTED = {
    "AUTH-01": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AUTH-03": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AUTH-04": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AUTH-05": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AZ-01": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AZ-02": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AZ-04": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AZ-05": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "AZ-06": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "BL-01": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "BL-02": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "PARTIAL",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "BL-03": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "BL-05": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "BL-06": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "SRF-04": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "SRF-05": {
        "reasoning": "PARTIAL",
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "MOCK",
        "evidence": "COMPLETE",
        "verification": "COMPLETE",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "MIS-03": {
        "reasoning": "PARTIAL",
        # Claim generation is automatic now: the governed live sweep generates a
        # `generated-live-storage-exposure` claim scope for every storage-shaped
        # endpoint, exactly like MIS-02/MIS-05.
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "OBSERVATION_ONLY",
        "evidence": "COMPLETE",
        "verification": "PARTIAL",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
    "MIS-01": {
        "reasoning": "PARTIAL",
        # Claim generation is automatic now: the governed live sweep generates a
        # `generated-live-sensitive-disclosure` claim scope for every
        # configuration-shaped endpoint, exactly like MIS-02/MIS-05.
        "claim_generation": "COMPLETE",
        "test_plan": "COMPLETE",
        "runtime": "OBSERVATION_ONLY",
        "evidence": "COMPLETE",
        "verification": "PARTIAL",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
}

# Subclasses that have no dedicated class fixture but are still exercised through
# another deterministic mock runtime (REST/browser/file/graphql surfaces).
_SUPPORTED_VIA_SHARED_RUNTIME = {
    "AUTH-01",
    "AUTH-03",
    "AUTH-04",
    "AUTH-05",
    "AZ-01",
    "AZ-02",
    "AZ-04",
    "AZ-05",
    "AZ-06",
    "BL-01",
    "BL-03",
    "BL-05",
    "BL-06",
    "SRF-04",
    "SRF-05",
}

_MOCK_STAGES = {
    "reasoning": "PARTIAL",
    "claim_generation": "COMPLETE",
    "test_plan": "COMPLETE",
    "runtime": "MOCK",
    "evidence": "COMPLETE",
    "verification": "COMPLETE",
    "coverage": "PARTIAL",
    "reporting": "PARTIAL",
    "learning": "PARTIAL",
}

for _class_id in _SUPPORTED_VIA_SHARED_RUNTIME:
    _SUPPORTED[_class_id] = dict(_MOCK_STAGES)

# claim_generation is PARTIAL for these subclasses: no automatic generator
# produces a precise, executable scope. A hand-authored scope can pass
# require_scope, but generic inference collapses it to AZ-01/BL-01, and AZ-05's
# only generated claim is STATE_CHANGING, which automatic execution refuses.
# Re-applied after the shared-runtime loop above, which otherwise overwrites the
# literal entries with _MOCK_STAGES.
_PARTIAL_CLAIM_GENERATION = frozenset(
    {"AZ-05", "AZ-06", "BL-03", "BL-05", "BL-06"}
)

for _class_id in _PARTIAL_CLAIM_GENERATION:
    _SUPPORTED[_class_id]["claim_generation"] = "PARTIAL"

# Every class fixture is a declared runtime path by construction. Deriving the
# readiness entry from the fixture table makes the two lists impossible to drift:
# adding a fixture without a readiness entry (or the reverse) can no longer happen
# silently, and ``tests/test_phase8_class_coverage.py`` asserts the invariant.
def _fixture_supported_subclasses() -> dict[str, str]:
    from research_core.class_mock import CLASS_FIXTURES

    return {
        fixture.subclass_id: class_key
        for class_key, fixture in CLASS_FIXTURES.items()
    }


FIXTURE_SUBCLASSES = _fixture_supported_subclasses()

for _subclass_id in FIXTURE_SUBCLASSES:
    # A declared observation-only runtime outranks the generic mock stages: the
    # class is exercised but not as an executable security-control decision.
    if _subclass_id in _SUPPORTED and _SUPPORTED[_subclass_id]["runtime"] != "MOCK":
        continue
    _SUPPORTED[_subclass_id] = dict(_MOCK_STAGES)

# Subclasses whose semantics cannot be exercised without transport-level,
# browser-execution, or live-cloud capability. They are declared explicitly with a
# reason instead of silently reporting an unexplained "MISSING" runtime, so the
# gap is documented in the registry rather than hidden.
NOT_MOCK_REPRESENTABLE: dict[str, str] = {
    # INJ-03 is no longer here: a browser engine exists and `dom_xss_verification`
    # decides the class from a rendered page. Removing the declaration is the
    # honest change -- leaving it would say the capability is impossible while it is
    # implemented and tested.
    "INJ-10": (
        "Client-side data-flow/browser-API violations need a live DOM and browser "
        "API surface, not a server-side fixture."
    ),
    # BRW-03 is no longer here: the clickjacking question a server can answer --
    # whether a state-changing page is served frameable -- is now decided by
    # `verify_clickjacking_framing` from a recorded exchange. A live browser
    # framing demonstration would be stronger evidence, but the header/control
    # verdict is a real check, not an impossibility declaration.
    "BRW-05": (
        "HTTP request smuggling needs a real front-end/back-end HTTP parser pair; "
        "a local fixture cannot create the parsing disagreement."
    ),
}


# Injection subclasses whose verdict is now derived from a recorded exchange by
# `injection_verification` rather than from a canned fixture body. INJ-01 (reflected)
# and INJ-02 (stored) share the same analysis -- stored XSS is a reflection observed
# on a later retrieval -- so both move to a real verifier. Where they previously read
# `runtime: MOCK`, that overstated nothing but understated what now exists: a check
# whose answer is not knowable in advance.
_VERIFIER_BACKED_RUNTIME = "VERIFIER_BACKED"

# INJ-04 (SQL injection) joins them: its verdict is derived from a boolean
# differential across three recorded exchanges rather than from a fixture.
# INJ-03 (DOM XSS) joins them once a browser engine exists: its verdict is derived
# from a rendered page by `dom_xss_verification`, which no server-side check can
# substitute for.
# The classes with a real verifier. Each decides its class question from recorded
# evidence: reflection and escaping for XSS, a boolean differential for SQL and NoSQL,
# a rendered page for DOM XSS, an evaluated expression for SSTI, a file signature for
# traversal, a Location origin for redirects, an echoed Origin plus credentials for
# CORS, header presence for a document response, and a callback or internal-service
# content for SSRF and XXE.
# Derived from the verifier registry, not written out by hand.
#
# The hand-written list this replaces had already drifted: it named sixteen classes while
# the registry held thirty-six, so twenty classes with a real verifier were still reported
# as mock-backed. A list that must be updated whenever a verifier is added will eventually
# not be, and the readiness report is the one place that must not be stale -- it is what a
# researcher reads to decide whether a class is trustworthy.
#
# Two of the four original injection classes (reflected and stored XSS) and the DOM and
# SQL classes live in their own modules rather than the generic registry, so they are
# added explicitly. Every one of them is checked by `test_verifier_integration`.
_VERIFIER_SUBCLASSES = set(VERIFIERS) | {
    "INJ-01",  # reflected XSS -- injection_verification
    "INJ-02",  # stored XSS -- injection_verification
    "INJ-03",  # DOM XSS -- dom_xss_verification
    "INJ-04",  # SQL injection -- sql_verification
}

for _subclass_id in _VERIFIER_SUBCLASSES:
    if _subclass_id in NOT_MOCK_REPRESENTABLE:
        raise RuntimeError(
            f"{_subclass_id} is both verifier-backed and declared unrepresentable"
        )
    # A verifier-backed class still needs every other stage. Starting from the
    # mock stage table and overriding only `runtime`/`verification` is what keeps
    # `claim_generation` and the rest present; replacing the whole entry lost them
    # for a subclass that had no prior declaration.
    _SUPPORTED[_subclass_id] = {
        **_MOCK_STAGES,
        **_SUPPORTED.get(_subclass_id, {}),
        "runtime": _VERIFIER_BACKED_RUNTIME,
        "verification": "COMPLETE",
    }


class ClassReadinessRegistry:
    def __init__(self, store: Store | None = None):
        self.store = store
        self._taxonomy = None
        if store is not None:
            from research_core.taxonomy import TaxonomyRegistry

            self._taxonomy = TaxonomyRegistry(store)

    def _taxonomy_ids(self) -> set[str]:
        if self._taxonomy is None:
            # Without a store the registry still knows the full static taxonomy.
            # Returning ``set(_SUPPORTED)`` conflated "supported" with
            # "registered", so any deliberately unsupported class (INJ-03,
            # INJ-10, BRW-03, BRW-05, MIS-01) was reported as an unknown
            # taxonomy entry instead of an unsupported one.
            from research_core.taxonomy import CLASSES

            return {str(entry[0]) for entry in CLASSES}
        return {
            str(item["entry_id"])
            for item in self._taxonomy.list_entries(
                dimension="VULNERABILITY_CLASS"
            )
        }

    @staticmethod
    def _infer_subclass(scope: dict) -> str | None:
        dimensions = scope.get("dimensions")
        if not isinstance(dimensions, dict):
            return None
        vulnerability_class = str(scope.get("vulnerability_class", "")).upper()
        if vulnerability_class == "FILE_HANDLING":
            return (
                "SRF-04"
                if str(dimensions.get("processing_stage", "")).lower() == "upload"
                else "SRF-05"
            )
        if vulnerability_class == "BUSINESS_LOGIC":
            return "BL-01"
        if vulnerability_class == "AUTHENTICATION":
            mechanism = str(
                dimensions.get("mechanism")
                or dimensions.get("auth_mechanism")
                or ""
            ).lower()
            if "reset" in mechanism or "recovery" in mechanism:
                return "AUTH-03"
            if "mfa" in mechanism or "otp" in mechanism:
                return "AUTH-04"
            if "session" in mechanism:
                return "AUTH-05"
            return "AUTH-01"
        if vulnerability_class in {"BROKEN_ACCESS_CONTROL", "ACCESS_CONTROL"}:
            return "AZ-01"
        return None

    def status(
        self, subclass_id: str, *, taxonomy_ids: set[str] | None = None
    ) -> dict[str, object]:
        identifier = subclass_id.strip().upper()
        if taxonomy_ids is None:
            taxonomy_ids = self._taxonomy_ids()
        if taxonomy_ids and identifier not in taxonomy_ids:
            raise UnknownVulnerabilityClass(
                f"{identifier} is not an approved taxonomy subclass"
            )
        stages = _SUPPORTED.get(identifier)
        if stages is None:
            reason = NOT_MOCK_REPRESENTABLE.get(identifier)
            return {
                "subclass_id": identifier,
                "taxonomy_registered": True,
                "reasoning": "MISSING",
                "claim_generation": "MISSING",
                "test_plan": "MISSING",
                "runtime": "MISSING",
                "evidence": "MISSING",
                "verification": "MISSING",
                "coverage": "MISSING",
                "reporting": "MISSING",
                "learning": "MISSING",
                "runtime_supported": False,
                "readiness": (
                    "NOT_MOCK_REPRESENTABLE" if reason else "UNSUPPORTED"
                ),
                "reason": reason or (
                    "No deterministic mock execution path is declared for this "
                    "subclass."
                ),
            }
        observation_only = stages["runtime"] == "OBSERVATION_ONLY"
        return {
            "subclass_id": identifier,
            "taxonomy_registered": True,
            **stages,
            "runtime_supported": True,
            "reason": (
                "Local observation layer only: a synthetic input is evaluated "
                "deterministically and stored as Evidence, while live collection "
                "remains blocked. "
                if observation_only
                else (
                    "Deterministic class fixture: "
                    f"{FIXTURE_SUBCLASSES[identifier]}"
                    if identifier in FIXTURE_SUBCLASSES
                    else "Deterministic shared mock runtime."
                )
            ),
            "readiness": "OBSERVATION_ONLY" if observation_only else "MOCK_SUPPORTED",
        }

    def require_scope(self, scope: dict | None) -> list[dict[str, object]]:
        if not isinstance(scope, dict):
            raise UnsupportedVulnerabilityClass("Claim scope is not structured")
        dimensions = scope.get("dimensions")
        if not isinstance(dimensions, dict):
            raise UnsupportedVulnerabilityClass("Claim scope has no dimensions")
        subclass_ids = dimensions.get("subclass_ids")
        if not isinstance(subclass_ids, list) or not subclass_ids:
            inferred = self._infer_subclass(scope)
            if inferred is None:
                raise UnsupportedVulnerabilityClass(
                    "Claim scope does not bind an approved taxonomy subclass"
                )
            subclass_ids = [inferred]
        statuses = []
        unsupported = []
        for subclass_id in subclass_ids:
            status = self.status(str(subclass_id))
            if not status["runtime_supported"]:
                unsupported.append(str(subclass_id))
            statuses.append(status)
        if unsupported:
            raise UnsupportedVulnerabilityClass(
                "No approved execution runtime exists for subclass(es): "
                + ", ".join(sorted(unsupported))
            )
        return statuses

    def all_statuses(self) -> list[dict[str, object]]:
        taxonomy_ids = self._taxonomy_ids()
        identifiers = taxonomy_ids or set(_SUPPORTED)
        return [
            self.status(identifier, taxonomy_ids=taxonomy_ids)
            for identifier in sorted(identifiers)
        ]

    def summary(self) -> dict[str, object]:
        statuses = self.all_statuses()
        supported = [
            item["subclass_id"] for item in statuses if item["runtime_supported"]
        ]
        unsupported = [
            item["subclass_id"]
            for item in statuses
            if not item["runtime_supported"]
        ]
        return {
            "supported": supported,
            "observation_only": [
                item["subclass_id"]
                for item in statuses
                if item["readiness"] == "OBSERVATION_ONLY"
            ],
            "unsupported": unsupported,
            "not_mock_representable": [
                item["subclass_id"]
                for item in statuses
                if item["readiness"] == "NOT_MOCK_REPRESENTABLE"
            ],
            "taxonomy_registered": len(statuses),
            "runtime_supported": len(supported),
            "unsupported_count": len(unsupported),
        }
