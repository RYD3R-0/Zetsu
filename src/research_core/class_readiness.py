"""Explicit vulnerability-class runtime readiness.

Taxonomy registration is not runtime support. This module records, per approved
subclass, which lifecycle stages exist (reasoning, claim generation, plan,
runtime, Evidence, verification, coverage, reporting, learning) and fails closed
for classes that have no approved execution path.
"""
from __future__ import annotations

from research_core.store import Store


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
        "claim_generation": "COMPLETE",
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
        "claim_generation": "COMPLETE",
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
        "claim_generation": "COMPLETE",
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
        "claim_generation": "COMPLETE",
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
        "claim_generation": "COMPLETE",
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
        "claim_generation": "COMPLETE",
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
    "MIS-01": {
        "reasoning": "PARTIAL",
        "claim_generation": "PARTIAL",
        "test_plan": "PARTIAL",
        "runtime": "OBSERVATION_ONLY",
        "evidence": "COMPLETE",
        "verification": "PARTIAL",
        "coverage": "PARTIAL",
        "reporting": "PARTIAL",
        "learning": "PARTIAL",
    },
}

for _class_id in (
    "INJ-01",
    "INJ-04",
    "SRF-01",
    "SRF-02",
    "SRF-03",
    "SRF-07",
    "BRW-07",
    "MIS-04",
    "INJ-06",
    "INJ-07",
    "INJ-08",
    "BRW-04",
    "BRW-01",
    "MIS-02",
    "SRF-06",
):
    _SUPPORTED[_class_id] = {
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


class ClassReadinessRegistry:
    def __init__(self, store: Store | None = None):
        self.store = store
        self._taxonomy = None
        if store is not None:
            from research_core.taxonomy import TaxonomyRegistry

            self._taxonomy = TaxonomyRegistry(store)

    def _taxonomy_ids(self) -> set[str]:
        if self._taxonomy is None:
            return set(_SUPPORTED)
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

    def status(self, subclass_id: str) -> dict[str, object]:
        identifier = subclass_id.strip().upper()
        taxonomy_ids = self._taxonomy_ids()
        if taxonomy_ids and identifier not in taxonomy_ids:
            raise UnknownVulnerabilityClass(
                f"{identifier} is not an approved taxonomy subclass"
            )
        stages = _SUPPORTED.get(identifier)
        if stages is None:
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
                "readiness": "UNSUPPORTED",
            }
        return {
            "subclass_id": identifier,
            "taxonomy_registered": True,
            **stages,
            "runtime_supported": True,
            "readiness": (
                "OBSERVATION_ONLY"
                if stages["runtime"] == "OBSERVATION_ONLY"
                else "MOCK_SUPPORTED"
            ),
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
        identifiers = self._taxonomy_ids() or set(_SUPPORTED)
        return [self.status(identifier) for identifier in sorted(identifiers)]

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
            "taxonomy_registered": len(statuses),
            "runtime_supported": len(supported),
            "unsupported_count": len(unsupported),
        }
