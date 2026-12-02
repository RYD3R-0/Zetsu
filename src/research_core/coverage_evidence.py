"""Evidence-driven, traceable capability coverage updates.

Coverage is global capability metadata. A conclusion may only affect it when the
conclusion was independently verified, the verification still matches the
current hypothesis attempt set and claim scope, and every referenced Evidence
artifact passes integrity verification. Playbooks, proposals, and test plans
never update coverage directly.
"""
from __future__ import annotations

import json

from research_core.coverage import CoverageRegistry
from research_core.store import Store


_CONCLUSION_OUTCOMES = {
    "CONFIRMED": "VERIFIED_POSITIVE",
    "DISPROVEN": "VERIFIED_NEGATIVE",
}
_CAPABILITIES = {
    "CONFIRMED": "positive_verification_supported",
    "DISPROVEN": "negative_verification_supported",
}


class CoverageEvidenceService:
    def __init__(self, store: Store, evidence_store: object, coverage: CoverageRegistry):
        self.store = store
        self.evidence_store = evidence_store
        self.coverage = coverage

    @staticmethod
    def _target_status(current: str, *, integration_tested: bool) -> str | None:
        if current == "IMPLEMENTED_UNTESTED":
            return "MOCK_TESTED"
        if current == "MOCK_TESTED" and integration_tested:
            return "INTEGRATION_TESTED"
        if current in {"MOCK_TESTED", "INTEGRATION_TESTED"}:
            return current
        return None

    def record_conclusion(
        self,
        hypothesis_id: str,
        *,
        actor: str = "local-orchestrator",
        integration_tested: bool = False,
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        conclusion = str(hypothesis["conclusion"])
        if conclusion not in _CONCLUSION_OUTCOMES:
            return {
                "recorded": False,
                "reason": "hypothesis_not_concluded",
                "hypothesis_id": hypothesis_id,
            }
        if str(hypothesis["lifecycle"]) != "CONCLUDED":
            return {
                "recorded": False,
                "reason": "hypothesis_lifecycle_not_concluded",
                "hypothesis_id": hypothesis_id,
            }
        engagement_id = str(hypothesis["engagement_id"])
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        subclasses = self.coverage.subclasses_for_claim_scope(scope)
        if not subclasses:
            return {
                "recorded": False,
                "reason": "no_coverage_mapping_for_claim_class",
                "hypothesis_id": hypothesis_id,
            }
        verification = self.store.latest_conclusion_verification(hypothesis_id)
        if verification is None:
            raise ValueError("Coverage update requires conclusion verification")
        if str(verification["engagement_id"]) != engagement_id:
            raise ValueError("Conclusion verification belongs to another Engagement")
        if json.loads(str(verification["scope_json"])) != scope:
            raise ValueError("Conclusion verification scope does not match the hypothesis")
        if str(verification["outcome"]) != _CONCLUSION_OUTCOMES[conclusion]:
            raise ValueError("Conclusion verification outcome does not match the conclusion")
        if (
            str(verification["verifier_kind"]) != "DETERMINISTIC_CLAIM_REVIEW"
            or str(verification["provider"]) != "local-claim-fixture"
            or str(verification.get("guarantee")) != "DETERMINISTIC_VALIDATION"
        ):
            raise ValueError("Conclusion verification provenance is not trusted")
        attempts = [
            item
            for item in self.store.list_test_attempts(engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        attempt_ids = sorted(str(item["test_attempt_id"]) for item in attempts)
        verification_attempt_ids = sorted(
            str(item) for item in json.loads(str(verification["attempt_ids_json"]))
        )
        if attempt_ids != verification_attempt_ids:
            raise ValueError("Conclusion verification is stale for the current attempts")
        verification_version = int(verification.get("hypothesis_version", -1))
        current_version = int(hypothesis["version"])
        if verification_version not in {current_version, current_version - 1}:
            raise ValueError("Conclusion verification hypothesis version does not match")
        evidence_ids: list[str] = []
        evidence_hashes: dict[str, str] = {}
        for attempt in attempts:
            for evidence_id in json.loads(str(attempt.get("evidence_ids_json") or "[]")):
                evidence_id = str(evidence_id)
                record = self.store.get_evidence(evidence_id)
                if record is None:
                    raise KeyError("Coverage Evidence does not exist")
                if str(record["engagement_id"]) != engagement_id:
                    raise ValueError("Coverage Evidence belongs to another Engagement")
                try:
                    self.evidence_store.read_verified(
                        evidence_id,
                        accessor="coverage-evidence",
                        purpose="coverage-capability-update",
                    )
                except (KeyError, ValueError, FileNotFoundError) as exc:
                    raise ValueError(
                        f"Coverage Evidence failed integrity verification: {evidence_id}"
                    ) from exc
                if evidence_id not in evidence_hashes:
                    evidence_ids.append(evidence_id)
                    evidence_hashes[evidence_id] = str(record["sha256"])
        if not evidence_ids:
            raise ValueError("Coverage update requires claim-relevant Evidence")
        capability = _CAPABILITIES[conclusion]
        plan_ids = sorted(
            {
                str(item["test_plan_id"])
                for item in attempts
                if item.get("test_plan_id")
            }
        )
        test_reference = "plans:{plans};attempts:{attempts};verification:{verification}".format(
            plans=", ".join(plan_ids) or "none",
            attempts=", ".join(attempt_ids),
            verification=verification["verification_id"],
        )
        results = []
        for subclass_id in subclasses:
            vector = self.coverage.get_vector(subclass_id)
            if vector is None:
                results.append(
                    {
                        "subclass_id": subclass_id,
                        "recorded": False,
                        "reason": "coverage_vector_missing",
                    }
                )
                continue
            current = str(vector["vector"].get(capability, "NOT_IMPLEMENTED"))
            target = self._target_status(
                current, integration_tested=integration_tested
            )
            if target is None:
                results.append(
                    {
                        "subclass_id": subclass_id,
                        "recorded": False,
                        "reason": "capability_not_transitionable",
                        "current": current,
                    }
                )
                continue
            outcome = self.coverage.record_evidence_update(
                subclass_id,
                capability,
                engagement_id=engagement_id,
                evidence_ids=evidence_ids,
                evidence_hashes=evidence_hashes,
                verification_id=str(verification["verification_id"]),
                hypothesis_id=hypothesis_id,
                test_reference=test_reference,
                result=conclusion,
                target_status=target,
                rationale=(
                    "An independently verified {result} conclusion with "
                    "integrity-checked Evidence supports this capability state."
                ).format(result=conclusion),
                updated_by=actor,
            )
            outcome["recorded"] = True
            results.append(outcome)
        recorded = any(item.get("recorded") for item in results)
        if recorded:
            self.store.publish_event(
                engagement_id,
                event_type="COVERAGE_UPDATED_FROM_EVIDENCE",
                aggregate_type="hypothesis",
                aggregate_id=hypothesis_id,
                payload={
                    "verification_id": verification["verification_id"],
                    "capability": capability,
                    "result": conclusion,
                    "evidence_ids": evidence_ids,
                    "subclasses": results,
                },
            )
        return {
            "recorded": recorded,
            "hypothesis_id": hypothesis_id,
            "engagement_id": engagement_id,
            "conclusion": conclusion,
            "capability": capability,
            "verification_id": str(verification["verification_id"]),
            "evidence_ids": evidence_ids,
            "subclasses": results,
        }
