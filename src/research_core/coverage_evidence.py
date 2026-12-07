"""Evidence-driven, traceable capability coverage updates.

Coverage is global capability metadata. A conclusion may only affect it when the
conclusion was independently verified, the verification still matches the
current hypothesis attempt set and claim scope, and every referenced Evidence
artifact passes integrity verification. Playbooks, proposals, and test plans
never update coverage directly.

The consumer re-checks the hypothesis binding and attempt state immediately
before each coverage write, then passes the expected hypothesis version, claim
fingerprint, attempt-id set, and canonical attempt-row snapshot into
``record_evidence_update``, which compares them on its own write connection
inside the ``BEGIN IMMEDIATE`` transaction. A mutation committed between the
re-check and the write is therefore refused and rolled back. The snapshot
comparison also catches an in-place rewrite that leaves both the id set and the
hypothesis version unchanged.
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


def _stale_summary(results: list[dict[str, object]]) -> dict[str, object]:
    """Lift a mid-consumption staleness refusal to the top-level result.

    Per-subclass entries are the source of truth. When any of them refused
    because the verification stopped matching, the caller should not have to
    inspect every entry to learn that. Nothing is added on the happy path, so
    the existing return keys and values are unchanged.
    """
    mismatched: list[str] = []
    for item in results:
        if item.get("reason") != "verification_became_stale":
            continue
        for field in item.get("mismatched_fields") or []:  # type: ignore[union-attr]
            if field not in mismatched:
                mismatched.append(str(field))
    if not mismatched:
        return {}
    return {
        "reason": "verification_became_stale",
        "mismatched_fields": mismatched,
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

    @staticmethod
    def _consumption_binding(
        hypothesis: dict[str, object],
        verification: dict[str, object],
        attempts: list[dict[str, object]],
    ) -> dict[str, object]:
        """Snapshot of everything the consume decision was derived from.

        The verification record itself only persists the attempt *ids*, so the
        attempt row snapshot is recomputed from the rows this call actually
        reviewed. Comparing that snapshot before the write catches a completed
        attempt being rewritten (result or Evidence) under the same id, which an
        id-only comparison cannot see.
        """
        from research_core.research_store import _attempt_snapshot, _claim_fingerprint

        return {
            "engagement_id": str(hypothesis["engagement_id"]),
            "conclusion": str(hypothesis["conclusion"]),
            "lifecycle": str(hypothesis["lifecycle"]),
            "version": int(hypothesis["version"]),
            "claim_fingerprint": _claim_fingerprint(
                str(hypothesis["claim"]),
                str(hypothesis.get("claim_scope_json") or "{}"),
            ),
            "verification_id": str(verification["verification_id"]),
            "attempt_ids": sorted(
                str(item["test_attempt_id"]) for item in attempts
            ),
            "attempt_snapshot": _attempt_snapshot(attempts),
        }

    def _stale_consumption_fields(
        self,
        consumed: dict[str, object],
        *,
        hypothesis_id: str,
        engagement_id: str,
    ) -> list[str]:
        """Fields whose value moved between consumption and the pending write."""
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            return ["hypothesis"]
        verification = self.store.latest_conclusion_verification(hypothesis_id)
        if verification is None:
            return ["verification_id"]
        attempts = [
            item
            for item in self.store.list_test_attempts(engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        current = self._consumption_binding(hypothesis, verification, attempts)
        return [
            field for field, value in current.items() if consumed.get(field) != value
        ]

    def record_conclusion(
        self,
        hypothesis_id: str,
        *,
        actor: str = "local-orchestrator",
        integration_tested: bool = False,
    ) -> dict[str, object]:
        """Consume one verification to advance coverage capabilities.

        All validation, Evidence integrity reading, and the write-time
        compare-and-consume re-check happen here. The expected hypothesis
        version, claim fingerprint, and attempt-id set captured by that re-check
        are also passed into ``CoverageRegistry.record_evidence_update``, which
        compares them inside its own ``BEGIN IMMEDIATE`` transaction, so a
        mutation committed between the re-check and the write is refused.
        """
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
        from research_core.research_store import _claim_fingerprint

        verification_version = int(verification.get("hypothesis_version", -1))
        current_version = int(hypothesis["version"])
        recorded_fingerprint = str(verification.get("claim_fingerprint") or "")
        current_fingerprint = (
            _claim_fingerprint(
                str(hypothesis["claim"]),
                str(hypothesis.get("claim_scope_json") or "{}"),
            )
            if recorded_fingerprint
            else ""
        )
        # Binding mismatch that predates this call: the verification no longer
        # describes the current claim or attempt set. This used to raise, which
        # made a stale state indistinguishable from a programming error and gave
        # the caller no field-level diagnosis. The exact legacy messages are
        # preserved in ``detail``; the condition itself is now a structured
        # refusal so a consumer cannot mistake it for a retryable crash.
        mismatched_fields: list[str] = []
        mismatched_details: list[str] = []
        if attempt_ids != verification_attempt_ids:
            mismatched_fields.append("attempt_ids")
            mismatched_details.append(
                "Conclusion verification is stale for the current attempts"
            )
        # Same two guards as the conclusion consumer: content fingerprint plus a
        # one-step freshness window (the conclusion bump). Reopen moves the
        # version further and therefore invalidates the verification.
        if verification_version not in {current_version, current_version - 1}:
            mismatched_fields.append("hypothesis_version")
            mismatched_details.append(
                "Conclusion verification hypothesis version does not match"
            )
        if recorded_fingerprint and recorded_fingerprint != current_fingerprint:
            mismatched_fields.append("claim_fingerprint")
            mismatched_details.append(
                "Conclusion verification claim fingerprint does not match"
            )
        if mismatched_fields:
            return {
                "recorded": False,
                "reason": "verification_became_stale",
                "hypothesis_id": hypothesis_id,
                "engagement_id": engagement_id,
                "mismatched_fields": mismatched_fields,
                "detail": "; ".join(mismatched_details),
            }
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
        # Compare-and-consume guard. The checks above validated the state this
        # call *read*. Everything between that read and the coverage write is a
        # window in which the hypothesis can be revised, reopened, re-concluded,
        # a new attempt can be opened, or a completed attempt's result/Evidence
        # can be rewritten. Capture the reviewed state now and re-read it
        # immediately before each write so a committed change is refused instead
        # of consumed.
        #
        # The re-read runs per subclass, so a change committed mid-loop can leave
        # an earlier subclass already advanced while later ones refuse. That is
        # deliberate: each per-subclass result is truthful about what that write
        # observed, and silently reverting an already-committed capability would
        # trade a partial update for a history rewrite. Callers must treat any
        # ``verification_became_stale`` entry as "re-evaluate before retrying",
        # not as "nothing at all happened".
        consumed = self._consumption_binding(hypothesis, verification, attempts)
        results = []
        for subclass_id in subclasses:
            stale_fields = self._stale_consumption_fields(
                consumed,
                hypothesis_id=hypothesis_id,
                engagement_id=engagement_id,
            )
            if stale_fields:
                results.append(
                    {
                        "subclass_id": subclass_id,
                        "recorded": False,
                        "reason": "verification_became_stale",
                        "mismatched_fields": stale_fields,
                    }
                )
                continue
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
            try:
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
                    # The write re-checks these on its own BEGIN IMMEDIATE
                    # connection, so the guard above and the write are one atomic
                    # compare-and-consume step rather than two transactions.
                    expected_hypothesis_version=int(consumed["version"]),
                    expected_claim_fingerprint=str(consumed["claim_fingerprint"]),
                    expected_attempt_ids=list(consumed["attempt_ids"]),  # type: ignore[arg-type]
                    # Full reviewed attempt-row snapshot: catches an in-place
                    # rewrite (completed attempt changed under the same id) that
                    # the id set and hypothesis version cannot see.
                    expected_attempt_snapshot=str(consumed["attempt_snapshot"]),
                )
            except ValueError as exc:
                # Only the in-transaction staleness check is converted into a
                # structured refusal. Every other ValueError (unknown capability,
                # disallowed transition, missing digest) keeps propagating.
                stale_fields = getattr(exc, "mismatched_fields", None)
                if not stale_fields:
                    raise
                results.append(
                    {
                        "subclass_id": subclass_id,
                        "recorded": False,
                        "reason": "verification_became_stale",
                        "mismatched_fields": list(stale_fields),
                    }
                )
                continue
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
            **_stale_summary(results),
        }
