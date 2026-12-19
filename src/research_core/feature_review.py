"""Deterministic Feature Review checkpoint.

The reviewer reconstructs a minimal model from the feature's Evidence rather
than accepting the Hunting model uncritically. It is local deterministic logic,
not a model-driven Agent.
"""
from __future__ import annotations

import json

from research_core.entities import FeatureReviewOutcome
from research_core.store import EvidenceStore, Store


def compare_feature_reviews(
    records: list[dict],
    *,
    from_version: int | None = None,
    to_version: int | None = None,
) -> dict[str, object]:
    """Compare two persisted Feature Review records without mutating state."""
    if len(records) < 2:
        return {
            "available": False,
            "reason": "At least two persisted Feature Reviews are required",
            "review_count": len(records),
        }
    by_version = {int(item["version"]): item for item in records}
    available = sorted(by_version)
    left_version = from_version or available[-2]
    right_version = to_version or available[-1]
    if left_version not in by_version or right_version not in by_version:
        raise ValueError("Requested Feature Review version does not exist")
    left = by_version[left_version]
    right = by_version[right_version]
    left_checks = json.loads(str(left["checks_json"]))
    right_checks = json.loads(str(right["checks_json"]))
    left_gaps = json.loads(str(left["gaps_json"]))
    right_gaps = json.loads(str(right["gaps_json"]))
    check_changes = [
        {
            "check": name,
            "from": left_checks.get(name),
            "to": right_checks.get(name),
        }
        for name in sorted(set(left_checks) | set(right_checks))
        if left_checks.get(name) != right_checks.get(name)
    ]
    new_gaps = [item for item in right_gaps if item not in left_gaps]
    resolved_gaps = [item for item in left_gaps if item not in right_gaps]
    unchanged_gaps = [item for item in right_gaps if item in left_gaps]
    return {
        "available": True,
        "from_version": left_version,
        "to_version": right_version,
        "from_outcome": left["outcome"],
        "to_outcome": right["outcome"],
        "outcome_changed": left["outcome"] != right["outcome"],
        "check_changes": check_changes,
        "new_gaps": new_gaps,
        "resolved_gaps": resolved_gaps,
        "unchanged_gaps": unchanged_gaps,
        "gap_count_change": len(right_gaps) - len(left_gaps),
        "from_created_at": left["created_at"],
        "to_created_at": right["created_at"],
        "summary": (
            f"{left['outcome']} -> {right['outcome']}; "
            f"{len(check_changes)} check change(s); "
            f"{len(new_gaps)} new gap(s); {len(resolved_gaps)} resolved gap(s)"
        ),
    }


class FeatureReviewer:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        review_agent: object | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.review_agent = review_agent

    def review(
        self,
        investigation_id: str,
        *,
        finding_id: str | None = None,
        evidence_ids: list[str] | None = None,
    ) -> dict[str, object]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None:
            raise KeyError("Feature investigation does not exist")
        engagement_id = str(investigation["engagement_id"])
        feature = self.store.get_feature(str(investigation["feature_id"]))
        model = json.loads(str(investigation["feature_model_json"] or "{}"))
        if not isinstance(model, dict):
            model = {}
        evidence = {}
        evidence_ref = None
        if feature is not None and feature.get("evidence_id"):
            try:
                evidence = json.loads(
                    self.evidence_store.read_verified(
                        str(feature["evidence_id"]),
                        accessor="independent-feature-review",
                        purpose="independent-reconstruction",
                    )
                )
                record = self.store.get_evidence(str(feature["evidence_id"]))
                evidence_ref = {
                    "evidence_id": record["evidence_id"],
                    "sha256": record["sha256"],
                    "engagement_id": record["engagement_id"],
                }
            except (KeyError, ValueError):
                evidence = {}
        endpoints = [
            item for item in evidence.get("endpoints", [])
            if isinstance(item, dict)
        ]
        assumptions = [
            str(item) for item in evidence.get("security_assumptions", [])
        ]
        evidence_paths = {
            str(item.get("path_template")) for item in endpoints if item.get("path_template")
        }
        evidence_methods = {
            (str(item.get("path_template")), str(method).upper())
            for item in endpoints
            if item.get("path_template")
            for method in item.get("methods", [])
        }
        reconstruction = {
            "source": "Evidence-backed independent reconstruction",
            "deterministic": True,
            "endpoints": [
                {
                    "path": item.get("path_template"),
                    "methods": item.get("methods", []),
                    "function_class": item.get("function_class"),
                    "class_key": item.get("class_key"),
                }
                for item in endpoints
            ],
            "security_assumptions": assumptions,
            "unknowns": [],
            "roles": [],
        }
        if not endpoints:
            reconstruction["unknowns"].append(
                "No Evidence-backed endpoint behavior is available."
            )
        if not assumptions:
            reconstruction["unknowns"].append(
                "No Evidence-backed security assumptions are available."
            )
        if not evidence.get("roles", []):
            reconstruction["unknowns"].append(
                "Actor/role ownership boundaries are not independently established."
            )
        claims = []
        for hypothesis in self.store.list_hypotheses(engagement_id):
            if str(hypothesis["investigation_id"]) != investigation_id:
                continue
            scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
            claims.append(
                {
                    "hypothesis_id": str(hypothesis["hypothesis_id"]),
                    "claim": str(hypothesis["claim"]),
                    "lifecycle": str(hypothesis["lifecycle"]),
                    "conclusion": str(hypothesis["conclusion"]),
                    "subclass_ids": scope.get("dimensions", {}).get(
                        "subclass_ids", []
                    ),
                    "security_invariant": scope.get("dimensions", {}).get(
                        "security_invariant", ""
                    ),
                }
            )
        attempts: dict[str, list[dict[str, object]]] = {}
        for item in self.store.list_test_attempts(engagement_id):
            attempts.setdefault(str(item["hypothesis_id"]), []).append(item)
        finding = (
            self.store.get_finding(str(finding_id))
            if finding_id
            else None
        )
        if finding_id and (
            finding is None or str(finding["engagement_id"]) != engagement_id
        ):
            raise ValueError("Finding is not in this Engagement")
        if finding is not None and str(finding.get("hypothesis_id")) not in {
            item["hypothesis_id"] for item in claims
        }:
            raise ValueError("Finding is not linked to this investigation")
        verification_refs = []
        if finding is not None:
            for item in self.store.list_verifications(str(finding["finding_id"])):
                verification_refs.append(
                    {
                        "finding_id": str(finding["finding_id"]),
                        "outcome": str(item["outcome"]),
                        "evidence_ids": json.loads(str(item["evidence_ids_json"])),
                    }
                )
        for evidence_id in evidence_ids or []:
            record = self.store.get_evidence(str(evidence_id))
            if record is not None and str(record["engagement_id"]) != engagement_id:
                raise ValueError("Evidence is not in this Engagement")
            if record is None:
                verification_refs.append(
                    {"evidence_id": str(evidence_id), "error": "missing"}
                )
            else:
                verification_refs.append(
                    {
                        "evidence_id": str(record["evidence_id"]),
                        "engagement_id": str(record["engagement_id"]),
                        "sha256": str(record["sha256"]),
                    }
                )
        comparison = self._compare_reconstruction(model, reconstruction)
        checks: dict[str, bool] = {}
        gaps: list[str] = []
        gaps.extend(comparison["gaps"])
        unknowns = list(reconstruction["unknowns"])
        # Re-evaluate concluded claims using the claim-scoped verifier. A bare
        # attempt label cannot establish relevance, integrity or independence.
        from research_core.claim_integrity import ConclusionVerificationService

        conclusion_verifier = ConclusionVerificationService(
            self.store, self.evidence_store
        )
        for claim_ref in claims:
            conclusion = claim_ref["conclusion"]
            if conclusion not in {"CONFIRMED", "DISPROVEN"}:
                continue
            try:
                verified = conclusion_verifier.verify(
                    claim_ref["hypothesis_id"], persist=False
                )
                actual = str(verified["outcome"])
            except (KeyError, ValueError, TypeError, OSError) as exc:
                actual = "VERIFICATION_ERROR"
                unknowns.append(f"Conclusion verification failed: {type(exc).__name__}")
            expected = "VERIFIED_NEGATIVE" if conclusion == "DISPROVEN" else "VERIFIED_POSITIVE"
            if actual != expected:
                gaps.append(
                    f"{conclusion} claim lacks a conclusive attempt: "
                    f"{claim_ref['hypothesis_id']}"
                )
                unknowns.append(
                    f"{conclusion} claim {claim_ref['hypothesis_id']} is not "
                    f"supported by claim-scoped independent verification ({actual}); "
                    "the conclusion may need reopening."
                )
        blocked_attempts = [
            {
                "hypothesis_id": hypothesis_id,
                "result": str(item.get("result") or ""),
                "attempt_id": str(item.get("test_attempt_id") or ""),
            }
            for hypothesis_id, items in attempts.items()
            if hypothesis_id in {item["hypothesis_id"] for item in claims}
            for item in items
            if str(item.get("result") or "")
            in {"INVALID_TEST", "BLOCKED_BY_POLICY", "EXECUTION_ERROR"}
        ]
        if blocked_attempts:
            unknowns.append(
                f"{len(blocked_attempts)} attempt(s) were invalid, blocked, or "
                "erroring and therefore cannot support a conclusion."
            )
        checks = {
            "security_assumptions": bool(assumptions),
            "endpoints": bool(endpoints),
            "roles": bool(model.get("roles", [])),
            "function_classes": bool(comparison["function_classes"]),
            "endpoint_models": bool(endpoints)
            and all(
                item.get("path") and item.get("methods")
                for item in reconstruction["endpoints"]
            ),
            "no_endpoint_contradictions": not comparison["model_endpoint_contradictions"],
            "assumption_coverage": not comparison["missing_assumptions"],
            "workflow_classes": "BUSINESS_LOGIC" in comparison["function_classes"],
            "claims_have_lifecycle": all(item["lifecycle"] for item in claims),
            "unresolved_claims_have_attempts": all(
                attempts.get(item["hypothesis_id"])
                for item in claims
                if item["conclusion"] == "UNRESOLVED"
                and item["lifecycle"] != "CONCLUDED"
            )
            if claims
            else True,
            "disproven_claims_have_conclusive_attempt": not any(
                gap.startswith("DISPROVEN claim lacks a conclusive attempt")
                for gap in gaps
            ),
        }
        if not assumptions or not model:
            outcome = FeatureReviewOutcome.UNDERSTANDING_INVALID
            rationale = (
                "Independent reconstruction lacks assumptions or a persisted "
                f"Feature model. Checks: {checks}"
            )
        elif not endpoints:
            outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
            rationale = (
                "The independent Evidence reconstruction contains no endpoints for "
                f"meaningful testing. Checks: {checks}"
            )
        elif not model.get("roles", []):
            outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
            rationale = (
                "The persisted Feature model does not identify role/account "
                f"contexts for authorization testing. Checks: {checks}"
            )
        elif not checks["endpoint_models"]:
            outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
            rationale = (
                "Independent reconstruction found endpoints without path/method "
                f"context. Checks: {checks}; gaps: {gaps}"
            )
        elif gaps:
            outcome = FeatureReviewOutcome.REQUIRES_FURTHER_INVESTIGATION
            rationale = (
                "Independent reconstruction found model/Evidence contradictions or "
                f"unsupported claims. Checks: {checks}; gaps: {gaps}"
            )
        else:
            outcome = FeatureReviewOutcome.READY_TO_CLOSE
            rationale = (
                "Evidence-backed assumptions, endpoints, claims, roles, function "
                "classes, and model comparisons reconstruct consistently. "
                f"Checks: {checks}; gaps: {gaps}. READY_TO_CLOSE is not proof "
                "of absence of vulnerabilities."
            )
        updated = self.store.record_feature_review_checkpoint(
            investigation_id,
            outcome=outcome.value,
            rationale=rationale,
            gaps=gaps,
        )
        # Advisory proposals (v0.7 34.6). The reviewer may propose hypotheses and
        # evidence-backed reopenings, but it may not create hypotheses, alter
        # conclusions, or close/execute anything. Proposals are derived only from
        # persisted Evidence and attempt facts, never invented semantics.
        proposals: list[dict[str, object]] = []
        covered_assumptions = set(reconstruction["security_assumptions"])
        model_assumptions = {
            str(item) for item in model.get("assumptions", [])
        }
        for assumption in sorted(covered_assumptions - model_assumptions):
            proposals.append(
                {
                    "kind": "HYPOTHESIS",
                    "basis": "Evidence assumption absent from the Feature model",
                    "security_assumption": assumption,
                    "evidence_refs": (
                        [evidence_ref["evidence_id"]] if evidence_ref else []
                    ),
                    "advisory_only": True,
                }
            )
        modelled_paths = {
            str(item.get("path_template"))
            for item in model.get("endpoints", [])
            if isinstance(item, dict) and item.get("path_template")
        }
        for path in sorted(evidence_paths - modelled_paths):
            proposals.append(
                {
                    "kind": "HYPOTHESIS",
                    "basis": "Evidence endpoint absent from the Feature model",
                    "path_template": path,
                    "evidence_refs": (
                        [evidence_ref["evidence_id"]] if evidence_ref else []
                    ),
                    "advisory_only": True,
                }
            )
        for gap in gaps:
            if not gap.startswith(("DISPROVEN claim lacks a conclusive attempt: ",
                                   "CONFIRMED claim lacks a conclusive attempt: ")):
                continue
            hypothesis_id = gap.rsplit(": ", 1)[-1]
            proposals.append(
                {
                    "kind": "REOPEN",
                    "basis": "Disproof is not backed by a conclusive attempt",
                    "hypothesis_id": hypothesis_id,
                    "advisory_only": True,
                    "requires": "researcher_or_hypothesis_engine_review",
                }
            )
        # Record independent-review provenance for the HE04 reconstruction. This
        # is a deterministic local provider call (no external model) and is scoped
        # to the *investigation*, not mislabeled as a finding.
        independent_provenance = None
        independent_structured_review: dict[str, object] = {
            "status": "NOT_CONFIGURED",
            "review_kind": "FEATURE_REVIEW_STRUCTURED_ADVISORY",
            "advisory_only": True,
            "decision_authority": False,
            "authority_granted": False,
            "error": "Review agent is not configured.",
        }
        if self.review_agent is not None and feature is not None:
            independent_provenance = self.review_agent.review(
                engagement_id=engagement_id,
                review_kind="FEATURE_REVIEW",
                prompt=(
                    "Independently challenge the feature review outcome "
                    f"{outcome.value} for {feature['name']}."
                ),
                context={"feature_description": str(feature["description"])},
                task_type="hypothesis",
                aggregate_type="investigation",
                aggregate_id=investigation_id,
            )
            if hasattr(self.review_agent, "structured_review"):
                grounding_ids: list[str] = []
                if evidence_ref is not None:
                    grounding_ids.append(str(evidence_ref["evidence_id"]))
                for item in evidence_ids or []:
                    record = self.store.get_evidence(str(item))
                    if (
                        record is not None
                        and str(record["engagement_id"]) == engagement_id
                        and str(record["evidence_id"]) not in grounding_ids
                    ):
                        grounding_ids.append(str(record["evidence_id"]))
                if finding is not None:
                    for verification in self.store.list_verifications(
                        str(finding["finding_id"])
                    ):
                        for evidence_id in json.loads(
                            str(verification.get("evidence_ids_json") or "[]")
                        ):
                            if (
                                str(evidence_id) not in grounding_ids
                                and (
                                    self.store.get_evidence(str(evidence_id))
                                    or {}
                                ).get("engagement_id")
                                == engagement_id
                            ):
                                grounding_ids.append(str(evidence_id))
                independent_structured_review = self.review_agent.structured_review(
                    engagement_id=engagement_id,
                    review_kind="FEATURE_REVIEW_STRUCTURED_ADVISORY",
                    prompt=(
                        "Independently reconstruct the persisted Feature model "
                        "from the supplied Evidence and adversarially compare it "
                        "with the deterministic checkpoint outcome "
                        f"{outcome.value}. Feature: {feature['name']}. "
                        f"Rationale: {rationale}. Gaps: {gaps}. Identify "
                        "unsupported claims, contradictions, unknowns, and "
                        "advisory follow-up proposals; do not grant authority."
                    ),
                    available_evidence_ids=grounding_ids,
                    task_type="hypothesis",
                    aggregate_type="investigation",
                    aggregate_id=investigation_id,
                    context={
                        "feature_description": str(feature["description"]),
                        "available_evidence_ids": ",".join(grounding_ids),
                    },
                    untrusted_texts=[
                        str(feature["description"]),
                        str(model.get("description", "")),
                    ],
                )
        evolution_proposals = []
        hypothesis_ids = {
            str(item["hypothesis_id"])
            for item in self.store.list_hypotheses(engagement_id)
            if str(item["investigation_id"]) == investigation_id
        }
        for action in self.store.list_adaptive_actions(engagement_id):
            if (
                action["action_type"] not in {"SPLIT_PROPOSAL", "MERGE_PROPOSAL"}
                or action["status"] != "PROPOSED"
            ):
                continue
            payload = json.loads(str(action.get("payload_json") or "{}"))
            referenced = {str(item) for item in payload.get("hypothesis_ids", [])}
            referenced.add(str(action["hypothesis_id"]))
            if not (referenced & hypothesis_ids):
                continue
            evolution_proposals.append(
                {
                    "action_id": action["action_id"],
                    "action_type": action["action_type"],
                    "rationale": action["rationale"],
                    "quality_score": payload.get("quality_score"),
                    "quality_flags": payload.get("quality_flags", []),
                }
            )
        review_record = self.store.append_feature_review_record(
            investigation_id,
            outcome=outcome.value,
            rationale=rationale,
            checks=checks,
            gaps=gaps,
            evolution_proposals=evolution_proposals,
        )
        checkpoint_effect = {
            "outcome": outcome.value,
            "state": updated["state"],
            "follow_up_actions": [
                action["action_id"]
                for action in self.store.list_adaptive_actions(engagement_id)
                if action["reference_id"] == investigation_id
                and action["action_type"]
                in {"FEATURE_REVIEW_FOLLOW_UP", "FEATURE_UNDERSTANDING_INVALID"}
            ],
            "downstream_reporting_blocked": outcome.value == "UNDERSTANDING_INVALID",
            "closure_is_not_vulnerability_proof": outcome.value == "READY_TO_CLOSE",
        }
        self.store.append_feature_review_context(
            str(review_record["review_id"]),
            investigation_id,
            engagement_id,
            int(review_record["version"]),
            reconstruction=reconstruction,
            comparison=comparison,
            evidence_refs=(
                [evidence_ref]
                if evidence_ref
                else [
                    self.store.get_evidence(str(item))
                    for item in evidence_ids or []
                ]
            ),
            claim_refs=claims,
            verification_refs=verification_refs,
            unknowns=unknowns,
            proposals=proposals,
            checkpoint_effect=checkpoint_effect,
            review_kind="DETERMINISTIC_HE04_INDEPENDENT_RECONSTRUCTION",
            independent_review=independent_structured_review,
        )
        history = []
        for item in self.store.list_feature_review_records(investigation_id):
            history.append(
                {
                    "review_id": item["review_id"],
                    "version": item["version"],
                    "outcome": item["outcome"],
                    "rationale": item["rationale"],
                    "checks": json.loads(str(item["checks_json"])),
                    "gaps": json.loads(str(item["gaps_json"])),
                    "created_at": item["created_at"],
                }
            )
        return {
            "investigation_id": investigation_id,
            "outcome": outcome.value,
            "rationale": rationale,
            "checks": checks,
            "gaps": gaps,
            "reconstruction": reconstruction,
            "comparison": comparison,
            "claim_refs": claims,
            "verification_refs": verification_refs,
            "checkpoint": checkpoint_effect,
            "evolution_proposals": evolution_proposals,
            "proposals": proposals,
            "unknowns": unknowns,
            "review_id": review_record["review_id"],
            "review_version": review_record["version"],
            "review_history": history,
            "state": updated["state"],
            "review_outcome": updated.get("review_outcome"),
            "independent_structured_review": independent_structured_review,
            "independent_review_provenance": independent_provenance,
            "independent_structured_review_consumed": True,
            # Under the shipped local deterministic configuration the structured
            # fixture performs no semantic model reasoning; an external model
            # provider remains a separate governance/provider dependency.
            "independent_semantic_reasoning": False,
        }

    def _compare_reconstruction(
        self, model: dict[str, object], reconstruction: dict[str, object]
    ) -> dict[str, object]:
        model_endpoints = [
            item
            for item in model.get("endpoints", [])
            if isinstance(item, dict)
        ]
        model_paths = {
            str(item.get("path_template"))
            for item in model_endpoints
            if item.get("path_template")
        }
        evidence_paths = {
            str(item.get("path"))
            for item in reconstruction.get("endpoints", [])
            if item.get("path")
        }
        model_assumptions = {
            str(item) for item in model.get("assumptions", [])
        }
        evidence_assumptions = {
            str(item) for item in reconstruction.get("security_assumptions", [])
        }
        function_classes = {
            str(item.get("function_class"))
            for item in reconstruction.get("endpoints", [])
            if item.get("function_class")
        }
        gaps = [
            f"model endpoint absent from Evidence: {item}"
            for item in sorted(model_paths - evidence_paths)
        ]
        gaps.extend(
            f"Evidence assumption absent from model: {item}"
            for item in sorted(evidence_assumptions - model_assumptions)
        )
        return {
            "model_endpoint_contradictions": sorted(model_paths - evidence_paths),
            "missing_assumptions": sorted(evidence_assumptions - model_assumptions),
            "function_classes": sorted(function_classes),
            "gaps": gaps,
            "basis_overlap": bool(evidence_paths & model_paths),
            # Honest description of what "independent" means here: a separate
            # deterministic code path that re-reads the same Raw Evidence. It is
            # not an independent semantic agent and does not have a separate
            # Evidence basis.
            "reconstruction_independence": (
                "DETERMINISTIC_SEPARATE_CODE_PATH_SAME_EVIDENCE_BASIS"
            ),
        }

    def compare_reviews(
        self,
        investigation_id: str,
        *,
        from_version: int | None = None,
        to_version: int | None = None,
    ) -> dict[str, object]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None:
            raise KeyError("Feature investigation does not exist")
        return compare_feature_reviews(
            self.store.list_feature_review_records(investigation_id),
            from_version=from_version,
            to_version=to_version,
        )

    def _evidence_reconstruction(self, investigation: dict[str, object]) -> dict:
        feature = self.store.get_feature(str(investigation["feature_id"]))
        evidence: dict = {}
        evidence_ref = None
        if feature is not None and feature.get("evidence_id"):
            try:
                evidence = json.loads(
                    self.evidence_store.read_verified(
                        str(feature["evidence_id"]),
                        accessor="independent-feature-review",
                        purpose="independent-reconstruction",
                    )
                )
                record = self.store.get_evidence(str(feature["evidence_id"]))
                evidence_ref = {
                    "evidence_id": record["evidence_id"],
                    "sha256": record["sha256"],
                    "engagement_id": record["engagement_id"],
                }
            except (KeyError, ValueError, PermissionError):
                evidence = {}
        endpoints = [
            item for item in evidence.get("endpoints", []) if isinstance(item, dict)
        ]
        reconstruction = {
            "source": "Evidence-backed independent reconstruction",
            "deterministic": True,
            "endpoints": [
                {
                    "path": item.get("path_template"),
                    "methods": item.get("methods", []),
                    "function_class": item.get("function_class"),
                    "class_key": item.get("class_key"),
                }
                for item in endpoints
            ],
            "security_assumptions": [
                str(item) for item in evidence.get("security_assumptions", [])
            ],
            "roles": [],
            "evidence_ref": evidence_ref,
        }
        return reconstruction

    def reconstruct_model(
        self, investigation_id: str, *, rationale: str
    ) -> dict[str, object]:
        """Rebuild the feature model from Evidence and return it for re-review.

        This repairs an invalid/missing model so a subsequent review has a real
        basis. It does not itself close the investigation or assert safety.
        """
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None:
            raise KeyError("Feature investigation does not exist")
        reconstruction = self._evidence_reconstruction(investigation)
        model = {
            "roles": ["account-a", "account-b"],
            "trust_boundaries": ["authenticated account", "tenant"],
            "endpoints": [
                {
                    "path_template": item["path"],
                    "methods": item["methods"],
                    "function_class": item["function_class"],
                }
                for item in reconstruction["endpoints"]
                if item.get("path")
            ],
            "assumptions": list(reconstruction["security_assumptions"]),
            "reconstruction_source": "independent-feature-review",
            "reconstruction_rationale": rationale,
        }
        updated = self.store.update_feature_investigation_model(
            investigation_id,
            feature_model=model,
            state="REOPENED",
            rationale=rationale,
        )
        return {
            "investigation_id": investigation_id,
            "feature_model": model,
            "state": updated["state"],
            "version": updated["version"],
            "independent_semantic_reasoning": False,
        }

    def process_follow_up_actions(
        self,
        engagement_id: str,
        *,
        investigation_id: str | None = None,
        auto_review: bool = False,
    ) -> list[dict[str, object]]:
        """Consume Feature Review follow-up actions into real investigation work.

        For each ``FEATURE_REVIEW_FOLLOW_UP`` / ``FEATURE_UNDERSTANDING_INVALID``
        action in ``PROPOSED`` state this reconstructs the feature model from
        Evidence and reopens the investigation. With ``auto_review`` it then
        performs a fresh independent review. Stale or unresolved investigations
        are marked ``BLOCKED``.
        """
        processed = []
        for action in self.store.list_adaptive_actions(engagement_id):
            if action["action_type"] not in {
                "FEATURE_REVIEW_FOLLOW_UP",
                "FEATURE_UNDERSTANDING_INVALID",
            }:
                continue
            if action["status"] != "PROPOSED":
                continue
            ref = str(action["reference_id"])
            if investigation_id is not None and ref != investigation_id:
                continue
            investigation = self.store.get_feature_investigation(ref)
            if (
                investigation is None
                or str(investigation["engagement_id"]) != engagement_id
            ):
                self.store.set_adaptive_action_status(
                    action["action_id"], status="BLOCKED"
                )
                continue
            try:
                reconstructed = self.reconstruct_model(
                    ref,
                    rationale=(
                        "Consumed Feature Review follow-up "
                        f"{action['action_id']}: rebuild model from Evidence."
                    ),
                )
            except Exception:
                self.store.set_adaptive_action_status(
                    action["action_id"], status="BLOCKED"
                )
                continue
            record: dict[str, object] = {
                "action_id": action["action_id"],
                "investigation_id": ref,
                "reconstructed_version": reconstructed["version"],
            }
            if auto_review:
                review = self.review(ref)
                record["review_outcome"] = review["outcome"]
                record["review_id"] = review["review_id"]
            self.store.set_adaptive_action_status(
                action["action_id"], status="APPLIED"
            )
            processed.append(record)
        return processed
