"""Mock-only Hunting and Security Hypothesis engines.

These modules reason over persisted Recon fixtures. They never create network
traffic or invoke a runtime; tests are executed later through the centralized
Execution Engine.
"""
from __future__ import annotations

import json

from research_core.domain import EngagementState
from research_core.entities import (
    FeatureState,
    HypothesisConclusion,
    HypothesisGenerationMode,
    HypothesisLifecycle,
)
from research_core.store import EvidenceStore, Store


class HuntingEngine:
    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def start_feature_investigation(
        self,
        engagement_id: str,
        *,
        feature_id: str,
        feature_model: dict[str, object],
    ) -> dict[str, object]:
        self._require_active(engagement_id)
        return self.store.create_feature_investigation(
            engagement_id,
            feature_id=feature_id,
            feature_model=feature_model,
        )

    def list_feature_investigations(self, engagement_id: str) -> list[dict[str, object]]:
        return self.store.list_feature_investigations(engagement_id)

    def record_feature_review(
        self,
        investigation_id: str,
        *,
        outcome: str,
        rationale: str,
    ) -> dict[str, object]:
        updated = self.store.set_feature_review_outcome(
            investigation_id,
            outcome=outcome,
            rationale=rationale,
        )
        self.store.append_feature_review_record(
            investigation_id,
            outcome=outcome,
            rationale=rationale,
            checks={},
            gaps=[],
            evolution_proposals=[],
        )
        return updated

    def _require_active(self, engagement_id: str) -> None:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Hunting requires an existing Engagement")
        if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
            raise PermissionError("Hunting requires an active, approved Engagement")


class HypothesisEngine:
    """Produces and versions structured hypotheses from persisted features."""

    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def generate_for_investigation(
        self,
        engagement_id: str,
        investigation_id: str,
    ) -> list[dict[str, object]]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if investigation is None or investigation["engagement_id"] != engagement_id:
            raise ValueError("Investigation does not belong to the Engagement")
        feature = self.store.get_feature(str(investigation["feature_id"]))
        if feature is None:
            raise RuntimeError("Investigation has no feature")
        evidence_ids = [str(feature["evidence_id"])]
        feature_name = str(feature["name"])
        candidates = [
            (
                HypothesisGenerationMode.LOGIC,
                f"Authorization boundary on {feature_name}",
                f"The {feature_name} feature enforces object-level authorization for every account/tenant role.",
                "HIGH",
                "Logic-driven challenge of the feature's stated ownership assumptions.",
            ),
            (
                HypothesisGenerationMode.EVIDENCE,
                f"Observed access-control behavior in {feature_name}",
                f"Observed {feature_name} fixtures support a testable cross-context access-control hypothesis.",
                "MEDIUM",
                "Evidence-driven candidate derived from Recon feature discovery.",
            ),
            (
                HypothesisGenerationMode.PATTERN,
                f"Known access-control pattern in {feature_name}",
                f"The {feature_name} workflow may reflect a known broken-access-control pattern that requires authorized validation.",
                "MEDIUM",
                "Pattern-driven coverage candidate; not a vulnerability claim.",
            ),
            (
                HypothesisGenerationMode.RELATIONSHIP,
                f"Cross-feature relationship in {feature_name}",
                f"Identities or resources shared between {feature_name} and related features may permit cross-feature access.",
                "LOW",
                "Relationship-driven candidate requiring a concrete linked resource.",
            ),
        ]
        class_candidates = self._vulnerability_class_candidates(
            feature_name, feature
        )
        candidates.extend(class_candidates)
        existing = {
            str(item["claim"])
            for item in self.store.list_hypotheses(engagement_id)
        }
        created: list[dict[str, object]] = []
        for mode, title, claim, confidence, rationale in candidates:
            if claim in existing:
                continue
            hypothesis = self.store.create_hypothesis(
                engagement_id,
                investigation_id=investigation_id,
                title=title,
                claim=claim,
                mode=mode.value,
                confidence=confidence,
                evidence_ids=evidence_ids,
                rationale=rationale,
            )
            self._record_quality(
                hypothesis, confidence=confidence, mode=mode.value
            )
            created.append(hypothesis)
            existing.add(claim)
        return created

    def _vulnerability_class_candidates(
        self, feature_name: str, feature: dict[str, object]
    ) -> list[tuple[object, str, str, str, str]]:
        try:
            evidence = json.loads(
                self.evidence_store.read_verified(
                    str(feature["evidence_id"]),
                    accessor="hypothesis-engine",
                    purpose="vulnerability-class-selection",
                )
            )
        except (KeyError, ValueError, json.JSONDecodeError):
            return []
        classes = {
            str(endpoint.get("function_class", ""))
            for endpoint in evidence.get("endpoints", [])
            if endpoint.get("function_class")
        }
        candidates: list[tuple[object, str, str, str, str]] = []
        mapping = {
            "FILE_HANDLING": (
                f"File handling authorization boundary in {feature_name}",
                "Uploaded and retrieved files are bound to the owning account and "
                "content type is validated before processing.",
            ),
            "ORGANIZATIONS": (
                f"Role and tenant administration boundary in {feature_name}",
                "Only authorized organization administrators can change membership "
                "or roles, and role changes cannot cross tenant boundaries.",
            ),
            "BUSINESS_LOGIC": (
                f"Business workflow state integrity in {feature_name}",
                "Order and cart transitions enforce the approved workflow and cannot "
                "be replayed or reordered to gain value.",
            ),
            "GRAPHQL": (
                f"GraphQL resolver authorization in {feature_name}",
                "Every resolver enforces the same object/tenant authorization as REST.",
            ),
            "SEARCH": (
                f"Search filter and cursor authorization in {feature_name}",
                "Search results and pagination cursors remain scoped to the caller's "
                "authorized records.",
            ),
            "REALTIME": (
                f"Realtime subscription authorization in {feature_name}",
                "WebSocket/SSE subscriptions are scoped to the authenticated account "
                "and tenant.",
            ),
            "DATA_EXPORT": (
                f"Export ownership and token handling in {feature_name}",
                "Export jobs and download tokens are scoped to the requesting tenant "
                "and are single-use.",
            ),
            "API_KEYS": (
                f"API key tenant boundary in {feature_name}",
                "A key can manage only its own tenant and revocation is immediate.",
            ),
            "BILLING": (
                f"Billing tenant isolation in {feature_name}",
                "Billing records are visible only within the authenticated tenant.",
            ),
            "ACCOUNT_MANAGEMENT": (
                f"Account record ownership in {feature_name}",
                "Account records and profile updates are bound to the owning identity.",
            ),
        }
        for function_class, (title, expected) in mapping.items():
            if function_class not in classes:
                continue
            claim = (
                f"Vulnerability-class candidate for {feature_name}: "
                f"{function_class.lower()} authorization may be bypassed. "
                f"Expected secure behavior: {expected}"
            )
            candidates.append(
                (
                    HypothesisGenerationMode.PATTERN,
                    title,
                    claim,
                    "MEDIUM",
                    "Vulnerability-class-driven candidate selected from the feature's "
                    "endpoint function classes; requires authorized validation.",
                )
            )
        return candidates

    def generate_composite_hypotheses(
        self,
        engagement_id: str,
    ) -> list[dict[str, object]]:
        investigations = self.store.list_feature_investigations(engagement_id)
        by_application: dict[str, list[dict[str, object]]] = {}
        for investigation in investigations:
            feature = self.store.get_feature(str(investigation["feature_id"]))
            if feature is None:
                continue
            by_application.setdefault(str(feature["application_id"]), []).append(feature)
        existing = {str(item["claim"]) for item in self.store.list_hypotheses(engagement_id)}
        created: list[dict[str, object]] = []
        for application_id, features in by_application.items():
            for index, first in enumerate(features):
                for second in features[index + 1 :]:
                    claim = (
                        f"Cross-feature access between {first['name']} and {second['name']} "
                        "may cross an identity or resource boundary."
                    )
                    if claim in existing:
                        continue
                    investigation = next(
                        item
                        for item in investigations
                        if item["feature_id"] == first["feature_id"]
                    )
                    created.append(
                        self.store.create_hypothesis(
                            engagement_id,
                            investigation_id=str(investigation["investigation_id"]),
                            title=f"Cross-feature relationship: {first['name']} / {second['name']}",
                            claim=claim,
                            mode=HypothesisGenerationMode.RELATIONSHIP.value,
                            confidence="LOW",
                            evidence_ids=[
                                str(first["evidence_id"]),
                                str(second["evidence_id"]),
                            ],
                            rationale="Relationship-driven composite candidate from the connected mock Application Map.",
                        )
                    )
                    existing.add(claim)
                    self._record_quality(
                        created[-1],
                        confidence="LOW",
                        mode=HypothesisGenerationMode.RELATIONSHIP.value,
                    )
        return created

    def _record_quality(
        self, hypothesis: dict[str, object], *, confidence: str, mode: str
    ) -> dict[str, object]:
        confidence_weight = {"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}.get(
            confidence, 0.4
        )
        information_gain = {
            "LOGIC": 0.9,
            "EVIDENCE": 0.75,
            "PATTERN": 0.6,
            "RELATIONSHIP": 0.5,
        }.get(mode, 0.5)
        quality = round(confidence_weight * 0.6 + information_gain * 0.4, 4)
        return self.store.record_hypothesis_quality(
            str(hypothesis["hypothesis_id"]),
            engagement_id=str(hypothesis["engagement_id"]),
            quality_score=quality,
            priority_score=round(quality * information_gain, 4),
            information_gain=information_gain,
            expected_secure_behavior=(
                "The owning account/tenant is denied access to another context's "
                "resource unless explicitly authorized."
            ),
            preconditions=(
                "Authorized local mock accounts for at least two roles/tenants; "
                "baseline ownership request; policy-approved Engagement."
            ),
            dedup_group=f"{mode}:{hypothesis['feature_id']}",
        )

    def create_test_plan(self, engagement_id: str, hypothesis_id: str) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
            raise ValueError("Hypothesis does not belong to the Engagement")
        feature = self.store.get_feature(str(hypothesis["feature_id"]))
        if feature is None:
            raise ValueError("Hypothesis feature is missing")
        evidence_ids = json.loads(str(hypothesis["evidence_ids_json"]))
        if not evidence_ids:
            evidence_ids = [str(feature["evidence_id"])]
        endpoint_paths: list[str] = []
        for evidence_id in evidence_ids:
            try:
                raw = self.evidence_store.read_verified(
                    str(evidence_id),
                    accessor="hypothesis-engine",
                    purpose="test-plan-construction",
                )
                evidence = json.loads(raw)
            except (KeyError, ValueError, json.JSONDecodeError):
                continue
            for endpoint in evidence.get("endpoints", []):
                path = str(endpoint.get("path_template", ""))
                if path and path not in endpoint_paths:
                    endpoint_paths.append(path)
        if not endpoint_paths:
            endpoint_paths = ["/"]
        baseline = (
            "Exercise the fixture as the owning authorized mock account and record "
            "the response for comparison."
        )
        variations = [
            f"Baseline ownership request for {path}" for path in endpoint_paths[:3]
        ] or ["Baseline authorized feature request"]
        variations.append("Repeat with a controlled alternate mock account/role context.")
        quality = next(
            (
                item
                for item in self.store.list_hypothesis_quality(engagement_id)
                if item["hypothesis_id"] == hypothesis_id
            ),
            None,
        )
        expected = (
            quality["expected_secure_behavior"]
            if quality is not None
            else "The owning account/tenant is denied access to another context's resource."
        )
        preconditions = (
            quality["preconditions"]
            if quality is not None
            else "Authorized mock accounts and policy-approved Engagement."
        )
        plan = self.store.create_test_plan(
            engagement_id,
            hypothesis_id=hypothesis_id,
            objective=(
                f"Test whether {hypothesis['claim']} Expected secure behavior: {expected}"
            ),
            baseline=(
                baseline
                + " Baseline-first: record the owning account's authorized response "
                "before any variation is executed."
            ),
            variations=variations,
            success_criteria=(
                "A reproducible, Evidence-backed authorization difference is observed, "
                "with baseline and variation responses available for independent verification."
            ),
            failure_criteria=(
                "Equivalent authorized behavior, a non-security explanation, or missing "
                "baseline/Evidence makes the hypothesis unsupported."
            ),
            evidence_requirements=(
                "Baseline and variation mock exchanges, account/role/tenant contexts, "
                "response digests, and Verification/Critic review. Preconditions: "
                + preconditions
            ),
        )
        self.store.update_hypothesis(
            hypothesis_id,
            lifecycle=HypothesisLifecycle.READY_FOR_TESTING.value,
            rationale="A structured mock Test Plan was created.",
        )
        return plan

    def split_hypothesis(
        self,
        hypothesis_id: str,
        *,
        children: list[dict[str, str]],
        rationale: str,
    ) -> list[dict[str, object]]:
        parent = self.store.get_hypothesis(hypothesis_id)
        if parent is None:
            raise KeyError("Hypothesis does not exist")
        if not children:
            raise ValueError("A split requires at least one child hypothesis")
        if not rationale.strip():
            raise ValueError("A split requires a rationale")
        evidence_ids = json.loads(str(parent["evidence_ids_json"]))
        created: list[dict[str, object]] = []
        for child in children:
            claim = str(child.get("claim", "")).strip()
            title = str(child.get("title", "")).strip()
            if not claim or not title:
                raise ValueError("Each split child requires a title and claim")
            hypothesis = self.store.create_hypothesis(
                str(parent["engagement_id"]),
                investigation_id=str(parent["investigation_id"]),
                title=title,
                claim=claim,
                mode=str(parent["mode"]),
                confidence=str(child.get("confidence", parent["confidence"])),
                evidence_ids=evidence_ids,
                rationale=f"Split from {hypothesis_id}: {rationale}",
            )
            self.store.add_hypothesis_lineage(
                str(parent["engagement_id"]),
                source_hypothesis_id=hypothesis_id,
                target_hypothesis_id=str(hypothesis["hypothesis_id"]),
                relationship="SPLIT_FROM",
                rationale=rationale,
            )
            self._record_quality(
                hypothesis,
                confidence=str(hypothesis["confidence"]),
                mode=str(hypothesis["mode"]),
            )
            created.append(hypothesis)
        return created

    def merge_hypotheses(
        self,
        hypothesis_ids: list[str],
        *,
        title: str,
        claim: str,
        confidence: str,
        rationale: str,
    ) -> dict[str, object]:
        if len(hypothesis_ids) < 2:
            raise ValueError("A merge requires at least two hypotheses")
        if not title.strip() or not claim.strip() or not rationale.strip():
            raise ValueError("A merge requires title, claim, and rationale")
        hypotheses = [self.store.get_hypothesis(item) for item in hypothesis_ids]
        if any(item is None for item in hypotheses):
            raise KeyError("A merge hypothesis does not exist")
        engagement_id = str(hypotheses[0]["engagement_id"])
        if any(item["engagement_id"] != engagement_id for item in hypotheses):
            raise ValueError("Merged hypotheses must share an Engagement")
        investigations = {str(item["investigation_id"]) for item in hypotheses}
        if len(investigations) != 1:
            raise ValueError("Merged hypotheses must share an investigation context")
        evidence: list[str] = []
        for item in hypotheses:
            for evidence_id in json.loads(str(item["evidence_ids_json"])):
                if evidence_id not in evidence:
                    evidence.append(evidence_id)
        merged = self.store.create_hypothesis(
            engagement_id,
            investigation_id=str(hypotheses[0]["investigation_id"]),
            title=title,
            claim=claim,
            mode=str(hypotheses[0]["mode"]),
            confidence=confidence,
            evidence_ids=evidence,
            rationale=rationale,
        )
        for source in hypotheses:
            self.store.add_hypothesis_lineage(
                engagement_id,
                source_hypothesis_id=str(source["hypothesis_id"]),
                target_hypothesis_id=str(merged["hypothesis_id"]),
                relationship="MERGED_INTO",
                rationale=rationale,
            )
        self._record_quality(merged, confidence=confidence, mode=str(merged["mode"]))
        return merged

    def revise_hypothesis(
        self,
        hypothesis_id: str,
        *,
        claim: str,
        confidence: str,
        rationale: str,
        evidence_ids: list[str] | None = None,
    ) -> dict[str, object]:
        if not claim.strip() or not rationale.strip():
            raise ValueError("Revision requires a claim and rationale")
        revised = self.store.update_hypothesis(
            hypothesis_id,
            claim=claim,
            confidence=confidence,
            evidence_ids=evidence_ids,
            rationale=rationale,
        )
        self._record_quality(
            revised, confidence=confidence, mode=str(revised["mode"])
        )
        return revised

    def record_attempt_result(
        self,
        attempt_id: str,
        *,
        result: str,
        evidence_ids: list[str] | None = None,
        rationale: str = "",
    ) -> dict[str, object]:
        """Record only the attempt outcome; never infer a hypothesis conclusion."""
        attempt = self.store.get_test_attempt(attempt_id)
        if attempt is None:
            raise KeyError("Test attempt does not exist")
        if attempt["result"] is None:
            completed = self.store.complete_test_attempt(
                attempt_id, result, evidence_ids=evidence_ids
            )
        elif str(attempt["result"]) == result:
            completed = attempt
        else:
            raise ValueError("Test attempt already has a different result")
        return completed

    @staticmethod
    def _claim_is_precise(claim: str) -> bool:
        text = " ".join(str(claim).lower().split())
        if len(text) < 20:
            return False
        broad_markers = (
            " and ",
            "relationship",
            "cross-feature",
            "multiple ",
            "all ",
            "or ",
        )
        return not any(marker in text for marker in broad_markers)

    def evaluate_conclusion(
        self,
        hypothesis_id: str,
        *,
        rationale: str = "",
    ) -> dict[str, object]:
        """Evaluate a hypothesis conclusion from adequate attempts and verification."""
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(hypothesis["engagement_id"])
        attempts = [
            item
            for item in self.store.list_test_attempts(engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        findings = [
            item
            for item in self.store.list_findings(engagement_id)
            if item["hypothesis_id"] == hypothesis_id
        ]
        precise = self._claim_is_precise(str(hypothesis["claim"]))
        positive_attempts: list[str] = []
        verified_positive: list[str] = []
        negative_attempts: list[str] = []
        adequate_negative: list[str] = []
        pending_positive: list[str] = []
        ignored: list[dict[str, object]] = []
        for attempt in attempts:
            attempt_id = str(attempt["test_attempt_id"])
            result = str(attempt["result"] or "")
            evidence_ids = json.loads(str(attempt.get("evidence_ids_json") or "[]"))
            if result == "SUPPORTED":
                positive_attempts.append(attempt_id)
                linked_findings = [
                    finding
                    for finding in findings
                    if str(finding["test_attempt_id"]) == attempt_id
                ]
                verification_ok = False
                for finding in linked_findings:
                    verifications = self.store.list_verifications(
                        str(finding["finding_id"])
                    )
                    if (
                        verifications
                        and verifications[-1]["outcome"] == "VERIFIED"
                    ):
                        verification_ok = True
                        break
                if verification_ok and evidence_ids:
                    verified_positive.append(attempt_id)
                else:
                    pending_positive.append(attempt_id)
            elif result == "NOT_SUPPORTED":
                negative_attempts.append(attempt_id)
                if len(evidence_ids) >= 2:
                    adequate_negative.append(attempt_id)
                else:
                    ignored.append(
                        {
                            "attempt_id": attempt_id,
                            "reason": "Negative attempt lacks baseline/alternate Evidence",
                        }
                    )
            elif result in {
                "INCONCLUSIVE",
                "INVALID_TEST",
                "BLOCKED_BY_POLICY",
                "EXECUTION_ERROR",
            }:
                ignored.append(
                    {
                        "attempt_id": attempt_id,
                        "reason": f"Attempt outcome {result} cannot establish a conclusion",
                    }
                )

        if verified_positive and negative_attempts:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "Conflicting adequate positive and negative attempts require "
                "researcher review"
            )
        elif verified_positive and precise:
            conclusion = HypothesisConclusion.CONFIRMED.value
            reason = (
                "Supported attempts have adequate Evidence and an independent "
                "VERIFIED verification for a precise claim"
            )
        elif verified_positive and not precise:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "The verified support covers only part of a broad/compound claim; "
                "the remaining claim boundary is unresolved"
            )
        elif adequate_negative and not precise and negative_attempts:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "The claim is broad/compound; a partial negative attempt does not "
                "disprove the precise claim boundary"
            )
        elif adequate_negative and not positive_attempts and not pending_positive:
            conclusion = HypothesisConclusion.DISPROVEN.value
            reason = (
                "A precise claim received adequate baseline/alternate Evidence and "
                "a NOT_SUPPORTED result"
            )
        elif pending_positive:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "A supported attempt exists but required verification is incomplete"
            )
        else:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = "No attempt satisfies the conclusion adequacy criteria"

        current_conclusion = str(hypothesis["conclusion"])
        current_lifecycle = str(hypothesis["lifecycle"])
        applied = False
        if current_conclusion in {
            HypothesisConclusion.CONFIRMED.value,
            HypothesisConclusion.DISPROVEN.value,
        } and current_lifecycle == HypothesisLifecycle.CONCLUDED.value:
            if current_conclusion == conclusion:
                reason = "Hypothesis conclusion is unchanged"
            else:
                conclusion = current_conclusion
                reason = (
                    "Hypothesis is already concluded; conflicting evidence requires "
                    "explicit reopening or researcher review"
                )
        elif conclusion in {
            HypothesisConclusion.CONFIRMED.value,
            HypothesisConclusion.DISPROVEN.value,
        }:
            self.store.update_hypothesis(
                hypothesis_id,
                conclusion=conclusion,
                lifecycle=HypothesisLifecycle.CONCLUDED.value,
                rationale=rationale or reason,
            )
            applied = True
        return {
            "hypothesis_id": hypothesis_id,
            "conclusion": conclusion,
            "lifecycle": (
                HypothesisLifecycle.CONCLUDED.value
                if conclusion
                in {
                    HypothesisConclusion.CONFIRMED.value,
                    HypothesisConclusion.DISPROVEN.value,
                }
                else current_lifecycle
            ),
            "reason": reason,
            "applied": applied,
            "claim_precise": precise,
            "positive_attempts": positive_attempts,
            "verified_positive_attempts": verified_positive,
            "negative_attempts": negative_attempts,
            "adequate_negative_attempts": adequate_negative,
            "pending_positive_attempts": pending_positive,
            "ignored_attempts": ignored,
        }

    def reopen(
        self,
        hypothesis_id: str,
        *,
        new_evidence_ids: list[str],
        rationale: str,
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        if hypothesis["conclusion"] != "DISPROVEN":
            raise ValueError("Only a DISPROVEN hypothesis may be reopened on new evidence")
        if not new_evidence_ids:
            raise ValueError("Reopening requires new Evidence")
        return self.store.update_hypothesis(
            hypothesis_id,
            lifecycle=HypothesisLifecycle.READY_FOR_TESTING.value,
            conclusion="UNRESOLVED",
            evidence_ids=new_evidence_ids,
            rationale=rationale,
        )
