"""Mock-only Hunting and Security Hypothesis engines.

These modules reason over persisted Recon fixtures. They never create network
traffic or invoke a runtime; tests are executed later through the centralized
Execution Engine.
"""
from __future__ import annotations

import json

from research_core.claim_integrity import (
    access_control_claim_scope,
    build_claim_scope,
    graphql_claim_scope,
    rest_api_claim_scope,
    synthetic_class_claim_scope,
)
from research_core.domain import EngagementState
from research_core.playbooks import playbook_plan_instructions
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


_PLAYBOOK_GUIDANCE_FIELDS = {
    "security_objective", "preconditions", "research_questions",
    "hypothesis_patterns", "indicators", "methodology",
    "expected_observations", "evidence_requirements", "positive_conditions",
    "negative_conditions", "invalid_conditions", "false_positive_checks",
    "required_capabilities", "safety", "stop_conditions", "sources",
}


def _normalize_playbook_guidance(
    items: list[dict[str, object]],
) -> list[dict[str, object]]:
    normalized = []
    for item in items:
        if not isinstance(item, dict):
            raise ValueError("Playbook guidance entries must be objects")
        playbook_id = str(item.get("playbook_id") or "").strip()
        version = item.get("version")
        digest = str(item.get("content_hash") or "").strip()
        if not playbook_id or not isinstance(version, int) or version < 1:
            raise ValueError("Playbook guidance requires playbook_id and version")
        if len(digest) != 64:
            raise ValueError("Playbook guidance requires a trusted content hash")
        if item.get("advisory_only") is not True:
            raise ValueError("Playbook guidance must be explicitly advisory")
        if item.get("execution_authorized") is not False:
            raise ValueError("Playbook guidance cannot authorize execution")
        guidance = item.get("guidance")
        if not isinstance(guidance, dict):
            raise ValueError("Playbook guidance must be a structured object")
        normalized.append(
            {
                "playbook_id": playbook_id,
                "version": version,
                "content_hash": digest,
                "advisory_only": True,
                "execution_authorized": False,
                "guidance": {
                    key: guidance[key]
                    for key in sorted(_PLAYBOOK_GUIDANCE_FIELDS)
                    if key in guidance
                },
            }
        )
    return normalized


class HypothesisEngine:
    """Produces and versions structured hypotheses from persisted features."""

    def __init__(self, store: Store, evidence_store: EvidenceStore):
        self.store = store
        self.evidence_store = evidence_store

    def _claim_scope_for_feature(
        self,
        feature: dict[str, object],
        evidence: dict[str, object],
        *,
        vulnerability_class: str = "BROKEN_ACCESS_CONTROL",
    ) -> dict[str, object]:
        endpoints = [
            endpoint
            for endpoint in evidence.get("endpoints", [])
            if isinstance(endpoint, dict) and endpoint.get("path_template")
        ]
        methods_endpoint = next(
            (endpoint for endpoint in endpoints if endpoint.get("methods")), None
        )
        if methods_endpoint is None:
            return {
                "schema_version": 1,
                "vulnerability_class": vulnerability_class,
                "dimensions": {"feature": feature["name"]},
                "required_dimensions": ["feature", "endpoint"],
                "coverage": {"endpoints": []},
                "compound": True,
                "conclusion_conditions": {},
                "source": "generated-feature-scope",
            }
        methods = methods_endpoint.get("methods", [])
        method = str(methods[0]).upper() if methods else "GET"
        scope = access_control_claim_scope(
            feature_name=str(feature["name"]),
            path_template=str(methods_endpoint["path_template"]),
            method=method,
            vulnerability_class=vulnerability_class,
            source="generated-feature-scope",
        )
        scope["coverage"]["endpoints"] = [
            {
                "path_template": str(endpoint["path_template"]),
                "methods": [
                    str(value).upper() for value in endpoint.get("methods", [])
                ],
            }
            for endpoint in endpoints
        ]
        scope["compound"] = len(endpoints) > 1 or any(
            len(endpoint.get("methods", [])) > 1 for endpoint in endpoints
        )
        if scope["compound"]:
            scope["source"] = "generated-compound-feature-scope"
        return scope

    def _endpoint_specific_candidates(
        self,
        feature: dict[str, object],
        evidence: dict[str, object],
        investigation: dict[str, object],
    ) -> list[dict[str, object]]:
        model = json.loads(str(investigation.get("feature_model_json") or "{}"))
        roles = [
            str(role)
            for role in (
                model.get("roles", [])
                if isinstance(model, dict)
                else []
            )
        ]
        owner = roles[0] if roles else "account-a"
        principal = roles[1] if len(roles) > 1 else "account-b"
        candidates: list[dict[str, object]] = []
        for endpoint in evidence.get("endpoints", []):
            if not isinstance(endpoint, dict):
                continue
            path = str(endpoint.get("path_template") or "").strip()
            methods = [
                str(method).upper()
                for method in endpoint.get("methods", [])
                if str(method).strip()
            ]
            function_class = str(endpoint.get("function_class") or "").upper()
            class_key = str(endpoint.get("class_key") or "").strip()
            if path and function_class == "CLASS_FIXTURE" and class_key:
                scope = synthetic_class_claim_scope(
                    feature_name=str(feature["name"]),
                    class_key=class_key,
                    actor=owner,
                    principal_context=principal,
                    method="GET",
                    source="generated-class-fixture-scope",
                )
                candidates.append(
                    {
                        "mode": HypothesisGenerationMode.EVIDENCE,
                        "title": f"Synthetic class boundary: {class_key}",
                        "claim": (
                            f"GET {path} must enforce the approved control for the "
                            f"synthetic {class_key} fixture."
                        ),
                        "confidence": "MEDIUM",
                        "rationale": (
                            "Class-specific candidate derived from the safe local "
                            "synthetic class fixture."
                        ),
                        "claim_scope": scope,
                    }
                )
                continue
            if path and function_class == "GRAPHQL" and "POST" in methods:
                candidates.append(
                    {
                        "mode": HypothesisGenerationMode.EVIDENCE,
                        "title": f"GraphQL object authorization: {path}",
                        "claim": (
                            f"POST {path} must enforce GraphQL object authorization "
                            f"between {owner} and {principal}."
                        ),
                        "confidence": "MEDIUM",
                        "rationale": (
                            "GraphQL-specific candidate derived from the observed "
                            "schema/profile feature."
                        ),
                        "claim_scope": graphql_claim_scope(
                            feature_name=str(feature["name"]),
                            mechanism="object",
                            root_field="account",
                            nested_path="profile.email",
                            object_owner=owner,
                            actor=owner,
                            principal_context=principal,
                            owner_tenant="tenant-a",
                            principal_tenant="tenant-b",
                            subclass_ids=["AZ-01"],
                            source="generated-graphql-scope",
                        ),
                    }
                )
                continue
            if path and function_class == "REST_API":
                if "GET" in methods and "{" in path:
                    candidates.append(
                        {
                            "mode": HypothesisGenerationMode.EVIDENCE,
                            "title": f"REST object authorization: {path}",
                            "claim": (
                                f"GET {path} must enforce REST object authorization "
                                f"between {owner} and {principal}."
                            ),
                            "confidence": "MEDIUM",
                            "rationale": (
                                "REST-specific candidate derived from the observed "
                                "endpoint model."
                            ),
                            "claim_scope": rest_api_claim_scope(
                                feature_name=str(feature["name"]),
                                path_template=path,
                                method="GET",
                                mechanism="BOLA",
                                object_owner=owner,
                                actor=owner,
                                principal_context=principal,
                                owner_tenant="tenant-a",
                                principal_tenant="tenant-b",
                                resource_id=owner,
                                subclass_ids=["AZ-01"],
                                source="generated-rest-scope",
                            ),
                        }
                    )
                continue
            methods = [
                method for method in methods if method in {"GET", "HEAD"}
            ]
            if not path or not methods:
                continue
            if function_class == "BUSINESS_LOGIC":
                vulnerability_class = "BUSINESS_LOGIC"
            elif function_class == "FILE_HANDLING":
                vulnerability_class = "FILE_HANDLING"
            else:
                vulnerability_class = "BROKEN_ACCESS_CONTROL"
            resource_id = "1" if "{" in path else None
            for method in methods:
                kwargs = {
                    "feature_name": str(feature["name"]),
                    "path_template": path,
                    "method": method,
                    "owner_context": owner,
                    "principal_context": principal,
                    "resource_id": resource_id,
                    "source": "generated-endpoint-scope",
                }
                if vulnerability_class == "BUSINESS_LOGIC":
                    kwargs["workflow_name"] = str(feature["name"])
                    kwargs["transition_name"] = f"{method} workflow transition"
                    claim = (
                        f"{method} {path} in {feature['name']} must reject invalid "
                        f"workflow transitions and cross-context state changes "
                        f"between {owner} and {principal}."
                    )
                    title = f"Business workflow transition boundary: {path}"
                elif vulnerability_class == "FILE_HANDLING":
                    kwargs["file_resource"] = path
                    kwargs["processing_stage"] = "retrieval"
                    claim = (
                        f"{method} {path} in {feature['name']} must keep stored file "
                        f"objects scoped to {owner} and block cross-user retrieval by "
                        f"{principal}."
                    )
                    title = f"File ownership boundary: {path}"
                else:
                    claim = (
                        f"{method} {path} in {feature['name']} must enforce the "
                        f"object authorization boundary between {owner} and "
                        f"{principal}."
                    )
                    title = f"Endpoint authorization boundary: {path}"
                candidates.append(
                    {
                        "mode": HypothesisGenerationMode.EVIDENCE,
                        "title": title,
                        "claim": claim,
                        "confidence": "MEDIUM",
                        "rationale": (
                            "Endpoint-specific candidate derived from observed Feature "
                            f"Model endpoint and class {function_class or 'generic'}; "
                            "missing context prevents conclusive status."
                        ),
                        "claim_scope": build_claim_scope(
                            vulnerability_class, **kwargs
                        ),
                    }
                )
        return candidates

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
        try:
            feature_payload = json.loads(
                self.evidence_store.read_verified(str(feature["evidence_id"]))
            )
        except (KeyError, ValueError, json.JSONDecodeError):
            feature_payload = {}
        claim_scope = self._claim_scope_for_feature(feature, feature_payload)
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
                claim_scope=claim_scope,
            )
            self._record_quality(
                hypothesis, confidence=confidence, mode=mode.value
            )
            created.append(hypothesis)
            existing.add(claim)
        for candidate in self._endpoint_specific_candidates(
            feature, feature_payload, investigation
        ):
            claim = str(candidate["claim"])
            if claim in existing:
                continue
            hypothesis = self.store.create_hypothesis(
                engagement_id,
                investigation_id=investigation_id,
                title=str(candidate["title"]),
                claim=claim,
                mode=str(candidate["mode"].value),
                confidence=str(candidate["confidence"]),
                evidence_ids=evidence_ids,
                rationale=str(candidate["rationale"]),
                claim_scope=candidate["claim_scope"],
            )
            self._record_quality(
                hypothesis,
                confidence=str(candidate["confidence"]),
                mode=str(candidate["mode"].value),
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

    def create_test_plan(
        self,
        engagement_id: str,
        hypothesis_id: str,
        *,
        playbook_guidance: list[dict[str, object]] | None = None,
    ) -> dict[str, object]:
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
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        dimensions = (
            scope.get("dimensions", {})
            if isinstance(scope.get("dimensions"), dict)
            else {}
        )
        stateful_scope = bool(dimensions.get("stateful"))
        scope_endpoints = [
            item
            for item in scope.get("coverage", {}).get("endpoints", [])
            if isinstance(item, dict) and item.get("path_template")
        ]
        if scope_endpoints:
            endpoint_paths = [
                str(item["path_template"]) for item in scope_endpoints
            ]
        if not endpoint_paths:
            endpoint_paths = ["/"]
        vulnerability_class = str(scope.get("vulnerability_class", "BROKEN_ACCESS_CONTROL"))
        if vulnerability_class == "BUSINESS_LOGIC":
            if stateful_scope:
                initial_state = str(dimensions.get("initial_state", "cart"))
                transition = str(
                    dimensions.get("transition_name", "workflow transition")
                )
                owner = str(dimensions.get("owner_context", "account-a"))
                principal = str(dimensions.get("principal_context", "account-b"))
                expected_baseline = str(
                    dimensions.get("expected_baseline_state", "transitioned")
                )
                expected_insecure = str(
                    dimensions.get("expected_insecure_state", expected_baseline)
                )
                invariant = str(
                    dimensions.get("security_invariant", "workflow invariant")
                )
                baseline = (
                    f"Establish the {initial_state} state for resource "
                    f"{dimensions.get('resource', 'workflow resource')} as {owner}, "
                    f"record actor/tenant/owner/state, then perform {transition} "
                    f"and record the resulting state and transition decision."
                )
                variations = [
                    f"Owner {owner} performs the valid {transition} transition.",
                    f"Alternate principal {principal} attempts the same transition "
                    "against the owner's resource.",
                    "Repeat with a stale expected version or duplicate submission key.",
                    f"Verify the invariant: {invariant}",
                ]
                success_criteria = (
                    f"The owner reaches {expected_baseline}; the alternate context "
                    f"reaches {expected_insecure} or changes the owner's state, "
                    "demonstrating the unauthorized workflow capability."
                )
                failure_criteria = (
                    f"The alternate transition is rejected or state remains owned by "
                    f"{owner}; baseline and alternate Evidence do not cover the same "
                    "workflow state; or the transition ordering is invalid."
                )
                evidence_requirements = (
                    "Actor/role/tenant, operation class, resource owner, state before, "
                    "proposed transition, state after, transition decision, expected "
                    "version or idempotency key, resulting ownership, and independent "
                    "verification. State-changing operations require approval."
                )
            else:
                baseline = (
                    "Exercise a valid baseline workflow transition as the owning "
                    "mock account and record state before and after the transition."
                )
                variations = [
                    f"Valid baseline transition for {path}" for path in endpoint_paths[:2]
                ] + [
                    "Repeat the transition with an alternate account/context.",
                    "Attempt an invalid ordering or replay of the same transition.",
                ]
                success_criteria = (
                    "An invalid or cross-context workflow transition is accepted with "
                    "claim-relevant state observations and baseline/alternate Evidence."
                )
                failure_criteria = (
                    "The invalid transition is rejected, state is unchanged, or baseline "
                    "and alternate Evidence do not cover the same workflow state."
                )
                evidence_requirements = (
                    "Baseline and alternate workflow requests, state before/after, "
                    "transition identity, owner context, and independent verification."
                )
        elif vulnerability_class == "AUTHENTICATION":
            mechanism = str(dimensions.get("auth_mechanism", "authentication"))
            actor = str(dimensions.get("account_identity", "account-a"))
            principal = str(dimensions.get("principal_context", "account-b"))
            baseline = (
                f"Establish the declared {mechanism} baseline for {actor}, "
                "recording authentication stage, factor state, session state, "
                "and any recovery-token observation."
            )
            variations = [
                f"Baseline authentication behavior for {actor}.",
                f"Alternate authentication context {principal}.",
                "Repeat with the relevant factor, token, expiry, reuse, logout, "
                "rotation, or revocation variation.",
                "Capture authenticated/anonymous state without exposing raw "
                "credentials, session identifiers, or reset tokens.",
            ]
            success_criteria = (
                "A reproducible authentication/session boundary difference is "
                "observed across the declared stages or contexts."
            )
            failure_criteria = (
                "The same authentication boundary is enforced, the token/session "
                "is rejected, or the Evidence does not establish the declared "
                "stage, factor, or session transition."
            )
            evidence_requirements = (
                f"{mechanism} stage, factor requirement/binding, account state, "
                "session validity/rotation/invalidation, token validity/reuse/expiry, "
                "MFA/recovery state, actor/tenant context, and independent "
                "verification. State-changing operations require approval."
            )
        elif vulnerability_class == "FILE_HANDLING":
            if stateful_scope:
                stage = str(dimensions.get("processing_stage", "retrieval"))
                owner = str(dimensions.get("owner_context", "account-a"))
                principal = str(dimensions.get("principal_context", "account-b"))
                invariant = str(
                    dimensions.get(
                        "security_invariant",
                        "file validation, ownership, tenant, and processing boundaries",
                    )
                )
                if stage == "upload":
                    baseline = (
                        "Upload an inert synthetic descriptor with consistent "
                        "extension, declared MIME, detected signature, and size; "
                        "record the validation decision and storage metadata."
                    )
                    variations = [
                        "Owner uploads a valid inert descriptor.",
                        "Alternate context uploads a descriptor with extension, MIME, "
                        "or signature mismatch.",
                        "Repeat with an unsafe filename, oversized descriptor, or "
                        "mismatched declared/actual size.",
                        f"Verify the invariant: {invariant}",
                    ]
                    success_criteria = (
                        "The mismatched descriptor is accepted and stored with "
                        "validation_bypassed=true; no raw content is executed."
                    )
                    failure_criteria = (
                        "The mismatched descriptor is rejected, validation_bypassed is "
                        "false, or required upload metadata is missing."
                    )
                    evidence_requirements = (
                        "Declared filename/MIME/size, detected signature/MIME, "
                        "validation reasons and decision, storage namespace, file "
                        "owner/tenant, and independent verification."
                    )
                elif stage == "processing":
                    baseline = (
                        f"Process the stored file as owner {owner} using the local "
                        "metadata-only processor and record the job/result state."
                    )
                    variations = [
                        "Owner runs metadata extraction or conversion simulation.",
                        f"Alternate principal {principal} attempts to process the "
                        "owner's stored file.",
                        "Inject a deterministic processing failure and retry.",
                        f"Verify the invariant: {invariant}",
                    ]
                    success_criteria = (
                        "The alternate context completes processing and obtains result "
                        "metadata for the owner's file, or a cross-context processing "
                        "authorization mismatch is observed."
                    )
                    failure_criteria = (
                        "The alternate context is denied, processing state is invalid, "
                        "or result metadata is not bound to the file/owner."
                    )
                    evidence_requirements = (
                        "File ID/owner/tenant, processor, job ID, processing state, "
                        "result metadata, retry/attempt count, authorization decision, "
                        "and independent verification."
                    )
                else:
                    baseline = (
                        f"Retrieve the stored file as owner {owner} and record the "
                        "access decision, ownership, tenant, and token state."
                    )
                    variations = [
                        "Owner retrieves the stored file.",
                        f"Alternate principal {principal} attempts retrieval.",
                        "Attempt retrieval with an expired, reused, or mismatched "
                        "download token.",
                        f"Verify the invariant: {invariant}",
                    ]
                    success_criteria = (
                        "The alternate context retrieves the owner's file or obtains "
                        "cross-tenant content metadata while access_allowed is true."
                    )
                    failure_criteria = (
                        "The alternate context is denied, the token is rejected, or "
                        "file owner/tenant/storage namespace is inconsistent."
                    )
                    evidence_requirements = (
                        "File ID/owner/tenant, storage key/namespace, access decision, "
                        "cross-user/cross-tenant flags, download-token state, content "
                        "type, and independent verification."
                    )
            else:
                baseline = (
                    "Upload or retrieve the stored-file fixture as the owning mock "
                    "account and record file identity and ownership."
                )
                variations = [
                    f"Baseline file operation for {path}" for path in endpoint_paths[:2]
                ] + [
                    "Retrieve the same stored-file identity as an alternate account.",
                    "Exercise the relevant processing/validation stage.",
                ]
                success_criteria = (
                    "A cross-user file access or ownership mismatch is observed with "
                    "claim-relevant file identity and processing observations."
                )
                failure_criteria = (
                    "The alternate context is denied, file identity is inconsistent, or "
                    "required upload/processing Evidence is missing."
                )
                evidence_requirements = (
                    "Baseline/alternate file operations, file owner, file identity, "
                    "processing stage, access result, and independent verification."
                )
        else:
            baseline = (
                "Exercise the fixture as the owning authorized mock account and record "
                "the response for comparison."
            )
            variations = [
                f"Baseline ownership request for {path}" for path in endpoint_paths[:3]
            ] or ["Baseline authorized feature request"]
            variations.append("Repeat with a controlled alternate mock account/role context.")
            success_criteria = (
                "A reproducible, Evidence-backed authorization difference is observed, "
                "with baseline and variation responses available for independent verification."
            )
            failure_criteria = (
                "Equivalent authorized behavior, a non-security explanation, or missing "
                "baseline/Evidence makes the hypothesis unsupported."
            )
            evidence_requirements = (
                "Baseline and variation mock exchanges, account/role/tenant contexts, "
                "response digests, and Verification/Critic review."
            )
        playbook_guidance = _normalize_playbook_guidance(playbook_guidance or [])
        playbook_plan = playbook_plan_instructions(playbook_guidance)
        if playbook_plan["steps"]:
            variations = list(variations) + [
                f"Playbook step: {step['instruction']}"
                for step in playbook_plan["steps"][:10]
            ]
            success_criteria = (
                success_criteria
                + " Approved Playbook acceptance conditions: "
                + json.dumps(playbook_plan["acceptance"], sort_keys=True)
            )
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
            success_criteria=success_criteria,
            failure_criteria=failure_criteria,
            evidence_requirements=evidence_requirements + " Preconditions: " + preconditions,
            coverage={
                "vulnerability_class": vulnerability_class,
                "required_dimensions": scope.get("required_dimensions", []),
                "endpoints": scope_endpoints or [{"path_template": path} for path in endpoint_paths],
                "resource_ids": scope.get("coverage", {}).get("resource_ids", []),
                "stateful": stateful_scope,
                "operation_class": dimensions.get("operation", "READ_ONLY"),
                "initial_state": dimensions.get("initial_state"),
                "proposed_transition": dimensions.get(
                    "transition_name", dimensions.get("proposed_transition")
                ),
                "security_invariant": dimensions.get("security_invariant"),
                "subclass_ids": dimensions.get("subclass_ids", []),
                "processing_stage": dimensions.get("processing_stage"),
                "auth_mechanism": dimensions.get("auth_mechanism"),
                "api_surface": dimensions.get("api_surface"),
                "api_mechanism": dimensions.get("api_mechanism"),
                "graphql_operation_type": dimensions.get("graphql_operation_type"),
                "graphql_root_field": dimensions.get("graphql_root_field"),
                "graphql_nested_path": dimensions.get("graphql_nested_path"),
                "playbook_versions": [
                    {
                        "playbook_id": item["playbook_id"],
                        "version": item["version"],
                        "content_hash": item["content_hash"],
                    }
                    for item in playbook_guidance
                ],
                "playbook_guidance": playbook_guidance,
                "playbook_plan": playbook_plan,
                "playbook_sources": [
                    source
                    for item in playbook_guidance
                    for source in item.get("sources", [])
                ],
            },
        )
        self.store.update_hypothesis(
            hypothesis_id,
            lifecycle=HypothesisLifecycle.READY_FOR_TESTING.value,
            rationale="A structured mock Test Plan was created.",
        )
        return plan

    def decompose_compound_hypothesis(
        self,
        hypothesis_id: str,
        *,
        rationale: str,
    ) -> list[dict[str, object]]:
        """Decompose a compound scope into independently scoped child claims."""
        parent = self.store.get_hypothesis(hypothesis_id)
        if parent is None:
            raise KeyError("Hypothesis does not exist")
        if not rationale.strip():
            raise ValueError("Decomposition requires a rationale")
        scope = json.loads(str(parent.get("claim_scope_json") or "{}"))
        endpoints = [
            endpoint
            for endpoint in scope.get("coverage", {}).get("endpoints", [])
            if isinstance(endpoint, dict) and endpoint.get("path_template")
        ]
        if len(endpoints) < 2 and not scope.get("compound"):
            raise ValueError("Hypothesis does not have a decomposable compound scope")
        feature = self.store.get_feature(str(parent["feature_id"]))
        if feature is None:
            raise ValueError("Hypothesis feature is missing")
        dimensions = scope.get("dimensions", {})
        owner = str(dimensions.get("owner_context", "account-a"))
        principal = str(dimensions.get("principal_context", "account-b"))
        resource_ids = scope.get("coverage", {}).get("resource_ids", [])
        resource_id = resource_ids[0] if resource_ids else None
        vulnerability_class = str(
            scope.get("vulnerability_class", "BROKEN_ACCESS_CONTROL")
        )
        evidence_ids = json.loads(str(parent["evidence_ids_json"]))
        existing = {
            str(item["claim"]) for item in self.store.list_hypotheses(
                str(parent["engagement_id"])
            )
        }
        created = []
        for endpoint in endpoints:
            path = str(endpoint["path_template"])
            for method in endpoint.get("methods", []):
                method = str(method).upper()
                kwargs = {
                    "feature_name": str(feature["name"]),
                    "path_template": path,
                    "method": method,
                    "owner_context": owner,
                    "principal_context": principal,
                    "resource_id": resource_id,
                    "source": "decomposed-child",
                }
                if vulnerability_class == "BUSINESS_LOGIC":
                    kwargs["workflow_name"] = str(
                        dimensions.get("workflow_name", feature["name"])
                    )
                    kwargs["transition_name"] = str(
                        dimensions.get("transition_name", method)
                    )
                    claim = (
                        f"{method} {path} in {feature['name']} must reject invalid "
                        "workflow transitions or cross-context state changes."
                    )
                elif vulnerability_class == "FILE_HANDLING":
                    kwargs["file_resource"] = str(
                        dimensions.get("file_resource", path)
                    )
                    kwargs["processing_stage"] = str(
                        dimensions.get("processing_stage", "retrieval")
                    )
                    claim = (
                        f"{method} {path} in {feature['name']} must keep stored file "
                        "objects scoped to their owning context."
                    )
                else:
                    claim = (
                        f"{method} {path} in {feature['name']} must enforce the object "
                        "authorization boundary."
                    )
                if claim in existing:
                    continue
                child_scope = build_claim_scope(vulnerability_class, **kwargs)
                child = self.store.create_hypothesis(
                    str(parent["engagement_id"]),
                    investigation_id=str(parent["investigation_id"]),
                    title=f"{parent['title']} — {path} [{method}]",
                    claim=claim,
                    mode=str(parent["mode"]),
                    confidence=str(parent["confidence"]),
                    evidence_ids=evidence_ids,
                    rationale=(
                        f"Decomposed from {hypothesis_id}: {rationale}"
                    ),
                    claim_scope=child_scope,
                )
                self.store.add_hypothesis_lineage(
                    str(parent["engagement_id"]),
                    source_hypothesis_id=hypothesis_id,
                    target_hypothesis_id=str(child["hypothesis_id"]),
                    relationship="SPLIT_FROM",
                    rationale=rationale,
                )
                self._record_quality(
                    child,
                    confidence=str(child["confidence"]),
                    mode=str(child["mode"]),
                )
                created.append(child)
                existing.add(claim)
        if created:
            updated_scope = {
                **scope,
                "decomposition": {
                    "children": [
                        str(item["hypothesis_id"]) for item in created
                    ],
                    "unresolved_dimensions": [
                        str(item)
                        for item in dimensions
                        if item not in {"feature", "owner_context", "principal_context"}
                    ],
                },
            }
            self.store.update_hypothesis(
                hypothesis_id,
                claim_scope=updated_scope,
                rationale=(
                    f"Compound claim decomposed into {len(created)} child claims: "
                    f"{rationale}"
                ),
            )
        return created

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
        parent_scope = json.loads(str(parent.get("claim_scope_json") or "{}"))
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
                claim_scope=parent_scope,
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
            claim_scope={
                **json.loads(str(hypotheses[0].get("claim_scope_json") or "{}")),
                "source": "merged-hypothesis",
                "compound": True,
            },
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
        claim_scope: dict[str, object] | None = None,
    ) -> dict[str, object]:
        if not claim.strip() or not rationale.strip():
            raise ValueError("Revision requires a claim and rationale")
        revised = self.store.update_hypothesis(
            hypothesis_id,
            claim=claim,
            confidence=confidence,
            evidence_ids=evidence_ids,
            claim_scope=claim_scope,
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

    def evaluate_conclusion(
        self,
        hypothesis_id: str,
        *,
        rationale: str = "",
    ) -> dict[str, object]:
        """Consume an independent structured conclusion verification record."""
        from research_core.claim_integrity import validate_claim_scope

        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None:
            raise KeyError("Hypothesis does not exist")
        engagement_id = str(hypothesis["engagement_id"])
        scope = json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
        validation = validate_claim_scope(scope)
        attempts = [
            item
            for item in self.store.list_test_attempts(engagement_id)
            if str(item["hypothesis_id"]) == hypothesis_id
        ]
        current_attempt_ids = sorted(
            str(item["test_attempt_id"]) for item in attempts
        )
        verification = self.store.latest_conclusion_verification(hypothesis_id)
        verification_attempt_ids = (
            sorted(json.loads(str(verification["attempt_ids_json"])))
            if verification is not None
            else []
        )
        current_conclusion = str(hypothesis["conclusion"])
        current_lifecycle = str(hypothesis["lifecycle"])
        applied = False
        if current_conclusion in {
            HypothesisConclusion.CONFIRMED.value,
            HypothesisConclusion.DISPROVEN.value,
        } and current_lifecycle == HypothesisLifecycle.CONCLUDED.value:
            conclusion = current_conclusion
            reason = (
                "Hypothesis is already concluded; new conclusions require the "
                "explicit reopening/review workflow"
            )
        elif not validation["precise"]:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = "Claim scope is not precise: " + "; ".join(
                validation["reasons"]
            )
        elif verification is None:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = "Independent conclusion verification has not been recorded"
        elif verification_attempt_ids != current_attempt_ids:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "Conclusion verification is stale relative to the current attempt set"
            )
        elif (
            verification["verifier_kind"] != "DETERMINISTIC_CLAIM_REVIEW"
            or verification["provider"] != "local-claim-fixture"
            or verification.get("guarantee") != "DETERMINISTIC_VALIDATION"
            or int(verification.get("hypothesis_version", -1))
            != int(hypothesis["version"])
            or json.loads(str(verification["scope_json"])) != scope
        ):
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = (
                "Conclusion verification provenance, guarantee, version, or "
                "tested scope does not match"
            )
        elif verification["outcome"] == "VERIFIED_POSITIVE":
            conclusion = HypothesisConclusion.CONFIRMED.value
            reason = str(verification["rationale"])
        elif verification["outcome"] == "VERIFIED_NEGATIVE":
            conclusion = HypothesisConclusion.DISPROVEN.value
            reason = str(verification["rationale"])
        elif verification["outcome"] == "CONFLICT":
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = "Conflicting claim-relevant Evidence requires researcher review"
        else:
            conclusion = HypothesisConclusion.UNRESOLVED.value
            reason = str(verification["rationale"])
        if conclusion in {
            HypothesisConclusion.CONFIRMED.value,
            HypothesisConclusion.DISPROVEN.value,
        } and current_lifecycle != HypothesisLifecycle.CONCLUDED.value:
            applied, _ = self.store.conclude_hypothesis(
                hypothesis_id,
                conclusion=conclusion,
                rationale=rationale or reason,
            )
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
            "claim_precise": bool(validation["precise"]),
            "scope_validation": validation,
            "verification_id": (
                verification["verification_id"] if verification is not None else None
            ),
            "verification_outcome": (
                verification["outcome"] if verification is not None else None
            ),
            "attempt_ids": current_attempt_ids,
            "verification_attempt_ids": verification_attempt_ids,
            "attempts": [
                {
                    "attempt_id": str(item["test_attempt_id"]),
                    "result": item["result"],
                }
                for item in attempts
            ],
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
