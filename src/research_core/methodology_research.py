"""Contextual methodology research with strict source and advisory boundaries.

The current provider is a local synthetic fixture. It performs no Internet
access. Findings are methodology references, never application Evidence, and
never authorize execution or conclusions.
"""
from __future__ import annotations

import json
from typing import Protocol

from research_core.claim_integrity import (
    access_control_claim_scope,
    build_claim_scope,
    business_logic_claim_scope,
    file_handling_claim_scope,
    validate_claim_scope,
)
from research_core.entities import HypothesisGenerationMode
from research_core.store import EvidenceStore, Store


class MethodologyResearchProvider(Protocol):
    name: str
    external_access: bool

    def research(self, request: dict[str, object]) -> list[dict[str, object]]: ...


class LocalMethodologyResearchProvider:
    """Synthetic local methodology fixture provider; no external access."""

    name = "local-synthetic-methodology"
    external_access = False

    def research(self, request: dict[str, object]) -> list[dict[str, object]]:
        vulnerability_class = str(
            request.get("vulnerability_class") or "ACCESS_CONTROL"
        )
        feature = str(request.get("feature_name") or "the current feature")
        endpoints = request.get("endpoints", [])
        endpoint_text = ", ".join(
            str(item.get("path_template", ""))
            for item in endpoints
            if isinstance(item, dict) and item.get("path_template")
        ) or "the current endpoint"
        methods = sorted(
            {
                str(method).upper()
                for endpoint in endpoints
                if isinstance(endpoint, dict)
                for method in endpoint.get("methods", [])
            }
        )
        method_text = methods[0] if len(methods) == 1 else "the relevant method"
        return [
            {
                "methodology": (
                    "Compare the owning principal's response with an independently "
                    "authenticated alternate principal for the same object."
                ),
                "relevance": (
                    f"{vulnerability_class} methodology is relevant to {feature} "
                    "because the observed Feature Model exposes object-scoped "
                    "endpoints that must preserve authorization boundaries."
                ),
                "preconditions": [
                    "authorized owning principal context",
                    "authorized alternate principal context",
                    "same endpoint and resource identifier",
                ],
                "potential_test_path": (
                    f"Use {method_text} {endpoint_text} with baseline and alternate "
                    "account contexts, holding the resource identifier constant."
                ),
                "expected_observations": [
                    "baseline returns the owner's representation",
                    "alternate principal is denied or receives no owner data",
                ],
                "edge_cases": [
                    "identifier substitution across tenant and owner scopes",
                    "method override or alternate route for the same operation",
                    "pagination/filter parameters that broaden the result set",
                ],
                "bypass_possibilities": [
                    "implicit object identifiers in nested resources",
                    "cached or shared representations from another context",
                ],
                "sources": [
                    {
                        "source_type": "LOCAL_SYNTHETIC_FIXTURE",
                        "title": "Local authorization-boundary methodology fixture",
                        "reference": "fixture:methodology:authorization-boundary:v1",
                        "publication_date": None,
                        "updated_date": None,
                        "quality": "SYNTHETIC_FIXTURE",
                        "external_access": False,
                        "note": (
                            "Synthetic local fixture, not a public publication or "
                            "observed target fact."
                        ),
                    }
                ],
                "source_quality": "SYNTHETIC_FIXTURE",
                "uncertainty": (
                    "The fixture demonstrates the interface and provenance model; it "
                    "does not establish real-world applicability."
                ),
                "limitations": (
                    "No external research is enabled. Findings are advisory and must "
                    "be validated by authorized local testing."
                ),
            }
        ]


class MethodologyResearchService:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        provider: MethodologyResearchProvider | None = None,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.provider = provider or LocalMethodologyResearchProvider()
        if bool(getattr(self.provider, "external_access", False)) and not bool(
            getattr(self.provider, "approved_external_research", False)
        ):
            # Arbitrary external provider objects fail closed. Only the reviewed
            # public-web provider (or another provider explicitly marked as
            # approved_external_research) may perform external access, and it
            # must enforce DDR-03 query sanitisation itself.
            raise ValueError(
                "External methodology research providers are disabled unless "
                "explicitly approved for governed public research"
            )

    def _context(
        self,
        engagement_id: str,
        *,
        investigation_id: str | None,
        hypothesis_id: str | None,
        vulnerability_class: str | None,
        research_question: str | None = None,
    ) -> dict[str, object]:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise KeyError("Engagement does not exist")
        investigation = None
        if investigation_id is not None:
            investigation = self.store.get_feature_investigation(investigation_id)
            if (
                investigation is None
                or investigation["engagement_id"] != engagement_id
            ):
                raise PermissionError("Investigation is not in this Engagement")
        hypothesis = None
        if hypothesis_id is not None:
            hypothesis = self.store.get_hypothesis(hypothesis_id)
            if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
                raise PermissionError("Hypothesis is not in this Engagement")
            if investigation is not None and (
                hypothesis["investigation_id"] != investigation_id
            ):
                raise ValueError("Hypothesis does not belong to the investigation")
            if investigation is None:
                investigation = self.store.get_feature_investigation(
                    str(hypothesis["investigation_id"])
                )
        feature = None
        feature_payload: dict[str, object] = {}
        endpoints: list[dict[str, object]] = []
        if investigation is not None:
            feature = self.store.get_feature(str(investigation["feature_id"]))
            if feature is not None:
                try:
                    feature_payload = json.loads(
                        self.evidence_store.read_verified(
                            str(feature["evidence_id"]),
                            accessor="methodology-research",
                            purpose="methodology-context",
                        )
                    )
                except (KeyError, ValueError, json.JSONDecodeError):
                    feature_payload = {}
                endpoints = [
                    {
                        "path_template": str(endpoint.get("path_template", "")),
                        "methods": [
                            str(method).upper()
                            for method in endpoint.get("methods", [])
                        ],
                        "function_class": str(endpoint.get("function_class", "")),
                    }
                    for endpoint in feature_payload.get("endpoints", [])
                    if isinstance(endpoint, dict) and endpoint.get("path_template")
                ]
        if not vulnerability_class:
            vulnerability_class = "ACCESS_CONTROL"
            if hypothesis is not None:
                scope = json.loads(
                    str(hypothesis.get("claim_scope_json") or "{}")
                )
                vulnerability_class = str(
                    scope.get("vulnerability_class") or "ACCESS_CONTROL"
                )
        attempts = [
            item
            for item in self.store.list_test_attempts(engagement_id)
            if hypothesis is None
            or str(item["hypothesis_id"]) == str(hypothesis["hypothesis_id"])
        ]
        safe_context = {
            "engagement_id": engagement_id,
            "engagement_name": str(engagement.name),
            "scope_hosts": [
                str(rule.host)
                for rule in self.store.get_active_scope_rules(engagement_id)
            ],
            "research_question": research_question
            or "Identify contextual methodology gaps for this investigation",
            "investigation_id": (
                str(investigation["investigation_id"])
                if investigation is not None
                else None
            ),
            "hypothesis_id": (
                str(hypothesis["hypothesis_id"])
                if hypothesis is not None
                else None
            ),
            "feature_id": (
                str(feature["feature_id"]) if feature is not None else None
            ),
            "feature_name": str(feature["name"]) if feature is not None else "",
            "feature_description": (
                str(feature["description"]) if feature is not None else ""
            ),
            "vulnerability_class": vulnerability_class,
            "hypothesis_claim": (
                str(hypothesis["claim"]) if hypothesis is not None else ""
            ),
            "endpoints": endpoints,
            "security_assumptions": list(
                feature_payload.get("security_assumptions", [])
            ),
            "attempt_history": [
                {
                    "attempt_id": str(item["test_attempt_id"]),
                    "result": item.get("result"),
                }
                for item in attempts
            ],
            "redaction": (
                "No raw Evidence bodies, credentials, cookies, or secret values "
                "are included in the research context."
            ),
        }
        return safe_context

    def research(
        self,
        engagement_id: str,
        *,
        investigation_id: str | None = None,
        hypothesis_id: str | None = None,
        vulnerability_class: str | None = None,
        research_question: str | None = None,
    ) -> dict[str, object]:
        context = self._context(
            engagement_id,
            investigation_id=investigation_id,
            hypothesis_id=hypothesis_id,
            vulnerability_class=vulnerability_class,
            research_question=research_question,
        )
        findings = self.provider.research(context)
        records = []
        for finding in findings:
            record = self.store.create_methodology_research_finding(
                engagement_id,
                investigation_id=context.get("investigation_id"),
                hypothesis_id=context.get("hypothesis_id"),
                feature_id=context.get("feature_id"),
                vulnerability_class=str(context["vulnerability_class"]),
                methodology=str(finding["methodology"]),
                relevance=str(finding["relevance"]),
                preconditions=[str(item) for item in finding["preconditions"]],
                potential_test_path=str(finding["potential_test_path"]),
                expected_observations=[
                    str(item) for item in finding["expected_observations"]
                ],
                edge_cases=[str(item) for item in finding["edge_cases"]],
                bypass_possibilities=[
                    str(item) for item in finding["bypass_possibilities"]
                ],
                sources=list(finding["sources"]),
                source_quality=str(finding["source_quality"]),
                uncertainty=str(finding["uncertainty"]),
                limitations=str(finding["limitations"]),
                provider=self.provider.name,
                external_access=bool(self.provider.external_access),
            )
            # Expose parsed structured fields alongside the raw DB columns so
            # agent/tool callers do not need to double-parse *_json strings.
            for field_name in (
                "preconditions_json",
                "expected_observations_json",
                "edge_cases_json",
                "bypass_possibilities_json",
                "sources_json",
            ):
                key = field_name.removesuffix("_json")
                try:
                    record[key] = json.loads(str(record.get(field_name) or "[]"))
                except (TypeError, ValueError):
                    record[key] = []
            records.append(record)
        self.store.publish_event(
            engagement_id,
            event_type="METHODOLOGY_RESEARCH_COMPLETED",
            aggregate_type="methodology_research",
            aggregate_id=(
                str(context.get("hypothesis_id"))
                or str(context.get("investigation_id"))
                or engagement_id
            ),
            payload={
                "findings": len(records),
                "provider": self.provider.name,
                "external_access": bool(self.provider.external_access),
                "advisory_only": True,
            },
        )
        return {
            "engagement_id": engagement_id,
            "context": context,
            "provider": self.provider.name,
            "external_access": bool(self.provider.external_access),
            "findings": records,
            "advisory_only": True,
            "note": (
                "Research findings are methodology references, not application "
                "Evidence, approval, or authorization."
            ),
        }

    def propose_hypotheses(
        self,
        engagement_id: str,
        *,
        investigation_id: str,
        finding_ids: list[str] | None = None,
    ) -> list[dict[str, object]]:
        investigation = self.store.get_feature_investigation(investigation_id)
        if (
            investigation is None
            or investigation["engagement_id"] != engagement_id
        ):
            raise PermissionError("Investigation is not in this Engagement")
        findings = [
            item
            for item in self.store.list_methodology_research_findings(
                engagement_id, investigation_id=investigation_id
            )
            if finding_ids is None or item["finding_id"] in finding_ids
        ]
        feature = self.store.get_feature(str(investigation["feature_id"]))
        if feature is None:
            raise ValueError("Investigation feature is missing")
        existing = {
            str(item["claim"]) for item in self.store.list_hypotheses(engagement_id)
        }
        created = []
        for finding in findings:
            claim = (
                f"Methodology candidate for {feature['name']}: "
                f"{finding['potential_test_path']}"
            )
            if claim in existing:
                continue
            scope = {}
            try:
                payload = json.loads(
                    self.evidence_store.read_verified(str(feature["evidence_id"]))
                )
                endpoints = [
                    endpoint
                    for endpoint in payload.get("endpoints", [])
                    if isinstance(endpoint, dict)
                    and endpoint.get("path_template")
                    and endpoint.get("methods")
                ]
                if endpoints:
                    endpoint = endpoints[0]
                    vulnerability_class = str(finding["vulnerability_class"])
                    common = {
                        "feature_name": str(feature["name"]),
                        "path_template": str(endpoint["path_template"]),
                        "method": str(endpoint["methods"][0]),
                        "source": "methodology-research",
                    }
                    if vulnerability_class == "BUSINESS_LOGIC":
                        scope = business_logic_claim_scope(
                            **common,
                            workflow_name=str(feature["name"]),
                            transition_name=str(finding["potential_test_path"])[:120],
                        )
                    elif vulnerability_class == "FILE_HANDLING":
                        scope = file_handling_claim_scope(
                            **common,
                            file_resource=str(endpoint["path_template"]),
                            processing_stage="retrieval",
                        )
                    else:
                        scope = access_control_claim_scope(
                            **common,
                            vulnerability_class=vulnerability_class,
                        )
                    # Proposal generation must be contextual and precise. The
                    # earlier version copied every endpoint and method into the
                    # coverage block and marked it compound, producing a
                    # READY_FOR_TESTING hypothesis the plan gate always refused.
                    # Bind the advisory candidate to one concrete endpoint/method
                    # boundary; the researcher or a later research pass can
                    # extend or split it with Evidence.
                    scope["coverage"]["endpoints"] = [
                        {
                            "path_template": str(endpoint["path_template"]),
                            "methods": [str(endpoint["methods"][0]).upper()],
                        }
                    ]
                    scope["compound"] = False
            except (KeyError, ValueError, json.JSONDecodeError):
                scope = {}
            precise = bool(scope) and bool(
                validate_claim_scope(scope).get("precise")
            )
            hypothesis = self.store.create_hypothesis(
                engagement_id,
                investigation_id=investigation_id,
                title=f"Methodology: {finding['methodology'][:80]}",
                claim=claim,
                mode=HypothesisGenerationMode.PATTERN.value,
                confidence="LOW",
                evidence_ids=[str(feature["evidence_id"])],
                rationale=(
                    "Advisory methodology research candidate; research reference "
                    f"{finding['finding_id']} is provenance, not application Evidence."
                ),
                claim_scope=scope,
                initial_lifecycle=(
                    "READY_FOR_TESTING" if precise else "NEEDS_CONTEXT"
                ),
            )
            self.store.record_hypothesis_quality(
                str(hypothesis["hypothesis_id"]),
                engagement_id=engagement_id,
                quality_score=0.3,
                priority_score=0.2,
                information_gain=0.5,
                expected_secure_behavior="Expected observations from methodology research",
                preconditions="Authorized local test contexts; research is advisory.",
                dedup_group=f"METHODOLOGY:{hypothesis['feature_id']}",
            )
            created.append(hypothesis)
            existing.add(claim)
        return created

    def suggest_test_plan_refinement(
        self,
        engagement_id: str,
        *,
        hypothesis_id: str,
    ) -> dict[str, object]:
        hypothesis = self.store.get_hypothesis(hypothesis_id)
        if hypothesis is None or hypothesis["engagement_id"] != engagement_id:
            raise PermissionError("Hypothesis is not in this Engagement")
        investigation_id = str(hypothesis["investigation_id"])
        findings = self.store.list_methodology_research_findings(
            engagement_id, investigation_id=investigation_id
        )
        if not findings:
            raise ValueError("No methodology research findings are available")
        plans = [
            plan
            for plan in self.store.list_test_plans(engagement_id)
            if plan["hypothesis_id"] == hypothesis_id
        ]
        if not plans:
            raise ValueError("Hypothesis has no Test Plan to refine")
        plan = plans[-1]
        finding_ids = [str(item["finding_id"]) for item in findings]
        suggested_variations = []
        evidence_requirements = []
        for finding in findings:
            suggested_variations.extend(
                json.loads(str(finding["expected_observations_json"]))
            )
            evidence_requirements.extend(
                json.loads(str(finding["preconditions_json"]))
            )
        return self.store.create_test_plan_refinement(
            engagement_id=engagement_id,
            test_plan_id=str(plan["test_plan_id"]),
            hypothesis_id=hypothesis_id,
            research_finding_ids=finding_ids,
            suggested_variations=suggested_variations,
            evidence_requirements=evidence_requirements,
            rationale=(
                "Advisory methodology refinement; sources remain references and "
                "cannot satisfy application Evidence requirements."
            ),
        )
