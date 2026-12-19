"""RA19 blind-spot research and RA20 advisory cross-agent synthesis."""
from __future__ import annotations

import json
from collections import Counter

from research_core.entities import HypothesisGenerationMode, HypothesisLifecycle
from research_core.store import Store


class BlindSpotResearchService:
    """Contextual overlooked-opportunity research.

    The default remains a deterministic local review (used by unit fixtures and
    the Mock-Only system factory unless public research is enabled).  When an
    approved public-research provider is supplied, the agent retrieves guarded
    public methodology/writeup sources and records them as untrusted advisory
    provenance on the contextual opportunities.
    """

    provider = "local-blind-spot-fixture"
    external_access = False

    def __init__(self, store: Store, *, public_provider: object | None = None):
        self.store = store
        self.public_provider = public_provider

    def _public_sources(self, engagement_id: str) -> dict[str, object]:
        provider = self.public_provider
        if provider is None:
            return {}
        if not bool(getattr(provider, "approved_external_research", False)):
            # A caller-supplied external provider must be explicitly approved.
            return {}
        engagement = self.store.get_engagement(engagement_id)
        features = self.store.list_features(engagement_id)
        hypotheses = self.store.list_hypotheses(engagement_id)
        classes = sorted(
            {
                str(scope.get("vulnerability_class") or "").strip()
                for hypothesis in hypotheses
                for scope in [
                    json.loads(str(hypothesis.get("claim_scope_json") or "{}"))
                ]
                if isinstance(scope, dict) and scope.get("vulnerability_class")
            }
        )
        query = " ".join(
            [
                "web security overlooked attack surface methodology",
                *[str(item).lower().replace("_", " ") for item in classes[:3]],
            ]
        )
        deny_terms = tuple(
            value
            for value in [
                str(engagement.name) if engagement is not None else "",
                *[str(feature["name"]) for feature in features[:5]],
                *[str(rule.host) for rule in self.store.get_active_scope_rules(engagement_id)],
            ]
            if isinstance(value, str) and len(value.strip()) >= 4
        )
        try:
            result = provider.public_research(
                query,
                approved_by="researcher-authorized-zetsu-blind-spot-agent",
                purpose="RA19 overlooked-opportunity public research",
                deny_terms=deny_terms,
            )
        except Exception:
            return {}
        return result if isinstance(result, dict) else {}

    def review(self, engagement_id: str) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        features = self.store.list_features(engagement_id)
        investigations = self.store.list_feature_investigations(engagement_id)
        investigated = {str(item["feature_id"]) for item in investigations}
        hypotheses = self.store.list_hypotheses(engagement_id)
        attempts = self.store.list_test_attempts(engagement_id)
        existing = {
            (str(item["feature_id"]), str(item["opportunity"])): item
            for item in self.store.list_blind_spot_findings(engagement_id)
        }
        public_result = self._public_sources(engagement_id)
        public_sources = list(public_result.get("sources") or [])
        external_access = bool(public_sources)
        provider_name = (
            str(public_result.get("provider"))
            if external_access
            else self.provider
        )
        findings = []
        for feature in features:
            feature_id = str(feature["feature_id"])
            related_hypotheses = [
                item for item in hypotheses if str(item["feature_id"]) == feature_id
            ]
            if feature_id not in investigated:
                opportunity = f"Feature has no open Feature Investigation: {feature['name']}"
                facts = [f"Feature {feature['name']} is registered in the Application Map"]
                overlooked = "Recon discovered the feature but no investigation task was completed"
                direction = "Open a Feature Investigation and reconstruct the feature model"
            elif not related_hypotheses:
                opportunity = f"Investigation has no testable hypotheses: {feature['name']}"
                facts = [f"Feature {feature['name']} has an investigation but no hypotheses"]
                overlooked = "Hypothesis generation produced no candidates for the observed model"
                direction = "Review feature endpoints and assumptions for missing test dimensions"
            else:
                unresolved = [
                    item for item in related_hypotheses if item["conclusion"] == "UNRESOLVED"
                ]
                if not unresolved:
                    continue
                opportunity = (
                    f"Unresolved hypotheses may leave coverage gaps: {feature['name']}"
                )
                facts = [
                    f"{len(unresolved)} hypothesis/hypotheses remain UNRESOLVED"
                ]
                overlooked = "Unresolved claims can be mistaken for negative coverage"
                direction = "Review unresolved claim scope and schedule a precise test"
            key = (feature_id, opportunity)
            if key in existing:
                # Orchestrator re-entry/finalization can run review more than
                # once on the same engagement state. Re-recording an identical
                # opportunity adds duplicate findings without new information.
                findings.append(existing[key])
                continue
            if public_sources:
                sources = [
                    {
                        "source_type": item.get("source_type") or "PUBLIC_WEB",
                        "reference": item.get("reference") or item.get("url"),
                        "title": item.get("title"),
                        "quality": item.get("quality") or "UNVERIFIED_PUBLIC_WEB",
                        "trust": item.get("trust") or "UNKNOWN",
                        "external_access": True,
                        "retrieved_at": item.get("retrieved_at"),
                        "note": (
                            "Sanitised public research provenance; advisory only, "
                            "not application Evidence. Excerpt: "
                            + str(item.get("snippet") or "")[:300]
                        ),
                    }
                    for item in public_sources
                ]
                source_quality = "PUBLIC_WEB_UNVERIFIED"
                uncertainty = (
                    "Contextual opportunity is combined with untrusted public "
                    "research references and has not been validated on this target."
                )
                limitations = (
                    "Public sources are advisory only, are not application Evidence, "
                    "do not authorize execution, and require authorised validation."
                )
            else:
                sources = [
                    {
                        "source_type": "LOCAL_SYNTHETIC_FIXTURE",
                        "reference": "fixture:blind-spot:coverage-review:v1",
                        "quality": "SYNTHETIC_FIXTURE",
                        "external_access": False,
                        "note": "Synthetic local fixture, not external community research.",
                    }
                ]
                source_quality = "SYNTHETIC_FIXTURE"
                uncertainty = "The opportunity is advisory and has not been externally validated."
                limitations = "No external public discussion or target interaction is used."
            finding = self.store.create_blind_spot_finding(
                engagement_id,
                feature_id=feature_id,
                opportunity=opportunity,
                supporting_facts=facts,
                assumptions=["Feature and investigation records are complete"],
                overlooked_reason=overlooked,
                proposed_test_direction=direction,
                expected_observations=[
                    "A precise, class-appropriate claim can be evaluated",
                    "Missing context is recorded rather than inferred",
                ],
                sources=sources,
                source_quality=source_quality,
                uncertainty=uncertainty,
                limitations=limitations,
                provider=provider_name,
                external_access=external_access,
            )
            existing[key] = finding
            public_finding = dict(finding)
            for field_name in (
                "supporting_facts_json",
                "assumptions_json",
                "expected_observations_json",
                "sources_json",
            ):
                key_name = field_name.removesuffix("_json")
                try:
                    public_finding[key_name] = json.loads(
                        str(finding.get(field_name) or "[]")
                    )
                except (TypeError, ValueError):
                    public_finding[key_name] = []
            findings.append(public_finding)
        self.store.publish_event(
            engagement_id,
            event_type="BLIND_SPOT_REVIEW_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "opportunities": len(findings),
                "provider": provider_name,
                "external_access": external_access,
                "public_source_count": len(public_sources),
                "advisory_only": True,
            },
        )
        return {
            "engagement_id": engagement_id,
            "opportunities": findings,
            "public_research": public_result or None,
            "public_source_count": len(public_sources),
            "gaps": [
                {
                    "kind": (
                        "UNINVESTIGATED_FEATURE"
                        if "no open Feature Investigation" in str(item["opportunity"])
                        else "UNRESOLVED_HYPOTHESES"
                        if "Unresolved hypotheses" in str(item["opportunity"])
                        else "BLIND_SPOT_OPPORTUNITY"
                    ),
                    "finding_id": item["finding_id"],
                    "feature_id": item["feature_id"],
                }
                for item in findings
            ],
            "provider": provider_name,
            "external_access": external_access,
            "public_source_count": len(public_sources),
            "advisory_only": True,
        }

    def propose_hypotheses(
        self, engagement_id: str
    ) -> list[dict[str, object]]:
        features = {
            str(item["feature_id"]): item
            for item in self.store.list_features(engagement_id)
        }
        existing = {
            str(item["claim"]) for item in self.store.list_hypotheses(engagement_id)
        }
        created = []
        for finding in self.store.list_blind_spot_findings(engagement_id):
            feature = features.get(str(finding["feature_id"]))
            if feature is None:
                continue
            claim = f"Blind-spot candidate for {feature['name']}: {finding['proposed_test_direction']}"
            if claim in existing:
                continue
            investigation = next(
                (
                    item
                    for item in self.store.list_feature_investigations(engagement_id)
                    if str(item["feature_id"]) == str(feature["feature_id"])
                ),
                None,
            )
            if investigation is None:
                continue
            hypothesis = self.store.create_hypothesis(
                engagement_id,
                investigation_id=str(investigation["investigation_id"]),
                title=f"Blind spot: {finding['opportunity'][:80]}",
                claim=claim,
                mode=HypothesisGenerationMode.PATTERN.value,
                confidence="LOW",
                evidence_ids=[str(feature["evidence_id"])],
                rationale=(
                    f"Advisory blind-spot opportunity {finding['finding_id']}; "
                    "requires a precise claim scope and authorized validation."
                ),
                claim_scope={},
                # A blind-spot opportunity has no concrete scope yet. Marking it
                # READY_FOR_TESTING put it in the adaptive planning queue only to
                # fail the plan gate; NEEDS_CONTEXT is the honest state.
                initial_lifecycle=HypothesisLifecycle.NEEDS_CONTEXT.value,
            )
            self.store.record_hypothesis_quality(
                str(hypothesis["hypothesis_id"]),
                engagement_id=engagement_id,
                quality_score=0.25,
                priority_score=0.2,
                information_gain=0.5,
                expected_secure_behavior="Blind-spot opportunity is assessed against observed feature behavior",
                preconditions="A precise claim scope and authorized test context are required.",
                dedup_group=f"BLIND_SPOT:{hypothesis['feature_id']}",
            )
            created.append(hypothesis)
            existing.add(claim)
        return created


class CrossAgentSynthesisService:
    """Advisory RA20 correlation; never resolves conclusions by majority vote."""

    def __init__(self, store: Store):
        self.store = store

    @staticmethod
    def _fingerprint(report: dict[str, object]) -> str:
        import hashlib

        canonical = json.dumps(report, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def synthesize(
        self, engagement_id: str, *, trigger: str = "MANUAL", force: bool = False
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise KeyError("Engagement does not exist")
        hypotheses = self.store.list_hypotheses(engagement_id)
        findings = self.store.list_findings(engagement_id)
        lineage = self.store.list_hypothesis_lineage(engagement_id)
        research = self.store.list_methodology_research_findings(engagement_id)
        blind_spots = self.store.list_blind_spot_findings(engagement_id)
        by_feature: dict[str, list[dict]] = {}
        for hypothesis in hypotheses:
            by_feature.setdefault(str(hypothesis["feature_id"]), []).append(hypothesis)
        contradictions = []
        duplicates = []
        for feature_id, items in by_feature.items():
            conclusions = {
                str(item["conclusion"])
                for item in items
                if item["conclusion"] in {"CONFIRMED", "DISPROVEN"}
            }
            if {"CONFIRMED", "DISPROVEN"}.issubset(conclusions):
                contradictions.append(
                    {
                        "feature_id": feature_id,
                        "hypothesis_ids": [
                            str(item["hypothesis_id"])
                            for item in items
                            if item["conclusion"] in {"CONFIRMED", "DISPROVEN"}
                        ],
                        "conclusions": sorted(conclusions),
                        "note": "Retained disagreement; no majority resolution applied.",
                    }
                )
        normalized = Counter(
            " ".join(str(item["claim"]).lower().split()) for item in hypotheses
        )
        for claim, count in normalized.items():
            if count > 1:
                duplicates.append(
                    {
                        "claim": claim,
                        "count": count,
                        "hypothesis_ids": [
                            str(item["hypothesis_id"])
                            for item in hypotheses
                            if " ".join(str(item["claim"]).lower().split()) == claim
                        ],
                    }
                )
        related_leads = [
            {
                "hypothesis_id": str(item["hypothesis_id"]),
                "title": item["title"],
                "conclusion": item["conclusion"],
                "evidence_ids": json.loads(str(item["evidence_ids_json"])),
            }
            for item in hypotheses
            if item["conclusion"] == "UNRESOLVED"
            and any(str(finding["hypothesis_id"]) == str(item["hypothesis_id"]) for finding in findings)
        ]
        cross_feature = [
            {
                "source": item["source_hypothesis_id"],
                "target": item["target_hypothesis_id"],
                "relationship": item["relationship"],
                "rationale": item["rationale"],
            }
            for item in lineage
            if item["relationship"] in {"SPLIT_FROM", "MERGED_INTO"}
        ]
        missing_tests = []
        plans = self.store.list_test_plans(engagement_id)
        planned_hypothesis_ids = {str(plan["hypothesis_id"]) for plan in plans}
        for hypothesis in hypotheses:
            if str(hypothesis["hypothesis_id"]) not in planned_hypothesis_ids:
                missing_tests.append(
                    {
                        "hypothesis_id": str(hypothesis["hypothesis_id"]),
                        "reason": "No Test Plan recorded",
                    }
                )
        report = {
            "engagement_id": engagement_id,
            "contradictions": contradictions,
            "duplicates": duplicates,
            "related_leads": related_leads,
            "cross_feature_relationships": cross_feature,
            "potential_chains": [
                item for item in cross_feature if item["relationship"] == "MERGED_INTO"
            ],
            "missing_tests": missing_tests,
            "methodology_reference_ids": [
                str(item["finding_id"]) for item in research
            ],
            "blind_spot_reference_ids": [
                str(item["finding_id"]) for item in blind_spots
            ],
            "advisory_only": True,
            "note": "Synthesis preserves original reasoning and Evidence provenance; it does not overwrite conclusions.",
        }
        fingerprint = self._fingerprint(report)
        report["correlation_fingerprint"] = fingerprint
        if not force:
            existing = self.store.list_synthesis_reports(engagement_id)
            if existing:
                latest = existing[-1]
                try:
                    latest_report = json.loads(str(latest.get("report_json") or "{}"))
                except (TypeError, ValueError):
                    latest_report = {}
                if (
                    isinstance(latest_report, dict)
                    and latest_report.get("correlation_fingerprint") == fingerprint
                ):
                    return {
                        **latest_report,
                        "report_id": latest["report_id"],
                        "trigger": trigger,
                        "deduplicated": True,
                        "event_emitted": False,
                    }
        stored = self.store.create_synthesis_report(engagement_id, report=report)
        self.store.publish_event(
            engagement_id,
            event_type="CROSS_AGENT_SYNTHESIS_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "report_id": stored["report_id"],
                "contradictions": len(contradictions),
                "duplicates": len(duplicates),
                "missing_tests": len(missing_tests),
                "trigger": trigger,
                "correlation_fingerprint": fingerprint,
                "advisory_only": True,
            },
        )
        return {
            "report_id": stored["report_id"],
            **report,
            "trigger": trigger,
            "deduplicated": False,
            "event_emitted": True,
        }
