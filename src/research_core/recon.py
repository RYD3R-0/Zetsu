"""Mock-only Recon Engine.

Discovers applications and features from the deterministic local fixture
registry, evaluates exact-origin scope, persists the Asset Registry and
Application Map, and captures raw discovery Evidence. No network access occurs.
"""
from __future__ import annotations

import json
import uuid
from dataclasses import dataclass

from research_core.domain import EngagementState, ScopeRule, parse_target_url
from research_core.browser import MockBrowserCapture
from research_core.traffic_analysis import TrafficAnalysis
from research_core.entities import (
    AssetEligibility,
    AssetKind,
    AssetScopeStatus,
    ReconDepth,
)
from research_core.mock_targets import MockTargetRegistry
from research_core.store import EvidenceStore, Store


@dataclass(frozen=True)
class ReconResult:
    recon_run_id: str
    depth: ReconDepth
    assets: int
    in_scope_assets: int
    applications: int
    features: int
    endpoints: int
    out_of_scope_origins: tuple[str, ...]


class ReconEngine:
    def __init__(
        self,
        store: Store,
        evidence_store: EvidenceStore,
        registry: MockTargetRegistry,
    ):
        self.store = store
        self.evidence_store = evidence_store
        self.registry = registry
        self.browser = MockBrowserCapture(store, evidence_store, registry)
        self.traffic_analysis = TrafficAnalysis(store)

    def run(self, engagement_id: str, *, depth: ReconDepth = ReconDepth.STANDARD) -> ReconResult:
        engagement = self.store.get_engagement(engagement_id)
        if engagement is None:
            raise ValueError("Recon requires an existing Engagement")
        if engagement.state is not EngagementState.ACTIVE or not engagement.policy_approved:
            raise PermissionError("Recon requires an active, approved Engagement")

        rules = self.store.get_active_scope_rules(engagement_id)
        recon_run = self.store.create_recon_run(
            engagement_id,
            depth=depth.value,
        )
        assets = applications = features = endpoints = in_scope = 0
        out_of_scope: list[str] = []

        for target in self.registry.list_targets():
            application = target.application
            parsed = parse_target_url(application.origin)
            scope_status = (
                AssetScopeStatus.IN_SCOPE
                if any(rule.matches(parsed) for rule in rules)
                else AssetScopeStatus.OUT_OF_SCOPE
            )
            eligibility = (
                AssetEligibility.ELIGIBLE
                if scope_status is AssetScopeStatus.IN_SCOPE
                else AssetEligibility.NOT_ELIGIBLE
            )
            evidence_id, evidence_hash = self._save_fixture(
                engagement_id,
                application.origin,
                {
                    "fixture": "recon-target",
                    "origin": application.origin,
                    "name": application.name,
                    "technology": application.technology,
                    "features": [feature.name for feature in application.features],
                    "source_reference": application.source_reference,
                },
            )
            asset = self.store.add_asset(
                engagement_id,
                origin=application.origin,
                kind=application.kind,
                scope_status=scope_status.value,
                eligibility=eligibility.value,
                source_reference=application.source_reference,
            )
            assets += 1
            if scope_status is not AssetScopeStatus.IN_SCOPE:
                out_of_scope.append(application.origin)
                continue
            in_scope += 1
            mapped_application = self.store.add_application(
                engagement_id,
                asset_id=asset["asset_id"],
                name=application.name,
                technology=application.technology,
                evidence_id=evidence_id,
            )
            applications += 1
            self.store.add_relationship(
                engagement_id,
                source_type="asset",
                source_id=str(asset["asset_id"]),
                target_type="application",
                target_id=str(mapped_application["application_id"]),
                relationship_type="HOSTS",
                provenance=f"recon_run:{recon_run['recon_run_id']}",
                confidence="HIGH",
            )
            if depth is ReconDepth.DEEP:
                self.browser.capture(
                    engagement_id,
                    origin=application.origin,
                    label=f"deep-recon:{mapped_application['application_id']}",
                )
                self.traffic_analysis.analyze(engagement_id)
            for feature in application.features:
                if depth is ReconDepth.QUICK and feature is not application.features[0]:
                    continue
                feature_evidence, _ = self._save_fixture(
                    engagement_id,
                    application.origin,
                    {
                        "fixture": "recon-feature",
                        "application_id": mapped_application["application_id"],
                        "feature": feature.name,
                        "description": feature.description,
                        "security_assumptions": list(feature.security_assumptions),
                        "endpoints": [
                            {
                                "path_template": endpoint.path_template,
                                "methods": list(endpoint.methods),
                                "function_class": endpoint.function_class,
                                "security_notes": endpoint.security_notes,
                                "class_key": endpoint.class_key,
                            }
                            for endpoint in feature.endpoints
                        ],
                    },
                )
                feature_record = self.store.add_feature(
                    engagement_id,
                    application_id=mapped_application["application_id"],
                    name=feature.name,
                    description=feature.description,
                    evidence_id=feature_evidence,
                )
                features += 1
                self.store.add_relationship(
                    engagement_id,
                    source_type="application",
                    source_id=str(mapped_application["application_id"]),
                    target_type="feature",
                    target_id=str(feature_record["feature_id"]),
                    relationship_type="EXPOSES",
                    provenance=f"recon_run:{recon_run['recon_run_id']}",
                    confidence="HIGH",
                )
                endpoints += len(feature.endpoints)
                self.store.create_lead(
                    engagement_id,
                    title=f"Feature discovered: {feature.name}",
                    fact=feature.description,
                    category="FEATURE_DISCOVERY",
                    confidence="HIGH",
                    evidence_ids=[feature_evidence],
                    future_use="Candidate context for security-driven feature investigation.",
                )

        coverage = {
            "depth": depth.value,
            "assets": assets,
            "in_scope_assets": in_scope,
            "applications": applications,
            "features": features,
            "endpoints": endpoints,
            "out_of_scope_origins": out_of_scope,
            "limitations": [
                "Exact-origin mock scope only.",
                "No DNS, wildcard, redirect, browser, or live-target discovery.",
            ],
        }
        self.store.complete_recon_run(recon_run["recon_run_id"], coverage=coverage)
        return ReconResult(
            recon_run_id=recon_run["recon_run_id"],
            depth=depth,
            assets=assets,
            in_scope_assets=in_scope,
            applications=applications,
            features=features,
            endpoints=endpoints,
            out_of_scope_origins=tuple(out_of_scope),
        )

    def _save_fixture(
        self,
        engagement_id: str,
        origin: str,
        payload: dict[str, object],
    ) -> tuple[str, str]:
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        return self.evidence_store.save(
            engagement_id=engagement_id,
            evidence_type="RECON_FIXTURE",
            raw_bytes=raw,
            metadata={"origin": origin, "fixture": True},
        )
