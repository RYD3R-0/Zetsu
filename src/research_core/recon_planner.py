"""Deterministic Recon planning policy.

The planner applies engagement defaults and per-asset overrides, derives depth
from observed features, enforces page/request budgets, classifies freshness,
skips unauthorised non-standard ports, groups discovery work, and produces a
custom wordlist and fallback tool chain. It performs no discovery itself.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from research_core.entities import ReconDepth
from research_core.mock_targets import MockTargetRegistry
from research_core.store import Store

_DEPTH_BUDGETS = {
    ReconDepth.QUICK: 5,
    ReconDepth.STANDARD: 20,
    ReconDepth.DEEP: 40,
}


@dataclass(frozen=True)
class AssetOverride:
    origin: str
    depth: ReconDepth | None = None
    max_pages: int | None = None
    allow_nonstandard_port: bool = False
    passive_only: bool = True


@dataclass(frozen=True)
class ReconPlanConfig:
    default_depth: ReconDepth = ReconDepth.QUICK
    max_depth: ReconDepth = ReconDepth.DEEP
    default_max_pages: int | None = None
    max_total_pages: int = 200
    passive_first: bool = True
    overrides: tuple[AssetOverride, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.max_total_pages <= 0:
            raise ValueError("Total page budget must be positive")


def _freshness(first_seen: str, now: datetime) -> str:
    captured = datetime.fromisoformat(first_seen)
    if captured.tzinfo is None:
        captured = captured.replace(tzinfo=timezone.utc)
    age = now - captured
    if age <= timedelta(days=7):
        return "FRESH"
    if age <= timedelta(days=30):
        return "STALE"
    return "HISTORICAL"


def _base_domain(host: str) -> str:
    labels = host.lower().split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


class ReconPlanner:
    def __init__(self, store: Store, registry: MockTargetRegistry):
        self.store = store
        self.registry = registry

    def plan(
        self,
        engagement_id: str,
        *,
        config: ReconPlanConfig | None = None,
        now: datetime | None = None,
    ) -> dict[str, object]:
        config = config or ReconPlanConfig()
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Recon planning requires an Engagement")
        reference = now or datetime.now(timezone.utc)
        overrides = {item.origin: item for item in config.overrides}
        assets = [
            asset
            for asset in self.store.list_assets(engagement_id)
            if asset["scope_status"] == "IN_SCOPE"
        ]
        features = self.store.list_features(engagement_id)
        feature_count = len(features)
        if feature_count >= 3 and config.default_depth is ReconDepth.QUICK:
            derived_default = ReconDepth.DEEP
        elif feature_count > 0 and config.default_depth is ReconDepth.QUICK:
            derived_default = ReconDepth.STANDARD
        else:
            derived_default = config.default_depth
        if list(ReconDepth).index(derived_default) > list(ReconDepth).index(config.max_depth):
            derived_default = config.max_depth

        planned: list[dict[str, object]] = []
        skipped: list[dict[str, object]] = []
        total_pages = 0
        domain_groups: dict[str, list[str]] = {}
        for asset in assets:
            origin = str(asset["origin"])
            override = overrides.get(origin)
            parts = urlsplit(origin)
            host = (parts.hostname or "").lower()
            port = parts.port or (443 if parts.scheme == "https" else 80)
            if port not in {80, 443} and not (
                override and override.allow_nonstandard_port
            ):
                skipped.append(
                    {
                        "origin": origin,
                        "reason": "NONSTANDARD_PORT_NOT_AUTHORIZED",
                    }
                )
                continue
            depth = (
                override.depth
                if override and override.depth is not None
                else derived_default
            )
            if list(ReconDepth).index(depth) > list(ReconDepth).index(config.max_depth):
                depth = config.max_depth
            budget = (
                override.max_pages
                if override and override.max_pages is not None
                else config.default_max_pages
            )
            budget = budget if budget is not None else _DEPTH_BUDGETS[depth]
            budget = max(1, budget)
            if total_pages + budget > config.max_total_pages:
                budget = max(0, config.max_total_pages - total_pages)
                if budget == 0:
                    skipped.append({"origin": origin, "reason": "TOTAL_PAGE_BUDGET"})
                    continue
            total_pages += budget
            target = self.registry.get_target(origin)
            wordlist_terms = {
                "_".join(feature["name"].lower().split()) for feature in features
            }
            if target is not None:
                for mock_feature in target.application.features:
                    for endpoint in mock_feature.endpoints:
                        segment = endpoint.path_template.strip("/").split("/")[0]
                        if segment and "{" not in segment:
                            wordlist_terms.add(segment)
            wordlist = sorted(wordlist_terms)
            routes = (
                [
                    str(endpoint.path_template)
                    for feature in target.application.features
                    for endpoint in feature.endpoints
                ]
                if target and "spa" in target.application.technology.lower()
                else []
            )
            domain_groups.setdefault(_base_domain(host), []).append(origin)
            planned.append(
                {
                    "origin": origin,
                    "kind": asset["kind"],
                    "depth": depth.value,
                    "max_pages": budget,
                    "passive_first": config.passive_first
                    and (override.passive_only if override else True),
                    "freshness": _freshness(str(asset["first_seen_at"]), reference),
                    "tool_chain": ["fixture-crawler", "fixture-parser"],
                    "fallback_tools": ["fixture-static"],
                    "spa_aware": bool(routes),
                    "spa_routes": routes,
                }
            )
            # A bug in the set construction above cannot silently drop the wordlist.
            planned[-1]["wordlist"] = wordlist

        groups = [
            {"base_domain": domain, "origins": origins}
            for domain, origins in sorted(domain_groups.items())
        ]
        shared_candidates = [group for group in groups if len(group["origins"]) > 1]
        plan = {
            "engagement_id": engagement_id,
            "default_depth": derived_default.value,
            "max_depth": config.max_depth.value,
            "passive_first": config.passive_first,
            "assets": planned,
            "skipped": skipped,
            "groups": groups,
            "shared_infrastructure_candidates": shared_candidates,
            "total_page_budget": total_pages,
            "note": (
                "Shared-domain grouping is a conservative candidate signal; it "
                "does not transfer authorization between assets."
            ),
        }
        self.store.publish_event(
            engagement_id,
            event_type="RECON_PLAN_CREATED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "assets": len(planned),
                "skipped": len(skipped),
                "total_page_budget": total_pages,
            },
        )
        return plan
