"""Mock-only discovery and static resolution intelligence.

Candidates are generated from local wordlists and evaluated against the current
scope. Resolution values are deterministic local fixtures; they are not DNS
answers and never transfer authorization. Takeover indicators remain intelligence
only and trigger no action.
"""
from __future__ import annotations

import hashlib
import ipaddress

from research_core.domain import parse_target_url
from research_core.store import Store

_DANGLING_WORDS = {"cdn", "static", "assets", "files"}


class StaticFixtureResolver:
    def resolve(self, host: str) -> str:
        digest = hashlib.sha256(host.encode("utf-8")).digest()
        return str(ipaddress.ip_address(int.from_bytes(digest[:4], "big") | 0x0A000000))


class DiscoveryService:
    def __init__(self, store: Store):
        self.store = store
        self.resolver = StaticFixtureResolver()

    def _scope_state(self, engagement_id: str, url: str) -> str:
        rules = self.store.get_scope_rules(engagement_id)
        if not rules:
            return "SCOPE_UNRESOLVED"
        try:
            target = parse_target_url(url)
        except ValueError:
            return "SCOPE_UNRESOLVED"
        if any(rule.excluded and rule.matches(target) for rule in rules):
            return "OUT_OF_SCOPE"
        return "IN_SCOPE" if any(
            not rule.excluded and rule.matches(target) for rule in rules
        ) else "OUT_OF_SCOPE"

    def discover(
        self,
        engagement_id: str,
        *,
        base_domain: str,
        words: list[str],
    ) -> dict[str, object]:
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Discovery Engagement does not exist")
        if not base_domain.strip() or not words:
            raise ValueError("Discovery requires a base domain and wordlist")
        records: list[dict[str, object]] = []
        for word in sorted({item.strip().lower() for item in words if item.strip()}):
            host = f"{word}.{base_domain.strip().lower()}"
            url = f"https://{host}/"
            state = self._scope_state(engagement_id, url)
            ip = self.resolver.resolve(host) if state == "IN_SCOPE" else None
            indicator = (
                "POTENTIAL_DANGLING_CNAME"
                if word in _DANGLING_WORDS
                else None
            )
            record = self.store.add_discovery_record(
                engagement_id,
                host=host,
                base_domain=base_domain.strip().lower(),
                state=state,
                resolution_ip=ip,
                authorization_transfers=False,
                indicator=indicator,
            )
            records.append(record)
        self.store.publish_event(
            engagement_id,
            event_type="DISCOVERY_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "candidates": len(records),
                "in_scope": sum(1 for item in records if item["state"] == "IN_SCOPE"),
                "intelligence_only": sum(
                    1 for item in records if item["indicator"] is not None
                ),
            },
        )
        return {
            "engagement_id": engagement_id,
            "base_domain": base_domain,
            "candidates": len(records),
            "records": records,
            "dns_used": False,
            "note": (
                "Resolution values are deterministic fixtures. A resolved IP never "
                "transfers authorization; takeover indicators are intelligence only."
            ),
        }
