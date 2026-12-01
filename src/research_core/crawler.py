"""Deterministic mock crawler over local fixture applications.

It performs a bounded breadth-first walk of synthetic pages/endpoints, keeps an
isolated browser session per account context, records forms without submitting
them, and refuses to send out-of-scope requests. No browser process opens a
socket; page records are fixture data.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from research_core.domain import parse_target_url
from research_core.mock_targets import MockApplication, MockTargetRegistry
from research_core.store import Store


@dataclass(frozen=True)
class CrawlConfig:
    max_pages: int = 20
    max_depth: int = 2
    accounts: tuple[str, ...] = field(default_factory=lambda: ("anonymous",))

    def __post_init__(self) -> None:
        if self.max_pages <= 0 or self.max_depth < 0:
            raise ValueError("Crawl bounds must be positive")
        if not self.accounts:
            raise ValueError("At least one account context is required")


def _fixture(value: str) -> str:
    known = {
        "{account_id}": "account-1",
        "{file_id}": "file-1",
        "{org_id}": "org-1",
        "{key_id}": "key-1",
        "{tenant_id}": "tenant-1",
    }
    for placeholder, replacement in known.items():
        value = value.replace(placeholder, replacement)
    return value


def _slug(name: str) -> str:
    return "-".join(name.lower().split())


class MockCrawler:
    def __init__(self, store: Store, registry: MockTargetRegistry):
        self.store = store
        self.registry = registry

    def _in_scope(self, engagement_id: str, url: str) -> bool:
        rules = self.store.get_scope_rules(engagement_id)
        if not rules:
            return False
        try:
            target = parse_target_url(url)
        except ValueError:
            return False
        if any(rule.excluded and rule.matches(target) for rule in rules):
            return False
        return any(not rule.excluded and rule.matches(target) for rule in rules)

    def crawl(
        self,
        engagement_id: str,
        *,
        origin: str,
        config: CrawlConfig | None = None,
    ) -> dict[str, object]:
        config = config or CrawlConfig()
        if self.store.get_engagement(engagement_id) is None:
            raise ValueError("Crawl Engagement does not exist")
        target = self.registry.get_target(origin)
        if target is None:
            raise ValueError("Crawl origin is not a local mock target")
        application: MockApplication = target.application

        sessions: dict[str, str] = {}
        for account in config.accounts:
            session = self.store.create_browser_session(
                engagement_id, label=f"crawler:{account}"
            )
            sessions[account] = str(session["session_id"])

        visited: set[tuple[str, str]] = set()
        queue: deque[tuple[str, int, str, str]] = deque()
        for account in config.accounts:
            queue.append((origin + "/", 0, account, "seed"))
        pages: list[dict[str, object]] = []
        skipped = 0
        stop_reason: str | None = None

        while queue:
            if len(pages) >= config.max_pages:
                stop_reason = "max_pages"
                break
            url, depth, account, discovered_from = queue.popleft()
            key = (url, account)
            if key in visited:
                continue
            visited.add(key)
            if not self._in_scope(engagement_id, url):
                skipped += 1
                self.store.record_egress_event(
                    engagement_id,
                    operation_id=f"crawl:{len(visited)}",
                    method="GET",
                    destination_origin=f"{urlsplit(url).scheme}://{urlsplit(url).netloc}",
                    outcome="DENIED",
                    reason="Crawl target is outside current scope; not sent",
                )
                continue
            forms: list[dict[str, object]] = []
            links: list[str] = []
            if depth == 0:
                for feature in application.features:
                    links.append(f"{origin}/app/{_slug(feature.name)}")
            elif depth == 1:
                feature = next(
                    (
                        item
                        for item in application.features
                        if f"{origin}/app/{_slug(item.name)}" == url
                    ),
                    None,
                )
                if feature is not None:
                    for endpoint in feature.endpoints:
                        endpoint_url = f"{origin}{_fixture(endpoint.path_template)}"
                        links.append(endpoint_url)
                        if "POST" in endpoint.methods:
                            forms.append(
                                {
                                    "action": endpoint_url,
                                    "method": "POST",
                                    "feature": feature.name,
                                    "submitted": False,
                                }
                            )
            page = self.store.add_crawl_page(
                engagement_id,
                session_id=sessions[account],
                url=url,
                depth=depth,
                account_context=account,
                state="VISITED",
                forms=forms,
                discovered_from=discovered_from,
            )
            pages.append(page)
            self.store.add_browser_traffic_event(
                sessions[account],
                page_url=url,
                request_method="GET",
                request_url=url,
                status=200,
                initiator="mock-crawler",
                request={"method": "GET", "url": url, "depth": depth},
                response={"status": 200, "fixture": True, "forms": forms},
            )
            self.store.publish_event(
                engagement_id,
                event_type="CRAWL_PAGE_VISITED",
                aggregate_type="crawl_page",
                aggregate_id=str(page["page_id"]),
                payload={"url": url, "depth": depth, "account": account},
            )
            if depth < config.max_depth:
                for link in links:
                    if (link, account) not in visited:
                        queue.append((link, depth + 1, account, url))
        self.store.publish_event(
            engagement_id,
            event_type="CRAWL_COMPLETED",
            aggregate_type="engagement",
            aggregate_id=engagement_id,
            payload={
                "pages": len(pages),
                "skipped": skipped,
                "accounts": len(config.accounts),
                "stop_reason": stop_reason,
            },
        )
        return {
            "engagement_id": engagement_id,
            "origin": origin,
            "pages": len(pages),
            "skipped_out_of_scope": skipped,
            "accounts": len(config.accounts),
            "stop_reason": stop_reason,
            "page_records": pages,
        }
