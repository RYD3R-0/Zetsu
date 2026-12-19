"""Governed public-web research for Zetsu's advisory research agents (DDR-03).

This module implements the real, external half of the RA18/RA19 research roles
that was deliberately left absent while external research was disabled.  The
approved architecture requires the following properties, and every one of them
is enforced here rather than left to agent instructions:

* the outbound query is sanitised by :class:`ResearchGovernance` before any
  network call; engagement-specific material is refused;
* only public HTTPS destinations are fetched (private, loopback, link-local,
  reserved addresses and redirects to them are refused);
* no cookies, credentials, auth headers or engagement Evidence are attached to
  outbound requests;
* public material is recorded as untrusted advisory provenance, never as
  application Evidence, never as execution authority, and never auto-promoted;
* network calls are bounded in time, response size, redirect count and source
  count; tests inject a fake transport so the suite never requires the network.

The provider uses public, key-free research sources: PortSwigger Research RSS,
Hacker News (Algolia) story search, GitHub repository search and direct fetch of
resulting public pages for short excerpts.  A caller may also supply explicit
public URLs to read.  This gives the Primary Agent real Internet research for
methodologies, technical writeups and overlooked-opportunity topics without
introducing credentials or an unrestricted browser/HTTP proxy.
"""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable

from research_core.program_discovery import html_to_text
from research_core.research_governance import (
    ResearchGovernance,
    ResearchRefused,
    SanitisationRefused,
    SourceTrust,
)

PROVIDER_NAME = "public-web-research-v1"
MAX_RESPONSE_BYTES = 600_000
MAX_SOURCES = 5
DEFAULT_TIMEOUT = 10.0
MAX_REDIRECTS = 3

_STOPWORDS = {
    "and", "the", "for", "with", "from", "that", "this", "into", "about",
    "how", "what", "why", "when", "where", "which", "public", "methodology",
    "technical", "writeup", "writeups", "research", "testing", "security",
    "web", "gap", "gaps", "identify", "contextual", "investigation", "using",
    "against", "through", "versus", "based", "guide", "guides",
}

_TRUST_BY_HOST = (
    ("portswigger.net", SourceTrust.ESTABLISHED_VENDOR, "PRACTITIONER_REPORT"),
    ("owasp.org", SourceTrust.PRIMARY_SPECIFICATION, "PRIMARY_SPECIFICATION"),
    ("mitre.org", SourceTrust.PRIMARY_SPECIFICATION, "PRIMARY_SPECIFICATION"),
    ("cwe.mitre.org", SourceTrust.PRIMARY_SPECIFICATION, "PRIMARY_SPECIFICATION"),
    ("hackerone.com", SourceTrust.PRACTITIONER_REPORT, "PRACTITIONER_REPORT"),
    ("bugcrowd.com", SourceTrust.PRACTITIONER_REPORT, "PRACTITIONER_REPORT"),
    ("github.com", SourceTrust.COMMUNITY_DISCUSSION, "COMMUNITY_DISCUSSION"),
    ("news.ycombinator.com", SourceTrust.COMMUNITY_DISCUSSION, "COMMUNITY_DISCUSSION"),
    ("skeletonscribe.net", SourceTrust.PRACTITIONER_REPORT, "PRACTITIONER_REPORT"),
)


class PublicResearchRefused(RuntimeError):
    """A public research destination or request was refused."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _is_public_ip(value: str) -> bool:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(
        address.is_global
        and not address.is_private
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_reserved
        and not address.is_unspecified
    )


def validate_public_https_url(url: str) -> str:
    """Return a normalised public HTTPS URL or refuse it.

    Public research must never become an SSRF route into loopback, RFC1918 or
    link-local services.  Every literal address and resolved DNS answer is
    checked, and embedded credentials / non-HTTPS schemes are refused.
    """
    text = str(url or "").strip()
    if not text or len(text) > 2048:
        raise PublicResearchRefused("public research URL is missing or too long")
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError as exc:
        raise PublicResearchRefused("public research URL is malformed") from exc
    if parts.scheme.lower() != "https":
        raise PublicResearchRefused("public research URLs must use HTTPS")
    if not parts.hostname:
        raise PublicResearchRefused("public research URL has no host")
    if parts.username or parts.password:
        raise PublicResearchRefused("public research URL must not embed credentials")
    if parts.port not in (None, 443):
        raise PublicResearchRefused("public research URL must use the standard HTTPS port")
    host = parts.hostname.rstrip(".")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None and not _is_public_ip(str(literal)):
        raise PublicResearchRefused("destination IP is not a public Internet address")
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PublicResearchRefused("destination hostname could not be resolved") from exc
    addresses = sorted({str(info[4][0]) for info in infos})
    if not addresses:
        raise PublicResearchRefused("destination hostname resolved to no address")
    if any(not _is_public_ip(address) for address in addresses):
        raise PublicResearchRefused(
            "destination hostname resolves to a non-public address"
        )
    return urllib.parse.urlunsplit(
        ("https", parts.netloc.lower(), parts.path or "/", parts.query, "")
    )


class _ValidatedRedirectHandler(urllib.request.HTTPRedirectHandler):
    max_redirections = MAX_REDIRECTS
    max_repeats = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        validate_public_https_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_https_get(url: str, *, timeout: float = DEFAULT_TIMEOUT, max_bytes: int = MAX_RESPONSE_BYTES) -> tuple[str, bytes]:
    """Bounded public HTTPS GET with public-address validation and no credentials."""
    target = validate_public_https_url(url)
    request = urllib.request.Request(
        target,
        headers={
            "User-Agent": "Zetsu/1.0 (authorized public methodology research)",
            "Accept": "application/json, application/rss+xml, application/xml, text/html, text/plain",
            "Accept-Language": "en-US,en;q=0.8",
        },
        method="GET",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _ValidatedRedirectHandler(),
    )
    try:
        with opener.open(request, timeout=timeout) as response:
            content_type = str(response.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
            raw = response.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raw = raw[:max_bytes]
            return content_type, raw
    except urllib.error.HTTPError as exc:
        raise PublicResearchRefused(f"HTTP {exc.code} from public source") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise PublicResearchRefused(f"public source request failed: {type(exc).__name__}") from exc


def _decode_text(content_type: str, raw: bytes) -> str:
    charset = "utf-8"
    match = re.search(r"charset=([A-Za-z0-9._-]+)", content_type, re.I)
    if match:
        charset = match.group(1)
    try:
        return raw.decode(charset, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _tokens(text: str) -> set[str]:
    return {
        token
        for token in re.findall(r"[a-z0-9]+", str(text or "").lower())
        if len(token) >= 3 and token not in _STOPWORDS
    }


def _keywords(text: str) -> list[str]:
    """Significant query terms in their original order (deduplicated)."""
    seen: set[str] = set()
    ordered: list[str] = []
    for token in re.findall(r"[a-z0-9]+", str(text or "").lower()):
        if len(token) < 3 or token in _STOPWORDS or token in seen:
            continue
        seen.add(token)
        ordered.append(token)
    return ordered[:10]


def _scrub_excerpt(text: str, limit: int = 1200) -> str:
    """Bound and redact credentials/PII-shaped material from a fetched excerpt."""
    value = re.sub(r"\s+", " ", str(text or "")).strip()
    patterns = (
        (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED:EMAIL]"),
        (r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b", "[REDACTED:JWT]"),
        (r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "[REDACTED:AWS_KEY]"),
        (r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", "[REDACTED:GITHUB_TOKEN]"),
        (r"\bBearer\s+[A-Za-z0-9._-]{20,}\b", "[REDACTED:BEARER_TOKEN]"),
        (r"(?i)\b(?:password|passwd|api[_-]?key|secret|token)\s*[:=]\s*\S+", "[REDACTED:CREDENTIAL]"),
        (r"-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----", "[REDACTED:PRIVATE_KEY]"),
    )
    for pattern, replacement in patterns:
        value = re.sub(pattern, replacement, value, flags=re.S)
    return value[:limit].strip()


def _best_excerpt(text: str, query_terms: set[str], limit: int = 1200) -> str:
    cleaned = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(cleaned) <= limit:
        return _scrub_excerpt(cleaned, limit)
    lowered = cleaned.lower()
    positions = [lowered.find(term) for term in query_terms if term in lowered]
    positions = [position for position in positions if position >= 0]
    start = max(0, (min(positions) if positions else 0) - 220)
    return _scrub_excerpt(cleaned[start : start + limit], limit)


def _trust_for(url: str) -> tuple[SourceTrust, str]:
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    for suffix, trust, quality in _TRUST_BY_HOST:
        if host == suffix or host.endswith("." + suffix):
            return trust, quality
    return SourceTrust.UNKNOWN, "UNVERIFIED_PUBLIC_WEB"


@dataclass(frozen=True)
class PublicResearchSource:
    title: str
    url: str
    publisher: str
    source_type: str
    trust: SourceTrust
    quality: str
    snippet: str
    retrieval_method: str
    retrieved_at: str
    external_access: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "url": self.url,
            "reference": self.url,
            "publisher": self.publisher,
            "source_type": self.source_type,
            "trust": self.trust.value,
            "quality": self.quality,
            "snippet": self.snippet,
            "retrieval_method": self.retrieval_method,
            "retrieved_at": self.retrieved_at,
            "external_access": self.external_access,
            "usable_as_evidence": False,
            "advisory_only": True,
        }

    def methodology_source(self) -> dict[str, Any]:
        return {
            "source_type": self.source_type,
            "title": self.title,
            "reference": self.url,
            "publication_date": None,
            "updated_date": None,
            "quality": self.quality,
            "trust": self.trust.value,
            "external_access": True,
            "retrieved_at": self.retrieved_at,
            "note": (
                "Public web source retrieved for advisory research; "
                "it is not application Evidence. Excerpt: " + self.snippet[:400]
            ),
        }


SearchTransport = Callable[[str], tuple[str, bytes]]


class PublicWebResearchProvider:
    """Real public-web research provider with DDR-03 query sanitisation."""

    name = PROVIDER_NAME
    external_access = True
    approved_external_research = True

    def __init__(
        self,
        store: Any,
        *,
        transport: SearchTransport | None = None,
        max_sources: int = MAX_SOURCES,
        timeout: float = DEFAULT_TIMEOUT,
        allow_github: bool = True,
        allow_hn: bool = True,
    ):
        self.store = store
        self._injected = transport is not None
        self.transport = transport or (
            lambda url: default_https_get(url, timeout=timeout)
        )
        self.max_sources = max(1, min(int(max_sources), MAX_SOURCES))
        self.timeout = float(timeout)
        self.allow_github = bool(allow_github)
        self.allow_hn = bool(allow_hn)

    # -- low-level bounded public fetch ------------------------------------
    def _get_text(self, url: str, *, max_bytes: int = MAX_RESPONSE_BYTES) -> tuple[str, str]:
        if self._injected:
            # Injected transports in tests are deterministic local fakes; the
            # production implementation always validates public HTTPS targets.
            content_type, raw = self.transport(url)
        else:
            content_type, raw = default_https_get(
                url, timeout=self.timeout, max_bytes=max_bytes
            )
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
        return str(content_type or ""), _decode_text(str(content_type or ""), raw)

    def _safe_get(self, url: str, *, max_bytes: int = MAX_RESPONSE_BYTES) -> tuple[str, str]:
        try:
            if not str(url).startswith("https://"):
                raise PublicResearchRefused("public source URL is not HTTPS")
            if not self._injected:
                validate_public_https_url(url)
            return self._get_text(url, max_bytes=max_bytes)
        except (PublicResearchRefused, ValueError, UnicodeError) as exc:
            raise PublicResearchRefused(str(exc)) from exc

    # -- source search -----------------------------------------------------
    def _search_portswigger(self, query: str, terms: set[str]) -> list[dict[str, Any]]:
        _, body = self._safe_get("https://portswigger.net/research/rss")
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            return []
        results: list[dict[str, Any]] = []
        for item in root.findall(".//item"):
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            description = html_to_text(item.findtext("description") or "")
            haystack = f"{title} {description} {link}".lower()
            score = sum(1 for term in terms if term in haystack)
            if not title or not link or score == 0:
                continue
            results.append(
                {
                    "title": title,
                    "url": link,
                    "publisher": "PortSwigger Research",
                    "source_type": "VENDOR_RESEARCH_RSS",
                    "snippet": _best_excerpt(description, terms, 600) or title,
                    "retrieval_method": "portswigger-research-rss",
                    "score": score + 2,
                }
            )
        results.sort(key=lambda item: (-int(item["score"]), str(item["title"])))
        return results[:3]

    def _search_hn(self, query: str, terms: set[str]) -> list[dict[str, Any]]:
        # Use the significant keywords as a phrase-like query rather than the
        # long generic template; Algolia otherwise returns no matches for a
        # class query padded with "public web security testing methodology".
        keyword_query = " ".join(_keywords(query)) or query
        endpoint = "https://hn.algolia.com/api/v1/search?" + urllib.parse.urlencode(
            {"query": keyword_query, "tags": "story", "hitsPerPage": 8}
        )
        _, body = self._safe_get(endpoint)
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return []
        results: list[dict[str, Any]] = []
        for hit in (payload.get("hits") or [])[:8]:
            if not isinstance(hit, dict):
                continue
            title = str(hit.get("title") or "").strip()
            url = str(hit.get("url") or "").strip()
            if not title or not url or not url.startswith("https://"):
                continue
            story_text = html_to_text(str(hit.get("story_text") or ""))
            haystack = f"{title} {story_text} {url}".lower()
            score = sum(1 for term in terms if term in haystack)
            if score == 0:
                continue
            results.append(
                {
                    "title": title,
                    "url": url,
                    "publisher": urllib.parse.urlsplit(url).hostname or "public web",
                    "source_type": "PUBLIC_DISCUSSION_OR_WRITEUP",
                    "snippet": _best_excerpt(story_text, terms, 600) or title,
                    "retrieval_method": "hacker-news-algolia-search",
                    "score": score + 1,
                    "hn_points": int(hit.get("points") or 0),
                }
            )
        results.sort(
            key=lambda item: (
                -int(item["score"]),
                -int(item.get("hn_points") or 0),
                str(item["title"]),
            )
        )
        return results[:4]

    def _search_github(self, query: str, terms: set[str]) -> list[dict[str, Any]]:
        # GitHub repository search is AND-based; use the most distinctive terms.
        keywords = sorted(terms, key=lambda term: (-len(term), term))[:4]
        if not keywords:
            return []
        endpoint = "https://api.github.com/search/repositories?" + urllib.parse.urlencode(
            {
                "q": " ".join(keywords),
                "sort": "stars",
                "order": "desc",
                "per_page": 3,
            }
        )
        _, body = self._safe_get(endpoint)
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            return []
        results: list[dict[str, Any]] = []
        for item in (payload.get("items") or [])[:2]:
            if not isinstance(item, dict):
                continue
            full_name = str(item.get("full_name") or "").strip()
            html_url = str(item.get("html_url") or "").strip()
            if not full_name or not html_url.startswith("https://github.com/"):
                continue
            description = str(item.get("description") or "").strip()
            results.append(
                {
                    "title": full_name,
                    "url": html_url,
                    "publisher": "GitHub",
                    "source_type": "PUBLIC_REPOSITORY",
                    "snippet": _scrub_excerpt(description or f"Public repository {full_name}", 600),
                    "retrieval_method": "github-repository-search",
                    "score": 1,
                    "stars": int(item.get("stargazers_count") or 0),
                    "readme_candidate": full_name,
                    "default_branch": str(item.get("default_branch") or "main"),
                }
            )
        return results

    def _enrich_with_page(self, candidate: dict[str, Any], terms: set[str]) -> dict[str, Any]:
        url = str(candidate.get("url") or "")
        try:
            content_type, body = self._safe_get(url)
        except PublicResearchRefused:
            return candidate
        text = ""
        if "html" in content_type or "<html" in body[:500].lower():
            text = html_to_text(body)
        elif "text/plain" in content_type or "markdown" in content_type or "json" in content_type:
            text = body
        else:
            return candidate
        excerpt = _best_excerpt(text, terms, 1400)
        if excerpt:
            candidate["snippet"] = excerpt
            candidate["page_fetched"] = True
        return candidate

    def _enrich_github_readme(self, candidate: dict[str, Any], terms: set[str]) -> dict[str, Any]:
        full_name = str(candidate.pop("readme_candidate", "") or "")
        branch = str(candidate.pop("default_branch", "main") or "main")
        if not full_name:
            return candidate
        raw_url = f"https://raw.githubusercontent.com/{full_name}/{branch}/README.md"
        try:
            content_type, body = self._safe_get(raw_url, max_bytes=200_000)
        except PublicResearchRefused:
            return candidate
        excerpt = _best_excerpt(body, terms, 1200)
        if excerpt:
            candidate["snippet"] = excerpt
            candidate["page_fetched"] = True
        return candidate

    def search(
        self,
        query: str,
        *,
        approved_by: str = "researcher-via-zetsu",
        purpose: str = "generic public methodology research",
        source_urls: list[str] | None = None,
        deny_terms: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Sanitise the request, then retrieve bounded public research sources."""
        query_text = str(query or "").strip()
        if not query_text and not source_urls:
            raise PublicResearchRefused("public research requires a query or source URLs")
        governance = ResearchGovernance(
            self.store,
            deny_terms=tuple(term for term in deny_terms if str(term).strip()),
        )
        request = governance.prepare_request(
            query=query_text or "public security research source",
            purpose=purpose,
            approved_by=approved_by,
            generic=True,
        )
        sanitised_query = request.query
        terms = _tokens(sanitised_query) or _tokens(query_text)
        candidates: list[dict[str, Any]] = []
        errors: list[str] = []

        explicit_urls: list[str] = []
        for raw in source_urls or []:
            try:
                raw_url = str(raw).strip()
                if not raw_url.startswith("https://"):
                    raise PublicResearchRefused("public research URLs must use HTTPS")
                explicit_urls.append(
                    raw_url if self._injected else validate_public_https_url(raw_url)
                )
            except PublicResearchRefused as exc:
                errors.append(f"source_url_refused:{type(exc).__name__}")
        for url in explicit_urls[: self.max_sources]:
            candidates.append(
                {
                    "title": urllib.parse.urlsplit(url).hostname or url,
                    "url": url,
                    "publisher": urllib.parse.urlsplit(url).hostname or "public web",
                    "source_type": "EXPLICIT_PUBLIC_SOURCE",
                    "snippet": "",
                    "retrieval_method": "explicit-source-fetch",
                    "score": 10,
                    "explicit": True,
                }
            )

        for name, searcher in (
            ("portswigger_rss", lambda: self._search_portswigger(sanitised_query, terms)),
            ("hacker_news_search", lambda: self._search_hn(sanitised_query, terms) if self.allow_hn else []),
            ("github_repository_search", lambda: self._search_github(sanitised_query, terms) if self.allow_github else []),
        ):
            try:
                candidates.extend(searcher())
            except Exception as exc:  # noqa: BLE001 - one source failing must not fake success
                errors.append(f"{name}_unavailable:{type(exc).__name__}")

        # Deduplicate by normalised URL, preferring higher score / explicit source.
        by_url: dict[str, dict[str, Any]] = {}
        for candidate in candidates:
            url = str(candidate.get("url") or "").strip()
            if not url:
                continue
            try:
                if not url.startswith("https://"):
                    raise PublicResearchRefused("public research URLs must use HTTPS")
                if not self._injected:
                    validate_public_https_url(url)
            except PublicResearchRefused:
                continue
            normalized = url.rstrip("/")
            if normalized not in by_url or int(candidate.get("score") or 0) > int(by_url[normalized].get("score") or 0):
                by_url[normalized] = candidate
        ordered = sorted(
            by_url.values(),
            key=lambda item: (
                0 if item.get("explicit") else 1,
                -int(item.get("score") or 0),
                str(item.get("title") or ""),
            ),
        )[: self.max_sources]

        sources: list[PublicResearchSource] = []
        fetched_pages = 0
        for candidate in ordered:
            enriched = dict(candidate)
            terms_for_source = terms or _tokens(str(enriched.get("title") or ""))
            # Fetch page text for explicit URLs and for up to two search results
            # that did not already provide a useful excerpt from a source feed.
            needs_page = bool(enriched.get("explicit")) or (
                fetched_pages < 2 and int(enriched.get("score") or 0) >= 2
            )
            if enriched.get("readme_candidate"):
                enriched = self._enrich_github_readme(enriched, terms_for_source)
            elif needs_page:
                enriched = self._enrich_with_page(enriched, terms_for_source)
                if enriched.get("page_fetched"):
                    fetched_pages += 1
            url = str(enriched["url"])
            trust, quality = _trust_for(url)
            snippet = _scrub_excerpt(
                str(enriched.get("snippet") or enriched.get("title") or ""), 1400
            )
            source_record = PublicResearchSource(
                title=str(enriched.get("title") or url)[:240],
                url=url,
                publisher=str(enriched.get("publisher") or "public web")[:120],
                source_type=str(enriched.get("source_type") or "PUBLIC_WEB"),
                trust=trust,
                quality=quality,
                snippet=snippet or str(enriched.get("title") or url)[:240],
                retrieval_method=str(enriched.get("retrieval_method") or "public-web"),
                retrieved_at=_now(),
            )
            sources.append(source_record)
            # Register each source in the governed registry once (by provenance URL).
            try:
                existing = next(
                    (
                        item
                        for item in governance.list_sources()
                        if str(item.get("provenance") or "") == source_record.url
                    ),
                    None,
                )
                if existing is None:
                    governance.register_source(
                        name=source_record.title,
                        source_type=source_record.source_type,
                        trust=source_record.trust.value,
                        provenance=source_record.url,
                        freshness=source_record.retrieved_at,
                        restrictions="Public advisory research only; never application Evidence or execution authority.",
                    )
            except Exception:
                # Source registration is provenance bookkeeping; failure must not
                # turn an unfetched source into fabricated content.
                pass

        return {
            "status": "COMPLETED" if sources else "NO_RESULTS",
            "provider": self.name,
            "external_access": True,
            "network_request_sent": True,
            "request_id": request.request_id,
            "query": query_text,
            "sanitised_query": sanitised_query,
            "sanitisation": {
                "redactions": list(request.sanitised.redactions),
                "digest": request.sanitised.digest,
                "generic_request": True,
                "engagement_specific_material_sent": False,
            },
            "sources": [source.to_dict() for source in sources],
            "source_count": len(sources),
            "errors": errors,
            "advisory_only": True,
            "usable_as_evidence": False,
            "execution_authority": False,
            "note": (
                "Public research is untrusted advisory provenance retrieved under "
                "DDR-03 query sanitisation. It is never application Evidence, never "
                "authorization and never automatically promoted into approved methodology."
            ),
        }

    def public_research(
        self,
        query: str,
        *,
        source_urls: list[str] | None = None,
        approved_by: str = "researcher-via-zetsu",
        purpose: str = "researcher-requested public web research",
        deny_terms: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        return self.search(
            query,
            source_urls=source_urls,
            approved_by=approved_by,
            purpose=purpose,
            deny_terms=deny_terms,
        )

    # -- MethodologyResearchProvider protocol ------------------------------
    def research(self, request: dict[str, object]) -> list[dict[str, object]]:
        vulnerability_class = str(request.get("vulnerability_class") or "WEB_SECURITY")
        question = str(request.get("research_question") or "").strip()
        if not question or question.startswith("Identify contextual methodology gaps"):
            query = f"{vulnerability_class} public web security testing methodology technical writeup"
        else:
            query = f"{vulnerability_class} {question}"
        deny_terms = tuple(
            value
            for value in (
                request.get("engagement_name"),
                request.get("feature_name"),
                *(request.get("scope_hosts") or []),
            )
            if isinstance(value, str) and len(value.strip()) >= 4
        )
        try:
            result = self.search(
                query,
                approved_by="researcher-authorized-zetsu-research-agent",
                purpose="RA18 contextual methodology research",
                deny_terms=deny_terms,
            )
        except (PublicResearchRefused, SanitisationRefused, ResearchRefused):
            # Fall back to a fully generic class-only query; never echo target
            # specifics into the outbound request.
            try:
                result = self.search(
                    f"{vulnerability_class} public web security testing methodology technical writeup",
                    approved_by="researcher-authorized-zetsu-research-agent",
                    purpose="RA18 contextual methodology research",
                    deny_terms=deny_terms,
                )
            except (PublicResearchRefused, SanitisationRefused, ResearchRefused):
                return []
        sources = result.get("sources") or []
        if not sources:
            return []
        source_texts = []
        source_refs = []
        for source in sources:
            source_texts.append(
                f"- {source.get('title')}: {source.get('snippet')}"
            )
            source_refs.append(
                {
                    "source_type": source.get("source_type"),
                    "title": source.get("title"),
                    "reference": source.get("reference") or source.get("url"),
                    "publication_date": None,
                    "updated_date": None,
                    "quality": source.get("quality") or "UNVERIFIED_PUBLIC_WEB",
                    "trust": source.get("trust") or "UNKNOWN",
                    "external_access": True,
                    "retrieved_at": source.get("retrieved_at"),
                    "note": "Public web source; advisory only and never application Evidence.",
                }
            )
        excerpt_summary = " ".join(str(source.get("snippet") or "") for source in sources)[:1800]
        feature_name = str(request.get("feature_name") or "the observed feature")
        return [
            {
                "methodology": (
                    f"Public research references for {vulnerability_class}: "
                    + excerpt_summary
                ),
                "relevance": (
                    f"These public sources are relevant to the {vulnerability_class} "
                    f"investigation of {feature_name} because they describe testing "
                    "approaches and observed failure patterns for this class. They are "
                    "advisory references; applicability to this target must be "
                    "established by authorized testing."
                ),
                "preconditions": [
                    "An active, policy-approved Engagement with in-scope target",
                    "Researcher review of cited public material before execution",
                    "Any live validation must pass policy, permits and approvals",
                ],
                "potential_test_path": (
                    "Read the cited public methodology/writeups, map the proposed "
                    "checks to observed endpoints and claim scope, and schedule only "
                    "authorized validation through the normal Execution Authority."
                ),
                "expected_observations": [
                    "A precise, class-appropriate claim can be evaluated",
                    "Observed behavior is compared with the cited methodology",
                ],
                "edge_cases": [
                    "Framework or proxy behavior changes the applicable technique",
                    "A source describes a different deployment context",
                ],
                "bypass_possibilities": [
                    "Do not treat public payload lists or writeups as target-specific facts"
                ],
                "sources": source_refs,
                "source_quality": "PUBLIC_WEB_UNVERIFIED",
                "uncertainty": (
                    "Public sources are untrusted external claims and have not been "
                    "independently verified for this target."
                ),
                "limitations": (
                    "Public research is advisory only, is not application Evidence, "
                    "does not authorize execution, and does not auto-promote into "
                    "approved methodology."
                ),
                "provider": self.name,
                "external_access": True,
                "query": result.get("sanitised_query"),
                "request_id": result.get("request_id"),
            }
        ]


class PublicBlindSpotResearchProvider:
    """Public-web companion for RA19 overlooked-opportunity research."""

    name = PROVIDER_NAME
    external_access = True
    approved_external_research = True

    def __init__(self, provider: PublicWebResearchProvider):
        self.provider = provider

    def review(self, engagement_id: str, *, query: str = "", deny_terms: tuple[str, ...] = ()) -> dict[str, Any]:
        safe_query = str(query or "").strip() or (
            "web security overlooked attack surface overlooked vulnerabilities testing methodology"
        )
        return self.provider.search(
            safe_query,
            approved_by="researcher-authorized-zetsu-blind-spot-agent",
            purpose="RA19 overlooked-opportunity public research",
            deny_terms=deny_terms,
        )


def build_public_research_provider(store: Any, *, max_sources: int = MAX_SOURCES) -> PublicWebResearchProvider:
    return PublicWebResearchProvider(store, max_sources=max_sources)


__all__ = [
    "PROVIDER_NAME",
    "PublicBlindSpotResearchProvider",
    "PublicResearchRefused",
    "PublicResearchSource",
    "PublicWebResearchProvider",
    "build_public_research_provider",
    "default_https_get",
    "validate_public_https_url",
]
